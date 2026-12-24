package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
	"gopkg.in/yaml.v3"
)

// API spec import: turn an OpenAPI 3, Swagger 2, Postman v2 collection or
// GraphQL schema into endpoint assets of a task, so planners and workers see
// the whole documented surface instead of only what the crawler found.

// SpecEndpoint is one operation from a spec.
type SpecEndpoint struct {
	Method  string         `json:"method"`
	URL     string         `json:"url"`
	Params  []db.ParamItem `json:"params"`
	Summary string         `json:"summary,omitempty"`
	Auth    *bool          `json:"auth,omitempty"` // whether the spec asks for a sign-in; nil = it does not say
}

// SpecResult is a parsed spec.
type SpecResult struct {
	Format    string         `json:"format"`
	Title     string         `json:"title,omitempty"`
	Endpoints []SpecEndpoint `json:"endpoints"`
	Warnings  []string       `json:"warnings,omitempty"`
}

const maxSpecEndpoints = 3000

var httpMethods = []string{"get", "post", "put", "patch", "delete", "head", "options"}

// ParseAPISpec detects the format and extracts the endpoints. base overrides
// or fills in the server URL (required for GraphQL and relative servers).
func ParseAPISpec(content, base string) (*SpecResult, error) {
	content = strings.TrimSpace(strings.TrimPrefix(content, "\ufeff"))
	if content == "" {
		return nil, errors.New("the spec is empty")
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if looksLikeSDL(content) {
		return parseGraphQLSDL(content, base)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil || doc == nil {
		return nil, errors.New("not JSON or YAML, and not a GraphQL schema")
	}
	switch {
	case str(doc["openapi"]) != "":
		return parseOpenAPI(doc, base, false)
	case str(doc["swagger"]) != "":
		return parseOpenAPI(doc, base, true)
	case isPostman(doc):
		return parsePostman(doc, base)
	case doc["__schema"] != nil || mapAt(doc, "data", "__schema") != nil:
		return parseGraphQLIntrospection(doc, base)
	}
	return nil, errors.New("unrecognised format: expected OpenAPI 3, Swagger 2, a Postman v2 collection or a GraphQL schema")
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64, int, bool:
		return fmt.Sprint(t)
	}
	return ""
}

func mapAt(m map[string]any, keys ...string) map[string]any {
	cur := m
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func listAt(m map[string]any, key string) []any {
	l, _ := m[key].([]any)
	return l
}

// ── OpenAPI 3 / Swagger 2 ────────────────────────────────────────────────────

type oaParser struct {
	doc     map[string]any
	swagger bool
}

// ref resolves a local $ref ("#/components/schemas/User"), one hop at a time.
func (p *oaParser) ref(m map[string]any) map[string]any {
	for i := 0; i < 8 && m != nil; i++ {
		r := str(m["$ref"])
		if !strings.HasPrefix(r, "#/") {
			return m
		}
		cur := p.doc
		for _, part := range strings.Split(r[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			next, _ := cur[part].(map[string]any)
			if next == nil {
				return nil
			}
			cur = next
		}
		m = cur
	}
	return m
}

// schemaFields lists a body schema's top-level property names.
func (p *oaParser) schemaFields(schema map[string]any) []db.ParamItem {
	schema = p.ref(schema)
	if schema == nil {
		return nil
	}
	if str(schema["type"]) == "array" {
		if it, ok := schema["items"].(map[string]any); ok {
			schema = p.ref(it)
		}
	}
	var out []db.ParamItem
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		for _, sub := range listAt(schema, key) {
			if m, ok := sub.(map[string]any); ok {
				out = append(out, p.schemaFields(m)...)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for n := range props {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		typ := ""
		if pm, ok := props[n].(map[string]any); ok {
			if r := p.ref(pm); r != nil {
				typ = str(r["type"])
			}
		}
		out = append(out, db.ParamItem{Location: "body", Name: n, Type: typ})
	}
	return out
}

func (p *oaParser) params(list []any) []db.ParamItem {
	var out []db.ParamItem
	for _, raw := range list {
		m, _ := raw.(map[string]any)
		m = p.ref(m)
		if m == nil {
			continue
		}
		in, name := str(m["in"]), str(m["name"])
		switch in {
		case "body": // Swagger 2
			if sc, ok := m["schema"].(map[string]any); ok {
				out = append(out, p.schemaFields(sc)...)
			}
			continue
		case "formData":
			in = "body"
		}
		if name == "" || in == "" {
			continue
		}
		typ, val := str(m["type"]), str(m["example"])
		if val == "" {
			val = exampleOf(m)
		}
		if sc, ok := m["schema"].(map[string]any); ok {
			if r := p.ref(sc); r != nil {
				if typ == "" {
					typ = str(r["type"])
				}
				if val == "" {
					val = exampleOf(r)
				}
			}
		}
		out = append(out, db.ParamItem{Location: in, Name: name, Type: typ, Value: val})
	}
	return out
}

// exampleOf finds a value a schema or parameter allows.
func exampleOf(m map[string]any) string {
	for _, k := range []string{"example", "default"} {
		if v := str(m[k]); v != "" {
			return v
		}
	}
	for _, k := range []string{"enum", "examples"} {
		if l := listAt(m, k); len(l) > 0 {
			return str(l[0])
		}
	}
	for _, v := range asMap(m["examples"]) {
		if s := str(asMap(v)["value"]); s != "" {
			return s
		}
	}
	return ""
}

// needsAuth reads a "security" list: nothing in it means open, and an empty
// entry means that signing in is optional. nil when the key is missing.
func needsAuth(m map[string]any) *bool {
	l, ok := m["security"].([]any)
	if !ok {
		return nil
	}
	yes := len(l) > 0
	for _, x := range l {
		if len(asMap(x)) == 0 {
			yes = false
		}
	}
	return &yes
}

func (p *oaParser) servers(base string) ([]string, []string) {
	var warn []string
	if p.swagger {
		if base != "" {
			return []string{base}, nil
		}
		host := str(p.doc["host"])
		if host == "" {
			return nil, []string{"the spec has no host: pass a base URL"}
		}
		scheme := "https"
		if l := listAt(p.doc, "schemes"); len(l) > 0 {
			scheme = str(l[0])
		}
		return []string{scheme + "://" + host + strings.TrimRight(str(p.doc["basePath"]), "/")}, nil
	}
	var out []string
	for _, raw := range listAt(p.doc, "servers") {
		m, _ := raw.(map[string]any)
		u := str(m["url"])
		// Fill server variables with their defaults.
		if vars, ok := m["variables"].(map[string]any); ok {
			for k, v := range vars {
				if vm, ok := v.(map[string]any); ok {
					u = strings.ReplaceAll(u, "{"+k+"}", str(vm["default"]))
				}
			}
		}
		switch {
		case base != "" && (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")):
			// An explicit base URL overrides absolute servers (e.g. a staging host).
		case base != "":
			out = append(out, base+"/"+strings.Trim(u, "/"))
		case strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://"):
			out = append(out, strings.TrimRight(u, "/"))
		case u != "":
			warn = append(warn, "server "+u+" is relative and was skipped: pass a base URL")
		}
	}
	if len(out) == 0 && base != "" {
		out = []string{base}
	}
	if len(out) == 0 {
		return nil, append(warn, "the spec has no absolute server URL: pass a base URL")
	}
	out = dedupStrings(out)
	if len(out) > 3 {
		out = out[:3]
	}
	return out, warn
}

func parseOpenAPI(doc map[string]any, base string, swagger bool) (*SpecResult, error) {
	p := &oaParser{doc: doc, swagger: swagger}
	res := &SpecResult{Format: "openapi3", Title: str(mapAt(doc, "info")["title"])}
	if swagger {
		res.Format = "swagger2"
	}
	servers, warn := p.servers(base)
	res.Warnings = warn
	if len(servers) == 0 {
		return res, errors.New(strings.Join(warn, "; "))
	}
	paths, _ := doc["paths"].(map[string]any)
	docAuth := needsAuth(doc)
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, path := range keys {
		item := p.ref(asMap(paths[path]))
		if item == nil {
			continue
		}
		shared := p.params(listAt(item, "parameters"))
		for _, method := range httpMethods {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			params := append(append([]db.ParamItem{}, shared...), p.params(listAt(op, "parameters"))...)
			if rb := p.ref(asMap(op["requestBody"])); rb != nil {
				if content, ok := rb["content"].(map[string]any); ok {
					for _, ct := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"} {
						if c, ok := content[ct].(map[string]any); ok {
							params = append(params, p.schemaFields(asMap(c["schema"]))...)
							break
						}
					}
				}
			}
			summary := str(op["summary"])
			if summary == "" {
				summary = str(op["operationId"])
			}
			auth := needsAuth(op)
			if auth == nil {
				auth = docAuth
			}
			for _, srv := range servers {
				res.Endpoints = append(res.Endpoints, SpecEndpoint{Method: strings.ToUpper(method), URL: srv + path, Params: dedupParams(params), Summary: summary, Auth: auth})
				if len(res.Endpoints) >= maxSpecEndpoints {
					res.Warnings = append(res.Warnings, fmt.Sprintf("stopped at %d endpoints", maxSpecEndpoints))
					return res, nil
				}
			}
		}
	}
	return res, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func dedupParams(in []db.ParamItem) []db.ParamItem {
	seen := map[string]bool{}
	out := []db.ParamItem{}
	for _, p := range in {
		k := p.Location + "\x00" + p.Name
		if p.Name == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

// ── Postman v2 ───────────────────────────────────────────────────────────────

func isPostman(doc map[string]any) bool {
	info := mapAt(doc, "info")
	return info != nil && (strings.Contains(str(info["schema"]), "postman") || str(info["_postman_id"]) != "") && doc["item"] != nil
}

var pmVar = regexp.MustCompile(`\{\{\s*([^}\s]+)\s*\}\}`)

func parsePostman(doc map[string]any, base string) (*SpecResult, error) {
	res := &SpecResult{Format: "postman", Title: str(mapAt(doc, "info")["name"])}
	vars := map[string]string{}
	for _, raw := range listAt(doc, "variable") {
		m := asMap(raw)
		vars[str(m["key"])] = str(m["value"])
	}
	unresolved := map[string]bool{}
	expand := func(s string) string {
		return pmVar.ReplaceAllStringFunc(s, func(m string) string {
			k := pmVar.FindStringSubmatch(m)[1]
			if v, ok := vars[k]; ok && v != "" {
				return v
			}
			unresolved[k] = true
			return m
		})
	}
	var walk func(items []any)
	walk = func(items []any) {
		for _, raw := range items {
			it := asMap(raw)
			if it == nil || len(res.Endpoints) >= maxSpecEndpoints {
				continue
			}
			if sub := listAt(it, "item"); sub != nil {
				walk(sub)
				continue
			}
			req := asMap(it["request"])
			if req == nil {
				if s, ok := it["request"].(string); ok {
					req = map[string]any{"url": s, "method": "GET"}
				} else {
					continue
				}
			}
			method := strings.ToUpper(nz(str(req["method"]), "GET"))
			var rawURL string
			var params []db.ParamItem
			switch u := req["url"].(type) {
			case string:
				rawURL = u
			case map[string]any:
				rawURL = str(u["raw"])
				for _, q := range listAt(u, "query") {
					qm := asMap(q)
					params = append(params, db.ParamItem{Location: "query", Name: str(qm["key"]), Value: str(qm["value"])})
				}
			}
			rawURL = expand(rawURL)
			if i := strings.IndexByte(rawURL, '?'); i >= 0 {
				if q, err := url.ParseQuery(rawURL[i+1:]); err == nil {
					for k := range q {
						params = append(params, db.ParamItem{Location: "query", Name: k})
					}
				}
				rawURL = rawURL[:i]
			}
			if base != "" {
				// Replace an unresolved leading {{var}} or a relative path with the base URL.
				if strings.HasPrefix(rawURL, "{{") {
					if j := strings.Index(rawURL, "}}"); j > 0 {
						rawURL = base + rawURL[j+2:]
					}
				} else if strings.HasPrefix(rawURL, "/") {
					rawURL = base + rawURL
				}
			}
			if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
				if !strings.Contains(rawURL, "://") && rawURL != "" && !strings.HasPrefix(rawURL, "{{") {
					rawURL = "https://" + rawURL
				} else {
					continue
				}
			}
			for _, h := range listAt(req, "header") {
				hm := asMap(h)
				if n := str(hm["key"]); n != "" && !strings.EqualFold(n, "Authorization") && !strings.EqualFold(n, "Cookie") {
					params = append(params, db.ParamItem{Location: "header", Name: n})
				}
			}
			if body := asMap(req["body"]); body != nil {
				switch str(body["mode"]) {
				case "urlencoded", "formdata":
					for _, f := range listAt(body, str(body["mode"])) {
						params = append(params, db.ParamItem{Location: "body", Name: str(asMap(f)["key"])})
					}
				case "raw":
					var obj map[string]any
					if json.Unmarshal([]byte(expand(str(body["raw"]))), &obj) == nil {
						for k := range obj {
							params = append(params, db.ParamItem{Location: "body", Name: k})
						}
					}
				case "graphql":
					params = append(params, db.ParamItem{Location: "body", Name: "query"})
				}
			}
			sort.SliceStable(params, func(i, j int) bool { return params[i].Location < params[j].Location })
			res.Endpoints = append(res.Endpoints, SpecEndpoint{Method: method, URL: rawURL, Params: dedupParams(params), Summary: str(it["name"])})
		}
	}
	walk(listAt(doc, "item"))
	if len(unresolved) > 0 {
		names := make([]string, 0, len(unresolved))
		for k := range unresolved {
			names = append(names, k)
		}
		sort.Strings(names)
		res.Warnings = append(res.Warnings, "unresolved variables: "+strings.Join(names, ", ")+" (pass a base URL to fill a leading one)")
	}
	if len(res.Endpoints) == 0 {
		return res, errors.New("no requests with a usable URL; pass a base URL")
	}
	return res, nil
}

// ── GraphQL ──────────────────────────────────────────────────────────────────

var sdlTypeRe = regexp.MustCompile(`(?m)^\s*(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b[^{]*\{`)

func looksLikeSDL(s string) bool {
	return !strings.HasPrefix(s, "{") && sdlTypeRe.MatchString(s)
}

var sdlFieldRe = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*[(:]`)

func graphQLResult(format, base string, ops map[string][]string) (*SpecResult, error) {
	res := &SpecResult{Format: format}
	if base == "" {
		return res, errors.New("a GraphQL schema has no URL: pass the GraphQL endpoint as the base URL")
	}
	endpoint := base
	if !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://"), "/") {
		endpoint = base + "/graphql"
	}
	var params []db.ParamItem
	total := 0
	for _, kind := range []string{"query", "mutation", "subscription"} {
		for _, f := range ops[kind] {
			params = append(params, db.ParamItem{Location: "graphql", Name: kind + "." + f})
			total++
		}
	}
	if total == 0 {
		return res, errors.New("no Query or Mutation fields found")
	}
	res.Endpoints = []SpecEndpoint{{Method: "POST", URL: endpoint, Params: params,
		Summary: fmt.Sprintf("GraphQL: %d queries, %d mutations", len(ops["query"]), len(ops["mutation"]))}}
	return res, nil
}

func parseGraphQLSDL(sdl, base string) (*SpecResult, error) {
	ops := map[string][]string{}
	for _, loc := range sdlTypeRe.FindAllStringSubmatchIndex(sdl, -1) {
		kind := strings.ToLower(sdl[loc[2]:loc[3]])
		// Body runs to the matching closing brace.
		depth, end := 1, len(sdl)
		for i := loc[1]; i < len(sdl); i++ {
			if sdl[i] == '{' {
				depth++
			} else if sdl[i] == '}' {
				if depth--; depth == 0 {
					end = i
					break
				}
			}
		}
		body := sdl[loc[1]:end]
		// Drop argument lists so their names are not read as fields.
		body = stripParens(body)
		for _, m := range sdlFieldRe.FindAllStringSubmatch(body, -1) {
			ops[kind] = append(ops[kind], m[1])
		}
	}
	return graphQLResult("graphql", base, ops)
}

func stripParens(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
			b.WriteRune(':')
		case r == ')':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseGraphQLIntrospection(doc map[string]any, base string) (*SpecResult, error) {
	schema := asMap(doc["__schema"])
	if schema == nil {
		schema = mapAt(doc, "data", "__schema")
	}
	roots := map[string]string{}
	for kind, key := range map[string]string{"query": "queryType", "mutation": "mutationType", "subscription": "subscriptionType"} {
		if m := asMap(schema[key]); m != nil {
			roots[str(m["name"])] = kind
		}
	}
	ops := map[string][]string{}
	for _, raw := range listAt(schema, "types") {
		t := asMap(raw)
		kind, ok := roots[str(t["name"])]
		if !ok {
			continue
		}
		for _, f := range listAt(t, "fields") {
			ops[kind] = append(ops[kind], str(asMap(f)["name"]))
		}
	}
	return graphQLResult("graphql-introspection", base, ops)
}

// ── import ───────────────────────────────────────────────────────────────────

// importAPISpec parses a spec and, unless dryRun, stores its endpoints on a task.
func (s *Server) importAPISpec(ctx context.Context, taskID int64, content, source, base string, dryRun bool) (*SpecResult, int, error) {
	if content == "" && source != "" {
		body, err := s.fetchSpec(ctx, source)
		if err != nil {
			return nil, 0, err
		}
		content = body
		if base == "" {
			// Relative servers in the spec resolve against the spec's own origin.
			if res, err := ParseAPISpec(content, ""); err == nil && len(res.Endpoints) > 0 {
				return s.storeSpec(taskID, res, dryRun)
			}
			if u, err := url.Parse(source); err == nil && u.Host != "" {
				base = u.Scheme + "://" + u.Host
			}
		}
	}
	res, err := ParseAPISpec(content, base)
	if err != nil {
		return res, 0, err
	}
	return s.storeSpec(taskID, res, dryRun)
}

func (s *Server) storeSpec(taskID int64, res *SpecResult, dryRun bool) (*SpecResult, int, error) {
	if dryRun {
		return res, 0, nil
	}
	if t, err := s.m.pg.GetTask(taskID); err != nil || t == nil {
		return res, 0, errors.New("task not found")
	}
	st := s.assetStore()
	if st == nil {
		return res, 0, errors.New("database unavailable")
	}
	n := 0
	for _, e := range res.Endpoints {
		params := make([]map[string]any, 0, len(e.Params))
		for _, p := range e.Params {
			m := map[string]any{"location": p.Location, "name": p.Name}
			if p.Type != "" {
				m["type"] = p.Type
			}
			if p.Value != "" {
				m["value"] = p.Value
			}
			params = append(params, m)
		}
		if _, err := st.UpsertEndpoint(db.UpsertEndpointReq{URL: e.URL, Method: e.Method, Params: params, TaskID: taskID}); err != nil {
			res.Warnings = append(res.Warnings, e.Method+" "+e.URL+": "+err.Error())
			continue
		}
		n++
	}
	return res, n, nil
}

// fetchSpec downloads a spec through the recording proxy.
func (s *Server) fetchSpec(ctx context.Context, source string) (string, error) {
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("source must be an http(s) URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json, application/yaml, text/yaml, */*")
	resp, err := s.accessClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("fetching the spec returned HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *Server) apiSpecImportAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return
	}
	var req struct {
		Content string `json:"content"`
		Source  string `json:"source"`
		BaseURL string `json:"base_url"`
		DryRun  bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 25<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad request: "+err.Error())
		return
	}
	res, n, err := s.importAPISpec(r.Context(), id, req.Content, strings.TrimSpace(req.Source), req.BaseURL, req.DryRun)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"result": res, "imported": n})
}

func (s *Server) toolImportAPISpec() actool.CoreTool {
	return wrTool("import_api_spec",
		"Import an API description into a task's endpoint assets: OpenAPI 3, Swagger 2 (JSON or YAML), a Postman v2 collection, or a GraphQL schema (SDL or introspection JSON). "+
			"Give either source (a URL such as https://host/openapi.json, fetched through the recording proxy) or content (the text). "+
			"base_url fills in or overrides the server URL (required for GraphQL). Use dry_run to see what would be imported. "+
			"Afterwards coverage_gaps shows which imported endpoints have not been tested yet.",
		objSchema(map[string]any{
			"task_id":  intParam("Task to add the endpoints to; inside a task it defaults to the current one"),
			"source":   strParam("URL of the spec"),
			"content":  strParam("The spec text"),
			"base_url": strParam("Server URL, e.g. https://api.example.com/v1"),
			"dry_run":  map[string]any{"type": "boolean"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID  json.RawMessage `json:"task_id"`
				Source  string          `json:"source"`
				Content string          `json:"content"`
				BaseURL string          `json:"base_url"`
				DryRun  bool            `json:"dry_run"`
			}
			_ = json.Unmarshal(in, &a)
			tid := parseProfileID(a.TaskID)
			if tid <= 0 {
				tid = toolTaskID(ctx)
			}
			if tid <= 0 && !a.DryRun {
				return actool.Errorf("task_id is required"), nil
			}
			res, n, err := s.importAPISpec(ctx, tid, a.Content, strings.TrimSpace(a.Source), a.BaseURL, a.DryRun)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"format": res.Format, "title": res.Title, "endpoints": len(res.Endpoints), "imported": n, "warnings": res.Warnings}
			sample := res.Endpoints
			if len(sample) > 40 {
				sample = sample[:40]
			}
			lines := make([]string, 0, len(sample))
			for _, e := range sample {
				lines = append(lines, fmt.Sprintf("%s %s (%d params)", e.Method, e.URL, len(e.Params)))
			}
			out["sample"] = lines
			if !a.DryRun {
				s.auditAgent(ctx, "import_api_spec", fmt.Sprintf("task %d", tid), fmt.Sprintf("%s, %d endpoints", res.Format, n))
			}
			return jsonResult(out)
		})
}
