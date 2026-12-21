package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/reverse"
	"github.com/liyander/A.R.C.A.N.E/traffic"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Extra features: shared target memory, secrets in recorded traffic, recorded
// login macros, CI tokens and endpoints, and the persisted chat queue.

func taskIDNum(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}

var extraBindings = map[string][]string{
	"remember_target":   {"worker", "mainagent", "planner"},
	"recall_target":     {"worker", "mainagent", "planner"},
	"traffic_secrets":   {"worker", "mainagent"},
	"run_login_macro":   {"worker", "mainagent"},
	"list_login_macros": {"worker", "mainagent"},
}

func (s *Server) extraTools() []actool.CoreTool {
	tools := s.reverseMoreTools()
	return append(tools, s.toolRememberTarget(), s.toolRecallTarget(), s.toolTrafficSecrets(), s.toolRunLoginMacro(), s.toolListLoginMacros())
}

// seedExtraTools seeds the tools of this batch and, once per database, binds
// them to the Reverse Engineer (its first binding ran before they existed).
func (s *Server) seedExtraTools() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	var names []string
	for _, t := range s.extraTools() {
		agents := extraBindings[t.Name()]
		if agents == nil {
			agents = reverseMoreBindings[t.Name()]
		}
		schema, _ := json.Marshal(t.InputSchema())
		ag, _ := json.Marshal(agents)
		if err := pg.SeedTool(t.Name(), t.Description(), schema, ag); err != nil {
			log.Printf("[extras] seed %s: %v", t.Name(), err)
		}
		names = append(names, t.Name())
	}
	const flag = "reverser_extra_bindings_v1"
	if v, _, _ := pg.GetSetting(flag); v != "true" {
		if a, err := pg.GetAgentByKey(reverserAgentKey); err == nil && a != nil {
			if err := pg.AddAgentToToolBinding(reverserAgentKey, names); err == nil {
				_ = pg.SetSetting(flag, "true")
			}
		}
	}
	go s.resumeConversationQueues()
}

// ── shared target memory ─────────────────────────────────────────────────────

func (s *Server) toolRememberTarget() actool.CoreTool {
	return wrTool("remember_target",
		"Save a durable lesson about a target so every later task on the same host or domain starts with it: e.g. \"WAF blocks <script>; use event handlers\", "+
			"\"/api/v1 is patched, /api/v2 is not\", \"admin panel at /manage needs VPN\", \"dead end: SSRF via ?url= is filtered\". "+
			"Scope is a host or domain (a note on example.com also applies to api.example.com). Save conclusions, not raw output; never save passwords.",
		objSchema(map[string]any{
			"scope": strParam("Host or domain the note applies to"),
			"kind":  map[string]any{"type": "string", "enum": []string{"note", "waf", "tech", "auth", "dead_end", "finding"}},
			"note":  strParam("The lesson, one or two sentences"),
		}, "scope", "note"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Scope, Kind, Note string }
			_ = json.Unmarshal(in, &a)
			if len([]rune(a.Note)) > 1000 {
				return actool.Errorf("note must be at most 1000 characters"), nil
			}
			tid := toolTaskID(ctx)
			by := "ai"
			if tid > 0 {
				by = fmt.Sprintf("ai · task %d", tid)
			}
			m, err := s.m.pg.AddTargetMemory(a.Scope, a.Kind, a.Note, tid, by)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("remembered for %s (#%d)", m.Scope, m.ID)), nil
		})
}

func (s *Server) toolRecallTarget() actool.CoreTool {
	return roTool("recall_target",
		"Read what earlier tasks and the operator learned about a host or domain (WAF behaviour, tech stack, dead ends, working approaches). "+
			"Inside a task the notes for its assets are already in your instructions; use this for other hosts.",
		objSchema(map[string]any{"scope": strParam("Host or domain; several separated by commas")}, "scope"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Scope string }
			_ = json.Unmarshal(in, &a)
			var hosts []string
			for _, h := range strings.Split(a.Scope, ",") {
				if h = strings.TrimSpace(h); h != "" {
					hosts = append(hosts, h)
				}
			}
			if len(hosts) == 0 {
				return actool.Errorf("scope is required"), nil
			}
			rows, err := s.m.pg.RecallTargetMemory(hosts, 50)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("nothing remembered for " + a.Scope), nil
			}
			var b strings.Builder
			for _, m := range rows {
				fmt.Fprintf(&b, "[%s · %s · %s] %s\n", m.Scope, m.Kind, m.CreatedAt.Format("2006-01-02"), m.Note)
			}
			return actool.Text(b.String()), nil
		})
}

func (s *Server) targetMemoryAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	switch r.Method {
	case http.MethodPost:
		var req struct{ Scope, Kind, Note string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, "invalid JSON")
			return
		}
		if len([]rune(req.Note)) > 1000 {
			writeErr(w, 400, "note must be at most 1000 characters")
			return
		}
		m, err := pg.AddTargetMemory(req.Scope, req.Kind, req.Note, 0, "operator")
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, m)
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteTargetMemory(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		var hosts []string
		if sc := strings.TrimSpace(r.URL.Query().Get("scope")); sc != "" {
			hosts = strings.Split(sc, ",")
		}
		rows, err := pg.RecallTargetMemory(hosts, 1000)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"memory": rows})
	}
}

// ── secrets in recorded traffic ──────────────────────────────────────────────

type trafficSecret struct {
	ExchangeID string `json:"exchange_id"`
	URL        string `json:"url"`
	Host       string `json:"host"`
	Where      string `json:"where"` // request | response
	Kind       string `json:"kind"`
	Masked     string `json:"masked"`
	Count      int    `json:"count"`
}

// scanTrafficSecrets looks for credentials and keys in the most recent
// recorded exchanges. Values are returned masked and deduplicated.
func (s *Server) scanTrafficSecrets(host string, limit int) ([]trafficSecret, int, error) {
	t := s.m.traffic
	if t == nil {
		return nil, 0, fmt.Errorf("traffic recording is off")
	}
	if limit <= 0 || limit > 3000 {
		limit = 500
	}
	seen := map[string]*trafficSecret{}
	var order []string
	scanned := 0
	for page := 0; scanned < limit; page++ {
		rows, _, err := t.Page(traffic.PageQuery{Host: host, RespMin: -1, RespMax: -1}, page, 200)
		if err != nil {
			return nil, scanned, err
		}
		if len(rows) == 0 {
			break
		}
		for _, ex := range rows {
			if scanned >= limit {
				break
			}
			scanned++
			req, resp, err := t.Get(ex.ID)
			if err != nil {
				continue
			}
			for _, part := range []struct{ where, text string }{{"request", req}, {"response", resp}} {
				text := part.text
				if len(text) > 512<<10 {
					text = text[:512<<10]
				}
				for _, m := range reverse.FindSecrets(text, 50) {
					key := m.Kind + "\x00" + m.Value
					if e := seen[key]; e != nil {
						e.Count++
						continue
					}
					seen[key] = &trafficSecret{ExchangeID: ex.ID, URL: ex.URL, Host: ex.Host, Where: part.where, Kind: m.Kind, Masked: m.Masked, Count: 1}
					order = append(order, key)
				}
			}
		}
	}
	out := make([]trafficSecret, 0, len(order))
	for _, k := range order {
		out = append(out, *seen[k])
	}
	return out, scanned, nil
}

func (s *Server) toolTrafficSecrets() actool.CoreTool {
	return roTool("traffic_secrets",
		"Scan recently recorded proxy traffic for exposed secrets: API keys, cloud credentials, JWTs, private keys, passwords in requests or responses. "+
			"Returns masked values with the exchange id; open the exchange with the traffic tools to see the full value and context. A key in a response is usually a finding.",
		objSchema(map[string]any{"host": strParam("Only this host (substring); empty = all"), "limit": intParam("Exchanges to scan, newest first (default 500, max 3000)")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host  string
				Limit int
			}
			_ = json.Unmarshal(in, &a)
			rows, n, err := s.scanTrafficSecrets(a.Host, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"scanned": n, "secrets": rows})
		})
}

func (s *Server) trafficSecretsAPI(w http.ResponseWriter, r *http.Request) {
	lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, n, err := s.scanTrafficSecrets(r.URL.Query().Get("host"), lim)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scanned": n, "secrets": rows})
}

// ── login macros ─────────────────────────────────────────────────────────────

// macroStep is one recorded request of a login flow. URL, headers and body may
// use {{username}}, {{password}} and {{name}} for values extracted earlier.
type macroStep struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Extract []macroExtract    `json:"extract,omitempty"`
}

// macroExtract saves a value from the response: from=header (key = header
// name), json (key = dotted path), regex (key = pattern with one group).
type macroExtract struct {
	Name string `json:"name"`
	From string `json:"from"`
	Key  string `json:"key"`
}

type macroResult struct {
	OK       bool              `json:"ok"`
	Steps    []map[string]any  `json:"steps"`
	Cookies  []string          `json:"cookies"`
	Headers  map[string]string `json:"-"` // session material to store
	Captured []string          `json:"captured"`
	Error    string            `json:"error,omitempty"`
}

var macroVar = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)

// runMacro replays the steps through the recording proxy with a fresh cookie
// jar and returns the session (cookies for the macro's hosts plus any
// extracted "token"/"authorization" value as a bearer header).
func (s *Server) runMacro(ctx context.Context, m *db.LoginMacro, vars map[string]string) *macroResult {
	res := &macroResult{Steps: []map[string]any{}, Cookies: []string{}, Captured: []string{}, Headers: map[string]string{}}
	var steps []macroStep
	if err := json.Unmarshal(m.Steps, &steps); err != nil || len(steps) == 0 {
		res.Error = "the macro has no steps"
		return res
	}
	jar, _ := cookiejar.New(nil)
	client := s.accessClient()
	client.Jar = jar
	sub := func(in string) string {
		return macroVar.ReplaceAllStringFunc(in, func(v string) string {
			k := macroVar.FindStringSubmatch(v)[1]
			if val, ok := vars[k]; ok {
				return val
			}
			return v
		})
	}
	hosts := map[string]*url.URL{}
	for i, st := range steps {
		u := sub(st.URL)
		var body io.Reader
		if st.Body != "" {
			body = strings.NewReader(sub(st.Body))
		}
		req, err := http.NewRequestWithContext(ctx, nz(st.Method, "GET"), u, body)
		if err != nil {
			res.Error = fmt.Sprintf("step %d: %v", i+1, err)
			return res
		}
		for k, v := range st.Headers {
			req.Header.Set(k, sub(v))
		}
		hosts[req.URL.Host] = req.URL
		resp, err := client.Do(req)
		if err != nil {
			res.Error = fmt.Sprintf("step %d: %v", i+1, err)
			return res
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		res.Steps = append(res.Steps, map[string]any{"method": req.Method, "url": req.URL.String(), "status": resp.StatusCode})
		if resp.StatusCode >= 400 {
			res.Error = fmt.Sprintf("step %d returned HTTP %d", i+1, resp.StatusCode)
			return res
		}
		for _, ex := range st.Extract {
			val := extractValue(resp, data, ex)
			if val == "" {
				res.Error = fmt.Sprintf("step %d: nothing to extract for %q", i+1, ex.Name)
				return res
			}
			vars[ex.Name] = val
			res.Captured = append(res.Captured, ex.Name+"="+reverse.MaskSecret(val))
			if ln := strings.ToLower(ex.Name); ln == "token" || ln == "access_token" || ln == "authorization" || ln == "bearer" {
				if strings.HasPrefix(strings.ToLower(val), "bearer ") {
					res.Headers["Authorization"] = val
				} else {
					res.Headers["Authorization"] = "Bearer " + val
				}
			}
		}
	}
	var pairs []string
	for _, u := range hosts {
		for _, c := range jar.Cookies(u) {
			pairs = append(pairs, c.Name+"="+c.Value)
			res.Cookies = append(res.Cookies, c.Name)
		}
	}
	sort.Strings(pairs)
	pairs = dedupStrings(pairs)
	res.Cookies = dedupStrings(res.Cookies)
	if len(pairs) > 0 {
		res.Headers["Cookie"] = strings.Join(pairs, "; ")
	}
	res.OK = len(res.Headers) > 0
	if !res.OK {
		res.Error = "the flow finished but produced no cookie or token"
	}
	return res
}

func dedupStrings(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, v := range in {
		if i == 0 || v != in[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func extractValue(resp *http.Response, body []byte, ex macroExtract) string {
	switch ex.From {
	case "header":
		return resp.Header.Get(ex.Key)
	case "json":
		var v any
		if json.Unmarshal(body, &v) != nil {
			return ""
		}
		for _, p := range strings.Split(ex.Key, ".") {
			switch m := v.(type) {
			case map[string]any:
				v = m[p]
			case []any:
				i, err := strconv.Atoi(p)
				if err != nil || i < 0 || i >= len(m) {
					return ""
				}
				v = m[i]
			default:
				return ""
			}
		}
		switch x := v.(type) {
		case string:
			return x
		case nil:
			return ""
		default:
			b, _ := json.Marshal(x)
			return string(b)
		}
	case "regex":
		re, err := regexp.Compile(ex.Key)
		if err != nil {
			return ""
		}
		m := re.FindSubmatch(body)
		if len(m) > 1 {
			return string(m[1])
		}
		if len(m) == 1 {
			return string(m[0])
		}
	}
	return ""
}

// macroFromTraffic builds steps from recorded exchanges, replacing the given
// username and password with placeholders so no credential is stored.
func (s *Server) macroFromTraffic(ids []string, username, password string) ([]macroStep, error) {
	t := s.m.traffic
	if t == nil {
		return nil, fmt.Errorf("traffic recording is off")
	}
	var steps []macroStep
	for _, id := range ids {
		var full, method string
		if err := t.DB().QueryRow(`SELECT url, method FROM exchanges WHERE id=?`, id).Scan(&full, &method); err != nil {
			return nil, fmt.Errorf("exchange %s not found", id)
		}
		raw, _, err := t.Get(id)
		if err != nil {
			return nil, err
		}
		head, body, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
		st := macroStep{Method: method, URL: full, Headers: map[string]string{}, Body: body}
		for i, ln := range strings.Split(head, "\n") {
			if i == 0 {
				continue
			}
			k, v, ok := strings.Cut(ln, ":")
			if !ok {
				continue
			}
			k = http.CanonicalHeaderKey(strings.TrimSpace(k))
			switch k {
			case "Cookie", "Content-Length", "Host", "Connection", "Accept-Encoding", "Proxy-Connection":
				continue // the jar and the client set these
			}
			st.Headers[k] = strings.TrimSpace(v)
		}
		for _, p := range []struct{ val, ph string }{{password, "{{password}}"}, {username, "{{username}}"}} {
			if p.val == "" {
				continue
			}
			st.Body = strings.ReplaceAll(st.Body, p.val, p.ph)
			st.Body = strings.ReplaceAll(st.Body, url.QueryEscape(p.val), p.ph)
			st.URL = strings.ReplaceAll(st.URL, url.QueryEscape(p.val), p.ph)
		}
		steps = append(steps, st)
	}
	return steps, nil
}

func (s *Server) loginMacrosAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	switch r.Method {
	case http.MethodGet:
		list, err := pg.ListLoginMacros()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"macros": list})
	case http.MethodPost, http.MethodPut:
		var req struct {
			ID         int64           `json:"id"`
			Name       string          `json:"name"`
			Scope      string          `json:"scope"`
			Notes      string          `json:"notes"`
			Steps      json.RawMessage `json:"steps"`
			TrafficIDs []string        `json:"traffic_ids"`
			Username   string          `json:"username"`
			Password   string          `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, "invalid JSON")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeErr(w, 400, "name is required")
			return
		}
		steps := req.Steps
		if len(req.TrafficIDs) > 0 {
			st, err := s.macroFromTraffic(req.TrafficIDs, req.Username, req.Password)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			steps, _ = json.Marshal(st)
		}
		var check []macroStep
		if err := json.Unmarshal(steps, &check); err != nil || len(check) == 0 {
			writeErr(w, 400, "steps must be a non-empty list of requests")
			return
		}
		m, err := pg.SaveLoginMacro(db.LoginMacro{ID: req.ID, Name: req.Name, Scope: req.Scope, Notes: req.Notes, Steps: steps})
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, m)
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteLoginMacro(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

// loginMacroRunAPI tests a macro with credentials typed by the operator (not stored).
func (s *Server) loginMacroRunAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	var req struct{ Username, Password string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	m, err := s.m.pg.GetLoginMacro(id, "")
	if err != nil || m == nil {
		writeErr(w, 404, "macro not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res := s.runMacro(ctx, m, map[string]string{"username": req.Username, "password": req.Password})
	_ = s.m.pg.SetLoginMacroStatus(m.ID, map[bool]string{true: "ok", false: "failed: " + res.Error}[res.OK])
	writeJSON(w, 200, res)
}

func (s *Server) toolListLoginMacros() actool.CoreTool {
	return roTool("list_login_macros", "List the login macros the operator recorded (name, scope, notes). Replay one with run_login_macro to get a fresh session.",
		objSchema(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			list, err := s.m.pg.ListLoginMacros()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(list))
			for _, m := range list {
				var st []macroStep
				_ = json.Unmarshal(m.Steps, &st)
				out = append(out, map[string]any{"name": m.Name, "scope": m.Scope, "notes": m.Notes, "steps": len(st), "last_status": m.LastStatus})
			}
			return jsonResult(map[string]any{"macros": out})
		})
}

func (s *Server) toolRunLoginMacro() actool.CoreTool {
	return wrTool("run_login_macro",
		"Log in by replaying a recorded login macro (through the recording proxy). Pass account = a label from list_test_accounts: its username and password fill the macro, "+
			"and the resulting session (cookies, bearer token) is saved to that account for compare_access and other workers. Use it when a session expired instead of logging in by hand.",
		objSchema(map[string]any{"name": strParam("Macro name from list_login_macros"), "account": strParam("Test account label (inside a task)")}, "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, Account string }
			_ = json.Unmarshal(in, &a)
			m, err := s.m.pg.GetLoginMacro(0, a.Name)
			if err != nil || m == nil {
				return actool.Errorf(fmt.Sprintf("no login macro named %q", a.Name)), nil
			}
			vars := map[string]string{}
			var acc *db.TaskAccount
			if a.Account != "" {
				tid := toolTaskID(ctx)
				if tid <= 0 {
					return actool.Errorf("account only works inside a task"), nil
				}
				acc, err = s.accountByLabel(ctx, tid, a.Account)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				vars["username"], vars["password"] = acc.Username, acc.Password
			}
			cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			res := s.runMacro(cctx, m, vars)
			_ = s.m.pg.SetLoginMacroStatus(m.ID, map[bool]string{true: "ok", false: "failed: " + res.Error}[res.OK])
			if !res.OK {
				return jsonResult(res)
			}
			out := map[string]any{"ok": true, "steps": res.Steps, "cookies": res.Cookies, "captured": res.Captured}
			if acc != nil {
				if acc.Headers == nil {
					acc.Headers = map[string]string{}
				}
				for k, v := range res.Headers {
					acc.Headers[k] = v
				}
				acc.Password = "" // keep the stored password
				if err := s.m.pg.SaveTaskAccount(ctx, acc); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out["saved_to_account"] = acc.Label
			} else {
				out["session_headers"] = res.Headers
			}
			return jsonResult(out)
		})
}

// ── CI ───────────────────────────────────────────────────────────────────────

func (s *Server) ciTokensAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	switch r.Method {
	case http.MethodPost:
		var req struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 80 {
			writeErr(w, 400, "name is required (max 80 characters)")
			return
		}
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		tok := "arc_ci_" + hex.EncodeToString(b)
		t, err := pg.CreateCIToken(name, tok)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"token": tok, "info": t})
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteCIToken(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		list, err := pg.ListCITokens()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"tokens": list})
	}
}

// ciAuth checks the CI token (Authorization: Bearer … or X-Arcane-Token).
// /api/ci/* skips the session check in requireAuth and comes here instead.
func (s *Server) ciAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimSpace(r.Header.Get("X-Arcane-Token"))
		if tok == "" {
			if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
				tok = strings.TrimSpace(v[7:])
			}
		}
		if s.m.pg == nil || !s.m.pg.CheckCIToken(tok) {
			writeErr(w, 401, "invalid or missing CI token")
			return
		}
		h(w, r)
	}
}

func (s *Server) ciLaunchAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad campaign id")
		return
	}
	var body struct {
		BaselineRunID *int64 `json:"baseline_run_id"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, 400, "invalid JSON")
			return
		}
	}
	res, he := s.launchCampaign(r.Context(), id, body.BaselineRunID)
	if he != nil {
		writeErr(w, he.code, he.msg)
		return
	}
	writeJSON(w, 201, res)
}

var sevOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// ciRunAPI reports a run's state and verdict. The verdict is "fail" when a
// stage reproduced a gap (failed) or an open finding is at or above fail_on.
func (s *Server) ciRunAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad run id")
		return
	}
	failOn := strings.ToLower(nz(r.URL.Query().Get("fail_on"), "high"))
	threshold, ok := sevOrder[failOn]
	if !ok && failOn != "none" {
		writeErr(w, 400, "fail_on must be critical, high, medium, low, info or none")
		return
	}
	ctx := r.Context()
	var taskID int64
	var status string
	err := s.m.pg.QueryRowContext(ctx, `SELECT cr.task_id, t.status FROM redteam_campaign_runs cr JOIN tasks t ON t.id=cr.task_id WHERE cr.id=$1`, id).Scan(&taskID, &status)
	if err != nil {
		writeErr(w, 404, "run not found")
		return
	}
	stages := map[string]int{}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT status, count(*) FROM redteam_run_results WHERE run_id=$1 GROUP BY status`, id)
	if err == nil {
		for rows.Next() {
			var st string
			var n int
			if rows.Scan(&st, &n) == nil {
				stages[st] = n
			}
		}
		rows.Close()
	}
	findings := map[string]int{}
	blocking := 0
	rows, err = s.m.pg.QueryContext(ctx, `SELECT lower(severity), count(*) FROM findings WHERE task_id=$1 AND status NOT IN ('false_positive','ignored','resolved','fixed') GROUP BY 1`, taskID)
	if err == nil {
		for rows.Next() {
			var sev string
			var n int
			if rows.Scan(&sev, &n) == nil {
				findings[sev] = n
				if failOn != "none" && sevOrder[sev] >= threshold {
					blocking += n
				}
			}
		}
		rows.Close()
	}
	finished := status == "done" || status == "failed" || status == "timeout"
	verdict := "pending"
	switch {
	case stages["failed"] > 0 || blocking > 0:
		verdict = "fail" // a reproduced gap is final even while the run continues
	case finished:
		verdict = "pass"
	}
	writeJSON(w, 200, map[string]any{
		"run_id": id, "task_id": taskID, "task_status": status, "finished": finished,
		"verdict": verdict, "fail_on": failOn, "stages": stages, "open_findings": findings, "blocking_findings": blocking,
	})
}

// ── persisted chat queue ─────────────────────────────────────────────────────

// persistQueueLocked writes a conversation's queue to the database so it
// survives a restart. Caller holds chatMu.
func (s *Server) persistQueueLocked(convID int64) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	q := s.convQueue[convID]
	items := make([]db.QueuedConvMessage, 0, len(q))
	for _, it := range q {
		atts, _ := json.Marshal(it.Attachments)
		items = append(items, db.QueuedConvMessage{ID: it.ID, ConversationID: convID, Text: it.Text, Agent: it.Agent, Attachments: atts, CreatedAt: it.Created})
	}
	if err := s.m.pg.ReplaceConversationQueue(convID, items); err != nil {
		log.Printf("[conv %d] persist queue: %v", convID, err)
	}
}

// dropQueueLocked clears a conversation's queue. Caller holds chatMu.
func (s *Server) dropQueueLocked(convID int64) {
	delete(s.convQueue, convID)
	s.persistQueueLocked(convID)
}

// resumeConversationQueues reloads queues saved before a restart and starts
// the first message of each idle conversation.
func (s *Server) resumeConversationQueues() {
	rows, err := s.m.pg.ListConversationQueues()
	if err != nil || len(rows) == 0 {
		return
	}
	var start []int64
	s.chatMu.Lock()
	for _, r := range rows {
		var atts []chatAttachment
		_ = json.Unmarshal(r.Attachments, &atts)
		if _, seen := s.convQueue[r.ConversationID]; !seen {
			start = append(start, r.ConversationID)
		}
		s.convQueue[r.ConversationID] = append(s.convQueue[r.ConversationID], &queuedMessage{ID: r.ID, Text: r.Text, Agent: r.Agent, Attachments: atts, Created: r.CreatedAt})
		if r.ID > s.convQSeq {
			s.convQSeq = r.ID
		}
	}
	type job struct {
		id   int64
		item *queuedMessage
	}
	var jobs []job
	for _, cid := range start {
		key := s.convBusyKey(cid)
		if s.chatBusy[key] {
			continue
		}
		if it := s.dequeueLocked(cid); it != nil {
			s.chatBusy[key] = true
			jobs = append(jobs, job{cid, it})
		}
	}
	s.chatMu.Unlock()
	for _, j := range jobs {
		log.Printf("[conv %d] resuming queued message after restart", j.id)
		s.startQueued(j.id, j.item)
	}
}
