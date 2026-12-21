package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/notify"
	"github.com/liyander/A.R.C.A.N.E/reverse"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Reverse engineering, second layer: cross-references, binary diff, dependency
// CVEs (opt-in OSV lookup), attack surface, annotations shared between the
// operator and the AI. Decompilation lives in reverse_decompile.go.

const settingOSVEnabled = "reverse_osv_enabled"

var reverseMoreBindings = map[string][]string{
	"re_xrefs":        {"worker", "mainagent"},
	"re_diff":         {"worker", "mainagent"},
	"re_dependencies": {"worker", "mainagent"},
	"re_surface":      {"worker", "mainagent"},
	"re_annotate":     {"worker", "mainagent"},
	"re_annotations":  {"worker", "mainagent"},
	"re_decompile":    {"worker", "mainagent"},
}

func (s *Server) reverseMoreTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolREXrefs(), s.toolREDiff(), s.toolREDependencies(), s.toolRESurface(), s.toolREAnnotate(), s.toolREAnnotations(), s.toolREDecompile()}
}

// ── lazily built per-file data ───────────────────────────────────────────────

func (e *reCacheEntry) xrefIndex() (*reverse.XrefIndex, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.xrefs == nil {
		x, err := reverse.BuildXrefs(e.data)
		if err != nil {
			return nil, err
		}
		e.xrefs = x
	}
	return e.xrefs, nil
}

func (e *reCacheEntry) functions() []reverse.Function {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.funcs == nil {
		fs, _, _ := reverse.Functions(e.data, "", 0)
		if fs == nil {
			fs = []reverse.Function{}
		}
		e.funcs = fs
	}
	return e.funcs
}

// ── annotations ──────────────────────────────────────────────────────────────

// reNotes is a file's annotations indexed for display.
type reNotes struct {
	list     []db.REAnnotation
	comments map[uint64]string
	renames  map[uint64]string // function address -> new name
	byOrig   map[string]string // original function name -> new name
	byAlias  map[string]uint64 // lowercase new name -> address
}

func (s *Server) reNotesFor(e *reCacheEntry) *reNotes {
	n := &reNotes{comments: map[uint64]string{}, renames: map[uint64]string{}, byOrig: map[string]string{}, byAlias: map[string]uint64{}}
	if s.m.pg == nil {
		return n
	}
	list, err := s.m.pg.ListREAnnotations(e.report.SHA256)
	if err != nil {
		return n
	}
	n.list = list
	for _, a := range list {
		switch a.Kind {
		case "comment":
			n.comments[a.Addr] = a.Text
		case "rename":
			n.renames[a.Addr] = a.Text
			n.byAlias[strings.ToLower(a.Text)] = a.Addr
		}
	}
	if len(n.renames) > 0 {
		for _, f := range e.functions() {
			if nn, ok := n.renames[f.Addr]; ok {
				n.byOrig[f.Name] = nn
			}
		}
	}
	return n
}

// resolve maps a renamed function back to its address, so "check_license"
// works wherever a target is accepted once the operator or AI named it so.
func (n *reNotes) resolve(target string) string {
	if a, ok := n.byAlias[strings.ToLower(strings.TrimSpace(target))]; ok {
		return fmt.Sprintf("0x%x", a)
	}
	return target
}

func (n *reNotes) name(orig string) string {
	if nn, ok := n.byOrig[orig]; ok {
		return nn + " (" + orig + ")"
	}
	return orig
}

// apply adds comments and renamed names to a disassembly.
func (n *reNotes) apply(d *reverse.Disassembly) {
	for i := range d.Instructions {
		in := &d.Instructions[i]
		if c, ok := n.comments[in.Addr]; ok {
			in.Comment = c
		}
		if in.Target != "" {
			if nn, ok := n.byOrig[in.Target]; ok {
				in.Text = strings.ReplaceAll(in.Text, in.Target, nn)
				in.Target = nn
			}
		}
	}
	if d.Function != "" {
		d.Function = n.name(d.Function)
	}
	for i, c := range d.Calls {
		if nn, ok := n.byOrig[c]; ok {
			d.Calls[i] = nn
		}
	}
}

// reDisasm disassembles with annotations applied and aliases resolved.
func (s *Server) reDisasm(e *reCacheEntry, target string, count int) (*reverse.Disassembly, error) {
	n := s.reNotesFor(e)
	d, err := reverse.Disassemble(e.data, n.resolve(target), count)
	if err != nil {
		return nil, err
	}
	n.apply(d)
	return d, nil
}

// reAddr resolves a function name, alias or 0x address to an address.
func (s *Server) reAddr(e *reCacheEntry, target string) (uint64, error) {
	t := strings.TrimSpace(s.reNotesFor(e).resolve(target))
	if strings.HasPrefix(strings.ToLower(t), "0x") {
		v, err := strconv.ParseUint(t[2:], 16, 64)
		if err != nil {
			return 0, fmt.Errorf("bad address %q", target)
		}
		return v, nil
	}
	for _, f := range e.functions() {
		if f.Name == t {
			return f.Addr, nil
		}
	}
	return 0, fmt.Errorf("no function named %q; pass a 0x address", target)
}

// ── dependencies and OSV ─────────────────────────────────────────────────────

var (
	osvCacheMu sync.Mutex
	osvCache   = map[string][]reverse.DepVulns{} // sha256 -> results
)

func (s *Server) osvEnabled() bool {
	if s.m.pg == nil {
		return false
	}
	v, _, _ := s.m.pg.GetSetting(settingOSVEnabled)
	return v == "true"
}

// reDependencies lists a file's dependencies and, when asked and allowed,
// their known vulnerabilities from OSV.
func (s *Server) reDependencies(ctx context.Context, e *reCacheEntry, check bool) (map[string]any, error) {
	deps := reverse.Dependencies(e.data)
	if deps == nil {
		deps = []reverse.Dependency{}
	}
	out := map[string]any{"dependencies": deps, "osv_enabled": s.osvEnabled()}
	if !check {
		return out, nil
	}
	if !s.osvEnabled() {
		out["note"] = "The vulnerability lookup is off. It sends package names and versions (never the file) to osv.dev; turn it on in the Dependencies tab of the Reverse engineering page."
		return out, nil
	}
	sha := e.report.SHA256
	osvCacheMu.Lock()
	cached, ok := osvCache[sha]
	osvCacheMu.Unlock()
	if !ok {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		res, err := reverse.CheckOSV(cctx, &http.Client{Timeout: 30 * time.Second}, deps, 120)
		if err != nil {
			return nil, fmt.Errorf("OSV lookup failed: %v", err)
		}
		cached = res
		osvCacheMu.Lock()
		osvCache[sha] = res
		osvCacheMu.Unlock()
	}
	out["vulnerable"] = cached
	n := 0
	for _, d := range cached {
		n += len(d.Vulns)
	}
	out["vuln_count"] = n
	return out, nil
}

// ── agent tools ──────────────────────────────────────────────────────────────

func intParam(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func (s *Server) reToolEntry(ctx context.Context, p string, wantStrings bool) (*reCacheEntry, actool.Result, bool) {
	abs, err := s.reResolve(ctx, p)
	if err != nil {
		return nil, actool.Errorf(err.Error()), false
	}
	e, err := reLoad(abs, wantStrings)
	if err != nil {
		return nil, actool.Errorf(err.Error()), false
	}
	return e, actool.Result{}, true
}

func (s *Server) toolREXrefs() actool.CoreTool {
	return roTool("re_xrefs",
		"Cross-references (ELF, PE, Mach-O; x86-64 and ARM64): who calls a function, jumps to it, or loads its address, and which functions use a string. "+
			"Target: a function name (or a name you gave it with re_annotate), an address 0x…, or str:0x<file offset>:<length> for a string from re_strings (offset and length as listed there). "+
			"Use it to walk back from an interesting string (URL, key, error message) to the code that uses it, and from a sensitive function to its callers.",
		objSchema(map[string]any{"path": pathParam(), "target": strParam("Function name, 0x address, or str:0x<offset>:<length>"), "limit": intParam("Max references to list (default 100)")}, "path", "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path, Target string
				Limit        int
			}
			_ = json.Unmarshal(in, &a)
			e, res, ok := s.reToolEntry(ctx, a.Path, false)
			if !ok {
				return res, nil
			}
			x, err := e.xrefIndex()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			n := s.reNotesFor(e)
			r, err := x.To(n.resolve(a.Target), max(a.Limit, 0))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%s @ 0x%x: %d references from %d functions\n", a.Target, r.Address, r.Total, len(r.Callers))
			if len(r.Pointers) > 0 {
				fmt.Fprintf(&b, "(reached through %d pointer slot(s) in data)\n", len(r.Pointers))
			}
			for _, ref := range r.Refs {
				fmt.Fprintf(&b, "0x%x  %-5s in %s\n", ref.From, ref.Kind, n.name(nz(ref.Function, "?")))
			}
			if len(r.Callers) > 0 {
				names := make([]string, len(r.Callers))
				for i, c := range r.Callers {
					names[i] = n.name(c)
				}
				b.WriteString("\ncallers: " + strings.Join(names, ", ") + "\n")
			}
			return actool.Text(b.String()), nil
		})
}

func (s *Server) toolREDiff() actool.CoreTool {
	return roTool("re_diff",
		"Compare two builds of the same native program (ELF, PE, Mach-O) function by function: functions added, removed and changed (with a similarity score). "+
			"Use it on two versions of an app to find what a patch touched: changed functions are where a fixed bug was, or where a new check was added.",
		objSchema(map[string]any{"path": strParam("The older build (baseline); same path rules as the other re_* tools"), "other": strParam("The newer build: added functions are new in this one"), "limit": intParam("Max changes to list (default 200)")}, "path", "other"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path, Other string
				Limit       int
			}
			_ = json.Unmarshal(in, &a)
			ea, res, ok := s.reToolEntry(ctx, a.Path, false)
			if !ok {
				return res, nil
			}
			eb, res, ok := s.reToolEntry(ctx, a.Other, false)
			if !ok {
				return res, nil
			}
			d, err := reverse.DiffBinaries(ea.data, eb.data, max(a.Limit, 0))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d functions vs %d: %d same, %d changed, %d added, %d removed\n", d.FuncsA, d.FuncsB, d.Same, d.Changed, d.Added, d.Removed)
			if d.Note != "" {
				b.WriteString(d.Note + "\n")
			}
			for _, c := range d.Changes {
				switch c.Status {
				case "changed":
					fmt.Fprintf(&b, "~ %s  similarity %.2f  size %d -> %d\n", c.Name, c.Similarity, c.SizeA, c.SizeB)
				case "added":
					fmt.Fprintf(&b, "+ %s  @0x%x size %d\n", c.Name, c.AddrB, c.SizeB)
				default:
					fmt.Fprintf(&b, "- %s  @0x%x size %d\n", c.Name, c.AddrA, c.SizeA)
				}
			}
			if d.Truncated {
				b.WriteString("… more changes not listed\n")
			}
			return actool.Text(b.String()), nil
		})
}

func (s *Server) toolREDependencies() actool.CoreTool {
	return roTool("re_dependencies",
		"List the third-party libraries and versions inside a file: Go modules and Go version from a Go binary, Maven/AndroidX libraries from an APK, JAR or AAR. "+
			"With check_vulns=true it also returns known CVEs per library from OSV.dev, but only if the operator enabled the lookup (it sends package names and versions, never the file).",
		objSchema(map[string]any{"path": pathParam(), "check_vulns": map[string]any{"type": "boolean", "description": "Look up known vulnerabilities (needs the operator's opt-in)"}}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path       string
				CheckVulns bool `json:"check_vulns"`
			}
			_ = json.Unmarshal(in, &a)
			e, res, ok := s.reToolEntry(ctx, a.Path, false)
			if !ok {
				return res, nil
			}
			out, err := s.reDependencies(ctx, e, a.CheckVulns)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (s *Server) toolRESurface() actool.CoreTool {
	return roTool("re_surface",
		"Extract a file's attack surface: backend URLs and hosts, API paths, deep links and exported Android components. "+
			"Use it on an APK or binary to find the servers and endpoints it talks to before testing them (add them to the task's scope or assets as needed).",
		objSchema(map[string]any{"path": pathParam()}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Path string }
			_ = json.Unmarshal(in, &a)
			e, res, ok := s.reToolEntry(ctx, a.Path, true)
			if !ok {
				return res, nil
			}
			return jsonResult(reverse.ExtractSurface(e.report, e.strings, 300))
		})
}

func (s *Server) toolREAnnotate() actool.CoreTool {
	return wrTool("re_annotate",
		"Record what you learned about a location so the operator (and later runs) see it: kind=rename gives the function at that address a meaningful name "+
			"(usable afterwards as a target everywhere), kind=comment adds a comment on that instruction, kind=bookmark marks it as worth a look. Empty text removes it.",
		objSchema(map[string]any{"path": pathParam(), "address": strParam("0x address, function name, or an earlier given name"),
			"kind": map[string]any{"type": "string", "enum": []string{"rename", "comment", "bookmark"}}, "text": strParam("New name, comment or bookmark label")}, "path", "address", "kind", "text"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Path, Address, Kind, Text string }
			_ = json.Unmarshal(in, &a)
			if s.m.pg == nil {
				return actool.Errorf("no database"), nil
			}
			e, res, ok := s.reToolEntry(ctx, a.Path, false)
			if !ok {
				return res, nil
			}
			addr, err := s.reAddr(e, a.Address)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			who := "ai"
			if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
				who = fmt.Sprintf("ai · task %d", ri.TaskID)
			}
			if err := s.m.pg.SetREAnnotation(e.report.SHA256, addr, a.Kind, a.Text, who); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("saved %s at 0x%x", a.Kind, addr)), nil
		})
}

func (s *Server) toolREAnnotations() actool.CoreTool {
	return roTool("re_annotations",
		"List the renames, comments and bookmarks recorded on a file by the operator and earlier AI runs. Read these first when you resume work on a file.",
		objSchema(map[string]any{"path": pathParam()}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Path string }
			_ = json.Unmarshal(in, &a)
			e, res, ok := s.reToolEntry(ctx, a.Path, false)
			if !ok {
				return res, nil
			}
			n := s.reNotesFor(e)
			if len(n.list) == 0 {
				return actool.Text("no annotations on this file yet"), nil
			}
			orig := map[uint64]string{}
			for _, f := range e.functions() {
				orig[f.Addr] = f.Name
			}
			var b strings.Builder
			for _, x := range n.list {
				fmt.Fprintf(&b, "0x%x  %-8s %s", x.Addr, x.Kind, x.Text)
				if x.Kind == "rename" && orig[x.Addr] != "" {
					b.WriteString("  (was " + orig[x.Addr] + ")")
				}
				fmt.Fprintf(&b, "  — %s\n", x.Author)
			}
			return actool.Text(b.String()), nil
		})
}

// ── HTTP API ─────────────────────────────────────────────────────────────────

func (s *Server) reverseXrefsAPI(w http.ResponseWriter, r *http.Request) {
	e, ok := s.reEntry(w, r, false)
	if !ok {
		return
	}
	x, err := e.xrefIndex()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	n := s.reNotesFor(e)
	lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	res, err := x.To(n.resolve(r.URL.Query().Get("target")), lim)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for i := range res.Refs {
		res.Refs[i].Function = n.name(res.Refs[i].Function)
	}
	for i := range res.Callers {
		res.Callers[i] = n.name(res.Callers[i])
	}
	writeJSON(w, 200, res)
}

func (s *Server) reverseDiffAPI(w http.ResponseWriter, r *http.Request) {
	ea, ok := s.reEntry(w, r, false)
	if !ok {
		return
	}
	abs, ok := s.wsResolve(r.URL.Query().Get("other"))
	if !ok {
		writeErr(w, 400, "invalid other path")
		return
	}
	eb, err := reLoad(abs, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	d, err := reverse.DiffBinaries(ea.data, eb.data, 1000)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) reverseDepsAPI(w http.ResponseWriter, r *http.Request) {
	e, ok := s.reEntry(w, r, false)
	if !ok {
		return
	}
	out, err := s.reDependencies(r.Context(), e, r.URL.Query().Get("check") == "1")
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) reverseSurfaceAPI(w http.ResponseWriter, r *http.Request) {
	e, ok := s.reEntry(w, r, true)
	if !ok {
		return
	}
	writeJSON(w, 200, reverse.ExtractSurface(e.report, e.strings, 500))
}

// reverseSurfacePushAPI sends a file's surface to a task: as an operator hint
// (mode=hint) and/or as endpoint assets linked to the task (mode=assets).
func (s *Server) reverseSurfacePushAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path   string   `json:"path"`
		TaskID string   `json:"task_id"`
		Modes  []string `json:"modes"`
		URLs   []string `json:"urls"` // optional subset; default all
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	t, ok := s.m.Task(req.TaskID)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	e, err := reLoad(abs, true)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sf := reverse.ExtractSurface(e.report, e.strings, 500)
	urls := sf.URLs
	if len(req.URLs) > 0 {
		urls = req.URLs
	}
	out := map[string]any{}
	for _, m := range req.Modes {
		switch m {
		case "hint":
			var b strings.Builder
			fmt.Fprintf(&b, "Attack surface extracted from %s (reverse engineering):\n", e.report.Name)
			if len(sf.Hosts) > 0 {
				b.WriteString("Hosts: " + strings.Join(head(sf.Hosts, 25), ", ") + "\n")
			}
			if len(sf.APIPaths) > 0 {
				b.WriteString("API paths: " + strings.Join(head(sf.APIPaths, 40), ", ") + "\n")
			}
			if len(sf.DeepLinks) > 0 {
				b.WriteString("Deep links: " + strings.Join(head(sf.DeepLinks, 15), ", ") + "\n")
			}
			if len(sf.Exported) > 0 {
				b.WriteString("Exported components: " + strings.Join(head(sf.Exported, 15), ", ") + "\n")
			}
			b.WriteString("Test only what is in scope.")
			text := b.String()
			if len([]rune(text)) > 2000 {
				text = string([]rune(text)[:1990]) + "…"
			}
			h, err := t.Store.AddHint(text)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			s.engine.emitActivity(t, db.Activity{Worker: "operator", Kind: "operator_hint", Summary: "Operator hint: " + notify.OneLine(text, 200)})
			t.Notify()
			out["hint_id"] = h.ID
		case "assets":
			as := s.assetStore()
			if as == nil {
				writeErr(w, 500, "no asset store")
				return
			}
			added := 0
			var errs []string
			for _, u := range head(urls, 300) {
				if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
					continue
				}
				if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: u, Method: "GET", TaskID: taskIDNum(t.ID)}); err != nil {
					if len(errs) < 5 {
						errs = append(errs, u+": "+err.Error())
					}
					continue
				}
				added++
			}
			out["assets_added"] = added
			if len(errs) > 0 {
				out["errors"] = errs
			}
		}
	}
	writeJSON(w, 200, out)
}

func head(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

func (s *Server) reverseAnnotationsAPI(w http.ResponseWriter, r *http.Request) {
	e, ok := s.reEntry(w, r, false)
	if !ok {
		return
	}
	n := s.reNotesFor(e)
	orig := map[uint64]string{}
	if len(n.list) > 0 {
		for _, f := range e.functions() {
			orig[f.Addr] = f.Name
		}
	}
	type row struct {
		db.REAnnotation
		Function string `json:"function,omitempty"`
	}
	rows := make([]row, 0, len(n.list))
	for _, a := range n.list {
		rows = append(rows, row{a, orig[a.Addr]})
	}
	writeJSON(w, 200, map[string]any{"annotations": rows, "sha256": e.report.SHA256})
}

func (s *Server) reverseAnnotateAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Address string `json:"address"`
		Kind    string `json:"kind"`
		Text    string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if len([]rune(req.Text)) > 500 {
		writeErr(w, 400, "text must be at most 500 characters")
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	e, err := reLoad(abs, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	addr, err := s.reAddr(e, req.Address)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.pg.SetREAnnotation(e.report.SHA256, addr, req.Kind, req.Text, "operator"); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "addr": addr})
}

// reverseSettingsAPI reads and writes the reverse-engineering settings.
func (s *Server) reverseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if r.Method == http.MethodPut {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, "invalid JSON")
			return
		}
		if v, ok := req["osv_enabled"].(bool); ok {
			_ = pg.SetSetting(settingOSVEnabled, strconv.FormatBool(v))
		}
		for _, k := range []string{"jadx_path", "ghidra_path"} {
			if v, ok := req[k].(string); ok {
				_ = pg.SetSetting("reverse_"+k, strings.TrimSpace(v))
			}
		}
	}
	get := func(k string) string { v, _, _ := pg.GetSetting(k); return v }
	writeJSON(w, 200, map[string]any{
		"osv_enabled": get(settingOSVEnabled) == "true",
		"jadx_path":   get("reverse_jadx_path"),
		"ghidra_path": get("reverse_ghidra_path"),
		"tools":       s.decompilers(),
	})
}

// reverseRenames returns the renames to show next to function names.
func (s *Server) reverseRenames(e *reCacheEntry) map[string]string {
	n := s.reNotesFor(e)
	out := make(map[string]string, len(n.renames))
	for a, v := range n.renames {
		out[fmt.Sprintf("%d", a)] = v
	}
	return out
}
