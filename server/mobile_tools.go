package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// The tools agents test a mobile app with. Results are short plain text, and
// every error says what to do next, so small models can follow them. A tool
// acts only on the app under test: inside a task that is the task's app.

const (
	mobileCopilotKey = "mobilepilot"
	mobMaxOutput     = 14000
)

var mobToolBindings = map[string][]string{
	"mobile_app":      {"worker", "mainagent", "auto", mobileCopilotKey},
	"mobile_static":   {"worker", "planner", "mainagent", "auto", mobileCopilotKey},
	"mobile_screen":   {"worker", "mainagent", mobileCopilotKey},
	"mobile_ipc":      {"worker", "mainagent", mobileCopilotKey},
	"mobile_storage":  {"worker", "mainagent", mobileCopilotKey},
	"mobile_logs":     {"worker", "mainagent", mobileCopilotKey},
	"mobile_hook":     {"worker", "mainagent", mobileCopilotKey},
	"mobile_snapshot": {"worker", "mainagent", mobileCopilotKey},
	"mobile_login":    {"worker", "mainagent", mobileCopilotKey},
	"mobile_check":    {"worker", "planner", "mainagent", mobileCopilotKey},
	"mobile_attack":   {"worker", "mainagent", mobileCopilotKey},
	"mobile_webview":  {"worker", "mainagent", mobileCopilotKey},
	"mobile_api":      {"worker", "mainagent", mobileCopilotKey},
}

func init() {
	for k, v := range mobToolBindings {
		automationBindings[k] = v
	}
	// Looking at the same screen or log again is normal here; mobile_screen has
	// its own check for actions that change nothing.
	loopExempt["mobile_screen"] = true
	loopExempt["mobile_logs"] = true
}

// mobileTools are the host tools of the mobile testing module.
func (s *Server) mobileTools() []actool.CoreTool {
	h := s.mob()
	return []actool.CoreTool{
		h.toolApp(), h.toolStatic(), h.toolScreen(), h.toolIPC(), h.toolStorage(), h.toolLogs(), h.toolHook(),
		h.toolSnapshot(), h.toolLogin(), h.toolCheck(), h.toolAttack(), h.toolWebView(), h.toolAPI(),
	}
}

type mobFn func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error)

// tool wraps a mobile tool: it finds the app, hides known passwords, and turns
// the normal reasons to wait into advice instead of failures.
func (h *mobHub) tool(readOnly bool, name, desc string, props map[string]any, required []string, run mobFn) actool.CoreTool {
	props["app_id"] = intParam("Only outside a task: which uploaded app (see mobile_app action list)")
	fn := func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			AppID json.RawMessage `json:"app_id"`
		}
		_ = json.Unmarshal(in, &a)
		c, err := h.caller(ctx, parseProfileID(a.AppID))
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out, err := run(ctx, c, in)
		if err != nil {
			var busy *mobBusyError
			switch {
			case errors.As(err, &busy):
				return actool.Text(mobRedact(err.Error(), c.secrets)), nil
			case errors.Is(err, mobile.ErrOperatorControl):
				return actool.Text("The operator is using the device right now. This is not an error: do work that needs no screen (mobile_static, mobile_storage, mobile_logs) and try again later."), nil
			case ctx.Err() != nil:
				return actool.Errorf("stopped"), nil
			}
			return actool.Errorf(clip(mobRedact(err.Error(), c.secrets), 4000)), nil
		}
		return actool.Text(clip(mobRedact(out, c.secrets), mobMaxOutput)), nil
	}
	if readOnly {
		return roTool(name, desc, objSchema(props, required...), fn)
	}
	return wrTool(name, desc, objSchema(props, required...), fn)
}

func mobEnum(desc string, vals ...string) map[string]any {
	e := make([]any, len(vals))
	for i, v := range vals {
		e[i] = v
	}
	return map[string]any{"type": "string", "enum": e, "description": desc}
}

func mobBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// ── mobile_app ───────────────────────────────────────────────────────────────

func (h *mobHub) toolApp() actool.CoreTool {
	inner := h.tool(false, "mobile_app",
		"The mobile app under test, on ARCANE's own Android device. Actions: "+
			"list (uploaded apps), status (app, device and assessment), install (starts the device if needed), launch, stop, clear (delete the app's data, signs it out), uninstall. "+
			"In a chat, assess starts a full assessment when the operator asks for one.",
		map[string]any{
			"action":  mobEnum("What to do", "list", "status", "install", "launch", "stop", "clear", "uninstall", "assess"),
			"mode":    mobEnum("assess: static (read the code only) or full (also test it on the device; default)", "static", "full"),
			"login":   mobEnum("assess: operator (a person signs in when asked) or none (default)", "operator", "none"),
			"minutes": intParam("assess: time limit, default 60"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action  string          `json:"action"`
				Mode    string          `json:"mode"`
				Login   string          `json:"login"`
				Minutes json.RawMessage `json:"minutes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			switch a.Action {
			case "", "status":
				return c.statusText(ctx), nil
			case "assess":
				if c.taskID > 0 {
					return "", errors.New("this is already an assessment. Go on testing with the other mobile tools")
				}
				req := mobAssessReq{Mode: a.Mode, Login: a.Login, TimeoutMinutes: int(parseProfileID(a.Minutes))}
				app, err := h.startAssessment(ctx, c.app.ID, req)
				if err != nil {
					return "", err
				}
				h.s.auditAgent(ctx, "mobile_assess", fmt.Sprintf("app %d", c.app.ID), nz(a.Mode, "full"))
				return fmt.Sprintf("Assessment of %s started (task #%v, phase %s). Its progress shows on the Mobile testing page. Backend hosts are not attacked: only the operator can confirm them, in the console.",
					app.Name, app.TaskID, app.Phase), nil
			case "install", "launch", "stop", "clear", "uninstall":
				return c.appAction(ctx, a.Action)
			}
			return "", errors.New("action must be list, status, install, launch, stop, clear, uninstall or assess")
		})
	// "list" must work before an app is chosen.
	return &mobListTool{CoreTool: inner, h: h}
}

type mobListTool struct {
	actool.CoreTool
	h *mobHub
}

func (t *mobListTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(in, &a)
	if a.Action != "list" {
		return t.CoreTool.Call(ctx, in, tc)
	}
	if t.h.pg() == nil {
		return actool.Errorf("the database is not configured"), nil
	}
	var only int64
	if task := toolTaskID(ctx); task > 0 {
		if only = t.h.link(ctx, task).appID; only == 0 {
			return actool.Errorf(errMobNoApp.Error()), nil
		}
	}
	apps, err := t.h.pg().ListMobileApps(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var b strings.Builder
	for _, app := range apps {
		if only > 0 && app.ID != only {
			continue
		}
		fmt.Fprintf(&b, "app_id %d: %s (%s %s), static analysis %s\n", app.ID, nz(app.Name, app.FileName), nz(app.Package, "package not known yet"), app.VersionName, app.StaticState)
	}
	if b.Len() == 0 {
		return actool.Text("No app is uploaded yet. Ask the operator to add an APK on the Mobile testing page."), nil
	}
	return actool.Text(b.String()), nil
}

func (c *mobCall) statusText(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, "App: %s, package %s, version %s\n", nz(c.app.Name, c.app.FileName), nz(c.pkg(), "not known yet"), nz(c.app.VersionName, "?"))
	fmt.Fprintf(&b, "Static analysis: %s %s\n", c.app.StaticState, c.app.StaticError)
	if c.assess != nil {
		fmt.Fprintf(&b, "Assessment: %s. %s\n", c.assess.Phase, c.assess.PhaseDetail)
		fmt.Fprintf(&b, "Backend hosts in scope: %s\n", nz(strings.Join(c.assess.Config.Hosts, ", "), "none, so test only the app itself"))
	}
	d := c.h.device()
	if d == nil {
		b.WriteString("Device: this build has no managed Android emulator\n")
		return b.String()
	}
	st := d.Status()
	fmt.Fprintf(&b, "Device: %s", st.State)
	if st.State == mobile.StateReady {
		fmt.Fprintf(&b, ", Android %s, rooted %t, traffic recording %t, in front: %s", st.Android, st.Rooted, st.Recording, nz(st.Foreground, "unknown"))
		if st.Control.Holder == mobile.ActorOperator {
			b.WriteString(", the operator is using it")
		}
		if ok, err := mobInstalled(ctx, d, c.pkg()); err == nil {
			fmt.Fprintf(&b, "\nInstalled on the device: %t", ok)
		}
	} else if st.Error != "" {
		b.WriteString(" (" + st.Error + ")")
	}
	if l := c.h.lease.current(); l.key != "" && l.key != c.who.key {
		b.WriteString("\nScreen: in use by " + l.label)
	}
	b.WriteString("\n")
	return b.String()
}

func mobInstalled(ctx context.Context, d mobile.Device, pkg string) (bool, error) {
	if pkg == "" {
		return false, errors.New("no package")
	}
	r, err := d.Shell(ctx, "pm path "+mobQuote(pkg))
	if err != nil {
		return false, err
	}
	return strings.Contains(r.Stdout, "package:"), nil
}

func (c *mobCall) appAction(ctx context.Context, action string) (string, error) {
	h := c.h
	if d := h.device(); action == "install" && d != nil && c.pkg() != "" {
		// Installing is how a chat starts the device.
		if st := d.Status().State; st == mobile.StateStopped || st == mobile.StateError {
			if err := h.recover(ctx, d); err != nil {
				return "", err
			}
		}
	}
	d, done, err := c.screen(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	since := time.Now()
	switch action {
	case "install":
		if err := h.installApp(ctx, d, c.app); err != nil {
			return "", err
		}
		c.event("tool", "Installed %s", c.pkg())
		return "Installed. Next: mobile_app action launch.", nil
	case "launch":
		if ok, err := mobInstalled(ctx, d, c.pkg()); err == nil && !ok {
			return "", errors.New("the app is not installed: use action install first")
		}
		if err := d.Launch(ctx, c.pkg()); err != nil {
			return "", fmt.Errorf("the app did not start: %w", err)
		}
		c.event("tool", "Opened the app")
		out := c.after(ctx, d, since)
		return "Started.\n" + out, nil
	case "stop":
		if err := d.ForceStop(ctx, c.pkg()); err != nil {
			return "", err
		}
		return "Stopped.", nil
	case "clear":
		if err := d.ClearData(ctx, c.pkg()); err != nil {
			return "", err
		}
		c.event("tool", "Cleared the app's data")
		return "The app's data is gone, so nobody is signed in. mobile_snapshot action restore brings a saved state back.", nil
	case "uninstall":
		if c.assess != nil && c.assess.Active() {
			return "", errors.New("the assessment still needs the app installed. Use clear for a fresh start")
		}
		if err := d.Uninstall(ctx, c.pkg()); err != nil {
			return "", err
		}
		c.event("tool", "Uninstalled the app")
		return "Uninstalled.", nil
	}
	return "", errors.New("unknown action")
}

// ── mobile_static ────────────────────────────────────────────────────────────

func (h *mobHub) toolStatic() actool.CoreTool {
	return h.tool(true, "mobile_static",
		"What the app's code says, without running it. Needs no device. Actions: "+
			"summary (start here), issues {severity, masvs} (leads to prove), issue {id} (one in full, with how to verify it), "+
			"entry_points {kind} (exported components, providers, links, with the command that reaches each), "+
			"classes {query}, source {class}, search {query} (regular expression over the code), callers {method} (com.a.B.c). "+
			"A static issue is only a lead: prove it on the device, or show the code path that makes it certain, before reporting it.",
		map[string]any{
			"action":   mobEnum("What to read", "summary", "issues", "issue", "entry_points", "classes", "source", "search", "callers"),
			"severity": strParam("issues: only this severity"),
			"masvs":    strParam("issues: only this area, e.g. STORAGE"),
			"id":       strParam("issue: its id"),
			"kind":     mobEnum("entry_points: only this kind", "activity", "service", "receiver", "provider", "deeplink"),
			"class":    strParam("source: full class name, e.g. com.app.LoginActivity"),
			"query":    strParam("classes: part of a name. search: regular expression"),
			"method":   strParam("callers: com.app.Crypto.decrypt"),
			"from":     intParam("source: first line to show (default 1)"),
		}, nil,
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action, Severity, MASVS, ID, Kind, Class, Query, Method string
				From                                                    json.RawMessage
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			r := c.report
			switch a.Action {
			case "classes", "source", "search", "callers":
				return c.code(ctx, a.Action, a.Class, a.Query, a.Method, int(parseProfileID(a.From)))
			}
			if r == nil {
				switch c.app.StaticState {
				case "error":
					return "", fmt.Errorf("static analysis failed: %s. You can still test on the device", c.app.StaticError)
				}
				return "Static analysis is still running. Test on the device, or try again in a minute.", nil
			}
			switch a.Action {
			case "", "summary":
				return c.staticSummary(), nil
			case "issues":
				var b strings.Builder
				n := 0
				for _, i := range issuesBySeverity(r.Issues) {
					if a.Severity != "" && !strings.EqualFold(i.Severity, a.Severity) || a.MASVS != "" && !strings.Contains(strings.ToUpper(i.MASVS), strings.ToUpper(a.MASVS)) {
						continue
					}
					if n++; n <= 60 {
						fmt.Fprintf(&b, "%s: [%s, %s confidence, %s] %s\n", i.ID, i.Severity, nz(i.Confidence, "?"), nz(i.MASVS, "?"), i.Title)
					}
				}
				if n == 0 {
					return "No issues match.", nil
				}
				return fmt.Sprintf("%d leads. Read one with action issue and its id.\n%s", n, b.String()), nil
			case "issue":
				for _, i := range r.Issues {
					if strings.EqualFold(i.ID, strings.TrimSpace(a.ID)) {
						return fmt.Sprintf("%s\nSeverity %s, confidence %s, %s, %s\n%s\nEvidence:\n- %s\nHow to prove it: %s\nFix: %s",
							i.Title, i.Severity, i.Confidence, i.MASVS, i.CWE, i.Detail, clip(strings.Join(i.Evidence, "\n- "), 4000), nz(i.Verify, "not described"), i.Fix), nil
					}
				}
				return "", fmt.Errorf("there is no issue %q: use action issues to list them", a.ID)
			case "entry_points":
				var b strings.Builder
				n := 0
				for _, e := range r.EntryPoints {
					if a.Kind != "" && e.Kind != a.Kind {
						continue
					}
					if n++; n > 80 {
						continue
					}
					fmt.Fprintf(&b, "%s %s", e.Kind, e.Name)
					if e.Permission != "" {
						b.WriteString(" (needs permission " + e.Permission + ")")
					}
					if len(e.Detail) > 0 {
						b.WriteString("\n    " + clip(strings.Join(e.Detail, "; "), 400))
					}
					if e.Command != "" {
						b.WriteString("\n    " + e.Command)
					}
					b.WriteString("\n")
				}
				if n == 0 {
					return "The app exposes nothing of that kind.", nil
				}
				return fmt.Sprintf("%d entry points. Reach them with mobile_ipc, and prove impact with mobile_attack.\n%s", n, b.String()), nil
			}
			return "", errors.New("action must be summary, issues, issue, entry_points, classes, source, search or callers")
		})
}

func (c *mobCall) staticSummary() string {
	r := c.report
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s) version %s, Android %d to %d, safety score %d of 100\n", nz(r.Label, c.app.Name), r.Package, r.VersionName, r.MinSDK, r.TargetSDK, r.Score)
	line := func(name string, v []string, max int) {
		if len(v) == 0 {
			return
		}
		more := ""
		if len(v) > max {
			more = fmt.Sprintf(" and %d more", len(v)-max)
			v = v[:max]
		}
		fmt.Fprintf(&b, "%s: %s%s\n", name, strings.Join(v, ", "), more)
	}
	line("Built with", r.Frameworks, 10)
	line("Protections", r.Protections, 10)
	line("Signing", r.Signing, 6)
	line("Permissions", r.Permissions, 30)
	var in, out []string
	for _, h := range r.Hosts {
		if c.hostConfirmed(h) {
			in = append(in, h)
		} else {
			out = append(out, h)
		}
	}
	line("Backend hosts in scope", in, 30)
	line("Backend hosts NOT in scope (watch only, never attack)", out, 30)
	line("Endpoints", r.Endpoints, 25)
	kinds := map[string]int{}
	for _, e := range r.EntryPoints {
		kinds[e.Kind]++
	}
	fmt.Fprintf(&b, "Entry points: %d activities, %d services, %d receivers, %d providers, %d links\n", kinds["activity"], kinds["service"], kinds["receiver"], kinds["provider"], kinds["deeplink"])
	iss := issuesBySeverity(r.Issues)
	fmt.Fprintf(&b, "Issues to prove: %d\n", len(iss))
	for i, x := range iss {
		if i == 15 {
			fmt.Fprintf(&b, "… %d more: action issues\n", len(iss)-i)
			break
		}
		fmt.Fprintf(&b, "- %s [%s, %s] %s\n", x.ID, x.Severity, x.MASVS, x.Title)
	}
	if !c.app.Decompiled {
		b.WriteString("Java source is not ready, so action source shows disassembly.\n")
	}
	return b.String()
}

func (c *mobCall) code(ctx context.Context, action, class, query, method string, from int) (string, error) {
	an := c.h.analyzer()
	if an == nil {
		return "", errors.New("this build has no static analyzer")
	}
	apk, err := c.h.basePath(c.app)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch action {
	case "classes":
		got, err := an.Classes(cctx, apk, query, 200)
		if err != nil {
			return "", err
		}
		if len(got) == 0 {
			return "No class name contains that. Obfuscated apps have short names: use action search on a string instead.", nil
		}
		return fmt.Sprintf("%d classes\n%s", len(got), strings.Join(got, "\n")), nil
	case "source":
		if class == "" {
			return "", errors.New("give class: the full name, e.g. com.app.LoginActivity (action classes finds it)")
		}
		src, lang, err := an.Source(cctx, apk, class)
		if err != nil {
			return "", fmt.Errorf("%w. Find the exact name with action classes", err)
		}
		lines := strings.Split(src, "\n")
		if from < 1 {
			from = 1
		}
		if from > len(lines) {
			return "", fmt.Errorf("the class has %d lines", len(lines))
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s (%s), %d lines\n", class, lang, len(lines))
		for i := from - 1; i < len(lines); i++ {
			if b.Len() > 11000 {
				fmt.Fprintf(&b, "… go on with from=%d", i+1)
				break
			}
			fmt.Fprintf(&b, "%d %s\n", i+1, clip(lines[i], 400))
		}
		return b.String(), nil
	case "search":
		if query == "" {
			return "", errors.New("give query: a regular expression, e.g. addJavascriptInterface")
		}
		if _, err := regexp.Compile(query); err != nil {
			return "", fmt.Errorf("query is not a valid regular expression: %v. Escape brackets and dots with a backslash", err)
		}
		hits, err := an.Search(cctx, apk, query, 60)
		if err != nil {
			return "", err
		}
		return mobHits(hits, "Nothing in the code matches."), nil
	}
	if method == "" {
		return "", errors.New("give method: com.app.Crypto.decrypt")
	}
	hits, err := an.Callers(cctx, apk, method, 60)
	if err != nil {
		return "", err
	}
	return mobHits(hits, "Nothing calls it directly. It may be reached through the manifest, an interface or reflection."), nil
}

func mobHits(hits []mobile.CodeHit, none string) string {
	if len(hits) == 0 {
		return none
	}
	var b strings.Builder
	for _, x := range hits {
		b.WriteString(x.Class)
		if x.Method != "" {
			b.WriteString("." + x.Method)
		}
		if x.Line > 0 {
			fmt.Fprintf(&b, ":%d", x.Line)
		}
		b.WriteString("  " + clip(strings.TrimSpace(x.Text), 300) + "\n")
	}
	return b.String()
}

// ── mobile_snapshot ──────────────────────────────────────────────────────────

var mobSnapNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)

func (h *mobHub) toolSnapshot() actool.CoreTool {
	return h.tool(false, "mobile_snapshot",
		"Save or restore the whole device state. \"clean\" is the app freshly installed, \"logged-in\" (also account-a, account-b) is signed in. "+
			"Restore one before a test that must start from a known state, and after anything that breaks the app or signs it out.",
		map[string]any{
			"action": mobEnum("What to do", "list", "save", "restore"),
			"name":   strParam("clean, logged-in, account-a, account-b, or a name of your own (lower case, no spaces)"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct{ Action, Name string }
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			a.Name = strings.ToLower(strings.TrimSpace(a.Name))
			if a.Action == "list" {
				d, err := h.ready(ctx, c)
				if err != nil {
					return "", err
				}
				l, err := d.Snapshots(ctx)
				if err != nil {
					return "", err
				}
				if len(l) == 0 {
					return "No saved states yet.", nil
				}
				var b strings.Builder
				for _, x := range l {
					fmt.Fprintf(&b, "%s, saved %s\n", x.Name, x.CreatedAt.Format("15:04:05"))
				}
				return b.String(), nil
			}
			if !mobSnapNameRe.MatchString(a.Name) {
				return "", errors.New("give name: clean, logged-in, account-a, account-b, or lower case letters, digits and dashes")
			}
			if a.Action == "save" && mobReservedSnap(a.Name) && c.taskID > 0 {
				return "", fmt.Errorf("%q is saved by the assessment itself. Choose another name for your own state", a.Name)
			}
			d, done, err := c.screen(ctx)
			if err != nil {
				return "", err
			}
			defer done()
			switch a.Action {
			case "save":
				if err := d.SaveSnapshot(ctx, a.Name); err != nil {
					return "", err
				}
				c.event("tool", "Saved the device state %q", a.Name)
				return fmt.Sprintf("Saved as %q.", a.Name), nil
			case "restore":
				if err := h.restore(ctx, d, c.assess, a.Name); err != nil {
					l, _ := d.Snapshots(ctx)
					names := make([]string, 0, len(l))
					for _, x := range l {
						names = append(names, x.Name)
					}
					return "", fmt.Errorf("cannot restore %q: %v. Saved states: %s", a.Name, err, nz(strings.Join(names, ", "), "none"))
				}
				c.event("tool", "Restored the device state %q", a.Name)
				return fmt.Sprintf("Restored %q.\n%s", a.Name, c.after(ctx, d, time.Now())), nil
			}
			return "", errors.New("action must be list, save or restore")
		})
}

func mobReservedSnap(n string) bool {
	return n == "clean" || n == "logged-in" || n == "account-a" || n == "account-b"
}

// ── mobile_check ─────────────────────────────────────────────────────────────

func (h *mobHub) toolCheck() actool.CoreTool {
	return h.tool(false, "mobile_check",
		"The MASVS checklist of this assessment. list shows what is still untested. record saves one result: pass, fail or na, with what you did and saw. "+
			"Record a check as soon as you have tested it. fail needs a finding: report it first, then pass its id.",
		map[string]any{
			"action":     mobEnum("list or record", "list", "record"),
			"id":         strParam("record: the control, e.g. MASVS-STORAGE-1"),
			"status":     mobEnum("record: the result", "pass", "fail", "na"),
			"note":       strParam("record: what you tested and what happened, in one or two sentences"),
			"evidence":   strParam("record: the command, file, log line or screenshot URL that shows it"),
			"finding_id": intParam("record: the finding that proves a fail"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action, ID, Status, Note, Evidence string
				FindingID                          json.RawMessage `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			if c.assess == nil {
				return "", errors.New("this app has no assessment yet, so there is no checklist. Start one with mobile_app action assess")
			}
			if a.Action == "" || a.Action == "list" {
				rows, err := h.checklist(ctx, c.assess.ID)
				if err != nil {
					return "", err
				}
				var b strings.Builder
				for _, r := range rows {
					ctl, _ := masvsByID(r.ID)
					fmt.Fprintf(&b, "%s [%s] %s", r.ID, r.Status, r.Title)
					if r.Status == "untested" {
						b.WriteString(". Test: " + ctl.Test)
					} else if r.Note != "" {
						b.WriteString(". " + clip(mobOneLine(r.Note), 160))
					}
					b.WriteString("\n")
				}
				return b.String(), nil
			}
			ctl, ok := masvsByID(a.ID)
			if !ok {
				return "", fmt.Errorf("there is no control %q: action list shows them", a.ID)
			}
			switch a.Status {
			case "pass", "fail", "na":
			default:
				return "", errors.New("status must be pass, fail or na")
			}
			if len(strings.TrimSpace(a.Note)) < 10 {
				return "", errors.New("give note: what you tested and what happened")
			}
			if a.Status != "na" && strings.TrimSpace(a.Evidence) == "" {
				return "", errors.New("give evidence: the command, file, log line or screenshot URL that shows it")
			}
			fid := parseProfileID(a.FindingID)
			row := db.MobileCheck{CheckID: ctl.ID, Status: a.Status, Note: mobRedact(clip(a.Note, 2000), c.secrets),
				Evidence: mobRedact(clip(a.Evidence, 4000), c.secrets), Source: "agent"}
			if fid > 0 {
				f, err := h.pg().GetFinding(fid)
				if err != nil || f == nil || f.TaskID == nil || (c.assess.TaskID > 0 && *f.TaskID != c.assess.TaskID) {
					return "", fmt.Errorf("finding #%d is not one of this assessment", fid)
				}
				row.FindingIDs = []int64{fid}
			}
			have, err := h.pg().MobileChecks(ctx, c.assess.ID)
			if err != nil {
				return "", err
			}
			if a.Status == "fail" && fid == 0 && len(have[ctl.ID].FindingIDs) == 0 {
				return "", errors.New("a fail needs proof: report the problem with report_finding first, then give its finding_id here")
			}
			if a.Status == "pass" && len(have[ctl.ID].FindingIDs) > 0 {
				return "", fmt.Errorf("%s already failed because of finding %v, so it cannot pass", ctl.ID, have[ctl.ID].FindingIDs)
			}
			if err := h.setCheck(ctx, c.assess, row); err != nil {
				return "", err
			}
			c.event("note", "%s: %s. %s", ctl.ID, a.Status, mobOneLine(a.Note))
			return fmt.Sprintf("%s recorded as %s.", ctl.ID, a.Status), nil
		})
}

func mobOneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// ── hosts ────────────────────────────────────────────────────────────────────

// hostConfirmed says whether the operator put a backend host in scope.
func (c *mobCall) hostConfirmed(host string) bool {
	return c.assess != nil && mobHostIn(c.assess.Config.Hosts, host)
}

// mobHostIn matches a host against confirmed ones: the same host, on any port
// unless the operator confirmed one port. A subdomain is another host.
func mobHostIn(confirmed []string, host string) bool {
	h, port := mobSplitHost(host)
	if h == "" {
		return false
	}
	for _, x := range confirmed {
		ch, cp := mobSplitHost(x)
		if ch == h && (cp == "" || cp == port) {
			return true
		}
	}
	return false
}

// mobSplitHost takes the host and port out of a host, host:port or URL.
func mobSplitHost(v string) (string, string) {
	v = strings.ToLower(strings.TrimSpace(v))
	port := ""
	if i := strings.Index(v, "://"); i >= 0 {
		switch v[:i] {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		}
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#\\"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if strings.HasPrefix(v, "[") {
		end := strings.Index(v, "]")
		if end < 0 {
			return "", ""
		}
		if rest := v[end+1:]; strings.HasPrefix(rest, ":") {
			port = rest[1:]
		}
		return strings.TrimSuffix(v[1:end], "."), port
	}
	if i := strings.LastIndex(v, ":"); i >= 0 && strings.Count(v, ":") == 1 {
		if _, err := strconv.Atoi(v[i+1:]); err == nil {
			port, v = v[i+1:], v[:i]
		}
	}
	return strings.TrimSuffix(v, "."), port
}

// mobSortedKeys keeps generated text stable.
func mobSortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
