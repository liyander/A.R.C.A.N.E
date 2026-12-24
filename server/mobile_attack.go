package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Proof by an ordinary app. adb and the shell user have rights no attacker has,
// so whatever a malicious app on the phone could do is shown with one: ARCANE's
// own test app, which has only the permissions a scenario gives it. It may reach
// the app under test and pages ARCANE hosts, nothing else.

type mobAttackRun struct {
	spec    mobile.AttackSpec
	results []mobile.AttackStepResult
	text    string
	shot    string
	clip    string
	pocID   int64
	worked  bool
	assists bool
}

type mobTap struct {
	After float64  `json:"after"` // seconds
	Text  string   `json:"text"`
	X     *float64 `json:"x"`
	Y     *float64 `json:"y"`
}

type mobAttackReq struct {
	Action, Scenario, Name string
	Component, Data, Extra string
	IntentAction           string                `json:"intent_action"`
	InnerComponent         string                `json:"inner_component"`
	Extras                 map[string]any        `json:"extras"`
	Selection              string                `json:"selection"`
	Steps                  []mobile.AttackStep   `json:"steps"`
	Permissions            []string              `json:"permissions"`
	Matrix                 bool                  `json:"matrix"`
	SuccessStep            json.RawMessage       `json:"success_step"`
	TargetSDK              json.RawMessage       `json:"target_sdk"`
	ActivityFilters        []mobile.IntentFilter `json:"activity_filters"`
	ReceiverFilters        []mobile.IntentFilter `json:"receiver_filters"`
	TaskAffinity           string                `json:"task_affinity"`
	Taps                   []mobTap              `json:"taps"`
	Keep                   bool                  `json:"keep"`
	FindingID              json.RawMessage       `json:"finding_id"`
	HTML                   string                `json:"html"`
	Auto                   bool                  `json:"auto"`
}

var mobScenarios = []string{"call", "provider", "link_hijack", "task_hijack", "redirect", "custom"}

// scenarioInAction understands {action: "provider"} as run with that scenario.
func (a *mobAttackReq) scenarioInAction() {
	if slices.Contains(mobScenarios, a.Action) {
		if a.Scenario == "" {
			a.Scenario = a.Action
		}
		a.Action = "run"
	}
}

func (h *mobHub) toolAttack() actool.CoreTool {
	return h.tool(false, "mobile_attack",
		"Prove a weakness the way a real attacker would: with a separate, ordinary app on the same device, or with a web page. adb results are not proof, these are. Actions: "+
			"run {scenario} runs the test app and reports every step; "+
			"web_page {data} hosts a page with a link into the app, opens it in the device's browser and shows whether the app reacts (auto opens it without a tap); "+
			"marker plants a harmless secret in the app's private files, so reading it back proves access without touching real data; "+
			"source shows the Java proof of concept of the last run; attach {finding_id} adds that source, the screenshot and the clip to a finding. "+
			"Scenarios: call {component, intent_action, data, extras}; provider {data: content://…, selection}; link_hijack {data: the link another app may claim}; "+
			"task_hijack; redirect {component, extra, inner_component} (an intent inside an intent opens a closed component); custom {steps}. "+
			"matrix runs it with no permission first, then media, then storage access, and reports the weakest attacker that succeeds. "+
			"ok=false can also mean no answer or no intent came. A SecurityException means the component is protected.",
		map[string]any{
			"action":           mobEnum("What to do (default run)", "run", "web_page", "marker", "source", "attach"),
			"scenario":         mobEnum("run: which attack", mobScenarios...),
			"component":        strParam("Class in the app under test, e.g. .ExportedActivity"),
			"intent_action":    strParam("Intent action"),
			"data":             strParam("Data URI, content:// address, or link"),
			"extras":           map[string]any{"type": "object", "description": "Intent extras: {\"id\": 5, \"url\": \"…\"}", "additionalProperties": true},
			"selection":        strParam("provider: WHERE clause, to test for injection"),
			"extra":            strParam("redirect: name of the extra that carries the inner intent"),
			"inner_component":  strParam("redirect: the closed class the inner intent should open"),
			"steps":            map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "custom: steps in order. Each has kind (start_activity, start_activity_for_result, start_service, bind_service, send_broadcast, provider_query, provider_insert, provider_call, provider_open_file, media_store_query, read_file, open_url, overlay, wait_intent, sleep), package, class, action, data, mime_type, flags, extras [{name,type,value,inner}], args {…}, ms"},
			"permissions":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Permissions the test app has. Leave empty first: a finding that needs none is worth more"},
			"matrix":           mobBool("Try with no permission, media access, then storage access, and stop at the first that works"),
			"success_step":     intParam("matrix: number of the step that must succeed, from 0 (default: the last one that does something)"),
			"activity_filters": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "custom: links or actions the test app claims: [{actions, categories, schemes, hosts, paths, mime_types}]"},
			"receiver_filters": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "custom: broadcasts the test app listens for"},
			"task_affinity":    strParam("custom: task affinity of the test app"),
			"target_sdk":       intParam("24 to 36, default 35"),
			"taps":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Taps while the scenario runs, for overlays and choosers: [{after: seconds, text: \"Allow\"}] or [{after, x, y}] with x, y from 0 to 1"},
			"keep":             mobBool("Leave the test app installed for the next run"),
			"finding_id":       intParam("attach: the finding"),
			"html":             strParam("web_page: your own page; {{link}} is replaced by the link"),
			"auto":             mobBool("web_page: follow the link without a tap"),
			"name":             strParam("Short name of this test"),
		}, nil,
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a mobAttackReq
			if err := json.Unmarshal(in, &a); err != nil {
				return "", fmt.Errorf("the input is not right: %w", err)
			}
			a.scenarioInAction()
			switch a.Action {
			case "", "run":
				return c.attackRun(ctx, &a)
			case "web_page":
				return c.webPage(ctx, a.Data, a.HTML, a.Auto)
			case "marker":
				return c.plantMarker(ctx)
			case "source":
				v, ok := c.se.attack, c.se.attack != nil
				if !ok {
					return "", errors.New("run a scenario first")
				}
				atk := h.attacker()
				if atk == nil {
					return "", errors.New("this build has no test attacker app")
				}
				return atk.Source(v.spec), nil
			case "attach":
				return c.attachAttack(ctx, parseProfileID(a.FindingID))
			}
			return "", errors.New("action must be run, web_page, marker, source or attach")
		})
}

// attackSpec turns a scenario into steps.
func (c *mobCall) attackSpec(a *mobAttackReq) (mobile.AttackSpec, error) {
	pkg := c.pkg()
	sp := mobile.AttackSpec{Name: nz(a.Name, nz(a.Scenario, "custom")), Permissions: a.Permissions, TargetSDK: int(parseProfileID(a.TargetSDK)), Queries: []string{pkg},
		ActivityFilters: a.ActivityFilters, ReceiverFilters: a.ReceiverFilters, TaskAffinity: a.TaskAffinity}
	class := func(v string) (string, error) {
		full, err := c.component(v)
		if err != nil {
			return "", err
		}
		_, cls, _ := strings.Cut(full, "/")
		return cls, nil
	}
	extras, err := mobAttackExtras(a.Extras)
	if err != nil {
		return sp, err
	}
	switch a.Scenario {
	case "custom", "":
		if len(a.Steps) == 0 {
			return sp, errors.New("give scenario, or steps for a custom one, e.g. [{\"kind\": \"provider_query\", \"data\": \"content://…\"}]")
		}
		sp.Steps = a.Steps
	case "call":
		cls, err := class(a.Component)
		if a.Component == "" || err != nil {
			return sp, errors.Join(errors.New("give component: the exported class to call"), err)
		}
		kind := "start_activity"
		if c.report != nil {
			for _, e := range c.report.EntryPoints {
				if strings.HasSuffix(e.Name, strings.TrimPrefix(cls, ".")) {
					switch e.Kind {
					case "service":
						kind = "start_service"
					case "receiver":
						kind = "send_broadcast"
					}
				}
			}
		}
		st := mobile.AttackStep{Kind: kind, Package: pkg, Class: cls, Action: a.IntentAction, Data: a.Data, Extras: extras}
		if kind == "send_broadcast" {
			st.Flags = []string{"INCLUDE_STOPPED_PACKAGES"}
		}
		sp.Steps = []mobile.AttackStep{st}
	case "provider":
		if _, err := c.providerURI(a.Data); err != nil {
			return sp, err
		}
		st := mobile.AttackStep{Kind: "provider_query", Package: pkg, Data: a.Data, Args: map[string]string{"max": "20"}}
		if a.Selection != "" {
			st.Args["selection"] = a.Selection
		}
		sp.Steps = []mobile.AttackStep{st}
		if strings.Count(strings.TrimPrefix(a.Data, "content://"), "/") > 0 {
			sp.Steps = append(sp.Steps, mobile.AttackStep{Kind: "provider_open_file", Package: pkg, Data: a.Data, Args: map[string]string{"preview": "200"}})
		}
	case "link_hijack":
		scheme, rest, ok := strings.Cut(a.Data, "://")
		if !ok || scheme == "" {
			return sp, errors.New("give data: the link the app uses, e.g. myapp://callback?code=arcane-test")
		}
		f := mobile.IntentFilter{Actions: []string{"android.intent.action.VIEW"}, Categories: []string{"android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"}, Schemes: []string{strings.ToLower(scheme)}}
		if host, _ := mobSplitHost(rest); host != "" {
			f.Hosts = []string{host}
		}
		sp.ActivityFilters = append(sp.ActivityFilters, f)
		sp.Steps = []mobile.AttackStep{
			{Kind: "start_activity", Action: "android.intent.action.VIEW", Data: a.Data, Flags: []string{"NEW_TASK"}},
			{Kind: "wait_intent", MS: 25000},
		}
		if len(a.Taps) == 0 { // Android asks which app should open the link
			a.Taps = []mobTap{{After: 4, Text: "ARCANE test app"}, {After: 7, Text: "Just once"}}
		}
	case "task_hijack":
		sp.TaskAffinity = pkg
		sp.Steps = []mobile.AttackStep{
			{Kind: "start_activity", Package: mobile.AttackerPackage, Class: ".HijackActivity", Flags: []string{"NEW_TASK"}, MS: 3000},
			{Kind: "start_activity", Package: pkg, Action: "android.intent.action.MAIN", Args: map[string]string{"categories": "LAUNCHER"}, Flags: []string{"NEW_TASK"}, MS: 4000},
			{Kind: "wait_intent", MS: 15000},
		}
	case "redirect":
		cls, err := class(a.Component)
		inner, err2 := class(a.InnerComponent)
		if a.Component == "" || a.InnerComponent == "" || a.Extra == "" || err != nil || err2 != nil {
			return sp, errors.Join(errors.New("give component (the exported class), extra (the name of the extra it starts) and inner_component (the closed class to open)"), err, err2)
		}
		in := &mobile.AttackStep{Kind: "start_activity", Package: pkg, Class: inner, Extras: extras}
		sp.Steps = []mobile.AttackStep{{Kind: "start_activity", Package: pkg, Class: cls, Action: a.IntentAction, Data: a.Data,
			Extras: []mobile.AttackExtra{{Name: a.Extra, Type: "intent", Inner: in}}, MS: 4000}}
	default:
		return sp, errors.New("scenario must be call, provider, link_hijack, task_hijack, redirect or custom")
	}
	return sp, nil
}

func mobAttackExtras(ex map[string]any) ([]mobile.AttackExtra, error) {
	var out []mobile.AttackExtra
	for _, k := range mobSortedKeys(ex) {
		x := mobile.AttackExtra{Name: k, Type: "string"}
		switch v := ex[k].(type) {
		case string:
			x.Value = v
		case bool:
			x.Type, x.Value = "bool", fmt.Sprint(v)
		case float64:
			x.Type, x.Value = "int", fmt.Sprintf("%d", int64(v))
			if v > 1<<31-1 || v < -(1<<31) {
				x.Type = "long"
			}
		case []any:
			b, _ := json.Marshal(v)
			x.Type, x.Value = "string_array", string(b)
		default:
			return nil, fmt.Errorf("extra %q must be text, a number, true, false or a list", k)
		}
		out = append(out, x)
	}
	return out, nil
}

// attackAllowed is the scope check of a scenario: only the app under test, the
// test app itself, confirmed hosts and ARCANE's own pages.
func (c *mobCall) attackAllowed(sp mobile.AttackSpec) error {
	pkgs, urls, err := mobileAttackReach(sp)
	if err != nil {
		return err
	}
	for _, p := range pkgs {
		if p != c.pkg() && p != mobile.AttackerPackage {
			return fmt.Errorf("%s is out of bounds: the test app may only reach %s", p, c.pkg())
		}
	}
	for _, q := range sp.Queries {
		if q != c.pkg() && q != mobile.AttackerPackage {
			return fmt.Errorf("%s is out of bounds: the test app may only see %s", q, c.pkg())
		}
	}
	for _, u := range urls {
		if err := c.checkHosts(u); err != nil {
			return err
		}
	}
	// The same check on the raw steps, so a gap in the list above opens nothing.
	var walk func(s mobile.AttackStep) error
	walk = func(s mobile.AttackStep) error {
		if s.Package != "" && s.Package != c.pkg() && s.Package != mobile.AttackerPackage {
			return fmt.Errorf("%s is out of bounds: the test app may only reach %s", s.Package, c.pkg())
		}
		low := strings.ToLower(s.Data)
		if strings.HasPrefix(low, "content://") && !strings.HasPrefix(low, "content://media/") && !strings.HasPrefix(low, "content://"+mobile.AttackerPackage) {
			if _, err := c.providerURI(s.Data); err != nil {
				return err
			}
		}
		if err := c.checkHosts(s.Data); err != nil {
			return err
		}
		if p := s.Args["path"]; p != "" && s.Kind == "read_file" {
			if _, err := c.storagePath(p); err != nil {
				return err
			}
		}
		for _, e := range s.Extras {
			if err := c.checkHosts(e.Value); err != nil {
				return err
			}
			if e.Inner != nil {
				if err := walk(*e.Inner); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, s := range sp.Steps {
		if err := walk(s); err != nil {
			return err
		}
	}
	return nil
}

type mobPermSet struct {
	name  string
	perms []string
}

// mobPermMatrix goes from the weakest attacker to the strongest.
func mobPermMatrix(sdk int) []mobPermSet {
	media := []string{"android.permission.READ_EXTERNAL_STORAGE"}
	if sdk >= 33 {
		media = []string{"android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO"}
	}
	store := []string{"android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE"}
	if sdk >= 30 {
		store = []string{"android.permission.MANAGE_EXTERNAL_STORAGE"}
	}
	return []mobPermSet{{"no permission at all", nil}, {"access to photos and media", media}, {"access to all shared files", store}}
}

// mobSucceeded tells whether the attack worked: by the step the agent named,
// for a provider by any read that brought something back, otherwise by the last
// step that does something.
func mobSucceeded(a *mobAttackReq, sp mobile.AttackSpec, res []mobile.AttackStepResult) bool {
	ok := func(i int) bool { return i >= 0 && i < len(res) && res[i].OK }
	if len(a.SuccessStep) > 0 {
		if n := int(parseProfileID(a.SuccessStep)); n >= 0 && n < len(sp.Steps) {
			return ok(n)
		}
	}
	if a.Scenario == "provider" {
		return slices.ContainsFunc(res, func(r mobile.AttackStepResult) bool {
			return r.OK && !strings.HasPrefix(strings.TrimSpace(r.Output), "0 row(s)")
		})
	}
	for i := len(sp.Steps) - 1; i >= 0; i-- {
		if k := sp.Steps[i].Kind; k != "sleep" && k != "overlay" {
			return ok(i)
		}
	}
	return ok(len(sp.Steps) - 1)
}

var mobFrontHelpRe = regexp.MustCompile(`(?i)brought the test app back to the front`)

// mobOnlyStarted says whether all that worked was starting something of the app:
// nothing was read back, so nothing is proven yet.
func mobOnlyStarted(res []mobile.AttackStepResult) bool {
	for _, r := range res {
		if r.OK && r.Kind != "start_activity" && r.Kind != "start_service" && r.Kind != "send_broadcast" && r.Kind != "sleep" {
			return false
		}
	}
	return true
}

func (c *mobCall) attackRun(ctx context.Context, a *mobAttackReq) (string, error) {
	h := c.h
	atk := h.attacker()
	if atk == nil {
		return "", errors.New("this build has no test attacker app")
	}
	if c.pkg() == "" {
		return "", errors.New("the package name of this app is not known yet: wait for the static analysis to finish")
	}
	sp, err := c.attackSpec(a)
	if err != nil {
		return "", err
	}
	if err := c.attackAllowed(sp); err != nil {
		return "", err
	}
	d, done, err := c.screen(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	sets := []mobPermSet{{"", sp.Permissions}}
	if a.Matrix {
		sets = mobPermMatrix(d.Status().SDK)
	}
	h.markAttacker(c, true)
	var b strings.Builder
	run := &mobAttackRun{}
	weakest := ""
	since := time.Now()
	for _, set := range sets {
		sp.Permissions = set.perms
		run.spec = sp
		res, err := h.runAttack(ctx, d, atk, sp, a.Keep, a.Taps, c)
		if err != nil && len(res) == 0 {
			return "", err
		}
		run.results, run.worked = res, mobSucceeded(a, sp, res)
		text, assisted := mobAttackText(res)
		run.assists = run.assists || assisted
		if a.Matrix {
			fmt.Fprintf(&b, "With %s: %s\n", set.name, map[bool]string{true: "WORKS", false: "does not work"}[run.worked])
		}
		b.WriteString(text)
		if err != nil {
			b.WriteString("The run ended early: " + err.Error() + "\n")
		}
		run.text = text
		if run.worked {
			weakest = set.name
			break
		}
	}
	if !a.Keep {
		h.markAttacker(c, false)
	}
	run.shot = h.shot(ctx, d)
	if run.worked {
		run.clip = h.clip(ctx, d, 10*time.Second)
	}
	if crash := c.crashNote(ctx, d, since); crash != "" {
		b.WriteString(strings.TrimSpace(crash) + "\n")
	}
	if m := h.marker(c.app.ID); m != "" && strings.Contains(run.text, m) {
		b.WriteString("PROVEN: the test app read the planted marker " + m + " out of the app's private files.\n")
	}
	verdict := "The attack did not work this way."
	if run.worked {
		verdict = "The attack worked."
		if a.Matrix {
			verdict = "The attack worked. The weakest attacker that succeeds has " + weakest + "."
		} else if len(sp.Permissions) == 0 {
			verdict = "The attack worked, and the test app had no permission."
		}
	}
	if run.worked && mobOnlyStarted(run.results) {
		verdict = strings.Replace(verdict, "The attack worked", "Android let the test app start the component", 1) +
			" That alone is no impact: look at the screenshot and at what the app did with the data before you report anything."
	}
	if a.Scenario == "task_hijack" && !run.worked {
		verdict += " Newer Android versions restrict this, so it does not prove the app is safe on older ones: report it only as a lead, with the Android version you tested."
	}
	if run.assists {
		verdict += " Precondition to state in the finding: the test app was brought to the front first, because Android 10 and later block starts from the background."
	}
	if run.shot != "" {
		b.WriteString("Screenshot: " + run.shot + "\n")
	}
	if run.clip != "" {
		b.WriteString("Clip: " + run.clip + "\n")
	}
	if run.worked {
		task, intent := c.taskID, c.intent
		p := &db.PoCScript{Title: "Attacker app: " + clip(sp.Name, 120), Language: "java", Script: atk.Source(sp), Indicator: clip(run.text, 400),
			Notes: "An ordinary app that carries out the attack. ARCANE runs it on its own device with mobile_attack; it is not a script for the host.", Source: "agent", CreatedBy: "mobile_attack"}
		if task > 0 {
			p.TaskID = &task
		}
		if intent > 0 {
			p.IntentID = &intent
		}
		if err := h.pg().SavePoC(p); err == nil {
			run.pocID = p.ID
			fmt.Fprintf(&b, "The attacker's Java source is saved as PoC #%d. After report_finding call mobile_attack action attach with the finding_id.\n", p.ID)
		}
	}
	c.se.attack = run
	c.eventShot("tool", run.shot, run.clip, "Attacker app, %s: %s", nz(a.Name, nz(a.Scenario, "custom")), mobOneLine(verdict))
	return verdict + "\n" + b.String(), nil
}

// runAttack runs one scenario. While the operator has the device it waits. Taps
// come from beside it, since the scenario blocks until it ends.
func (h *mobHub) runAttack(ctx context.Context, d mobile.Device, atk mobile.Attacker, sp mobile.AttackSpec, keep bool, taps []mobTap, c *mobCall) ([]mobile.AttackStepResult, error) {
	total := 2 * time.Minute
	for _, s := range sp.Steps {
		total += time.Duration(s.MS)*time.Millisecond + 10*time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, min(total, 20*time.Minute))
	defer cancel()
	for {
		tctx, stop := context.WithCancel(rctx)
		var wg sync.WaitGroup
		if len(taps) > 0 {
			wg.Add(1)
			go func() { defer wg.Done(); h.tapDuring(tctx, d, taps) }()
		}
		res, err := atk.Run(rctx, d, sp, keep)
		stop()
		wg.Wait()
		if !errors.Is(err, mobile.ErrOperatorControl) || len(res) > 0 {
			return res, err
		}
		if err := h.waitOperator(rctx, d, h.tm.operatorWait); err != nil {
			return nil, err
		}
		h.pause(rctx, h.tm.poll)
	}
}

func (h *mobHub) tapDuring(ctx context.Context, d mobile.Device, taps []mobTap) {
	// The clock starts when the scenario is on the screen, not while it installs.
	for ctx.Err() == nil && !strings.HasPrefix(d.Status().Foreground, mobile.AttackerPackage) {
		h.pause(ctx, h.tm.poll)
	}
	start := time.Now()
	for i, t := range taps {
		if i == 20 {
			return
		}
		h.pause(ctx, time.Until(start.Add(time.Duration(t.After*float64(time.Second)))))
		if ctx.Err() != nil {
			return
		}
		in := mobile.Input{Type: "tap"}
		if t.X != nil && t.Y != nil {
			in.X, in.Y = min(max(*t.X, 0), 1), min(max(*t.Y, 0), 1)
		} else {
			st := d.Status()
			var n *mobile.UINode
			for try := 0; try < 8 && n == nil && ctx.Err() == nil; try++ {
				if nodes, err := d.UITree(ctx); err == nil {
					n = mobByText(nodes, t.Text, "", "")
					for j := range nodes { // any window that is part of the scenario
						if n == nil && strings.EqualFold(strings.TrimSpace(nodes[j].Text), t.Text) {
							n = &nodes[j]
						}
					}
				}
				if n == nil {
					h.pause(ctx, h.tm.poll)
				}
			}
			if n == nil || st.Width <= 0 || st.Height <= 0 {
				continue
			}
			in.X, in.Y = float64(n.X1+n.X2)/2/float64(st.Width), float64(n.Y1+n.Y2)/2/float64(st.Height)
		}
		_ = d.Input(ctx, mobile.ActorAgent, in)
	}
}

// mobAttackText describes the results, and says whether the test app needed
// help to get to the front.
func mobAttackText(res []mobile.AttackStepResult) (string, bool) {
	var b strings.Builder
	helped := false
	for _, r := range res {
		state := "ok"
		switch {
		case strings.Contains(r.Error, "SecurityException"):
			state = "refused, the component is protected"
		case !r.OK && r.Error == "":
			state = "no answer"
		case !r.OK:
			state = "failed"
		}
		fmt.Fprintf(&b, "Step %d %s: %s", r.Index, r.Kind, state)
		if r.Error != "" {
			b.WriteString(". " + clip(mobOneLine(r.Error), 500))
		}
		b.WriteString("\n")
		if o := strings.TrimSpace(r.Output); o != "" {
			b.WriteString("    " + strings.ReplaceAll(clip(mobMaskAll(o), 2500), "\n", "\n    ") + "\n")
		}
		helped = helped || mobFrontHelpRe.MatchString(r.Output)
	}
	return b.String(), helped
}

func (h *mobHub) markAttacker(c *mobCall, on bool) {
	h.mu.Lock()
	run := h.active
	h.mu.Unlock()
	if run != nil && run.appID == c.app.ID {
		run.update(func(s *db.MobileAssessState) { s.Attacker = on })
	}
}

// attachAttack puts the proof into the finding it proves.
func (c *mobCall) attachAttack(ctx context.Context, findingID int64) (string, error) {
	v, ok := c.se.attack, c.se.attack != nil
	if !ok || !v.worked {
		return "", errors.New("there is no successful run to attach: action run comes first")
	}
	run := v
	pg := c.h.pg()
	f, err := pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil || *f.TaskID != nz64(c.taskID, c.assess) {
		return "", fmt.Errorf("finding #%d is not one of this app's assessment", findingID)
	}
	if run.pocID > 0 {
		if p, err := pg.GetPoC(run.pocID); err == nil {
			p.FindingID = &findingID
			if err := pg.SavePoC(p); err != nil {
				return "", err
			}
		}
	}
	atk := c.h.attacker()
	if atk == nil || f.NodeID == nil {
		return "Linked.", nil
	}
	const head = "## Proof with an ordinary app"
	if !strings.Contains(f.Report, head) {
		var b strings.Builder
		b.WriteString(strings.TrimSpace(f.Report))
		b.WriteString("\n\n" + head + "\n\n")
		perms := "no permission"
		if len(run.spec.Permissions) > 0 {
			perms = strings.Join(run.spec.Permissions, ", ")
		}
		fmt.Fprintf(&b, "A separate app on the same device carried out the attack with %s.\n\n", perms)
		if run.assists {
			b.WriteString("Precondition: the attacking app was brought to the front first, because Android 10 and later block starts from the background.\n\n")
		}
		b.WriteString("```text\n" + mobRedact(run.text, c.secrets) + "```\n\n")
		if run.shot != "" {
			b.WriteString("![Screen after the attack](" + run.shot + ")\n\n")
		}
		if run.clip != "" {
			b.WriteString("![The attack](" + run.clip + ")\n\n")
		}
		b.WriteString("Source of the attacking app:\n\n```java\n" + atk.Source(run.spec) + "\n```\n")
		if _, err := pg.SetFindingReportByNodeID(*f.NodeID, strings.TrimSpace(b.String())); err != nil {
			return "", err
		}
	}
	c.eventShot("finding", run.shot, run.clip, "Added the attacker app to finding #%d", findingID)
	return fmt.Sprintf("Finding #%d now carries the attacker's source, the screenshot and the clip.", findingID), nil
}

func nz64(task int64, a *db.MobileAssessment) int64 {
	if task == 0 && a != nil {
		return a.TaskID
	}
	return task
}

// ── markers ──────────────────────────────────────────────────────────────────

func (h *mobHub) marker(appID int64) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.markers[appID]
}

func (c *mobCall) plantMarker(ctx context.Context) (string, error) {
	d, err := c.h.ready(ctx, c)
	if err != nil {
		return "", err
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	value := "ARCANE-MARKER-" + hex.EncodeToString(b)
	dir := "/data/data/" + c.pkg()
	file := dir + "/files/arcane_marker.txt"
	if r, err := d.Shell(ctx, "mkdir -p "+mobQuote(dir+"/files")); err != nil || r.Code != 0 {
		return "", errors.New("the app's private folder is not there: install and launch the app first")
	}
	if err := d.WriteFile(ctx, file, []byte(value+"\n")); err != nil {
		return "", err
	}
	// The file must look like one of the app's own.
	_, _ = d.Shell(ctx, fmt.Sprintf("chown $(stat -c %%u:%%g %[1]s) %[2]s %[3]s; chmod 600 %[3]s; restorecon %[3]s", mobQuote(dir), mobQuote(dir+"/files"), mobQuote(file)))
	c.leaves(file)
	c.h.mu.Lock()
	c.h.markers[c.app.ID] = value
	c.h.mu.Unlock()
	c.event("tool", "Planted a marker in the app's private files")
	return fmt.Sprintf("Planted %s with the content %s. If an attack returns this value, it read a private file. It is removed at the end.", file, value), nil
}

// leaves remembers a file for the clean-up.
func (c *mobCall) leaves(file string) {
	c.h.mu.Lock()
	run := c.h.active
	c.h.mu.Unlock()
	if run != nil && run.appID == c.app.ID {
		run.update(func(s *db.MobileAssessState) {
			if !slices.Contains(s.LeftBehind, file) {
				s.LeftBehind = append(slices.Clone(s.LeftBehind), file)
			}
		})
	}
}

// ── a page in the device's browser ───────────────────────────────────────────

// deviceBase is where the device reaches ARCANE's callback server: the public
// address if there is one, this computer's own address while the server listens
// on all interfaces, or the emulator's name for this computer.
func (h *mobHub) deviceBase() string {
	s := h.s
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	if base, _ := s.oobBase(); base != "" {
		return base
	}
	addr := s.setting(settingOOBListen, defaultOOBListen)
	if addr == "off" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil { // picks an interface, sends nothing
			local, _, _ := net.SplitHostPort(c.LocalAddr().String())
			_ = c.Close()
			if local != "" {
				return "http://" + net.JoinHostPort(local, port)
			}
		}
		return "http://10.0.2.2:" + port
	} else if ip != nil && ip.IsLoopback() || host == "localhost" {
		return "http://10.0.2.2:" + port
	}
	return "http://" + net.JoinHostPort(host, port)
}

// ownHost is true for ARCANE's own test pages.
func (h *mobHub) ownHost(host string) bool {
	if h.s.m == nil || h.s.m.pg == nil {
		return false
	}
	hh, hp := mobSplitHost(host)
	for _, base := range []string{h.deviceBase(), h.s.exploitBase()} {
		bh, bp := mobSplitHost(base)
		if bh != "" && bh == hh && (hp == bp || (hp == "" && (bp == "80" || bp == "443"))) {
			return true
		}
	}
	return false
}

// webPage hosts a page with a link into the app and opens it in the device's
// browser: the web is the attacker here.
func (c *mobCall) webPage(ctx context.Context, link, page string, auto bool) (string, error) {
	h := c.h
	if link == "" && page == "" {
		return "", errors.New("give data: a link of the app, e.g. myapp://open?url=https://… (mobile_static action entry_points kind deeplink lists them)")
	}
	if link != "" && !mobLinkRe.MatchString(link) {
		return "", errors.New("data must be a whole link, e.g. myapp://open?id=1")
	}
	if err := c.checkHosts(link + "\n" + page); err != nil {
		return "", err
	}
	base := h.deviceBase()
	if base == "" {
		return "", errors.New("the callback server is off (Settings, Callbacks), so no page can be hosted")
	}
	if page == "" {
		page = `<!doctype html><meta name="viewport" content="width=device-width"><title>ARCANE test page</title><h1>ARCANE test page</h1><p><a id="go" href="{{link}}">Open the app</a></p>`
		if auto {
			page += `<script>setTimeout(function(){location.href=document.getElementById('go').href},1500)</script>`
		}
	}
	page = strings.ReplaceAll(page, "{{link}}", html.EscapeString(link))
	p := &exploitPage{ID: newExploitID(), TaskID: c.taskID, Label: "mobile web page: " + clip(link, 150), Path: "", ContentType: "text/html; charset=utf-8", Body: page, Created: time.Now()}
	d, done, err := c.screen(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	exploits.Lock()
	h.s.loadExploitsLocked()
	exploits.pages[p.ID] = p
	exploits.Unlock()
	h.s.saveExploit(p)
	h.mu.Lock()
	h.webTest = time.Now().Add(5 * time.Minute)
	h.mu.Unlock()
	since := time.Now()
	_ = d.ForceStop(ctx, c.pkg()) // what opens now was opened by the page
	u := base + "/x/" + p.ID
	r, err := h.asShell(ctx, d, "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "+mobQuote(u))
	if err != nil {
		return "", err
	}
	if v := mobIPCVerdict("activity", r); !strings.HasPrefix(v, "OPENED") && !strings.HasPrefix(v, "DELIVERED") {
		return "", fmt.Errorf("the device's browser did not open the page. %s", v)
	}
	h.pause(ctx, 6*h.tm.settle)
	p.mu.Lock()
	hits := len(p.Hits)
	p.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "Opened %s in the device's browser. The page was loaded %d times.\n", u, hits)
	if hits == 0 {
		b.WriteString("Nothing asked for the page: the browser may show a welcome screen first, or the device cannot reach this computer.\n")
	}
	front := mobFrontPkg(d.Status(), nil)
	if front == c.pkg() {
		b.WriteString("The app came to the front: a web page reaches it")
		if auto {
			b.WriteString(" without a tap")
		}
		b.WriteString(".\n")
	} else if !auto {
		b.WriteString("Tap \"Open the app\" with mobile_screen to follow the link.\n")
	}
	shot := h.shot(ctx, d)
	c.eventShot("tool", shot, "", "Opened a test page with the link %s in the device's browser", clip(link, 200))
	return b.String() + c.after(ctx, d, since), nil
}
