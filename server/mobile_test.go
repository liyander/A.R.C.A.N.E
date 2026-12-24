package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
)

func mobTestCall(hosts ...string) *mobCall {
	s := &Server{}
	return &mobCall{h: s.mob(), app: &db.MobileApp{ID: 1, Package: "com.app"}, assess: &db.MobileAssessment{ID: 1, Config: db.MobileAssessConfig{Hosts: hosts}}}
}

func TestMobileScope(t *testing.T) {
	c := mobTestCall("api.example.com", "10.0.0.5:8443")
	for in, want := range map[string]bool{
		"https://api.example.com/v1": true, "http://api.example.com:8080/": true, "API.example.com.": true, "https://10.0.0.5:8443/x": true,
		"https://10.0.0.5/x": false, "https://evil.example.com/": false, "https://api.example.com@evil.com/": false,
		"https://api.example.com.evil.com/": false, "https://evil.com/?u=https://api.example.com": false, "https://evil.com\\@api.example.com/": false, "": false,
	} {
		if got := c.hostConfirmed(in); got != want {
			t.Errorf("hostConfirmed(%q) = %v", in, got)
		}
	}
	if err := c.checkHosts(`fetch("https://api.example.com/a"); fetch('https://evil.com/b')`); err == nil {
		t.Error("a script naming another host must be refused")
	}
	for in, want := range map[string]bool{"file:///android_asset/a.html": true, "https://api.example.com/": true, "https://evil.com/": false, "blob:https://evil.com/1": false, "about:blank": true} {
		if c.pageAllowed(in) != want {
			t.Errorf("pageAllowed(%q) != %v", in, want)
		}
	}
	if _, err := c.component("com.other/.Main"); err == nil {
		t.Error("a component of another app must be refused")
	}
	if _, err := c.providerURI("content://com.other.provider/x"); err == nil {
		t.Error("a provider of another app must be refused")
	}
	if _, err := c.providerURI("content://com.app@com.other.provider/x"); err == nil {
		t.Error("the authority after @ counts")
	}
}

func TestMobileReplayStaysOnHost(t *testing.T) {
	for _, bad := range []string{"//evil.com/x", "https://evil.com/", "x", "@evil.com/"} {
		if u, err := apiURL("https://api.example.com/v1/a?b=1", bad); err == nil {
			t.Errorf("%q gave %s", bad, u)
		}
	}
	u, err := apiURL("https://api.example.com/v1/a?b=1", "/v1/orders/18?full=1")
	if err != nil || u.String() != "https://api.example.com/v1/orders/18?full=1" {
		t.Fatal(u, err)
	}
	r := mobParseRaw("POST /v1/a HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer abc\r\nX-Api-Key: k\r\n\r\n{\"a\":1}\r\n\r\nx")
	if r.method != "POST" || len(r.headers) != 3 || r.body != "{\"a\":1}\r\n\r\nx" {
		t.Fatalf("%+v", r)
	}
	for k, want := range map[string]bool{"Authorization": true, "cookie": true, "X-Auth-Token": true, "X-Session-Id": true, "User-Agent": false, "X-Api-Key": false, "Content-Type": false, "authority": false} {
		if mobSessionHeader(k) != want {
			t.Errorf("mobSessionHeader(%q) != %v", k, want)
		}
	}
	if s := mobHeaderText(r.headers); strings.Contains(s, "Bearer abc") {
		t.Error("the session is shown:", s)
	}
}

func TestMobileToolPolicy(t *testing.T) {
	without, with := mobAllowedTools(false), mobAllowedTools(true)
	for _, n := range []string{"Bash", "list_test_accounts", "traffic_get", "compare_access", "browser"} {
		if slices.Contains(without, n) {
			t.Errorf("%s needs a confirmed host", n)
		}
	}
	if slices.Contains(with, "list_test_accounts") {
		t.Error("list_test_accounts shows passwords")
	}
	if slices.Contains(without, "add_task_scope") || slices.Contains(with, "add_task_scope") {
		t.Error("only the operator widens the scope of an app")
	}
	for _, n := range []string{"report_finding", "mobile_screen", "mobile_check", "record_fact"} {
		if !slices.Contains(without, n) {
			t.Errorf("%s is missing", n)
		}
	}
	if len(with) > 200 {
		t.Error("the policy takes at most 200 tools")
	}
	s := &Server{}
	for _, x := range s.mobileTools() {
		if _, ok := mobToolBindings[x.Name()]; !ok {
			t.Error("no binding for", x.Name())
		}
		if slices.Contains(mobToolBindings[x.Name()], "auto") != (x.Name() == "mobile_app" || x.Name() == "mobile_static") {
			t.Error("unexpected binding to auto:", x.Name())
		}
	}
	if got := s.mob().toolsFor(context.Background(), 0, s.mobileTools()); len(got) != len(s.mobileTools()) {
		t.Error("a chat keeps its tools")
	}
}

func TestMobileLease(t *testing.T) {
	h := (&Server{}).mob()
	h.tm = mobTiming{leaseWait: 60 * time.Millisecond, leaseIdle: time.Hour, poll: 5 * time.Millisecond}
	ctx := context.Background()
	a, b := mobHolder{key: "conv:1", label: "chat one"}, mobHolder{key: "conv:2", label: "chat two"}
	end, err := h.lease.acquire(ctx, a, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	end()
	var busy *mobBusyError
	if _, err := h.lease.acquire(ctx, b, 30*time.Millisecond); !errors.As(err, &busy) || !strings.Contains(err.Error(), "chat one") {
		t.Fatal("the second caller must learn who has the screen:", err)
	}
	h.lease.release(a.key)
	if end, err = h.lease.acquire(ctx, b, time.Second); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		_, err := h.lease.acquireFirst(ctx, mobHolder{key: "login:1"}, 2*time.Second)
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case <-got:
		t.Fatal("a running action must not be cut short")
	default:
	}
	end()
	if err := <-got; err != nil {
		t.Fatal("the sign-in goes next:", err)
	}
}

func TestMobileLeaseTurns(t *testing.T) {
	h := (&Server{}).mob()
	h.tm = mobTiming{leaseWait: time.Second, leaseIdle: time.Hour, leaseTurn: 60 * time.Millisecond, leaseGap: time.Hour, poll: 5 * time.Millisecond}
	ctx := context.Background()
	a, b := mobHolder{key: "conv:1"}, mobHolder{key: "conv:2"}
	use := func(w mobHolder, wait time.Duration) error {
		end, err := h.lease.acquire(ctx, w, wait)
		if err == nil {
			end()
		}
		return err
	}
	if use(a, 0) != nil {
		t.Fatal("the screen is free")
	}
	time.Sleep(80 * time.Millisecond)
	if use(a, 0) != nil || h.lease.lostTurn(a.key) {
		t.Fatal("nobody else wants it, so the turn goes on")
	}
	if err := use(b, time.Second); err != nil {
		t.Fatal("a long turn ends when somebody waits:", err)
	}
	if !h.lease.lostTurn(a.key) || h.lease.lostTurn(a.key) {
		t.Fatal("the first one learns it once")
	}
	end, err := h.lease.acquire(ctx, b, 0)
	if err != nil {
		t.Fatal(err)
	}
	if use(a, 100*time.Millisecond) == nil {
		t.Fatal("a running action must not be cut short")
	}
	end()
	if err := use(a, 0); err != nil {
		t.Fatal("who was turned away gets the next turn:", err)
	}
}

func TestMobileAgentSlips(t *testing.T) {
	c := mobTestCall()
	for in, want := range map[string]string{
		"." + c.pkg() + ".Main": c.pkg() + "/" + c.pkg() + ".Main",
		c.pkg() + ".Main":       c.pkg() + "/" + c.pkg() + ".Main",
		".ui.Main":              c.pkg() + "/.ui.Main",
		"Main":                  c.pkg() + "/.Main",
	} {
		if got, err := c.component(in); err != nil || got != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
	if got := mobLimited("am start -W -n a/b"); got != "timeout -k 2 12 cmd activity start -W -n a/b" || mobLimited("am broadcast -n a/b") != "am broadcast -n a/b" {
		t.Error("only a start that waits needs a limit:", got)
	}
	a := mobAttackReq{Action: "provider"}
	if a.scenarioInAction(); a.Action != "run" || a.Scenario != "provider" {
		t.Error(a.Action, a.Scenario)
	}
}

func TestMobileWeakProof(t *testing.T) {
	if !mobOnlyStarted([]mobile.AttackStepResult{{Kind: "start_activity", OK: true}, {Kind: "sleep", OK: true}}) ||
		mobOnlyStarted([]mobile.AttackStepResult{{Kind: "start_activity", OK: true}, {Kind: "provider_query", OK: true}}) {
		t.Error("only what was read back proves something")
	}
	for name, want := range map[string]string{
		"Cleartext storage of authentication credentials": "MASVS-STORAGE-1",
		"WebView accepts an untrusted certificate":        "MASVS-NETWORK-1",
		"Cleartext HTTP traffic":                          "MASVS-NETWORK-1",
		"WebView reads local files":                       "MASVS-PLATFORM-2",
		"Debuggable release build":                        "MASVS-RESILIENCE-4",
	} {
		if got := masvsOf(db.TaskFindingRef{Name: name}); got != want {
			t.Errorf("%s: %s, not %s", name, got, want)
		}
	}
}

func TestMobileRedaction(t *testing.T) {
	sec := []mobSecret{{value: `pa"ss'wörd`, name: "[password]"}}
	enc, _ := json.Marshal(map[string]string{"p": sec[0].value})
	for _, in := range []string{sec[0].value, string(enc), "echo " + mobQuote(sec[0].value)} {
		if out := mobRedact(in, sec); strings.Contains(out, "wörd") {
			t.Errorf("%q still shows it: %q", in, out)
		}
	}
	if out := mobMaskAll("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"); strings.Contains(out, "xyz0123") {
		t.Error(out)
	}
}

func TestMobileLoginWall(t *testing.T) {
	form, _ := mobLoginWall([]mobile.UINode{{Package: "com.app", Password: true, X2: 10}}, "com.app")
	_, button := mobLoginWall([]mobile.UINode{{Package: "com.app", Clickable: true, Text: "Sign in"}}, "com.app")
	other, _ := mobLoginWall([]mobile.UINode{{Package: "com.android.chrome", Password: true, X2: 10}}, "com.app")
	if !form || !button || other {
		t.Error(form, button, other)
	}
}

// fakeWebView is a device with one WebView of the app and one of another app.
type fakeWebView struct {
	mobile.Device
	addr string
}

func (f *fakeWebView) Shell(context.Context, string) (mobile.ShellResult, error) {
	return mobile.ShellResult{Stdout: "  PID NAME\n  700 com.app\n  900 com.other\n"}, nil
}
func (f *fakeWebView) WebViewSockets(context.Context) ([]string, error) {
	return []string{"localabstract:webview_devtools_remote_900", "localabstract:webview_devtools_remote_700", "localabstract:chrome_devtools_remote"}, nil
}
func (f *fakeWebView) Forward(_ context.Context, remote string) (string, func(), error) {
	if !strings.HasSuffix(remote, "_700") {
		return "", nil, errors.New("only the app's own pages may be opened: " + remote)
	}
	return f.addr, func() {}, nil
}

func TestMobileWebViewPages(t *testing.T) {
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/list" {
			// The page list comes from the app: its socket address is not to be trusted.
			_, _ = w.Write([]byte(`[{"id":"1","type":"page","url":"file:///a.html","title":"A","webSocketDebuggerUrl":"ws://evil.example/devtools/page/1"}]`))
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var m struct{ ID int }
			if conn.ReadJSON(&m) != nil {
				return
			}
			_ = conn.WriteJSON(map[string]any{"method": "Runtime.consoleAPICalled"})
			_ = conn.WriteJSON(map[string]any{"id": m.ID, "result": map[string]any{"result": map[string]any{"type": "string", "value": "hello"}}})
		}
	}))
	defer srv.Close()
	c := mobTestCall()
	pages, end, err := c.webPages(context.Background(), &fakeWebView{addr: strings.TrimPrefix(srv.URL, "http://")})
	if err != nil || len(pages) != 1 {
		t.Fatal(pages, err)
	}
	defer end()
	x, err := mobDial(context.Background(), pages[0])
	if err != nil {
		t.Fatal(err)
	}
	defer x.conn.Close()
	if out, err := x.eval(context.Background(), "1"); err != nil || out != "hello" {
		t.Fatal(out, err)
	}
}

func TestMobileReportEscapes(t *testing.T) {
	var b strings.Builder
	p := &mobRep{App: &db.MobileApp{Name: `<script>alert(1)</script>`}, Assess: &db.MobileAssessment{}, Report: &mobile.StaticReport{Permissions: []string{"<img src=x onerror=1>"}},
		Findings: []mobRepFinding{{Severity: "high", Name: "<b>x</b>", Evidence: "<script>"}}}
	if err := mobReportTmpl.Execute(&b, p); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Contains(s, "<script") || strings.Contains(s, "<img src=x") || strings.Contains(s, "<b>x</b>") {
		t.Error("text of the app must be escaped")
	}
}

func TestAttackVerdict(t *testing.T) {
	step := func(kind string, ok bool, out string) mobile.AttackStepResult {
		return mobile.AttackStepResult{Kind: kind, OK: ok, Output: out}
	}
	run := func(a mobAttackReq, res ...mobile.AttackStepResult) bool {
		var sp mobile.AttackSpec
		for _, r := range res {
			sp.Steps = append(sp.Steps, mobile.AttackStep{Kind: r.Kind})
		}
		return mobSucceeded(&a, sp, res)
	}
	provider := mobAttackReq{Scenario: "provider"}
	for name, c := range map[string]struct{ got, want bool }{
		"rows, but no file":      {run(provider, step("provider_query", true, "2 row(s); columns: id"), step("provider_open_file", false, "")), true},
		"no rows and no file":    {run(provider, step("provider_query", true, "0 row(s); columns: id"), step("provider_open_file", false, "")), false},
		"refused":                {run(provider, step("provider_query", false, "")), false},
		"only the file":          {run(provider, step("provider_query", false, ""), step("provider_open_file", true, "12 bytes")), true},
		"last step counts":       {run(mobAttackReq{Scenario: "custom"}, step("start_activity", true, ""), step("wait_intent", false, ""), step("sleep", true, "")), false},
		"the agent named a step": {run(mobAttackReq{Scenario: "custom", SuccessStep: []byte("0")}, step("start_activity", true, ""), step("wait_intent", false, "")), true},
		"nothing ran":            {run(mobAttackReq{Scenario: "call"}), false},
	} {
		if c.got != c.want {
			t.Errorf("%s: worked = %v", name, c.got)
		}
	}
}
