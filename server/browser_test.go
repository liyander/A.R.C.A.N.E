package server

import (
	"context"
	"encoding/json"
	"fmt"
	"image/gif"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/gorilla/websocket"
)

func TestBrowserURLAllowed(t *testing.T) {
	s := &Server{}
	for _, u := range []string{"https://example.com/x", "http://127.0.0.1:8080/", "about:blank", "data:text/html,<p>x</p>"} {
		if err := s.browserURLAllowed(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	for _, u := range []string{"file:///C:/Windows/win.ini", "chrome://settings", "javascript:alert(1)", "http://127.0.0.1:2705/api/tasks", "http://localhost:54329/", "http://[::1]:8788/"} {
		if err := s.browserURLAllowed(u); err == nil {
			t.Errorf("%s allowed", u)
		}
	}
}

const browserTestPage = `<!doctype html><title>Lab</title>
<h1>Search</h1><p>Find a post</p>
<form action="/s"><input name="q" placeholder="term"><button>Go</button></form>
<a href="/s?q=hi">example</a>
<button id="pop" onclick="alert('xss-'+document.domain)">Pop</button>
<script>console.log('ready')</script>`

// Drives a real headless Chrome through a page: snapshot refs, typing and
// submitting a form, a click that fires alert(), and eval. Skipped without a
// browser.
func TestBrowserDrivesPage(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/s" {
			_, _ = w.Write([]byte("<title>Results</title><p>Results for " + r.URL.Query().Get("q") + "</p>"))
			return
		}
		_, _ = w.Write([]byte(browserTestPage))
	}))
	defer ts.Close()
	s := &Server{}
	defer s.CloseBrowsers()
	browserDataDir.Store(t.TempDir())
	defer browserDataDir.Store("")
	ctx := context.Background()
	tab, err := s.browserTab(ctx)
	if err != nil {
		t.Fatal(err)
	}
	do := func(action string, a browserArgs) string {
		t.Helper()
		out, err := s.browserAction(ctx, tab, action, a)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return out
	}
	out := do("open", browserArgs{url: ts.URL})
	for _, want := range []string{"HTTP 200", "# Search", "Find a post", `input name="q" placeholder="term"`, `link "example" -> /s?q=hi`, "console: log: ready"} {
		if !strings.Contains(out, want) {
			t.Errorf("open: missing %q in\n%s", want, out)
		}
	}
	out = do("fill", browserArgs{selector: "input[name=q]", value: "canary123", submit: true})
	if !strings.Contains(out, "/s?q=canary123") {
		t.Errorf("fill+submit did not navigate:\n%s", out)
	}
	out = do("snapshot", browserArgs{})
	if !strings.Contains(out, "Results for canary123") {
		t.Errorf("snapshot after submit:\n%s", out)
	}
	do("back", browserArgs{})
	out = do("click", browserArgs{selector: "#pop"})
	if !strings.Contains(out, `dialog: alert("xss-127.0.0.1")`) {
		t.Errorf("click did not report the alert:\n%s", out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(browserProofs(0, 0)) == 0 {
		time.Sleep(200 * time.Millisecond)
	}
	if ps := browserProofs(0, 0); len(ps) != 1 || ps[0].Dialog != `alert("xss-127.0.0.1")` || !strings.HasPrefix(ps[0].Shot, "/api/evidence/screens/") {
		t.Errorf("proof screenshot not recorded: %+v", ps)
	}
	if evs := tab.eventsSince(0); !strings.Contains(fmt.Sprint(evs), "screenshot taken after") {
		t.Errorf("the agent is not told about the proof: %v", evs)
	}
	out = do("eval", browserArgs{code: "document.title + ':' + (1+2)"})
	if !strings.Contains(out, `"Lab:3"`) {
		t.Errorf("eval: %s", out)
	}
	if img := tab.grab(ctx); len(img) < 1000 {
		t.Errorf("frame too small: %d bytes", len(img))
	}
}

// The browser's observing actions may repeat; reopening one URL may not.
func TestLoopExemptBrowserObserve(t *testing.T) {
	for in, want := range map[string]bool{
		`{"action":"events","since":0}`:        true,
		`{"action":"snapshot"}`:                true,
		`{"action":"open","url":"https://x/"}`: false,
		`{"action":"click","ref":3}`:           false,
	} {
		if got := loopExemptCall("browser", []byte(in)); got != want {
			t.Errorf("%s: exempt=%v, want %v", in, got, want)
		}
	}
	if loopExemptCall("http_request", []byte(`{"action":"events"}`)) {
		t.Error("only the browser's actions are exempt")
	}
}

// Two tabs in one browser keep their own URL and title: a navigation in one
// (or in a frame it embeds) is not credited to the other.
func TestBrowserTabsKeepTheirOwnPage(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/framed" {
			_, _ = w.Write([]byte(`<title>Framed</title><p>inner</p>`))
			return
		}
		_, _ = w.Write([]byte(`<title>` + strings.TrimPrefix(r.URL.Path, "/") + `</title><iframe src="/framed"></iframe>`))
	}))
	defer ts.Close()
	s := &Server{}
	defer s.CloseBrowsers()
	ctxA := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 9001, IntentID: 1})
	ctxB := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 9001, IntentID: 2})
	a, err := s.browserTab(ctxA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.browserTab(ctxB)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two intents share a tab")
	}
	if _, err := s.browserAction(ctxA, a, "open", browserArgs{url: ts.URL + "/alpha"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.browserAction(ctxB, b, "open", browserArgs{url: ts.URL + "/beta"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // title refresh
	ia, ib := a.info(), b.info()
	if !strings.HasSuffix(ia["url"].(string), "/alpha") || !strings.HasSuffix(ib["url"].(string), "/beta") {
		t.Errorf("urls crossed: a=%v b=%v", ia["url"], ib["url"])
	}
	if ia["title"] != "alpha" || ib["title"] != "beta" {
		t.Errorf("titles: a=%v b=%v", ia["title"], ib["title"])
	}
}

// Drives the live-view input endpoint the way the AI browser page does:
// wheel scrolling, a click that focuses an input, typing, Enter, navigation,
// back and reload. Skipped without a browser.
func TestBrowserOperatorInput(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/s":
			_, _ = w.Write([]byte("<title>Results</title><p>Results for " + r.URL.Query().Get("q") + "</p>"))
		case "/two":
			_, _ = w.Write([]byte("<title>Two</title><p>second page</p>"))
		default:
			_, _ = w.Write([]byte(`<title>Tall</title><style>body{margin:0}input{position:fixed;left:0;top:0;width:400px;height:80px}</style>
<form action="/s"><input name="q"></form><div style="height:5000px"></div>`))
		}
	}))
	defer ts.Close()
	s := &Server{}
	defer s.CloseBrowsers()
	browserDataDir.Store(t.TempDir())
	defer browserDataDir.Store("")
	ctx := context.Background()
	tab, err := s.browserTab(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.browserAction(ctx, tab, "open", browserArgs{url: ts.URL}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tabs/{id}/input", s.browserInputAPI)
	send := func(body string) {
		t.Helper()
		start := time.Now()
		req := httptest.NewRequest("POST", "/tabs/"+tab.id+"/input", strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
		t.Logf("%-60s %v", body, time.Since(start).Round(time.Millisecond))
	}
	eval := func(js string) string {
		t.Helper()
		out, err := s.browserAction(ctx, tab, "eval", browserArgs{code: js})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	waitFor := func(js, want string) {
		t.Helper()
		var out string
		for i := 0; i < 40; i++ {
			if out = eval(js); strings.Contains(out, want) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: want %q, got %s", js, want, out)
	}
	send(`{"type":"scroll","x":0.5,"y":0.5,"dy":600}`)
	waitFor(`String(window.scrollY)`, "600")
	send(`{"type":"scroll","x":0.5,"y":0.5,"dx":0,"dy":-600}`)
	waitFor(`String(window.scrollY)`, "0")
	send(`{"type":"click","x":0.05,"y":0.03}`)
	waitFor(`document.activeElement.name`, "q")
	send(`{"type":"type","text":"canary"}`)
	send(`{"type":"key","key":"Space"}`)
	send(`{"type":"type","text":"x"}`)
	waitFor(`document.activeElement.value`, "canary x")
	send(`{"type":"key","key":"Enter"}`)
	waitFor(`document.title`, "Results")
	send(`{"type":"navigate","url":"` + ts.URL + `/two"}`)
	waitFor(`document.title`, "Two")
	send(`{"type":"back"}`)
	waitFor(`document.title`, "Results")
	send(`{"type":"reload"}`)
	waitFor(`document.body.innerText`, "Results for canary x")
}

// The AI browser copilot runs outside any task, so tools that need a task_id
// are hidden from it.
func TestRequiresTaskID(t *testing.T) {
	s := &Server{}
	seen := map[string]bool{}
	for _, tl := range s.researchFeatureTools() {
		seen[tl.Name()] = requiresTaskID(tl)
	}
	for _, name := range []string{"task_asvs_coverage", "engagement_policy"} {
		if !seen[name] {
			t.Errorf("%s should need a task id", name)
		}
	}
	for _, tl := range s.browserTools() {
		if requiresTaskID(tl) {
			t.Errorf("%s should not need a task id", tl.Name())
		}
	}
}

// The AI browser's WebSocket: a frame arrives at once, input sent up the same
// socket is applied, a fresh frame follows, and other sites are refused.
func TestBrowserWebSocket(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<title>Tall</title><div style="height:5000px;background:linear-gradient(red,blue)"></div>`))
	}))
	defer page.Close()
	s := &Server{}
	defer s.CloseBrowsers()
	browserDataDir.Store(t.TempDir())
	defer browserDataDir.Store("")
	ctx := context.Background()
	tab, err := s.browserTab(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.browserAction(ctx, tab, "open", browserArgs{url: page.URL}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tabs/{id}/ws", s.browserWSAPI)
	ws := httptest.NewServer(mux)
	defer ws.Close()
	u := "ws" + strings.TrimPrefix(ws.URL, "http") + "/tabs/" + tab.id + "/ws"

	if _, _, err := websocket.DefaultDialer.Dial(u, http.Header{"Origin": {"https://evil.example"}}); err == nil {
		t.Fatal("cross-site origin accepted")
	}
	conn, _, err := websocket.DefaultDialer.Dial(u, http.Header{"Origin": {ws.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	next := func() []byte {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			kind, b, err := conn.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			if kind == websocket.TextMessage {
				t.Fatalf("error from socket: %s", b)
			}
			if len(b) < 2 || b[0] != 0xff || b[1] != 0xd8 {
				t.Fatalf("not a JPEG: % x", b[:4])
			}
			return b
		}
	}
	next()
	start := time.Now()
	if err := conn.WriteJSON(map[string]any{"type": "scroll", "x": 0.5, "y": 0.5, "dy": 700}); err != nil {
		t.Fatal(err)
	}
	next()
	t.Logf("scroll to new frame: %v", time.Since(start).Round(time.Millisecond))
	for i := 0; i < 30; i++ {
		out, _ := s.browserAction(ctx, tab, "eval", browserArgs{code: "String(window.scrollY)"})
		if strings.Contains(out, "700") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("scroll over the socket was not applied")
}

// An alert on a page that is changing is saved as a GIF clip beside the proof
// screenshot, even though nobody was watching the tab.
func TestBrowserProofClip(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<title>Anim</title><style>@keyframes c{from{background:red}to{background:blue}}
div{height:300px;animation:c .4s infinite alternate}</style><div></div>
<script>setTimeout(function(){alert('clip-proof')},1500)</script>`))
	}))
	defer page.Close()
	dir := t.TempDir()
	s := &Server{}
	defer s.CloseBrowsers()
	browserDataDir.Store(dir)
	defer browserDataDir.Store("")
	ctx := context.Background()
	tab, err := s.browserTab(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.browserAction(ctx, tab, "open", browserArgs{url: page.URL}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && len(browserProofs(0, 0)) == 0 {
		time.Sleep(200 * time.Millisecond)
	}
	ps := browserProofs(0, 0)
	if len(ps) != 1 || !strings.HasPrefix(ps[0].Clip, "/api/evidence/clips/") {
		t.Fatalf("no clip: %+v", ps)
	}
	f, err := os.Open(filepath.Join(dir, "evidence", "clips", strings.TrimPrefix(ps[0].Clip, "/api/evidence/clips/")))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g, err := gif.DecodeAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Image) < 3 {
		t.Fatalf("clip has %d frames", len(g.Image))
	}
	t.Logf("clip: %d frames, %dx%d", len(g.Image), g.Image[0].Bounds().Dx(), g.Image[0].Bounds().Dy())
}

// The AI browser's page tools: request log, replay with the page's cookies,
// element picker, and recording a login as macro steps with the password
// replaced by {{password}}.
func TestBrowserDevtoolsAndFlow(t *testing.T) {
	if testing.Short() || findBrowser() == "" {
		t.Skip("no Chrome or Edge")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/login":
			_ = r.ParseForm()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s-" + r.Form.Get("user")})
			_, _ = w.Write([]byte("<title>Home</title>welcome " + r.Form.Get("user")))
		case "/whoami":
			c, _ := r.Cookie("sid")
			v := ""
			if c != nil {
				v = c.Value
			}
			_, _ = w.Write([]byte("cookie=" + v + " method=" + r.Method))
		default:
			_, _ = w.Write([]byte(`<title>Login</title><style>body{margin:0}input{display:block;width:400px;height:60px}</style>
<form method=post action=/login><input id=u name=user><input id=p name=password type=password><button>Sign in</button></form>`))
		}
	}))
	defer ts.Close()
	s := &Server{}
	defer s.CloseBrowsers()
	browserDataDir.Store(t.TempDir())
	defer browserDataDir.Store("")
	ctx := context.Background()
	tab, err := s.browserTab(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.browserAction(ctx, tab, "open", browserArgs{url: ts.URL}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tabs/{id}/input", s.browserInputAPI)
	mux.HandleFunc("POST /tabs/{id}/flow", s.browserFlowAPI)
	mux.HandleFunc("POST /tabs/{id}/inspect", s.browserInspectAPI)
	mux.HandleFunc("POST /tabs/{id}/replay", s.browserReplayAPI)
	mux.HandleFunc("GET /tabs/{id}/devtools", s.browserDevtoolsAPI)
	mux.HandleFunc("GET /tabs/{id}/requests/{rid}", s.browserRequestAPI)
	call := func(method, path, body string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, "/tabs/"+tab.id+path, strings.NewReader(body)))
		if rec.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	// inputs are 60px tall at the top of an 800px view: user at y≈30, password at y≈90
	if out := call("POST", "/inspect", `{"x":0.1,"y":0.11}`); !strings.Contains(out, `"selector":"#p"`) || !strings.Contains(out, `"type":"password"`) {
		t.Fatalf("inspect: %s", out)
	}
	call("POST", "/flow", `{"action":"start"}`)
	call("POST", "/input", `{"type":"click","x":0.1,"y":0.035}`)
	call("POST", "/input", `{"type":"type","text":"alice"}`)
	call("POST", "/input", `{"type":"click","x":0.1,"y":0.11}`)
	call("POST", "/input", `{"type":"type","text":"hunter2"}`)
	call("POST", "/input", `{"type":"key","key":"Enter"}`)
	for i := 0; i < 40 && !strings.Contains(tab.info()["title"].(string), "Home"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	out := call("POST", "/flow", `{"action":"stop"}`)
	if strings.Contains(out, "hunter2") {
		t.Fatalf("the password was stored: %s", out)
	}
	for _, want := range []string{`"method":"POST"`, `/login`, `user=alice`, `password={{password}}`, `"text":"{{password}}"`, `"selector":"#u"`} {
		if !strings.Contains(out, want) {
			t.Errorf("flow: missing %s in %s", want, out)
		}
	}
	dev := call("GET", "/devtools", "")
	if !strings.Contains(dev, `"method":"POST"`) || !strings.Contains(dev, "/login") {
		t.Fatalf("devtools: %s", dev)
	}
	var d struct {
		Requests []struct{ ID, URL, Method string } `json:"requests"`
	}
	_ = json.Unmarshal([]byte(dev), &d)
	for _, r := range d.Requests {
		if r.Method == "POST" {
			if det := call("GET", "/requests/"+r.ID, ""); !strings.Contains(det, "welcome alice") || !strings.Contains(det, "password=hunter2") {
				t.Errorf("request detail: %s", det)
			}
		}
	}
	rep := call("POST", "/replay", `{"method":"PUT","url":"`+ts.URL+`/whoami"}`)
	if !strings.Contains(rep, "cookie=s-alice method=PUT") {
		t.Fatalf("replay did not carry the page's cookie: %s", rep)
	}
}
