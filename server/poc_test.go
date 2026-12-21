package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseReqHeadersDropsHopByHop(t *testing.T) {
	h := parseReqHeaders("POST /login HTTP/1.1\r\nHost: x\r\nCookie: session=abc\r\nContent-Length: 9\r\nAccept-Encoding: gzip\r\nContent-Type: application/x-www-form-urlencoded")
	if h["Cookie"] != "session=abc" || h["Content-Type"] == "" {
		t.Fatalf("kept wrong headers: %v", h)
	}
	for _, k := range []string{"Host", "Content-Length", "Accept-Encoding"} {
		if _, ok := h[k]; ok {
			t.Fatalf("%s should be dropped: %v", k, h)
		}
	}
}

func TestPickIndicatorPrefersLeakedValue(t *testing.T) {
	f := &findingRow{Summary: `UNION query returned the banner "Oracle Database 11g Express Edition" and payload 'UNION SELECT banner'`}
	ex := rawExchange{URL: "https://x/filter?category=' UNION SELECT banner,NULL FROM v$version--",
		RespRaw: "HTTP/1.1 200 OK\n\n<td>UNION SELECT banner</td><th>Oracle Database 11g Express Edition Release 11.2</th>"}
	if got := pickIndicator(f, ex); got != "Oracle Database 11g Express Edition" {
		t.Fatalf("indicator = %q", got)
	}
}

// The generated script is real, runnable Python: it replays the captured
// request and exits 0 only when the indicator comes back.
func TestGeneratedPoCReproducesAndFails(t *testing.T) {
	py, pre, _, err := findInterpreter("python")
	if err != nil {
		t.Skip(err)
	}
	var vulnerable atomic.Bool
	vulnerable.Store(true)
	var gotCookie, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 200)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		gotCookie = r.Header.Get("Cookie")
		if vulnerable.Load() && strings.Contains(r.URL.RawQuery, "UNION") {
			_, _ = w.Write([]byte("<table><th>Oracle Database 11g Express Edition</th></table>"))
			return
		}
		_, _ = w.Write([]byte("<table>no rows</table>"))
	}))
	defer srv.Close()

	f := &findingRow{ID: 42, TaskID: 7, Title: `UNION SQLi "leaks" version`, Summary: `banner "Oracle Database 11g Express Edition" returned`}
	ex := rawExchange{Role: "proof", Method: "POST", URL: srv.URL + "/filter?category=Gifts'+UNION+SELECT+banner,NULL+FROM+v$version--",
		ReqHead: "POST /filter HTTP/1.1\nHost: lab\nCookie: session=s1\nContent-Type: text/plain", ReqBody: "x=1\n\"quoted\" \\ back",
		Status: 200, RespRaw: "HTTP/1.1 200 OK\n\n<th>Oracle Database 11g Express Edition</th>"}
	ind := pickIndicator(f, ex)
	script := buildPoCScript(f, []rawExchange{ex}, ind)
	path := filepath.Join(t.TempDir(), "poc.py")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func() (int, string) {
		cmd := exec.Command(py, append(append([]string{}, pre...), path)...)
		cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		return 0, string(out)
	}
	code, out := run()
	if code != 0 || !strings.Contains(out, "REPRODUCED") {
		t.Fatalf("expected reproduced, exit %d:\n%s\n---script---\n%s", code, out, script)
	}
	if gotCookie != "session=s1" || gotBody != "x=1\n\"quoted\" \\ back" {
		t.Fatalf("request not replayed faithfully: cookie=%q body=%q", gotCookie, gotBody)
	}
	vulnerable.Store(false) // "fixed"
	code, out = run()
	if code != 1 || !strings.Contains(out, "NOT REPRODUCED") {
		t.Fatalf("expected not reproduced after fix, exit %d:\n%s", code, out)
	}
}

// A clickjacking finding has no request to replay: its PoC checks that the
// page can be framed, and stops reproducing once framing is refused.
func TestFramingPoCScript(t *testing.T) {
	py, pre, _, err := findInterpreter("python")
	if err != nil {
		t.Skip(err)
	}
	var protect atomic.Value
	protect.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch protect.Load().(string) {
		case "xfo":
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		case "csp":
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		}
		_, _ = w.Write([]byte(`<form action="/my-account/delete"><button>Delete account</button></form>`))
	}))
	defer srv.Close()

	f := &findingRow{ID: 8, TaskID: 15, Title: "Clickjacking to Account Deletion",
		Evidence: "an iframe of the target /my-account page with opacity set to 0.0001 ... no frame-busting headers (like X-Frame-Options)"}
	if !isFramingFinding(f) {
		t.Fatal("not recognised as clickjacking")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "poc.py")
	if err := os.WriteFile(path, []byte(buildFramingPoCScript(f, srv.URL+"/my-account")), 0o600); err != nil {
		t.Fatal(err)
	}
	demo := filepath.Join(dir, "demo.html")
	run := func() (int, string) {
		cmd := exec.Command(py, append(append([]string{}, pre...), path, "--html", demo)...)
		cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatalf("run: %v\n%s", err, out)
		}
		return 0, string(out)
	}
	if code, out := run(); code != 0 || !strings.Contains(out, "REPRODUCED") {
		t.Fatalf("framable page: exit %d\n%s", code, out)
	}
	if b, err := os.ReadFile(demo); err != nil || !strings.Contains(string(b), `<iframe src="`+srv.URL+`/my-account"`) {
		t.Fatalf("demo page: %v %s", err, b)
	}
	for _, p := range []string{"xfo", "csp"} {
		protect.Store(p)
		if code, out := run(); code != 1 {
			t.Fatalf("%s: exit %d\n%s", p, code, out)
		}
	}
}
