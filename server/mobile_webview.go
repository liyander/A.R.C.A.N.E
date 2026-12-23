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
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Pages inside the app. A WebView with debugging on can be read and driven over
// its developer socket. Only sockets of the app's own processes are used, and
// the browser's while a test page of ours is open in it.

type mobPage struct {
	ID, Title, URL, Type string
	WS                   string `json:"webSocketDebuggerUrl"`
	browser              bool
	addr                 string
}

var mobSocketPID = regexp.MustCompile(`_(\d+)$`)

// webPages lists the open pages. The returned function closes the connections.
func (c *mobCall) webPages(ctx context.Context, d mobile.Device) ([]mobPage, func(), error) {
	fw, ok := d.(mobile.Forwarder)
	if !ok {
		return nil, nil, errors.New("this device cannot reach WebViews")
	}
	socks, err := fw.WebViewSockets(ctx)
	if err != nil {
		return nil, nil, err
	}
	ps, err := d.Shell(ctx, "ps -A -o PID,NAME")
	if err != nil {
		return nil, nil, err
	}
	own := map[string]bool{}
	for _, l := range strings.Split(ps.Stdout, "\n") {
		if f := strings.Fields(l); len(f) == 2 && (f[1] == c.pkg() || strings.HasPrefix(f[1], c.pkg()+":")) {
			own[f[0]] = true
		}
	}
	var closers []func()
	end := func() {
		for _, f := range closers {
			f()
		}
	}
	var out []mobPage
	for _, s := range socks {
		browser := false
		if m := mobSocketPID.FindStringSubmatch(s); m == nil || !own[m[1]] {
			if browser = strings.Contains(s, ":chrome_devtools_remote") || strings.Contains(s, "webview_shell"); !browser || !c.frontAllowed("com.android.chrome") {
				continue
			}
		}
		addr, stop, err := fw.Forward(ctx, s)
		if err != nil {
			continue
		}
		closers = append(closers, stop)
		pages, err := mobDevtoolsList(ctx, addr)
		if err != nil {
			continue
		}
		for _, p := range pages {
			if p.Type != "page" && p.Type != "" && p.Type != "webview" {
				continue
			}
			p.addr, p.browser = addr, browser
			out = append(out, p)
		}
	}
	return out, end, nil
}

func mobDevtoolsList(ctx context.Context, addr string) ([]mobPage, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/json/list", nil)
	if err != nil {
		return nil, err
	}
	// A direct connection: the proxy settings are for targets.
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var pages []mobPage
	err = json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&pages)
	return pages, err
}

// mobCDP is one conversation with a page.
type mobCDP struct {
	conn *websocket.Conn
	id   int
}

func mobDial(ctx context.Context, p mobPage) (*mobCDP, error) {
	u, err := url.Parse(p.WS)
	if err != nil || !strings.HasPrefix(u.Path, "/devtools/") {
		return nil, errors.New("another debugger is attached to this page")
	}
	dl := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	conn, res, err := dl.DialContext(ctx, "ws://"+p.addr+u.Path, nil) // always our own forward, whatever the page list says
	if res != nil && res.Body != nil {
		res.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("the page did not answer: %w", err)
	}
	conn.SetReadLimit(8 << 20)
	return &mobCDP{conn: conn}, nil
}

func (x *mobCDP) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	x.id++
	end := time.Now().Add(20 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(end) {
		end = t
	}
	_ = x.conn.SetWriteDeadline(end)
	_ = x.conn.SetReadDeadline(end)
	stop := context.AfterFunc(ctx, func() { x.conn.Close() })
	defer stop()
	if err := x.conn.WriteJSON(map[string]any{"id": x.id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	for {
		var m struct {
			ID     int
			Result json.RawMessage
			Error  *struct{ Message string }
		}
		if err := x.conn.ReadJSON(&m); err != nil {
			return nil, fmt.Errorf("the page did not answer in time (a dialog may be open): %w", err)
		}
		if m.ID != x.id {
			continue
		}
		if m.Error != nil {
			return nil, errors.New(m.Error.Message)
		}
		return m.Result, nil
	}
}

func (x *mobCDP) eval(ctx context.Context, js string) (string, error) {
	raw, err := x.call(ctx, "Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true, "awaitPromise": true, "userGesture": true, "timeout": 15000})
	if err != nil {
		return "", err
	}
	var r struct {
		Result struct {
			Type, Description string
			Value             json.RawMessage
		}
		ExceptionDetails *struct {
			Text      string
			Exception struct{ Description string }
		}
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", err
	}
	if e := r.ExceptionDetails; e != nil {
		return "", errors.New("the script failed: " + nz(e.Exception.Description, e.Text))
	}
	var s string
	if json.Unmarshal(r.Result.Value, &s) == nil && r.Result.Type == "string" {
		return s, nil
	}
	if len(r.Result.Value) > 0 {
		return string(r.Result.Value), nil
	}
	return nz(r.Result.Description, r.Result.Type), nil
}

// mobInspectJS describes a page. Values are left out: names are enough to judge it.
const mobInspectJS = `(() => {
  const known = new Set(['chrome','external','visualViewport','styleMedia','clientInformation','navigator','console']);
  const bridges = [];
  for (const k of Object.keys(window)) {
    try {
      const v = window[k];
      if (!v || typeof v !== 'object' || known.has(k) || v instanceof EventTarget || Object.prototype.toString.call(v) !== '[object Object]') continue;
      const names = []; for (const m in v) if (typeof v[m] === 'function' && /\[native code\]/.test(Function.prototype.toString.call(v[m]))) names.push(m);
      if (names.length) bridges.push({ name: k, methods: names.slice(0, 40) });
    } catch (e) {}
  }
  const keys = s => { try { return Object.keys(window[s]).slice(0, 40) } catch (e) { return ['(blocked)'] } };
  const csp = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
  return JSON.stringify({
    url: location.href, origin: location.origin, title: document.title, bridges,
    forms: [...document.forms].slice(0, 10).map(f => ({ action: f.action, method: f.method, fields: [...f.elements].map(e => (e.name || e.id) + ':' + e.type).slice(0, 20) })),
    scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 25),
    frames: [...document.querySelectorAll('iframe')].map(f => f.src).slice(0, 10),
    local_storage: keys('localStorage'), session_storage: keys('sessionStorage'),
    cookies: (() => { try { return document.cookie.split(';').map(c => c.split('=')[0].trim()).filter(Boolean) } catch (e) { return [] } })(),
    csp: csp ? csp.content : ''
  });
})()`

func (h *mobHub) toolWebView() actool.CoreTool {
	return h.tool(false, "mobile_webview",
		"The web pages inside the app. Actions: list (open pages); inspect {page} (address, JavaScript bridges with their methods, forms, storage); "+
			"eval {page, code} (run JavaScript in the page, e.g. call a bridge method); navigate {page, url} (your exploit_server page or a confirmed host). "+
			"This works through the WebView's debug socket, so it shows what a page in there could do: to prove a finding, reach the same with a link or mobile_attack. "+
			"No pages although one is on the screen? Start mobile_hook with webview and open the page again.",
		map[string]any{
			"action": mobEnum("What to do", "list", "inspect", "eval", "navigate"),
			"page":   intParam("Number from list (default 1)"),
			"code":   strParam("eval: JavaScript. The value of the last expression comes back; promises are awaited"),
			"url":    strParam("navigate: the address"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action, Code, URL string
				Page              json.RawMessage
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			d, done, err := c.screen(ctx)
			if err != nil {
				return "", err
			}
			defer done()
			pages, end, err := c.webPages(ctx, d)
			if err != nil {
				return "", err
			}
			defer end()
			if len(pages) == 0 {
				return "No debuggable web page is open in the app. That WebView debugging is off is good practice, not a problem. " +
					"To look inside anyway: mobile_hook start with script webview, open the page again, then list.", nil
			}
			if a.Action == "" || a.Action == "list" {
				var b strings.Builder
				for i, p := range pages {
					where := "app"
					if p.browser {
						where = "browser"
					}
					fmt.Fprintf(&b, "%d. [%s] %s  %s\n", i+1, where, mobMaskAll(p.URL), clip(mobOneLine(p.Title), 80))
				}
				return b.String(), nil
			}
			n := int(parseProfileID(a.Page))
			if n == 0 {
				n = 1
			}
			if n < 1 || n > len(pages) {
				return "", fmt.Errorf("there are %d pages: action list shows them", len(pages))
			}
			p := pages[n-1]
			x, err := mobDial(ctx, p)
			if err != nil {
				return "", err
			}
			defer x.conn.Close()
			switch a.Action {
			case "inspect":
				out, err := x.eval(ctx, mobInspectJS)
				if err != nil {
					return "", err
				}
				return c.inspectText(out), nil
			case "eval":
				if strings.TrimSpace(a.Code) == "" {
					return "", errors.New("give code: the JavaScript to run")
				}
				// The page may have moved on since the list was read.
				at, err := x.eval(ctx, "location.href")
				if err != nil {
					return "", err
				}
				if !c.pageAllowed(at) {
					return "", fmt.Errorf("this page is from %s, which is not in scope. Only look at it (inspect)", mobPageHost(at))
				}
				if err := c.checkHosts(a.Code); err != nil {
					return "", err
				}
				since := time.Now()
				out, err := x.eval(ctx, a.Code)
				if err != nil {
					return "", err
				}
				c.event("tool", "Ran JavaScript in the page %s", clip(mobMaskAll(at), 200))
				return "Result: " + clip(mobMaskAll(out), 8000) + c.crashNote(ctx, d, since), nil
			case "navigate":
				u, err := url.Parse(strings.TrimSpace(a.URL))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return "", errors.New("give url: a whole http or https address")
				}
				if !c.hostConfirmed(u.String()) && !h.ownHost(u.String()) {
					return "", fmt.Errorf("%s is not in scope: use an exploit_server page or %s", u.Host, c.scopeText())
				}
				if _, err := x.call(ctx, "Page.navigate", map[string]any{"url": u.String()}); err != nil {
					return "", err
				}
				h.pause(ctx, 3*h.tm.settle)
				out, err := x.eval(ctx, mobInspectJS)
				if err != nil {
					return "", err
				}
				c.event("tool", "Opened %s inside the app's WebView", clip(u.String(), 200))
				return "You moved the page yourself, so this proves only what a page from there can do: show with a link or an intent that an attacker gets it to load.\n" + c.inspectText(out), nil
			}
			return "", errors.New("action must be list, inspect, eval or navigate")
		})
}

func mobPageHost(link string) string {
	if u, err := url.Parse(link); err == nil && u.Host != "" {
		return u.Host
	}
	return clip(link, 80)
}

// pageAllowed: scripts run in pages from the app itself, ours, or a confirmed host.
func (c *mobCall) pageAllowed(link string) bool {
	u, err := url.Parse(link)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "file", "content", "about", "data", "":
		return true
	case "http", "https":
		host := strings.ToLower(u.Hostname())
		return host == "appassets.androidplatform.net" || host == "localhost" || host == "127.0.0.1" || c.hostConfirmed(link) || c.h.ownHost(link)
	}
	// blob: and custom schemes the app serves itself
	return u.Scheme != "blob" || c.pageAllowed(u.Opaque)
}

func (c *mobCall) inspectText(raw string) string {
	var p struct {
		URL, Origin, Title, CSP string
		Bridges                 []struct {
			Name    string
			Methods []string
		}
		Forms []struct {
			Action, Method string
			Fields         []string
		}
		Scripts, Frames, Cookies []string
		Local                    []string `json:"local_storage"`
		Session                  []string `json:"session_storage"`
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return clip(mobMaskAll(raw), 4000)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Address: %s\nTitle: %s\n", mobMaskAll(p.URL), clip(mobOneLine(p.Title), 100))
	if len(p.Bridges) == 0 {
		b.WriteString("JavaScript bridges: none seen\n")
	}
	for _, x := range p.Bridges {
		fmt.Fprintf(&b, "JavaScript bridge %s: %s\n", x.Name, strings.Join(x.Methods, ", "))
	}
	for _, f := range p.Forms {
		fmt.Fprintf(&b, "Form %s %s: %s\n", f.Method, mobMaskAll(f.Action), strings.Join(f.Fields, ", "))
	}
	line := func(name string, v []string) {
		if len(v) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", name, clip(mobMaskAll(strings.Join(v, ", ")), 1500))
		}
	}
	line("Scripts", p.Scripts)
	line("Frames", p.Frames)
	line("Cookies readable by scripts", p.Cookies)
	line("localStorage keys", p.Local)
	line("sessionStorage keys", p.Session)
	if p.CSP != "" {
		b.WriteString("Content policy: " + clip(p.CSP, 400) + "\n")
	}
	return b.String()
}
