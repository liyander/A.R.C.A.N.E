package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
	"github.com/chromedp/chromedp"
)

func init() {
	automationBindings["browser"] = []string{"worker", "mainagent", "auto", verifierAgentKey, pocAgentKey}
}

func (s *Server) browserTools() []actool.CoreTool { return []actool.CoreTool{s.toolBrowser()} }

const browserToolDesc = `A real headless Chrome you drive directly, for what curl cannot show: JavaScript-built pages, DOM XSS, clickjacking and framing, multi-step logins, anything that needs a page to run.
Its traffic goes through the ARCANE proxy and is recorded. Each worker gets its own tab; cookies are shared across the task.
Actions:
- open {url}: load a page; returns status and a snapshot.
- snapshot {max_chars}: the page as text, with [n] refs on links, buttons and inputs.
- click {ref | selector}: a real mouse click.
- fill {ref | selector, value, submit}: type into an input (replaces its content), choose a select option, or tick a checkbox. submit=true presses Enter after.
- press {key}: Enter, Tab, Escape, Backspace, Arrow*, or one character.
- eval {code}: run a JavaScript expression in the page and return its JSON value (a Promise is awaited).
- wait {text | selector, timeout_ms}: until the text or element appears.
- screenshot {full_page}: save a PNG as evidence; returns its URL for the finding.
- events {since}: dialogs (alert, confirm, prompt), console messages, JS errors and navigations.
- back, close.
Every step reports new events. An alert() that fires shows as a dialog event, which is the proof of XSS: put it in the finding with a screenshot.`

func (s *Server) toolBrowser() actool.CoreTool {
	return wrTool("browser", browserToolDesc,
		objSchema(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"open", "snapshot", "click", "fill", "press", "eval", "wait", "screenshot", "events", "back", "close"}},
			"url":        strParam("open: the URL"),
			"ref":        intParam("click/fill: the [n] from the last snapshot"),
			"selector":   strParam("click/fill/wait: a CSS selector, when there is no ref"),
			"value":      strParam("fill: the text or option"),
			"submit":     map[string]any{"type": "boolean", "description": "fill: press Enter after typing"},
			"key":        strParam("press: the key"),
			"code":       strParam("eval: the JavaScript expression"),
			"text":       strParam("wait: text to wait for"),
			"timeout_ms": intParam("wait: how long, default 10000, at most 30000"),
			"max_chars":  intParam("open/snapshot: snapshot size, default 6000"),
			"full_page":  map[string]any{"type": "boolean", "description": "screenshot: the whole page, not just the view"},
			"account":    map[string]any{"type": "string", "description": "AI browser copilot only: \"b\" acts in the second account's browser (another signed-in user), for access-control checks. Default: the operator's main account"},
			"since":      intParam("events: only events after this seq"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action, URL, Selector, Value, Key, Code, Text, Account string
				Ref, TimeoutMS, MaxChars, Since                        json.RawMessage
				Submit, FullPage                                       bool
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.Action = strings.ToLower(strings.TrimSpace(a.Action))
			if a.Action == "close" {
				if s.isPilotRun(ctx) {
					return actool.Text("the operator's tabs stay open; nothing closed"), nil
				}
				if t := currentBrowserTab(ctx); t != nil {
					closeBrowserTab(t.id)
				}
				return actool.Text("tab closed"), nil
			}
			if a.Account != "" && s.isPilotRun(ctx) {
				ctx = withOperatorAcct(ctx, a.Account) // the copilot acting as the second user
			}
			t, err := s.browserTab(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			t.act.Lock()
			defer t.act.Unlock()
			defer t.touch()
			out, err := s.browserAction(ctx, t, a.Action, browserArgs{
				url: a.URL, selector: a.Selector, value: a.Value, key: a.Key, code: a.Code, text: a.Text,
				ref: int(parseProfileID(a.Ref)), timeoutMS: int(parseProfileID(a.TimeoutMS)), maxChars: int(parseProfileID(a.MaxChars)),
				since: parseProfileID(a.Since), submit: a.Submit, fullPage: a.FullPage,
			})
			if err != nil {
				return actool.Errorf(browserErr(err)), nil
			}
			return actool.Text(out), nil
		})
}

type browserArgs struct {
	url, selector, value, key, code, text string
	ref, timeoutMS, maxChars              int
	since                                 int64
	submit, fullPage                      bool
}

// currentBrowserTab finds the caller's tab without starting anything.
func currentBrowserTab(ctx context.Context) *browserTab {
	procKey, _, name := browserKeys(ctx)
	m := browsers
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.procs[procKey]; p != nil {
		for _, t := range p.tabs {
			if t.name == name {
				return t
			}
		}
	}
	return nil
}

func browserErr(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "context deadline exceeded"):
		return "the browser step timed out (the page may still be loading: try snapshot or wait)"
	case strings.Contains(msg, "net::ERR_"):
		return "the page failed to load: " + msg
	}
	return msg
}

func (s *Server) browserAction(ctx context.Context, t *browserTab, action string, a browserArgs) (string, error) {
	seq := t.curSeq()
	var b strings.Builder
	withSnap := false
	switch action {
	case "open":
		if strings.TrimSpace(a.url) == "" {
			return "", fmt.Errorf("open needs url")
		}
		if err := s.browserURLAllowed(a.url); err != nil {
			return "", err
		}
		status, err := t.navigate(ctx, a.url)
		if err != nil {
			return "", err
		}
		if status > 0 {
			fmt.Fprintf(&b, "HTTP %d\n", status)
		}
		withSnap = true
	case "snapshot":
		withSnap = true
	case "click":
		loc, err := t.locate(ctx, a.ref, a.selector)
		if err != nil {
			return "", err
		}
		if err := t.mouseClick(ctx, loc.X, loc.Y); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "clicked %s", loc.Tag)
		if loc.Covered != "" {
			fmt.Fprintf(&b, " (the click landed on %s, which covers it)", loc.Covered)
		}
		b.WriteString("\n")
		t.settle(ctx)
	case "fill":
		if err := t.fill(ctx, a.ref, a.selector, a.value); err != nil {
			return "", err
		}
		b.WriteString("filled\n")
		if a.submit {
			if err := t.pressKey(ctx, "Enter"); err != nil {
				return "", err
			}
			b.WriteString("pressed Enter\n")
			t.settle(ctx)
		}
	case "press":
		if err := t.pressKey(ctx, a.key); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "pressed %s\n", a.key)
		t.settle(ctx)
	case "eval":
		if strings.TrimSpace(a.code) == "" {
			return "", fmt.Errorf("eval needs code")
		}
		var raw []byte
		err := t.run(ctx, browserActionLimit, func(ctx context.Context, tg *chromedp.Target) error {
			var err error
			raw, err = evalJS[[]byte](ctx, tg, a.code)
			return err
		})
		if err != nil {
			if strings.Contains(err.Error(), "SyntaxError") && !strings.Contains(a.code, "=>") {
				return "", fmt.Errorf("%v (eval takes one expression: wrap statements in (() => { ...; return x })())", err)
			}
			return "", err
		}
		b.WriteString(clip(string(raw), 4000))
		b.WriteString("\n")
	case "wait":
		if a.text == "" && a.selector == "" {
			return "", fmt.Errorf("wait needs text or selector")
		}
		limit := time.Duration(a.timeoutMS) * time.Millisecond
		if limit <= 0 {
			limit = 10 * time.Second
		}
		limit = min(limit, 30*time.Second)
		txt, _ := json.Marshal(a.text)
		sel, _ := json.Marshal(a.selector)
		js := fmt.Sprintf(`(function(t,s){if(s&&document.querySelector(s))return true;return !!(t&&document.body&&document.body.innerText.indexOf(t)>=0);})(%s,%s)`, txt, sel)
		deadline := time.Now().Add(limit)
		found := false
		for !found && time.Now().Before(deadline) && ctx.Err() == nil {
			_ = t.run(ctx, 3*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
				var err error
				found, err = evalJS[bool](ctx, tg, js)
				return err
			})
			if !found {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if !found {
			fmt.Fprintf(&b, "not found after %s\n", limit)
		} else {
			b.WriteString("found\n")
		}
	case "screenshot":
		u, err := s.browserScreenshot(ctx, t, a.fullPage)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "saved %s\n", u)
	case "events":
		evs := t.eventsSince(a.since)
		if a.since == 0 && len(evs) > 40 {
			evs = evs[len(evs)-40:]
		}
		if len(evs) == 0 {
			b.WriteString("no events\n")
		}
		for _, e := range evs {
			fmt.Fprintf(&b, "#%d %s %s: %s\n", e.Seq, e.At.Format("15:04:05"), e.Kind, e.Text)
		}
		return b.String(), nil
	case "back":
		if err := t.back(ctx); err != nil {
			return "", err
		}
		withSnap = true
	default:
		return "", fmt.Errorf("unknown action %q", action)
	}

	if withSnap {
		snap, err := t.snapshot(ctx, a.maxChars)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s\n%s\n\n%s", snap.Title, snap.URL, snap.Text)
		if snap.Truncated > 0 {
			fmt.Fprintf(&b, "\n… %d more characters: raise max_chars, or use eval to read a part", snap.Truncated)
		}
		b.WriteString("\n")
	} else {
		t.mu.Lock()
		u := t.url
		t.mu.Unlock()
		if u != "" && action != "eval" && action != "screenshot" {
			fmt.Fprintf(&b, "now at %s\n", clip(u, 200))
		}
	}
	if evs := t.eventsSince(seq); len(evs) > 0 {
		b.WriteString("\nevents:\n")
		shown := evs
		if len(shown) > 15 {
			shown = shown[len(shown)-15:]
			fmt.Fprintf(&b, "(%d earlier not shown: events since=%d)\n", len(evs)-15, seq)
		}
		for _, e := range shown {
			if e.Kind == "nav" && action == "open" {
				continue
			}
			b.WriteString("#" + strconv.FormatInt(e.Seq, 10) + " " + e.Kind + ": " + e.Text + "\n")
		}
	}
	return b.String(), nil
}
