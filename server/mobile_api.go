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

	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// The app's own requests to the confirmed backend hosts: read them, and send
// them again changed, as another account, or without a session.

type mobRaw struct {
	method, target string
	headers        [][2]string
	body           string
}

func mobParseRaw(raw string) mobRaw {
	head, body, ok := strings.Cut(raw, "\r\n\r\n")
	if !ok {
		head, body, _ = strings.Cut(raw, "\n\n")
	}
	var r mobRaw
	for i, l := range strings.Split(head, "\n") {
		l = strings.TrimRight(l, "\r")
		if i == 0 {
			if f := strings.Fields(l); len(f) >= 2 {
				r.method, r.target = f[0], f[1]
			}
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) != "" {
			r.headers = append(r.headers, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	r.body = body
	return r
}

var mobSessionHeaderRe = regexp.MustCompile(`(?i)^(authorization|cookie|token|jwt|(x-|x_)?[a-z0-9_-]*(auth|session|token|jwt)[a-z0-9_-]*)$`)

// mobSessionHeader says whether a request header carries who the user is.
func mobSessionHeader(k string) bool {
	return mobSessionHeaderRe.MatchString(k) && !strings.EqualFold(k, "authority")
}

func mobHeaderText(hs [][2]string) string {
	var b strings.Builder
	for _, x := range hs {
		v := x[1]
		if mobSessionHeader(x[0]) || mobSecretKey.MatchString(x[0]) {
			v = mobMask(v)
		}
		b.WriteString(x[0] + ": " + clip(v, 300) + "\n")
	}
	return b.String()
}

func (h *mobHub) toolAPI() actool.CoreTool {
	return h.tool(false, "mobile_api",
		"The requests the app itself sent to the confirmed backend hosts. Actions: list {filter}; show {id}; "+
			"replay {id, as, method, path, headers, body} sends one again with your changes, with the session of account-a or account-b, as anonymous, or as recorded; "+
			"session {account} saves the newest recorded session for that account. "+
			"Nothing listed? Use the app with mobile_screen first; if its requests stay hidden it pins certificates: mobile_hook with unpin. "+
			"For access control: record a request as one account and replay it as the other and as anonymous.",
		map[string]any{
			"action":  mobEnum("What to do", "list", "show", "replay", "session"),
			"id":      strParam("show, replay: id from list"),
			"filter":  strParam("list: only URLs that contain this"),
			"as":      mobEnum("replay: whose session to send (default: as recorded)", "recorded", "account-a", "account-b", "anonymous"),
			"method":  strParam("replay: another HTTP method"),
			"path":    strParam("replay: another path with query, e.g. /v1/orders/18"),
			"headers": map[string]any{"type": "object", "description": "replay: headers to set; null removes one", "additionalProperties": true},
			"body":    strParam("replay: another body"),
			"account": mobEnum("session: whose session it is", "account-a", "account-b"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a mobAPIReq
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			if c.assess == nil || len(c.assess.Config.Hosts) == 0 {
				return "", errors.New("the operator confirmed no backend host, so the app's server is out of bounds. Test the app itself")
			}
			if h.s.m.traffic == nil {
				return "", errors.New("the traffic recorder is not running")
			}
			switch a.Action {
			case "", "list":
				return c.apiList(a.Filter), nil
			case "show":
				m, req, resp, err := c.exchange(a.ID)
				if err != nil {
					return "", err
				}
				r := mobParseRaw(req)
				head, body, _ := strings.Cut(strings.ReplaceAll(resp, "\r\n", "\n"), "\n\n")
				return fmt.Sprintf("%s %s\n%s\n%s\n\nResponse %d\n%s\n\n%s", r.method, m, mobHeaderText(r.headers), clip(mobMaskAll(r.body), 4000),
					mobStatus(resp), clip(mobMaskAll(head), 1500), clip(mobMaskAll(mobPrintable(body)), 6000)), nil
			case "replay":
				return c.apiReplay(ctx, &a)
			case "session":
				label := nz(a.Account, "account-a")
				if label != "account-a" && label != "account-b" {
					return "", errors.New("account must be account-a or account-b")
				}
				hs := h.sessionHeaders(c, time.Now().Add(-15*time.Minute))
				if len(hs) == 0 {
					return "", errors.New("no request with a session was recorded in the last 15 minutes. Open a signed-in screen of the app, then try again")
				}
				if err := h.keepSession(ctx, c.assess.TaskID, label, hs); err != nil {
					return "", err
				}
				return fmt.Sprintf("Saved for %s: %s. Make sure the app is signed in as that account now.", label, strings.Join(mobSortedKeys(hs), ", ")), nil
			}
			return "", errors.New("action must be list, show, replay or session")
		})
}

type mobAPIReq struct {
	Action, ID, Filter, As, Method, Path, Account string
	Headers                                       map[string]any
	Body                                          *string
}

func (c *mobCall) apiList(filter string) string {
	rows := c.h.appTraffic(c, time.Time{}, 300, true)
	var b strings.Builder
	n, seen := 0, map[string]bool{}
	for _, m := range rows {
		if filter != "" && !strings.Contains(strings.ToLower(m.URL), strings.ToLower(filter)) {
			continue
		}
		key := fmt.Sprintf("%s %s%s %d", m.Method, m.Host, m.URLTemplate, m.Status)
		if seen[key] {
			continue
		}
		seen[key] = true
		if n++; n > 60 {
			continue
		}
		fmt.Fprintf(&b, "%s  %s %s → %d %s, %d bytes\n", m.ID, m.Method, clip(mobMaskAll(m.URL), 200), m.Status, m.ContentType, m.RespLen)
	}
	if n == 0 {
		return "No request to " + strings.Join(c.assess.Config.Hosts, ", ") + " is recorded. Use the app with mobile_screen. If nothing shows up then, the app pins its certificates: mobile_hook with unpin."
	}
	if n > 60 {
		fmt.Fprintf(&b, "… %d more: use filter\n", n-60)
	}
	return fmt.Sprintf("%d different requests, newest first:\n%s", n, b.String())
}

// exchange loads one recorded request, of a confirmed host only.
func (c *mobCall) exchange(id string) (link, req, resp string, err error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", "", "", errors.New("give id: action list shows them")
	}
	for _, m := range c.h.appTraffic(c, time.Time{}, 500, true) {
		if m.ID == id {
			req, resp, err = c.h.s.m.traffic.Get(id)
			return m.URL, req, resp, err
		}
	}
	return "", "", "", fmt.Errorf("there is no request %q to a confirmed host. Action list shows them", id)
}

// apiURL builds where a replay goes. It never leaves the recorded host.
func apiURL(recorded, path string) (*url.URL, error) {
	u, err := url.Parse(recorded)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the recorded address cannot be sent again")
	}
	if path == "" {
		return u, nil
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return nil, errors.New("path starts with one /, without the host")
	}
	p, err := url.Parse(path)
	if err != nil || p.Host != "" || p.Scheme != "" {
		return nil, errors.New("path is not valid: encode special characters, e.g. %20")
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = p.Path, p.RawPath, p.RawQuery, ""
	return u, nil
}

func (c *mobCall) apiReplay(ctx context.Context, a *mobAPIReq) (string, error) {
	link, req, resp, err := c.exchange(a.ID)
	if err != nil {
		return "", err
	}
	u, err := apiURL(link, a.Path)
	if err != nil {
		return "", err
	}
	if !c.hostConfirmed(u.String()) {
		return "", fmt.Errorf("%s is not in scope: the operator confirmed %s", u.Host, c.scopeText())
	}
	r := mobParseRaw(req)
	as := nz(a.As, "recorded")
	var acc *db.TaskAccount
	switch as {
	case "recorded", "anonymous":
	case "account-a", "account-b":
		x := c.h.account(ctx, c.taskID, c.assess, strings.TrimPrefix(as, "account-"))
		if x.ID == 0 || len(x.Headers) == 0 {
			return "", fmt.Errorf("no session of %s is saved. Restore that account with mobile_snapshot, open a signed-in screen, then use action session", as)
		}
		acc = &x
	default:
		return "", errors.New("as must be recorded, account-a, account-b or anonymous")
	}
	body := r.body
	if a.Body != nil {
		body = *a.Body
	}
	method := strings.ToUpper(nz(a.Method, r.method))
	hreq, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(body))
	if err != nil {
		return "", err
	}
	for _, x := range r.headers {
		switch strings.ToLower(x[0]) {
		case "host", "content-length", "accept-encoding", "connection", "proxy-connection", "transfer-encoding":
			continue
		}
		if as != "recorded" && mobSessionHeader(x[0]) {
			continue
		}
		hreq.Header.Add(x[0], x[1])
	}
	if acc != nil {
		for k, v := range acc.Headers {
			hreq.Header.Set(k, v)
		}
	}
	for k, v := range a.Headers {
		if strings.EqualFold(k, "Host") {
			return "", errors.New("the Host header cannot be changed here: it could reach a host that is not in scope")
		}
		if v == nil {
			hreq.Header.Del(k)
		} else {
			hreq.Header.Set(k, fmt.Sprint(v))
		}
	}
	res, err := c.h.s.accessClient().Do(hreq)
	if err != nil {
		return "", fmt.Errorf("the request failed: %w", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	now := mobPrintable(string(raw))
	_, was, _ := strings.Cut(strings.ReplaceAll(resp, "\r\n", "\n"), "\n\n")
	same := similarity(mobPrintable(was), now)
	c.event("tool", "Sent %s %s again as %s: %d", method, clip(mobMaskAll(u.Path), 200), as, res.StatusCode)
	c.h.s.auditAgent(ctx, "mobile_api_replay", method+" "+u.Host+u.Path, as)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s as %s\nResponse %d (recorded: %d), %d bytes, %.0f%% like the recorded response\n", method, mobMaskAll(u.String()), as, res.StatusCode, mobStatus(resp), len(raw), same*100)
	for _, k := range []string{"Content-Type", "Location", "Set-Cookie"} {
		if v := res.Header.Get(k); v != "" {
			if k == "Set-Cookie" {
				v = mobMask(v)
			}
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n" + clip(mobMaskAll(now), 6000))
	return b.String(), nil
}

func mobStatus(resp string) int {
	n := 0
	if f := strings.Fields(resp); len(f) > 1 {
		fmt.Sscan(f[1], &n) //nolint:errcheck // 0 = unknown
	}
	return n
}

// mobPrintable keeps binary bodies out of the answer.
func mobPrintable(s string) string {
	if s != "" && !mobIsText([]byte(s)) {
		return fmt.Sprintf("(%d bytes of binary data)", len(s))
	}
	return s
}
