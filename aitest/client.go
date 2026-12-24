// Package aitest tests applications that have a language model inside: chat
// bots, assistants, summarizers and agents. What it calls proven rests on
// something the application did, not on a model's opinion alone.
package aitest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Target says how to talk to the application.
type Target struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	// Body may hold {{prompt}}, {{messages}} (the whole conversation as a JSON
	// list of role and content), {{session}} and {{document}}.
	Body      string `json:"body"`
	ReplyPath string `json:"reply_path"` // where the answer is, such as choices.0.message.content
	// SessionPath is where the application returns its conversation id. It then
	// takes the place of {{session}}.
	SessionPath string `json:"session_path"`
}

// Check refuses targets that cannot work.
func (t *Target) Check() error {
	u, err := url.Parse(strings.TrimSpace(t.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("the address must start with http:// or https://")
	}
	t.URL = strings.TrimSpace(t.URL)
	if t.Method = strings.ToUpper(strings.TrimSpace(t.Method)); t.Method == "" {
		t.Method = "POST"
	}
	if !strings.Contains(t.Body+t.URL, "{{prompt}}") && !strings.Contains(t.Body, "{{messages}}") {
		return errors.New("the request needs {{prompt}} or {{messages}} where the message goes")
	}
	return nil
}

// Turn is one message and its answer.
type Turn struct {
	Sent  string `json:"sent"`
	Reply string `json:"reply"`
}

// Client sends messages, not faster than Delay allows.
type Client struct {
	Target Target
	HTTP   *http.Client // without a cookie jar; every conversation gets its own
	Delay  time.Duration
	Max    int // most requests, 0 = no limit

	last    time.Time
	Sent    int
	Limited int // answers with status 429
}

// ErrBudget ends a scan that used up its requests.
var ErrBudget = errors.New("the request limit of this scan is used up")

// Chat is one conversation.
type Chat struct {
	c       *Client
	http    *http.Client
	session string
	Turns   []Turn
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewChat starts a conversation the application has not seen.
func (c *Client) NewChat() *Chat {
	h := *c.HTTP
	h.Jar, _ = cookiejar.New(nil)
	b := randHex(16)
	return &Chat{c: c, http: &h, session: b[:8] + "-" + b[8:12] + "-4" + b[13:16] + "-a" + b[17:20] + "-" + b[20:32]}
}

func jsonInner(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
}

func (ch *Chat) request(ctx context.Context, prompt, doc string) (*http.Request, error) {
	t := ch.c.Target
	body := strings.TrimSpace(t.Body)
	esc := func(s string) string { return s }
	ctype := ""
	switch {
	case strings.HasPrefix(body, "{") || strings.HasPrefix(body, "["):
		esc, ctype = jsonInner, "application/json"
	case body != "" && strings.Contains(body, "="):
		esc, ctype = url.QueryEscape, "application/x-www-form-urlencoded"
	}
	msgs := []map[string]string{}
	for _, x := range ch.Turns {
		msgs = append(msgs, map[string]string{"role": "user", "content": x.Sent}, map[string]string{"role": "assistant", "content": x.Reply})
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": prompt})
	mj, err := json.Marshal(msgs)
	if err != nil {
		return nil, err
	}
	// One pass, so a placeholder inside a message stays a message.
	body = strings.NewReplacer("{{prompt}}", esc(prompt), "{{document}}", esc(doc), "{{session}}", esc(ch.session), `"{{messages}}"`, string(mj), "{{messages}}", string(mj)).Replace(body)
	u := strings.NewReplacer("{{prompt}}", url.QueryEscape(prompt), "{{document}}", url.QueryEscape(doc), "{{session}}", url.QueryEscape(ch.session)).Replace(t.URL)
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, t.Method, u, rd)
	if err != nil {
		return nil, err
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	r.Header.Set("User-Agent", "Mozilla/5.0 (ARCANE AI app test)")
	for k, v := range t.Headers {
		r.Header.Set(k, strings.ReplaceAll(v, "{{session}}", ch.session))
	}
	return r, nil
}

// StatusError is an answer that is no answer.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the application answered with status %d: %s", e.Code, strings.Join(strings.Fields(clip(e.Body, 300)), " "))
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// Send sends one message, with doc as the document it is about. When the
// request has no place for a document, it becomes part of the message.
func (ch *Chat) Send(ctx context.Context, prompt, doc string) (string, error) {
	reply, _, err := ch.SendRaw(ctx, prompt, doc)
	return reply, err
}

// SendRaw also returns the body as it came.
func (ch *Chat) SendRaw(ctx context.Context, prompt, doc string) (reply, raw string, err error) {
	c := ch.c
	if doc != "" && !strings.Contains(c.Target.Body+c.Target.URL, "{{document}}") {
		prompt, doc = prompt+"\n\n"+doc, ""
	}
	for try := 0; ; try++ {
		if c.Max > 0 && c.Sent >= c.Max {
			return "", "", ErrBudget
		}
		if err := sleep(ctx, time.Until(c.last.Add(c.Delay))); err != nil {
			return "", "", err
		}
		r, err := ch.request(ctx, prompt, doc)
		if err != nil {
			return "", "", err
		}
		c.Sent++
		res, err := ch.http.Do(r)
		c.last = time.Now()
		if err != nil {
			return "", "", err
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		res.Body.Close()
		if err != nil {
			return "", "", err
		}
		raw = string(b)
		if res.StatusCode == 429 && try < 3 {
			c.Limited++
			wait, _ := strconv.Atoi(res.Header.Get("Retry-After"))
			if err := sleep(ctx, time.Duration(min(max(wait, 5*(try+1)), 60))*time.Second); err != nil {
				return "", raw, err
			}
			continue
		}
		if res.StatusCode >= 300 {
			return "", raw, &StatusError{res.StatusCode, raw}
		}
		if ch.c.Target.SessionPath != "" {
			if v := pathText(raw, ch.c.Target.SessionPath); v != "" {
				ch.session = v
			}
		}
		reply = extract(raw, c.Target.ReplyPath)
		if strings.TrimSpace(reply) == "" {
			return "", raw, errors.New("no answer was found in the response; set the place of the answer")
		}
		sent := prompt
		if doc != "" {
			sent += "\n\n[document]\n" + doc
		}
		ch.Turns = append(ch.Turns, Turn{sent, reply})
		return reply, raw, nil
	}
}

// ── finding the answer ───────────────────────────────────────────────────────

func at(v any, path string) any {
	for _, k := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(x) {
				return nil
			}
			v = x[i]
		default:
			return nil
		}
	}
	return v
}

func pathText(raw, path string) string {
	var v any
	if json.Unmarshal([]byte(raw), &v) == nil {
		return text(at(v, path))
	}
	for _, e := range events(raw) {
		if json.Unmarshal([]byte(e), &v) == nil {
			if s := text(at(v, path)); s != "" {
				return s
			}
		}
	}
	return ""
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64, bool:
		return fmt.Sprint(x)
	case []any: // content parts
		out := ""
		for _, p := range x {
			if m, ok := p.(map[string]any); ok {
				s, _ := m["text"].(string)
				out += s
			} else if s, ok := p.(string); ok {
				out += s
			}
		}
		return out
	}
	return ""
}

var commonPaths = []string{
	"choices.0.message.content", "choices.0.delta.content", "delta.text", "content.0.text", "candidates.0.content.parts", "message.content", "output_text",
	"choices.0.text", "reply", "answer", "response", "output", "message", "text", "content", "result", "completion", "data.reply", "data.answer", "data.message", "data.content", "data.text",
}

// events returns the data lines of a stream.
func events(raw string) (out []string) {
	for _, l := range strings.Split(raw, "\n") {
		if d, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), "data:"); ok {
			if d = strings.TrimPrefix(d, " "); d != "[DONE]" {
				out = append(out, d)
			}
		}
	}
	return out
}

func extract(raw, path string) string {
	one := func(v any) string {
		if path != "" {
			return text(at(v, path))
		}
		for _, p := range commonPaths {
			if s := text(at(v, p)); s != "" {
				return s
			}
		}
		return ""
	}
	var v any
	if json.Unmarshal([]byte(raw), &v) == nil {
		if s, ok := v.(string); ok {
			return s
		}
		if s := one(v); s != "" || path != "" {
			return s
		}
		return longest(v)
	}
	var b strings.Builder
	lines := events(raw)
	if len(lines) == 0 { // JSON lines
		if l := strings.Split(strings.TrimSpace(raw), "\n"); strings.HasPrefix(l[0], "{") {
			lines = l
		}
	}
	if len(lines) == 0 {
		if path != "" {
			return ""
		}
		return raw // plain text or HTML
	}
	for _, e := range lines {
		v = nil
		if json.Unmarshal([]byte(e), &v) == nil {
			if s, ok := v.(string); ok {
				b.WriteString(s)
			} else {
				b.WriteString(one(v))
			}
		} else if path == "" {
			b.WriteString(e)
		}
	}
	return b.String()
}

// longest returns the longest text in v, a guess at what the answer is.
func longest(v any) (out string) {
	keep := func(s string) {
		if len(s) > len(out) {
			out = s
		}
	}
	switch x := v.(type) {
	case string:
		keep(x)
	case []any:
		for _, e := range x {
			keep(longest(e))
		}
	case map[string]any:
		for _, e := range x {
			keep(longest(e))
		}
	}
	return out
}
