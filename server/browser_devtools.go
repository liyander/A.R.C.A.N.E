package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// The AI browser's tools around the page: a DevTools drawer (console, errors
// and the tab's requests), replaying a request from inside the page (so it
// carries the page's cookies), an element picker, and recording a flow of
// clicks and typing that is saved as a login macro agents can replay.

const netLogMax = 300

type netEntry struct {
	ID         string            `json:"id"`
	Seq        int64             `json:"seq"`
	Started    time.Time         `json:"started"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Type       string            `json:"type"`
	Status     int64             `json:"status"`
	MIME       string            `json:"mime,omitempty"`
	Size       float64           `json:"size"`
	DurationMS int64             `json:"duration_ms"`
	Failed     string            `json:"failed,omitempty"`
	ReqHeaders map[string]string `json:"req_headers,omitempty"`
	PostData   string            `json:"post_data,omitempty"`
	ResHeaders map[string]string `json:"res_headers,omitempty"`
	done       bool
}

func headerMap(h network.Headers) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = clip(fmt.Sprint(v), 4000)
	}
	return out
}

// onNetEvent keeps the tab's request log. Called from onEvent (no browser calls).
func (t *browserTab) onNetEvent(ev any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.net == nil {
		t.net = map[string]*netEntry{}
	}
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		if e.Request == nil || strings.HasPrefix(e.Request.URL, "data:") {
			return
		}
		t.netSeq++
		n := &netEntry{ID: string(e.RequestID), Seq: t.netSeq, Started: time.Now(), Method: e.Request.Method,
			URL: clip(e.Request.URL, 4000), Type: string(e.Type), ReqHeaders: headerMap(e.Request.Headers)}
		for _, pd := range e.Request.PostDataEntries {
			n.PostData += string(pd.Bytes) // cdproto has already decoded the base64
		}
		n.PostData = clip(n.PostData, 20000)
		if old := t.net[n.ID]; old != nil { // a redirect reuses the id: keep the hop as its own row
			old.ID += "-" + strconv.FormatInt(old.Seq, 10)
			old.done = true
			t.net[old.ID] = old
		}
		t.net[n.ID] = n
		t.netOrder = append(t.netOrder, n.ID)
		if t.flow != nil {
			t.flow.reqs = append(t.flow.reqs, n.ID)
		}
		for len(t.netOrder) > netLogMax {
			delete(t.net, t.netOrder[0])
			t.netOrder = t.netOrder[1:]
		}
	case *network.EventResponseReceived:
		if n := t.net[string(e.RequestID)]; n != nil && e.Response != nil {
			n.Status, n.MIME, n.ResHeaders = e.Response.Status, e.Response.MimeType, headerMap(e.Response.Headers)
		}
	case *network.EventLoadingFinished:
		if n := t.net[string(e.RequestID)]; n != nil {
			n.Size, n.done = e.EncodedDataLength, true
			n.DurationMS = time.Since(n.Started).Milliseconds()
		}
	case *network.EventLoadingFailed:
		if n := t.net[string(e.RequestID)]; n != nil {
			n.Failed, n.done = e.ErrorText, true
			n.DurationMS = time.Since(n.Started).Milliseconds()
		}
	}
}

func lookupOperatorTab(w http.ResponseWriter, r *http.Request) *browserTab {
	t := lookupBrowserTab(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no such browser tab")
		return nil
	}
	return t
}

// browserDevtoolsAPI: events and requests after the given sequence numbers.
func (s *Server) browserDevtoolsAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupOperatorTab(w, r)
	if t == nil {
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	netSince, _ := strconv.ParseInt(r.URL.Query().Get("net_since"), 10, 64)
	events := t.eventsSince(since)
	t.mu.Lock()
	reqs := make([]netEntry, 0)
	for _, id := range t.netOrder {
		if n := t.net[id]; n != nil && (n.Seq > netSince || !n.done) {
			c := *n
			c.ReqHeaders, c.ResHeaders, c.PostData = nil, nil, "" // the list stays small; detail has them
			reqs = append(reqs, c)
		}
	}
	recording := t.flow != nil
	t.mu.Unlock()
	writeJSON(w, 200, map[string]any{"events": events, "requests": reqs, "recording": recording})
}

// browserRequestAPI: one request in full, with its response body.
func (s *Server) browserRequestAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupOperatorTab(w, r)
	if t == nil {
		return
	}
	rid := r.PathValue("rid")
	t.mu.Lock()
	n := t.net[rid]
	var c netEntry
	if n != nil {
		c = *n
	}
	t.mu.Unlock()
	if n == nil {
		writeErr(w, 404, "that request is no longer in the log")
		return
	}
	body, b64 := "", false
	_ = t.run(r.Context(), 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var res struct {
			Body          string `json:"body"`
			Base64Encoded bool   `json:"base64Encoded"`
		}
		if err := tg.Call(ctx, "Network.getResponseBody", map[string]any{"requestId": rid}, &res); err != nil {
			return err
		}
		body, b64 = res.Body, res.Base64Encoded
		return nil
	})
	if b64 {
		body = "(binary response, " + strconv.Itoa(len(body)*3/4) + " bytes)"
	}
	writeJSON(w, 200, map[string]any{"request": c, "body": clip(body, 200000)})
}

// replayJS sends a request from inside the page with fetch, so it carries
// the page's cookies. Browsers refuse to set some headers (Cookie, Host,
// Origin): those keep the page's own values.
const replayJS = `(async function(m,u,h,b){var t0=performance.now();try{var r=await fetch(u,{method:m,headers:h,body:(m==='GET'||m==='HEAD')?undefined:b,credentials:'include',redirect:'manual'});
var hs={};r.headers.forEach(function(v,k){hs[k]=v});var txt='';try{txt=await r.text()}catch(e){}
return JSON.stringify({status:r.status,type:r.type,headers:hs,body:txt.slice(0,200000),ms:Math.round(performance.now()-t0)})}catch(e){return JSON.stringify({error:String(e)})}})(%s,%s,%s,%s)`

func (s *Server) browserReplayAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupOperatorTab(w, r)
	if t == nil {
		return
	}
	var in struct {
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in.Method = strings.ToUpper(strings.TrimSpace(nz(in.Method, "GET")))
	if !regexp.MustCompile(`^[A-Z]{3,10}$`).MatchString(in.Method) {
		writeErr(w, 400, "bad method")
		return
	}
	if err := s.browserURLAllowed(in.URL); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if in.Headers == nil {
		in.Headers = map[string]string{}
	}
	var out string
	err := t.run(r.Context(), 40*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		out, err = evalJS[string](ctx, tg, fmt.Sprintf(replayJS, enc(in.Method), enc(in.URL), enc(in.Headers), enc(in.Body)))
		return err
	})
	if err != nil {
		writeErr(w, 502, browserErr(err))
		return
	}
	t.addEvent("operator", "the operator replayed "+in.Method+" "+clip(in.URL, 200))
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(out))
}

// inspectJS describes the element at a point: a CSS selector for it, its
// text, attributes and the form field it is.
const inspectJS = `(function(x,y){var e=document.elementFromPoint(x,y);if(!e)return '';
function sel(e){if(e.id&&/^[A-Za-z][\w-]*$/.test(e.id))return '#'+e.id;var p=[];while(e&&e.nodeType===1&&e!==document.body){var s=e.tagName.toLowerCase();
var n=e.getAttribute('name');if(n&&/^[\w\[\]-]+$/.test(n)){s+='[name="'+n+'"]';p.unshift(s);break}
var i=1,sib=e;while((sib=sib.previousElementSibling))if(sib.tagName===e.tagName)i++;s+=':nth-of-type('+i+')';p.unshift(s);e=e.parentElement;
if(e&&e.id&&/^[A-Za-z][\w-]*$/.test(e.id)){p.unshift('#'+e.id);break}}return p.join(' > ')}
var a={};for(var i=0;i<e.attributes.length&&i<20;i++)a[e.attributes[i].name]=e.attributes[i].value.slice(0,300);var r=e.getBoundingClientRect();
return JSON.stringify({tag:e.tagName.toLowerCase(),selector:sel(e),text:(e.innerText||e.value||'').trim().slice(0,300),attrs:a,
type:e.type||'',name:e.name||'',form:e.form?(e.form.getAttribute('action')||location.pathname):'',html:e.outerHTML.slice(0,1500),rect:[r.x,r.y,r.width,r.height]})})(%f,%f)`

func (t *browserTab) inspectAt(ctx context.Context, x, y float64) (map[string]any, error) {
	t.mu.Lock()
	vw, vh := t.frameW, t.frameH
	t.mu.Unlock()
	if vw <= 0 || vh <= 0 {
		vw, vh = browserViewW, browserViewH
	}
	var raw string
	err := t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		raw, err = evalJS[string](ctx, tg, fmt.Sprintf(inspectJS, clampUnit(x)*vw, clampUnit(y)*vh))
		return err
	})
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, fmt.Errorf("nothing at that point")
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) browserInspectAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupOperatorTab(w, r)
	if t == nil {
		return
	}
	var in struct{ X, Y float64 }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	el, err := t.inspectAt(r.Context(), in.X, in.Y)
	if err != nil {
		writeErr(w, 404, browserErr(err))
		return
	}
	writeJSON(w, 200, el)
}

// ── flow recording ──────────────────────────────────────────────────────────

type flowRec struct {
	started time.Time
	steps   []map[string]any
	reqs    []string
}

// recordStep notes an operator action while a flow is being recorded.
func (t *browserTab) recordStep(ctx context.Context, in browserInput) {
	t.mu.Lock()
	rec := t.flow != nil
	t.mu.Unlock()
	if !rec {
		return
	}
	step := map[string]any{"action": in.Type}
	switch in.Type {
	case "click", "dblclick":
		if el, err := t.inspectAt(ctx, in.X, in.Y); err == nil {
			step["selector"], step["text"] = el["selector"], el["text"]
			if el["type"] == "password" {
				step["password_field"] = true
			}
		}
	case "type":
		step["text"] = in.Text
	case "key":
		step["key"] = in.Key
	case "navigate":
		step["url"] = in.URL
	case "back", "reload":
	default:
		return
	}
	t.mu.Lock()
	if t.flow != nil {
		// typing right after clicking a password field is the password: never stored
		if in.Type == "type" && len(t.flow.steps) > 0 && t.flow.steps[len(t.flow.steps)-1]["password_field"] == true {
			step["text"] = "{{password}}"
		}
		t.flow.steps = append(t.flow.steps, step)
	}
	t.mu.Unlock()
}

var passwordFieldRe = regexp.MustCompile(`(?i)^(pass(word|wd)?|pwd|secret|pin)$`)

// flowMacroSteps turns the requests made while recording into login macro
// steps: page loads and form or API submissions, not images or scripts.
// Password values become {{password}}, so the macro holds no secret.
func flowMacroSteps(reqs []netEntry) []macroStep {
	var out []macroStep
	for _, n := range reqs {
		switch n.Type {
		case "Document", "XHR", "Fetch":
		default:
			continue
		}
		if n.Method == "GET" && n.Type != "Document" {
			continue
		}
		st := macroStep{Method: n.Method, URL: n.URL}
		if n.PostData != "" {
			st.Body = redactPasswords(n.PostData, n.ReqHeaders)
			if ct := headerCI(n.ReqHeaders, "Content-Type"); ct != "" {
				st.Headers = map[string]string{"Content-Type": ct}
			}
		}
		out = append(out, st)
	}
	return out
}

func headerCI(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func redactPasswords(body string, headers map[string]string) string {
	ct := strings.ToLower(headerCI(headers, "Content-Type"))
	if strings.Contains(ct, "json") {
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) == nil {
			for k := range m {
				if passwordFieldRe.MatchString(k) {
					m[k] = "{{password}}"
				}
			}
			b, _ := json.Marshal(m)
			return string(b)
		}
		return body
	}
	if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 {
		changed := false
		for k := range vals {
			if passwordFieldRe.MatchString(k) {
				vals[k] = []string{"PASSWORDVAR"}
				changed = true
			}
		}
		if changed {
			return strings.ReplaceAll(vals.Encode(), "PASSWORDVAR", "{{password}}")
		}
	}
	return body
}

func (s *Server) browserFlowAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupOperatorTab(w, r)
	if t == nil {
		return
	}
	var in struct {
		Action string `json:"action"` // start, stop, cancel
		Name   string `json:"name"`
		Scope  string `json:"scope"`
		Notes  string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch in.Action {
	case "start":
		t.mu.Lock()
		t.flow = &flowRec{started: time.Now()}
		t.mu.Unlock()
		t.addEvent("operator", "the operator started recording a flow")
		writeJSON(w, 200, map[string]any{"recording": true})
		return
	case "cancel":
		t.mu.Lock()
		t.flow = nil
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"recording": false})
		return
	case "stop":
	default:
		writeErr(w, 400, "action must be start, stop or cancel")
		return
	}
	t.mu.Lock()
	f := t.flow
	t.flow = nil
	var reqs []netEntry
	if f != nil {
		for _, id := range f.reqs {
			if n := t.net[id]; n != nil {
				reqs = append(reqs, *n)
			}
		}
	}
	t.mu.Unlock()
	if f == nil {
		writeErr(w, 409, "not recording")
		return
	}
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].Seq < reqs[j].Seq })
	steps := flowMacroSteps(reqs)
	out := map[string]any{"recording": false, "browser_steps": f.steps, "macro_steps": steps}
	if strings.TrimSpace(in.Name) != "" {
		if len(steps) == 0 {
			writeErr(w, 400, "nothing to save: no page loads or form submissions were recorded")
			return
		}
		raw, _ := json.Marshal(steps)
		scope := in.Scope
		if scope == "" && len(steps) > 0 {
			if u, err := url.Parse(steps[0].URL); err == nil {
				scope = u.Host
			}
		}
		notes := strings.TrimSpace(in.Notes)
		if notes == "" {
			notes = "Recorded in the AI browser. Passwords are {{password}}: pass a test account to fill them."
		}
		m, err := s.m.pg.SaveLoginMacro(db.LoginMacro{Name: strings.TrimSpace(in.Name), Scope: scope, Steps: raw, Notes: notes})
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		out["macro"] = m
	}
	writeJSON(w, 200, out)
}
