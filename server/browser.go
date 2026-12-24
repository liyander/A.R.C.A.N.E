package server

// A headless Chrome the agents drive directly, with a live view for the
// operator.
//
// One browser process per task (cookies are shared, so a login by one worker
// carries over to the others) and one tab per worker intent, so parallel
// workers never fight over the same page. Every request goes through the ARCANE
// recording proxy, so what the browser does is captured like curl traffic.
//
// Cost control: the browser starts on first use, tabs idle for 15 minutes are
// closed, a browser with no tabs left exits, and the screencast that feeds the
// live view runs only while someone is watching.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/liyander/A.R.C.A.N.E/agent"
)

const (
	browserMaxProcs    = 4                // browsers at once; the least recently used one closes first
	browserMaxTabs     = 6                // tabs per browser
	browserTabIdle     = 15 * time.Minute // an unwatched tab unused this long closes
	browserActionLimit = 30 * time.Second
	browserEventsKept  = 200
	browserViewW       = 1280
	browserViewH       = 800
)

type browserEvent struct {
	Seq  int64     `json:"seq"`
	At   time.Time `json:"at"`
	Kind string    `json:"kind"` // dialog, console, error, nav
	Text string    `json:"text"`
}

type browserProc struct {
	key      string // "task:31", "chat:<id>"
	taskID   int64
	dir      string
	cancel   context.CancelFunc // ends the browser
	root     context.Context    // the first tab: keeps the browser alive, never used
	tabs     map[string]*browserTab
	ua       string
	lastUsed time.Time
	keepDir  bool // a persistent profile (the operator browser): never deleted
	record   bool // traffic goes through the recording proxy
}

type browserTab struct {
	id    string
	name  string // "intent 12", "main"
	proc  *browserProc
	ctx   context.Context
	close context.CancelFunc

	act sync.Mutex // one action at a time on a tab

	mu        sync.Mutex
	events    []browserEvent
	seq       int64
	url       string
	title     string
	lastUsed  time.Time
	created   time.Time
	frame     []byte
	frameAt   time.Time
	frameW    float64
	frameH    float64
	frameWake chan struct{} // closed and replaced on every frame
	viewers   int
	casting   bool
	castMode  int         // castOff, castBackground or castLive
	ring      []ringFrame // the last few seconds of frames, for proof clips
	net       map[string]*netEntry
	netOrder  []string
	netSeq    int64
	flow      *flowRec // a flow the operator is recording, or nil
	lastProof time.Time
	mainFrame string // the tab's own top frame (its target id); other frames' navigations are ignored
}

type browserMgr struct {
	mu    sync.Mutex
	procs map[string]*browserProc
	tabs  map[string]*browserTab
	once  sync.Once
}

var browsers = &browserMgr{procs: map[string]*browserProc{}, tabs: map[string]*browserTab{}}

func randID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// browserKeys maps the calling run to its browser and its tab.
func browserKeys(ctx context.Context) (procKey string, taskID int64, tabName string) {
	ri := agent.RunInfoFrom(ctx)
	switch {
	case ri.TaskID > 0:
		procKey, taskID = "task:"+strconv.FormatInt(ri.TaskID, 10), ri.TaskID
	case ri.SessionID != "":
		procKey = "chat:" + ri.SessionID
	default:
		procKey = "global"
	}
	tabName = "main"
	if ri.IntentID > 0 {
		tabName = "intent " + strconv.FormatInt(ri.IntentID, 10)
	}
	return
}

// tab returns the caller's tab, starting the browser or the tab when needed.
func (s *Server) browserTab(ctx context.Context) (*browserTab, error) {
	if s.isPilotRun(ctx) {
		return s.operatorTab(operatorAcctFrom(ctx), true)
	}
	procKey, taskID, name := browserKeys(ctx)
	m := browsers
	m.once.Do(func() { go m.janitor() })
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.procs[procKey]
	if p != nil && p.root.Err() != nil { // crashed or killed
		m.dropProcLocked(p)
		p = nil
	}
	if p == nil {
		if len(m.procs) >= browserMaxProcs {
			m.evictLocked()
		}
		var err error
		if p, err = s.startBrowser(procKey, taskID, browserOpts{record: true}); err != nil {
			return nil, err
		}
		m.procs[procKey] = p
	}
	p.lastUsed = time.Now()
	for _, t := range p.tabs {
		if t.name == name && t.ctx.Err() == nil {
			t.touch()
			return t, nil
		}
	}
	if len(p.tabs) >= browserMaxTabs {
		var oldest *browserTab
		for _, t := range p.tabs {
			if t.viewers == 0 && (oldest == nil || t.lastUsed.Before(oldest.lastUsed)) {
				oldest = t
			}
		}
		if oldest == nil {
			return nil, fmt.Errorf("this task already has %d browser tabs open", browserMaxTabs)
		}
		m.closeTabLocked(oldest)
	}
	t, err := newBrowserTab(p, name)
	if err != nil {
		return nil, err
	}
	p.tabs[t.id] = t
	m.tabs[t.id] = t
	return t, nil
}

type browserOpts struct {
	profileDir string // persistent profile; "" means a temporary one
	record     bool   // route through the recording proxy
	stealth    bool   // look like an ordinary Chrome, so sign-in pages accept it
}

func (s *Server) startBrowser(key string, taskID int64, o browserOpts) (*browserProc, error) {
	bin := findBrowser()
	if bin == "" {
		return nil, errors.New("no Chrome or Edge found: install one, or set ARCANE_CHROME to its path")
	}
	dir := o.profileDir
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "arcane-browser-"); err != nil {
			return nil, err
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts,
		chromedp.ExecPath(bin),
		chromedp.UserDataDir(dir),
		chromedp.WindowSize(browserViewW, browserViewH),
		chromedp.Flag("headless", "new"),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("disable-component-update", true),
		chromedp.Flag("disable-domain-reliability", true),
		chromedp.Flag("no-pings", true),
		chromedp.Flag("ignore-certificate-errors", true), // the recording proxy re-signs every certificate
	)
	if o.stealth {
		opts = append(opts,
			chromedp.Flag("enable-automation", false),
			chromedp.Flag("disable-blink-features", "AutomationControlled"))
	}
	if addr := s.browserProxy(); addr != "" && o.record {
		opts = append(opts,
			chromedp.ProxyServer("http://"+strings.TrimPrefix(addr, "http://")),
			chromedp.Flag("proxy-bypass-list", "<-loopback>")) // record local targets too
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	root, rootCancel := chromedp.NewContext(allocCtx)
	cancel := func() { rootCancel(); allocCancel() }
	ua, err := chromedp.Run(root, chromedp.Evaluate[string](`navigator.userAgent`))
	if err != nil {
		cancel()
		if o.profileDir == "" {
			_ = os.RemoveAll(dir)
		}
		return nil, fmt.Errorf("start the browser: %w", err)
	}
	if s.m != nil {
		browserDataDir.Store(s.m.dir)
	}
	log.Printf("[browser] started for %s (%s)", key, filepath.Base(bin))
	return &browserProc{key: key, taskID: taskID, dir: dir, cancel: cancel, root: root, keepDir: o.profileDir != "", record: o.record,
		tabs: map[string]*browserTab{}, ua: strings.Replace(ua, "HeadlessChrome", "Chrome", 1), lastUsed: time.Now()}, nil
}

func newBrowserTab(p *browserProc, name string) (*browserTab, error) {
	ctx, cancel := chromedp.NewContext(p.root)
	t := &browserTab{id: randID(), name: name, proc: p, ctx: ctx, close: cancel,
		created: time.Now(), lastUsed: time.Now(), frameWake: make(chan struct{})}
	if err := chromedp.Listen(ctx, t.onEvent); err != nil {
		cancel()
		return nil, err
	}
	if c := chromedp.FromContext(ctx); c != nil && c.Target != nil {
		t.mu.Lock()
		t.mainFrame = string(c.Target.TargetID)
		t.mu.Unlock()
	}
	err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
		_, err := cdp.Call(ctx, tg, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{UserAgent: p.ua})
		return err
	}))
	if err != nil {
		cancel()
		return nil, err
	}
	go t.setCast(castBackground) // keeps recent frames for proof clips
	return t, nil
}

// refreshTitle reads the page title once the new page has had a moment to set it.
func (t *browserTab) refreshTitle() {
	time.Sleep(1500 * time.Millisecond)
	var title string
	if t.run(context.Background(), 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		title, err = evalJS[string](ctx, tg, `document.title`)
		return err
	}) == nil {
		t.mu.Lock()
		t.title = title
		t.mu.Unlock()
	}
}

func (t *browserTab) touch() {
	t.mu.Lock()
	t.lastUsed = time.Now()
	t.mu.Unlock()
}

func (t *browserTab) addEvent(kind, text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	t.events = append(t.events, browserEvent{Seq: t.seq, At: time.Now(), Kind: kind, Text: clip(text, 500)})
	if len(t.events) > browserEventsKept {
		t.events = append([]browserEvent(nil), t.events[len(t.events)-browserEventsKept:]...)
	}
}

func (t *browserTab) eventsSince(seq int64) []browserEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []browserEvent
	for _, e := range t.events {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out
}

func (t *browserTab) curSeq() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seq
}

// onEvent runs on the tab's read loop: it must not block or call the browser
// directly, so replies to the browser go out on their own goroutine.
func (t *browserTab) onEvent(ev any) {
	switch e := ev.(type) {
	case *page.EventJavascriptDialogOpening:
		dialog := fmt.Sprintf("%s(%q)", e.Type, e.Message)
		t.addEvent("dialog", dialog+" on "+clip(e.URL, 120))
		go func() {
			_ = chromedp.Do(t.ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
				_, err := cdp.Call(ctx, tg, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true, PromptText: e.DefaultPrompt})
				return err
			}))
			t.proofShot(dialog, e.URL)
		}()
	case *runtime.EventConsoleAPICalled:
		parts := make([]string, 0, len(e.Args))
		for _, a := range e.Args {
			switch {
			case len(a.Value) > 0:
				parts = append(parts, strings.Trim(string(a.Value), `"`))
			case a.Description != "":
				parts = append(parts, a.Description)
			default:
				parts = append(parts, string(a.Type))
			}
		}
		t.addEvent("console", string(e.Type)+": "+strings.Join(parts, " "))
	case *runtime.EventExceptionThrown:
		if d := e.ExceptionDetails; d != nil {
			msg := d.Text
			if d.Exception != nil && d.Exception.Description != "" {
				msg = d.Exception.Description
			}
			t.addEvent("error", msg)
		}
	case *page.EventFrameNavigated:
		if e.Frame != nil && e.Frame.ParentID == "" {
			t.mu.Lock()
			own := t.mainFrame == "" || string(e.Frame.ID) == t.mainFrame
			if own {
				t.url, t.title = e.Frame.URL+e.Frame.URLFragment, ""
			}
			t.mu.Unlock()
			if own {
				t.addEvent("nav", clip(e.Frame.URL+e.Frame.URLFragment, 200))
				go t.refreshTitle()
			}
		}
	case *network.EventRequestWillBeSent, *network.EventResponseReceived, *network.EventLoadingFinished, *network.EventLoadingFailed:
		t.onNetEvent(ev)
	case *page.EventScreencastFrame:
		t.mu.Lock()
		t.frame, t.frameAt = e.Data, time.Now()
		t.recordFrameLocked(e.Data, t.frameAt)
		if e.Metadata != nil {
			t.frameW, t.frameH = e.Metadata.DeviceWidth, e.Metadata.DeviceHeight
		}
		close(t.frameWake)
		t.frameWake = make(chan struct{})
		t.mu.Unlock()
		sid := e.SessionID
		go func() {
			_ = chromedp.Do(t.ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
				_, err := cdp.Call(ctx, tg, page.ScreencastFrameAck, page.ScreencastFrameAckParams{SessionID: sid})
				return err
			}))
		}()
	}
}

// ── lifecycle ───────────────────────────────────────────────────────────────

func (m *browserMgr) closeTabLocked(t *browserTab) {
	t.close()
	delete(m.tabs, t.id)
	delete(t.proc.tabs, t.id)
}

func (m *browserMgr) dropProcLocked(p *browserProc) {
	m.stopProcLocked(p)
	if !p.keepDir {
		go removeProfile(p.dir)
	}
}

func (m *browserMgr) stopProcLocked(p *browserProc) {
	for _, t := range p.tabs {
		t.close()
		delete(m.tabs, t.id)
	}
	p.cancel()
	delete(m.procs, p.key)
	log.Printf("[browser] closed %s", p.key)
}

// removeProfile deletes a browser's profile; Chrome's child processes hold
// files in it for a moment after the browser exits, so it retries.
func removeProfile(dir string) {
	for i := 0; i < 20; i++ {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (m *browserMgr) evictLocked() {
	var oldest *browserProc
	for _, p := range m.procs {
		if isOperatorKey(p.key) {
			continue
		}
		if oldest == nil || p.lastUsed.Before(oldest.lastUsed) {
			oldest = p
		}
	}
	if oldest != nil {
		m.dropProcLocked(oldest)
	}
}

func (m *browserMgr) janitor() {
	for range time.Tick(time.Minute) {
		m.mu.Lock()
		for _, p := range m.procs {
			if p.root.Err() != nil {
				m.dropProcLocked(p)
				continue
			}
			if isOperatorKey(p.key) {
				continue // the operator's browser stays open until they close it
			}
			for _, t := range p.tabs {
				t.mu.Lock()
				idle := t.viewers == 0 && time.Since(t.lastUsed) > browserTabIdle
				t.mu.Unlock()
				if idle || t.ctx.Err() != nil {
					m.closeTabLocked(t)
				}
			}
			if len(p.tabs) == 0 && time.Since(p.lastUsed) > 2*time.Minute {
				m.dropProcLocked(p)
			}
		}
		m.mu.Unlock()
	}
}

// CloseBrowsers ends every browser; called on shutdown so no Chrome outlives
// the server.
func (s *Server) CloseBrowsers() {
	m := browsers
	m.mu.Lock()
	var dirs []string
	for _, p := range m.procs {
		m.stopProcLocked(p)
		if !p.keepDir {
			dirs = append(dirs, p.dir)
		}
	}
	m.mu.Unlock()
	for _, d := range dirs {
		removeProfile(d)
	}
}

// ── actions ─────────────────────────────────────────────────────────────────

// run executes one browser step on the tab, bounded in time and by the
// caller's context.
func (t *browserTab) run(ctx context.Context, limit time.Duration, f func(ctx context.Context, tg *chromedp.Target) error) error {
	cctx, cancel := context.WithTimeout(t.ctx, limit)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	return chromedp.Do(cctx, chromedp.Func(f))
}

func evalJS[T any](ctx context.Context, tg *chromedp.Target, js string) (T, error) {
	return chromedp.Evaluate[T](js, chromedp.EvalAwaitPromise)(ctx, tg)
}

// settle waits for a navigation the last step may have started to finish.
func (t *browserTab) settle(ctx context.Context) {
	time.Sleep(250 * time.Millisecond)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		var state string
		err := t.run(ctx, 2*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			var err error
			state, err = evalJS[string](ctx, tg, `document.readyState`)
			return err
		})
		if err == nil && state == "complete" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // late dialogs and console output
}

type snapResult struct {
	URL       string `json:"url"`
	Title     string `json:"title"`
	Text      string `json:"text"`
	Refs      int    `json:"refs"`
	Truncated int    `json:"truncated"`
}

// snapshotJS lists the page in reading order: visible text, headings, forms,
// iframes, and each interactive element with a [ref] to act on.
const snapshotJS = `(function(max){
var out=[],n=0,len=0,more=0,pend='';
var old=document.querySelectorAll('[data-arcane-ref]');for(var i=0;i<old.length;i++)old[i].removeAttribute('data-arcane-ref');
function clean(s,m){s=(s==null?'':String(s)).replace(/\s+/g,' ').trim();return m&&s.length>m?s.slice(0,m)+'…':s;}
function push(l){if(!l)return;if(len+l.length+1>max){more+=l.length;return;}out.push(l);len+=l.length+1;}
function flush(){if(pend){push(clean(pend,400));pend='';}}
var vc=new WeakMap();
function vis(e){if(vc.has(e))return vc.get(e);var v=e.checkVisibility?e.checkVisibility({checkVisibilityCSS:true}):!!(e.offsetWidth||e.offsetHeight||e.getClientRects().length);vc.set(e,v);return v;}
var SKIP={SCRIPT:1,STYLE:1,NOSCRIPT:1,TEMPLATE:1,HEAD:1,svg:1,SVG:1};
var BLOCK=/^(DIV|P|LI|UL|OL|TR|TD|TH|TABLE|SECTION|ARTICLE|HEADER|FOOTER|NAV|MAIN|ASIDE|FORM|BR|PRE|BLOCKQUOTE|DL|DT|DD|FIGURE|H[1-6]|HR|LABEL|FIELDSET)$/;
function inter(e){var t=e.tagName;if(t==='A')return e.hasAttribute('href');if(t==='BUTTON'||t==='SELECT'||t==='TEXTAREA'||t==='SUMMARY')return true;if(t==='INPUT')return e.type!=='hidden';
var r=e.getAttribute('role');if(r==='button'||r==='link'||r==='tab'||r==='menuitem'||r==='checkbox'||r==='option')return true;
if(e.isContentEditable&&!(e.parentElement&&e.parentElement.isContentEditable))return true;return e.hasAttribute('onclick');}
function at(e,ns){var s='';ns.forEach(function(a){var v=e.getAttribute(a);if(v!==null&&v!=='')s+=' '+a+'="'+clean(v,60)+'"';});return s;}
function desc(e){var t=e.tagName.toLowerCase(),nm=clean(e.innerText||e.getAttribute('aria-label')||e.title||e.getAttribute('alt')||e.value,80);
if(t==='a')return 'link "'+nm+'" -> '+clean(e.getAttribute('href'),120);
if(t==='input'){var ty=(e.type||'').toLowerCase();var v=ty==='password'?(e.value?'(set)':''):clean(e.value,60);var c=(ty==='checkbox'||ty==='radio')?(e.checked?' checked':' unchecked'):'';return 'input'+at(e,['type','name','id','placeholder'])+(v?' value="'+v+'"':'')+c;}
if(t==='textarea')return 'textarea'+at(e,['name','id','placeholder'])+' value="'+clean(e.value,80)+'"';
if(t==='select'){var o=[].slice.call(e.options,0,10).map(function(x){return clean(x.text,30);}).join(' | ');var so=e.options[e.selectedIndex];return 'select'+at(e,['name','id'])+' selected="'+clean(so&&so.text,40)+'" options: '+o;}
return (e.getAttribute('role')||t)+' "'+nm+'"'+(t==='button'?at(e,['type']):'');}
function walk(node){for(var c=node.firstChild;c;c=c.nextSibling){
if(c.nodeType===3){if(c.parentElement&&vis(c.parentElement))pend+=' '+c.nodeValue;continue;}
if(c.nodeType!==1||SKIP[c.tagName])continue;var e=c,t=e.tagName;
if(t==='IFRAME'||t==='FRAME'){flush();push('iframe'+at(e,['src','name','id']));continue;}
var blk=BLOCK.test(t);if(blk)flush();
if(t==='FORM')push('form'+at(e,['action','method','id']));
if(inter(e)&&vis(e)){flush();n++;e.setAttribute('data-arcane-ref',n);push('['+n+'] '+desc(e));continue;}
if(/^H[1-6]$/.test(t)){if(vis(e))push('#'.repeat(+t[1])+' '+clean(e.innerText,200));continue;}
if(e.shadowRoot)walk(e.shadowRoot);walk(e);if(blk)flush();}}
if(document.body)walk(document.body);flush();
return {url:location.href,title:document.title,text:out.join('\n'),refs:n,truncated:more};})(%d)`

func (t *browserTab) snapshot(ctx context.Context, max int) (snapResult, error) {
	if max <= 0 {
		max = 6000
	}
	var r snapResult
	err := t.run(ctx, 15*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		r, err = evalJS[snapResult](ctx, tg, fmt.Sprintf(snapshotJS, max))
		return err
	})
	if err == nil {
		t.mu.Lock()
		t.url, t.title = r.URL, r.Title
		t.mu.Unlock()
	}
	return r, err
}

type locateResult struct {
	X, Y    float64
	Tag     string
	Covered string
}

const locateJS = `(function(ref,sel){var e=ref?document.querySelector('[data-arcane-ref="'+ref+'"]'):document.querySelector(sel);if(!e)return null;
e.scrollIntoView({block:'center',inline:'center'});var r=e.getBoundingClientRect();var x=r.left+r.width/2,y=r.top+r.height/2;
var top=document.elementFromPoint(x,y);var cov=(top&&top!==e&&!e.contains(top)&&!top.contains(e))?top.tagName.toLowerCase()+(top.id?'#'+top.id:''):'';
return {x:x,y:y,tag:e.tagName.toLowerCase(),covered:cov};})(%s,%s)`

func (t *browserTab) locate(ctx context.Context, ref int, sel string) (locateResult, error) {
	if ref <= 0 && strings.TrimSpace(sel) == "" {
		return locateResult{}, errors.New("give ref (from snapshot) or selector")
	}
	refJS, _ := json.Marshal(ref)
	if ref <= 0 {
		refJS = []byte("0")
	}
	selJS, _ := json.Marshal(sel)
	var r *locateResult
	err := t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		r, err = evalJS[*locateResult](ctx, tg, fmt.Sprintf(locateJS, refJS, selJS))
		return err
	})
	if err != nil {
		return locateResult{}, err
	}
	if r == nil {
		if ref > 0 {
			return locateResult{}, fmt.Errorf("ref %d is not on the page any more: take a new snapshot", ref)
		}
		return locateResult{}, fmt.Errorf("no element matches %q", sel)
	}
	return *r, nil
}

func (t *browserTab) mouseClick(ctx context.Context, x, y float64) error {
	return t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		for _, ty := range []input.DispatchMouseEventType{input.DispatchMouseEventTypeMouseMoved, input.DispatchMouseEventTypeMousePressed, input.DispatchMouseEventTypeMouseReleased} {
			p := input.DispatchMouseEventParams{Type: ty, X: x, Y: y}
			if ty != input.DispatchMouseEventTypeMouseMoved {
				p.Button, p.ClickCount = input.MouseButtonLeft, 1
				if ty == input.DispatchMouseEventTypeMousePressed {
					p.Buttons = 1
				}
			}
			if _, err := cdp.Call(ctx, tg, input.DispatchMouseEvent, p); err != nil {
				return err
			}
		}
		return nil
	})
}

var browserKeyCodes = map[string]struct {
	code string
	vk   int64
	text string
}{
	"Enter": {"Enter", 13, "\r"}, "Tab": {"Tab", 9, ""}, "Escape": {"Escape", 27, ""}, "Backspace": {"Backspace", 8, ""},
	"Delete": {"Delete", 46, ""}, "ArrowUp": {"ArrowUp", 38, ""}, "ArrowDown": {"ArrowDown", 40, ""},
	"ArrowLeft": {"ArrowLeft", 37, ""}, "ArrowRight": {"ArrowRight", 39, ""}, "Home": {"Home", 36, ""},
	"End": {"End", 35, ""}, "PageUp": {"PageUp", 33, ""}, "PageDown": {"PageDown", 34, ""}, "Space": {"Space", 32, " "},
}

func (t *browserTab) pressKey(ctx context.Context, key string) error {
	k, ok := browserKeyCodes[key]
	if !ok {
		if len([]rune(key)) != 1 {
			return fmt.Errorf("unknown key %q: use Enter, Tab, Escape, Backspace, Delete, Arrow*, Home, End, PageUp, PageDown, Space or one character", key)
		}
		k.text = key
	}
	name := key
	if key == "Space" {
		name = " "
	}
	return t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		down := input.DispatchKeyEventParams{Type: input.DispatchKeyEventTypeKeyDown, Key: name, Code: k.code, WindowsVirtualKeyCode: k.vk, Text: k.text}
		if k.text == "" {
			down.Type = input.DispatchKeyEventTypeRawKeyDown
		}
		if _, err := cdp.Call(ctx, tg, input.DispatchKeyEvent, down); err != nil {
			return err
		}
		_, err := cdp.Call(ctx, tg, input.DispatchKeyEvent, input.DispatchKeyEventParams{Type: input.DispatchKeyEventTypeKeyUp, Key: name, Code: k.code, WindowsVirtualKeyCode: k.vk})
		return err
	})
}

// fillJS focuses the element and selects its content, so typed text replaces
// it. Select elements are set directly. Returns "select", "typed" or "".
const fillJS = `(function(ref,sel,val){var e=ref?document.querySelector('[data-arcane-ref="'+ref+'"]'):document.querySelector(sel);if(!e)return '';
e.scrollIntoView({block:'center'});e.focus();
if(e.tagName==='SELECT'){var o=[].find.call(e.options,function(x){return x.value===val||x.text.trim()===val;});if(!o)return 'nooption';e.value=o.value;e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));return 'select';}
if(e.type==='checkbox'||e.type==='radio'){var want=!/^(false|0|off|no|)$/i.test(val);if(e.checked!==want)e.click();return 'select';}
if('value' in e && e.tagName!=='BUTTON'){e.select&&e.select();if(val===''){var d=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value');d&&d.set?d.set.call(e,''):e.value='';e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));return 'select';}return 'typed';}
if(e.isContentEditable){document.execCommand('selectAll');return 'typed';}return 'typed';})(%s,%s,%s)`

func (t *browserTab) fill(ctx context.Context, ref int, sel, value string) error {
	if ref <= 0 && strings.TrimSpace(sel) == "" {
		return errors.New("give ref (from snapshot) or selector")
	}
	refJS, _ := json.Marshal(ref)
	selJS, _ := json.Marshal(sel)
	valJS, _ := json.Marshal(value)
	var mode string
	if err := t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		mode, err = evalJS[string](ctx, tg, fmt.Sprintf(fillJS, refJS, selJS, valJS))
		return err
	}); err != nil {
		return err
	}
	switch mode {
	case "":
		if ref > 0 {
			return fmt.Errorf("ref %d is not on the page any more: take a new snapshot", ref)
		}
		return fmt.Errorf("no element matches %q", sel)
	case "nooption":
		return fmt.Errorf("the select has no option %q", value)
	case "typed":
		return t.run(ctx, 20*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			_, err := cdp.Call(ctx, tg, input.InsertText, input.InsertTextParams{Text: value})
			return err
		})
	}
	return nil
}

// back goes one page back. A page restored from the back/forward cache fires
// no load event, so this waits for the document instead.
func (t *browserTab) back(ctx context.Context) error {
	if err := t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		_, err := evalJS[bool](ctx, tg, `(history.back(), true)`)
		return err
	}); err != nil {
		return err
	}
	t.settle(ctx)
	return nil
}

func (t *browserTab) navigate(ctx context.Context, raw string) (int64, error) {
	var status int64
	err := t.run(ctx, browserActionLimit, func(ctx context.Context, tg *chromedp.Target) error {
		resp, err := chromedp.NavigateResponse(raw)(ctx, tg)
		if resp != nil {
			status = resp.Status
		}
		return err
	})
	return status, err
}

// screenshot saves a PNG of the tab next to the report screenshots and
// returns the URL it is served from.
func (s *Server) browserScreenshot(ctx context.Context, t *browserTab, full bool) (string, error) {
	var png []byte
	err := t.run(ctx, browserActionLimit, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		if full {
			png, err = chromedp.FullScreenshot(100)(ctx, tg)
		} else {
			png, err = chromedp.CaptureScreenshot()(ctx, tg)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(png)
	name := hex.EncodeToString(sum[:]) + ".png"
	dir := filepath.Join(s.m.dir, "evidence", "screens")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, name), png, 0o644); err != nil {
		return "", err
	}
	return "/api/evidence/screens/" + name, nil
}

// browserURLAllowed keeps the browser on the web: no local files or browser
// internals, and never the ARCANE app, its proxy or its database.
func (s *Server) browserURLAllowed(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	case "about", "data":
		return nil // about:blank, and data: pages for clickjacking or CSRF demos
	default:
		return fmt.Errorf("the browser opens http(s), data: and about: URLs only, not %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	if host != "localhost" && !strings.HasSuffix(host, ".localhost") && (ip == nil || !(ip.IsLoopback() || ip.IsUnspecified())) {
		return nil
	}
	port := u.Port()
	if port == "" {
		return nil
	}
	blocked := map[string]bool{"2705": true, "8788": true, "54329": true}
	if addr := s.browserProxy(); addr != "" {
		if _, p, err := net.SplitHostPort(strings.TrimPrefix(addr, "http://")); err == nil {
			blocked[p] = true
		}
	}
	if blocked[port] {
		return errors.New("that port is the ARCANE app, its proxy or its database: the browser may not open it")
	}
	return nil
}

func (s *Server) browserProxy() string {
	if s.m == nil {
		return ""
	}
	return s.m.ProxyAddr()
}

func (t *browserTab) info() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	return map[string]any{"id": t.id, "name": t.name, "task_id": t.proc.taskID, "browser": t.proc.key,
		"url": t.url, "title": t.title, "viewers": t.viewers, "last_used": t.lastUsed, "created": t.created}
}

// browserTabs lists open tabs, newest use first, optionally for one task.
func browserTabs(taskID int64) []map[string]any {
	m := browsers
	m.mu.Lock()
	tabs := make([]*browserTab, 0, len(m.tabs))
	for _, t := range m.tabs {
		if t.ctx.Err() == nil && !isOperatorKey(t.proc.key) && (taskID == 0 || t.proc.taskID == taskID) {
			tabs = append(tabs, t)
		}
	}
	m.mu.Unlock()
	out := make([]map[string]any, 0, len(tabs))
	for _, t := range tabs {
		out = append(out, t.info())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["last_used"].(time.Time).After(out[j]["last_used"].(time.Time))
	})
	return out
}

func lookupBrowserTab(id string) *browserTab {
	m := browsers
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tabs[id]; t != nil && t.ctx.Err() == nil {
		return t
	}
	return nil
}

func closeBrowserTab(id string) bool {
	m := browsers
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tabs[id]
	if t == nil {
		return false
	}
	m.closeTabLocked(t)
	return true
}
