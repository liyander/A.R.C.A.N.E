package server

// The operator's AI browser: a persistent headless Chrome the operator opens
// from the AI browser page, signs in to sites with (the profile and its
// cookies survive restarts), and tests applications in, with an AI copilot in
// a sidebar that drives the same tab the operator is looking at.
//
// Unlike the per-task browsers it is never closed for being idle, it is not
// listed on the Live browser page, and recording its traffic is a choice: off
// keeps personal sign-ins (Google and the like) out of the traffic store.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/liyander/A.R.C.A.N.E/agent"
)

const (
	operatorHome  = "https://duckduckgo.com/" // start page and search engine
	operatorKey   = "operator"                // account A's browser; account B's is operatorKey + "-b"
	pilotAgentKey = "browserpilot"
)

// The AI browser has two accounts, each its own browser and profile, so the
// operator can sign in as two different users and test access control: A is
// the main one, B the second user.

type operatorAcct struct {
	active string // the tab the operator is looking at; the copilot acts on it
	next   int    // tab numbering
}

var operatorState = struct {
	sync.Mutex
	accts map[string]*operatorAcct
}{accts: map[string]*operatorAcct{"a": {}, "b": {}}}

func acctState(acct string) *operatorAcct { return operatorState.accts[normAcct(acct)] }

// normAcct maps anything but "b" to "a".
func normAcct(acct string) string {
	if strings.EqualFold(strings.TrimSpace(acct), "b") {
		return "b"
	}
	return "a"
}

func operatorKeyFor(acct string) string {
	if normAcct(acct) == "b" {
		return operatorKey + "-b"
	}
	return operatorKey
}

// isOperatorKey reports whether a browser process belongs to the AI browser.
func isOperatorKey(k string) bool { return k == operatorKey || k == operatorKey+"-b" }

func acctOfKey(k string) string {
	if k == operatorKey+"-b" {
		return "b"
	}
	return "a"
}

type operatorAcctCtxKey struct{}

// withOperatorAcct makes the copilot's browser calls use the given account.
func withOperatorAcct(ctx context.Context, acct string) context.Context {
	return context.WithValue(ctx, operatorAcctCtxKey{}, normAcct(acct))
}

func operatorAcctFrom(ctx context.Context) string {
	if v, ok := ctx.Value(operatorAcctCtxKey{}).(string); ok {
		return v
	}
	return "a"
}

var pilotConvs sync.Map // conversation id → bool: is it a copilot conversation

// isPilotRun reports whether the caller is the AI browser's copilot, whose
// browser tool drives the operator's browser instead of a task browser.
func (s *Server) isPilotRun(ctx context.Context) bool {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID > 0 || !strings.HasPrefix(ri.SessionID, "conv-") || s.m == nil || s.m.pg == nil {
		return false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
	if err != nil {
		return false
	}
	if v, ok := pilotConvs.Load(id); ok {
		return v.(bool)
	}
	c, err := s.m.pg.GetConversation(id)
	if err != nil {
		return false
	}
	is := c != nil && c.AgentKey == pilotAgentKey
	pilotConvs.Store(id, is)
	return is
}

func (s *Server) operatorProfileDir(acct string) string {
	if normAcct(acct) == "b" {
		return filepath.Join(s.m.dir, "browser", "operator-profile-b")
	}
	return filepath.Join(s.m.dir, "browser", "operator-profile")
}

// operatorProcLocked returns an account's browser, starting it when asked.
// Call with browsers.mu held.
func (s *Server) operatorProcLocked(acct string, start, record bool) (*browserProc, error) {
	m := browsers
	m.once.Do(func() { go m.janitor() })
	key := operatorKeyFor(acct)
	p := m.procs[key]
	if p != nil && p.root.Err() != nil {
		m.dropProcLocked(p)
		p = nil
	}
	if p == nil {
		if !start {
			if normAcct(acct) == "b" {
				return nil, errors.New("account B's browser is not open: open it on the AI browser page (Second account)")
			}
			return nil, errors.New("the AI browser is not open: start it on the AI browser page")
		}
		var err error
		p, err = s.startBrowser(key, 0, browserOpts{profileDir: s.operatorProfileDir(acct), record: record, stealth: true})
		if err != nil {
			return nil, err
		}
		m.procs[key] = p
	}
	return p, nil
}

func (s *Server) newOperatorTabLocked(p *browserProc) (*browserTab, error) {
	st := acctState(acctOfKey(p.key))
	operatorState.Lock()
	st.next++
	name := fmt.Sprintf("tab %d", st.next)
	operatorState.Unlock()
	t, err := newBrowserTab(p, name)
	if err != nil {
		return nil, err
	}
	p.tabs[t.id] = t
	browsers.tabs[t.id] = t
	operatorState.Lock()
	st.active = t.id
	operatorState.Unlock()
	return t, nil
}

// operatorTab returns the tab the operator is looking at in an account,
// opening that browser (account A only) and a first tab when needed.
func (s *Server) operatorTab(acct string, start bool) (*browserTab, error) {
	m := browsers
	m.mu.Lock()
	defer m.mu.Unlock()
	if normAcct(acct) == "b" {
		start = false // only the operator opens the second account
	}
	p, err := s.operatorProcLocked(acct, start, true)
	if err != nil {
		return nil, err
	}
	st := acctState(acct)
	operatorState.Lock()
	active := st.active
	operatorState.Unlock()
	if t := p.tabs[active]; t != nil && t.ctx.Err() == nil {
		t.touch()
		return t, nil
	}
	for _, t := range p.tabs {
		if t.ctx.Err() == nil {
			operatorState.Lock()
			st.active = t.id
			operatorState.Unlock()
			t.touch()
			return t, nil
		}
	}
	return s.newOperatorTabLocked(p)
}

func (s *Server) acctStatus(acct string) map[string]any {
	m := browsers
	m.mu.Lock()
	p := m.procs[operatorKeyFor(acct)]
	var tabs []*browserTab
	running, record := false, true
	if p != nil && p.root.Err() == nil {
		running, record = true, p.record
		for _, t := range p.tabs {
			if t.ctx.Err() == nil {
				tabs = append(tabs, t)
			}
		}
	}
	m.mu.Unlock()
	infos := make([]map[string]any, 0, len(tabs))
	for _, t := range tabs {
		infos = append(infos, t.info())
	}
	// stable order: by name number
	for i := 1; i < len(infos); i++ {
		for j := i; j > 0 && tabNum(infos[j]["name"]) < tabNum(infos[j-1]["name"]); j-- {
			infos[j], infos[j-1] = infos[j-1], infos[j]
		}
	}
	operatorState.Lock()
	active := acctState(acct).active
	operatorState.Unlock()
	return map[string]any{"running": running, "record": record, "active": active, "tabs": infos}
}

// operatorStatus is account A's state at the top level (what the page has
// always read) plus account B's under "second".
func (s *Server) operatorStatus() map[string]any {
	out := s.acctStatus("a")
	out["second"] = s.acctStatus("b")
	out["available"] = findBrowser() != ""
	out["proxy"] = s.browserProxy() != ""
	return out
}

func tabNum(v any) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(fmt.Sprint(v), "tab "))
	return n
}

func (s *Server) operatorBrowserAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.operatorStatus())
}

// operatorStartAPI opens an account's browser. Changing record restarts it
// (the proxy is a launch flag); the profile, and so every sign-in, is kept.
func (s *Server) operatorStartAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Record  *bool  `json:"record"`
		URL     string `json:"url"`
		Account string `json:"account"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	record := in.Record == nil || *in.Record
	m := browsers
	m.mu.Lock()
	if p := m.procs[operatorKeyFor(in.Account)]; p != nil && p.root.Err() == nil && p.record != record {
		m.dropProcLocked(p)
	}
	p, err := s.operatorProcLocked(in.Account, true, record)
	var t *browserTab
	if err == nil && len(p.tabs) == 0 {
		t, err = s.newOperatorTabLocked(p)
	}
	m.mu.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t != nil && strings.TrimSpace(in.URL) == "" { // a fresh browser opens the start page
		in.URL = operatorHome
	}
	if t != nil && strings.TrimSpace(in.URL) != "" {
		if err := s.browserURLAllowed(in.URL); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		go func() { _, _ = t.navigate(context.Background(), in.URL) }()
	}
	log.Printf("[browser] operator browser %s open (recording %v)", normAcct(in.Account), record)
	writeJSON(w, 200, s.operatorStatus())
}

func (s *Server) operatorStopAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Account string `json:"account"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	m := browsers
	m.mu.Lock()
	if p := m.procs[operatorKeyFor(in.Account)]; p != nil {
		m.dropProcLocked(p) // keepDir: the profile and its sign-ins stay
	}
	m.mu.Unlock()
	writeJSON(w, 200, s.operatorStatus())
}

func (s *Server) operatorNewTabAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL     string `json:"url"`
		Account string `json:"account"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if strings.TrimSpace(in.URL) != "" {
		if err := s.browserURLAllowed(in.URL); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	m := browsers
	m.mu.Lock()
	p, err := s.operatorProcLocked(in.Account, false, true)
	var t *browserTab
	if err == nil {
		if len(p.tabs) >= browserMaxTabs {
			err = fmt.Errorf("at most %d tabs: close one first", browserMaxTabs)
		} else {
			t, err = s.newOperatorTabLocked(p)
		}
	}
	m.mu.Unlock()
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if strings.TrimSpace(in.URL) == "" {
		in.URL = operatorHome // a new tab opens the default search engine
	}
	go func() { _, _ = t.navigate(context.Background(), in.URL) }()
	writeJSON(w, 200, s.operatorStatus())
}

func (s *Server) operatorActiveAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TabID string `json:"tab_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	t := lookupBrowserTab(in.TabID)
	if t == nil || !isOperatorKey(t.proc.key) {
		writeErr(w, 404, "no such tab in the AI browser")
		return
	}
	operatorState.Lock()
	acctState(acctOfKey(t.proc.key)).active = t.id
	operatorState.Unlock()
	writeJSON(w, 200, s.operatorStatus())
}

const pilotPrompt = `You are the copilot in the operator's AI browser. The operator watches the same browser tab you drive with the browser tool, and can click and type in it too.

How to work:
- Start with browser snapshot to see the page the operator is on. Act on [n] refs from the latest snapshot.
- Do what the operator asks: explore the application, map its features and inputs, test them for vulnerabilities (XSS, injection, access control, logic flaws, CSRF, open redirects), and explain what you see.
- Say what you are about to do before anything with side effects, and keep to the application and scope the operator gives you.
- The operator may be signed in to accounts in this browser. Never change account settings, passwords or payment details, never send messages or make purchases, and never type credentials the operator did not give you for this purpose.
- When traffic recording is on, every request is recorded: use traffic_search and traffic_get to read the raw requests and responses behind what you saw.
- An alert() that fires shows as a dialog event, and a proof screenshot and a short clip of the moments around it are saved automatically: report their URLs.
- The operator can open a second account (account B: another browser, signed in as a different user). To test access control, do the action as the main account, then repeat it with browser account="b" (or compare_access with recorded requests) and compare what each user can see and do. If account B is not open, ask the operator to open it.
- Attacks that need a page of your own (CSRF forms, clickjacking frames, postMessage exploits, a sink for stolen data) go through exploit_server: host the page, open it in the browser to check it, then check its log for visits.
- When you prove something, give the operator the steps, the payload, the evidence (URL, request, screenshot), and save_poc with a script that reproduces it.
- Keep replies short: what you did, what you found, what you suggest next.`

// pilotPromptV1 is the first prompt: an unedited copy is upgraded to pilotPrompt.
const pilotPromptV1 = `You are the copilot in the operator's AI browser. The operator watches the same browser tab you drive with the browser tool, and can click and type in it too.

How to work:
- Start with browser snapshot to see the page the operator is on. Act on [n] refs from the latest snapshot.
- Do what the operator asks: explore the application, map its features and inputs, test them for vulnerabilities (XSS, injection, access control, logic flaws, CSRF, open redirects), and explain what you see.
- Say what you are about to do before anything with side effects, and keep to the application and scope the operator gives you.
- The operator may be signed in to accounts in this browser. Never change account settings, passwords or payment details, never send messages or make purchases, and never type credentials the operator did not give you for this purpose.
- When traffic recording is on, every request is recorded: use traffic_search and traffic_get to read the raw requests and responses behind what you saw.
- An alert() that fires shows as a dialog event, and a proof screenshot is taken automatically: report its URL.
- When you prove something, give the operator the steps, the payload, the evidence (URL, request, screenshot), and save_poc with a script that reproduces it.
- Keep replies short: what you did, what you found, what you suggest next.`

func (s *Server) seedPilotAgent() {
	if err := s.seedJobAgent("browser_pilot_seed_v1", pilotAgentKey, "Browser copilot",
		"Drives the operator's AI browser: explores and pentests the application the operator is on.", pilotPrompt,
		[]string{"browser", "traffic_search", "traffic_get", "traffic_secrets", "analyze_js", "oob_new_url", "oob_check",
			"compare_access", "race_request", "list_test_accounts", "run_login_macro", "list_login_macros",
			"remember_target", "recall_target", "find_playbooks", "save_poc", "list_pocs", "run_poc"}); err != nil {
		log.Printf("[automation] seed browser copilot: %v", err)
	}
	// Upgrade the prompt only if nobody has edited it.
	if a, err := s.m.pg.GetAgentByKey(pilotAgentKey); err == nil && a != nil {
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && strings.TrimSpace(cur) == strings.TrimSpace(pilotPromptV1) {
			if _, err := s.m.pg.SavePrompt(a.ID, pilotPrompt, "Second account, exploit server, proof clips", "system"); err != nil {
				log.Printf("[automation] upgrade browser copilot prompt: %v", err)
			}
		}
	}
}
