package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"log"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/llmrec"
	"github.com/liyander/A.R.C.A.N.E/norma/compaction"
	"github.com/liyander/A.R.C.A.N.E/norma/harness"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
)

// Agent harness: operator hook rules, loop and stuck guards, a stop gate that
// refuses unrecorded "confirmed" claims, model escalation, and the evaluation
// suite. The hook layer wraps the engine's existing steering/review hooks for
// every worker run.

const harnessConfigKey = "harness_config"

var harnessCfgCache struct {
	sync.Mutex
	cfg    agent.HarnessConfig
	loaded time.Time
}

// harnessConfig reads the settings (cached for a few seconds).
func harnessConfig(pg *db.DB) agent.HarnessConfig {
	harnessCfgCache.Lock()
	defer harnessCfgCache.Unlock()
	if time.Since(harnessCfgCache.loaded) < 5*time.Second {
		return harnessCfgCache.cfg
	}
	cfg := agent.DefaultHarnessConfig()
	if pg != nil {
		if v, ok, _ := pg.GetSetting(harnessConfigKey); ok && v != "" {
			_ = json.Unmarshal([]byte(v), &cfg)
		}
	}
	harnessCfgCache.cfg = cfg.Normalize()
	harnessCfgCache.loaded = time.Now()
	return harnessCfgCache.cfg
}

func saveHarnessConfig(pg *db.DB, cfg agent.HarnessConfig) error {
	cfg = cfg.Normalize()
	b, _ := json.Marshal(cfg)
	if err := pg.SetSetting(harnessConfigKey, string(b)); err != nil {
		return err
	}
	harnessCfgCache.Lock()
	harnessCfgCache.cfg, harnessCfgCache.loaded = cfg, time.Now()
	harnessCfgCache.Unlock()
	return nil
}

// ── hook rule cache ──────────────────────────────────────────────────────────

type compiledRule struct {
	db.HookRule
	re *regexp.Regexp
}

var hookRuleCache struct {
	sync.Mutex
	rules  []compiledRule
	loaded time.Time
}

func invalidateHookRules() {
	hookRuleCache.Lock()
	hookRuleCache.loaded = time.Time{}
	hookRuleCache.Unlock()
}

func activeHookRules(pg *db.DB) []compiledRule {
	hookRuleCache.Lock()
	defer hookRuleCache.Unlock()
	if time.Since(hookRuleCache.loaded) < 10*time.Second {
		return hookRuleCache.rules
	}
	hookRuleCache.loaded = time.Now()
	hookRuleCache.rules = nil
	if pg == nil {
		return nil
	}
	list, err := pg.ListHookRules()
	if err != nil {
		log.Printf("[harness] load hook rules: %v", err)
		return nil
	}
	for _, r := range list {
		if !r.Enabled {
			continue
		}
		c := compiledRule{HookRule: r}
		if r.InputPattern != "" {
			re, err := regexp.Compile(r.InputPattern)
			if err != nil {
				continue
			}
			c.re = re
		}
		hookRuleCache.rules = append(hookRuleCache.rules, c)
	}
	return hookRuleCache.rules
}

// matchToolPattern matches a glob (case-insensitive) or "*" against a tool name.
func matchToolPattern(pattern, name string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	for _, p := range strings.Split(pattern, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if ok, _ := path.Match(p, strings.ToLower(name)); ok {
			return true
		}
	}
	return false
}

// ── model escalation ─────────────────────────────────────────────────────────

// escalatingProvider sends a run's model calls to the escalation profile once
// the run is marked escalated (agent.Escalation on the context).
type escalatingProvider struct {
	base   llm.Provider
	s      *Server
	taskID string
}

// escalationDown remembers escalation profiles that failed (quota, bad key,
// unknown model, server down). The profile is usually outside the task's model chain, so the chain's
// exhaustion tracking never sees it; without this every escalated call would
// fail and end the run.
var escalationDown = struct {
	sync.Mutex
	until map[int64]time.Time
}{until: map[int64]time.Time{}}

func escalationUsable(id int64) bool {
	escalationDown.Lock()
	defer escalationDown.Unlock()
	return time.Now().After(escalationDown.until[id])
}

func markEscalationDown(id int64, err error) {
	wait := 5 * time.Minute
	if dailyLimitRe.MatchString(err.Error()) {
		wait = time.Hour
	}
	escalationDown.Lock()
	escalationDown.until[id] = time.Now().Add(wait)
	escalationDown.Unlock()
	log.Printf("[harness] escalation profile %d failed; using the task's own model for %s: %v", id, wait, oneLine(err.Error(), 200))
}

var dailyLimitRe = regexp.MustCompile(`(?i)daily|per[_ -]?day`)

// escalationFailed reports whether the escalation profile failed in a way the
// task's own model may survive, which is every error except a cancelled run.
// Escalation is there to rescue a run, so it must not end one. A profile that
// failed is left alone for a while, unless only this context was too long for it.
func escalationFailed(ctx context.Context, id int64, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if !compaction.IsOverflow(err) {
		markEscalationDown(id, err)
	}
	return true
}

// pick returns the provider for this call, and the escalation profile id when
// it is the escalation one (0 otherwise).
func (p escalatingProvider) pick(ctx context.Context) (llm.Provider, context.Context, int64) {
	if agent.EscalationFrom(ctx).Active() {
		if id := harnessConfig(p.s.m.pg).EscalateProfile; id > 0 && escalationUsable(id) {
			if sp, _, ok := p.s.providerForProfile(id); ok {
				return sp, llmrec.WithTaskID(ctx, p.taskID), id
			}
		}
	}
	return p.base, ctx, 0
}

func (p escalatingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	prov, ectx, id := p.pick(ctx)
	if id == 0 {
		return prov.Stream(ectx, req)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		started := false
		for ev, err := range prov.Stream(ectx, req) {
			if !started && escalationFailed(ctx, id, err) {
				for ev2, err2 := range p.base.Stream(ctx, req) {
					if !yield(ev2, err2) {
						return
					}
				}
				return
			}
			started = true
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p escalatingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	prov, ectx, id := p.pick(ctx)
	msg, stop, usage, err := prov.Complete(ectx, req)
	if id != 0 && escalationFailed(ctx, id, err) {
		return p.base.Complete(ctx, req)
	}
	return msg, stop, usage, err
}

// ── the hook layer ───────────────────────────────────────────────────────────

// loopExempt are tools that are legitimately called with the same input again
// (polling, planning).
var loopExempt = map[string]bool{
	"TodoWrite": true, "Sleep": true, "oob_check": true, "BashOutput": true, "TaskOutput": true,
	"graph_overview": true, "list_findings": true, "list_test_accounts": true,
}

// loopExemptCall also lets through the browser's observing actions: the page
// changes between calls, so the same input does not mean the same result.
// Repeating open on one URL still counts as a loop.
func loopExemptCall(name string, input []byte) bool {
	if loopExempt[name] || name == "delegate" {
		return true
	}
	if name == "browser" {
		var a struct {
			Action string `json:"action"`
		}
		if json.Unmarshal(input, &a) == nil {
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "snapshot", "events", "wait", "screenshot":
				return true
			}
		}
	}
	return false
}

// harnessGuard wraps a worker's hooks with operator rules, the loop and stuck
// guards and the stop gate. One guard per intent run.
type harnessGuard struct {
	inner    harness.HookRunner // steering + action review
	review   harness.HookRunner // action review only, for helper agents
	pg       *db.DB
	taskID   int64
	intentID int64
	emit     func(db.Activity)
	esc      *agent.Escalation
	child    bool

	mu         sync.Mutex
	recent     []string
	loopBlocks int
	consecErr  int
	stuckNudge bool
	recorded   bool
	gateBlocks int
	halted     bool
}

const (
	loopHistory   = 30
	loopHaltAfter = 8 // loop blocks before tool use is stopped for the intent
)

func (g *harnessGuard) event(kind, tool, detail string) {
	if g.pg != nil {
		g.pg.AddHarnessEvent(g.taskID, g.intentID, kind, tool, detail)
	}
	if g.emit != nil {
		summary := map[string]string{
			"loop_blocked":   "Loop guard blocked a repeated call",
			"loop_halted":    "Loop guard stopped tool use for this intent",
			"stuck_nudge":    "Stuck guard: many failed calls in a row",
			"stop_gate":      "Stop gate: claim without a recorded finding",
			"rule_blocked":   "Operator rule blocked a call",
			"rule_warned":    "Operator rule matched a call",
			"escalated":      "Switched to the escalation model",
			"helper_started": "Helper agent started",
			"recall":         "Recall: earlier work added to the prompt",
		}[kind]
		if summary == "" {
			summary = kind
		}
		if detail != "" {
			summary += ": " + oneLine(detail, 160)
		}
		g.emit(db.Activity{Kind: "harness", Tool: tool, Summary: summary, Detail: detail})
	}
}

// callSignature normalizes a tool call so trivially re-spaced JSON counts as the same call.
func callSignature(name string, input []byte) string {
	var v any
	if json.Unmarshal(input, &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			input = b
		}
	}
	return name + "|" + strings.Join(strings.Fields(string(input)), " ")
}

func (g *harnessGuard) applyRules(name string, input []byte) (bool, string) {
	for _, r := range activeHookRules(g.pg) {
		if r.TaskID != nil && *r.TaskID != g.taskID {
			continue
		}
		if !matchToolPattern(r.ToolPattern, name) || (r.re != nil && !r.re.Match(input)) {
			continue
		}
		g.pg.CountHookRuleHit(r.ID)
		if r.Action == "warn" {
			g.event("rule_warned", name, r.Name)
			continue
		}
		g.event("rule_blocked", name, r.Name)
		msg := strings.TrimSpace(r.Message)
		if msg == "" {
			msg = "This action is not allowed on this engagement."
		}
		return true, "[Operator rule: " + r.Name + "] " + msg + " The call was not executed; choose another way that respects this rule."
	}
	return false, ""
}

func (g *harnessGuard) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if blocked, msg := g.applyRules(name, input); blocked {
		return true, msg, nil
	}
	cfg := harnessConfig(g.pg)
	if cfg.LoopGuard && !loopExemptCall(name, input) {
		sig := callSignature(name, input)
		g.mu.Lock()
		if g.halted {
			g.mu.Unlock()
			return true, "[Loop guard] Tool use is stopped for this intent after repeated identical calls. Write your conclusion now: what you established, what is still open, and why.", nil
		}
		n := 0
		for _, s := range g.recent {
			if s == sig {
				n++
			}
		}
		if n >= cfg.LoopRepeat {
			g.loopBlocks++
			lb := g.loopBlocks
			halt := lb >= loopHaltAfter
			if halt {
				g.halted = true
			}
			g.mu.Unlock()
			g.event("loop_blocked", name, fmt.Sprintf("identical call already ran %d times: %s", n, oneLine(string(input), 300)))
			if cfg.EscalateOnStuck && lb >= 2 {
				g.esc.Trigger("loop guard: repeated identical calls")
			}
			if halt {
				g.event("loop_halted", name, "")
			}
			return true, fmt.Sprintf("[Loop guard] This exact %s call already ran %d times in this intent and its result will not change. "+
				"Use the earlier output, change the approach (another payload, parameter, endpoint or tool), or finish with what you have.", name, n), nil
		}
		g.recent = append(g.recent, sig)
		if len(g.recent) > loopHistory {
			g.recent = g.recent[len(g.recent)-loopHistory:]
		}
		nudge := g.stuckNudge
		g.stuckNudge = false
		g.mu.Unlock()
		if nudge {
			g.event("stuck_nudge", name, fmt.Sprintf("%d failed calls in a row", cfg.StuckErrors))
			if cfg.EscalateOnStuck {
				g.esc.Trigger("stuck guard: repeated failures")
			}
			return true, fmt.Sprintf("[Stuck guard] Your last %d tool calls failed. This call was not executed. Step back before continuing: "+
				"re-read the errors, check your assumptions (URL, auth, syntax, a missing tool), and try a different approach, or conclude with what you have.", cfg.StuckErrors), nil
		}
	}
	if g.inner != nil {
		return g.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (g *harnessGuard) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if g.inner != nil {
		g.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	cfg := harnessConfig(g.pg)
	g.mu.Lock()
	defer g.mu.Unlock()
	if name == "report_finding" && !isErr {
		g.recorded = true
	}
	if !isErr {
		g.consecErr = 0
		return
	}
	g.consecErr++
	if cfg.LoopGuard && g.consecErr >= cfg.StuckErrors {
		g.consecErr = 0
		g.stuckNudge = true
	}
}

// Claims of a confirmed vulnerability in a worker's final text, and phrases
// that mean the opposite.
var (
	confirmedClaim = regexp.MustCompile(`(?i)\b(is vulnerable|are vulnerable|vulnerability (is )?(confirmed|exists|found)|confirmed (an? |the )?([a-z\-/ ]{0,30})(vulnerab|injection|xss|sqli|ssrf|idor|rce|bypass|takeover|disclosure|traversal)|successfully exploited|exploited successfully|exploitation (succeeded|successful|confirmed)|proof of concept (works|worked|succeeded)|achieved (rce|remote code execution|account takeover)|`+
		// How workers actually phrase a success (seen in lab runs): "the payload was
		// effective", "the attack worked", "successfully retrieved the version",
		// "the lab is now solved".
		`(payload|attack|exploit|injection|bypass|poc)s?\b[^\n]{0,160}?\b(was|were|is|are) (effective|successful|working)|(payload|attack|exploit|injection|bypass|poc)s?\b[^\n]{0,160}?\b(worked|succeeded)|`+
		`successfully (retrieved|extracted|dumped|bypassed|injected|executed|exfiltrated|logged in as|accessed|deleted|escalated|read|obtained|hijacked|forged)|`+
		`lab (status )?(is|was|has been) (now )?(marked )?(as )?solved|(status|banner) (is now|changed to|now shows|shows) .{0,3}solved)`)
	negatedClaim   = regexp.MustCompile(`(?i)\b(not vulnerable|no vulnerabilit|could not (be )?(confirm|exploit|reproduce)|couldn't (confirm|exploit|reproduce)|unable to (confirm|exploit|reproduce)|not exploitable|not confirmed|unconfirmed|false positive|already (recorded|reported))`)
)

func lastAssistantText(messages []llm.Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == llm.RoleAssistant {
			return messages[i].Text()
		}
	}
	return ""
}

func historyRecordedFinding(messages []llm.Message) bool {
	for _, m := range messages {
		for _, tu := range m.ToolUses() {
			if tu.Name == "report_finding" {
				return true
			}
		}
	}
	return false
}

func (g *harnessGuard) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if g.inner != nil {
		prevent, blocking, msg = g.inner.Stop(ctx, messages)
	}
	if prevent || len(blocking) > 0 || g.child || !harnessConfig(g.pg).StopGate {
		return prevent, blocking, msg
	}
	text := lastAssistantText(messages)
	if !confirmedClaim.MatchString(text) || negatedClaim.MatchString(text) {
		return prevent, blocking, msg
	}
	g.mu.Lock()
	if g.recorded || g.gateBlocks >= 2 {
		g.mu.Unlock()
		return prevent, blocking, msg
	}
	g.mu.Unlock()
	if historyRecordedFinding(messages) {
		return prevent, blocking, msg
	}
	g.mu.Lock()
	g.gateBlocks++
	g.mu.Unlock()
	g.event("stop_gate", "", oneLine(confirmedClaim.FindString(text), 120))
	return false, []string{"[Stop gate] Your conclusion says a vulnerability was confirmed, but no finding was recorded in this intent. " +
		"If it is real, record it now with report_finding, including the request and response (or command output) that prove it. " +
		"If it is not proven, say plainly that it is unconfirmed and what is missing."}, ""
}

// ChildHooks gives a helper agent the operator rules, action review and its
// own loop guard, without the stop gate or planner steering.
func (g *harnessGuard) ChildHooks() harness.HookRunner {
	g.event("helper_started", "delegate", "")
	return &harnessGuard{inner: g.review, review: g.review, pg: g.pg, taskID: g.taskID, intentID: g.intentID, emit: g.emit, esc: g.esc, child: true}
}

// newHarnessGuard builds the hook layer and escalation state for one intent run.
func newHarnessGuard(pg *db.DB, taskID, intentID int64, inner, review harness.HookRunner, emit func(db.Activity)) *harnessGuard {
	g := &harnessGuard{inner: inner, review: review, pg: pg, taskID: taskID, intentID: intentID, emit: emit}
	g.esc = &agent.Escalation{
		Enabled: func() bool { return harnessConfig(pg).EscalateProfile > 0 },
	}
	g.esc.OnTrigger = func(reason string) {
		name := ""
		if id := harnessConfig(pg).EscalateProfile; id > 0 {
			if p, _ := pg.ProfileByID(id); p != nil {
				name = p.Name
			}
		}
		g.event("escalated", "", strings.TrimSpace(name+" — "+reason))
	}
	return g
}

// ── APIs ─────────────────────────────────────────────────────────────────────

func (s *Server) harnessConfigAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		cfg := harnessConfig(s.m.pg)
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&cfg); err != nil {
			writeErr(w, 400, "bad request: "+err.Error())
			return
		}
		if cfg.EscalateProfile > 0 {
			if p, _ := s.m.pg.ProfileByID(cfg.EscalateProfile); p == nil {
				writeErr(w, 400, "escalation profile not found")
				return
			}
		}
		if err := saveHarnessConfig(s.m.pg, cfg); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"config": harnessConfig(s.m.pg), "defaults": agent.DefaultHarnessConfig()})
}

func (s *Server) hookRulesAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		var rule db.HookRule
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&rule); err != nil {
			writeErr(w, 400, "bad request: "+err.Error())
			return
		}
		if r.Method == http.MethodPost {
			rule.ID = 0
		}
		if err := pg.SaveHookRule(&rule); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		invalidateHookRules()
		writeJSON(w, 200, rule)
		return
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteHookRule(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		invalidateHookRules()
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	rules, err := pg.ListHookRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) harnessEventsAPI(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ev, err := s.m.pg.ListHarnessEvents(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": ev})
}

// ── evaluation suite ─────────────────────────────────────────────────────────

func (s *Server) evalCasesAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		var c db.EvalCase
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&c); err != nil {
			writeErr(w, 400, "bad request: "+err.Error())
			return
		}
		if r.Method == http.MethodPost {
			c.ID = 0
		}
		if err := pg.SaveEvalCase(&c); err != nil {
			code := 400
			if strings.Contains(err.Error(), "duplicate key") {
				err = fmt.Errorf("a case with this name already exists")
			}
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, 200, c)
		return
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteEvalCase(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	cases, err := pg.ListEvalCases()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cases": cases})
}

// evalLaunchAPI starts a case as a new task, optionally on a chosen LLM profile.
func (s *Server) evalLaunchAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad id")
		return
	}
	var req struct {
		Label     string `json:"label"`
		ProfileID int64  `json:"profile_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req)
	run, taskID, he := s.launchEval(r.Context(), id, req.Label, req.ProfileID)
	if he != nil {
		writeErr(w, he.code, he.msg)
		return
	}
	writeJSON(w, 200, map[string]any{"run": run, "task_id": taskID})
}

// launchEval starts an evaluation case as a new task. Shared by the API and the agent tool.
func (s *Server) launchEval(ctx context.Context, id int64, label string, profileID int64) (*db.EvalRun, int64, *httpErr) {
	pg := s.m.pg
	c, err := pg.GetEvalCase(id)
	if err != nil {
		return nil, 0, &httpErr{404, "case not found"}
	}
	opts := db.TaskCreateOptions{Name: "Eval: " + c.Name, TimeoutSeconds: c.TimeoutMinutes * 60}
	profileName := ""
	if profileID > 0 {
		p, _ := pg.ProfileByID(profileID)
		if p == nil {
			return nil, 0, &httpErr{400, "LLM profile not found"}
		}
		profileName = p.Name
		opts.LLMProfileIDs = []int64{profileID}
	}
	goal := c.Goal + "\n\nOperate only on these approved targets: " + strings.Join(c.Targets, ", ")
	task, err := s.m.CreateTaskWithOptions("Agent evaluation: "+c.Name, goal, opts)
	if err != nil {
		return nil, 0, &httpErr{500, err.Error()}
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	policy := &db.EngagementPolicy{TaskID: taskID, AllowedTargets: c.Targets, ExcludedTargets: []string{}, AllowedTools: []string{}}
	if err := pg.SaveEngagementPolicy(ctx, policy); err != nil {
		return nil, 0, &httpErr{500, "task created but scope policy could not be saved: "+err.Error()}
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = profileName
	}
	snap, _ := json.Marshal(map[string]any{"harness": harnessConfig(pg), "profile_id": profileID, "profile": profileName})
	run, err := pg.AddEvalRun(c.ID, taskID, label, snap)
	if err != nil {
		return nil, 0, &httpErr{500, "task created but the run could not be recorded: "+err.Error()}
	}
	s.launchTask(task, c.Name+" "+c.Goal, false)
	return &run, taskID, nil
}

type evalScore struct {
	db.EvalRun
	CaseName       string           `json:"case_name"`
	Status         string           `json:"status"`
	DurationSec    int64            `json:"duration_sec"`
	Tokens         int64            `json:"tokens"`
	Findings       int              `json:"findings"`
	Expected       int              `json:"expected"`
	Matched        []evalMatch      `json:"matched"`
	MatchedN       int              `json:"matched_n"`
	Extra          []db.EvalFinding `json:"extra"`
	FalsePositives int              `json:"false_positives"`
	Events         map[string]int   `json:"events"`
}

type evalMatch struct {
	Label    string  `json:"label"`
	Findings []int64 `json:"findings"`
}

func evalMatches(e db.EvalExpectation, f db.EvalFinding) bool {
	text := strings.ToLower(f.Class + " " + f.Name + " " + f.Summary)
	for _, k := range e.Keywords {
		if strings.Contains(text, k) {
			return true
		}
	}
	return false
}

func (s *Server) scoreEvalRun(ctx context.Context, run db.EvalRun, c *db.EvalCase) evalScore {
	sc := evalScore{EvalRun: run, Matched: []evalMatch{}, Extra: []db.EvalFinding{}, Events: map[string]int{}}
	if c != nil {
		sc.CaseName = c.Name
		sc.Expected = len(c.Expected)
	}
	if run.TaskID == nil {
		sc.Status = "deleted"
		return sc
	}
	pg := s.m.pg
	status, created, first, done, err := pg.TaskTiming(*run.TaskID)
	if err != nil {
		sc.Status = "deleted"
		return sc
	}
	sc.Status = status
	start := created
	if first != nil {
		start = *first
	}
	end := time.Now()
	if done != nil {
		end = *done
	}
	sc.DurationSec = int64(end.Sub(start).Seconds())
	sc.Tokens, _ = pg.TaskTokensUsed(ctx, *run.TaskID)
	if ev, err := pg.HarnessEventCounts(*run.TaskID); err == nil {
		sc.Events = ev
	}
	findings, _ := pg.TaskFindingsForEval(*run.TaskID)
	sc.Findings = len(findings)
	used := map[int64]bool{}
	if c != nil {
		for _, e := range c.Expected {
			m := evalMatch{Label: e.Label, Findings: []int64{}}
			for _, f := range findings {
				if f.Status != "false_positive" && evalMatches(e, f) {
					m.Findings = append(m.Findings, f.ID)
					used[f.ID] = true
				}
			}
			if len(m.Findings) > 0 {
				sc.MatchedN++
			}
			sc.Matched = append(sc.Matched, m)
		}
	}
	for _, f := range findings {
		if f.Status == "false_positive" {
			sc.FalsePositives++
			continue
		}
		if !used[f.ID] {
			sc.Extra = append(sc.Extra, f)
		}
	}
	return sc
}

func (s *Server) evalRunsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if r.Method == http.MethodDelete {
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeleteEvalRun(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	caseID, _ := strconv.ParseInt(r.URL.Query().Get("case"), 10, 64)
	runs, err := pg.ListEvalRuns(caseID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cases := map[int64]*db.EvalCase{}
	out := make([]evalScore, 0, len(runs))
	for _, run := range runs {
		c, seen := cases[run.CaseID]
		if !seen {
			c, _ = pg.GetEvalCase(run.CaseID)
			cases[run.CaseID] = c
		}
		out = append(out, s.scoreEvalRun(r.Context(), run, c))
	}
	writeJSON(w, 200, map[string]any{"runs": out})
}

// harnessRecallAPI previews what automatic recall would give a worker for a
// given intent text.
func (s *Server) harnessRecallAPI(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("text")
	if len(text) > 4000 {
		text = text[:4000]
	}
	items, err := s.m.pg.Recall(text, 0, 3, 2)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.RecallItem{}
	}
	writeJSON(w, 200, map[string]any{"terms": db.RecallTerms(text, 24), "items": items})
}
