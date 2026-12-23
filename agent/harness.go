package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/norma/harness"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
	"github.com/liyander/A.R.C.A.N.E/norma/permission"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// HarnessConfig holds the operator's switches for the agent harness: loop
// guard, stop gate, subagents, automatic recall and model escalation.
type HarnessConfig struct {
	LoopGuard        bool  `json:"loop_guard"`
	LoopRepeat       int   `json:"loop_repeat"`        // identical calls allowed before blocking
	StuckErrors      int   `json:"stuck_errors"`       // consecutive failed calls before a nudge
	StopGate         bool  `json:"stop_gate"`          // no "confirmed" claims without a recorded finding
	Subagents        bool  `json:"subagents"`          // workers may delegate to a helper agent
	SubagentMaxTurns int   `json:"subagent_max_turns"` // per delegation
	Recall           bool  `json:"recall"`             // playbooks and earlier findings in worker instructions
	EscalateProfile  int64 `json:"escalate_profile"`   // LLM profile for escalation; 0 = off
	EscalateOnStuck  bool  `json:"escalate_on_stuck"`  // switch when the loop or stuck guard fires
	EscalateOnRerun  bool  `json:"escalate_on_rerun"`  // switch when an intent is resumed after an earlier run

	// Token budget given to every new task; 0 = none.
	DefaultTokenBudget int64 `json:"default_token_budget"`

	// Background agents. Off by default: each one starts LLM runs on its own.
	AutoVerify        bool   `json:"auto_verify"`         // second-opinion check on new findings
	VerifySeverity    string `json:"verify_severity"`     // lowest severity checked: critical | high | medium | low
	AutoLessons       bool   `json:"auto_lessons"`        // distil target memory from every finished task
	AutoPlaybooks     bool   `json:"auto_playbooks"`      // draft a playbook from every confirmed finding
	MaxBackgroundJobs int    `json:"max_background_jobs"` // background agent runs at once

	// Help for weak models. On by default; a saved config without this key keeps
	// it on, because the saved JSON is decoded over the defaults.
	ToolRepair   bool `json:"tool_repair"`   // coerce clearly-meant tool arguments to the schema before validation
}

// DefaultHarnessConfig is used until the operator changes anything.
func DefaultHarnessConfig() HarnessConfig {
	return HarnessConfig{
		LoopGuard: true, LoopRepeat: 3, StuckErrors: 6,
		StopGate:  true,
		Subagents: true, SubagentMaxTurns: 30,
		Recall:          true,
		EscalateOnStuck: true, EscalateOnRerun: true,
		VerifySeverity: "high", MaxBackgroundJobs: 2,
		ToolRepair: true,
	}
}

// Normalize clamps values to sane ranges.
func (c HarnessConfig) Normalize() HarnessConfig {
	if c.LoopRepeat < 2 {
		c.LoopRepeat = 2
	}
	if c.LoopRepeat > 20 {
		c.LoopRepeat = 20
	}
	if c.StuckErrors < 3 {
		c.StuckErrors = 3
	}
	if c.StuckErrors > 50 {
		c.StuckErrors = 50
	}
	if c.SubagentMaxTurns < 5 {
		c.SubagentMaxTurns = 5
	}
	if c.SubagentMaxTurns > 200 {
		c.SubagentMaxTurns = 200
	}
	if c.EscalateProfile < 0 {
		c.EscalateProfile = 0
	}
	if c.DefaultTokenBudget < 0 {
		c.DefaultTokenBudget = 0
	}
	switch c.VerifySeverity {
	case "critical", "high", "medium", "low":
	default:
		c.VerifySeverity = "high"
	}
	if c.MaxBackgroundJobs < 1 {
		c.MaxBackgroundJobs = 2
	}
	if c.MaxBackgroundJobs > 10 {
		c.MaxBackgroundJobs = 10
	}
	return c
}

var harnessCfgFn atomic.Pointer[func() HarnessConfig]

// SetHarnessConfigSource installs the function that returns the current
// harness settings (read at the start of every run).
func SetHarnessConfigSource(fn func() HarnessConfig) { harnessCfgFn.Store(&fn) }

// CurrentHarnessConfig returns the operator's settings, or the defaults.
func CurrentHarnessConfig() HarnessConfig {
	if p := harnessCfgFn.Load(); p != nil && *p != nil {
		return (*p)().Normalize()
	}
	return DefaultHarnessConfig()
}

// ── model escalation ─────────────────────────────────────────────────────────

// Escalation marks one run as switched to the stronger model. The host's
// provider wrapper reads it from the request context on every model call, so
// the switch takes effect from the next turn without restarting the run.
type Escalation struct {
	on     atomic.Bool
	mu     sync.Mutex
	reason string
	// Enabled reports whether escalation is configured; nil = always.
	Enabled func() bool
	// OnTrigger, when set, is called once when the run switches.
	OnTrigger func(reason string)
}

// Trigger switches the run to the stronger model; it reports whether this call
// made the change (false when it was already on).
func (e *Escalation) Trigger(reason string) bool {
	if e == nil || (e.Enabled != nil && !e.Enabled()) || !e.on.CompareAndSwap(false, true) {
		return false
	}
	e.mu.Lock()
	e.reason = reason
	e.mu.Unlock()
	if e.OnTrigger != nil {
		e.OnTrigger(reason)
	}
	return true
}

// Active reports whether the run is escalated.
func (e *Escalation) Active() bool { return e != nil && e.on.Load() }

// Reason is why the run was escalated.
func (e *Escalation) Reason() string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reason
}

type escalationKey struct{}

// WithEscalation attaches a run's escalation state to its context.
func WithEscalation(ctx context.Context, e *Escalation) context.Context {
	return context.WithValue(ctx, escalationKey{}, e)
}

// EscalationFrom returns the run's escalation state (nil when none).
func EscalationFrom(ctx context.Context) *Escalation {
	e, _ := ctx.Value(escalationKey{}).(*Escalation)
	return e
}

// ChildHookSource is implemented by hook runners that can produce a separate
// runner for a subagent: same operator rules and action review, its own loop
// state, and no stop gate or planner steering.
type ChildHookSource interface {
	ChildHooks() harness.HookRunner
}

// ── automatic recall ─────────────────────────────────────────────────────────

// recallBlock lists the playbooks and earlier findings that look relevant to
// the intent, so the worker starts from what already worked elsewhere.
func recallBlock(ts *db.ExplorationStore, intent *db.Node) string {
	if ts == nil || intent == nil || !CurrentHarnessConfig().Recall {
		return ""
	}
	items, err := ts.Recall(string(intent.Payload), 3, 2)
	if err != nil || len(items) == 0 {
		return ""
	}
	ts.RecordRecall(intent.ID, items)
	var b strings.Builder
	b.WriteString("\n\n[Recalled from earlier work (matched on this intent's wording; use what fits, ignore the rest). Read a playbook in full with find_playbooks]:")
	for _, it := range items {
		text := strings.Join(strings.Fields(it.Text), " ")
		if len(text) > 300 {
			text = text[:300] + "…"
		}
		switch it.Kind {
		case "playbook":
			fmt.Fprintf(&b, "\n- Playbook #%d %q (%s): %s", it.ID, it.Title, it.Class, text)
		default:
			fmt.Fprintf(&b, "\n- Earlier finding #%d in task %d, %q (%s): %s", it.ID, it.TaskID, it.Title, it.Class, text)
		}
	}
	return b.String()
}

// ── subagents ────────────────────────────────────────────────────────────────

// delegateTools are the parent tools a helper may use: shell and files, and
// read-only lookups. Anything that writes to the graph (findings, assets,
// facts, memory) stays with the parent, which records what the helper reports.
func delegateAllowed(name string) bool {
	switch name {
	case "Bash", "Read", "Write", "Edit", "LS", "TodoWrite",
		"analyze_js", "oob_new_url", "oob_check", "recall_target", "find_playbooks", "cve_lookup",
		"list_findings", "list_assets", "search_all_worker_traces", "get_worker_trace", "node_detail",
		"compare_access", "list_test_accounts", "traffic_secrets", "list_login_macros":
		return true
	}
	if strings.HasPrefix(name, "re_") && name != "re_annotate" {
		return true
	}
	if strings.HasPrefix(name, "traffic_") && !strings.Contains(name, "bind") {
		return true
	}
	return false
}

const delegateSystem = `You are a helper agent working for a security-testing worker on an authorized engagement. You get one self-contained job.

- Do only that job, then stop and answer. Don't widen the scope.
- HTTP from the shell goes through the recording proxy automatically; don't disable it.
- You cannot record findings, assets or facts. Your final answer is all the worker gets, so make it complete and compact:
  what you did, the concrete results (exact URLs, parameters, payloads, status codes, response snippets), what worked, what didn't, and file paths of anything large you saved.
- Say plainly when something is unconfirmed. Don't invent results.`

type delegateConfig struct {
	prov     llm.Provider
	parent   func() []actool.CoreTool
	hooks    harness.HookRunner
	runDir   string
	bashEnv  []string
	maxTurns int
	maxToks  int
	seq      *atomic.Int64
}

func delegateTool(cfg delegateConfig) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "delegate",
		Description: "Hand a self-contained, noisy sub-job to a helper agent with a fresh context, and get back only its final report. " +
			"Use it for work whose intermediate output would flood your context: fuzzing one parameter with many payloads, reading a large JS bundle or decompiled source, " +
			"enumerating paths, parsing big tool output, trying a list of bypasses. The helper has the shell, files and read-only lookups, and its HTTP is recorded like yours. " +
			"It cannot record findings or assets: you do that from its report. Put everything it needs in `task`: URLs, parameters, accounts, what to look for, and what to return. " +
			"Several delegate calls in one turn run in parallel.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task":      map[string]any{"type": "string", "description": "The complete job description, including the exact output you want back."},
				"max_turns": map[string]any{"type": "integer", "description": "Optional cap on the helper's tool turns (default from settings)."},
			},
			"required": []any{"task"},
		},
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Task     string `json:"task"`
				MaxTurns int    `json:"max_turns"`
			}
			if err := json.Unmarshal(input, &in); err != nil || strings.TrimSpace(in.Task) == "" {
				return actool.Errorf("Error: task is required"), nil
			}
			turns := cfg.maxTurns
			if in.MaxTurns > 0 && in.MaxTurns < turns {
				turns = in.MaxTurns
			}
			var sel []actool.CoreTool
			for _, t := range cfg.parent() {
				if delegateAllowed(t.Name()) {
					sel = append(sel, t)
				}
			}
			n := cfg.seq.Add(1)
			dir := filepath.Join(cfg.runDir, "helpers", "h"+strconv.FormatInt(n, 10))
			_ = os.MkdirAll(dir, 0o755)
			hooks := cfg.hooks
			if src, ok := hooks.(ChildHookSource); ok {
				hooks = src.ChildHooks()
			}
			q := harness.QueryInput{
				Provider:       cfg.prov,
				System:         []string{delegateSystem},
				Messages:       []llm.Message{llm.UserText(in.Task)},
				Tools:          actool.NewRegistry(sel...),
				MaxTurns:       turns,
				MaxDuration:    20 * time.Minute,
				MaxTokens:      cfg.maxToks,
				WorkingDir:     dir,
				AgentID:        "helper",
				ToolOutputDir:  cmdOutDir(dir),
				BashEnv:        cfg.bashEnv,
				PermissionMode: permission.ModeBypass,
			}
			if hooks != nil {
				q.Hooks = hooks
			}
			var final string
			var turnsUsed int
			var runErr error
			for ev, err := range harness.Query(ctx, q, harness.QueryDeps{}) {
				if err != nil {
					return actool.Errorf("Error: helper failed: " + err.Error()), nil
				}
				if ev.Kind == harness.KindToolUse {
					turnsUsed++
				}
				if ev.Kind == harness.KindResult && ev.Terminal != nil {
					final, runErr = ev.Terminal.Text, ev.Terminal.Err
				}
			}
			if strings.TrimSpace(final) == "" {
				msg := "Helper finished without a report"
				if runErr != nil {
					msg += ": " + runErr.Error()
				}
				return actool.Errorf(msg + ". Its working folder is " + dir), nil
			}
			return actool.Text(fmt.Sprintf("[Helper report: %d tool calls, folder %s]\n%s", turnsUsed, dir, final)), nil
		},
	})
}
