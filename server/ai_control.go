package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Agent tools that operate the harness settings, hook rules and evaluations,
// so the chat agent can do everything the Agent harness and Agent evaluations
// pages do. Every change is written to the audit log.

func (s *Server) harnessControlTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolGetHarnessConfig(), s.toolSetHarnessConfig(),
		s.toolListHookRules(), s.toolSaveHookRule(), s.toolDeleteHookRule(), s.toolListHarnessEvents(),
		s.toolListEvalCases(), s.toolSaveEvalCase(), s.toolDeleteEvalCase(), s.toolLaunchEval(), s.toolEvalResults(),
		s.toolAutomationSettings(),
	}
}

func (s *Server) toolGetHarnessConfig() actool.CoreTool {
	return roTool("get_harness_config",
		"Read the agent harness settings: loop and stuck guards, stop gate, helper agents, recall, model escalation and the background agents (auto verify, lessons, playbooks).",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(map[string]any{"config": harnessConfig(s.m.pg), "defaults": agent.DefaultHarnessConfig()})
		})
}

func (s *Server) toolSetHarnessConfig() actool.CoreTool {
	return wrTool("set_harness_config",
		"Change agent harness settings. Pass only the fields to change, e.g. {\"auto_verify\": true, \"verify_severity\": \"high\"}. "+
			"Fields: loop_guard, loop_repeat, stuck_errors, stop_gate, subagents, subagent_max_turns, recall, escalate_profile (LLM profile id, 0 = off), "+
			"escalate_on_stuck, escalate_on_rerun, default_token_budget (tokens for every new task, 0 = none), auto_verify, verify_severity, auto_lessons, auto_playbooks, max_background_jobs. "+
			"Background agents start LLM runs on their own: turn them on only when the operator asks.",
		objSchema(map[string]any{"changes": map[string]any{"type": "object", "description": "Fields to change"}}, "changes"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Changes json.RawMessage `json:"changes"`
			}
			_ = json.Unmarshal(in, &a)
			if len(a.Changes) == 0 || a.Changes[0] != '{' {
				return actool.Errorf("changes must be an object"), nil
			}
			cfg := harnessConfig(s.m.pg)
			if err := json.Unmarshal(a.Changes, &cfg); err != nil {
				return actool.Errorf(fmt.Sprintf("bad changes: %v", err)), nil
			}
			if cfg.EscalateProfile > 0 {
				if p, _ := s.m.pg.ProfileByID(cfg.EscalateProfile); p == nil {
					return actool.Errorf("escalation profile not found"), nil
				}
			}
			if err := saveHarnessConfig(s.m.pg, cfg); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "set_harness_config", "harness config", string(a.Changes))
			return jsonResult(map[string]any{"config": harnessConfig(s.m.pg)})
		})
}

func (s *Server) toolListHookRules() actool.CoreTool {
	return roTool("list_hook_rules", "List the operator rules applied to every agent tool call (block or warn by tool and input pattern), with hit counts.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			rules, err := s.m.pg.ListHookRules()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"rules": rules})
		})
}

func (s *Server) toolSaveHookRule() actool.CoreTool {
	return wrTool("save_hook_rule",
		"Create (no id) or update a rule checked before every agent tool call. tool_pattern: tool name globs, comma separated (e.g. Bash, http_*). "+
			"input_pattern: a regular expression matched against the call's input. action: block (the call is refused with the message) or warn (the message is shown to the agent). "+
			"A block rule on every tool (*) needs an input pattern.",
		objSchema(map[string]any{
			"id":            intParam("Existing rule id to update"),
			"name":          strParam("Short name"),
			"tool_pattern":  strParam("Tool globs, e.g. Bash or *"),
			"input_pattern": strParam("Regular expression on the input; empty = any input"),
			"action":        map[string]any{"type": "string", "enum": []string{"block", "warn"}},
			"message":       strParam("What the agent is told"),
			"enabled":       map[string]any{"type": "boolean"},
		}, "name", "tool_pattern", "action", "message"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			rule := db.HookRule{Enabled: true}
			if err := json.Unmarshal(in, &rule); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.m.pg.SaveHookRule(&rule); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			invalidateHookRules()
			s.auditAgent(ctx, "save_hook_rule", "hook rule "+strconv.FormatInt(rule.ID, 10), string(in))
			return jsonResult(rule)
		})
}

func (s *Server) toolDeleteHookRule() actool.CoreTool {
	return wrTool("delete_hook_rule", "Delete an operator rule.", objSchema(map[string]any{"id": intParam("Rule id")}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			if err := s.m.pg.DeleteHookRule(a.ID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			invalidateHookRules()
			s.auditAgent(ctx, "delete_hook_rule", "hook rule "+strconv.FormatInt(a.ID, 10), "")
			return actool.Text("deleted"), nil
		})
}

func (s *Server) toolListHarnessEvents() actool.CoreTool {
	return roTool("list_harness_events",
		"List recent harness interventions (loop blocks, stuck nudges, stop-gate blocks, rule hits, escalations), optionally for one task.",
		objSchema(map[string]any{"task_id": intParam("Only this task"), "limit": intParam("Default 50")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID int64 `json:"task_id"`
				Limit  int   `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 50
			}
			ev, err := s.m.pg.ListHarnessEvents(a.TaskID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"events": ev})
		})
}

func (s *Server) toolListEvalCases() actool.CoreTool {
	return roTool("list_eval_cases", "List agent evaluation cases (a goal against a known target with the findings it should produce).",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			cases, err := s.m.pg.ListEvalCases()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"cases": cases})
		})
}

func (s *Server) toolSaveEvalCase() actool.CoreTool {
	return wrTool("save_eval_case",
		"Create (no id) or update an evaluation case. targets must be lab or approved systems only. expected: findings the run should produce, each {label, keywords}; one is matched when a finding's class, name or summary contains any keyword.",
		objSchema(map[string]any{
			"id":              intParam("Existing case id to update"),
			"name":            strParam("Unique name"),
			"goal":            strParam("Task goal given to the agents"),
			"targets":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"expected":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"timeout_minutes": intParam("Run time limit"),
		}, "name", "goal", "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var c db.EvalCase
			if err := json.Unmarshal(in, &c); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.m.pg.SaveEvalCase(&c); err != nil {
				if strings.Contains(err.Error(), "duplicate key") {
					return actool.Errorf("a case with this name already exists"), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "save_eval_case", "eval case "+strconv.FormatInt(c.ID, 10), c.Name)
			return jsonResult(c)
		})
}

func (s *Server) toolDeleteEvalCase() actool.CoreTool {
	return wrTool("delete_eval_case", "Delete an evaluation case and its run records.", objSchema(map[string]any{"id": intParam("Case id")}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			if err := s.m.pg.DeleteEvalCase(a.ID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "delete_eval_case", "eval case "+strconv.FormatInt(a.ID, 10), "")
			return actool.Text("deleted"), nil
		})
}

func (s *Server) toolLaunchEval() actool.CoreTool {
	return wrTool("launch_eval",
		"Run an evaluation case as a new task, optionally on a chosen LLM profile, to compare models or harness settings. It runs against the case's targets only. Check the score later with eval_results.",
		objSchema(map[string]any{"case_id": intParam("Case id"), "profile_id": intParam("LLM profile id; empty = default"), "label": strParam("Label for this run")}, "case_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CaseID    int64  `json:"case_id"`
				ProfileID int64  `json:"profile_id"`
				Label     string `json:"label"`
			}
			_ = json.Unmarshal(in, &a)
			run, taskID, he := s.launchEval(ctx, a.CaseID, a.Label, a.ProfileID)
			if he != nil {
				return actool.Errorf(he.msg), nil
			}
			s.auditAgent(ctx, "launch_eval", fmt.Sprintf("task %d", taskID), fmt.Sprintf("eval case %d, profile %d", a.CaseID, a.ProfileID))
			return jsonResult(map[string]any{"run": run, "task_id": taskID})
		})
}

func (s *Server) toolEvalResults() actool.CoreTool {
	return roTool("eval_results", "Score evaluation runs: expected findings found and missed, extra findings, time and tokens.",
		objSchema(map[string]any{"case_id": intParam("Only runs of this case")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CaseID int64 `json:"case_id"`
			}
			_ = json.Unmarshal(in, &a)
			runs, err := s.m.pg.ListEvalRuns(a.CaseID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cases := map[int64]*db.EvalCase{}
			out := make([]evalScore, 0, len(runs))
			for _, run := range runs {
				c, seen := cases[run.CaseID]
				if !seen {
					c, _ = s.m.pg.GetEvalCase(run.CaseID)
					cases[run.CaseID] = c
				}
				out = append(out, s.scoreEvalRun(ctx, run, c))
			}
			return jsonResult(map[string]any{"runs": out})
		})
}

// toolAutomationSettings shows which integrations are configured, never the secrets.
func (s *Server) toolAutomationSettings() actool.CoreTool {
	return roTool("get_automation_settings",
		"Show what is configured for background agents, ticket sync and CI (on or off, never tokens).",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			cfg := harnessConfig(s.m.pg)
			tc := s.ticketConfig()
			return jsonResult(map[string]any{
				"background_agents": map[string]any{
					"auto_verify": cfg.AutoVerify, "verify_severity": cfg.VerifySeverity, "auto_lessons": cfg.AutoLessons,
					"auto_playbooks": cfg.AutoPlaybooks, "max_background_jobs": cfg.MaxBackgroundJobs, "running": s.m.pg.RunningJobCount(""),
				},
				"tickets": tc.public(),
			})
		})
}
