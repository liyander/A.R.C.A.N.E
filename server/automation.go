package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/intercept"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Background agents: a second-opinion verifier for findings, and a curator
// that turns finished tasks into target memory and confirmed findings into
// playbook drafts. Each run is an agent_jobs row with its own conversation,
// started by the operator, by the main agent, or by the background poller.

const (
	verifierAgentKey = "verifier"
	curatorAgentKey  = "curator"
)

// jobAgents maps a job kind to the agent that runs it.
var jobAgents = map[string]string{"verify": verifierAgentKey, "lessons": curatorAgentKey, "playbook": curatorAgentKey}

const verifierPrompt = `You are the Verifier: an independent second opinion on a security finding another agent reported.

Start with get_job_context. It gives you the finding, its evidence and the recorded traffic.
Your job is to decide whether the finding is real, using your own checks, not the reporter's word:
- Replay the key request yourself (curl through the shell, or the traffic tools) and compare the responses.
- Look for the usual false positives: reflected input that is encoded, a 200 that is really an error page,
  a time delay that is just a slow server, an "admin" page that needs no privilege, a scanner signature with no impact.
- Stay inside the task scope. Do not run destructive actions. Do not change the finding.

Finish with exactly one record_verification call:
- confirmed: you reproduced it and the impact is real.
- disputed: you have evidence it is not a vulnerability, or the impact is much lower than claimed.
- inconclusive: you could not reach the target, or the evidence does not settle it. Say what blocked you.
Put what you ran and what you saw in the evidence field.`

const curatorPrompt = `You are the Curator. You turn finished work into knowledge the next task can use.

Start with get_job_context. It tells you whether this job is about a finished task (lessons) or a confirmed finding (playbook).

Lessons job:
- Read the digest: intents, blocked and exhausted paths, facts, findings, harness events, and what memory already exists.
- Save at most 8 durable lessons with remember_target, scoped to the host or domain they apply to:
  WAF behaviour, tech stack, auth quirks, dead ends (what was tried and why it failed), approaches that worked.
- Skip anything already in existing_memory, anything trivial, and anything secret (no passwords, tokens or keys).
- Finish with record_lessons: a short summary and the number of notes saved.

Playbook job:
- Read the finding and its evidence. Write a reusable, target-independent method for this class of bug:
  when to use it, the signals that suggest it, numbered steps, how to confirm impact, and common false positives.
- Replace target hostnames, ids and secrets with placeholders.
- Finish with save_playbook_draft. The draft waits for an operator to approve it.`

// ── seeding ──────────────────────────────────────────────────────────────────

var automationBindings = map[string][]string{
	"get_job_context":         {verifierAgentKey, curatorAgentKey},
	"record_verification":     {verifierAgentKey},
	"record_lessons":          {curatorAgentKey},
	"save_playbook_draft":     {curatorAgentKey},
	"verify_finding":          {"mainagent", "auto"},
	"distill_lessons":         {"mainagent", "auto"},
	"draft_playbook":          {"mainagent", "auto"},
	"list_agent_jobs":         {"mainagent", "auto"},
	"list_playbook_drafts":    {"mainagent", "auto"},
	"approve_playbook_draft":  {"mainagent", "auto"},
	"discard_playbook_draft":  {"mainagent", "auto"},
	"get_harness_config":      {"mainagent", "auto"},
	"set_harness_config":      {"mainagent", "auto"},
	"list_hook_rules":         {"mainagent", "auto"},
	"save_hook_rule":          {"mainagent", "auto"},
	"delete_hook_rule":        {"mainagent", "auto"},
	"list_harness_events":     {"mainagent", "auto"},
	"list_eval_cases":         {"mainagent", "auto"},
	"save_eval_case":          {"mainagent", "auto"},
	"delete_eval_case":        {"mainagent", "auto"},
	"launch_eval":             {"mainagent", "auto"},
	"eval_results":            {"mainagent", "auto"},
	"import_api_spec":         {"mainagent", "auto", "planner", "worker"},
	"record_coverage":         {"worker"},
	"coverage_gaps":           {"worker", "planner", "mainagent", "auto"},
	"race_request":            {"worker", "mainagent"},
	"re_frida":                {"worker", "mainagent", reverserAgentKey},
	"re_crypto":               {"worker", "mainagent", reverserAgentKey},
	"retest_open_findings":    {"mainagent", "auto"},
	"create_ticket":           {"mainagent", "auto", "reporter"},
	"sync_tickets":            {"mainagent", "auto"},
	"list_audit_log":          {"mainagent", "auto"},
	"build_evidence_bundle":   {"mainagent", "auto"},
	"get_automation_settings": {"mainagent", "auto"},
}

// automationTools is every tool of this batch.
func (s *Server) automationTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		s.toolGetJobContext(), s.toolRecordVerification(), s.toolRecordLessons(), s.toolSavePlaybookDraft(),
		s.toolStartJob("verify_finding", "verify", "finding_id",
			"Start the Verifier on a finding: an independent agent replays the evidence and records confirmed, disputed or inconclusive. Returns the job; check it later with list_agent_jobs."),
		s.toolStartJob("distill_lessons", "lessons", "task_id",
			"Start the Curator on a finished task: it reads how the task went and saves durable lessons (WAF, stack, dead ends) to target memory for later tasks."),
		s.toolStartJob("draft_playbook", "playbook", "finding_id",
			"Start the Curator on a confirmed finding: it writes a reusable playbook draft. Drafts wait for approval (approve_playbook_draft)."),
		s.toolListAgentJobs(), s.toolListPlaybookDrafts(), s.toolApproveDraft(), s.toolDiscardDraft(),
	}
	tools = append(tools, s.harnessControlTools()...)
	tools = append(tools, s.toolImportAPISpec(), s.toolRecordCoverage(), s.toolCoverageGaps(), s.toolRaceRequest())
	tools = append(tools, s.toolREFrida(), s.toolRECrypto())
	tools = append(tools, s.toolRetestOpenFindings(), s.toolCreateTicket(), s.toolSyncTickets())
	tools = append(tools, s.toolListAudit(), s.toolBuildEvidenceBundle())
	tools = append(tools, s.pocTools()...)
	tools = append(tools, s.pocAgentTools()...)
	tools = append(tools, s.browserTools()...)
	tools = append(tools, s.mobileTools()...)
	return tools
}

// seedAutomation creates the tables' tools and the two built-in agents once.
func (s *Server) seedAutomation() {
	pg := s.m.pg
	if pg == nil {
		return
	}
	for _, t := range s.automationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		ag, _ := json.Marshal(automationBindings[t.Name()])
		if err := pg.SeedTool(t.Name(), t.Description(), schema, ag); err != nil {
			log.Printf("[automation] seed %s: %v", t.Name(), err)
		}
	}
	if err := s.seedJobAgent("automation_verifier_seed_v1", verifierAgentKey, "Verifier",
		"Second opinion on findings: replays the evidence independently and records confirmed, disputed or inconclusive.", verifierPrompt,
		[]string{"get_finding_traffic", "remember_target", "recall_target"}); err != nil {
		log.Printf("[automation] seed verifier: %v", err)
	}
	if err := s.seedJobAgent("automation_curator_seed_v1", curatorAgentKey, "Curator",
		"Turns finished tasks into target memory and confirmed findings into playbook drafts.", curatorPrompt,
		[]string{"remember_target", "recall_target", "find_playbooks"}); err != nil {
		log.Printf("[automation] seed curator: %v", err)
	}
	s.seedPoCAgent()
	s.seedPilotAgent()
	s.seedMobilePilot()
}

// seedJobAgent inserts an editable agent with its prompt once per database and
// binds a few existing tools to it. A user's later edits or deletion stick.
func (s *Server) seedJobAgent(flag, key, name, desc, prompt string, extraTools []string) error {
	pg := s.m.pg
	tx, err := pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, flag); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,$2,$3,'assistant',false,true) ON CONFLICT (key) DO NOTHING RETURNING id`, key, name, desc).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'Built-in default','system') RETURNING id`, id, prompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	for _, t := range extraTools {
		if _, err = tx.Exec(`UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`, key, t); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

// ── starting jobs ────────────────────────────────────────────────────────────

// jobOpening builds the conversation title and first message for a job.
func (s *Server) jobOpening(kind string, subject int64) (string, string, *httpErr) {
	pg := s.m.pg
	switch kind {
	case "verify", "playbook":
		f, err := pg.GetFinding(subject)
		if err != nil {
			return "", "", &httpErr{500, err.Error()}
		}
		if f == nil {
			return "", "", &httpErr{404, "finding not found"}
		}
		title := nz(f.Name, f.VulnClass)
		if kind == "verify" {
			return "Verify #" + strconv.FormatInt(f.ID, 10) + " " + title,
				fmt.Sprintf("Give an independent second opinion on finding #%d (%s, %s). Call get_job_context first, check it yourself, then call record_verification once.", f.ID, f.Severity, title), nil
		}
		return "Playbook from #" + strconv.FormatInt(f.ID, 10) + " " + title,
			fmt.Sprintf("Write a reusable playbook draft from confirmed finding #%d (%s). Call get_job_context first, then save_playbook_draft once.", f.ID, title), nil
	case "poc":
		f, err := pg.GetFinding(subject)
		if err != nil || f == nil {
			return "", "", &httpErr{404, "finding not found"}
		}
		title := nz(f.Name, f.VulnClass)
		return "PoC for #" + strconv.FormatInt(f.ID, 10) + " " + title,
			fmt.Sprintf("Write the script that reproduces finding #%d (%s, %s). Call get_job_context first, then save_poc, run_poc and fix it until it reproduces, then call record_poc_result once.", f.ID, f.Severity, title), nil
	case "lessons":
		t, err := pg.GetTask(subject)
		if err != nil || t == nil {
			return "", "", &httpErr{404, "task not found"}
		}
		name := nz(t.Name, "task "+strconv.FormatInt(subject, 10))
		return "Lessons from " + name,
			fmt.Sprintf("Distil durable lessons from finished task #%d (%s). Call get_job_context first, save lessons with remember_target, then call record_lessons once.", subject, name), nil
	}
	return "", "", &httpErr{400, "kind must be verify, lessons or playbook"}
}

// startAgentJob creates a job and runs its agent in the background.
func (s *Server) startAgentJob(kind string, subject int64, by string) (*db.AgentJob, *httpErr) {
	pg := s.m.pg
	if pg == nil {
		return nil, &httpErr{503, "database unavailable"}
	}
	key, ok := jobAgents[kind]
	if !ok {
		return nil, &httpErr{400, "kind must be verify, lessons or playbook"}
	}
	a, err := pg.GetAgentByKey(key)
	if err != nil {
		return nil, &httpErr{500, err.Error()}
	}
	if a == nil || !a.Enabled {
		return nil, &httpErr{409, "The " + key + " agent does not exist or is disabled; enable it in Agent management"}
	}
	for _, tool := range []string{"get_job_context"} {
		t, err := pg.GetTool(tool)
		if err != nil {
			return nil, &httpErr{500, err.Error()}
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, key) {
			return nil, &httpErr{409, "Bind the tool " + tool + " to the " + key + " agent"}
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: key}) == nil {
		return nil, &httpErr{503, s.chatUnavailableReason()}
	}
	if s.ctx.Err() != nil {
		return nil, &httpErr{503, "Service is shutting down"}
	}
	title, msg, he := s.jobOpening(kind, subject)
	if he != nil {
		return nil, he
	}
	job, conv, err := pg.CreateAgentJob(kind, subject, key, title, msg, by)
	if errors.Is(err, db.ErrJobRunning) {
		return nil, &httpErr{409, err.Error()}
	}
	if err != nil {
		return nil, &httpErr{500, err.Error()}
	}
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	go func() {
		s.runConversationSync(conv, msg, busyKey)
		// No-op when the agent recorded a result.
		pg.FinishAgentJob(job.ID, "failed", s.jobFailureReason(conv.ID))
		if kind == "poc" {
			s.pocJobFallback(subject)
		}
	}()
	return job, nil
}

// jobFailureReason says why a job ended without a result: the run's last
// error (a model that timed out or ran out of quota) when there was one, so
// the operator sees what to fix instead of a generic line.
func (s *Server) jobFailureReason(convID int64) string {
	const generic = "the agent finished without recording a result"
	items, _, err := s.m.pg.ConvActivityPage(convID, 0, 30)
	if err != nil {
		return generic
	}
	reason := ""
	for _, it := range items {
		if it.IsError && it.Summary != "" && !strings.HasPrefix(it.Summary, "(No text summary") {
			reason = it.Summary
		}
	}
	if reason == "" {
		return generic
	}
	return generic + ": " + clip(reason, 400)
}

// jobForCtx returns the running job of the calling conversation.
func (s *Server) jobForCtx(ctx context.Context) (*db.AgentJob, error) {
	j, err := s.m.pg.AgentJobForConversation(intercept.ConvIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	if j == nil {
		return nil, errors.New("this conversation is not an agent job; start one with verify_finding, distill_lessons, draft_playbook or write_poc")
	}
	return j, nil
}

// ── job tools (bound to the verifier and curator) ───────────────────────────

func (s *Server) toolGetJobContext() actool.CoreTool {
	return roTool("get_job_context",
		"Read what this background job is about: the finding with its evidence and recent traffic (verify, playbook), or a digest of the finished task (lessons). No parameters.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			j, err := s.jobForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pg := s.m.pg
			out := map[string]any{"job": j}
			switch j.Kind {
			case "lessons":
				d, err := pg.BuildTaskDigest(j.SubjectID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out["task"] = d
			default:
				f, err := pg.GetFinding(j.SubjectID)
				if err != nil || f == nil {
					return actool.Errorf("finding not found"), nil
				}
				out["finding"] = map[string]any{
					"id": f.ID, "task_id": f.TaskID, "name": f.Name, "vuln_class": f.VulnClass, "severity": f.Severity,
					"status": f.Status, "summary": f.Summary, "evidence": clip(f.Evidence, 12000), "report": clip(f.Report, 8000),
					"traffic_count": f.TrafficCount,
				}
				if f.TrafficCount > 0 {
					out["traffic_hint"] = "Call get_finding_traffic with this finding id to read the recorded requests."
				}
				if j.Kind == "poc" {
					s.pocJobContext(ctx, f.ID, out)
				}
				if j.Kind == "verify" && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						if cs, err := task.Store.ListConstraints(); err == nil {
							out["task_constraints"] = cs
						}
					}
				}
			}
			return jsonResult(out)
		})
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "\n…(truncated)"
}

func (s *Server) toolRecordVerification() actool.CoreTool {
	return wrTool("record_verification",
		"Save the verdict of this verification job, once. The finding itself is not changed; the verdict shows next to it.",
		objSchema(map[string]any{
			"verdict":  map[string]any{"type": "string", "enum": []string{"confirmed", "disputed", "inconclusive"}},
			"summary":  strParam("One or two sentences"),
			"evidence": strParam("Markdown: what you ran, what you saw, and why it supports the verdict"),
		}, "verdict", "summary", "evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Verdict, Summary, Evidence string }
			_ = json.Unmarshal(in, &a)
			if a.Verdict != "confirmed" && a.Verdict != "disputed" && a.Verdict != "inconclusive" {
				return actool.Errorf("verdict must be confirmed, disputed or inconclusive"), nil
			}
			j, err := s.jobForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if j.Kind != "verify" {
				return actool.Errorf(fmt.Sprintf("this is a %s job, not a verification", j.Kind)), nil
			}
			if err := s.m.pg.RecordAgentJobResult(j.ID, a.Verdict, clip(strings.TrimSpace(a.Summary), 1000), clip(a.Evidence, 20000)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
		})
}

func (s *Server) toolRecordLessons() actool.CoreTool {
	return wrTool("record_lessons",
		"Close this lessons job with a summary of what you saved to target memory.",
		objSchema(map[string]any{
			"summary": strParam("What was learned, in a few sentences"),
			"saved":   intParam("How many notes you saved with remember_target"),
		}, "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Summary string `json:"summary"`
				Saved   int    `json:"saved"`
			}
			_ = json.Unmarshal(in, &a)
			j, err := s.jobForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if j.Kind != "lessons" {
				return actool.Errorf(fmt.Sprintf("this is a %s job, not a lessons job", j.Kind)), nil
			}
			verdict := fmt.Sprintf("%d notes", a.Saved)
			if err := s.m.pg.RecordAgentJobResult(j.ID, verdict, clip(strings.TrimSpace(a.Summary), 2000), ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("lessons recorded"), nil
		})
}

func (s *Server) toolSavePlaybookDraft() actool.CoreTool {
	return wrTool("save_playbook_draft",
		"Save the playbook draft for this job and close it. It waits for an operator to approve it before agents can find it.",
		objSchema(map[string]any{
			"title":       strParam("Short name, e.g. 'IDOR on numeric ids in REST APIs'"),
			"vulnclass":   strParam("Vulnerability class, e.g. idor, sqli, ssrf"),
			"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"when_to_use": strParam("Signals that suggest this method applies"),
			"steps":       strParam("Markdown: numbered steps, how to confirm impact, common false positives"),
		}, "title", "steps"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Title     string   `json:"title"`
				VulnClass string   `json:"vulnclass"`
				Tags      []string `json:"tags"`
				WhenToUse string   `json:"when_to_use"`
				Steps     string   `json:"steps"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Steps) == "" {
				return actool.Errorf("title and steps are required"), nil
			}
			j, err := s.jobForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if j.Kind != "playbook" {
				return actool.Errorf(fmt.Sprintf("this is a %s job, not a playbook job", j.Kind)), nil
			}
			fid := j.SubjectID
			d := &db.PlaybookDraft{FindingID: &fid, Title: clip(strings.TrimSpace(a.Title), 200), VulnClass: a.VulnClass,
				Tags: a.Tags, WhenToUse: clip(a.WhenToUse, 4000), Steps: clip(a.Steps, 20000), CreatedBy: "curator"}
			if f, _ := s.m.pg.GetFinding(fid); f != nil {
				d.TaskID = f.TaskID
			}
			if err := s.m.pg.SavePlaybookDraft(d); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if why := s.findingProven(fid); why != "" && s.m.pg.GetBool(settingPlaybookAutoApprove, true) {
				// Proven work teaches the next run straight away.
				if p, herr := s.approveDraft(ctx, d.ID, "", "", "auto ("+why+")"); herr == nil {
					_ = s.m.pg.RecordAgentJobResult(j.ID, "playbook #"+strconv.FormatInt(p.ID, 10), p.Title, "")
					return jsonResult(map[string]any{"playbook_id": p.ID, "approved": "automatically: " + why})
				}
			}
			_ = s.m.pg.RecordAgentJobResult(j.ID, "draft #"+strconv.FormatInt(d.ID, 10), d.Title, "")
			return jsonResult(map[string]any{"draft_id": d.ID})
		})
}

// settingPlaybookAutoApprove publishes playbooks from proven findings without
// waiting for an operator. Drafts from unproven findings always wait.
const settingPlaybookAutoApprove = "playbook_auto_approve"

// findingProven names the proof a finding has, or "" when it has none: a PoC
// script that reproduced it, or a browser proof screenshot from its task.
func (s *Server) findingProven(findingID int64) string {
	if pocs, err := s.m.pg.ListPoCs(0, findingID, 20); err == nil {
		for _, p := range pocs {
			if p.Status == "reproduced" {
				return "PoC #" + strconv.FormatInt(p.ID, 10) + " reproduced it"
			}
		}
	}
	if f, _ := s.m.pg.GetFinding(findingID); f != nil && f.TaskID != nil && len(browserProofs(*f.TaskID, 1)) > 0 {
		return "browser proof screenshot"
	}
	return ""
}

// ── main-agent tools ─────────────────────────────────────────────────────────

func (s *Server) toolStartJob(name, kind, param, desc string) actool.CoreTool {
	return wrTool(name, desc,
		objSchema(map[string]any{param: intParam("Id of the " + strings.TrimSuffix(param, "_id"))}, param),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a map[string]json.RawMessage
			_ = json.Unmarshal(in, &a)
			id := parseProfileID(a[param])
			if id <= 0 {
				return actool.Errorf(fmt.Sprintf("%s is required", param)), nil
			}
			j, he := s.startAgentJob(kind, id, aiActor(ctx))
			if he != nil {
				return actool.Errorf(he.msg), nil
			}
			s.auditAgent(ctx, name, fmt.Sprintf("%s %d", strings.TrimSuffix(param, "_id"), id), "job "+strconv.FormatInt(j.ID, 10))
			return jsonResult(map[string]any{"job": j, "note": "Running in the background. Check it with list_agent_jobs."})
		})
}

func (s *Server) toolListAgentJobs() actool.CoreTool {
	return roTool("list_agent_jobs",
		"List background agent jobs (verify, lessons, playbook), newest first, with their verdicts.",
		objSchema(map[string]any{
			"kind":       map[string]any{"type": "string", "enum": []string{"", "verify", "lessons", "playbook"}},
			"subject_id": intParam("Only jobs on this finding or task"),
			"limit":      intParam("Default 30"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind      string `json:"kind"`
				SubjectID int64  `json:"subject_id"`
				Limit     int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 30
			}
			jobs, err := s.m.pg.ListAgentJobs(a.Kind, a.SubjectID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			for _, j := range jobs {
				j.Detail = clip(j.Detail, 1500)
			}
			return jsonResult(map[string]any{"jobs": jobs})
		})
}

func (s *Server) toolListPlaybookDrafts() actool.CoreTool {
	return roTool("list_playbook_drafts", "List playbook drafts waiting for approval.", objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			ds, err := s.m.pg.ListPlaybookDrafts()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"drafts": ds})
		})
}

func (s *Server) toolApproveDraft() actool.CoreTool {
	return wrTool("approve_playbook_draft",
		"Publish a playbook draft so agents find it in find_playbooks and recall. Optionally edit the title or steps first. Only do this when the operator asked you to.",
		objSchema(map[string]any{"id": intParam("Draft id"), "title": strParam("Optional new title"), "steps": strParam("Optional new steps")}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID           int64 `json:"id"`
				Title, Steps string
			}
			_ = json.Unmarshal(in, &a)
			p, he := s.approveDraft(ctx, a.ID, a.Title, a.Steps, aiActor(ctx))
			if he != nil {
				return actool.Errorf(he.msg), nil
			}
			s.auditAgent(ctx, "approve_playbook_draft", "playbook draft "+strconv.FormatInt(a.ID, 10), "playbook "+strconv.FormatInt(p.ID, 10))
			return jsonResult(map[string]any{"playbook_id": p.ID})
		})
}

func (s *Server) toolDiscardDraft() actool.CoreTool {
	return wrTool("discard_playbook_draft", "Delete a playbook draft.",
		objSchema(map[string]any{"id": intParam("Draft id")}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			if err := s.m.pg.DeletePlaybookDraft(a.ID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "discard_playbook_draft", "playbook draft "+strconv.FormatInt(a.ID, 10), "")
			return actool.Text("deleted"), nil
		})
}

func (s *Server) approveDraft(ctx context.Context, id int64, title, steps, by string) (*db.Playbook, *httpErr) {
	pg := s.m.pg
	d, err := pg.GetPlaybookDraft(id)
	if err != nil {
		return nil, &httpErr{500, err.Error()}
	}
	if d == nil {
		return nil, &httpErr{404, "draft not found"}
	}
	if t := strings.TrimSpace(title); t != "" {
		d.Title = t
	}
	if st := strings.TrimSpace(steps); st != "" {
		d.Steps = st
	}
	p := &db.Playbook{Title: d.Title, VulnClass: d.VulnClass, Tags: d.Tags, WhenToUse: d.WhenToUse, Steps: d.Steps,
		SourceFindingID: d.FindingID, SourceTaskID: d.TaskID, CreatedBy: "curator, approved by " + by}
	if err := pg.SavePlaybook(ctx, p); err != nil {
		return nil, &httpErr{400, err.Error()}
	}
	_ = pg.DeletePlaybookDraft(id)
	return p, nil
}

// aiActor names the agent calling a tool, for job and audit records.
func aiActor(ctx context.Context) string {
	if c := intercept.ConvIDFromContext(ctx); c > 0 {
		return "ai · conversation " + strconv.FormatInt(c, 10)
	}
	if t := toolTaskID(ctx); t > 0 {
		return "ai · task " + strconv.FormatInt(t, 10)
	}
	return "ai"
}

// ── background poller ────────────────────────────────────────────────────────

// runAutomation starts background jobs for new findings and finished tasks
// while the matching switches are on. "New" means after the switch was turned
// on, so turning it on never back-fills the whole history.
func (s *Server) runAutomation(ctx context.Context) {
	pg := s.m.pg
	if pg == nil {
		return
	}
	pg.FailStaleAgentJobs()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.automationTick()
	}
}

func (s *Server) automationSince(kind string, on bool) (time.Time, bool) {
	key := "automation_since:" + kind
	if !on {
		if v, ok, _ := s.m.pg.GetSetting(key); ok && v != "" {
			_ = s.m.pg.SetSetting(key, "")
		}
		return time.Time{}, false
	}
	if v, ok, _ := s.m.pg.GetSetting(key); ok && v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t, true
		}
	}
	now := time.Now().UTC()
	_ = s.m.pg.SetSetting(key, now.Format(time.RFC3339))
	return now, true
}

var severityAtLeast = map[string][]string{
	"critical": {"critical"},
	"high":     {"critical", "high"},
	"medium":   {"critical", "high", "medium"},
	"low":      {"critical", "high", "medium", "low"},
}

// automationRR rotates which job kind automationTick serves first.
var automationRR atomic.Uint32

func (s *Server) automationTick() {
	pg := s.m.pg
	s.reviveLLMChains()
	cfg := harnessConfig(pg)
	free := cfg.MaxBackgroundJobs - pg.RunningJobCount("")
	type want struct {
		kind string
		ids  func(time.Time, int) ([]int64, error)
		on   bool
	}
	kinds := []want{
		{"verify", func(t time.Time, n int) ([]int64, error) {
			return pg.FindingsNeedingVerification(severityAtLeast[cfg.VerifySeverity], t, n)
		}, cfg.AutoVerify},
		{"lessons", pg.TasksNeedingLessons, cfg.AutoLessons},
		{"playbook", pg.FindingsNeedingPlaybook, cfg.AutoPlaybooks},
		{"poc", s.findingsNeedingPoCJob, true}, // every finding gets an AI-written reproduction script
	}
	// Take turns: each tick starts at the next kind and starts at most one job
	// per kind. Otherwise a steady stream of findings to verify holds every slot
	// and lessons/playbooks never run.
	start := int(automationRR.Add(1)) % len(kinds)
	for k := range kinds {
		w := kinds[(start+k)%len(kinds)]
		since, on := s.automationSince(w.kind, w.on)
		if !on || free <= 0 {
			continue
		}
		ids, err := w.ids(since, 1)
		if err != nil {
			log.Printf("[automation] %s: %v", w.kind, err)
			continue
		}
		for _, id := range ids {
			if free <= 0 {
				break
			}
			if _, he := s.startAgentJob(w.kind, id, "automation"); he != nil {
				// A disabled agent or a missing model stops this kind until the next tick.
				if he.code != http.StatusConflict || !strings.Contains(he.msg, "already running") {
					log.Printf("[automation] %s %d: %s", w.kind, id, he.msg)
					break
				}
				continue
			}
			free--
		}
	}
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

func (s *Server) agentJobsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Kind      string `json:"kind"`
			SubjectID int64  `json:"subject_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req); err != nil || req.SubjectID <= 0 {
			writeErr(w, 400, "kind and subject_id are required")
			return
		}
		j, he := s.startAgentJob(req.Kind, req.SubjectID, "operator")
		if he != nil {
			writeErr(w, he.code, he.msg)
			return
		}
		writeJSON(w, 201, map[string]any{"job": j})
		return
	}
	q := r.URL.Query()
	subject, _ := strconv.ParseInt(q.Get("subject_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	jobs, err := pg.ListAgentJobs(q.Get("kind"), subject, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"jobs": jobs, "running": pg.RunningJobCount("")})
}

// latestVerificationsAPI returns the newest verify job per finding id.
func (s *Server) latestVerificationsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var ids []int64
	for _, p := range strings.Split(r.URL.Query().Get("ids"), ",") {
		if n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && n > 0 && len(ids) < 1000 {
			ids = append(ids, n)
		}
	}
	m, err := pg.LatestJobs("verify", ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"verifications": m})
}

func (s *Server) playbookDraftsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		ds, err := pg.ListPlaybookDrafts()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"drafts": ds})
	case http.MethodDelete:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		if err := pg.DeletePlaybookDraft(id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case http.MethodPost:
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad id")
			return
		}
		var req struct{ Title, Steps string }
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req)
		p, he := s.approveDraft(r.Context(), id, req.Title, req.Steps, "operator")
		if he != nil {
			writeErr(w, he.code, he.msg)
			return
		}
		writeJSON(w, 200, map[string]any{"playbook": p})
	}
}
