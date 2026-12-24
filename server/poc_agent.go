package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// The PoC writer is a background agent that writes, runs and fixes the
// reproduction script for one finding. It replaces the template generator as
// the way findings get their PoC: the template output is only a draft it may
// start from, and the fallback when the agent fails.

const pocAgentKey = "pocsmith"

const pocAgentPrompt = `You are the PoC writer. For one finding, you write a script that reproduces it from scratch, run it against the target, and fix it until it does.

1. Call get_job_context. It gives the finding, its evidence, the target, the recorded requests that proved it, any PoC already saved, and a draft script built from that traffic.
2. Work out what proves this finding: the leaked value, the payload executing or echoed unencoded, the action that succeeded (account deleted, price changed, admin page reached), the file read, the delay.
   A status code alone is not proof.
3. Write one self-contained script (Python 3 standard library preferred; bash with curl or PowerShell also run):
   - every step it needs from a fresh start: log in, fetch CSRF tokens or session cookies, then send the exploit;
   - a check that prints what it found and exits 0 when the effect is there, 1 when not, 2 when it could not run;
   - no hard-coded session cookies or tokens copied from the traffic: they expire. Obtain fresh ones in the script;
   - use https URLs as they are: runs go through the ARCANE recording proxy (HTTP(S)_PROXY and the CA are set for you).
4. Save it with save_poc (pass finding_id). Run it with run_poc. Read the output. If it did not reproduce, find out why and fix it:
   save again with the same title (that updates it) and run again. At most 4 runs.
5. Finish with exactly one record_poc_result call: reproduced, not_reproduced (the script is right but the target no longer shows the bug),
   or blocked (the target is down or expired, you lack credentials, or the finding is too vague to script). Say why.

Stay inside the finding's target. Nothing destructive beyond what the finding itself demonstrates.`

func (s *Server) pocAgentTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolRecordPoCResult(), s.toolStartJob("write_poc", "poc", "finding_id",
		"Start the PoC writer on a finding: an agent writes a script that reproduces it, runs it against the target and fixes it until it does. Returns the job; check it with list_agent_jobs.")}
}

func init() {
	jobAgents["poc"] = pocAgentKey
	automationBindings["record_poc_result"] = []string{pocAgentKey}
	automationBindings["write_poc"] = []string{"mainagent", "auto", "planner"}
	automationBindings["get_job_context"] = append(automationBindings["get_job_context"], pocAgentKey)
	for _, t := range []string{"save_poc", "list_pocs", "run_poc", "generate_poc"} {
		pocBindings[t] = append(pocBindings[t], pocAgentKey)
		automationBindings[t] = pocBindings[t]
	}
}

func (s *Server) seedPoCAgent() {
	if err := s.seedJobAgent("automation_pocsmith_seed_v1", pocAgentKey, "PoC writer",
		"Writes, runs and fixes the script that reproduces a finding.", pocAgentPrompt,
		[]string{"get_job_context", "save_poc", "list_pocs", "run_poc", "generate_poc", "get_finding_traffic", "traffic_search", "traffic_get", "recall_target"}); err != nil {
		log.Printf("[automation] seed pocsmith: %v", err)
	}
}

// pocJobContext adds what a PoC job needs to the generic finding context.
func (s *Server) pocJobContext(ctx context.Context, findingID int64, out map[string]any) {
	f, err := s.loadFindingRow(ctx, findingID)
	if err != nil {
		return
	}
	if t, ok := s.m.Task(strconv.FormatInt(f.TaskID, 10)); ok && t != nil {
		out["target"] = map[string]any{"task_id": f.TaskID, "description": clip(t.Description, 1500), "url": targetURLInRe.FindString(t.Description + " " + t.Goal)}
	}
	if f.PoC != "" {
		out["reporter_poc"] = clip(f.PoC, 4000)
	}
	if exs := s.findingExchanges(ctx, f); len(exs) > 0 {
		var reqs []map[string]any
		for _, ex := range exs {
			head, body := splitRaw(ex.RespRaw)
			reqs = append(reqs, map[string]any{
				"method": ex.Method, "url": ex.URL, "status": ex.Status,
				"request_headers": clip(ex.ReqHead, 2000), "request_body": clip(ex.ReqBody, 3000),
				"response_head": clip(head, 1500), "response_body": clip(body, 4000),
			})
		}
		out["proof_requests"] = reqs
		out["draft_script"] = buildPoCScript(f, exs, pickIndicator(f, exs[len(exs)-1]))
		out["draft_note"] = "Built mechanically from the recorded requests: a replay with a text check. Improve it (fresh session, real proof check) rather than saving it as is."
	} else {
		out["proof_requests_note"] = "No recorded request matches this finding: build the script from the evidence and the reporter's PoC."
	}
	if ps, err := s.m.pg.ListPoCs(0, f.ID, 10); err == nil && len(ps) > 0 {
		var existing []map[string]any
		for _, p := range ps {
			existing = append(existing, map[string]any{"id": p.ID, "title": p.Title, "source": p.Source, "status": p.Status, "script": clip(p.Script, 6000)})
		}
		out["existing_pocs"] = existing
	}
}

func (s *Server) toolRecordPoCResult() actool.CoreTool {
	return wrTool("record_poc_result",
		"Close this PoC job, once: which script you saved and whether it reproduced the finding.",
		objSchema(map[string]any{
			"outcome": map[string]any{"type": "string", "enum": []string{"reproduced", "not_reproduced", "blocked"}},
			"poc_id":  intParam("The PoC you saved (save_poc); omit only when blocked before writing one"),
			"summary": strParam("One or two sentences: what the script proves, or what blocked you"),
		}, "outcome", "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Outcome string          `json:"outcome"`
				PoCID   json.RawMessage `json:"poc_id"`
				Summary string          `json:"summary"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Outcome != "reproduced" && a.Outcome != "not_reproduced" && a.Outcome != "blocked" {
				return actool.Errorf("outcome must be reproduced, not_reproduced or blocked"), nil
			}
			j, err := s.jobForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if j.Kind != "poc" {
				return actool.Errorf(fmt.Sprintf("this is a %s job, not a PoC job", j.Kind)), nil
			}
			detail := ""
			if id := parseProfileID(a.PoCID); id > 0 {
				p, err := s.m.pg.GetPoC(id)
				if err != nil || p == nil || p.FindingID == nil || *p.FindingID != j.SubjectID {
					return actool.Errorf(fmt.Sprintf("PoC #%d is not a script for finding #%d", id, j.SubjectID)), nil
				}
				// The claim must match what the last run showed.
				if a.Outcome == "reproduced" && p.Status != "reproduced" {
					return actool.Errorf(fmt.Sprintf("PoC #%d's last run did not reproduce (status %s): run it with run_poc first, or record not_reproduced", id, p.Status)), nil
				}
				detail = fmt.Sprintf("poc_id=%d", id)
			} else if a.Outcome != "blocked" {
				return actool.Errorf("poc_id is required unless the outcome is blocked"), nil
			}
			if err := s.m.pg.RecordAgentJobResult(j.ID, a.Outcome, clip(strings.TrimSpace(a.Summary), 1000), detail); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"saved": true, "outcome": a.Outcome})
		})
}

// pocJobFallback runs after a PoC job ends: when the agent left the finding
// without any script, fall back to the template so it still gets one.
func (s *Server) pocJobFallback(findingID int64) {
	if ps, err := s.m.pg.ListPoCs(0, findingID, 1); err == nil && len(ps) > 0 {
		return
	}
	if _, err := s.generatePoC(s.ctx, findingID, "automation (fallback)"); err == nil {
		log.Printf("[poc] finding %d: PoC writer left no script; saved the template draft", findingID)
	}
}

// findingsNeedingPoCJob lists findings at least pocMinAge old, recorded since,
// with no PoC job yet and no script written by an agent or the operator.
func (s *Server) findingsNeedingPoCJob(since time.Time, limit int) ([]int64, error) {
	rows, err := s.m.pg.Query(`SELECT f.id FROM findings f
WHERE f.created_at >= $1 AND f.created_at <= now() - make_interval(secs => $2)
  AND f.status NOT IN ('false_positive','ignored','duplicate')
  AND NOT EXISTS (SELECT 1 FROM agent_jobs j WHERE j.kind='poc' AND j.subject_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM poc_scripts p WHERE p.finding_id=f.id AND p.source IN ('agent','operator'))`+db.NotBenchmark("f.task_id")+`
ORDER BY f.id LIMIT $3`, since, pocMinAge.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}
