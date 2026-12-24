package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Issue-tracker sync (GitHub Issues, Jira) and retest-on-deploy for CI.
// Tracker tokens are write-only: no API response and no agent tool returns them.

const ticketConfigKey = "ticket_config"

type ticketConfig struct {
	GitHub struct {
		Repo   string   `json:"repo"` // owner/name
		Token  string   `json:"token,omitempty"`
		Labels []string `json:"labels"`
		API    string   `json:"api"` // default https://api.github.com (GitHub Enterprise: https://host/api/v3)
	} `json:"github"`
	Jira struct {
		BaseURL   string `json:"base_url"`
		Email     string `json:"email"`
		Token     string `json:"token,omitempty"`
		Project   string `json:"project"`
		IssueType string `json:"issue_type"`
	} `json:"jira"`
	AutoSync      bool `json:"auto_sync"`       // poll ticket status every 10 minutes
	RetestOnClose bool `json:"retest_on_close"` // closed ticket → start a retest instead of trusting it
}

func (c ticketConfig) githubReady() bool {
	return strings.Count(c.GitHub.Repo, "/") == 1 && c.GitHub.Token != ""
}

func (c ticketConfig) jiraReady() bool {
	return c.Jira.BaseURL != "" && c.Jira.Email != "" && c.Jira.Token != "" && c.Jira.Project != ""
}

// public is the config without tokens.
func (c ticketConfig) public() map[string]any {
	gh := map[string]any{"repo": c.GitHub.Repo, "labels": c.GitHub.Labels, "api": c.GitHub.API, "token_set": c.GitHub.Token != "", "ready": c.githubReady()}
	jr := map[string]any{"base_url": c.Jira.BaseURL, "email": c.Jira.Email, "project": c.Jira.Project, "issue_type": c.Jira.IssueType,
		"token_set": c.Jira.Token != "", "ready": c.jiraReady()}
	return map[string]any{"github": gh, "jira": jr, "auto_sync": c.AutoSync, "retest_on_close": c.RetestOnClose}
}

func (s *Server) ticketConfig() ticketConfig {
	var c ticketConfig
	if s.m.pg == nil {
		return c
	}
	if v, ok, _ := s.m.pg.GetSetting(ticketConfigKey); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &c)
	}
	if c.Jira.IssueType == "" {
		c.Jira.IssueType = "Bug"
	}
	if c.GitHub.API == "" {
		c.GitHub.API = "https://api.github.com"
	}
	if c.GitHub.Labels == nil {
		c.GitHub.Labels = []string{}
	}
	return c
}

var ghRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func (s *Server) ticketConfigAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if r.Method == http.MethodPut {
		cur := s.ticketConfig()
		var in ticketConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			writeErr(w, 400, "bad request: "+err.Error())
			return
		}
		// An empty token keeps the stored one; "-" clears it.
		keep := func(n, old string) string {
			switch strings.TrimSpace(n) {
			case "":
				return old
			case "-":
				return ""
			}
			return strings.TrimSpace(n)
		}
		in.GitHub.Token = keep(in.GitHub.Token, cur.GitHub.Token)
		in.Jira.Token = keep(in.Jira.Token, cur.Jira.Token)
		in.GitHub.Repo = strings.TrimSpace(in.GitHub.Repo)
		if in.GitHub.Repo != "" && !ghRepoRe.MatchString(in.GitHub.Repo) {
			writeErr(w, 400, "GitHub repository must look like owner/name")
			return
		}
		for _, u := range []string{in.GitHub.API, in.Jira.BaseURL} {
			if u == "" {
				continue
			}
			pu, err := url.Parse(u)
			if err != nil || pu.Scheme != "https" || pu.Host == "" {
				writeErr(w, 400, "tracker URLs must be https URLs")
				return
			}
		}
		in.Jira.BaseURL = strings.TrimRight(strings.TrimSpace(in.Jira.BaseURL), "/")
		in.GitHub.API = strings.TrimRight(strings.TrimSpace(in.GitHub.API), "/")
		b, _ := json.Marshal(in)
		if err := s.m.pg.SetSetting(ticketConfigKey, string(b)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, s.ticketConfig().public())
}

var trackerClient = &http.Client{Timeout: 30 * time.Second}

func trackerDo(ctx context.Context, method, u string, body any, auth func(*http.Request), into any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	auth(req)
	resp, err := trackerClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%s returned HTTP %d: %s", req.URL.Host, resp.StatusCode, msg)
	}
	if into != nil {
		return json.Unmarshal(raw, into)
	}
	return nil
}

func ticketBody(f *db.DBFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Severity:** %s  \n**Class:** %s  \n**ARCANE finding:** #%d\n\n", f.Severity, f.VulnClass, f.ID)
	if f.Report != "" {
		b.WriteString(clip(f.Report, 50000))
	} else {
		b.WriteString("## Summary\n\n" + f.Summary + "\n\n## Evidence\n\n" + clip(f.Evidence, 30000))
	}
	return b.String()
}

// createTicket opens an issue for a finding in the chosen system.
func (s *Server) createTicket(ctx context.Context, findingID int64, system string) (*db.FindingTicket, error) {
	pg := s.m.pg
	f, err := pg.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, errors.New("finding not found")
	}
	existing, _ := pg.ListFindingTickets(findingID)
	for _, t := range existing {
		if t.System == system {
			return &t, fmt.Errorf("finding already has a %s ticket: %s", system, t.Key)
		}
	}
	c := s.ticketConfig()
	title := fmt.Sprintf("[%s] %s", strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, f.VulnClass))
	t := db.FindingTicket{FindingID: findingID, System: system, Status: "open"}
	switch system {
	case "github":
		if !c.githubReady() {
			return nil, errors.New("GitHub is not configured (Settings → Issue trackers)")
		}
		var out struct {
			Number  int    `json:"number"`
			HTMLURL string `json:"html_url"`
		}
		labels := append([]string{}, c.GitHub.Labels...)
		err = trackerDo(ctx, "POST", c.GitHub.API+"/repos/"+c.GitHub.Repo+"/issues",
			map[string]any{"title": title, "body": ticketBody(f), "labels": labels},
			func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+c.GitHub.Token) }, &out)
		if err != nil {
			return nil, err
		}
		t.Key, t.URL = "#"+strconv.Itoa(out.Number), out.HTMLURL
	case "jira":
		if !c.jiraReady() {
			return nil, errors.New("Jira is not configured (Settings → Issue trackers)")
		}
		var out struct {
			Key string `json:"key"`
		}
		err = trackerDo(ctx, "POST", c.Jira.BaseURL+"/rest/api/2/issue",
			map[string]any{"fields": map[string]any{"project": map[string]any{"key": c.Jira.Project}, "summary": title,
				"description": ticketBody(f), "issuetype": map[string]any{"name": c.Jira.IssueType}}},
			func(r *http.Request) { r.SetBasicAuth(c.Jira.Email, c.Jira.Token) }, &out)
		if err != nil {
			return nil, err
		}
		t.Key, t.URL = out.Key, c.Jira.BaseURL+"/browse/"+out.Key
	default:
		return nil, errors.New("system must be github or jira")
	}
	if err := pg.SaveFindingTicket(t); err != nil {
		return nil, err
	}
	return &t, nil
}

var ticketSyncMu sync.Mutex

// syncTickets refreshes the status of open tickets. A newly closed ticket
// marks the finding resolved, or starts a retest when configured.
func (s *Server) syncTickets(ctx context.Context) (map[string]any, error) {
	if !ticketSyncMu.TryLock() {
		return nil, errors.New("a sync is already running")
	}
	defer ticketSyncMu.Unlock()
	pg := s.m.pg
	c := s.ticketConfig()
	all, err := pg.ListFindingTickets(0)
	if err != nil {
		return nil, err
	}
	checked, closed := 0, 0
	var problems []string
	for _, t := range all {
		if t.Closed || ctx.Err() != nil {
			continue
		}
		status, isClosed := "", false
		switch t.System {
		case "github":
			if !c.githubReady() {
				continue
			}
			var out struct {
				State string `json:"state"`
			}
			err = trackerDo(ctx, "GET", c.GitHub.API+"/repos/"+c.GitHub.Repo+"/issues/"+strings.TrimPrefix(t.Key, "#"), nil,
				func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+c.GitHub.Token) }, &out)
			status, isClosed = out.State, out.State == "closed"
		case "jira":
			if !c.jiraReady() {
				continue
			}
			var out struct {
				Fields struct {
					Status struct {
						Name     string `json:"name"`
						Category struct {
							Key string `json:"key"`
						} `json:"statusCategory"`
					} `json:"status"`
				} `json:"fields"`
			}
			err = trackerDo(ctx, "GET", c.Jira.BaseURL+"/rest/api/2/issue/"+url.PathEscape(t.Key)+"?fields=status", nil,
				func(r *http.Request) { r.SetBasicAuth(c.Jira.Email, c.Jira.Token) }, &out)
			status, isClosed = out.Fields.Status.Name, out.Fields.Status.Category.Key == "done"
		default:
			continue
		}
		if err != nil {
			problems = append(problems, t.System+" "+t.Key+": "+err.Error())
			continue
		}
		checked++
		t.Status, t.Closed, t.SyncedAt = status, isClosed, time.Now()
		_ = pg.SaveFindingTicket(t)
		if !isClosed {
			continue
		}
		closed++
		target := "finding " + strconv.FormatInt(t.FindingID, 10)
		if c.RetestOnClose {
			if _, _, he := s.launchRetest(ctx, t.FindingID, "The "+t.System+" ticket "+t.Key+" was closed; check whether the fix holds."); he != nil {
				problems = append(problems, target+": retest not started: "+he.msg)
			}
			pg.AddAudit(db.AuditEntry{Actor: "ticket sync", Kind: "system", Action: "retest on ticket close", Target: target, Status: 200, Detail: t.Key})
			continue
		}
		if f, _ := pg.GetFinding(t.FindingID); f != nil && f.Status != db.FindingFixed && f.Status != db.FindingFalsePositive && f.Status != db.FindingResolved {
			_, _ = pg.SetFindingStatus(t.FindingID, db.FindingResolved)
			pg.AddAudit(db.AuditEntry{Actor: "ticket sync", Kind: "system", Action: "finding resolved by ticket", Target: target, Status: 200, Detail: t.Key})
		}
	}
	if problems == nil {
		problems = []string{}
	}
	return map[string]any{"checked": checked, "newly_closed": closed, "problems": problems}, nil
}

// runTicketSync polls ticket status while auto sync is on.
func (s *Server) runTicketSync(ctx context.Context) {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if s.m.pg == nil || !s.ticketConfig().AutoSync {
			continue
		}
		if _, err := s.syncTickets(ctx); err != nil {
			log.Printf("[tickets] sync: %v", err)
		}
	}
}

func (s *Server) findingTicketsAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad finding id")
		return
	}
	switch r.Method {
	case http.MethodPost:
		var req struct {
			System string `json:"system"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
		t, err := s.createTicket(r.Context(), id, req.System)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, t)
	case http.MethodDelete:
		if err := s.m.pg.DeleteFindingTicket(id, r.URL.Query().Get("system")); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		ts, err := s.m.pg.ListFindingTickets(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"tickets": ts})
	}
}

func (s *Server) ticketSyncAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	res, err := s.syncTickets(r.Context())
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) toolCreateTicket() actool.CoreTool {
	return wrTool("create_ticket",
		"Open an issue for a finding in the configured tracker (GitHub Issues or Jira), with the report or evidence as the body. Only when the operator asked for it.",
		objSchema(map[string]any{"finding_id": intParam("Finding id"), "system": map[string]any{"type": "string", "enum": []string{"github", "jira"}}}, "finding_id", "system"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64  `json:"finding_id"`
				System    string `json:"system"`
			}
			_ = json.Unmarshal(in, &a)
			t, err := s.createTicket(ctx, a.FindingID, a.System)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "create_ticket", "finding "+strconv.FormatInt(a.FindingID, 10), t.System+" "+t.Key)
			return jsonResult(t)
		})
}

func (s *Server) toolSyncTickets() actool.CoreTool {
	return wrTool("sync_tickets",
		"Refresh the status of open tracker tickets. A closed ticket marks its finding resolved, or starts a retest if the operator turned that on.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			res, err := s.syncTickets(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "sync_tickets", "tickets", fmt.Sprint(res["checked"], " checked"))
			return jsonResult(res)
		})
}

// ── retest on deploy ─────────────────────────────────────────────────────────

// retestOpenFindings starts a retest for every open finding of a task at or
// above a severity. Findings with a retest already running are reported as such.
func (s *Server) retestOpenFindings(ctx context.Context, taskID int64, minSeverity, notes string) (map[string]any, error) {
	if minSeverity == "" {
		minSeverity = "low"
	}
	threshold, ok := sevOrder[minSeverity]
	if !ok {
		return nil, errors.New("min_severity must be critical, high, medium, low or info")
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id, lower(severity) FROM findings WHERE task_id=$1
AND status NOT IN ('false_positive','ignored','duplicate','fixed') ORDER BY id LIMIT 200`, taskID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var sev string
		if rows.Scan(&id, &sev) == nil && sevOrder[sev] >= threshold {
			ids = append(ids, id)
		}
	}
	rows.Close()
	started, running := []int64{}, []int64{}
	failed := map[string]string{}
	for _, id := range ids {
		rt, created, he := s.launchRetest(ctx, id, notes)
		switch {
		case he != nil:
			failed[strconv.FormatInt(id, 10)] = he.msg
			if he.code == 503 || he.code == 409 && strings.Contains(he.msg, "Agent") {
				// The retester is unavailable: the rest would fail the same way.
				return map[string]any{"task_id": taskID, "started": started, "already_running": running, "failed": failed}, errors.New(he.msg)
			}
		case created:
			started = append(started, rt.FindingID)
		default:
			running = append(running, rt.FindingID)
		}
	}
	return map[string]any{"task_id": taskID, "candidates": len(ids), "started": started, "already_running": running, "failed": failed}, nil
}

// ciRetestAPI: POST /api/ci/tasks/{id}/retest — called by a deploy pipeline.
func (s *Server) ciRetestAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return
	}
	var body struct {
		MinSeverity string `json:"min_severity"`
		Ref         string `json:"ref"` // commit or release, noted in the retest
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeErr(w, 400, "invalid JSON")
			return
		}
	}
	notes := "Started by a deploy pipeline."
	if ref := strings.TrimSpace(body.Ref); ref != "" {
		notes += " Deployed ref: " + clip(ref, 200) + "."
	}
	res, err := s.retestOpenFindings(r.Context(), id, strings.ToLower(body.MinSeverity), notes)
	if err != nil {
		if res == nil {
			writeErr(w, 400, err.Error())
			return
		}
		res["error"] = err.Error()
		writeJSON(w, 503, res)
		return
	}
	writeJSON(w, 202, res)
}

// ciRetestStatusAPI: GET /api/ci/tasks/{id}/retest — verdict of the latest
// retest per open finding: pass when none reproduced, pending while any runs.
func (s *Server) ciRetestStatusAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return
	}
	rows, err := s.m.pg.QueryContext(r.Context(), `SELECT DISTINCT ON (fr.finding_id) fr.finding_id, fr.status, COALESCE(fr.verdict,''), lower(f.severity)
FROM finding_retests fr JOIN findings f ON f.id=fr.finding_id
WHERE f.task_id=$1 AND fr.created_at > now() - interval '7 days'
ORDER BY fr.finding_id, fr.id DESC`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type item struct {
		FindingID int64  `json:"finding_id"`
		Status    string `json:"status"`
		Verdict   string `json:"verdict"`
		Severity  string `json:"severity"`
	}
	items := []item{}
	pending, reproduced := 0, 0
	for rows.Next() {
		var it item
		if rows.Scan(&it.FindingID, &it.Status, &it.Verdict, &it.Severity) != nil {
			continue
		}
		if it.Status == "pending" || it.Status == "running" {
			pending++
		}
		if it.Verdict == "reproduced" {
			reproduced++
		}
		items = append(items, it)
	}
	verdict := "pass"
	switch {
	case reproduced > 0:
		verdict = "fail"
	case pending > 0:
		verdict = "pending"
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "verdict": verdict, "pending": pending, "reproduced": reproduced, "retests": items})
}

func (s *Server) toolRetestOpenFindings() actool.CoreTool {
	return wrTool("retest_open_findings",
		"Start a retest of every open finding of a task (at or above a severity), e.g. after the developers say a fix is deployed. Each retest runs in its own conversation.",
		objSchema(map[string]any{
			"task_id":      intParam("Task id"),
			"min_severity": map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
			"notes":        strParam("What changed, passed to each retest"),
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID      int64  `json:"task_id"`
				MinSeverity string `json:"min_severity"`
				Notes       string `json:"notes"`
			}
			_ = json.Unmarshal(in, &a)
			res, err := s.retestOpenFindings(ctx, a.TaskID, a.MinSeverity, clip(a.Notes, 2000))
			if err != nil && res == nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditAgent(ctx, "retest_open_findings", fmt.Sprintf("task %d", a.TaskID), fmt.Sprint(res["started"]))
			if err != nil {
				res["error"] = err.Error()
			}
			return jsonResult(res)
		})
}
