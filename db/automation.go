package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Automation tables: background agent jobs (second-opinion checks, lessons,
// playbook drafts), playbook drafts awaiting approval, endpoint test coverage,
// tickets in external trackers and the audit log.

const automationSchema = `
CREATE TABLE IF NOT EXISTS agent_jobs (
    id              BIGSERIAL PRIMARY KEY,
    kind            TEXT NOT NULL,
    subject_id      BIGINT NOT NULL,
    conversation_id BIGINT,
    status          TEXT NOT NULL DEFAULT 'running',
    verdict         TEXT NOT NULL DEFAULT '',
    summary         TEXT NOT NULL DEFAULT '',
    detail          TEXT NOT NULL DEFAULT '',
    error           TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT 'system',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_jobs_subject ON agent_jobs(kind, subject_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_agent_jobs_conv ON agent_jobs(conversation_id);
CREATE TABLE IF NOT EXISTS playbook_drafts (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT,
    task_id     BIGINT,
    title       TEXT NOT NULL,
    vulnclass   TEXT NOT NULL DEFAULT '',
    tags        JSONB NOT NULL DEFAULT '[]',
    when_to_use TEXT NOT NULL DEFAULT '',
    steps       TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS endpoint_coverage (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    method     TEXT NOT NULL,
    url        TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    status     TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    worker     TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, method, url, vuln_class)
);
CREATE TABLE IF NOT EXISTS finding_tickets (
    finding_id BIGINT NOT NULL,
    system     TEXT NOT NULL,
    key        TEXT NOT NULL,
    url        TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT '',
    closed     BOOLEAN NOT NULL DEFAULT false,
    synced_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, system)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGSERIAL PRIMARY KEY,
    actor      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    status     INT NOT NULL DEFAULT 0,
    detail     TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_log_time ON audit_log(id DESC);
`

// EnsureAutomationTables creates the automation tables.
func (d *DB) EnsureAutomationTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(automationSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// ── agent jobs ───────────────────────────────────────────────────────────────

// AgentJob is one background agent run on a subject (a finding or a task).
type AgentJob struct {
	ID             int64      `json:"id"`
	Kind           string     `json:"kind"` // verify | lessons | playbook
	SubjectID      int64      `json:"subject_id"`
	ConversationID *int64     `json:"conversation_id,omitempty"`
	Status         string     `json:"status"` // running | done | failed
	Verdict        string     `json:"verdict"`
	Summary        string     `json:"summary"`
	Detail         string     `json:"detail,omitempty"`
	Error          string     `json:"error,omitempty"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

const agentJobCols = `id, kind, subject_id, conversation_id, status, verdict, summary, detail, error, created_by, created_at, finished_at`

func scanAgentJob(sc interface{ Scan(...any) error }) (*AgentJob, error) {
	j := &AgentJob{}
	var conv sql.NullInt64
	var fin sql.NullTime
	if err := sc.Scan(&j.ID, &j.Kind, &j.SubjectID, &conv, &j.Status, &j.Verdict, &j.Summary, &j.Detail, &j.Error, &j.CreatedBy, &j.CreatedAt, &fin); err != nil {
		return nil, err
	}
	if conv.Valid {
		j.ConversationID = &conv.Int64
	}
	if fin.Valid {
		j.FinishedAt = &fin.Time
	}
	return j, nil
}

// CreateAgentJob records a job with its conversation and opening message in
// one transaction. It refuses when a job of the same kind is already running
// on the subject.
func (d *DB) CreateAgentJob(kind string, subjectID int64, agentKey, title, message, createdBy string) (*AgentJob, *Conversation, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	// The key is built here: a $n::text parameter makes pgx encode an int64 as
	// text, which it refuses ("cannot find encode plan").
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, fmt.Sprintf("agent_job:%s:%d", kind, subjectID)); err != nil {
		return nil, nil, err
	}
	var running int
	if err := tx.QueryRow(`SELECT count(*) FROM agent_jobs WHERE kind=$1 AND subject_id=$2 AND status='running'`, kind, subjectID).Scan(&running); err != nil {
		return nil, nil, err
	}
	if running > 0 {
		return nil, nil, ErrJobRunning
	}
	if r := []rune(title); len(r) > 100 {
		title = string(r[:100])
	}
	c, err := scanConv(tx.QueryRow(`INSERT INTO conversations(agent_key,title) VALUES ($1,$2) RETURNING `+convCols, agentKey, title))
	if err != nil {
		return nil, nil, err
	}
	j, err := scanAgentJob(tx.QueryRow(`INSERT INTO agent_jobs(kind, subject_id, conversation_id, created_by) VALUES ($1,$2,$3,$4) RETURNING `+agentJobCols,
		kind, subjectID, c.ID, createdBy))
	if err != nil {
		return nil, nil, err
	}
	summary := message
	if r := []rune(summary); len(r) > 200 {
		summary = string(r[:200])
	}
	if _, err := tx.Exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, agentKey, summary, message); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return j, &c, nil
}

// ErrJobRunning means a job of that kind is already running on the subject.
var ErrJobRunning = errors.New("a job of this kind is already running for it")

// AgentJobForConversation returns the job a conversation belongs to.
func (d *DB) AgentJobForConversation(convID int64) (*AgentJob, error) {
	j, err := scanAgentJob(d.QueryRow(`SELECT `+agentJobCols+` FROM agent_jobs WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1`, convID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

// RecordAgentJobResult stores a running job's verdict once.
func (d *DB) RecordAgentJobResult(id int64, verdict, summary, detail string) error {
	res, err := d.Exec(`UPDATE agent_jobs SET status='done', verdict=$2, summary=$3, detail=$4, finished_at=now() WHERE id=$1 AND status='running'`,
		id, verdict, summary, detail)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("this job already has a result")
	}
	return nil
}

// FinishAgentJob closes a job that ended without a recorded result.
func (d *DB) FinishAgentJob(id int64, status, errText string) {
	_, _ = d.Exec(`UPDATE agent_jobs SET status=$2, error=$3, finished_at=now() WHERE id=$1 AND status='running'`, id, status, errText)
}

// FailStaleAgentJobs closes jobs left running by a restart.
func (d *DB) FailStaleAgentJobs() {
	_, _ = d.Exec(`UPDATE agent_jobs SET status='failed', error='interrupted by a restart', finished_at=now() WHERE status='running'`)
}

// ListAgentJobs returns jobs, newest first, filtered by kind and/or subject.
func (d *DB) ListAgentJobs(kind string, subjectID int64, limit int) ([]*AgentJob, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + agentJobCols + ` FROM agent_jobs WHERE true`
	args := []any{}
	if kind != "" {
		args = append(args, kind)
		q += ` AND kind=$` + itoa(int64(len(args)))
	}
	if subjectID > 0 {
		args = append(args, subjectID)
		q += ` AND subject_id=$` + itoa(int64(len(args)))
	}
	args = append(args, limit)
	q += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentJob{}
	for rows.Next() {
		j, err := scanAgentJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// LatestJobs returns the newest job per subject for one kind.
func (d *DB) LatestJobs(kind string, subjectIDs []int64) (map[int64]*AgentJob, error) {
	out := map[int64]*AgentJob{}
	if len(subjectIDs) == 0 {
		return out, nil
	}
	ids, _ := json.Marshal(subjectIDs)
	rows, err := d.Query(`SELECT DISTINCT ON (subject_id) `+agentJobCols+` FROM agent_jobs
WHERE kind=$1 AND subject_id IN (SELECT jsonb_array_elements_text($2::jsonb)::bigint) ORDER BY subject_id, id DESC`, kind, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		j, err := scanAgentJob(rows)
		if err != nil {
			return nil, err
		}
		out[j.SubjectID] = j
	}
	return out, rows.Err()
}

// RunningJobCount counts running jobs of a kind ("" = all).
func (d *DB) RunningJobCount(kind string) int {
	var n int
	if kind == "" {
		_ = d.QueryRow(`SELECT count(*) FROM agent_jobs WHERE status='running'`).Scan(&n)
	} else {
		_ = d.QueryRow(`SELECT count(*) FROM agent_jobs WHERE status='running' AND kind=$1`, kind).Scan(&n)
	}
	return n
}

// FindingsNeedingVerification returns high-impact findings recorded after
// since that have no second-opinion job yet.
func (d *DB) FindingsNeedingVerification(severities []string, since time.Time, limit int) ([]int64, error) {
	sev, _ := json.Marshal(severities)
	rows, err := d.Query(`SELECT f.id FROM findings f
WHERE f.created_at >= $1 AND lower(f.severity) IN (SELECT jsonb_array_elements_text($2::jsonb))
  AND f.status NOT IN ('false_positive','ignored','duplicate','resolved','fixed')
  AND NOT EXISTS (SELECT 1 FROM agent_jobs j WHERE j.kind='verify' AND j.subject_id=f.id)`+notBenchmark("f.task_id")+`
ORDER BY f.id LIMIT $3`, since, sev, limit)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}

// TasksNeedingLessons returns tasks that ended after since without a lessons job.
func (d *DB) TasksNeedingLessons(since time.Time, limit int) ([]int64, error) {
	rows, err := d.Query(`SELECT t.id FROM tasks t
WHERE t.status IN ('done','failed','timeout') AND t.completed_at >= $1 AND t.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM agent_jobs j WHERE j.kind='lessons' AND j.subject_id=t.id)`+notBenchmark("t.id")+`
ORDER BY t.id LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}

// FindingsNeedingPlaybook returns confirmed findings (by an operator, or by a
// second-opinion check) with no playbook, draft or drafting job yet.
func (d *DB) FindingsNeedingPlaybook(since time.Time, limit int) ([]int64, error) {
	rows, err := d.Query(`SELECT f.id FROM findings f
WHERE f.created_at >= $1
  AND (f.status = 'confirmed' OR EXISTS (SELECT 1 FROM agent_jobs v WHERE v.kind='verify' AND v.subject_id=f.id AND v.verdict='confirmed')
       OR EXISTS (SELECT 1 FROM poc_scripts s WHERE s.finding_id=f.id AND s.status='reproduced'))
  AND NOT EXISTS (SELECT 1 FROM playbooks p WHERE p.source_finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM playbook_drafts p WHERE p.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM agent_jobs j WHERE j.kind='playbook' AND j.subject_id=f.id)`+notBenchmark("f.task_id")+`
ORDER BY f.id LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}

func scanIDs(rows *sql.Rows) ([]int64, error) {
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ── playbook drafts ──────────────────────────────────────────────────────────

// PlaybookDraft is a playbook written by an agent, waiting for approval.
type PlaybookDraft struct {
	ID        int64     `json:"id"`
	FindingID *int64    `json:"finding_id,omitempty"`
	TaskID    *int64    `json:"task_id,omitempty"`
	Title     string    `json:"title"`
	VulnClass string    `json:"vulnclass"`
	Tags      []string  `json:"tags"`
	WhenToUse string    `json:"when_to_use"`
	Steps     string    `json:"steps"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

const draftCols = `id, finding_id, task_id, title, vulnclass, tags, when_to_use, steps, created_by, created_at`

func scanDraft(sc interface{ Scan(...any) error }) (*PlaybookDraft, error) {
	p := &PlaybookDraft{}
	var tags []byte
	var fid, tid sql.NullInt64
	if err := sc.Scan(&p.ID, &fid, &tid, &p.Title, &p.VulnClass, &tags, &p.WhenToUse, &p.Steps, &p.CreatedBy, &p.CreatedAt); err != nil {
		return nil, err
	}
	if fid.Valid {
		p.FindingID = &fid.Int64
	}
	if tid.Valid {
		p.TaskID = &tid.Int64
	}
	p.Tags = []string{}
	_ = json.Unmarshal(tags, &p.Tags)
	return p, nil
}

// SavePlaybookDraft stores a draft.
func (d *DB) SavePlaybookDraft(p *PlaybookDraft) error {
	p.Title = strings.TrimSpace(p.Title)
	if p.Title == "" || strings.TrimSpace(p.Steps) == "" {
		return errors.New("title and steps are required")
	}
	if p.Tags == nil {
		p.Tags = []string{}
	}
	tags, _ := json.Marshal(p.Tags)
	return d.QueryRow(`INSERT INTO playbook_drafts(finding_id, task_id, title, vulnclass, tags, when_to_use, steps, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id, created_at`, p.FindingID, p.TaskID, p.Title, p.VulnClass, tags, p.WhenToUse, p.Steps, p.CreatedBy).Scan(&p.ID, &p.CreatedAt)
}

// ListPlaybookDrafts returns drafts, newest first.
func (d *DB) ListPlaybookDrafts() ([]*PlaybookDraft, error) {
	rows, err := d.Query(`SELECT ` + draftCols + ` FROM playbook_drafts ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PlaybookDraft{}
	for rows.Next() {
		p, err := scanDraft(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPlaybookDraft returns one draft (nil when absent).
func (d *DB) GetPlaybookDraft(id int64) (*PlaybookDraft, error) {
	p, err := scanDraft(d.QueryRow(`SELECT `+draftCols+` FROM playbook_drafts WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// DeletePlaybookDraft removes a draft.
func (d *DB) DeletePlaybookDraft(id int64) error {
	_, err := d.Exec(`DELETE FROM playbook_drafts WHERE id=$1`, id)
	return err
}

// ── endpoint coverage ────────────────────────────────────────────────────────

// CoverageStatuses are the accepted coverage results.
var CoverageStatuses = map[string]bool{"tried": true, "vulnerable": true, "not_vulnerable": true, "blocked": true}

// CoverageEntry is one vulnerability class tested on one endpoint.
type CoverageEntry struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	VulnClass string    `json:"vuln_class"`
	Status    string    `json:"status"`
	Note      string    `json:"note"`
	Worker    string    `json:"worker"`
	UpdatedAt time.Time `json:"updated_at"`
}

// NormalizeVulnClass maps common spellings to one class name.
func NormalizeVulnClass(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	c = strings.NewReplacer(" ", "_", "-", "_").Replace(c)
	switch c {
	case "sql_injection", "sql", "sqli":
		return "sqli"
	case "cross_site_scripting", "xss", "stored_xss", "reflected_xss", "dom_xss":
		return "xss"
	case "insecure_direct_object_reference", "idor", "bola", "broken_access_control", "access_control":
		return "access_control"
	case "server_side_request_forgery", "ssrf":
		return "ssrf"
	case "command_injection", "rce", "os_command_injection", "cmdi":
		return "command_injection"
	case "path_traversal", "lfi", "directory_traversal":
		return "path_traversal"
	case "authentication", "auth", "broken_authentication", "auth_bypass":
		return "authentication"
	case "race", "race_condition":
		return "race_condition"
	}
	return c
}

// CoverageURL is the form coverage is keyed by: the endpoint URL without
// query or fragment, normalised like endpoint assets.
func CoverageURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return normalizeURL(raw)
}

// RecordCoverage upserts one coverage result.
func (d *DB) RecordCoverage(e *CoverageEntry) error {
	e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
	if e.Method == "" {
		e.Method = "GET"
	}
	e.URL = CoverageURL(e.URL)
	e.VulnClass = NormalizeVulnClass(e.VulnClass)
	if e.URL == "" || e.VulnClass == "" {
		return errors.New("url and vuln_class are required")
	}
	if !CoverageStatuses[e.Status] {
		return errors.New("status must be tried, vulnerable, not_vulnerable or blocked")
	}
	return d.QueryRow(`INSERT INTO endpoint_coverage(task_id, method, url, vuln_class, status, note, worker)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id, method, url, vuln_class) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note, worker=EXCLUDED.worker, updated_at=now()
RETURNING id, updated_at`, e.TaskID, e.Method, e.URL, e.VulnClass, e.Status, e.Note, e.Worker).Scan(&e.ID, &e.UpdatedAt)
}

// ListCoverage returns a task's coverage results.
func (d *DB) ListCoverage(taskID int64) ([]CoverageEntry, error) {
	rows, err := d.Query(`SELECT id, task_id, method, url, vuln_class, status, note, worker, updated_at FROM endpoint_coverage WHERE task_id=$1 ORDER BY url, method, vuln_class`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CoverageEntry{}
	for rows.Next() {
		var e CoverageEntry
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Method, &e.URL, &e.VulnClass, &e.Status, &e.Note, &e.Worker, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// TaskEndpoint is an endpoint asset of a task.
type TaskEndpoint struct {
	ID     int64  `json:"id"`
	Method string `json:"method"`
	URL        string   `json:"url"`
	Params     int      `json:"params"`
	ParamNames []string `json:"param_names,omitempty"`
}

// TaskEndpoints returns the endpoint assets linked to a task.
func (d *DB) TaskEndpoints(taskID int64, limit int) ([]TaskEndpoint, error) {
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	rows, err := d.Query(`SELECT id, COALESCE(upper(method),'GET'), COALESCE(url,''), COALESCE(array_length(params,1),0),
  COALESCE((SELECT string_agg(DISTINCT p->>'name', ',') FROM unnest(params) p), '')
FROM assets WHERE type='endpoint' AND $1 = ANY(task_ids) AND COALESCE(url,'') <> '' ORDER BY url LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEndpoint{}
	for rows.Next() {
		var e TaskEndpoint
		var names string
		if err := rows.Scan(&e.ID, &e.Method, &e.URL, &e.Params, &names); err != nil {
			return nil, err
		}
		if names != "" {
			e.ParamNames = strings.Split(names, ",")
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ── tickets ──────────────────────────────────────────────────────────────────

// FindingTicket links a finding to an issue in Jira or GitHub.
type FindingTicket struct {
	FindingID int64     `json:"finding_id"`
	System    string    `json:"system"`
	Key       string    `json:"key"`
	URL       string    `json:"url"`
	Status    string    `json:"status"`
	Closed    bool      `json:"closed"`
	SyncedAt  time.Time `json:"synced_at"`
	CreatedAt time.Time `json:"created_at"`
}

const ticketCols = `finding_id, system, key, url, status, closed, synced_at, created_at`

func scanTicket(sc interface{ Scan(...any) error }) (FindingTicket, error) {
	var t FindingTicket
	err := sc.Scan(&t.FindingID, &t.System, &t.Key, &t.URL, &t.Status, &t.Closed, &t.SyncedAt, &t.CreatedAt)
	return t, err
}

// SaveFindingTicket inserts or updates a link.
func (d *DB) SaveFindingTicket(t FindingTicket) error {
	_, err := d.Exec(`INSERT INTO finding_tickets(finding_id, system, key, url, status, closed) VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (finding_id, system) DO UPDATE SET key=EXCLUDED.key, url=EXCLUDED.url, status=EXCLUDED.status, closed=EXCLUDED.closed, synced_at=now()`,
		t.FindingID, t.System, t.Key, t.URL, t.Status, t.Closed)
	return err
}

// ListFindingTickets returns links, for one finding or all (findingID 0).
func (d *DB) ListFindingTickets(findingID int64) ([]FindingTicket, error) {
	q := `SELECT ` + ticketCols + ` FROM finding_tickets`
	args := []any{}
	if findingID > 0 {
		q += ` WHERE finding_id=$1`
		args = append(args, findingID)
	}
	q += ` ORDER BY created_at DESC LIMIT 1000`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingTicket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteFindingTicket unlinks a ticket (the issue itself is untouched).
func (d *DB) DeleteFindingTicket(findingID int64, system string) error {
	_, err := d.Exec(`DELETE FROM finding_tickets WHERE finding_id=$1 AND system=$2`, findingID, system)
	return err
}

// ── audit log ────────────────────────────────────────────────────────────────

// AuditEntry is one recorded change: an operator API call or an agent's
// platform-control tool call.
type AuditEntry struct {
	ID        int64     `json:"id"`
	Actor     string    `json:"actor"`
	Kind      string    `json:"kind"` // api | agent | ci | system
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Status    int       `json:"status"`
	Detail    string    `json:"detail"`
	IP        string    `json:"ip"`
	CreatedAt time.Time `json:"created_at"`
}

// AddAudit records an entry (best effort).
func (d *DB) AddAudit(e AuditEntry) {
	if len(e.Detail) > 4000 {
		e.Detail = e.Detail[:4000]
	}
	_, _ = d.Exec(`INSERT INTO audit_log(actor, kind, action, target, status, detail, ip) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		e.Actor, e.Kind, e.Action, e.Target, e.Status, e.Detail, e.IP)
}

// ListAudit returns entries, newest first, with optional filters.
func (d *DB) ListAudit(kind, query string, beforeID int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, actor, kind, action, target, status, detail, ip, created_at FROM audit_log WHERE true`
	args := []any{}
	if kind != "" {
		args = append(args, kind)
		q += ` AND kind=$` + itoa(int64(len(args)))
	}
	if query = strings.TrimSpace(strings.ToLower(query)); query != "" {
		args = append(args, "%"+query+"%")
		n := itoa(int64(len(args)))
		q += ` AND (lower(actor) LIKE $` + n + ` OR lower(action) LIKE $` + n + ` OR lower(target) LIKE $` + n + ` OR lower(detail) LIKE $` + n + `)`
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		q += ` AND id < $` + itoa(int64(len(args)))
	}
	args = append(args, limit)
	q += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.Actor, &e.Kind, &e.Action, &e.Target, &e.Status, &e.Detail, &e.IP, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditForTask returns entries whose target mentions a task (for evidence bundles).
func (d *DB) AuditForTask(taskID int64) ([]AuditEntry, error) {
	t := "task " + itoa(taskID)
	rows, err := d.Query(`SELECT id, actor, kind, action, target, status, detail, ip, created_at FROM audit_log
WHERE target = $1 OR target LIKE $1 || ' %' OR action LIKE '%/tasks/' || $2 || '%' ORDER BY id LIMIT 5000`, t, itoa(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.Actor, &e.Kind, &e.Action, &e.Target, &e.Status, &e.Detail, &e.IP, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ── task digest (for the lessons job) ────────────────────────────────────────

// TaskDigest is a compact view of how a task went.
type TaskDigest struct {
	TaskID   int64          `json:"task_id"`
	Name     string         `json:"name"`
	Goal     string         `json:"goal"`
	Status   string         `json:"status"`
	Intents  []DigestNode   `json:"intents"`
	Facts    []DigestNode   `json:"facts"`
	Findings []EvalFinding  `json:"findings"`
	Hosts    []string       `json:"hosts"`
	Events   map[string]int `json:"harness_events"`
	Memory   []TargetMemory `json:"existing_memory"`
}

// DigestNode is one intent or fact, shortened.
type DigestNode struct {
	ID     int64  `json:"id"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	Text   string `json:"text"`
}

// BuildTaskDigest collects a task's goal, intents with their outcome, facts,
// findings, hosts and harness interventions.
func (d *DB) BuildTaskDigest(taskID int64) (*TaskDigest, error) {
	g := &TaskDigest{TaskID: taskID, Events: map[string]int{}}
	var expID int64
	if err := d.QueryRow(`SELECT t.exploration_id, COALESCE(t.name,''), COALESCE(e.goal,''), t.status FROM tasks t JOIN explorations e ON e.id=t.exploration_id WHERE t.id=$1`, taskID).
		Scan(&expID, &g.Name, &g.Goal, &g.Status); err != nil {
		return nil, err
	}
	if len(g.Goal) > 3000 {
		g.Goal = g.Goal[:3000] + "…"
	}
	load := func(kind string, limit int) ([]DigestNode, error) {
		rows, err := d.Query(`SELECT id, state, COALESCE(blocked_reason,''), left(payload::text, 600) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND state <> 'deleted' ORDER BY id LIMIT $3`, expID, kind, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []DigestNode{}
		for rows.Next() {
			var n DigestNode
			if err := rows.Scan(&n.ID, &n.State, &n.Reason, &n.Text); err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, rows.Err()
	}
	var err error
	if g.Intents, err = load("intent", 200); err != nil {
		return nil, err
	}
	if g.Facts, err = load("fact", 150); err != nil {
		return nil, err
	}
	if g.Findings, err = d.TaskFindingsForEval(taskID); err != nil {
		return nil, err
	}
	if g.Events, err = d.HarnessEventCounts(taskID); err != nil {
		g.Events = map[string]int{}
	}
	rows, err := d.Query(`SELECT DISTINCT lower(domain) FROM assets WHERE $1 = ANY(task_ids) AND COALESCE(domain,'') <> '' LIMIT 50`, taskID)
	if err == nil {
		for rows.Next() {
			var h string
			if rows.Scan(&h) == nil {
				g.Hosts = append(g.Hosts, h)
			}
		}
		rows.Close()
	}
	if len(g.Hosts) > 0 {
		if m, err := d.RecallTargetMemory(g.Hosts, 40); err == nil {
			g.Memory = m
		}
	}
	return g, nil
}
