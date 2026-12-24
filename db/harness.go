package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Agent harness tables: operator hook rules, harness events (loop guard, stop
// gate, escalation, rule hits) and the agent evaluation suite.

const harnessSchema = `
CREATE TABLE IF NOT EXISTS hook_rules (
    id            BIGSERIAL PRIMARY KEY,
    name          TEXT NOT NULL,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    tool_pattern  TEXT NOT NULL DEFAULT '*',
    input_pattern TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT 'block',
    message       TEXT NOT NULL DEFAULT '',
    task_id       BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    hits          BIGINT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness_events (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id  BIGINT,
    kind       TEXT NOT NULL,
    tool       TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harness_events_task ON harness_events(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_harness_events_time ON harness_events(id DESC);
CREATE TABLE IF NOT EXISTS eval_cases (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    targets         JSONB NOT NULL DEFAULT '[]',
    goal            TEXT NOT NULL,
    expected        JSONB NOT NULL DEFAULT '[]',
    timeout_minutes INT NOT NULL DEFAULT 60,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS eval_runs (
    id         BIGSERIAL PRIMARY KEY,
    case_id    BIGINT NOT NULL REFERENCES eval_cases(id) ON DELETE CASCADE,
    task_id    BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    label      TEXT NOT NULL DEFAULT '',
    config     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_eval_runs_case ON eval_runs(case_id, id DESC);
`

// EnsureHarnessTables creates the harness tables.
func (d *DB) EnsureHarnessTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(harnessSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// ── hook rules ───────────────────────────────────────────────────────────────

// HookRule is an operator rule checked before every agent tool call.
// ToolPattern is a glob on the tool name ("*", "Bash", "traffic_*");
// InputPattern is an optional regular expression on the call's JSON input.
// Action "block" stops the call and shows Message to the agent; "warn" lets it
// run and records an event.
type HookRule struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Enabled      bool      `json:"enabled"`
	ToolPattern  string    `json:"tool_pattern"`
	InputPattern string    `json:"input_pattern"`
	Action       string    `json:"action"`
	Message      string    `json:"message"`
	TaskID       *int64    `json:"task_id,omitempty"`
	Hits         int64     `json:"hits"`
	CreatedAt    time.Time `json:"created_at"`
}

// Validate checks a rule before it is saved.
func (r *HookRule) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	r.ToolPattern = strings.TrimSpace(r.ToolPattern)
	if r.ToolPattern == "" {
		r.ToolPattern = "*"
	}
	if r.Name == "" {
		return errors.New("name is required")
	}
	if r.Action != "block" && r.Action != "warn" {
		return errors.New("action must be block or warn")
	}
	if r.InputPattern != "" {
		if _, err := regexp.Compile(r.InputPattern); err != nil {
			return errors.New("input pattern: " + err.Error())
		}
	}
	if r.ToolPattern == "*" && r.InputPattern == "" && r.Action == "block" {
		return errors.New("a block rule on every tool needs an input pattern")
	}
	return nil
}

const hookRuleCols = `id, name, enabled, tool_pattern, input_pattern, action, message, task_id, hits, created_at`

func scanHookRule(sc interface{ Scan(...any) error }) (HookRule, error) {
	var r HookRule
	var tid sql.NullInt64
	err := sc.Scan(&r.ID, &r.Name, &r.Enabled, &r.ToolPattern, &r.InputPattern, &r.Action, &r.Message, &tid, &r.Hits, &r.CreatedAt)
	if tid.Valid {
		r.TaskID = &tid.Int64
	}
	return r, err
}

// ListHookRules returns every rule, newest first.
func (d *DB) ListHookRules() ([]HookRule, error) {
	rows, err := d.Query(`SELECT ` + hookRuleCols + ` FROM hook_rules ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HookRule{}
	for rows.Next() {
		r, err := scanHookRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveHookRule inserts (ID 0) or updates a rule.
func (d *DB) SaveHookRule(r *HookRule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.ID == 0 {
		return d.QueryRow(`INSERT INTO hook_rules(name, enabled, tool_pattern, input_pattern, action, message, task_id)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`, r.Name, r.Enabled, r.ToolPattern, r.InputPattern, r.Action, r.Message, r.TaskID).Scan(&r.ID, &r.CreatedAt)
	}
	res, err := d.Exec(`UPDATE hook_rules SET name=$2, enabled=$3, tool_pattern=$4, input_pattern=$5, action=$6, message=$7, task_id=$8 WHERE id=$1`,
		r.ID, r.Name, r.Enabled, r.ToolPattern, r.InputPattern, r.Action, r.Message, r.TaskID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteHookRule removes a rule.
func (d *DB) DeleteHookRule(id int64) error {
	_, err := d.Exec(`DELETE FROM hook_rules WHERE id=$1`, id)
	return err
}

// CountHookRuleHit increments a rule's hit counter.
func (d *DB) CountHookRuleHit(id int64) {
	_, _ = d.Exec(`UPDATE hook_rules SET hits = hits + 1 WHERE id=$1`, id)
}

// ── harness events ───────────────────────────────────────────────────────────

// HarnessEvent records one intervention of the agent harness.
type HarnessEvent struct {
	ID        int64     `json:"id"`
	TaskID    *int64    `json:"task_id,omitempty"`
	IntentID  *int64    `json:"intent_id,omitempty"`
	Kind      string    `json:"kind"`
	Tool      string    `json:"tool,omitempty"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// AddHarnessEvent stores an event (best effort). taskID/intentID 0 = none.
func (d *DB) AddHarnessEvent(taskID, intentID int64, kind, tool, detail string) {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	_, _ = d.Exec(`INSERT INTO harness_events(task_id, intent_id, kind, tool, detail) VALUES ($1,$2,$3,$4,$5)`,
		nullID(taskID), nullID(intentID), kind, tool, detail)
}

// ListHarnessEvents returns recent events, optionally for one task.
func (d *DB) ListHarnessEvents(taskID int64, limit int) ([]HarnessEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id, task_id, intent_id, kind, tool, detail, created_at FROM harness_events`
	args := []any{}
	if taskID > 0 {
		q += ` WHERE task_id=$1`
		args = append(args, taskID)
	}
	args = append(args, limit)
	q += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HarnessEvent{}
	for rows.Next() {
		var e HarnessEvent
		var tid, iid sql.NullInt64
		if err := rows.Scan(&e.ID, &tid, &iid, &e.Kind, &e.Tool, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			e.TaskID = &tid.Int64
		}
		if iid.Valid {
			e.IntentID = &iid.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// HarnessEventCounts returns event counts per kind for one task.
func (d *DB) HarnessEventCounts(taskID int64) (map[string]int, error) {
	rows, err := d.Query(`SELECT kind, count(*) FROM harness_events WHERE task_id=$1 GROUP BY kind`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// ── automatic recall ─────────────────────────────────────────────────────────

// RecallItem is a playbook or an earlier finding relevant to an intent.
type RecallItem struct {
	Kind   string `json:"kind"` // playbook | finding
	ID     int64  `json:"id"`
	Title  string `json:"title"`
	Class  string `json:"class"`
	Text   string `json:"text"`
	TaskID int64  `json:"task_id,omitempty"`
	Score  int    `json:"score"`
}

var recallWord = regexp.MustCompile(`[a-z0-9][a-z0-9_.\-]{2,}`)

// recallStop are words too common in intents to say anything about relevance.
var recallStop = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`the and for with this that from into onto over under then than when what which who whom whose where why how are was were been being have has had does did doing not but its it's you your our their them they these those there here all any each every some such only own same other more most very can will just should could would may might must shall also use used using via per one two out off get set put new old test tests testing check verify find found try see look endpoint endpoints page pages site sites target targets request requests response responses parameter parameters value values asset assets intent work task tasks http https www com net org api app application server user users data file files path paths url urls`) {
		recallStop[w] = true
	}
}

// RecallTerms extracts the distinctive lowercase words of a text.
func RecallTerms(text string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, w := range recallWord.FindAllString(strings.ToLower(text), -1) {
		w = strings.Trim(w, ".-_")
		if len(w) < 3 || recallStop[w] || seen[w] {
			continue
		}
		if _, err := time.Parse("2006", w); err == nil {
			continue
		}
		seen[w] = true
		out = append(out, w)
		if len(out) >= max {
			break
		}
	}
	return out
}

// recallScore counts how many distinct terms appear in the text.
func recallScore(terms []string, text string) int {
	text = strings.ToLower(text)
	n := 0
	for _, t := range terms {
		if strings.Contains(text, t) {
			n++
		}
	}
	return n
}

// Recall returns the playbooks and earlier findings (from other tasks) that
// share the most distinctive words with text. Items need at least minScore
// matching terms.
func (d *DB) Recall(text string, excludeTaskID int64, limit, minScore int) ([]RecallItem, error) {
	terms := RecallTerms(text, 24)
	if len(terms) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 3
	}
	if minScore <= 0 {
		minScore = 2
	}
	likes := make([]string, 0, len(terms))
	args := []any{}
	for _, t := range terms {
		args = append(args, "%"+t+"%")
		likes = append(likes, "$"+itoa(int64(len(args))))
	}
	var items []RecallItem

	pbWhere := make([]string, 0, len(likes))
	for _, l := range likes {
		pbWhere = append(pbWhere, `lower(title || ' ' || vulnclass || ' ' || tags::text || ' ' || when_to_use) LIKE `+l)
	}
	rows, err := d.Query(`SELECT id, title, vulnclass, tags::text, when_to_use, steps FROM playbooks WHERE `+strings.Join(pbWhere, " OR ")+` LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it RecallItem
		var tags, when, steps string
		if err := rows.Scan(&it.ID, &it.Title, &it.Class, &tags, &when, &steps); err != nil {
			rows.Close()
			return nil, err
		}
		it.Kind = "playbook"
		it.Score = recallScore(terms, it.Title+" "+it.Class+" "+tags+" "+when)
		it.Text = strings.TrimSpace(when + "\n" + steps)
		items = append(items, it)
	}
	rows.Close()

	fWhere := make([]string, 0, len(likes))
	for _, l := range likes {
		fWhere = append(fWhere, `lower(name || ' ' || vulnclass || ' ' || summary) LIKE `+l)
	}
	fargs := append([]any{}, args...)
	fargs = append(fargs, excludeTaskID)
	rows, err = d.Query(`SELECT id, COALESCE(task_id,0), name, vulnclass, summary FROM findings
WHERE status NOT IN ('false_positive','ignored','duplicate') AND COALESCE(task_id,0) <> $`+itoa(int64(len(fargs)))+notBenchmark("findings.task_id")+`
  AND (`+strings.Join(fWhere, " OR ")+`) ORDER BY id DESC LIMIT 300`, fargs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it RecallItem
		var summary string
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Title, &it.Class, &summary); err != nil {
			rows.Close()
			return nil, err
		}
		it.Kind = "finding"
		it.Score = recallScore(terms, it.Title+" "+it.Class+" "+summary)
		it.Text = summary
		items = append(items, it)
	}
	rows.Close()

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Score != items[j].Score {
			return items[i].Score > items[j].Score
		}
		return items[i].Kind == "playbook" && items[j].Kind != "playbook"
	})
	var out []RecallItem
	perKind := map[string]int{}
	for _, it := range items {
		if it.Score < minScore || perKind[it.Kind] >= limit {
			continue
		}
		perKind[it.Kind]++
		if len(it.Text) > 600 {
			it.Text = it.Text[:600] + "…"
		}
		out = append(out, it)
	}
	return out, nil
}

// Recall is the ExplorationStore form, excluding this exploration's own task.
func (s *ExplorationStore) Recall(text string, limit, minScore int) ([]RecallItem, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var taskID int64
	_ = s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1`, s.expID).Scan(&taskID)
	if s.db.isBenchTask(taskID) {
		return nil, nil // every agent of a benchmark starts from nothing
	}
	return s.db.Recall(text, taskID, limit, minScore)
}

// ── evaluation suite ─────────────────────────────────────────────────────────

// EvalExpectation is one finding a case should produce: it is matched when a
// finding's class, name or summary contains any of the keywords.
type EvalExpectation struct {
	Label    string   `json:"label"`
	Keywords []string `json:"keywords"`
}

// EvalCase is a fixed goal against a practice target with known bugs.
type EvalCase struct {
	ID             int64             `json:"id"`
	Name           string            `json:"name"`
	Targets        []string          `json:"targets"`
	Goal           string            `json:"goal"`
	Expected       []EvalExpectation `json:"expected"`
	TimeoutMinutes int               `json:"timeout_minutes"`
	CreatedAt      time.Time         `json:"created_at"`
}

// EvalRun is one launch of a case.
type EvalRun struct {
	ID        int64           `json:"id"`
	CaseID    int64           `json:"case_id"`
	TaskID    *int64          `json:"task_id,omitempty"`
	Label     string          `json:"label"`
	Config    json.RawMessage `json:"config"`
	CreatedAt time.Time       `json:"created_at"`
}

// Validate checks a case before it is saved.
func (c *EvalCase) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	c.Goal = strings.TrimSpace(c.Goal)
	var targets []string
	for _, t := range c.Targets {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
	c.Targets = targets
	if c.Name == "" || c.Goal == "" {
		return errors.New("name and goal are required")
	}
	if len(c.Targets) == 0 {
		return errors.New("at least one target is required")
	}
	var exp []EvalExpectation
	for _, e := range c.Expected {
		var kw []string
		for _, k := range e.Keywords {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				kw = append(kw, k)
			}
		}
		if len(kw) == 0 {
			continue
		}
		e.Keywords = kw
		if strings.TrimSpace(e.Label) == "" {
			e.Label = kw[0]
		}
		exp = append(exp, e)
	}
	c.Expected = exp
	if c.TimeoutMinutes <= 0 || c.TimeoutMinutes > 24*60 {
		c.TimeoutMinutes = 60
	}
	return nil
}

// ListEvalCases returns every case.
func (d *DB) ListEvalCases() ([]EvalCase, error) {
	rows, err := d.Query(`SELECT id, name, targets, goal, expected, timeout_minutes, created_at FROM eval_cases ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvalCase{}
	for rows.Next() {
		c, err := scanEvalCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanEvalCase(sc interface{ Scan(...any) error }) (EvalCase, error) {
	var c EvalCase
	var targets, expected []byte
	if err := sc.Scan(&c.ID, &c.Name, &targets, &c.Goal, &expected, &c.TimeoutMinutes, &c.CreatedAt); err != nil {
		return c, err
	}
	_ = json.Unmarshal(targets, &c.Targets)
	_ = json.Unmarshal(expected, &c.Expected)
	if c.Targets == nil {
		c.Targets = []string{}
	}
	if c.Expected == nil {
		c.Expected = []EvalExpectation{}
	}
	return c, nil
}

// GetEvalCase returns one case.
func (d *DB) GetEvalCase(id int64) (*EvalCase, error) {
	c, err := scanEvalCase(d.QueryRow(`SELECT id, name, targets, goal, expected, timeout_minutes, created_at FROM eval_cases WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// SaveEvalCase inserts (ID 0) or updates a case.
func (d *DB) SaveEvalCase(c *EvalCase) error {
	if err := c.Validate(); err != nil {
		return err
	}
	targets, _ := json.Marshal(c.Targets)
	expected, _ := json.Marshal(c.Expected)
	if c.ID == 0 {
		return d.QueryRow(`INSERT INTO eval_cases(name, targets, goal, expected, timeout_minutes) VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at`,
			c.Name, targets, c.Goal, expected, c.TimeoutMinutes).Scan(&c.ID, &c.CreatedAt)
	}
	res, err := d.Exec(`UPDATE eval_cases SET name=$2, targets=$3, goal=$4, expected=$5, timeout_minutes=$6 WHERE id=$1`,
		c.ID, c.Name, targets, c.Goal, expected, c.TimeoutMinutes)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteEvalCase removes a case and its run records (the tasks stay).
func (d *DB) DeleteEvalCase(id int64) error {
	_, err := d.Exec(`DELETE FROM eval_cases WHERE id=$1`, id)
	return err
}

// AddEvalRun records a launch.
func (d *DB) AddEvalRun(caseID, taskID int64, label string, config json.RawMessage) (EvalRun, error) {
	r := EvalRun{CaseID: caseID, TaskID: &taskID, Label: label, Config: config}
	if len(config) == 0 {
		r.Config = json.RawMessage(`{}`)
	}
	err := d.QueryRow(`INSERT INTO eval_runs(case_id, task_id, label, config) VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		caseID, taskID, label, []byte(r.Config)).Scan(&r.ID, &r.CreatedAt)
	return r, err
}

// ListEvalRuns returns runs, newest first (caseID 0 = all).
func (d *DB) ListEvalRuns(caseID int64) ([]EvalRun, error) {
	q := `SELECT id, case_id, task_id, label, config, created_at FROM eval_runs`
	args := []any{}
	if caseID > 0 {
		q += ` WHERE case_id=$1`
		args = append(args, caseID)
	}
	q += ` ORDER BY id DESC LIMIT 300`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvalRun{}
	for rows.Next() {
		var r EvalRun
		var tid sql.NullInt64
		var cfg []byte
		if err := rows.Scan(&r.ID, &r.CaseID, &tid, &r.Label, &cfg, &r.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			r.TaskID = &tid.Int64
		}
		r.Config = cfg
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteEvalRun removes a run record (the task stays).
func (d *DB) DeleteEvalRun(id int64) error {
	_, err := d.Exec(`DELETE FROM eval_runs WHERE id=$1`, id)
	return err
}

// EvalFinding is the part of a finding the scorer needs.
type EvalFinding struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Summary  string `json:"-"`
}

// TaskFindingsForEval returns a task's findings.
func (d *DB) TaskFindingsForEval(taskID int64) ([]EvalFinding, error) {
	rows, err := d.Query(`SELECT id, name, vulnclass, severity, status, summary FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvalFinding{}
	for rows.Next() {
		var f EvalFinding
		if err := rows.Scan(&f.ID, &f.Name, &f.Class, &f.Severity, &f.Status, &f.Summary); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// TaskTiming returns a task's status and run timing.
func (d *DB) TaskTiming(taskID int64) (status string, created time.Time, firstRun, completed *time.Time, err error) {
	var fr, cp sql.NullTime
	err = d.QueryRow(`SELECT status, created_at, first_run_at, completed_at FROM tasks WHERE id=$1`, taskID).Scan(&status, &created, &fr, &cp)
	if fr.Valid {
		firstRun = &fr.Time
	}
	if cp.Valid {
		completed = &cp.Time
	}
	return
}

// RecordRecall logs which playbooks and earlier findings were injected into an
// intent's prompt, as a "recall" harness event, so recall shows up on the
// harness page and in evaluations instead of acting silently.
func (s *ExplorationStore) RecordRecall(intentID int64, items []RecallItem) {
	if s == nil || s.db == nil || len(items) == 0 {
		return
	}
	var taskID int64
	_ = s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1`, s.expID).Scan(&taskID)
	parts := make([]string, 0, len(items))
	for _, it := range items {
		if it.Kind == "playbook" {
			parts = append(parts, fmt.Sprintf("playbook #%d %q", it.ID, it.Title))
		} else {
			parts = append(parts, fmt.Sprintf("finding #%d (task %d) %q", it.ID, it.TaskID, it.Title))
		}
	}
	s.db.AddHarnessEvent(taskID, intentID, "recall", "", strings.Join(parts, "; "))
}
