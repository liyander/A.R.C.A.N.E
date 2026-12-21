package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// PoC scripts reproduce a task's results. Each script belongs to a task and,
// when an agent wrote it while working a sub-task, to that intent; it may be
// linked to the finding it proves. Scripts are generated from a finding's
// captured traffic, saved by agents, or written by the operator. Every run is
// kept with its output and whether it reproduced the result.

const pocSchema = `
CREATE TABLE IF NOT EXISTS poc_scripts (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id   BIGINT,
    finding_id  BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    title       TEXT NOT NULL,
    language    TEXT NOT NULL DEFAULT 'python',
    script      TEXT NOT NULL,
    indicator   TEXT NOT NULL DEFAULT '',
    notes       TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'agent',
    created_by  TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'untested',
    last_run_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_poc_scripts_task ON poc_scripts(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_poc_scripts_finding ON poc_scripts(finding_id);
CREATE TABLE IF NOT EXISTS poc_runs (
    id          BIGSERIAL PRIMARY KEY,
    poc_id      BIGINT NOT NULL REFERENCES poc_scripts(id) ON DELETE CASCADE,
    exit_code   INTEGER NOT NULL,
    timed_out   BOOLEAN NOT NULL DEFAULT false,
    reproduced  BOOLEAN NOT NULL DEFAULT false,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    script_sha  TEXT NOT NULL DEFAULT '',
    run_by      TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_poc_runs_poc ON poc_runs(poc_id, id DESC);
`

func (d *DB) EnsurePoCTables() error {
	_, err := d.Exec(pocSchema)
	return err
}

type PoCScript struct {
	ID         int64      `json:"id,string"`
	TaskID     *int64     `json:"task_id,string,omitempty"`
	IntentID   *int64     `json:"intent_id,string,omitempty"`
	FindingID  *int64     `json:"finding_id,string,omitempty"`
	Title      string     `json:"title"`
	Language   string     `json:"language"` // python | bash | powershell
	Script     string     `json:"script"`
	Indicator  string     `json:"indicator"` // what a successful run prints/sees
	Notes      string     `json:"notes"`
	Source     string     `json:"source"` // generated | agent | operator
	CreatedBy  string     `json:"created_by"`
	Status     string     `json:"status"` // untested | reproduced | failed
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	IntentText string     `json:"intent_text,omitempty"` // sub-task summary, filled by lists
	Finding    string     `json:"finding,omitempty"`     // finding title, filled by lists
}

type PoCRun struct {
	ID         int64     `json:"id,string"`
	PoCID      int64     `json:"poc_id,string"`
	ExitCode   int       `json:"exit_code"`
	TimedOut   bool      `json:"timed_out"`
	Reproduced bool      `json:"reproduced"`
	Stdout     string    `json:"stdout"`
	Stderr     string    `json:"stderr"`
	ScriptSHA  string    `json:"script_sha"`
	RunBy      string    `json:"run_by"`
	DurationMS int64     `json:"duration_ms"`
	CreatedAt  time.Time `json:"created_at"`
}

var ErrPoCNotFound = errors.New("PoC not found")

const pocCols = `p.id, p.task_id, p.intent_id, p.finding_id, p.title, p.language, p.script, p.indicator, p.notes,
p.source, p.created_by, p.status, p.last_run_at, p.created_at, p.updated_at,
COALESCE(n.payload->>'summary', n.payload->>'text', ''), COALESCE(NULLIF(f.name,''), f.vulnclass, '')`

const pocFrom = ` FROM poc_scripts p
LEFT JOIN exploration_nodes n ON n.id = p.intent_id
LEFT JOIN findings f ON f.id = p.finding_id`

func scanPoC(sc interface{ Scan(...any) error }) (*PoCScript, error) {
	p := &PoCScript{}
	var task, intent, finding sql.NullInt64
	var last sql.NullTime
	if err := sc.Scan(&p.ID, &task, &intent, &finding, &p.Title, &p.Language, &p.Script, &p.Indicator, &p.Notes,
		&p.Source, &p.CreatedBy, &p.Status, &last, &p.CreatedAt, &p.UpdatedAt, &p.IntentText, &p.Finding); err != nil {
		return nil, err
	}
	if task.Valid {
		p.TaskID = &task.Int64
	}
	if intent.Valid {
		p.IntentID = &intent.Int64
	}
	if finding.Valid {
		p.FindingID = &finding.Int64
	}
	if last.Valid {
		p.LastRunAt = &last.Time
	}
	return p, nil
}

// SavePoC inserts p (ID 0) or updates it. Changing the script resets its
// status to untested: an earlier run proved a different script.
func (d *DB) SavePoC(p *PoCScript) error {
	p.Title = strings.TrimSpace(p.Title)
	if p.Language == "" {
		p.Language = "python"
	}
	if p.Status == "" {
		p.Status = "untested"
	}
	if p.ID == 0 {
		return d.QueryRow(`INSERT INTO poc_scripts (task_id, intent_id, finding_id, title, language, script, indicator, notes, source, created_by, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id, created_at, updated_at`,
			p.TaskID, p.IntentID, p.FindingID, p.Title, p.Language, p.Script, p.Indicator, p.Notes, p.Source, p.CreatedBy, p.Status).
			Scan(&p.ID, &p.CreatedAt, &p.UpdatedAt)
	}
	res, err := d.Exec(`UPDATE poc_scripts SET title=$2, language=$3, indicator=$5, notes=$6, finding_id=$7, updated_at=now(),
  status = CASE WHEN script = $4 THEN status ELSE 'untested' END, script=$4
WHERE id=$1`, p.ID, p.Title, p.Language, p.Script, p.Indicator, p.Notes, p.FindingID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPoCNotFound
	}
	return nil
}

func (d *DB) GetPoC(id int64) (*PoCScript, error) {
	p, err := scanPoC(d.QueryRow(`SELECT `+pocCols+pocFrom+` WHERE p.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPoCNotFound
	}
	return p, err
}

// ListPoCs lists scripts, newest first. taskID/findingID 0 = any.
func (d *DB) ListPoCs(taskID, findingID int64, limit int) ([]*PoCScript, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`SELECT `+pocCols+pocFrom+`
WHERE ($1 = 0 OR p.task_id = $1) AND ($2 = 0 OR p.finding_id = $2)
ORDER BY p.id DESC LIMIT $3`, taskID, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PoCScript
	for rows.Next() {
		p, err := scanPoC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) DeletePoC(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM poc_scripts WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// AddPoCRun records a run and moves the script's status to its outcome.
func (d *DB) AddPoCRun(r *PoCRun) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := tx.QueryRow(`INSERT INTO poc_runs (poc_id, exit_code, timed_out, reproduced, stdout, stderr, script_sha, run_by, duration_ms)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, created_at`,
		r.PoCID, r.ExitCode, r.TimedOut, r.Reproduced, r.Stdout, r.Stderr, r.ScriptSHA, r.RunBy, r.DurationMS).Scan(&r.ID, &r.CreatedAt); err != nil {
		return err
	}
	status := "failed"
	if r.Reproduced {
		status = "reproduced"
	}
	if _, err := tx.Exec(`UPDATE poc_scripts SET status=$2, last_run_at=now() WHERE id=$1`, r.PoCID, status); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) ListPoCRuns(pocID int64, limit int) ([]PoCRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id, poc_id, exit_code, timed_out, reproduced, stdout, stderr, script_sha, run_by, duration_ms, created_at
FROM poc_runs WHERE poc_id=$1 ORDER BY id DESC LIMIT $2`, pocID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PoCRun
	for rows.Next() {
		var r PoCRun
		if err := rows.Scan(&r.ID, &r.PoCID, &r.ExitCode, &r.TimedOut, &r.Reproduced, &r.Stdout, &r.Stderr, &r.ScriptSHA, &r.RunBy, &r.DurationMS, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingsWithoutPoC returns findings created since `since` that have no PoC
// script yet, for automatic generation from their captured traffic.
func (d *DB) FindingsWithoutPoC(since time.Time, limit int) ([]int64, error) {
	rows, err := d.Query(`SELECT f.id FROM findings f
WHERE f.created_at >= $1 AND NOT EXISTS (SELECT 1 FROM poc_scripts p WHERE p.finding_id = f.id)
ORDER BY f.id LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	return scanIDs(rows)
}
