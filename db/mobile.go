package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Mobile application testing: uploaded apps with their static report, the
// assessments run on them, the MASVS checklist of each assessment, and the
// timeline shown while it runs. Deleting an app only hides it: the assessment
// task, its findings, checklist and timeline stay.

const mobileSchema = `
CREATE TABLE IF NOT EXISTS mobile_apps (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL DEFAULT '',
    package      TEXT NOT NULL DEFAULT '',
    version_name TEXT NOT NULL DEFAULT '',
    file_name    TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size_bytes   BIGINT NOT NULL DEFAULT 0,
    static_state TEXT NOT NULL DEFAULT 'pending',
    static_error TEXT NOT NULL DEFAULT '',
    report       JSONB,
    decompiled   BOOLEAN NOT NULL DEFAULT false,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at   TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS mobile_assessments (
    id           BIGSERIAL PRIMARY KEY,
    app_id       BIGINT NOT NULL REFERENCES mobile_apps(id),
    task_id      BIGINT,
    config       JSONB NOT NULL DEFAULT '{}'::jsonb,
    phase        TEXT NOT NULL DEFAULT 'install',
    phase_detail TEXT NOT NULL DEFAULT '',
    state        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_mobile_assessments_app ON mobile_assessments(app_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_mobile_assessments_task ON mobile_assessments(task_id);
CREATE TABLE IF NOT EXISTS mobile_checks (
    assessment_id BIGINT NOT NULL REFERENCES mobile_assessments(id),
    check_id      TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'untested',
    note          TEXT NOT NULL DEFAULT '',
    evidence      TEXT NOT NULL DEFAULT '',
    finding_ids   JSONB NOT NULL DEFAULT '[]'::jsonb,
    source        TEXT NOT NULL DEFAULT '',
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (assessment_id, check_id)
);
CREATE TABLE IF NOT EXISTS mobile_events (
    id            BIGSERIAL PRIMARY KEY,
    app_id        BIGINT NOT NULL REFERENCES mobile_apps(id),
    assessment_id BIGINT,
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind          TEXT NOT NULL,
    text          TEXT NOT NULL,
    screenshot    TEXT NOT NULL DEFAULT '',
    clip          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mobile_events_app ON mobile_events(app_id, id);
`

// EnsureMobileTables creates the tables of the mobile testing module.
func (d *DB) EnsureMobileTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(mobileSchema); err != nil {
		return err
	}
	return tx.Commit()
}

type MobileApp struct {
	ID          int64
	Name        string
	Package     string
	VersionName string
	FileName    string
	SHA256      string
	SizeBytes   int64
	StaticState string // pending | running | done | error
	StaticError string
	Report      json.RawMessage // mobile.StaticReport, null until analysed
	Decompiled  bool
	CreatedAt   time.Time
	Deleted     bool
}

// MobileAssessConfig is what the operator chose. It never holds a password:
// that goes to the task's test accounts.
type MobileAssessConfig struct {
	Mode           string   `json:"mode"`
	Login          string   `json:"login"`
	Hosts          []string `json:"hosts"`
	RecordLogin    bool     `json:"record_login"`
	TimeoutMinutes int      `json:"timeout_minutes"`
	LLMProfileID   int64    `json:"llm_profile_id,omitempty"`
	Instructions   string   `json:"instructions,omitempty"`
	Accounts       int      `json:"accounts"`
}

// MobileAssessState is the runner's bookkeeping, so an assessment survives a restart.
type MobileAssessState struct {
	Installed    bool     `json:"installed,omitempty"`
	BaselineDone bool     `json:"baseline_done,omitempty"`
	TaskStarted  bool     `json:"task_started,omitempty"`
	Login        string   `json:"login,omitempty"`     // "" | waiting | done | skipped | failed
	LoginWho     string   `json:"login_who,omitempty"` // account being asked for: a | b
	Accounts     []string `json:"accounts,omitempty"`  // snapshot names saved after a sign-in
	Current      string   `json:"current,omitempty"`   // snapshot the device last matched
	Reboots      int      `json:"reboots,omitempty"`
	Reasks       int      `json:"reasks,omitempty"`
	Attacker     bool     `json:"attacker,omitempty"` // the test attacker app may still be installed
	LeftBehind   []string `json:"left_behind,omitempty"`
	Baseline     string   `json:"baseline,omitempty"` // text brief for the planner
	StopReason   string   `json:"stop_reason,omitempty"`
}

type MobileAssessment struct {
	ID          int64
	AppID       int64
	TaskID      int64
	Config      MobileAssessConfig
	Phase       string
	PhaseDetail string
	State       MobileAssessState
	CreatedAt   time.Time
	UpdatedAt   time.Time
	FinishedAt  *time.Time
}

// Active reports whether the assessment still has work to do.
func (a *MobileAssessment) Active() bool {
	return a != nil && a.Phase != "done" && a.Phase != "stopped" && a.Phase != "error"
}

type MobileCheck struct {
	CheckID    string
	Status     string // untested | pass | fail | na
	Note       string
	Evidence   string
	FindingIDs []int64
	Source     string
	UpdatedAt  time.Time
}

type MobileEvent struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Text       string    `json:"text"`
	Screenshot string    `json:"screenshot"`
	Clip       string    `json:"clip"`
}

const mobileAppCols = `id,name,package,version_name,file_name,sha256,size_bytes,static_state,static_error,report,decompiled,created_at,deleted_at IS NOT NULL`

func scanMobileApp(row interface{ Scan(...any) error }) (*MobileApp, error) {
	var a MobileApp
	var report []byte
	if err := row.Scan(&a.ID, &a.Name, &a.Package, &a.VersionName, &a.FileName, &a.SHA256, &a.SizeBytes,
		&a.StaticState, &a.StaticError, &report, &a.Decompiled, &a.CreatedAt, &a.Deleted); err != nil {
		return nil, err
	}
	if len(report) > 0 {
		a.Report = report
	}
	return &a, nil
}

func (d *DB) CreateMobileApp(ctx context.Context, a *MobileApp) error {
	if a.FileName == "" || a.SHA256 == "" {
		return fmt.Errorf("file name and hash are required")
	}
	if a.StaticState == "" {
		a.StaticState = "pending"
	}
	return d.QueryRowContext(ctx, `INSERT INTO mobile_apps(name,package,version_name,file_name,sha256,size_bytes,static_state)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,created_at`,
		a.Name, a.Package, a.VersionName, a.FileName, a.SHA256, a.SizeBytes, a.StaticState).Scan(&a.ID, &a.CreatedAt)
}

// GetMobileApp returns nil when there is no such app. Deleted apps are returned
// with Deleted set, so a task linked to one can still say what it tested.
func (d *DB) GetMobileApp(ctx context.Context, id int64) (*MobileApp, error) {
	a, err := scanMobileApp(d.QueryRowContext(ctx, `SELECT `+mobileAppCols+` FROM mobile_apps WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func (d *DB) ListMobileApps(ctx context.Context) ([]*MobileApp, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+mobileAppCols+` FROM mobile_apps WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*MobileApp
	for rows.Next() {
		a, err := scanMobileApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetMobileStatic records the state of the static analysis. A nil report keeps
// the previous one, so a failed re-analysis does not lose a good report.
func (d *DB) SetMobileStatic(ctx context.Context, id int64, state, errText string, report json.RawMessage, name, pkg, version string, decompiled bool) error {
	var rep any
	if len(report) > 0 {
		rep = []byte(report)
	}
	_, err := d.ExecContext(ctx, `UPDATE mobile_apps SET static_state=$2, static_error=$3, report=COALESCE($4::jsonb,report),
name=COALESCE(NULLIF($5,''),name), package=COALESCE(NULLIF($6,''),package), version_name=COALESCE(NULLIF($7,''),version_name),
decompiled=decompiled OR $8 WHERE id=$1`, id, state, errText, rep, name, pkg, version, decompiled)
	return err
}

func (d *DB) SetMobileDecompiled(ctx context.Context, id int64, ok bool) error {
	_, err := d.ExecContext(ctx, `UPDATE mobile_apps SET decompiled=$2 WHERE id=$1`, id, ok)
	return err
}

// HideMobileApp marks an app deleted. Its assessments and their history stay.
func (d *DB) HideMobileApp(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE mobile_apps SET deleted_at=now(), report=NULL WHERE id=$1 AND deleted_at IS NULL`, id)
	return err
}

// MobileFileInUse reports whether another app that is still listed was uploaded
// from the same file.
func (d *DB) MobileFileInUse(ctx context.Context, sha string, except int64) (bool, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM mobile_apps WHERE sha256=$1 AND id<>$2 AND deleted_at IS NULL`, sha, except).Scan(&n)
	return n > 0, err
}

const mobileAssessCols = `id,app_id,COALESCE(task_id,0),config,phase,phase_detail,state,created_at,updated_at,finished_at`

func scanMobileAssessment(row interface{ Scan(...any) error }) (*MobileAssessment, error) {
	var a MobileAssessment
	var cfg, state []byte
	if err := row.Scan(&a.ID, &a.AppID, &a.TaskID, &cfg, &a.Phase, &a.PhaseDetail, &state, &a.CreatedAt, &a.UpdatedAt, &a.FinishedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(cfg, &a.Config)
	_ = json.Unmarshal(state, &a.State)
	return &a, nil
}

func (d *DB) CreateMobileAssessment(ctx context.Context, a *MobileAssessment) error {
	cfg, _ := json.Marshal(a.Config)
	state, _ := json.Marshal(a.State)
	if a.Phase == "" {
		a.Phase = "install"
	}
	var task any
	if a.TaskID > 0 {
		task = a.TaskID
	}
	return d.QueryRowContext(ctx, `INSERT INTO mobile_assessments(app_id,task_id,config,phase,phase_detail,state)
VALUES($1,$2,$3,$4,$5,$6) RETURNING id,created_at,updated_at`, a.AppID, task, cfg, a.Phase, a.PhaseDetail, state).Scan(&a.ID, &a.CreatedAt, &a.UpdatedAt)
}

// SetMobilePhase moves an assessment on. One that has ended stays ended.
func (d *DB) SetMobilePhase(ctx context.Context, id int64, phase, detail string) error {
	_, err := d.ExecContext(ctx, `UPDATE mobile_assessments SET phase=$2, phase_detail=$3, updated_at=now(),
finished_at=CASE WHEN $2 IN ('done','stopped','error') THEN COALESCE(finished_at,now()) ELSE NULL END
WHERE id=$1 AND (phase NOT IN ('done','stopped','error') OR $2 IN ('done','stopped','error'))`, id, phase, detail)
	return err
}

func (d *DB) SaveMobileState(ctx context.Context, id int64, st MobileAssessState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE mobile_assessments SET state=$2, updated_at=now() WHERE id=$1`, id, b)
	return err
}

func (d *DB) mobileAssessment(ctx context.Context, where string, arg any) (*MobileAssessment, error) {
	a, err := scanMobileAssessment(d.QueryRowContext(ctx, `SELECT `+mobileAssessCols+` FROM mobile_assessments WHERE `+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func (d *DB) GetMobileAssessment(ctx context.Context, id int64) (*MobileAssessment, error) {
	return d.mobileAssessment(ctx, `id=$1`, id)
}

// LatestMobileAssessment is the assessment the app's page shows; nil when none ran.
func (d *DB) LatestMobileAssessment(ctx context.Context, appID int64) (*MobileAssessment, error) {
	return d.mobileAssessment(ctx, `app_id=$1 ORDER BY id DESC LIMIT 1`, appID)
}

// MobileAssessmentByTask returns the assessment that created a task, or nil.
func (d *DB) MobileAssessmentByTask(ctx context.Context, taskID int64) (*MobileAssessment, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return d.mobileAssessment(ctx, `task_id=$1 ORDER BY id DESC LIMIT 1`, taskID)
}

// ActiveMobileAssessments lists unfinished assessments, oldest first: the queue
// for the one device, and what a restart has to pick up again.
func (d *DB) ActiveMobileAssessments(ctx context.Context) ([]*MobileAssessment, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+mobileAssessCols+` FROM mobile_assessments WHERE phase NOT IN ('done','stopped','error') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*MobileAssessment
	for rows.Next() {
		a, err := scanMobileAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) MobileChecks(ctx context.Context, assessmentID int64) (map[string]MobileCheck, error) {
	rows, err := d.QueryContext(ctx, `SELECT check_id,status,note,evidence,finding_ids,source,updated_at FROM mobile_checks WHERE assessment_id=$1`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]MobileCheck{}
	for rows.Next() {
		var c MobileCheck
		var ids []byte
		if err := rows.Scan(&c.CheckID, &c.Status, &c.Note, &c.Evidence, &ids, &c.Source, &c.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(ids, &c.FindingIDs)
		out[c.CheckID] = c
	}
	return out, rows.Err()
}

// SaveMobileCheck writes one checklist row. Finding ids are added to those
// already there; everything else is replaced.
func (d *DB) SaveMobileCheck(ctx context.Context, assessmentID int64, c MobileCheck) error {
	if c.FindingIDs == nil {
		c.FindingIDs = []int64{}
	}
	ids, _ := json.Marshal(c.FindingIDs)
	_, err := d.ExecContext(ctx, `INSERT INTO mobile_checks(assessment_id,check_id,status,note,evidence,finding_ids,source)
VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (assessment_id,check_id) DO UPDATE SET status=EXCLUDED.status, note=EXCLUDED.note, evidence=EXCLUDED.evidence, source=EXCLUDED.source,
finding_ids=(SELECT COALESCE(jsonb_agg(DISTINCT v),'[]'::jsonb) FROM jsonb_array_elements(mobile_checks.finding_ids||EXCLUDED.finding_ids) v),
updated_at=now()`, assessmentID, c.CheckID, c.Status, c.Note, c.Evidence, ids, c.Source)
	return err
}

func (d *DB) AddMobileEvent(ctx context.Context, appID, assessmentID int64, e *MobileEvent) error {
	var as any
	if assessmentID > 0 {
		as = assessmentID
	}
	return d.QueryRowContext(ctx, `INSERT INTO mobile_events(app_id,assessment_id,kind,text,screenshot,clip) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,at`,
		appID, as, e.Kind, e.Text, e.Screenshot, e.Clip).Scan(&e.ID, &e.At)
}

// MobileEvents returns events newer than after, oldest first. With after 0 it
// returns the last max ones.
func (d *DB) MobileEvents(ctx context.Context, appID, after int64, max int) ([]MobileEvent, error) {
	if max <= 0 || max > 1000 {
		max = 500
	}
	q := `SELECT id,at,kind,text,screenshot,clip FROM mobile_events WHERE app_id=$1 AND id>$2 ORDER BY id LIMIT $3`
	if after <= 0 {
		q = `SELECT * FROM (SELECT id,at,kind,text,screenshot,clip FROM mobile_events WHERE app_id=$1 AND id>$2 ORDER BY id DESC LIMIT $3) e ORDER BY id`
	}
	rows, err := d.QueryContext(ctx, q, appID, after, max)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MobileEvent{}
	for rows.Next() {
		var e MobileEvent
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Text, &e.Screenshot, &e.Clip); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MobileTaskPeek is the part of a task's row the assessment runner follows.
type MobileTaskPeek struct {
	Exists bool
	Status string
	Paused bool
	Queued bool
}

// PeekTask reads a task's state straight from the database.
func (d *DB) PeekTask(ctx context.Context, id int64) (MobileTaskPeek, error) {
	var p MobileTaskPeek
	err := d.QueryRowContext(ctx, `SELECT status, paused, queued FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&p.Status, &p.Paused, &p.Queued)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	p.Exists = err == nil
	return p, err
}

// TaskFindingRef is one finding of a task with what the mobile report needs.
type TaskFindingRef struct {
	ID       int64
	NodeID   int64
	Severity string
	Name     string
	Class    string
	Status   string
	Summary  string
	Evidence string
	Created  time.Time
}

// TaskFindingRefs lists a task's findings that were not dismissed.
func (d *DB) TaskFindingRefs(ctx context.Context, taskID int64) ([]TaskFindingRef, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT id, COALESCE(node_id,0), COALESCE(severity,''), COALESCE(name,''), COALESCE(vulnclass,''),
COALESCE(status,''), COALESCE(summary,''), COALESCE(evidence,''), created_at FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskFindingRef
	for rows.Next() {
		var f TaskFindingRef
		if err := rows.Scan(&f.ID, &f.NodeID, &f.Severity, &f.Name, &f.Class, &f.Status, &f.Summary, &f.Evidence, &f.Created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// MobileFindingCounts counts the findings of several tasks by severity,
// leaving out the ones marked as false positives.
func (d *DB) MobileFindingCounts(ctx context.Context, taskIDs []int64) (map[int64]map[string]int, error) {
	out := map[int64]map[string]int{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	parts := make([]string, len(taskIDs))
	for i, id := range taskIDs {
		parts[i] = strconv.FormatInt(id, 10)
	}
	rows, err := d.QueryContext(ctx, `SELECT task_id, lower(COALESCE(severity,'')), COUNT(*) FROM findings
WHERE task_id = ANY($1::bigint[]) AND COALESCE(status,'') NOT IN ('false_positive','ignored') GROUP BY 1,2`, "{"+strings.Join(parts, ",")+"}")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sev string
		var n int
		if err := rows.Scan(&id, &sev, &n); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id][sev] += n
	}
	return out, rows.Err()
}
