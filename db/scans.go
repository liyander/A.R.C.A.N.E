package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// Scans of the AI app, API and cloud modules. Keys and tokens are never stored:
// the configuration here is the one without them.

const scanSchema = `
CREATE TABLE IF NOT EXISTS module_scans (
    id          BIGSERIAL PRIMARY KEY,
    kind        TEXT NOT NULL,
    name        TEXT NOT NULL,
    config      JSONB NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'running',
    done        INT NOT NULL DEFAULT 0,
    total       INT NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT '',
    data        JSONB,
    review      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_module_scans_kind ON module_scans(kind, id DESC);
CREATE TABLE IF NOT EXISTS module_scan_results (
    id         BIGSERIAL PRIMARY KEY,
    scan_id    BIGINT NOT NULL REFERENCES module_scans(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    title      TEXT NOT NULL,
    severity   TEXT NOT NULL,
    status     TEXT NOT NULL,
    category   TEXT NOT NULL DEFAULT '',
    target     TEXT NOT NULL DEFAULT '',
    summary    TEXT NOT NULL DEFAULT '',
    fix        TEXT NOT NULL DEFAULT '',
    evidence   JSONB NOT NULL DEFAULT '[]',
    finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_module_scan_results ON module_scan_results(scan_id, id);
`

// EnsureScanTables creates the tables of the scanning modules.
func (d *DB) EnsureScanTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(scanSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// Scan is one run of a module.
type Scan struct {
	ID         int64           `json:"id"`
	Kind       string          `json:"kind"` // ai, api, cloud
	Name       string          `json:"name"`
	Config     json.RawMessage `json:"config"`
	Status     string          `json:"status"` // running, done, stopped, failed
	Done       int             `json:"done"`
	Total      int             `json:"total"`
	Note       string          `json:"note"`
	Data       json.RawMessage `json:"data,omitempty"` // what a module found out besides its checks
	Review     string          `json:"review"`         // a model's summary, when asked for
	CreatedAt  time.Time       `json:"created_at"`
	FinishedAt *time.Time      `json:"finished_at"`
	Counts     map[string]int  `json:"counts"` // fail, lead, pass, skipped, and fail:<severity>
}

// ScanResult is a stored result.
type ScanResult struct {
	ID int64 `json:"id"`
	scan.Result
	FindingID *int64 `json:"finding_id"`
}

func (d *DB) CreateScan(kind, name string, config []byte) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO module_scans(kind, name, config) VALUES ($1,$2,$3) RETURNING id`, kind, name, config).Scan(&id)
	return id, err
}

const scanCols = `s.id, s.kind, s.name, s.config, s.status, s.done, s.total, s.note, s.data, s.review, s.created_at, s.finished_at,
 COALESCE((SELECT jsonb_object_agg(k, n) FROM (
   SELECT status AS k, count(*) AS n FROM module_scan_results WHERE scan_id=s.id GROUP BY status
   UNION ALL SELECT 'fail:' || severity, count(*) FROM module_scan_results WHERE scan_id=s.id AND status='fail' GROUP BY severity) c), '{}')`

func scanScan(row interface{ Scan(...any) error }) (*Scan, error) {
	var s Scan
	var cfg, data, counts []byte
	var fin sql.NullTime
	if err := row.Scan(&s.ID, &s.Kind, &s.Name, &cfg, &s.Status, &s.Done, &s.Total, &s.Note, &data, &s.Review, &s.CreatedAt, &fin, &counts); err != nil {
		return nil, err
	}
	s.Config, s.Data = cfg, data
	if fin.Valid {
		s.FinishedAt = &fin.Time
	}
	return &s, json.Unmarshal(counts, &s.Counts)
}

// ListScans returns the scans of a module, newest first, without their data.
func (d *DB) ListScans(kind string) ([]*Scan, error) {
	rows, err := d.Query(`SELECT `+scanCols+` FROM module_scans s WHERE s.kind=$1 ORDER BY s.id DESC LIMIT 200`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Scan{}
	for rows.Next() {
		s, err := scanScan(rows)
		if err != nil {
			return nil, err
		}
		s.Data, s.Review = nil, ""
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetScan returns nil when there is none.
func (d *DB) GetScan(id int64) (*Scan, error) {
	s, err := scanScan(d.QueryRow(`SELECT `+scanCols+` FROM module_scans s WHERE s.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

func (d *DB) SetScanProgress(id int64, done, total int, note string) error {
	_, err := d.Exec(`UPDATE module_scans SET done=$2, total=$3, note=$4 WHERE id=$1 AND status='running'`, id, done, total, note)
	return err
}

func (d *DB) SetScanData(id int64, data []byte) error {
	_, err := d.Exec(`UPDATE module_scans SET data=$2 WHERE id=$1`, id, data)
	return err
}

func (d *DB) SetScanReview(id int64, text string) error {
	_, err := d.Exec(`UPDATE module_scans SET review=$2 WHERE id=$1`, id, text)
	return err
}

// FinishScan ends a running scan.
func (d *DB) FinishScan(id int64, status, note string) error {
	_, err := d.Exec(`UPDATE module_scans SET status=$2, note=$3, finished_at=now(), done=CASE WHEN $2='done' THEN total ELSE done END WHERE id=$1 AND status='running'`, id, status, note)
	return err
}

// InterruptScans marks the scans an earlier run of ARCANE left behind. They
// cannot go on, because their keys were only in memory.
func (d *DB) InterruptScans() error {
	_, err := d.Exec(`UPDATE module_scans SET status='stopped', note='ARCANE was restarted. The results so far are kept.', finished_at=now() WHERE status='running'`)
	return err
}

// DeleteScan removes a scan and its results. Findings made from it stay.
func (d *DB) DeleteScan(id int64) error {
	_, err := d.Exec(`DELETE FROM module_scans WHERE id=$1`, id)
	return err
}

func (d *DB) AddScanResult(scanID int64, r scan.Result) error {
	ev, _ := json.Marshal(r.Evidence)
	_, err := d.Exec(`INSERT INTO module_scan_results(scan_id, key, title, severity, status, category, target, summary, fix, evidence) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		scanID, r.Key, r.Title, r.Severity, r.Status, r.Category, r.Target, r.Summary, r.Fix, ev)
	return err
}

// ScanResults returns the problems first, the severe ones on top.
func (d *DB) ScanResults(scanID int64) ([]ScanResult, error) {
	rows, err := d.Query(`SELECT id, key, title, severity, status, category, target, summary, fix, evidence, finding_id FROM module_scan_results WHERE scan_id=$1
ORDER BY array_position(ARRAY['fail','lead','skipped','pass'], status), array_position(ARRAY['critical','high','medium','low','info'], severity), id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanResult{}
	for rows.Next() {
		var r ScanResult
		var ev []byte
		var f sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Key, &r.Title, &r.Severity, &r.Status, &r.Category, &r.Target, &r.Summary, &r.Fix, &ev, &f); err != nil {
			return nil, err
		}
		if f.Valid {
			r.FindingID = &f.Int64
		}
		if err := json.Unmarshal(ev, &r.Evidence); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) SetScanResultFinding(resultID, findingID int64) error {
	_, err := d.Exec(`UPDATE module_scan_results SET finding_id=$2 WHERE id=$1`, resultID, findingID)
	return err
}
