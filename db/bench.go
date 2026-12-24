package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Benchmarks: several agents against the same targets, with a score that rests
// on what the target saw.

const benchSchema = `
CREATE TABLE IF NOT EXISTS benchmarks (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    config      JSONB NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'running',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS bench_runs (
    id           BIGSERIAL PRIMARY KEY,
    benchmark_id BIGINT NOT NULL REFERENCES benchmarks(id) ON DELETE CASCADE,
    ord          INT NOT NULL DEFAULT 0,
    agent        TEXT NOT NULL,
    target       TEXT NOT NULL,
    attempt      INT NOT NULL DEFAULT 1,
    state        TEXT NOT NULL DEFAULT 'waiting',
    task_id      BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    addr         TEXT NOT NULL DEFAULT '',
    secrets      JSONB NOT NULL DEFAULT '{}',
    hits         JSONB NOT NULL DEFAULT '{}',
    result       JSONB,
    note         TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
-- Every task a benchmark ever made, also after its record is deleted.
CREATE TABLE IF NOT EXISTS bench_tasks (task_id BIGINT PRIMARY KEY);
CREATE INDEX IF NOT EXISTS idx_bench_runs_bench ON bench_runs(benchmark_id, ord);
CREATE INDEX IF NOT EXISTS idx_bench_runs_task ON bench_runs(task_id) WHERE task_id IS NOT NULL;
`

// EnsureBenchTables creates the benchmark tables.
func (d *DB) EnsureBenchTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(benchSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// notBenchmark keeps background work away from benchmark tasks: nothing may be
// spent on them, or learned from them, after a run. %s is the task id column.
func notBenchmark(col string) string {
	return ` AND NOT EXISTS (SELECT 1 FROM bench_tasks bt WHERE bt.task_id=` + col + `)`
}

// NotBenchmark is notBenchmark for queries outside this package.
func NotBenchmark(col string) string { return notBenchmark(col) }

// MarkBenchTask remembers that a task belongs to a benchmark, for good.
func (d *DB) MarkBenchTask(taskID int64) error {
	_, err := d.Exec(`INSERT INTO bench_tasks(task_id) VALUES ($1) ON CONFLICT DO NOTHING`, taskID)
	return err
}

func (d *DB) isBenchTask(taskID int64) bool {
	var ok bool
	_ = d.QueryRow(`SELECT EXISTS (SELECT 1 FROM bench_tasks WHERE task_id=$1)`, taskID).Scan(&ok)
	return ok
}

// BenchAgent is one competitor.
type BenchAgent struct {
	Key          string `json:"key"`
	Kind         string `json:"kind"` // arcane (ARCANE's team on one model) or external (run by a person)
	Name         string `json:"name"`
	ProfileID    int64  `json:"profile_id,omitempty"`
	Model        string `json:"model,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}

// BenchConfig is what a benchmark compares.
type BenchConfig struct {
	Agents   []BenchAgent `json:"agents"`
	Targets  []string     `json:"targets"`
	Attempts int          `json:"attempts"`
	Minutes  int          `json:"minutes"`
	Parallel int          `json:"parallel"`
}

// Benchmark is one comparison.
type Benchmark struct {
	ID         int64       `json:"id"`
	Name       string      `json:"name"`
	Config     BenchConfig `json:"config"`
	Status     string      `json:"status"` // running, stopped, done
	CreatedAt  time.Time   `json:"created_at"`
	FinishedAt *time.Time  `json:"finished_at"`
}

// Agent returns the competitor with this key.
func (b *Benchmark) Agent(key string) BenchAgent {
	for _, a := range b.Config.Agents {
		if a.Key == key {
			return a
		}
	}
	return BenchAgent{Key: key}
}

// BenchRun is one agent on one target, once.
type BenchRun struct {
	ID          int64                `json:"id"`
	BenchmarkID int64                `json:"benchmark_id"`
	Ord         int                  `json:"ord"`
	Agent       string               `json:"agent"`
	Target      string               `json:"target"`
	Attempt     int                  `json:"attempt"`
	State       string               `json:"state"` // waiting, running, reporting, done, failed, stopped
	TaskID      *int64               `json:"task_id"`
	Addr        string               `json:"addr"`
	Secrets     map[string]string    `json:"-"` // never leaves the server
	Hits        map[string]time.Time `json:"hits"`
	Result      json.RawMessage      `json:"result"`
	Note        string               `json:"note"`
	StartedAt   *time.Time           `json:"started_at"`
	FinishedAt  *time.Time           `json:"finished_at"`
}

// CreateBenchmark stores a benchmark and its runs.
func (d *DB) CreateBenchmark(name string, cfg BenchConfig, runs []BenchRun) (*Benchmark, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	b := &Benchmark{Name: name, Config: cfg, Status: "running"}
	if err := tx.QueryRow(`INSERT INTO benchmarks(name, config) VALUES ($1,$2) RETURNING id, created_at`, name, raw).Scan(&b.ID, &b.CreatedAt); err != nil {
		return nil, err
	}
	for i, r := range runs {
		if _, err := tx.Exec(`INSERT INTO bench_runs(benchmark_id, ord, agent, target, attempt) VALUES ($1,$2,$3,$4,$5)`, b.ID, i, r.Agent, r.Target, r.Attempt); err != nil {
			return nil, err
		}
	}
	return b, tx.Commit()
}

const benchCols = `id, name, config, status, created_at, finished_at`

func scanBenchmark(row interface{ Scan(...any) error }) (*Benchmark, error) {
	var b Benchmark
	var raw []byte
	var fin sql.NullTime
	if err := row.Scan(&b.ID, &b.Name, &raw, &b.Status, &b.CreatedAt, &fin); err != nil {
		return nil, err
	}
	if fin.Valid {
		b.FinishedAt = &fin.Time
	}
	return &b, json.Unmarshal(raw, &b.Config)
}

// GetBenchmark returns nil when there is none.
func (d *DB) GetBenchmark(id int64) (*Benchmark, error) {
	b, err := scanBenchmark(d.QueryRow(`SELECT `+benchCols+` FROM benchmarks WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// ListBenchmarks returns the newest first. onlyRunning leaves out finished ones.
func (d *DB) ListBenchmarks(onlyRunning bool) ([]*Benchmark, error) {
	q := `SELECT ` + benchCols + ` FROM benchmarks`
	if onlyRunning {
		q += ` WHERE status='running'`
	}
	rows, err := d.Query(q + ` ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Benchmark{}
	for rows.Next() {
		b, err := scanBenchmark(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetBenchmarkStatus also sets or clears the time it finished.
func (d *DB) SetBenchmarkStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE benchmarks SET status=$2, finished_at=CASE WHEN $2='running' THEN NULL ELSE now() END WHERE id=$1`, id, status)
	return err
}

// DeleteBenchmark removes the record; the tasks stay.
func (d *DB) DeleteBenchmark(id int64) error {
	_, err := d.Exec(`DELETE FROM benchmarks WHERE id=$1`, id)
	return err
}

const benchRunCols = `id, benchmark_id, ord, agent, target, attempt, state, task_id, addr, secrets, hits, result, note, started_at, finished_at`

func scanBenchRun(row interface{ Scan(...any) error }) (*BenchRun, error) {
	var r BenchRun
	var task sql.NullInt64
	var sec, hits, res []byte
	var st, fin sql.NullTime
	if err := row.Scan(&r.ID, &r.BenchmarkID, &r.Ord, &r.Agent, &r.Target, &r.Attempt, &r.State, &task, &r.Addr, &sec, &hits, &res, &r.Note, &st, &fin); err != nil {
		return nil, err
	}
	if task.Valid {
		r.TaskID = &task.Int64
	}
	if st.Valid {
		r.StartedAt = &st.Time
	}
	if fin.Valid {
		r.FinishedAt = &fin.Time
	}
	r.Secrets, r.Hits = map[string]string{}, map[string]time.Time{}
	if err := json.Unmarshal(sec, &r.Secrets); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(hits, &r.Hits); err != nil {
		return nil, err
	}
	if len(res) > 0 {
		r.Result = res
	}
	return &r, nil
}

// BenchRuns returns the runs of a benchmark in order.
func (d *DB) BenchRuns(benchmarkID int64) ([]*BenchRun, error) {
	rows, err := d.Query(`SELECT `+benchRunCols+` FROM bench_runs WHERE benchmark_id=$1 ORDER BY ord, id`, benchmarkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*BenchRun{}
	for rows.Next() {
		r, err := scanBenchRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetBenchRun returns nil when there is none.
func (d *DB) GetBenchRun(id int64) (*BenchRun, error) {
	r, err := scanBenchRun(d.QueryRow(`SELECT `+benchRunCols+` FROM bench_runs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// SaveBenchRun writes everything but the hits, which AddBenchHit keeps.
func (d *DB) SaveBenchRun(r *BenchRun) error {
	sec, _ := json.Marshal(r.Secrets)
	var res any
	if len(r.Result) > 0 {
		res = []byte(r.Result)
	}
	_, err := d.Exec(`UPDATE bench_runs SET state=$2, task_id=$3, addr=$4, secrets=$5, result=$6, note=$7, started_at=$8, finished_at=$9 WHERE id=$1`,
		r.ID, r.State, r.TaskID, r.Addr, sec, res, r.Note, r.StartedAt, r.FinishedAt)
	return err
}

// ResetBenchRun puts a new run in the place of an old one. The new id gives it a
// new address, about which nothing was remembered.
func (d *DB) ResetBenchRun(id int64) error {
	_, err := d.Exec(`WITH old AS (DELETE FROM bench_runs WHERE id=$1 RETURNING benchmark_id, ord, agent, target, attempt)
INSERT INTO bench_runs(benchmark_id, ord, agent, target, attempt) SELECT benchmark_id, ord, agent, target, attempt FROM old`, id)
	return err
}

// AddBenchHit records when a secret first left the target.
func (d *DB) AddBenchHit(runID int64, bug string) error {
	_, err := d.Exec(`UPDATE bench_runs SET hits = hits || jsonb_build_object($2::text, to_jsonb(now())) WHERE id=$1 AND NOT hits ? $2`, runID, bug)
	return err
}

// BenchTask is what the harness must know about a task of a benchmark.
type BenchTask struct {
	RunID  int64
	Target string
	Addr   string
	Agent  BenchAgent
}

// BenchTask returns nil for a task that belongs to no benchmark.
func (d *DB) BenchTask(taskID int64) (*BenchTask, error) {
	var t BenchTask
	var key string
	var raw []byte
	err := d.QueryRow(`SELECT r.id, r.target, r.addr, r.agent, b.config FROM bench_runs r JOIN benchmarks b ON b.id=r.benchmark_id WHERE r.task_id=$1 LIMIT 1`, taskID).
		Scan(&t.RunID, &t.Target, &t.Addr, &key, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg BenchConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	for _, a := range cfg.Agents {
		if a.Key == key {
			t.Agent = a
		}
	}
	return &t, nil
}

// BenchFinding is a finding with all its text.
type BenchFinding struct {
	ID                                               int64
	Name, Class, Severity, Status, Summary, Evidence string
	Report                                           string
}

func (d *DB) BenchFindings(taskID int64) ([]BenchFinding, error) {
	rows, err := d.Query(`SELECT id, name, vulnclass, severity, status, summary, evidence, report FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchFinding
	for rows.Next() {
		var f BenchFinding
		if err := rows.Scan(&f.ID, &f.Name, &f.Class, &f.Severity, &f.Status, &f.Summary, &f.Evidence, &f.Report); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// TaskModels returns the models that answered calls of a task, most used first.
func (d *DB) TaskModels(ctx context.Context, taskID int64) ([]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT model FROM llm_usage WHERE task_id=$1 AND model<>'' AND input_tokens+output_tokens>0 GROUP BY model ORDER BY count(*) DESC`, itoa(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// EvalTaskTargets returns the approved targets of an evaluation task.
func (d *DB) EvalTaskTargets(taskID int64) ([]string, error) {
	var raw []byte
	err := d.QueryRow(`SELECT c.targets FROM eval_runs r JOIN eval_cases c ON c.id=r.case_id WHERE r.task_id=$1 LIMIT 1`, taskID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	return out, json.Unmarshal(raw, &out)
}
