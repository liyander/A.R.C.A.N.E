package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Extra feature tables: reverse-engineering annotations, the persisted chat
// queue, shared target memory, recorded login macros and CI tokens.

const extrasSchema = `
CREATE TABLE IF NOT EXISTS re_annotations (
    id         BIGSERIAL PRIMARY KEY,
    sha256     TEXT NOT NULL,
    addr       BIGINT NOT NULL,
    kind       TEXT NOT NULL,
    text       TEXT NOT NULL,
    author     TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sha256, addr, kind)
);

CREATE TABLE IF NOT EXISTS conversation_queue (
    id              BIGINT NOT NULL,
    conversation_id BIGINT NOT NULL,
    text            TEXT NOT NULL,
    agent           TEXT NOT NULL,
    attachments     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (conversation_id, id)
);

CREATE TABLE IF NOT EXISTS target_memory (
    id         BIGSERIAL PRIMARY KEY,
    scope      TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'note',
    note       TEXT NOT NULL,
    task_id    BIGINT,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_target_memory_scope ON target_memory(scope);

CREATE TABLE IF NOT EXISTS login_macros (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    scope       TEXT NOT NULL DEFAULT '',
    steps       JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes       TEXT NOT NULL DEFAULT '',
    last_run_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ci_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);
`

// EnsureExtraTables creates the tables used by the features in this file.
func (d *DB) EnsureExtraTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(extrasSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// ── reverse-engineering annotations ──────────────────────────────────────────

// REAnnotation is a note on one address of a file (identified by its SHA-256):
// a rename of the function there, a comment on the instruction, or a bookmark.
type REAnnotation struct {
	ID        int64     `json:"id"`
	Addr      uint64    `json:"addr"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Author    string    `json:"author"`
	UpdatedAt time.Time `json:"updated_at"`
}

// REAnnotationKinds are the accepted annotation kinds.
var REAnnotationKinds = map[string]bool{"rename": true, "comment": true, "bookmark": true}

// ListREAnnotations returns a file's annotations ordered by address.
func (d *DB) ListREAnnotations(sha string) ([]REAnnotation, error) {
	rows, err := d.Query(`SELECT id, addr, kind, text, author, updated_at FROM re_annotations WHERE sha256=$1 ORDER BY addr, kind`, sha)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []REAnnotation{}
	for rows.Next() {
		var a REAnnotation
		var addr int64
		if err := rows.Scan(&a.ID, &addr, &a.Kind, &a.Text, &a.Author, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.Addr = uint64(addr)
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetREAnnotation creates or replaces an annotation; empty text deletes it.
func (d *DB) SetREAnnotation(sha string, addr uint64, kind, text, author string) error {
	if !REAnnotationKinds[kind] {
		return errors.New("kind must be rename, comment or bookmark")
	}
	text = strings.TrimSpace(text)
	if text == "" {
		_, err := d.Exec(`DELETE FROM re_annotations WHERE sha256=$1 AND addr=$2 AND kind=$3`, sha, int64(addr), kind)
		return err
	}
	_, err := d.Exec(`INSERT INTO re_annotations(sha256, addr, kind, text, author) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (sha256, addr, kind) DO UPDATE SET text=EXCLUDED.text, author=EXCLUDED.author, updated_at=now()`,
		sha, int64(addr), kind, text, author)
	return err
}

// ── persisted chat queue ─────────────────────────────────────────────────────

// QueuedConvMessage is one message waiting behind a running conversation turn.
type QueuedConvMessage struct {
	ID             int64
	ConversationID int64
	Text           string
	Agent          string
	Attachments    json.RawMessage
	CreatedAt      time.Time
}

// ReplaceConversationQueue stores a conversation's whole queue (empty clears it).
func (d *DB) ReplaceConversationQueue(convID int64, items []QueuedConvMessage) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM conversation_queue WHERE conversation_id=$1`, convID); err != nil {
		return err
	}
	for _, it := range items {
		atts := it.Attachments
		if len(atts) == 0 {
			atts = json.RawMessage("[]")
		}
		if _, err := tx.Exec(`INSERT INTO conversation_queue(id, conversation_id, text, agent, attachments, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
			it.ID, convID, it.Text, it.Agent, []byte(atts), it.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListConversationQueues returns every persisted queued message, oldest first.
func (d *DB) ListConversationQueues() ([]QueuedConvMessage, error) {
	rows, err := d.Query(`SELECT id, conversation_id, text, agent, attachments, created_at FROM conversation_queue ORDER BY conversation_id, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueuedConvMessage
	for rows.Next() {
		var q QueuedConvMessage
		var atts []byte
		if err := rows.Scan(&q.ID, &q.ConversationID, &q.Text, &q.Agent, &atts, &q.CreatedAt); err != nil {
			return nil, err
		}
		q.Attachments = atts
		out = append(out, q)
	}
	return out, rows.Err()
}

// ── shared target memory ─────────────────────────────────────────────────────

// TargetMemory is a durable note about a target (host, domain or app), shared
// by every task that later works on the same scope.
type TargetMemory struct {
	ID        int64     `json:"id"`
	Scope     string    `json:"scope"`
	Kind      string    `json:"kind"`
	Note      string    `json:"note"`
	TaskID    *int64    `json:"task_id,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// TargetMemoryKinds are the accepted memory kinds.
var TargetMemoryKinds = map[string]bool{"note": true, "credential": true, "waf": true, "tech": true, "dead_end": true, "finding": true, "auth": true}

// NormalizeScope lowercases a scope and strips scheme, path, port and "*.".
func NormalizeScope(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.Contains(s[i:], "]") && strings.Count(s, ":") == 1 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	return strings.Trim(s, ".")
}

// AddTargetMemory stores a note.
func (d *DB) AddTargetMemory(scope, kind, note string, taskID int64, by string) (TargetMemory, error) {
	m := TargetMemory{Scope: NormalizeScope(scope), Kind: kind, Note: strings.TrimSpace(note), CreatedBy: by}
	if m.Scope == "" || m.Note == "" {
		return m, errors.New("scope and note are required")
	}
	if m.Kind == "" {
		m.Kind = "note"
	}
	if !TargetMemoryKinds[m.Kind] {
		return m, errors.New("unknown kind")
	}
	var tid any
	if taskID > 0 {
		tid = taskID
		m.TaskID = &taskID
	}
	err := d.QueryRow(`INSERT INTO target_memory(scope, kind, note, task_id, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id, created_at`,
		m.Scope, m.Kind, m.Note, tid, by).Scan(&m.ID, &m.CreatedAt)
	return m, err
}

// RecallTargetMemory returns notes that apply to any of the given hosts: a note
// on example.com applies to api.example.com too. An empty list returns all.
func (d *DB) RecallTargetMemory(hosts []string, limit int) ([]TargetMemory, error) {
	if limit <= 0 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if len(hosts) == 0 {
		rows, err = d.Query(`SELECT id, scope, kind, note, task_id, created_by, created_at FROM target_memory ORDER BY id DESC LIMIT $1`, limit)
	} else {
		var conds []string
		var args []any
		for _, h := range hosts {
			h = NormalizeScope(h)
			if h == "" {
				continue
			}
			args = append(args, h)
			n := len(args)
			conds = append(conds, "scope = $"+strconv.Itoa(n)+" OR $"+strconv.Itoa(n)+" LIKE '%.' || scope OR scope LIKE '%.' || $"+strconv.Itoa(n))
		}
		if len(conds) == 0 {
			return []TargetMemory{}, nil
		}
		args = append(args, limit)
		rows, err = d.Query(`SELECT id, scope, kind, note, task_id, created_by, created_at FROM target_memory WHERE `+strings.Join(conds, " OR ")+
			` ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetMemory{}
	for rows.Next() {
		var m TargetMemory
		var tid sql.NullInt64
		if err := rows.Scan(&m.ID, &m.Scope, &m.Kind, &m.Note, &tid, &m.CreatedBy, &m.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.Int64
			m.TaskID = &v
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteTargetMemory removes a note.
func (d *DB) DeleteTargetMemory(id int64) error {
	_, err := d.Exec(`DELETE FROM target_memory WHERE id=$1`, id)
	return err
}

// ── login macros ─────────────────────────────────────────────────────────────

// LoginMacro is a recorded login flow that can be replayed to get a fresh session.
type LoginMacro struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Scope      string          `json:"scope"`
	Steps      json.RawMessage `json:"steps"`
	Notes      string          `json:"notes"`
	LastRunAt  *time.Time      `json:"last_run_at,omitempty"`
	LastStatus string          `json:"last_status"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

const macroCols = `id, name, scope, steps, notes, last_run_at, last_status, created_at, updated_at`

func scanMacro(sc interface{ Scan(...any) error }) (LoginMacro, error) {
	var m LoginMacro
	var steps []byte
	var last sql.NullTime
	err := sc.Scan(&m.ID, &m.Name, &m.Scope, &steps, &m.Notes, &last, &m.LastStatus, &m.CreatedAt, &m.UpdatedAt)
	m.Steps = steps
	if last.Valid {
		t := last.Time
		m.LastRunAt = &t
	}
	return m, err
}

// ListLoginMacros returns every macro by name.
func (d *DB) ListLoginMacros() ([]LoginMacro, error) {
	rows, err := d.Query(`SELECT ` + macroCols + ` FROM login_macros ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LoginMacro{}
	for rows.Next() {
		m, err := scanMacro(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetLoginMacro finds a macro by id or, when id is 0, by name.
func (d *DB) GetLoginMacro(id int64, name string) (*LoginMacro, error) {
	var row *sql.Row
	if id > 0 {
		row = d.QueryRow(`SELECT `+macroCols+` FROM login_macros WHERE id=$1`, id)
	} else {
		row = d.QueryRow(`SELECT `+macroCols+` FROM login_macros WHERE lower(name)=lower($1)`, name)
	}
	m, err := scanMacro(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveLoginMacro creates (id 0) or updates a macro.
func (d *DB) SaveLoginMacro(m LoginMacro) (LoginMacro, error) {
	if len(m.Steps) == 0 {
		m.Steps = json.RawMessage("[]")
	}
	var row *sql.Row
	if m.ID == 0 {
		row = d.QueryRow(`INSERT INTO login_macros(name, scope, steps, notes) VALUES ($1,$2,$3,$4) RETURNING `+macroCols, m.Name, m.Scope, []byte(m.Steps), m.Notes)
	} else {
		row = d.QueryRow(`UPDATE login_macros SET name=$2, scope=$3, steps=$4, notes=$5, updated_at=now() WHERE id=$1 RETURNING `+macroCols, m.ID, m.Name, m.Scope, []byte(m.Steps), m.Notes)
	}
	return scanMacro(row)
}

// SetLoginMacroStatus records the outcome of a replay.
func (d *DB) SetLoginMacroStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE login_macros SET last_run_at=now(), last_status=$2 WHERE id=$1`, id, status)
	return err
}

// DeleteLoginMacro removes a macro.
func (d *DB) DeleteLoginMacro(id int64) error {
	_, err := d.Exec(`DELETE FROM login_macros WHERE id=$1`, id)
	return err
}

// ── CI tokens ────────────────────────────────────────────────────────────────

// CIToken is an API token for CI pipelines. Only its hash is stored.
type CIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// HashCIToken is the stored form of a token.
func HashCIToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// CreateCIToken stores a new token's hash.
func (d *DB) CreateCIToken(name, tok string) (CIToken, error) {
	t := CIToken{Name: name, Prefix: tok[:min(len(tok), 10)]}
	err := d.QueryRow(`INSERT INTO ci_tokens(name, token_hash, prefix) VALUES ($1,$2,$3) RETURNING id, created_at`, name, HashCIToken(tok), t.Prefix).Scan(&t.ID, &t.CreatedAt)
	return t, err
}

// ListCITokens returns every token (without secrets).
func (d *DB) ListCITokens() ([]CIToken, error) {
	rows, err := d.Query(`SELECT id, name, prefix, created_at, last_used_at FROM ci_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CIToken{}
	for rows.Next() {
		var t CIToken
		var last sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.CreatedAt, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			v := last.Time
			t.LastUsedAt = &v
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CheckCIToken reports whether tok is a valid token, and marks it used.
func (d *DB) CheckCIToken(tok string) bool {
	if len(tok) < 20 {
		return false
	}
	res, err := d.Exec(`UPDATE ci_tokens SET last_used_at=now() WHERE token_hash=$1`, HashCIToken(tok))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// DeleteCIToken revokes a token.
func (d *DB) DeleteCIToken(id int64) error {
	_, err := d.Exec(`DELETE FROM ci_tokens WHERE id=$1`, id)
	return err
}

// TargetMemories returns the shared memory that applies to this exploration's
// task: notes whose scope equals, or is a parent domain of, one of its assets.
func (s *ExplorationStore) TargetMemories(limit int) ([]TargetMemory, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT tm.id, tm.scope, tm.kind, tm.note, tm.task_id, tm.created_by, tm.created_at
FROM target_memory tm
WHERE EXISTS (
  SELECT 1 FROM tasks t JOIN assets a ON t.id = ANY(a.task_ids)
  WHERE t.exploration_id = $1
    AND (lower(COALESCE(a.domain,'')) = tm.scope OR lower(COALESCE(a.domain,'')) LIKE '%.' || tm.scope OR COALESCE(a.ip,'') = tm.scope))
ORDER BY tm.id DESC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetMemory
	for rows.Next() {
		var m TargetMemory
		var tid sql.NullInt64
		if err := rows.Scan(&m.ID, &m.Scope, &m.Kind, &m.Note, &tid, &m.CreatedBy, &m.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.Int64
			m.TaskID = &v
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
