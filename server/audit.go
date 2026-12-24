package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/report"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Audit log: who changed what. Every mutating API request is recorded by the
// middleware, and agent tools that operate the platform add their own entries.
// Evidence bundles pack a task's findings, traffic, activity and audit trail
// into a zip with a SHA-256 manifest signed by a per-install key.

// auditSkip lists paths whose requests are not recorded: sign-in (has its own
// audit table) and high-volume, low-value calls.
var auditSkip = []string{"/api/auth/", "/api/intercept/history", "/api/side-questions"}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// auditMiddleware records mutating requests after they finish. Only the method
// and path are stored, never the body or query (they can hold secrets).
func (s *Server) auditMiddleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			h.ServeHTTP(w, r)
			return
		}
		// Live-view input (every click and keystroke) is logged as tab events
		// instead; an audit row per keystroke would slow the browser down.
		if strings.HasPrefix(r.URL.Path, "/api/browser/tabs/") && strings.HasSuffix(r.URL.Path, "/input") {
			h.ServeHTTP(w, r)
			return
		}
		for _, p := range auditSkip {
			if strings.HasPrefix(r.URL.Path, p) {
				h.ServeHTTP(w, r)
				return
			}
		}
		rec := &statusRecorder{ResponseWriter: w}
		h.ServeHTTP(rec, r)
		if s.m == nil || s.m.pg == nil {
			return
		}
		actor, kind := "operator", "api"
		if strings.HasPrefix(r.URL.Path, "/api/ci/") {
			actor, kind = "ci token", "ci"
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		s.m.pg.AddAudit(db.AuditEntry{Actor: actor, Kind: kind, Action: r.Method + " " + r.URL.Path,
			Target: auditTarget(r.URL.Path), Status: status, IP: authClientIP(r)})
	})
}

var taskPathRe = regexp.MustCompile(`^/api/tasks/(\d+)`)

// auditTarget names the object a request touched, when the path shows it.
func auditTarget(path string) string {
	if m := taskPathRe.FindStringSubmatch(path); m != nil {
		return "task " + m[1]
	}
	return ""
}

// auditAgent records a platform change made by an agent tool.
func (s *Server) auditAgent(ctx context.Context, action, target, detail string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.m.pg.AddAudit(db.AuditEntry{Actor: aiActor(ctx), Kind: "agent", Action: action, Target: target, Status: 200, Detail: detail})
}

func (s *Server) auditAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := pg.ListAudit(q.Get("kind"), q.Get("q"), before, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": items})
}

func (s *Server) toolListAudit() actool.CoreTool {
	return roTool("list_audit_log",
		"Read the audit log: who changed what (operator API calls, agent platform changes, CI calls), newest first.",
		objSchema(map[string]any{
			"kind":  map[string]any{"type": "string", "enum": []string{"", "api", "agent", "ci", "system"}},
			"query": strParam("Text to look for in actor, action, target or detail"),
			"limit": intParam("Default 50"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind, Query string
				Limit       int
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 50
			}
			items, err := s.m.pg.ListAudit(a.Kind, a.Query, 0, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"entries": items})
		})
}

// ── evidence bundles ─────────────────────────────────────────────────────────

const evidenceDir = "evidence"

// evidenceKey returns the per-install signing key, creating it once.
func (s *Server) evidenceKey() ([]byte, error) {
	const k = "evidence_signing_key"
	if v, ok, _ := s.m.pg.GetSetting(k); ok && len(v) == 64 {
		return hex.DecodeString(v)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	// Insert-if-absent so two instances never end up with different keys.
	if _, err := s.m.pg.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT (key) DO NOTHING`, k, hex.EncodeToString(b)); err != nil {
		return nil, err
	}
	v, _, err := s.m.pg.GetSetting(k)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(v)
}

type bundleFile struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

type bundleManifest struct {
	Format      string       `json:"format"`
	TaskID      int64        `json:"task_id"`
	TaskName    string       `json:"task_name"`
	GeneratedAt time.Time    `json:"generated_at"`
	GeneratedBy string       `json:"generated_by"`
	Files       []bundleFile `json:"files"`
}

type signedManifest struct {
	bundleManifest
	Signature string `json:"signature"` // HMAC-SHA256 over the manifest without this field
}

func signManifest(key []byte, m bundleManifest) (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// BundleInfo describes a saved bundle.
type BundleInfo struct {
	Name      string    `json:"name"`
	TaskID    int64     `json:"task_id"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	CreatedAt time.Time `json:"created_at"`
}

// buildEvidenceBundle writes a signed zip for a task under the data folder.
func (s *Server) buildEvidenceBundle(ctx context.Context, taskID int64, by string) (*BundleInfo, error) {
	pg := s.m.pg
	t, err := pg.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errors.New("task not found")
	}
	key, err := s.evidenceKey()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	files := map[string][]byte{}
	addJSON := func(name string, v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		files[name] = b
	}
	fs, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, nil)
	if err != nil {
		return nil, err
	}
	assets := s.resolveFindingAssets(fs)
	dtos := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		dtos = append(dtos, findingFromDB(f, assets))
	}
	addJSON("findings.json", dtos)
	files["findings.md"] = []byte(report.FindingsMarkdown(fs, now))
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	if v, err := pg.LatestJobs("verify", ids); err == nil {
		addJSON("verifications.json", v)
	}
	if cov, err := pg.ListCoverage(taskID); err == nil {
		addJSON("coverage.json", cov)
	}
	if au, err := pg.AuditForTask(taskID); err == nil {
		addJSON("audit.json", au)
	}
	addJSON("task.json", t)
	act, err := taskActivityJSONL(ctx, pg, t.ExplorationID)
	if err != nil {
		return nil, err
	}
	files["activity.jsonl"] = act

	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	m := bundleManifest{Format: "arcane-evidence/1", TaskID: taskID, TaskName: t.Name, GeneratedAt: now, GeneratedBy: by}
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		m.Files = append(m.Files, bundleFile{Name: n, Size: len(files[n]), SHA256: hex.EncodeToString(sum[:])})
	}
	sig, err := signManifest(key, m)
	if err != nil {
		return nil, err
	}
	manifest, _ := json.MarshalIndent(signedManifest{m, sig}, "", "  ")

	dir := filepath.Join(s.m.dir, evidenceDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("task-%d-%s.zip", taskID, now.Format("20060102-150405"))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(n string, b []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		return err
	}
	if err := write("manifest.json", manifest); err != nil {
		return nil, err
	}
	for _, n := range names {
		if err := write(n, files[n]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(buf.Bytes())
	pg.AddAudit(db.AuditEntry{Actor: by, Kind: "system", Action: "evidence bundle", Target: "task " + strconv.FormatInt(taskID, 10), Status: 200, Detail: name})
	return &BundleInfo{Name: name, TaskID: taskID, Size: int64(buf.Len()), SHA256: hex.EncodeToString(sum[:]), CreatedAt: now}, nil
}

func taskActivityJSONL(ctx context.Context, pg *db.DB, explorationID int64) ([]byte, error) {
	rows, err := pg.QueryContext(ctx, `SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error,
COALESCE(summary,''), left(COALESCE(detail,''), 4000), created_at FROM activity WHERE exploration_id=$1 ORDER BY id LIMIT 50000`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for rows.Next() {
		var a struct {
			ID        int64     `json:"id"`
			NodeID    *int64    `json:"node_id,omitempty"`
			Worker    string    `json:"worker"`
			Kind      string    `json:"kind"`
			Tool      string    `json:"tool,omitempty"`
			IsError   bool      `json:"is_error,omitempty"`
			Summary   string    `json:"summary"`
			Detail    string    `json:"detail,omitempty"`
			CreatedAt time.Time `json:"created_at"`
		}
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = enc.Encode(a)
	}
	return buf.Bytes(), rows.Err()
}

// verifyEvidenceBundle checks a zip's manifest signature and every file hash.
func (s *Server) verifyEvidenceBundle(data []byte) (map[string]any, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("not a zip file")
	}
	contents := map[string][]byte{}
	for _, f := range zr.File {
		if f.UncompressedSize64 > 512<<20 {
			return nil, errors.New("file too large: " + f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 512<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
		contents[f.Name] = b
	}
	raw, ok := contents["manifest.json"]
	if !ok {
		return nil, errors.New("manifest.json is missing")
	}
	var sm signedManifest
	if err := json.Unmarshal(raw, &sm); err != nil {
		return nil, errors.New("manifest.json is not valid")
	}
	key, err := s.evidenceKey()
	if err != nil {
		return nil, err
	}
	want, _ := signManifest(key, sm.bundleManifest)
	sigOK := hmac.Equal([]byte(want), []byte(sm.Signature))
	problems := []string{}
	listed := map[string]bool{"manifest.json": true}
	for _, f := range sm.Files {
		listed[f.Name] = true
		b, ok := contents[f.Name]
		if !ok {
			problems = append(problems, f.Name+": missing")
			continue
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			problems = append(problems, f.Name+": content changed")
		}
	}
	for n := range contents {
		if !listed[n] {
			problems = append(problems, n+": not in the manifest")
		}
	}
	if !sigOK {
		problems = append([]string{"signature does not match: the manifest was changed or the bundle was made by another install"}, problems...)
	}
	return map[string]any{"valid": sigOK && len(problems) == 0, "signature_ok": sigOK, "problems": problems,
		"task_id": sm.TaskID, "task_name": sm.TaskName, "generated_at": sm.GeneratedAt, "generated_by": sm.GeneratedBy, "files": len(sm.Files)}, nil
}

var bundleNameRe = regexp.MustCompile(`^task-\d+-\d{8}-\d{6}\.zip$`)

func (s *Server) listBundles() []BundleInfo {
	dir := filepath.Join(s.m.dir, evidenceDir)
	ents, _ := os.ReadDir(dir)
	out := []BundleInfo{}
	for _, e := range ents {
		if e.IsDir() || !bundleNameRe.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		parts := strings.SplitN(e.Name(), "-", 3)
		tid, _ := strconv.ParseInt(parts[1], 10, 64)
		out = append(out, BundleInfo{Name: e.Name(), TaskID: tid, Size: info.Size(), CreatedAt: info.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Server) evidenceBundlesAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	switch {
	case r.Method == http.MethodPost && r.PathValue("id") != "":
		id, ok := pathInt(r, "id")
		if !ok {
			writeErr(w, 400, "bad task id")
			return
		}
		b, err := s.buildEvidenceBundle(r.Context(), id, "operator")
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, b)
	case r.Method == http.MethodGet && r.PathValue("name") != "":
		name := r.PathValue("name")
		if !bundleNameRe.MatchString(name) {
			writeErr(w, 400, "bad bundle name")
			return
		}
		f, err := os.Open(filepath.Join(s.m.dir, evidenceDir, name))
		if err != nil {
			writeErr(w, 404, "bundle not found")
			return
		}
		defer f.Close()
		st, _ := f.Stat()
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		http.ServeContent(w, r, name, st.ModTime(), f)
	case r.Method == http.MethodDelete:
		name := r.PathValue("name")
		if !bundleNameRe.MatchString(name) {
			writeErr(w, 400, "bad bundle name")
			return
		}
		if err := os.Remove(filepath.Join(s.m.dir, evidenceDir, name)); err != nil {
			writeErr(w, 404, "bundle not found")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeJSON(w, 200, map[string]any{"bundles": s.listBundles()})
	}
}

func (s *Server) evidenceVerifyAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<20))
	if err != nil {
		writeErr(w, 400, "upload too large or unreadable")
		return
	}
	res, err := s.verifyEvidenceBundle(data)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) toolBuildEvidenceBundle() actool.CoreTool {
	return wrTool("build_evidence_bundle",
		"Pack a task's findings, recorded traffic, verifications, coverage, activity and audit trail into a signed zip (SHA-256 manifest with an install-specific signature). "+
			"The operator downloads it from Platform → Audit log.",
		objSchema(map[string]any{"task_id": intParam("Task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			b, err := s.buildEvidenceBundle(ctx, a.TaskID, aiActor(ctx))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(b)
		})
}
