package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/mobile/static"
)

// Uploaded apps: storing them, reading their code in the background, and the
// console's routes for them and their assessments.

const mobUploadMax = 500 << 20

type mobStaticView struct {
	State      string         `json:"state"`
	Error      string         `json:"error,omitempty"`
	Score      int            `json:"score"`
	Counts     map[string]int `json:"counts"`
	Decompiled bool           `json:"decompiled"`
}

type mobAppView struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Package     string         `json:"package"`
	VersionName string         `json:"version_name"`
	FileName    string         `json:"file_name"`
	SHA256      string         `json:"sha256"`
	SizeBytes   int64          `json:"size_bytes"`
	CreatedAt   time.Time      `json:"created_at"`
	Static      mobStaticView  `json:"static"`
	TaskID      *int64         `json:"task_id"`
	TaskStatus  string         `json:"task_status"`
	Phase       string         `json:"phase"`
	PhaseDetail string         `json:"phase_detail"`
	Findings    map[string]int `json:"findings"`
}

func (h *mobHub) appView(ctx context.Context, app *db.MobileApp) (*mobAppView, error) {
	// The caller may hold a row read before the last change.
	if a, err := h.pg().GetMobileApp(ctx, app.ID); err == nil && a != nil {
		app = a
	}
	v, err := h.appViews(ctx, []*db.MobileApp{app})
	if err != nil {
		return nil, err
	}
	return v[0], nil
}

func (h *mobHub) appViews(ctx context.Context, apps []*db.MobileApp) ([]*mobAppView, error) {
	out := make([]*mobAppView, 0, len(apps))
	var tasks []int64
	for _, a := range apps {
		v := &mobAppView{ID: a.ID, Name: nz(a.Name, strings.TrimSuffix(a.FileName, filepath.Ext(a.FileName))), Package: a.Package, VersionName: a.VersionName, FileName: a.FileName,
			SHA256: a.SHA256, SizeBytes: a.SizeBytes, CreatedAt: a.CreatedAt, Phase: "idle", Findings: mobSevCounts(),
			Static: mobStaticView{State: a.StaticState, Error: a.StaticError, Counts: mobSevCounts(), Decompiled: a.Decompiled}}
		if len(a.Report) > 0 {
			var r struct {
				Score  int
				Issues []struct{ Severity string }
			}
			if json.Unmarshal(a.Report, &r) == nil {
				v.Static.Score = r.Score
				for _, i := range r.Issues {
					v.Static.Counts[i.Severity]++
				}
			}
		}
		as, err := h.pg().LatestMobileAssessment(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		if as != nil {
			v.Phase, v.PhaseDetail = as.Phase, as.PhaseDetail
			if as.TaskID > 0 {
				id := as.TaskID
				if p, err := h.pg().PeekTask(ctx, id); err == nil && p.Exists {
					v.TaskID, v.TaskStatus = &id, p.Status
					if p.Paused && !isTerminalStatus(p.Status) {
						v.TaskStatus = "paused"
					}
					tasks = append(tasks, id)
				}
			}
		}
		out = append(out, v)
	}
	counts, err := h.pg().MobileFindingCounts(ctx, tasks)
	if err != nil {
		return nil, err
	}
	for _, v := range out {
		if v.TaskID == nil {
			continue
		}
		for sev, n := range counts[*v.TaskID] {
			if _, ok := v.Findings[sev]; !ok {
				sev = "info"
			}
			v.Findings[sev] += n
		}
	}
	return out, nil
}

// ── files ────────────────────────────────────────────────────────────────────

func (h *mobHub) appDir(id int64) string { return filepath.Join(h.dir(), strconv.FormatInt(id, 10)) }

// basePath is the file the analyzer reads: the uploaded bundle with all its
// parts, or the APK.
func (h *mobHub) basePath(app *db.MobileApp) (string, error) {
	for _, n := range []string{"bundle.zip", "base.apk"} {
		p := filepath.Join(h.appDir(app.ID), n)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("the uploaded file is gone: upload the app again")
}

var mobUploadNameRe = regexp.MustCompile(`(?i)\.(apk|apks|xapk|apkm)$`)

// addApp stores an uploaded file. The same file twice is one app.
func (h *mobHub) addApp(ctx context.Context, name string, src io.Reader) (*db.MobileApp, error) {
	if err := os.MkdirAll(h.dir(), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(h.dir(), "upload-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, "base.apk")
	f, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(src, mobUploadMax+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if size > mobUploadMax {
		return nil, &mobErr{413, "the file is larger than 500 MB"}
	}
	hash := hex.EncodeToString(sum.Sum(nil))
	apps, err := h.pg().ListMobileApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if a.SHA256 == hash {
			if _, err := h.basePath(a); err == nil {
				return a, nil
			}
		}
	}
	parts, err := static.ListAPKs(file)
	if err != nil {
		return nil, &mobErr{400, "this is not an Android app: choose an .apk, .apks or .xapk file"}
	}
	if parts != nil { // a bundle: the analyzer reads it whole, the device needs its parts
		bundle := filepath.Join(tmp, "bundle.zip")
		if err := os.Rename(file, bundle); err != nil {
			return nil, err
		}
		if _, err := static.ExtractAPKs(ctx, bundle, tmp); err != nil {
			return nil, &mobErr{400, "the parts of this app cannot be read: " + err.Error()}
		}
	}
	app := &db.MobileApp{FileName: mobSafeName(filepath.Base(strings.ReplaceAll(name, "\\", "/"))), SHA256: hash, SizeBytes: size}
	if err := h.pg().CreateMobileApp(ctx, app); err != nil {
		return nil, err
	}
	dir := h.appDir(app.ID)
	if _, err := os.Stat(dir); err == nil { // left by an earlier database: keep it, out of the way
		_ = os.Rename(dir, fmt.Sprintf("%s.old-%d", dir, time.Now().Unix()))
	}
	if err := os.Mkdir(dir, 0o755); err == nil {
		var list []os.DirEntry
		if list, err = os.ReadDir(tmp); err == nil {
			for _, e := range list {
				err = errors.Join(err, os.Rename(filepath.Join(tmp, e.Name()), filepath.Join(dir, e.Name())))
			}
		}
		if err != nil {
			_ = h.pg().HideMobileApp(ctx, app.ID)
			return nil, err
		}
	} else {
		_ = h.pg().HideMobileApp(ctx, app.ID)
		return nil, err
	}
	h.analyze(app.ID)
	return app, nil
}

// analyze reads an app's code in the background, one app at a time.
func (h *mobHub) analyze(id int64) {
	ctx, cancel := context.WithCancel(h.ctx())
	h.mu.Lock()
	if h.analyses[id] != nil {
		h.mu.Unlock()
		cancel()
		return
	}
	h.analyses[id] = cancel
	h.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			h.mu.Lock()
			delete(h.analyses, id)
			h.mu.Unlock()
		}()
		select {
		case h.reading <- struct{}{}:
			defer func() { <-h.reading }()
		case <-ctx.Done():
			return
		}
		h.analyzeNow(ctx, id)
	}()
}

func (h *mobHub) analyzeNow(ctx context.Context, id int64) {
	pg := h.pg()
	app, err := pg.GetMobileApp(ctx, id)
	if err != nil || app == nil || app.Deleted {
		return
	}
	fail := func(err error) {
		if ctx.Err() != nil {
			return // closing or deleted; the next start does it again
		}
		_ = pg.SetMobileStatic(ctx, id, "error", clip(err.Error(), 500), nil, "", "", "", false)
		h.event(id, 0, nil, db.MobileEvent{Kind: "error", Text: "The code could not be read: " + err.Error()})
	}
	an := h.analyzer()
	file, err := h.basePath(app)
	if an == nil {
		err = errors.New("this build has no static analyzer")
	}
	if err != nil {
		fail(err)
		return
	}
	_ = pg.SetMobileStatic(ctx, id, "running", "", nil, "", "", "", false)
	actx, stop := context.WithTimeout(ctx, 15*time.Minute)
	defer stop()
	r, err := an.Analyze(actx, file)
	if err != nil {
		fail(err)
		return
	}
	if png, err := an.Icon(actx, file); err == nil && len(png) > 0 {
		_ = os.WriteFile(filepath.Join(h.appDir(id), "icon"), png, 0o644)
	}
	if err := pg.SetMobileStatic(ctx, id, "done", "", mobJSON(r), r.Label, r.Package, r.VersionName, r.Decompiled); err != nil {
		log.Printf("[mobile] save report: %v", err)
		return
	}
	h.event(id, 0, nil, db.MobileEvent{Kind: "note", Text: fmt.Sprintf("Read the app's code in %.1f s: %d possible problems, %d ways in, score %d of 100",
		float64(r.DurationMS)/1000, len(r.Issues), len(r.EntryPoints), r.Score)})
	if !r.Decompiled {
		h.decompile(ctx, id, file)
	}
}

// decompile adds Java sources, when the managed decompiler is installed. The
// analysis is complete without it.
func (h *mobHub) decompile(ctx context.Context, id int64, file string) {
	if h.an == nil { // the real analyzer needs the managed tools
		t := h.s.mobileManager()
		if t == nil || t.Tools().Java == "" || t.Tools().JadxJar == "" {
			return
		}
	}
	if err := h.analyzer().Decompile(ctx, file); err != nil {
		if ctx.Err() == nil {
			h.event(id, 0, nil, db.MobileEvent{Kind: "note", Text: "Java sources are not available, disassembly is shown instead: " + err.Error()})
		}
		return
	}
	_ = h.pg().SetMobileDecompiled(ctx, id, true)
	h.event(id, 0, nil, db.MobileEvent{Kind: "note", Text: "Java sources are ready"})
}

// decompileAfterSetup waits for the setup and decompiles what was uploaded before it.
func (h *mobHub) decompileAfterSetup(d mobile.Device) {
	if !h.catchUp.TryLock() {
		return
	}
	defer h.catchUp.Unlock()
	for d.Setup().State == "installing" {
		if h.pause(h.ctx(), 3*time.Second); h.ctx().Err() != nil {
			return
		}
	}
	if d.Setup().State != "ready" || h.pg() == nil {
		return
	}
	apps, err := h.pg().ListMobileApps(h.ctx())
	if err != nil {
		return
	}
	for _, a := range apps {
		if a.StaticState != "done" || a.Decompiled {
			continue
		}
		file, err := h.basePath(a)
		if err != nil {
			continue
		}
		select {
		case h.reading <- struct{}{}:
		case <-h.ctx().Done():
			return
		}
		h.decompile(h.ctx(), a.ID, file)
		<-h.reading
	}
}

func (h *mobHub) deleteApp(ctx context.Context, app *db.MobileApp) error {
	as, err := h.pg().LatestMobileAssessment(ctx, app.ID)
	if err != nil {
		return err
	}
	if as.Active() {
		return &mobErr{409, "this app is being assessed: stop the assessment first"}
	}
	h.mu.Lock()
	if stop := h.analyses[app.ID]; stop != nil {
		stop()
	}
	h.mu.Unlock()
	if err := h.pg().HideMobileApp(ctx, app.ID); err != nil {
		return err
	}
	if file, err := h.basePath(app); err == nil {
		if f, ok := h.analyzer().(interface {
			Forget(context.Context, string) error
		}); ok {
			if used, err := h.pg().MobileFileInUse(ctx, app.SHA256, app.ID); err == nil && !used {
				_ = f.Forget(ctx, file)
			}
		}
	}
	if err := os.RemoveAll(h.appDir(app.ID)); err != nil {
		log.Printf("[mobile] delete app files: %v", err)
	}
	return nil
}

// ── routes ───────────────────────────────────────────────────────────────────

func mobWriteErr(w http.ResponseWriter, err error) {
	if errors.Is(err, mobile.ErrNotInstalled) || errors.Is(err, mobile.ErrNotReady) || errors.Is(err, mobile.ErrOperatorControl) {
		mobDevErr(w, err)
		return
	}
	writeErr(w, mobHTTPCode(err), err.Error())
}

func (s *Server) registerMobileApps(mux *http.ServeMux) {
	h := s.mob()
	route := func(pattern string, f func(w http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if h.pg() == nil {
				writeErr(w, 503, "the database is not configured")
				return
			}
			var app *db.MobileApp
			if v := r.PathValue("id"); v != "" {
				id, err := strconv.ParseInt(v, 10, 64)
				if err == nil {
					app, err = h.pg().GetMobileApp(r.Context(), id)
				}
				if err != nil || app == nil || app.Deleted {
					writeErr(w, 404, "app not found")
					return
				}
			}
			out, err := f(w, r, app)
			if err != nil {
				mobWriteErr(w, err)
				return
			}
			if out != nil {
				writeJSON(w, 200, out)
			}
		})
	}
	ok := map[string]any{"ok": true}
	view := func(r *http.Request, app *db.MobileApp, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return h.appView(r.Context(), app)
	}
	route("GET /api/mobile/apps", func(_ http.ResponseWriter, r *http.Request, _ *db.MobileApp) (any, error) {
		apps, err := h.pg().ListMobileApps(r.Context())
		if err != nil {
			return nil, err
		}
		v, err := h.appViews(r.Context(), apps)
		return map[string]any{"apps": v}, err
	})
	route("POST /api/mobile/apps", s.mobileUpload)
	route("GET /api/mobile/apps/{id}", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) { return view(r, app, nil) })
	route("DELETE /api/mobile/apps/{id}", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		return ok, h.deleteApp(r.Context(), app)
	})
	route("GET /api/mobile/apps/{id}/icon", func(w http.ResponseWriter, _ *http.Request, app *db.MobileApp) (any, error) {
		b, err := os.ReadFile(filepath.Join(h.appDir(app.ID), "icon"))
		ct := http.DetectContentType(b)
		if err != nil || !strings.HasPrefix(ct, "image/") {
			return nil, &mobErr{404, "this app has no icon"}
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		_, _ = w.Write(b)
		return nil, nil
	})
	route("GET /api/mobile/apps/{id}/report", func(w http.ResponseWriter, _ *http.Request, app *db.MobileApp) (any, error) {
		if len(app.Report) == 0 {
			return nil, &mobErr{409, "the analysis has no result yet"}
		}
		var r mobile.StaticReport
		if err := json.Unmarshal(app.Report, &r); err != nil {
			return nil, err
		}
		r.Decompiled = app.Decompiled
		return r, nil
	})
	route("POST /api/mobile/apps/{id}/reanalyze", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		if err := h.pg().SetMobileStatic(r.Context(), app.ID, "pending", "", nil, "", "", "", false); err != nil {
			return nil, err
		}
		h.analyze(app.ID)
		return view(r, app, nil)
	})
	code := func(f func(ctx context.Context, an mobile.Analyzer, file, q string) (any, error), param string) func(http.ResponseWriter, *http.Request, *db.MobileApp) (any, error) {
		return func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
			file, err := h.basePath(app)
			if err != nil {
				return nil, &mobErr{410, err.Error()}
			}
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
			defer cancel()
			return f(ctx, h.analyzer(), file, r.URL.Query().Get(param))
		}
	}
	route("GET /api/mobile/apps/{id}/classes", code(func(ctx context.Context, an mobile.Analyzer, file, q string) (any, error) {
		l, err := an.Classes(ctx, file, q, 2000)
		if l == nil {
			l = []string{}
		}
		return map[string]any{"classes": l}, err
	}, "q"))
	route("GET /api/mobile/apps/{id}/source", code(func(ctx context.Context, an mobile.Analyzer, file, q string) (any, error) {
		if q == "" {
			return nil, &mobErr{400, "class is missing"}
		}
		src, lang, err := an.Source(ctx, file, q)
		if err != nil {
			return nil, &mobErr{404, err.Error()}
		}
		return map[string]any{"class": q, "lang": lang, "code": src}, nil
	}, "class"))
	route("GET /api/mobile/apps/{id}/search", code(func(ctx context.Context, an mobile.Analyzer, file, q string) (any, error) {
		if q == "" {
			return map[string]any{"hits": []mobile.CodeHit{}}, nil
		}
		if _, err := regexp.Compile(q); err != nil || len(q) > 1000 {
			return nil, &mobErr{400, "this is not a valid search expression"}
		}
		l, err := an.Search(ctx, file, q, 300)
		if l == nil {
			l = []mobile.CodeHit{}
		}
		return map[string]any{"hits": l}, err
	}, "q"))
	route("POST /api/mobile/apps/{id}/install", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		d, err := h.operatorDevice(r.Context(), app, true)
		if err != nil {
			return nil, err
		}
		if err := h.installApp(r.Context(), d, app); err != nil {
			return nil, &mobErr{502, "the app could not be installed: " + err.Error()}
		}
		h.event(app.ID, 0, nil, db.MobileEvent{Kind: "tool", Text: "The operator installed the app"})
		return ok, nil
	})
	route("POST /api/mobile/apps/{id}/action", func(w http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		var a struct{ Action string }
		if !mobBody(w, r, &a) {
			return nil, nil
		}
		detail, err := h.operatorAction(r.Context(), app, a.Action)
		return map[string]any{"ok": true, "detail": detail}, err
	})
	route("POST /api/mobile/apps/{id}/assess", func(w http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		var a mobAssessReq
		if !mobBody(w, r, &a) {
			return nil, nil
		}
		return h.startAssessment(r.Context(), app.ID, a)
	})
	route("POST /api/mobile/apps/{id}/continue", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		return view(r, app, h.continueLogin(r.Context(), app.ID))
	})
	route("POST /api/mobile/apps/{id}/stop", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		return view(r, app, h.stopAssessment(r.Context(), app.ID))
	})
	route("GET /api/mobile/apps/{id}/checks", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		a, err := h.pg().LatestMobileAssessment(r.Context(), app.ID)
		if err != nil {
			return nil, err
		}
		var id int64
		if a != nil {
			id = a.ID
		}
		rows, err := h.checklist(r.Context(), id)
		return map[string]any{"checks": rows}, err
	})
	route("GET /api/mobile/apps/{id}/events", func(_ http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		l, err := h.pg().MobileEvents(r.Context(), app.ID, after, 500)
		return map[string]any{"events": l}, err
	})
	route("GET /api/mobile/apps/{id}/report.html", func(w http.ResponseWriter, r *http.Request, app *db.MobileApp) (any, error) {
		page, err := h.reportHTML(r.Context(), app)
		if err != nil {
			return nil, err
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The page quotes text from a hostile app: nothing in it may run.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(page)
		return nil, nil
	})
}

func (s *Server) mobileUpload(_ http.ResponseWriter, r *http.Request, _ *db.MobileApp) (any, error) {
	h := s.mob()
	r.Body = http.MaxBytesReader(nil, r.Body, mobUploadMax+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, &mobErr{400, "send the app as a form upload"}
	}
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return nil, &mobErr{400, "the form has no file"}
		}
		if err != nil {
			return nil, &mobErr{400, "the upload was cut off: " + err.Error()}
		}
		if p.FormName() != "file" {
			continue
		}
		if !mobUploadNameRe.MatchString(p.FileName()) {
			return nil, &mobErr{400, "choose an .apk, .apks or .xapk file"}
		}
		app, err := h.addApp(r.Context(), p.FileName(), p)
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return nil, &mobErr{413, "the file is larger than 500 MB"}
		}
		if err != nil {
			return nil, err
		}
		return h.appView(r.Context(), app)
	}
}

// operatorDevice returns the running device for a button on the page. While an
// assessment owns it, only that app's page may use it.
func (h *mobHub) operatorDevice(ctx context.Context, app *db.MobileApp, boot bool) (mobile.Device, error) {
	d := h.device()
	if d == nil {
		return nil, &mobErr{503, "this build has no managed Android emulator"}
	}
	if run := h.busyRun(); run != nil && run.appID != app.ID {
		return nil, &mobErr{409, "the device is testing " + nz(run.app.Name, run.app.FileName) + " right now"}
	}
	if app.Package == "" {
		return nil, &mobErr{409, "the app is still being read. Try again in a moment"}
	}
	if d.Status().State != mobile.StateReady {
		if !boot {
			return nil, mobile.ErrNotReady
		}
		if err := h.recover(ctx, d); err != nil && !errors.Is(err, errMobReboot) {
			return nil, err
		}
	}
	return d, nil
}

func (h *mobHub) operatorAction(ctx context.Context, app *db.MobileApp, action string) (string, error) {
	d, err := h.operatorDevice(ctx, app, false)
	if err != nil {
		return "", err
	}
	pkg := app.Package
	if action != "launch" && action != "unpin" && action != "stop" && h.busyRun() != nil {
		return "", &mobErr{409, "the assessment needs the app and its data. Stop the assessment first"}
	}
	switch action {
	case "launch":
		if ok, err := mobInstalled(ctx, d, pkg); err == nil && !ok {
			return "", &mobErr{409, "the app is not installed on the device yet"}
		}
		return "", d.Launch(ctx, pkg)
	case "stop":
		return "", d.ForceStop(ctx, pkg)
	case "clear":
		return "", d.ClearData(ctx, pkg)
	case "uninstall":
		return "", d.Uninstall(ctx, pkg)
	case "unpin":
		c := &mobCall{h: h, app: app}
		js, _, _, err := c.hookScript([]string{"unpin"}, "", "", "")
		if err != nil {
			return "", err
		}
		if _, err := d.RunFrida(ctx, mobile.FridaOptions{Package: pkg, Script: js, Spawn: true, Keep: true, Duration: 4 * time.Second}); err != nil {
			return "", fmt.Errorf("certificate pinning could not be switched off: %w", err)
		}
		return "The app was restarted without certificate pinning", nil
	}
	return "", &mobErr{400, "unknown action"}
}
