package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/mobile/attacker"
	"github.com/liyander/A.R.C.A.N.E/mobile/device"
	"github.com/liyander/A.R.C.A.N.E/mobile/static"
)

// The managed Android device, its setup, and the operator's live view of it.

const (
	settingMobileRAM   = "mobile_ram_mb"
	settingMobileCores = "mobile_cores"
	settingMobileIdle  = "mobile_idle_minutes"
	mobFileDownloadMax = 32 << 20
)

// mobParts are the module's engines. They are made on first use, so a console
// that never opens the page starts nothing.
type mobParts struct {
	mu     sync.Mutex
	dev    *device.Manager
	an     *static.Analyzer
	atk    *attacker.Attacker
	closed bool
}

func (s *Server) mobileDir() string { return filepath.Join(s.m.dir, "mobile") }

func (s *Server) mobileManager() *device.Manager {
	if s.m == nil {
		return nil
	}
	p := &s.mobile
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil && !p.closed {
		p.dev = device.New(device.Options{
			Dir: s.mobileDir(),
			Proxy: func() (string, string) {
				if s.m.traffic == nil {
					return "", ""
				}
				return s.m.traffic.ProxyAddr(), s.m.traffic.CACertPath()
			},
			Busy: func() bool {
				h := s.mob()
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.active != nil
			},
			Settings: func() device.Settings {
				if s.m.pg == nil {
					return device.Settings{}
				}
				num := func(k string) int { n, _ := strconv.Atoi(s.setting(k, "")); return n }
				return device.Settings{RAMMB: num(settingMobileRAM), Cores: num(settingMobileCores), IdleMinutes: num(settingMobileIdle)}
			},
			Logf: log.Printf,
		})
	}
	return p.dev
}

func (s *Server) mobileDevice() mobile.Device {
	if d := s.mobileManager(); d != nil {
		return d
	}
	return nil
}

func (s *Server) mobileAnalyzer() mobile.Analyzer {
	if s.m == nil {
		return nil
	}
	p := &s.mobile
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.an == nil {
		dir := s.mobileDir()
		p.an = static.New(static.Options{Dir: filepath.Join(dir, "analysis"), Logf: log.Printf,
			Decompiler: func() (string, string) { t := device.ToolPaths(dir); return t.Java, t.JadxJar }})
	}
	return p.an
}

func (s *Server) mobileAttacker() mobile.Attacker {
	if s.m == nil {
		return nil
	}
	p := &s.mobile
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.atk == nil {
		p.atk = attacker.New(filepath.Join(s.mobileDir(), "attacker"))
	}
	return p.atk
}

// mobileAttackReach lists the packages and web addresses a scenario touches.
var mobileAttackReach = attacker.Reach

// CloseMobile stops the emulator; called on shutdown so it does not outlive ARCANE.
func (s *Server) CloseMobile() {
	p := &s.mobile
	p.mu.Lock()
	d := p.dev
	p.closed = true
	p.mu.Unlock()
	if d != nil {
		_ = d.Close()
	}
}

func (s *Server) registerMobile(mux *http.ServeMux) {
	dev := func(f func(http.ResponseWriter, *http.Request, mobile.Device)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			d := s.mob().device()
			if d == nil {
				writeErr(w, 503, "the mobile testing module is closing")
				return
			}
			f(w, r, d)
		}
	}
	mux.HandleFunc("GET /api/mobile/setup", dev(func(w http.ResponseWriter, _ *http.Request, d mobile.Device) { writeJSON(w, 200, d.Setup()) }))
	mux.HandleFunc("POST /api/mobile/setup", dev(s.mobileSetupAPI))
	mux.HandleFunc("DELETE /api/mobile/setup", dev(func(w http.ResponseWriter, _ *http.Request, d mobile.Device) {
		d.CancelSetup()
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	mux.HandleFunc("POST /api/mobile/setup/accel", s.mobileAccelAPI)
	mux.HandleFunc("GET /api/mobile/device", dev(func(w http.ResponseWriter, _ *http.Request, d mobile.Device) { writeJSON(w, 200, d.Status()) }))
	mux.HandleFunc("POST /api/mobile/device/boot", dev(s.mobileBootAPI))
	mux.HandleFunc("POST /api/mobile/device/stop", dev(s.mobileStopAPI))
	mux.HandleFunc("GET /api/mobile/device/ws", s.mobileWSAPI)
	mux.HandleFunc("GET /api/mobile/device/screenshot", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		png, err := d.Screenshot(r.Context())
		if err != nil {
			mobDevErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(png)
	}))
	mux.HandleFunc("POST /api/mobile/device/recording", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		var a struct{ On bool }
		if !mobBody(w, r, &a) {
			return
		}
		if err := d.SetRecording(r.Context(), a.On); err != nil {
			mobDevErr(w, err)
			return
		}
		writeJSON(w, 200, d.Status())
	}))
	mux.HandleFunc("POST /api/mobile/device/control", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		var a struct{ Holder, Reason string }
		if !mobBody(w, r, &a) {
			return
		}
		who := mobile.Actor(a.Holder)
		if who != mobile.ActorOperator && who != mobile.ActorAgent {
			writeErr(w, 400, "holder must be operator or agent")
			return
		}
		if d.Status().State != mobile.StateReady {
			mobDevErr(w, mobile.ErrNotReady)
			return
		}
		d.SetControl(who, clip(strings.TrimSpace(a.Reason), 300))
		writeJSON(w, 200, d.Status())
	}))
	mux.HandleFunc("GET /api/mobile/device/logcat", dev(s.mobileLogcatAPI))
	mux.HandleFunc("GET /api/mobile/device/files", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		p, ok := mobDevicePath(w, r)
		if !ok {
			return
		}
		files, err := d.ListFiles(r.Context(), p)
		if err != nil {
			mobDevErr(w, err)
			return
		}
		if files == nil {
			files = []mobile.AppFile{}
		}
		writeJSON(w, 200, map[string]any{"path": p, "files": files})
	}))
	mux.HandleFunc("GET /api/mobile/device/file", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		p, ok := mobDevicePath(w, r)
		if !ok {
			return
		}
		data, err := d.ReadFile(r.Context(), p, mobFileDownloadMax)
		if err != nil {
			mobDevErr(w, err)
			return
		}
		// Files of the app under test are hostile: always a download, never shown.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(mobSafeName(path.Base(p))))
		_, _ = w.Write(data)
	}))
	mux.HandleFunc("GET /api/mobile/device/snapshots", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		l, err := d.Snapshots(r.Context())
		if err != nil {
			mobDevErr(w, err)
			return
		}
		if l == nil {
			l = []mobile.SnapshotInfo{}
		}
		writeJSON(w, 200, map[string]any{"snapshots": l})
	}))
	mux.HandleFunc("POST /api/mobile/device/snapshots", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		var a struct{ Name string }
		if !mobBody(w, r, &a) {
			return
		}
		if !mobSnapNameRe.MatchString(a.Name) {
			writeErr(w, 400, "use lower case letters, digits, dashes and underscores, at most 41 characters")
			return
		}
		if s.mob().busyRun() != nil && mobReservedSnap(a.Name) {
			writeErr(w, 409, "the running assessment uses this name. Choose another one")
			return
		}
		if err := d.SaveSnapshot(r.Context(), a.Name); err != nil {
			mobDevErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	mux.HandleFunc("POST /api/mobile/device/snapshots/{name}/load", dev(func(w http.ResponseWriter, r *http.Request, d mobile.Device) {
		name := r.PathValue("name")
		if !mobSnapNameRe.MatchString(name) {
			writeErr(w, 400, "unknown name")
			return
		}
		h := s.mob()
		// Not between an agent's tap and the look at its result.
		h.opMu.Lock()
		err := h.restore(r.Context(), d, h.busyAssessment(), name)
		h.opMu.Unlock()
		if err != nil {
			mobDevErr(w, err)
			return
		}
		writeJSON(w, 200, d.Status())
	}))
	s.registerMobileApps(mux)
}

func (h *mobHub) busyRun() *mobRun {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.active
}

func mobBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, 400, "invalid JSON")
		return false
	}
	return true
}

func mobDevErr(w http.ResponseWriter, err error) {
	code := http.StatusBadGateway
	switch {
	case errors.Is(err, mobile.ErrNotInstalled), errors.Is(err, mobile.ErrNotReady), errors.Is(err, mobile.ErrOperatorControl):
		code = http.StatusConflict
	case errors.Is(err, context.Canceled):
		code = 499
	}
	writeErr(w, code, err.Error())
}

func mobSafeName(n string) string {
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || strings.ContainsRune(`"\/:*?<>|;`, r) {
			return '_'
		}
		return r
	}, n)
	return nz(strings.Trim(n, ". "), "file")
}

func mobDevicePath(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := r.URL.Query().Get("path")
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") || len(p) > 1024 {
		writeErr(w, 400, "path must be an absolute path on the device")
		return "", false
	}
	return path.Clean(p), true
}

func (s *Server) mobileSetupAPI(w http.ResponseWriter, r *http.Request, d mobile.Device) {
	var a struct {
		Accept bool `json:"accept_licenses"`
	}
	if !mobBody(w, r, &a) {
		return
	}
	if err := d.StartSetup(a.Accept); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	// The decompiler comes with the setup: catch up on apps uploaded before it.
	go s.mob().decompileAfterSetup(d)
	writeJSON(w, 200, d.Setup())
}

func (s *Server) mobileAccelAPI(w http.ResponseWriter, r *http.Request) {
	// It opens the administrator prompt of this computer, so only whoever sits at
	// it may ask for that.
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Cf-Connecting-Ip") != "" {
		writeErr(w, 403, "do this on the computer ARCANE runs on")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	reboot, detail, err := device.EnableAccel(ctx)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "reboot": reboot, "detail": detail})
}

func (s *Server) mobileBootAPI(w http.ResponseWriter, _ *http.Request, d mobile.Device) {
	if m, ok := d.(*device.Manager); ok {
		if err := m.StartBoot(); err != nil {
			mobDevErr(w, err)
			return
		}
	}
	writeJSON(w, 200, d.Status())
}

func (s *Server) mobileStopAPI(w http.ResponseWriter, _ *http.Request, d mobile.Device) {
	if run := s.mob().busyRun(); run != nil {
		writeErr(w, 409, "an assessment of "+nz(run.app.Name, run.app.FileName)+" is using the device: stop it first")
		return
	}
	if m, ok := d.(*device.Manager); ok {
		m.StartStop()
	}
	writeJSON(w, 200, d.Status())
}

func (s *Server) mobileLogcatAPI(w http.ResponseWriter, r *http.Request, d mobile.Device) {
	q := r.URL.Query()
	o := mobile.LogcatOptions{Package: q.Get("package"), Level: strings.ToUpper(q.Get("level")), Grep: q.Get("grep"), Max: 500}
	if o.Level != "" && !strings.Contains("VDIWEF", o.Level) || len(o.Level) > 1 {
		writeErr(w, 400, "level must be V, D, I, W, E or F")
		return
	}
	if n, err := strconv.Atoi(q.Get("max")); err == nil && n > 0 {
		o.Max = min(n, 5000)
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, 400, "since must be an RFC 3339 time")
			return
		}
		o.Since = t
	}
	lines, err := d.Logcat(r.Context(), o)
	if err != nil {
		mobDevErr(w, err)
		return
	}
	if lines == nil {
		lines = []mobile.LogLine{}
	}
	writeJSON(w, 200, map[string]any{"lines": lines})
}

// mobileWSAPI is the live view: JPEG frames and status go down, touches and keys
// come up. A slow viewer gets fewer frames, never old ones.
func (s *Server) mobileWSAPI(w http.ResponseWriter, r *http.Request) {
	m := s.mobileManager()
	if m == nil {
		writeErr(w, 503, "the mobile testing module is closing")
		return
	}
	conn, err := browserWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(s.mob().ctx())
	defer cancel()
	release := m.Watch()
	defer release()

	inputs := make(chan mobile.Input, 128)
	go func() {
		defer cancel()
		conn.SetReadLimit(256 << 10)
		// A viewer that went away without closing (a laptop put to sleep) must not
		// keep the capture running.
		alive := func() { _ = conn.SetReadDeadline(time.Now().Add(60 * time.Second)) }
		alive()
		conn.SetPongHandler(func(string) error { alive(); return nil })
		for {
			var in mobile.Input
			if err := conn.ReadJSON(&in); err != nil {
				return
			}
			alive()
			if in.Type == "move" && len(inputs) > 4 {
				continue
			}
			select {
			case inputs <- in:
			case <-ctx.Done():
				return
			}
		}
	}()
	errs := make(chan string, 8)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case in := <-inputs:
				if err := m.Input(ctx, mobile.ActorOperator, in); err != nil && ctx.Err() == nil {
					select {
					case errs <- err.Error():
					default:
					}
				}
			}
		}
	}()

	text := func(v any) error {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteJSON(v)
	}
	var last []byte
	status := func() error {
		st := m.Status()
		b, _ := json.Marshal(st)
		if string(b) == string(last) {
			return nil
		}
		last = b
		return text(map[string]any{"status": st})
	}
	if status() != nil {
		return
	}
	var seq uint64
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		changed := m.Changed()
		f, wake := m.Frame()
		if f != nil && f.Seq != seq {
			seq = f.Seq
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if conn.WriteMessage(websocket.BinaryMessage, f.JPEG) != nil {
				return
			}
		}
		if status() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case msg := <-errs:
			if text(map[string]string{"error": msg}) != nil {
				return
			}
		case <-ping.C:
			if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
				return
			}
		case <-changed:
		case <-wake:
		}
	}
}
