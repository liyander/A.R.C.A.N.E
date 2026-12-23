package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// An assessment is an ordinary ARCANE task that is linked to an uploaded app,
// plus this runner, which does what needs no model: it waits for the device,
// installs the app, runs the baseline, hands the device to the operator for a
// sign-in, restarts a crashed emulator, and finishes the checklist and report.

const (
	settingMobileLoginWait = "mobile_login_wait_minutes"
	mobDefaultLoginWait    = 15
	mobDefaultTimeout      = 60
	mobMaxReboots          = 3
	mobMaxReasks           = 2
)

type mobAssessReq struct {
	Mode           string   `json:"mode"`
	Login          string   `json:"login"`
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	Hosts          []string `json:"hosts"`
	RecordLogin    bool     `json:"record_login"`
	TimeoutMinutes int      `json:"timeout_minutes"`
	LLMProfileID   *int64   `json:"llm_profile_id"`
	Instructions   string   `json:"instructions"`
	Accounts       int      `json:"accounts"`
}

// mobErr is an error with the HTTP status the console should get.
type mobErr struct {
	code int
	msg  string
}

func (e *mobErr) Error() string { return e.msg }

var (
	errMobStopped  = errors.New("stopped by the operator")
	errMobReboot   = errors.New("the emulator had stopped. It was started again and put back to its last saved state. Take a new snapshot and go on")
	errMobTaskGone = errors.New("the task was deleted")
)

type mobRun struct {
	h      *mobHub
	id     int64
	appID  int64
	taskID int64
	app    *db.MobileApp
	report *mobile.StaticReport
	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}

	mu    sync.Mutex
	a     *db.MobileAssessment
	ended bool // the last phase is set: nothing changes it any more

	loginSem chan struct{} // one sign-in at a time
}

// ── starting ─────────────────────────────────────────────────────────────────

var mobHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)*$`)

// mobNormalHosts cleans the hosts the operator confirmed. A wildcard is not a
// host: scope has to say what it means.
func mobNormalHosts(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		host, port := mobSplitHost(v)
		if strings.Contains(v, "://") { // the port of a URL's scheme was not chosen
			if _, after, _ := strings.Cut(v, "://"); !strings.Contains(strings.SplitN(after, "/", 2)[0], ":") {
				port = ""
			}
		}
		if ip := net.ParseIP(host); ip == nil && (!mobHostRe.MatchString(host) || len(host) > 253) {
			return nil, fmt.Errorf("%q is not a host name. Give exact hosts such as api.example.com, without * or paths", raw)
		}
		if port != "" {
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("%q has no valid port", raw)
			}
			host = net.JoinHostPort(host, port)
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	if len(out) > 50 {
		return nil, errors.New("at most 50 hosts")
	}
	return out, nil
}

// startAssessment checks the request, creates the task (held back until the
// baseline is done) and starts the runner.
func (h *mobHub) startAssessment(ctx context.Context, appID int64, req mobAssessReq) (*mobAppView, error) {
	pg := h.pg()
	if pg == nil {
		return nil, &mobErr{503, "the database is not configured"}
	}
	app, err := pg.GetMobileApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if app == nil || app.Deleted {
		return nil, &mobErr{404, "app not found"}
	}
	cfg := db.MobileAssessConfig{Mode: nz(req.Mode, "full"), Login: nz(req.Login, "none"), RecordLogin: req.RecordLogin,
		TimeoutMinutes: req.TimeoutMinutes, Instructions: clip(strings.TrimSpace(req.Instructions), 8000), Accounts: req.Accounts}
	switch cfg.Mode {
	case "static", "full":
	default:
		return nil, &mobErr{400, "mode must be static or full"}
	}
	switch cfg.Login {
	case "none":
	case "operator":
	case "account":
		if strings.TrimSpace(req.Username) == "" || req.Password == "" {
			return nil, &mobErr{400, "give the username and password of the test account, or choose to sign in yourself"}
		}
	default:
		return nil, &mobErr{400, "login must be operator, account or none"}
	}
	switch cfg.Accounts {
	case 0:
		cfg.Accounts = 1
	case 1, 2:
	default:
		return nil, &mobErr{400, "accounts must be 1 or 2"}
	}
	if cfg.Login == "none" || cfg.Mode == "static" {
		cfg.Login, cfg.Accounts = "none", 1
	}
	if cfg.TimeoutMinutes == 0 {
		cfg.TimeoutMinutes = mobDefaultTimeout
	}
	if cfg.TimeoutMinutes < 5 || cfg.TimeoutMinutes > 24*60 {
		return nil, &mobErr{400, "timeout_minutes must be between 5 and 1440"}
	}
	if req.Password != "" && strings.Contains(cfg.Instructions, req.Password) {
		return nil, &mobErr{400, "take the password out of the instructions: ARCANE types the test account itself"}
	}
	if cfg.Hosts, err = mobNormalHosts(req.Hosts); err != nil {
		return nil, &mobErr{400, err.Error()}
	}
	if app.StaticState == "error" && (cfg.Mode == "static" || app.Package == "") {
		return nil, &mobErr{409, "the static analysis of this app failed: " + app.StaticError}
	}
	if cfg.Mode == "full" {
		d := h.device()
		if d == nil {
			return nil, &mobErr{503, "this build has no managed Android emulator. A static assessment still works"}
		}
		if d.Status().State == mobile.StateNotInstalled {
			return nil, &mobErr{409, "set up the emulator first (Mobile testing, Set up). A static assessment works without it"}
		}
	}
	if old, err := pg.LatestMobileAssessment(ctx, appID); err != nil {
		return nil, err
	} else if old.Active() {
		return nil, &mobErr{409, "this app is being assessed already: stop that assessment first"}
	}
	var profiles []int64
	if req.LLMProfileID != nil && *req.LLMProfileID > 0 {
		cfg.LLMProfileID = *req.LLMProfileID
		profiles = []int64{cfg.LLMProfileID}
	}
	t, err := h.createTask(ctx, app, cfg, profiles)
	if err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if cfg.Login == "account" {
		if err := pg.SaveTaskAccount(ctx, &db.TaskAccount{TaskID: taskID, Label: "account-a", Role: "user", Username: strings.TrimSpace(req.Username),
			Password: req.Password, Notes: "Signs in inside the app. Type {{username}} and {{password}} with mobile_screen."}); err != nil {
			return nil, err
		}
	}
	a := &db.MobileAssessment{AppID: appID, TaskID: taskID, Config: cfg, Phase: "install", PhaseDetail: "Starting"}
	if cfg.Mode == "static" {
		a.Phase = "static"
	}
	if err := pg.CreateMobileAssessment(ctx, a); err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.links[taskID] = mobLink{appID: appID, assessmentID: a.ID, at: time.Now()}
	h.mu.Unlock()
	scope := "no backend host is in scope: only the app itself is tested"
	if len(cfg.Hosts) > 0 {
		scope = "backend hosts in scope: " + strings.Join(cfg.Hosts, ", ")
	}
	h.event(appID, a.ID, nil, db.MobileEvent{Kind: "phase", Text: fmt.Sprintf("Assessment started (%s, sign-in: %s, %d minutes), %s", cfg.Mode, cfg.Login, cfg.TimeoutMinutes, scope)})
	h.start(app, a)
	return h.appView(ctx, app)
}

// createTask makes the ARCANE task behind an assessment. It starts paused; its
// goals are fixed, so no model call is needed before the baseline. Confirmed
// hosts become its scope; without any, a rule that matches nothing keeps every
// network asset out.
func (h *mobHub) createTask(ctx context.Context, app *db.MobileApp, cfg db.MobileAssessConfig, profiles []int64) (*Task, error) {
	pg := h.pg()
	name := nz(app.Name, app.FileName)
	noCoverage := false
	opts := db.TaskCreateOptions{Name: "Mobile app: " + clip(name, 80), LLMProfileIDs: profiles, TimeoutSeconds: cfg.TimeoutMinutes * 60, CoverageEnabled: &noCoverage}
	if len(cfg.Hosts) == 0 {
		opts.InterceptRules = []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "no-backend-host-confirmed.invalid",
			Note: "The operator confirmed no backend host: only the app itself is tested"}}
	}
	for _, x := range cfg.Hosts {
		host, _ := mobSplitHost(x)
		kind := "exact_domain"
		if net.ParseIP(host) != nil {
			kind = "exact_ip"
		}
		opts.InterceptRules = append(opts.InterceptRules, db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: kind, Pattern: host, Note: "Backend host confirmed by the operator"})
	}
	desc := fmt.Sprintf("Security assessment of the uploaded Android app %q on ARCANE's own Android device.", name)
	if len(cfg.Hosts) > 0 {
		desc += " Confirmed backend hosts: " + strings.Join(cfg.Hosts, ", ") + "."
	} else {
		desc += " No backend host is in scope."
	}
	if cfg.Instructions != "" {
		desc += "\nOperator's instructions: " + cfg.Instructions
	}
	t, err := h.s.m.CreateTaskWithOptions(desc, "Prove the security problems of the app on the device and complete the MASVS checklist.", opts)
	if err != nil {
		return nil, err
	}
	if _, err := h.s.applyTaskControl(t, "pause"); err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if err := pg.SaveEngagementPolicy(ctx, &db.EngagementPolicy{TaskID: taskID, AllowedTools: mobAllowedTools(len(cfg.Hosts) > 0)}); err != nil {
		return nil, fmt.Errorf("save the task's policy: %w", err)
	}
	for _, x := range cfg.Hosts {
		host, _ := mobSplitHost(x)
		if net.ParseIP(host) == nil && strings.Contains(host, ".") {
			if _, err := h.s.m.Assets().AddAgentScope(taskID, "subdomain", host, "Backend host of the app, confirmed by the operator", "manual"); err != nil {
				log.Printf("[mobile] scope %s: %v", host, err)
			}
		}
	}
	origin, _ := t.Store.OriginFactID()
	for _, g := range mobGoals(cfg) {
		id, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
		if err != nil {
			return nil, err
		}
		if origin > 0 {
			_ = t.Store.Link(origin, db.RelSpawns, id)
		}
	}
	return t, nil
}

func mobGoals(cfg db.MobileAssessConfig) []string {
	how := "Test on the device"
	if cfg.Mode == "static" {
		how = "Decide from the code"
	}
	out := []string{
		"Prove or rule out every issue the static analysis reported, the severe ones first",
		how + ": MASVS storage and cryptography (what the app keeps, writes to logs and shares, and how it protects its keys)",
		how + ": MASVS platform and code (exported components, providers, links, WebViews, files and unexpected input)",
		how + ": MASVS authentication and network (sign-in, session, app lock, traffic protection)",
		how + ": MASVS resilience and privacy, then record every control of the checklist with mobile_check",
	}
	if len(cfg.Hosts) > 0 && cfg.Mode == "full" {
		out = append(out, "Test the confirmed backend hosts through the requests the app makes: session handling, access control and input")
	}
	return out
}

func (h *mobHub) start(app *db.MobileApp, a *db.MobileAssessment) *mobRun {
	ctx, cancel := context.WithCancelCause(h.ctx())
	r := &mobRun{h: h, id: a.ID, appID: a.AppID, taskID: a.TaskID, app: app, a: a, ctx: ctx, cancel: cancel, done: make(chan struct{}), loginSem: make(chan struct{}, 1)}
	h.mu.Lock()
	if old := h.runs[a.ID]; old != nil {
		h.mu.Unlock()
		cancel(nil)
		return old
	}
	h.runs[a.ID] = r
	h.mu.Unlock()
	go r.main()
	return r
}

// resumeAll picks up analyses and assessments an earlier run of ARCANE left.
func (h *mobHub) resumeAll() {
	pg := h.pg()
	if pg == nil || h.ctx().Err() != nil {
		return
	}
	apps, err := pg.ListMobileApps(h.ctx())
	if err != nil {
		return
	}
	for _, a := range apps {
		if a.StaticState == "pending" || a.StaticState == "running" {
			h.analyze(a.ID)
		}
	}
	list, err := pg.ActiveMobileAssessments(h.ctx())
	if err != nil {
		return
	}
	for _, a := range list {
		app, err := pg.GetMobileApp(h.ctx(), a.AppID)
		if err != nil || app == nil {
			continue
		}
		h.event(a.AppID, a.ID, nil, db.MobileEvent{Kind: "note", Text: "ARCANE was restarted. The assessment goes on"})
		h.start(app, a)
		time.Sleep(50 * time.Millisecond) // keeps the order of the queue
	}
}

// ── the runner ───────────────────────────────────────────────────────────────

func (r *mobRun) main() {
	h := r.h
	defer func() {
		h.mu.Lock()
		delete(h.runs, r.id)
		if h.active == r {
			h.active = nil
		}
		for i, x := range h.queue {
			if x == r {
				h.queue = append(h.queue[:i], h.queue[i+1:]...)
				break
			}
		}
		h.mu.Unlock()
		h.lease.release(fmt.Sprintf("baseline:%d", r.id))
		h.lease.release(fmt.Sprintf("login:%d", r.id))
		close(r.done)
	}()
	phase, detail, err := r.steps()
	if h.ctx().Err() != nil {
		return // ARCANE is closing: the next start goes on from here
	}
	cause := context.Cause(r.ctx)
	if err != nil && cause != nil && !errors.Is(cause, context.Canceled) {
		err = cause
	}
	switch {
	case errors.Is(cause, errMobStopped):
		phase, detail = "stopped", "Stopped by the operator"
	case errors.Is(err, errMobTaskGone):
		phase, detail = "stopped", "The task was deleted"
	case err != nil:
		phase, detail = "error", clip(mobRedact(err.Error(), r.secrets()), 500)
	}
	r.finish(phase, detail)
}

func (r *mobRun) steps() (string, string, error) {
	if err := r.waitStatic(); err != nil {
		return "", "", err
	}
	r.mu.Lock()
	cfg, st := r.a.Config, r.a.State
	r.mu.Unlock()
	if cfg.Mode == "static" {
		if err := r.startTask(); err != nil {
			return "", "", err
		}
		r.phase("static", "Agents are reading the code")
		return r.watch("static", "Agents are reading the code")
	}
	if err := r.takeDevice(); err != nil {
		return "", "", err
	}
	if err := r.prepare(); err != nil {
		return "", "", err
	}
	if !st.BaselineDone {
		r.phase("explore", "Looking at the app before the agents start")
		if err := r.baseline(); err != nil && r.ctx.Err() == nil {
			r.event("error", "The first look at the app did not finish: %v", err)
		}
		if r.ctx.Err() != nil {
			return "", "", r.ctx.Err()
		}
		r.update(func(s *db.MobileAssessState) { s.BaselineDone = true })
	}
	if err := r.startTask(); err != nil {
		return "", "", err
	}
	if cfg.Login != "none" {
		r.mu.Lock()
		state := r.a.State.Login
		have := len(r.a.State.Accounts)
		r.mu.Unlock()
		if state == "" || state == "waiting" || (state == "done" && have < cfg.Accounts) {
			r.signInAll()
		}
	}
	return r.watch("dynamic", "Agents are testing on the device")
}

func (r *mobRun) waitStatic() error {
	h := r.h
	said := false
	for {
		app, err := h.pg().GetMobileApp(r.ctx, r.appID)
		if err != nil {
			return err
		}
		if app == nil {
			return errors.New("the app is gone")
		}
		r.app = app
		switch app.StaticState {
		case "done":
			var rep mobile.StaticReport
			if json.Unmarshal(app.Report, &rep) == nil {
				r.report = &rep
			}
			return nil
		case "error":
			if app.Package == "" {
				return fmt.Errorf("the static analysis failed: %s", app.StaticError)
			}
			r.event("error", "The static analysis failed, so the agents test without it: %s", app.StaticError)
			return nil
		}
		if !said {
			said = true
			r.phase("static", "Reading the app's code")
		}
		if h.pause(r.ctx, h.tm.poll); r.ctx.Err() != nil {
			return r.ctx.Err()
		}
	}
}

// takeDevice waits until no other assessment uses the device.
func (r *mobRun) takeDevice() error {
	h := r.h
	h.mu.Lock()
	h.queue = append(h.queue, r)
	h.mu.Unlock()
	told := int64(0)
	for {
		h.mu.Lock()
		busy := h.active
		if busy == nil && h.queue[0] == r {
			h.active, h.queue = r, h.queue[1:]
			h.mu.Unlock()
			return nil
		}
		if busy == nil {
			busy = h.queue[0]
		}
		h.mu.Unlock()
		if busy.id != told {
			told = busy.id
			r.phase("install", fmt.Sprintf("Queued: the device is testing %s", nz(busy.app.Name, busy.app.FileName)))
		}
		if h.pause(r.ctx, h.tm.poll); r.ctx.Err() != nil {
			return r.ctx.Err()
		}
	}
}

// prepare starts the device, installs the app and saves the clean state. After
// a restart of ARCANE it restores the last state instead.
func (r *mobRun) prepare() error {
	d := r.h.device()
	if d == nil {
		return errors.New("this build has no managed Android emulator")
	}
	r.mu.Lock()
	st := r.a.State
	r.mu.Unlock()
	if d.Status().State != mobile.StateReady {
		r.phase("install", "Starting the Android device")
		if err := r.boot(d); err != nil {
			return err
		}
	}
	if err := d.SetRecording(r.ctx, true); err != nil {
		r.event("error", "Traffic recording is not available: %v", err)
	}
	if st.Installed {
		if err := r.h.restore(r.ctx, d, r.assessment(), r.bestState()); err == nil {
			return nil
		} else if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		// The saved state is gone with the device's disk: begin again.
		r.update(func(s *db.MobileAssessState) { s.Installed, s.Accounts, s.Current = false, nil, "" })
		if st.Login == "done" {
			r.update(func(s *db.MobileAssessState) { s.Login = "" })
		}
	}
	r.phase("install", "Installing the app")
	had, _ := mobInstalled(r.ctx, d, r.app.Package)
	if had && r.assessment().Config.Login != "none" {
		// Data of an earlier test would pass for a first start, or for a sign-in.
		if err := d.ClearData(r.ctx, r.app.Package); err != nil {
			return fmt.Errorf("the data of an earlier test could not be removed: %w", err)
		}
	} else if had {
		r.event("note", "The app was on the device already, so its data and any session in it were kept")
	}
	if err := r.h.installApp(r.ctx, d, r.app); err != nil {
		return fmt.Errorf("the app could not be installed: %w", err)
	}
	if err := d.SaveSnapshot(r.ctx, "clean"); err != nil {
		r.event("error", "The clean state could not be saved: %v", err)
	}
	r.update(func(s *db.MobileAssessState) { s.Installed, s.Current = true, "clean" })
	r.event("tool", "Installed %s and saved the device state \"clean\"", r.app.Package)
	return nil
}

func (r *mobRun) boot(d mobile.Device) error {
	ctx, cancel := context.WithTimeout(r.ctx, 6*time.Minute)
	defer cancel()
	if err := d.Boot(ctx); err != nil {
		return fmt.Errorf("the Android device did not start: %w", err)
	}
	return nil
}

func (r *mobRun) assessment() *db.MobileAssessment {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := *r.a
	return &c
}

// bestState is the saved state to go back to after a crash.
func (r *mobRun) bestState() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.a.State.Current != "" {
		return r.a.State.Current
	}
	if len(r.a.State.Accounts) > 0 {
		return r.a.State.Accounts[0]
	}
	return "clean"
}

func (r *mobRun) update(f func(*db.MobileAssessState)) {
	r.mu.Lock()
	f(&r.a.State)
	st := r.a.State
	r.mu.Unlock()
	if err := r.h.pg().SaveMobileState(context.WithoutCancel(r.ctx), r.id, st); err != nil {
		log.Printf("[mobile] save state: %v", err)
	}
}

func (r *mobRun) phase(phase, detail string) {
	r.mu.Lock()
	if r.ended { // a sign-in or a tool that was still under way
		r.mu.Unlock()
		return
	}
	r.ended = phase == "done" || phase == "stopped" || phase == "error"
	changed := r.a.Phase != phase
	same := !changed && r.a.PhaseDetail == detail
	r.a.Phase, r.a.PhaseDetail = phase, detail
	r.mu.Unlock()
	if same {
		return
	}
	if err := r.h.pg().SetMobilePhase(context.WithoutCancel(r.ctx), r.id, phase, detail); err != nil {
		log.Printf("[mobile] phase: %v", err)
	}
	if changed {
		r.event("phase", "%s", detail)
	}
}

func (r *mobRun) event(kind, format string, a ...any) {
	r.eventShot(kind, "", "", format, a...)
}

func (r *mobRun) eventShot(kind, shot, gif, format string, a ...any) {
	r.h.event(r.appID, r.id, r.secrets(), db.MobileEvent{Kind: kind, Text: fmt.Sprintf(format, a...), Screenshot: shot, Clip: gif})
}

func (r *mobRun) secrets() []mobSecret {
	return r.h.secretsOf(context.Background(), nil, r.taskID)
}

// call lets the runner use the same helpers as the tools.
func (r *mobRun) call(kind, label string) *mobCall {
	key := fmt.Sprintf("%s:%d", kind, r.id)
	return &mobCall{h: r.h, app: r.app, report: r.report, taskID: r.taskID, assess: r.assessment(),
		who: mobHolder{key: key, label: label}, se: r.h.session(key), secrets: r.secrets()}
}

func (r *mobRun) task() (*Task, bool) { return r.h.s.m.Task(strconv.FormatInt(r.taskID, 10)) }

// startTask lets the agents begin. After a restart the task may still be on its
// way in, so wait for it.
func (r *mobRun) startTask() error {
	r.mu.Lock()
	started := r.a.State.TaskStarted
	r.mu.Unlock()
	if started {
		return nil
	}
	var t *Task
	for i := 0; ; i++ {
		var ok bool
		if t, ok = r.task(); ok {
			break
		}
		if i > 60 {
			return errMobTaskGone
		}
		if r.h.pause(r.ctx, r.h.tm.poll); r.ctx.Err() != nil {
			return r.ctx.Err()
		}
	}
	lc := t.lifecycleSnapshot()
	if lc.Paused {
		if _, err := r.h.s.admitPausedTask(t); err != nil {
			return fmt.Errorf("the task could not be started: %w", err)
		}
	}
	r.update(func(s *db.MobileAssessState) { s.TaskStarted = true })
	return nil
}

// watch follows the task until it ends, keeps the device alive for it, and
// keeps the progress line up to date.
func (r *mobRun) watch(phase, detail string) (string, string, error) {
	h := r.h
	for {
		if r.ctx.Err() != nil {
			return "", "", r.ctx.Err()
		}
		p, err := h.pg().PeekTask(r.ctx, r.taskID)
		if err == nil {
			switch {
			case !p.Exists:
				return "", "", errMobTaskGone
			case p.Status == "timeout":
				return "done", "Time limit reached", nil
			case p.Status == "failed":
				return "", "", errors.New("the task failed: its log on the Tasks page says why")
			case p.Status == "done":
				return "done", "Finished", nil
			}
			line := detail
			t, ok := r.task()
			switch {
			case p.Paused:
				line = "Paused: continue the task to go on"
			case p.Queued:
				line = "Waiting for a free task slot or a language model"
			case ok && !h.s.engine.ReadyFor(t):
				line = "Waiting for a language model: set one up in Settings"
			default:
				line = detail + r.progress()
			}
			r.phase(phase, line)
			if phase == "dynamic" && !p.Paused {
				if d := h.device(); d != nil && (d.Status().State == mobile.StateStopped || d.Status().State == mobile.StateError) {
					if err := h.recover(r.ctx, d); err != nil && !errors.Is(err, errMobReboot) && r.ctx.Err() == nil {
						return "", "", err
					}
				}
			}
		}
		h.pause(r.ctx, h.tm.watch)
	}
}

func (r *mobRun) progress() string {
	rows, err := r.h.checklist(r.ctx, r.id)
	if err != nil {
		return ""
	}
	n := 0
	for _, x := range rows {
		if x.Status != "untested" {
			n++
		}
	}
	return fmt.Sprintf(": %d of %d checks done", n, len(rows))
}

// recoverDevice restarts a device that went down during the assessment and puts
// it back to the last saved state.
func (r *mobRun) recoverDevice(ctx context.Context, d mobile.Device) error {
	r.mu.Lock()
	n := r.a.State.Reboots + 1
	r.mu.Unlock()
	if n > mobMaxReboots {
		err := fmt.Errorf("the Android device stopped %d times, so the assessment ends here", n)
		r.cancel(err)
		return err
	}
	r.update(func(s *db.MobileAssessState) { s.Reboots = n })
	r.event("error", "The Android device stopped (%s). Starting it again", nz(d.Status().Error, "no reason given"))
	if err := r.boot(d); err != nil {
		return err
	}
	name := r.bestState()
	if err := r.h.restore(ctx, d, r.assessment(), name); err != nil {
		r.event("error", "The saved state %q could not be restored: %v. Installing the app again", name, err)
		if err := r.h.installApp(ctx, d, r.app); err != nil {
			return err
		}
	}
	r.event("note", "The device is back, with the state %q", name)
	return errMobReboot
}

// restore loads a saved state. "logged-in" and "account-a" are the same state.
func (h *mobHub) restore(ctx context.Context, d mobile.Device, a *db.MobileAssessment, name string) error {
	list, err := d.Snapshots(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, x := range list {
		have[x.Name] = true
	}
	if !have[name] {
		if alias := map[string]string{"logged-in": "account-a", "account-a": "logged-in"}[name]; have[alias] {
			name = alias
		} else {
			return fmt.Errorf("it was not saved")
		}
	}
	rec := d.Status().Recording
	if err := d.LoadSnapshot(ctx, name); err != nil {
		return err
	}
	if rec && !d.Status().Recording {
		_ = d.SetRecording(ctx, true)
	}
	h.mu.Lock()
	run := h.active
	h.mu.Unlock()
	if run != nil && a != nil && run.id == a.ID && mobReservedSnap(name) {
		run.update(func(s *db.MobileAssessState) { s.Current = name })
	}
	return nil
}

// ── the end ──────────────────────────────────────────────────────────────────

// finish completes the checklist and the report whatever ended the run, and
// takes back what testing put on the device.
func (r *mobRun) finish(phase, detail string) {
	h := r.h
	ctx, cancel := context.WithTimeout(h.ctx(), 2*time.Minute)
	defer cancel()
	if t, ok := r.task(); ok {
		lc := t.lifecycleSnapshot()
		if !lc.Paused && !isTerminalStatus(lc.Status) {
			if _, err := h.s.applyTaskControl(t, "pause"); err != nil {
				log.Printf("[mobile] pause task: %v", err)
			}
		}
	}
	reason := map[string]string{"done": "when the assessment finished", "stopped": "before it was stopped", "error": "before the assessment ended with an error"}[phase]
	if strings.HasPrefix(detail, "Time limit") {
		reason = "before the time was up"
	}
	h.settleChecks(ctx, r.assessment(), reason)
	if r.assessment().Config.Mode == "full" {
		r.cleanUp(ctx)
	}
	refs, _ := h.pg().TaskFindingRefs(ctx, r.taskID)
	r.update(func(s *db.MobileAssessState) { s.StopReason = detail })
	r.phase(phase, detail)
	h.s.alertOperator(fmt.Sprintf("Mobile assessment of %s: %s", nz(r.app.Name, r.app.FileName), detail),
		fmt.Sprintf("%d findings. The checklist and the report are ready.", len(refs)), "low", "/function/mobile")
}

// settleChecks links findings to the controls they fail and says of every
// control nobody tested that this is so.
func (h *mobHub) settleChecks(ctx context.Context, a *db.MobileAssessment, reason string) {
	refs, err := h.pg().TaskFindingRefs(ctx, a.TaskID)
	if err != nil {
		return
	}
	have, err := h.pg().MobileChecks(ctx, a.ID)
	if err != nil {
		return
	}
	by := map[string][]db.TaskFindingRef{}
	for _, f := range refs {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingDuplicate {
			continue
		}
		linked := false
		for _, c := range have {
			for _, id := range c.FindingIDs {
				linked = linked || id == f.ID
			}
		}
		if id := masvsOf(f); id != "" && !linked {
			by[id] = append(by[id], f)
		}
	}
	for id, fs := range by {
		row := have[id]
		row.CheckID, row.Status = id, "fail"
		var names []string
		row.FindingIDs = nil
		for _, f := range fs {
			row.FindingIDs = append(row.FindingIDs, f.ID)
			names = append(names, f.Name)
		}
		if row.Note == "" || have[id].Status != "fail" {
			row.Note = "Failed because of: " + clip(strings.Join(names, "; "), 1000)
		}
		row.Source = "finding"
		_ = h.pg().SaveMobileCheck(ctx, a.ID, row)
	}
	have, err = h.pg().MobileChecks(ctx, a.ID)
	if err != nil {
		return
	}
	for _, c := range masvsControls {
		if x, ok := have[c.ID]; !ok || (x.Status == "untested" && x.Note == "") {
			_ = h.pg().SaveMobileCheck(ctx, a.ID, db.MobileCheck{CheckID: c.ID, Status: "untested", Note: "Not tested " + reason, Source: "runner"})
		}
	}
}

// cleanUp removes the test attacker, planted files and hooks, gives control
// back, and names whatever is left.
func (r *mobRun) cleanUp(ctx context.Context) {
	h, d := r.h, r.h.device()
	if d == nil {
		return
	}
	d.SetControl(mobile.ActorAgent, "")
	if h.hook(r.appID) != nil {
		h.setHook(r.appID, nil)
	}
	left := []string{}
	r.mu.Lock()
	files := append([]string(nil), r.a.State.LeftBehind...)
	att := r.a.State.Attacker
	r.mu.Unlock()
	if d.Status().State != mobile.StateReady {
		if att {
			left = append(left, "the test attacker app "+mobile.AttackerPackage)
		}
		left = append(left, files...)
		if len(left) > 0 {
			r.event("note", "The device is off, so this is still on it: %s", strings.Join(left, ", "))
		}
		return
	}
	_ = d.ForceStop(ctx, r.app.Package) // ends hooks that stayed on
	if ok, err := mobInstalled(ctx, d, mobile.AttackerPackage); err == nil && ok {
		if err := d.Uninstall(ctx, mobile.AttackerPackage); err != nil {
			left = append(left, "the test attacker app "+mobile.AttackerPackage)
		}
	}
	for _, f := range files {
		if res, err := d.Shell(ctx, "rm -f "+mobQuote(f)); err != nil || res.Code != 0 {
			left = append(left, f)
		}
	}
	if ok, err := mobInstalled(ctx, d, r.app.Package); err == nil && ok {
		left = append(left, "the tested app itself with its data")
	}
	if l, err := d.Snapshots(ctx); err == nil && len(l) > 0 {
		var names []string
		for _, x := range l {
			names = append(names, x.Name)
		}
		left = append(left, "the saved device states "+strings.Join(names, ", "))
	}
	r.update(func(s *db.MobileAssessState) { s.Attacker, s.LeftBehind = false, nil })
	if len(left) > 0 {
		r.event("note", "Cleaned up. Still on the device: %s", strings.Join(left, "; "))
	} else {
		r.event("note", "Cleaned up: nothing of the test is left on the device")
	}
}

// stopAssessment ends the app's assessment. The checklist and report are still
// completed.
func (h *mobHub) stopAssessment(ctx context.Context, appID int64) error {
	a, err := h.pg().LatestMobileAssessment(ctx, appID)
	if err != nil {
		return err
	}
	if !a.Active() {
		return &mobErr{409, "no assessment is running for this app"}
	}
	h.mu.Lock()
	r := h.runs[a.ID]
	h.mu.Unlock()
	if r == nil { // its runner is gone, so close it here
		h.settleChecks(ctx, a, "before it was stopped")
		if t, ok := h.s.m.Task(strconv.FormatInt(a.TaskID, 10)); ok && !t.lifecycleSnapshot().Paused && !isTerminalStatus(t.lifecycleSnapshot().Status) {
			_, _ = h.s.applyTaskControl(t, "pause")
		}
		return h.pg().SetMobilePhase(ctx, a.ID, "stopped", "Stopped by the operator")
	}
	r.cancel(errMobStopped)
	select {
	case <-r.done:
	case <-ctx.Done():
	case <-time.After(20 * time.Second):
	}
	return nil
}

// ── installing ───────────────────────────────────────────────────────────────

var mobABIRe = regexp.MustCompile(`(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)`)

// installApp installs the APK, or the parts of a bundle that fit the device.
func (h *mobHub) installApp(ctx context.Context, d mobile.Device, app *db.MobileApp) error {
	dir := h.appDir(app.ID)
	files, err := mobInstallSet(dir, d.Status().ABIs)
	if err != nil {
		return err
	}
	ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := d.Install(ictx, files...); err != nil {
		return err
	}
	obbs, _ := filepath.Glob(filepath.Join(dir, "obb", "*.obb"))
	for _, p := range obbs {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := d.WriteFile(ctx, "/sdcard/Android/obb/"+app.Package+"/"+filepath.Base(p), data); err != nil {
			return fmt.Errorf("the app's data file %s could not be copied: %w", filepath.Base(p), err)
		}
	}
	return nil
}

// mobInstallSet lists the APK files to install. Of a split app, native code for
// processors the device does not have is left out.
func mobInstallSet(dir, abis string) ([]string, error) {
	base := filepath.Join(dir, "base.apk")
	if _, err := os.Stat(base); err != nil {
		return nil, errors.New("the uploaded file is gone: upload the app again")
	}
	splits, _ := filepath.Glob(filepath.Join(dir, "split_*.apk"))
	want := strings.ReplaceAll(abis, "-", "_")
	fits := false
	for _, p := range splits {
		if m := mobABIRe.FindString(filepath.Base(p)); m != "" && mobABIIn(want, m) {
			fits = true
		}
	}
	out := []string{base}
	for _, p := range splits {
		if m := mobABIRe.FindString(filepath.Base(p)); m != "" && fits && !mobABIIn(want, m) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func mobABIIn(list, abi string) bool {
	for _, x := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if x == abi {
			return true
		}
	}
	return false
}

// mobHTTPCode picks the status for an error.
func mobHTTPCode(err error) int {
	var he *mobErr
	if errors.As(err, &he) {
		return he.code
	}
	return http.StatusInternalServerError
}
