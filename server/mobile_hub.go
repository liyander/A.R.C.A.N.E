package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/intercept"
	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// The mobile hub joins ARCANE's one managed Android device, the static analyzer
// and the test attacker app with tasks and agents. It hands the shared screen to
// one worker at a time, keeps every tool on the app under test, and runs the
// assessments (mobile_assess.go).

// mobTiming holds the waits, so tests do not have to sit through them.
type mobTiming struct {
	leaseWait    time.Duration // how long a tool waits for the screen
	leaseIdle    time.Duration // a holder that does nothing this long loses it
	leaseTurn    time.Duration // a holder keeps it this long while others wait
	leaseGap     time.Duration // while others wait, a pause this long ends the turn
	operatorWait time.Duration // how long a tool waits while the operator drives
	poll         time.Duration
	settle       time.Duration // pause after a gesture before reading the screen
	watch        time.Duration // how often the runner looks at its task
	baselineMax  time.Duration
	loginWait    time.Duration // 0 = the setting
}

var mobDefaultTiming = mobTiming{
	leaseWait: 60 * time.Second, leaseIdle: 2 * time.Minute, leaseTurn: 90 * time.Second, leaseGap: 25 * time.Second, operatorWait: 90 * time.Second,
	poll: 500 * time.Millisecond, settle: 700 * time.Millisecond, watch: 3 * time.Second,
	baselineMax: 12 * time.Minute,
}

type mobHub struct {
	s  *Server
	tm mobTiming

	// Set by tests; otherwise the managed device, analyzer and attacker are used.
	dev mobile.Device
	an  mobile.Analyzer
	atk mobile.Attacker

	lease mobLease
	opMu  sync.Mutex // one device gesture at a time

	mu       sync.Mutex
	runs     map[int64]*mobRun // running assessments by assessment id
	active   *mobRun           // the one that owns the device
	queue    []*mobRun         // the ones that wait for it, in order
	sessions map[string]*mobSession
	storage  map[string]*mobStorageState // app id + name → saved storage state
	links    map[int64]mobLink           // task id → its app, cached
	convApp  map[int64]int64             // conversation → the app it works on
	webTest  time.Time                   // a test page is open in the device's browser until then
	analyses map[int64]context.CancelFunc
	reading  chan struct{} // one app is read at a time
	catchUp  sync.Mutex
	hooks    map[int64]*mobHook // the running or last monitor per app
	markers  map[int64]string   // the planted secret per app
	recovers sync.Mutex
	// While the operator signs in, logs and recordings are not for agents.
	quietFrom, quietTo time.Time
}

type mobLink struct {
	appID        int64
	assessmentID int64
	at           time.Time
}

var mobHubs sync.Map // *Server → *mobHub

func (s *Server) mob() *mobHub {
	if v, ok := mobHubs.Load(s); ok {
		return v.(*mobHub)
	}
	h := &mobHub{s: s, tm: mobDefaultTiming, runs: map[int64]*mobRun{}, hooks: map[int64]*mobHook{}, markers: map[int64]string{},
		sessions: map[string]*mobSession{}, storage: map[string]*mobStorageState{}, links: map[int64]mobLink{},
		convApp: map[int64]int64{}, analyses: map[int64]context.CancelFunc{}, reading: make(chan struct{}, 1)}
	h.lease.h = h
	v, _ := mobHubs.LoadOrStore(s, h)
	return v.(*mobHub)
}

func (h *mobHub) device() mobile.Device {
	if h.dev != nil {
		return h.dev
	}
	return h.s.mobileDevice()
}

func (h *mobHub) analyzer() mobile.Analyzer {
	if h.an != nil {
		return h.an
	}
	return h.s.mobileAnalyzer()
}

func (h *mobHub) attacker() mobile.Attacker {
	if h.atk != nil {
		return h.atk
	}
	return h.s.mobileAttacker()
}

func (h *mobHub) pg() *db.DB {
	if h.s.m == nil {
		return nil
	}
	return h.s.m.pg
}

// ctx is the application's lifetime.
func (h *mobHub) ctx() context.Context {
	if h.s.ctx != nil {
		return h.s.ctx
	}
	return context.Background()
}

func (h *mobHub) dir() string {
	if h.s.m == nil {
		return ""
	}
	return filepath.Join(h.s.m.dir, "mobile", "apps")
}

// ── the screen lease ─────────────────────────────────────────────────────────

// mobHolder names who uses the screen.
type mobHolder struct {
	key   string // "intent:12", "conv:3", "baseline:1", "login:1"
	label string // "the worker on intent #12 (Test the login form)"
}

// mobLease gives the one screen to one worker at a time, first come first
// served. A holder keeps it between calls, so a flow of taps cannot be
// interleaved with another worker's, and loses it when its intent ends, when it
// does nothing for a while, or when it lets go. While others wait, its turn also
// ends after leaseTurn, between two calls; it is told so at its next one.
type mobLease struct {
	h       *mobHub
	mu      sync.Mutex
	holder  mobHolder
	since   time.Time
	last    time.Time
	busy    int
	waiting []string
	urgent  string               // the sign-in handoff goes before everybody else
	want    map[string]time.Time // who was turned away lately, and still wants it
	lost    map[string]time.Time // whose turn ended although it was not done
}

type mobBusyError struct {
	holder mobHolder
	since  time.Time
	ahead  int
}

func (e *mobBusyError) Error() string {
	who := nz(e.holder.label, "another worker")
	msg := fmt.Sprintf("The device screen is in use by %s since %s", who, e.since.Format("15:04:05"))
	if e.ahead > 0 {
		msg += fmt.Sprintf(" and %d more wait before you", e.ahead)
	}
	return msg + ". Do work that needs no screen now (mobile_static, mobile_storage, mobile_logs), then try again."
}

// freeLocked drops a holder that is finished or idle. Call with mu held.
func (l *mobLease) freeLocked(now time.Time) {
	if l.holder.key == "" || l.busy > 0 {
		return
	}
	if l.urgent != "" && l.urgent != l.holder.key {
		l.holder = mobHolder{}
		return
	}
	if t := l.h.tm; t.leaseTurn > 0 && l.wantedLocked(now) && (now.Sub(l.since) > t.leaseTurn || now.Sub(l.last) > t.leaseGap) {
		if l.lost == nil {
			l.lost = map[string]time.Time{}
		}
		l.lost[l.holder.key] = now
		l.holder = mobHolder{}
		return
	}
	if now.Sub(l.last) > l.h.tm.leaseIdle || (now.Sub(l.last) > l.h.tm.poll && !l.h.holderAlive(l.holder.key)) {
		l.holder = mobHolder{}
	}
}

// wantedLocked says whether somebody other than the holder wants the screen: in
// the queue now, or turned away a moment ago and likely to come back.
func (l *mobLease) wantedLocked(now time.Time) bool {
	for _, k := range l.waiting {
		if k != l.holder.key {
			return true
		}
	}
	for k, t := range l.want {
		if now.Sub(t) > l.h.tm.leaseTurn {
			delete(l.want, k)
		} else if k != l.holder.key {
			return true
		}
	}
	return false
}

// lostTurn says, once, that somebody else had the screen since key used it.
func (l *mobLease) lostTurn(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.lost[key]
	delete(l.lost, key)
	return ok
}

// acquire takes the screen for who, waiting up to wait. The returned function
// ends this use; the holder keeps the screen for its next call.
func (l *mobLease) acquire(ctx context.Context, who mobHolder, wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	queued := false
	leave := func() {
		if queued {
			for i, k := range l.waiting {
				if k == who.key {
					l.waiting = append(l.waiting[:i], l.waiting[i+1:]...)
					break
				}
			}
		}
	}
	for {
		l.mu.Lock()
		now := time.Now()
		l.freeLocked(now)
		mine := l.urgent == "" && (l.holder.key == who.key || (l.holder.key == "" && (len(l.waiting) == 0 || l.waiting[0] == who.key)))
		if mine || (l.urgent == who.key && (l.holder.key == "" || l.holder.key == who.key)) {
			if l.holder.key != who.key {
				l.since = now
			}
			leave()
			delete(l.want, who.key)
			l.holder, l.last = who, now
			l.busy++
			l.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					l.mu.Lock()
					if l.holder.key == who.key && l.busy > 0 {
						l.busy--
						l.last = time.Now()
					}
					l.mu.Unlock()
				})
			}, nil
		}
		if !queued {
			queued = true
			l.waiting = append(l.waiting, who.key)
		}
		if !now.Before(deadline) || ctx.Err() != nil {
			e := &mobBusyError{holder: l.holder, since: l.since}
			for _, k := range l.waiting {
				if k == who.key {
					break
				}
				e.ahead++
			}
			leave()
			if ctx.Err() == nil {
				if l.want == nil {
					l.want = map[string]time.Time{}
				}
				l.want[who.key] = now
			}
			l.mu.Unlock()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, e
		}
		l.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(l.h.tm.poll):
		}
	}
}

// acquireFirst takes the screen before everybody who waits, as soon as the
// holder's current action is over.
func (l *mobLease) acquireFirst(ctx context.Context, who mobHolder, wait time.Duration) (func(), error) {
	l.mu.Lock()
	l.urgent = who.key
	l.mu.Unlock()
	done, err := l.acquire(ctx, who, wait)
	l.mu.Lock()
	if l.urgent == who.key {
		l.urgent = ""
	}
	l.mu.Unlock()
	return done, err
}

// release lets go of the screen if key holds it.
func (l *mobLease) release(key string) {
	l.mu.Lock()
	if l.holder.key == key {
		l.holder, l.busy = mobHolder{}, 0
	}
	l.mu.Unlock()
}

func (l *mobLease) current() mobHolder {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.freeLocked(time.Now())
	return l.holder
}

// holderAlive says whether the work behind a lease key is still going on.
func (h *mobHub) holderAlive(key string) bool {
	kind, id, _ := strings.Cut(key, ":")
	switch kind {
	case "intent":
		n, _ := strconv.ParseInt(id, 10, 64)
		pg := h.pg()
		if n <= 0 || pg == nil {
			return true
		}
		var state string
		if err := pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, n).Scan(&state); err != nil {
			return false
		}
		return state == "running"
	case "baseline", "login":
		n, _ := strconv.ParseInt(id, 10, 64)
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.runs[n] != nil
	}
	return true
}

// ── callers ──────────────────────────────────────────────────────────────────

// mobSession is what one agent run saw last on the device.
type mobSession struct {
	mu       sync.Mutex
	tree     []mobile.UINode // the numbered elements the agent was shown
	seen     map[string]bool // what was on that screen, to mark what is new
	secure   bool
	lastLogs time.Time
	lastAct  string
	repeats  int
	attack   *mobAttackRun // the last run of the test attacker
	used     time.Time
}

func (h *mobHub) session(key string) *mobSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	se := h.sessions[key]
	if se == nil {
		for k, v := range h.sessions { // drop runs that ended long ago
			if time.Since(v.used) > 2*time.Hour {
				delete(h.sessions, k)
			}
		}
		se = &mobSession{}
		h.sessions[key] = se
	}
	se.used = time.Now()
	return se
}

// mobCall is one tool call: who calls, and the app it may act on.
type mobCall struct {
	h       *mobHub
	app     *db.MobileApp
	report  *mobile.StaticReport
	taskID  int64
	intent  int64
	assess  *db.MobileAssessment // the assessment behind the task, or nil
	who     mobHolder
	se      *mobSession
	secrets []mobSecret // what must not leave the tools in clear
}

type mobSecret struct {
	value string
	name  string
}

var errMobNoApp = errors.New("no mobile app is linked to this task")

// link returns the app a task tests, 0 when it is not a mobile task.
func (h *mobHub) link(ctx context.Context, taskID int64) mobLink {
	if taskID <= 0 || h.pg() == nil {
		return mobLink{}
	}
	h.mu.Lock()
	l, ok := h.links[taskID]
	h.mu.Unlock()
	// A task never changes its app, but "none" may only mean "not yet".
	if ok && (l.appID > 0 || time.Since(l.at) < 5*time.Second) {
		return l
	}
	a, err := h.pg().MobileAssessmentByTask(ctx, taskID)
	if err != nil {
		return mobLink{}
	}
	l = mobLink{at: time.Now()}
	if a != nil {
		l.appID, l.assessmentID = a.AppID, a.ID
	}
	h.mu.Lock()
	h.links[taskID] = l
	h.mu.Unlock()
	return l
}

// caller finds out who calls and which app the call is about. Inside a task it
// is always the task's app; the copilot and the assistant name one, or go on
// with the one they used before.
func (h *mobHub) caller(ctx context.Context, appID int64) (*mobCall, error) {
	pg := h.pg()
	if pg == nil {
		return nil, errors.New("the database is not configured")
	}
	c := &mobCall{h: h}
	ri := agent.RunInfoFrom(ctx)
	c.taskID, c.intent = toolTaskID(ctx), ri.IntentID
	conv := intercept.ConvIDFromContext(ctx)
	switch {
	case c.intent > 0:
		c.who = mobHolder{key: fmt.Sprintf("intent:%d", c.intent), label: fmt.Sprintf("the worker on intent #%d", c.intent)}
	case ri.SessionID != "":
		c.who = mobHolder{key: "conv:" + ri.SessionID, label: "the assistant in a chat"}
	case conv > 0:
		c.who = mobHolder{key: fmt.Sprintf("conv:conv-%d", conv), label: "the assistant in a chat"}
	default:
		c.who = mobHolder{key: fmt.Sprintf("task:%d", c.taskID), label: fmt.Sprintf("an agent of task #%d", c.taskID)}
	}
	if c.taskID > 0 {
		l := h.link(ctx, c.taskID)
		if l.appID == 0 {
			return nil, errMobNoApp
		}
		if appID > 0 && appID != l.appID {
			return nil, fmt.Errorf("this task tests app #%d: other apps are out of bounds", l.appID)
		}
		appID = l.appID
		c.assess, _ = pg.GetMobileAssessment(ctx, l.assessmentID)
	} else {
		convKey := conv
		if convKey == 0 {
			convKey, _ = strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
		}
		h.mu.Lock()
		if appID == 0 {
			appID = h.convApp[convKey]
		}
		if appID == 0 && h.active != nil {
			appID = h.active.appID
		}
		h.mu.Unlock()
		if appID == 0 {
			apps, err := pg.ListMobileApps(ctx)
			if err != nil {
				return nil, err
			}
			switch len(apps) {
			case 0:
				return nil, errors.New("no app is uploaded yet: ask the operator to add an APK on the Mobile testing page")
			case 1:
				appID = apps[0].ID
			default:
				var b strings.Builder
				for i, a := range apps {
					if i == 12 {
						b.WriteString(", …")
						break
					}
					if i > 0 {
						b.WriteString(", ")
					}
					fmt.Fprintf(&b, "%d = %s", a.ID, nz(a.Name, a.FileName))
				}
				return nil, fmt.Errorf("several apps are uploaded, so add app_id: %s", b.String())
			}
		}
		h.mu.Lock()
		h.convApp[convKey] = appID
		h.mu.Unlock()
		c.assess, _ = pg.LatestMobileAssessment(ctx, appID)
	}
	app, err := pg.GetMobileApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, fmt.Errorf("there is no app #%d: use mobile_app with action list", appID)
	}
	if app.Deleted {
		return nil, errors.New("the operator deleted this app, so it can no longer be tested")
	}
	c.app = app
	if len(app.Report) > 0 {
		var r mobile.StaticReport
		if json.Unmarshal(app.Report, &r) == nil {
			c.report = &r
		}
	}
	c.se = h.session(c.who.key)
	c.secrets = h.secretsOf(ctx, c.assess, c.taskID)
	return c, nil
}

// secretsOf lists the passwords of the assessment's test accounts.
func (h *mobHub) secretsOf(ctx context.Context, a *db.MobileAssessment, taskID int64) []mobSecret {
	if taskID == 0 && a != nil {
		taskID = a.TaskID
	}
	if taskID == 0 || h.pg() == nil {
		return nil
	}
	accs, err := h.pg().ListTaskAccounts(ctx, taskID)
	if err != nil {
		return nil
	}
	var out []mobSecret
	for _, acc := range accs {
		if len(acc.Password) >= 4 {
			out = append(out, mobSecret{value: acc.Password, name: "[password of test account " + acc.Label + "]"})
		}
	}
	return out
}

func mobRedact(text string, secrets []mobSecret) string {
	for _, x := range secrets {
		if x.value == "" {
			continue
		}
		text = strings.ReplaceAll(text, x.value, x.name)
		if q := mobShellQuoteText(x.value); q != x.value {
			text = strings.ReplaceAll(text, q, x.name)
		}
		if b, err := json.Marshal(x.value); err == nil {
			if e := strings.Trim(string(b), `"`); e != x.value {
				text = strings.ReplaceAll(text, e, x.name)
			}
		}
	}
	return text
}

func (c *mobCall) pkg() string { return c.app.Package }

// ── device readiness ─────────────────────────────────────────────────────────

// ready returns the device once it runs, and refuses it to a caller whose app
// does not own it right now. During an assessment a stopped emulator is started
// again and put back to its last saved state.
func (h *mobHub) ready(ctx context.Context, c *mobCall) (mobile.Device, error) {
	d := h.device()
	if d == nil {
		return nil, errors.New("this build has no managed Android emulator")
	}
	if c != nil {
		h.mu.Lock()
		run := h.active
		h.mu.Unlock()
		if run != nil && run.appID != c.app.ID {
			return nil, fmt.Errorf("the device is busy with the assessment of app #%d. Work on mobile_static for now, or wait until it ends", run.appID)
		}
		if c.taskID > 0 && c.assess != nil && c.assess.Config.Mode == "static" {
			return nil, errors.New("this is a static assessment: there is no device. Work with mobile_static")
		}
		if run == nil && c.assess != nil && c.assess.Active() && c.taskID > 0 {
			return nil, errors.New("this assessment is waiting for its turn on the device. Use mobile_static until then")
		}
		if c.pkg() == "" {
			return nil, errors.New("the package name of this app is not known yet: wait for the static analysis to finish")
		}
	}
	st := d.Status()
	switch st.State {
	case mobile.StateReady:
		return d, nil
	case mobile.StateNotInstalled:
		return nil, errors.New("the emulator is not set up yet: ask the operator to open Mobile testing and press Set up. mobile_static works without it")
	case mobile.StateBooting: // a saved state is being restored, for example
		bctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if d.Boot(bctx) == nil {
			return d, nil
		}
	}
	return d, h.recover(ctx, d)
}

// recover boots a device that is not running. When an assessment owns it, its
// last saved state is restored.
func (h *mobHub) recover(ctx context.Context, d mobile.Device) error {
	h.recovers.Lock()
	defer h.recovers.Unlock()
	if d.Status().State == mobile.StateReady {
		return nil
	}
	h.mu.Lock()
	run := h.active
	h.mu.Unlock()
	if run != nil {
		return run.recoverDevice(ctx, d)
	}
	bctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := d.Boot(bctx); err != nil {
		return fmt.Errorf("the emulator did not start: %w", err)
	}
	return nil
}

// ── evidence ─────────────────────────────────────────────────────────────────

func (h *mobHub) saveEvidence(kind, ext string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", errors.New("empty image")
	}
	sum := sha256.Sum256(data)
	name := hex.EncodeToString(sum[:]) + ext
	dir := filepath.Join(h.s.m.dir, "evidence", kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return "", err
		}
	}
	return "/api/evidence/" + kind + "/" + name, nil
}

// shot saves a screenshot as evidence; "" when the screen cannot be captured.
func (h *mobHub) shot(ctx context.Context, d mobile.Device) string {
	png, err := d.Screenshot(ctx)
	if err != nil {
		return ""
	}
	u, err := h.saveEvidence("screens", ".png", png)
	if err != nil {
		return ""
	}
	return u
}

// clip saves the last few seconds of the screen as a GIF; "" when the device
// cannot record.
func (h *mobHub) clip(ctx context.Context, d mobile.Device, dur time.Duration) string {
	rec, ok := d.(mobile.Recorder)
	if !ok {
		return ""
	}
	h.mu.Lock()
	since := time.Since(h.quietTo) // never show the sign-in itself
	h.mu.Unlock()
	if dur = min(dur, since); dur < time.Second {
		return ""
	}
	gif, err := rec.RecentClip(ctx, dur)
	if err != nil || !strings.HasPrefix(string(gif), "GIF8") {
		return ""
	}
	u, err := h.saveEvidence("clips", ".gif", gif)
	if err != nil {
		return ""
	}
	return u
}

// ── timeline ─────────────────────────────────────────────────────────────────

// event adds one line to an app's timeline. Known passwords never reach it.
func (h *mobHub) event(appID, assessmentID int64, secrets []mobSecret, e db.MobileEvent) {
	pg := h.pg()
	if pg == nil || appID == 0 {
		return
	}
	e.Text = clip(mobRedact(strings.TrimSpace(e.Text), secrets), 1000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pg.AddMobileEvent(ctx, appID, assessmentID, &e); err != nil {
		log.Printf("[mobile] event: %v", err)
	}
}

func (c *mobCall) event(kind, format string, a ...any) { c.eventShot(kind, "", "", format, a...) }

func (c *mobCall) eventShot(kind, shot, gif, format string, a ...any) {
	var id int64
	if c.assess != nil {
		id = c.assess.ID
	}
	c.h.event(c.app.ID, id, c.secrets, db.MobileEvent{Kind: kind, Text: fmt.Sprintf(format, a...), Screenshot: shot, Clip: gif})
}
