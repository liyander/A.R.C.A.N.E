package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Signing in. Either the operator does it on the shared device while the agents
// wait their turn, or ARCANE types the test account it was given. Traffic
// recording is off meanwhile, so no password is stored, and the signed-in state
// is saved so nobody has to do it twice.

func (h *mobHub) loginWait() time.Duration {
	if h.tm.loginWait > 0 {
		return h.tm.loginWait
	}
	n := mobDefaultLoginWait
	if h.pg() != nil {
		fmt.Sscan(h.s.setting(settingMobileLoginWait, ""), &n) //nolint:errcheck // keeps the default
	}
	return time.Duration(min(max(n, 1), 24*60)) * time.Minute
}

var (
	mobSignInRe  = regexp.MustCompile(`(?i)^\s*(log ?in|sign ?in|log ?on|continue with (e-?mail|password)|(log|sign) in with (e-?mail|password)|anmelden|connexion|iniciar sesi[oó]n|entrar|accedi)\s*$`)
	mobSubmitRe  = regexp.MustCompile(`(?i)^\s*(log ?in|sign ?in|log ?on|next|continue|submit|ok|go|enter|weiter|anmelden|suivant|siguiente|entrar)\s*$`)
	mobUserRe    = regexp.MustCompile(`(?i)(user|e-?mail|login|phone|account|identif|benutzer|correo)`)
	mobSecondRe  = regexp.MustCompile(`(?i)(verification code|one[- ]time|2-step|two[- ]factor|authenticator|captcha|not a robot|enter the code|sms code|security code)`)
	mobWrongPwRe = regexp.MustCompile(`(?i)(incorrect|invalid|wrong|failed|not match|unknown user|try again)`)
)

// mobLoginWall says whether a screen asks to sign in: with a form, or with a
// button that leads to one.
func mobLoginWall(nodes []mobile.UINode, pkg string) (form, button bool) {
	for _, n := range nodes {
		if n.Package != "" && n.Package != pkg {
			continue
		}
		if n.Password && n.X2 > n.X1 {
			form = true
		}
		if n.Clickable && (mobSignInRe.MatchString(n.Text) || mobSignInRe.MatchString(n.Desc)) {
			button = true
		}
	}
	return
}

func mobAccountSnap(who string, accounts int) string {
	if who == "b" {
		return "account-b"
	}
	if accounts == 2 {
		return "account-a"
	}
	return "logged-in"
}

// signInAll signs in every account the operator asked for, then goes back to
// the first one.
func (r *mobRun) signInAll() {
	cfg := r.assessment().Config
	for _, who := range []string{"a", "b"}[:cfg.Accounts] {
		if slices.Contains(r.assessment().State.Accounts, mobAccountSnap(who, cfg.Accounts)) {
			continue
		}
		if res := r.signIn(r.ctx, who, ""); res != "done" {
			break
		}
	}
	if r.ctx.Err() != nil {
		return
	}
	if cfg.Accounts == 2 && slices.Contains(r.assessment().State.Accounts, "account-b") {
		r.bothSignedIn()
	}
}

func (r *mobRun) bothSignedIn() {
	c := r.call("login", "ARCANE, changing the signed-in account")
	if done, err := r.h.lease.acquireFirst(r.ctx, c.who, 5*time.Minute); err == nil {
		if d, err := r.h.ready(r.ctx, c); err == nil {
			if err := r.h.restore(r.ctx, d, r.assessment(), "account-a"); err != nil {
				r.event("error", "Could not go back to account A: %v", err)
			}
		}
		done()
		r.h.lease.release(c.who.key)
	}
	r.addGoal("Compare account A and account B on the confirmed hosts and in the app: neither may see or change what belongs to the other")
	r.tell("Both test accounts are signed in. mobile_snapshot restore account-a or account-b switches between them, and compare_access or mobile_api sends one account's requests with the other's session. " +
		"Only touch objects that belong to these two accounts.")
}

// signIn runs one sign-in from start to end. It returns done, skipped (nobody
// signed in), failed or stopped.
func (r *mobRun) signIn(ctx context.Context, who, why string) string {
	h := r.h
	select {
	case r.loginSem <- struct{}{}:
		defer func() { <-r.loginSem }()
	case <-r.ctx.Done():
		return "stopped"
	case <-ctx.Done():
		return "stopped"
	}
	back := r.assessment()
	cfg := back.Config
	if snap := mobAccountSnap(who, cfg.Accounts); back.State.Login == "done" && slices.Contains(back.State.Accounts, snap) {
		return "done" // somebody else was faster
	}
	label := "the operator, who is signing in"
	if cfg.Login == "account" {
		label = "ARCANE, which is signing in with the test account"
	}
	c := r.call("login", label)
	// Whatever a worker does with the screen ends first; then the screen is ours.
	done, err := h.lease.acquireFirst(r.ctx, c.who, 5*time.Minute)
	if err != nil {
		if r.ctx.Err() != nil {
			return "stopped"
		}
		r.event("error", "The sign-in could not start: %v", err)
		return "failed"
	}
	defer func() { done(); h.lease.release(c.who.key) }()
	d, err := h.ready(r.ctx, c)
	if errors.Is(err, errMobReboot) {
		d, err = h.ready(r.ctx, c)
	}
	if err != nil {
		r.event("error", "The sign-in could not start: %v", err)
		return "failed"
	}
	r.update(func(s *db.MobileAssessState) { s.Login, s.LoginWho = "waiting", who })
	defer func() {
		if r.ctx.Err() == nil {
			r.phase("dynamic", "Agents are testing on the device")
		}
	}()

	// Each account starts signed out, so its data does not mix with the other's.
	if err := h.restore(r.ctx, d, back, "clean"); err != nil && r.ctx.Err() == nil {
		r.event("note", "The clean state could not be restored (%v), so sign out in the app first", err)
	}
	if err := d.Launch(r.ctx, r.app.Package); err != nil {
		r.event("error", "The app did not start: %v", err)
	}
	h.pause(r.ctx, 2*h.tm.settle)
	before := "before-login"
	if who == "b" {
		before = "before-login-b"
	}
	if st, err := h.readStorage(r.ctx, d, c); err == nil {
		h.keepStorage(r.appID, before, st)
	}

	res := ""
	if cfg.Login == "account" {
		if acc := h.account(r.ctx, r.taskID, nil, who); acc.Password != "" {
			r.phase("login", "Signing in with the test account")
			end, err := r.beginQuiet(d, cfg.RecordLogin)
			if err == nil {
				err = r.typeLoginPatiently(d, c, acc)
			}
			end()
			if err == nil {
				res = "done"
			} else if r.ctx.Err() == nil {
				why = fmt.Sprintf("ARCANE could not sign in by itself (%s). ", mobRedact(err.Error(), c.secrets))
				r.event("login", "The automatic sign-in did not work: %v. Asking the operator", err)
			}
		}
	}
	for try := 0; res == "" && r.ctx.Err() == nil; try++ {
		if res = r.askOperator(d, who, why, cfg); res != "done" {
			break
		}
		// "Continue" with the sign-in form still in front is usually a slip.
		nodes, err := d.UITree(r.ctx)
		if front := mobFrontPkg(d.Status(), nodes); err == nil && front != r.app.Package {
			// Another window hides whether the app is signed in: bring it back.
			_ = d.Launch(r.ctx, r.app.Package)
			h.pause(r.ctx, 3*h.tm.settle)
			nodes, err = d.UITree(r.ctx)
		}
		if form, _ := mobLoginWall(nodes, r.app.Package); err == nil && form {
			if try == 0 {
				res, why = "", "The sign-in screen is still showing. "
				r.event("login", "The sign-in screen is still showing. Asking once more")
				continue
			}
			r.event("login", "The sign-in screen is still showing, so testing goes on without a session")
			res = "failed"
		}
	}
	if r.ctx.Err() != nil {
		return "stopped"
	}
	switch res {
	case "done":
		r.signedIn(d, c, who, before)
	case "skipped":
		r.update(func(s *db.MobileAssessState) { s.Login = "skipped" })
		r.event("login", "Nobody signed in within %s. Testing goes on without a session. Sign in later and press Continue to add it", mobMinutes(h.loginWait()))
		r.tell("Nobody signed in, so test without a session: do not wait for one and do not ask again.")
	default:
		r.update(func(s *db.MobileAssessState) { s.Login = "failed" })
		r.tell("Signing in did not work, so test without a session.")
	}
	return res
}

func mobMinutes(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	}
	if d < 2*time.Minute {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

// beginQuiet keeps a sign-in out of the records: traffic recording goes off,
// running hooks lose their output, and the log of this time stays hidden. The
// returned function ends it. When recording cannot be switched off, nobody may
// sign in.
func (r *mobRun) beginQuiet(d mobile.Device, record bool) (func(), error) {
	return r.h.beginQuiet(r.ctx, d, r.appID, record, r.event)
}

func (h *mobHub) beginQuiet(ctx context.Context, d mobile.Device, appID int64, record bool, event func(kind, format string, a ...any)) (func(), error) {
	h.taintHooks(appID)
	was := d.Status().Recording
	h.mu.Lock()
	h.quietFrom, h.quietTo = time.Now(), time.Time{}
	h.mu.Unlock()
	off := was && !record
	end := func() {
		if off && h.ctx().Err() == nil {
			if err := d.SetRecording(context.WithoutCancel(ctx), true); err != nil {
				event("error", "Traffic recording could not be switched on again: %v", err)
			}
		}
		h.mu.Lock()
		h.quietTo = time.Now()
		h.mu.Unlock()
	}
	if off {
		if err := d.SetRecording(ctx, false); err != nil {
			return end, fmt.Errorf("traffic recording could not be switched off, so nobody should type a password now: %w", err)
		}
	}
	return end, nil
}

// askOperator hands the device over and waits for Continue.
func (r *mobRun) askOperator(d mobile.Device, who, why string, cfg db.MobileAssessConfig) string {
	h := r.h
	name := nz(r.app.Name, r.app.Package)
	what := "Sign in to " + name + " so testing can go on as a user"
	if cfg.Accounts == 2 {
		what = map[string]string{
			"a": "Sign in to " + name + " as account A, the first of two test accounts",
			"b": "Now sign in to " + name + " as account B, a different user than account A",
		}[who]
	}
	reason := why + what + ". Press Continue when you are signed in."
	wait := h.loginWait()
	end, err := r.beginQuiet(d, cfg.RecordLogin)
	defer end()
	if err != nil {
		r.event("error", "%v", err)
		return "failed"
	}
	r.phase("login", fmt.Sprintf("Waiting for you to sign in until %s. The other tests go on meanwhile", time.Now().Add(wait).Format("15:04")))
	note := "Traffic recording is off until then."
	if cfg.RecordLogin {
		note = "The sign-in is being recorded, as you asked."
	}
	r.event("login", "%s %s", reason, note)
	h.s.alertOperator("Sign-in needed: "+name, reason, "medium", "/function/mobile")
	done, err := d.RequestOperator(r.ctx, reason, wait)
	d.SetControl(mobile.ActorAgent, "")
	switch {
	case r.ctx.Err() != nil:
		return "stopped"
	case err != nil:
		r.event("error", "The sign-in request ended: %v", err)
		return "failed"
	case !done:
		return "skipped"
	}
	return "done"
}

// typeLoginPatiently starts over when the operator touched the phone meanwhile:
// that is a reason to wait, not to go without a session.
func (r *mobRun) typeLoginPatiently(d mobile.Device, c *mobCall, acc db.TaskAccount) error {
	h := r.h
	for try := 0; ; try++ {
		err := r.typeLogin(d, c, acc)
		if !errors.Is(err, mobile.ErrOperatorControl) || try == 3 {
			return err
		}
		r.event("login", "You are using the phone. The automatic sign-in goes on when you give it back")
		if err := h.waitOperator(r.ctx, d, h.loginWait()); err != nil {
			return err
		}
		if err := d.Launch(r.ctx, r.app.Package); err != nil {
			return err
		}
		h.pause(r.ctx, 2*h.tm.settle)
		if nodes, err := d.UITree(r.ctx); err == nil && mobFrontPkg(d.Status(), nodes) == r.app.Package {
			if form, button := mobLoginWall(nodes, r.app.Package); !form && !button && len(nodes) > 0 {
				return nil // the operator signed in
			}
		}
	}
}

// typeLogin fills in the app's own sign-in form.
func (r *mobRun) typeLogin(d mobile.Device, c *mobCall, acc db.TaskAccount) error {
	h := r.h
	pkg := r.app.Package
	in := func(i mobile.Input) error {
		if err := h.waitOperator(r.ctx, d, h.loginWait()); err != nil {
			return err
		}
		return d.Input(r.ctx, mobile.ActorAgent, i)
	}
	userDone := false
	for step := 0; step < 6; step++ {
		nodes, front, err := c.tree(r.ctx, d)
		if err != nil {
			return err
		}
		if front != pkg {
			name, ok := mobSystemPkg(front)
			if !ok {
				return fmt.Errorf("the sign-in page opens in another app (%s)", front)
			}
			if err := in(mobile.Input{Type: "key", Key: "back"}); err != nil {
				return fmt.Errorf("a %s is in the way: %w", name, err)
			}
			h.pause(r.ctx, h.tm.settle)
			continue
		}
		var pass, user, submit, open *mobile.UINode
		second := false
		for i := range nodes {
			n := &nodes[i]
			if n.X2 <= n.X1 {
				continue
			}
			second = second || mobSecondRe.MatchString(n.Text) || mobSecondRe.MatchString(n.Hint)
			switch {
			case n.Password:
				pass = n
			case n.Editable:
				if pass == nil && (user == nil || mobUserRe.MatchString(n.Hint+n.ResourceID+n.Desc)) {
					user = n
				}
			case n.Clickable && n.Enabled && mobSignInRe.MatchString(nz(n.Text, n.Desc)):
				open = n
				if pass != nil || user != nil {
					submit = n
				}
			case n.Clickable && n.Enabled && submit == nil && (pass != nil || user != nil) && mobSubmitRe.MatchString(nz(n.Text, n.Desc)):
				submit = n
			}
		}
		if second && pass == nil {
			return errors.New("the app asks for a second factor")
		}
		fill := func(n *mobile.UINode, text string) error {
			if err := c.tapNode(r.ctx, d, *n); err != nil {
				return err
			}
			h.pause(r.ctx, h.tm.settle/2)
			if l := len([]rune(n.Text)); l > 0 && n.Text != n.Hint {
				if _, err := d.Shell(r.ctx, "input keyevent 123"+strings.Repeat(" 67", min(l+2, 200))); err != nil {
					return err
				}
			}
			return in(mobile.Input{Type: "text", Text: text})
		}
		switch {
		case pass != nil || (user != nil && !userDone):
			if user != nil && !userDone {
				if err := fill(user, acc.Username); err != nil {
					return err
				}
				userDone = true
			}
			if pass != nil {
				if err := fill(pass, acc.Password); err != nil {
					return err
				}
			}
			if submit == nil {
				if err := in(mobile.Input{Type: "key", Key: "enter"}); err != nil {
					return err
				}
			} else {
				// The keyboard may have moved the button.
				now, err := d.UITree(r.ctx)
				if err != nil {
					return err
				}
				if m := mobMatch(now, *submit); m != nil {
					submit = m
				}
				if err := c.tapNode(r.ctx, d, *submit); err != nil {
					return err
				}
			}
			if pass != nil {
				return r.loginResult(d)
			}
		case open != nil:
			if err := c.tapNode(r.ctx, d, *open); err != nil {
				return err
			}
		default:
			return errors.New("no sign-in form was found")
		}
		h.pause(r.ctx, 2*h.tm.settle)
	}
	return errors.New("no sign-in form was found")
}

// loginResult waits for the form to go away.
func (r *mobRun) loginResult(d mobile.Device) error {
	h := r.h
	deadline := time.Now().Add(30 * h.tm.settle)
	for {
		h.pause(r.ctx, h.tm.settle)
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		nodes, err := d.UITree(r.ctx)
		late := time.Now().After(deadline)
		if err == nil {
			form, _ := mobLoginWall(nodes, r.app.Package)
			for _, n := range nodes {
				if mobSecondRe.MatchString(n.Text) {
					return errors.New("the app asks for a second factor")
				}
				if late && mobWrongPwRe.MatchString(n.Text) {
					return fmt.Errorf("the app says: %s", clip(mobOneLine(n.Text), 120))
				}
			}
			if !form && len(nodes) > 0 {
				return nil
			}
		}
		if late {
			return errors.New("the sign-in form stayed open")
		}
	}
}

// signedIn saves the session and tells everybody about it.
func (r *mobRun) signedIn(d mobile.Device, c *mobCall, who, before string) {
	h := r.h
	cfg := r.assessment().Config
	snap := mobAccountSnap(who, cfg.Accounts)
	saved := d.SaveSnapshot(r.ctx, snap)
	if r.ctx.Err() != nil {
		return
	}
	r.update(func(s *db.MobileAssessState) {
		s.Login, s.LoginWho = "done", ""
		if saved == nil {
			s.Current = snap
			if !slices.Contains(s.Accounts, snap) {
				s.Accounts = append(s.Accounts, snap)
			}
		}
	})
	name := ""
	if cfg.Accounts == 2 {
		name = " as account " + strings.ToUpper(who)
	}
	if saved == nil {
		r.eventShot("login", h.shot(r.ctx, d), "", "Signed in%s and saved the device state %q", name, snap)
	} else {
		r.eventShot("login", h.shot(r.ctx, d), "", "Signed in%s, but the state could not be saved (%v): if the session is lost, the sign-in starts over", name, saved)
	}
	// What the sign-in left on the device is a test result of its own.
	if now, err := h.readStorage(r.ctx, d, c); err == nil {
		h.keepStorage(r.appID, snap, now)
		if old := h.storageState(r.appID, before); old != nil {
			r.fact(fmt.Sprintf("What signing in%s stored on the device", name), mobStorageDiff(old, now), "mobile_storage diff "+before)
			n := 0
			for _, x := range now.hits {
				if !x.SDK && !x.Weak {
					n++
				}
			}
			r.event("note", "Signing in changed the app's storage. %d values look like secrets", n)
		}
	}
	r.harvestSession("account-" + who)
	if who == "b" {
		return // the agents hear about it once both are in
	}
	r.addGoal("Test the app as a signed-in user: what the session is, where it is kept, whether logout ends it, the app lock on every way in, and what each screen shows")
	back := ""
	if saved == nil {
		back = " mobile_snapshot restore logged-in brings this state back."
	}
	r.tell(fmt.Sprintf("The app is signed in now%s.%s Test the signed-in areas: session and token storage, logout, app lock, access control. If the session is lost, call mobile_login.", name, back))
}

// ── telling the agents ───────────────────────────────────────────────────────

// tell reaches the planner and every worker that is running now.
func (r *mobRun) tell(text string) {
	t, ok := r.task()
	if !ok {
		return
	}
	if _, err := t.Store.AddHint(text); err == nil {
		t.NotifyHint([]string{text})
	}
	nodes, err := t.Store.ListByKind(db.KindIntent, 500)
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.State == "running" {
			_ = r.h.s.engine.SteerWork(n.ID, text)
		}
	}
	// Agents may have run out of work while the operator was away.
	if t.lifecycleSnapshot().Status == "done" {
		if _, err := r.h.s.admitTask(t, "resume"); err != nil {
			r.event("error", "The task could not go on: %v", err)
		}
	}
}

func (r *mobRun) addGoal(text string) {
	t, ok := r.task()
	if !ok {
		return
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 200)
	for _, g := range goals {
		if strings.Contains(string(g.Payload), text) {
			return
		}
	}
	origin, _ := t.Store.OriginFactID()
	id, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": text}, 0, "open", "system", nil)
	if err != nil {
		return
	}
	if origin > 0 {
		_ = t.Store.Link(origin, db.RelSpawns, id)
	}
	t.NotifyGoal([]string{text})
}

// fact writes a result of the runner into the task's graph.
func (r *mobRun) fact(summary, detail, evidence string) {
	t, ok := r.task()
	if !ok {
		return
	}
	sec := r.secrets()
	payload := map[string]any{"summary": mobRedact(summary, sec), "detail": clip(mobRedact(detail, sec), 6000), "evidence": mobRedact(evidence, sec), "confidence": "observed"}
	id, err := t.Store.AddNode(db.KindFact, payload, 5, "confirmed", "mobile", nil)
	if err != nil {
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelYields, id)
	}
}

// ── Continue, and the tool ───────────────────────────────────────────────────

// continueLogin is the operator's "I'm signed in, carry on".
func (h *mobHub) continueLogin(ctx context.Context, appID int64) error {
	a, err := h.pg().LatestMobileAssessment(ctx, appID)
	if err != nil {
		return err
	}
	d := h.device()
	if !a.Active() {
		// A chat may be waiting for a sign-in without an assessment.
		if d != nil && d.Status().Control.Requested {
			d.SetControl(mobile.ActorAgent, "")
			return nil
		}
		return &mobErr{409, "no assessment is running for this app"}
	}
	h.mu.Lock()
	r := h.runs[a.ID]
	owns := h.active == r && r != nil
	h.mu.Unlock()
	if !owns || d == nil || d.Status().State != mobile.StateReady {
		return &mobErr{409, "the assessment does not have the device right now"}
	}
	st := d.Status()
	d.SetControl(mobile.ActorAgent, "")
	if st.Control.Requested {
		return nil // the waiting sign-in goes on by itself
	}
	if !r.assessment().State.BaselineDone {
		return nil // only taking the device back; the sign-in comes after the baseline
	}
	// The operator took the device and signed in without being asked.
	select {
	case r.loginSem <- struct{}{}:
	default:
		return nil
	}
	go func() {
		who := "a"
		if x := r.assessment(); x.Config.Accounts == 2 && slices.Contains(x.State.Accounts, "account-a") && !slices.Contains(x.State.Accounts, "account-b") {
			who = "b"
		}
		c := r.call("login", "ARCANE, saving the signed-in state")
		done, err := h.lease.acquireFirst(r.ctx, c.who, 5*time.Minute)
		if err == nil {
			r.signedIn(d, c, who, "before-login")
			done()
			h.lease.release(c.who.key)
		}
		<-r.loginSem
		if err == nil && who == "b" {
			r.bothSignedIn()
		}
	}()
	return nil
}

func (h *mobHub) toolLogin() actool.CoreTool {
	return h.tool(false, "mobile_login",
		"Get a signed-in session. Restores the saved one if there is one; otherwise ARCANE signs in with the test account, or asks the operator to do it on the device and waits. "+
			"Call it when a test needs a user, or when the app suddenly shows its sign-in screen again. Never guess or make up a password.",
		map[string]any{
			"reason":  strParam("Why the test needs a session, for the operator"),
			"account": mobEnum("a (default) or b, the second test account", "a", "b"),
		}, nil,
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct{ Reason, Account string }
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			who := nz(a.Account, "a")
			h.mu.Lock()
			var run *mobRun
			if c.assess != nil {
				run = h.runs[c.assess.ID]
			}
			h.mu.Unlock()
			if run == nil {
				return h.chatLogin(ctx, c, a.Reason)
			}
			x := run.assessment()
			switch {
			case x.Config.Mode == "static":
				return "", errors.New("this is a static assessment: there is no device to sign in on")
			case x.Config.Login == "none":
				return "The operator chose to test without a sign-in. Go on with what needs no session.", nil
			case who == "b" && x.Config.Accounts < 2:
				return "", errors.New("this assessment has only one test account")
			case x.State.Login == "skipped" || x.State.Login == "failed":
				return "Signing in was tried already and did not work, so test without a session. The operator can still sign in later.", nil
			}
			snap := mobAccountSnap(who, x.Config.Accounts)
			if x.State.Login == "done" && slices.Contains(x.State.Accounts, snap) {
				out, ok, err := c.restoreLogin(ctx, snap)
				if err != nil || ok {
					return out, err
				}
				if x.State.Reasks >= mobMaxReasks {
					return "The saved session does not work any more and the operator was asked often enough. Go on without a session.", nil
				}
				run.update(func(s *db.MobileAssessState) {
					s.Reasks++
					s.Accounts = slices.DeleteFunc(slices.Clone(s.Accounts), func(v string) bool { return v == snap })
				})
				run.event("login", "The saved session no longer works")
			}
			h.lease.release(c.who.key) // the sign-in needs the screen
			ch := make(chan string, 1)
			why := ""
			if a.Reason != "" {
				why = clip(mobOneLine(mobRedact(a.Reason, c.secrets)), 200) + ". "
			}
			go func() { ch <- run.signIn(run.ctx, who, why) }()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case res := <-ch:
				switch res {
				case "done":
					return "Signed in. The session is saved: mobile_snapshot restore " + snap + ". Go on testing as a user.", nil
				case "skipped":
					return "Nobody signed in in time. Go on without a session.", nil
				}
				return "There is no session (" + res + "). Go on with what needs none.", nil
			}
		})
}

// restoreLogin brings the saved session back and checks that it still works.
func (c *mobCall) restoreLogin(ctx context.Context, snap string) (string, bool, error) {
	d, done, err := c.screen(ctx)
	if err != nil {
		return "", false, err
	}
	defer done()
	if err := c.h.restore(ctx, d, c.assess, snap); err != nil {
		return "", false, nil
	}
	if err := d.Launch(ctx, c.pkg()); err != nil {
		return "", false, err
	}
	c.h.pause(ctx, 2*c.h.tm.settle)
	nodes, _, err := c.tree(ctx, d)
	if err != nil {
		return "", false, err
	}
	if form, _ := mobLoginWall(nodes, c.pkg()); form {
		return "", false, nil
	}
	c.event("login", "Restored the saved session %q", snap)
	return "The saved session is back.\n" + c.after(ctx, d, time.Now()), true, nil
}

// chatLogin is the handoff outside an assessment.
func (h *mobHub) chatLogin(ctx context.Context, c *mobCall, reason string) (string, error) {
	d, done, err := c.screen(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	name := nz(c.app.Name, c.pkg())
	msg := "Sign in to " + name + ". Press Continue when you are signed in."
	if reason != "" {
		msg = clip(mobOneLine(reason), 200) + ". " + msg
	}
	end, err := h.beginQuiet(ctx, d, c.app.ID, false, c.event)
	if err != nil {
		end()
		return "", err
	}
	c.event("login", "%s Traffic recording is off until then.", msg)
	h.s.alertOperator("Sign-in needed: "+name, msg, "medium", "/function/mobile")
	ok, err := d.RequestOperator(ctx, msg, h.loginWait())
	d.SetControl(mobile.ActorAgent, "")
	end()
	if err != nil {
		return "", err
	}
	if !ok {
		c.event("login", "Nobody signed in within %s", mobMinutes(h.loginWait()))
		return "Nobody signed in in time. Go on without a session.", nil
	}
	if err := d.SaveSnapshot(ctx, "logged-in"); err != nil {
		return "Signed in, but the state could not be saved: " + err.Error(), nil
	}
	c.event("login", "Signed in and saved the device state \"logged-in\"")
	return "Signed in. The session is saved: mobile_snapshot restore logged-in.\n" + c.after(ctx, d, time.Now()), nil
}
