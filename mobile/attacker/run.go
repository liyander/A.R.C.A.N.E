package attacker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const (
	resultsPath = "/data/user/0/" + mobile.AttackerPackage + "/files/results.json"
	// A new window in a new task (NEW_TASK|MULTIPLE_TASK) is always in front, whatever the other app did.
	openCmd = "am start -n " + mobile.AttackerPackage + "/.MainActivity -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x18000000"

	frontAllowance = 20 * time.Second // for returning to the front before a step
	startAllowance = 45 * time.Second // for the app to start and write its first state
)

// Permissions a user grants on a settings page instead of in a dialog, and the operation that stands for them.
var specialAccess = map[string]string{
	"android.permission.SYSTEM_ALERT_WINDOW":     "SYSTEM_ALERT_WINDOW",
	"android.permission.MANAGE_EXTERNAL_STORAGE": "MANAGE_EXTERNAL_STORAGE",
	"android.permission.WRITE_SETTINGS":          "WRITE_SETTINGS",
	"android.permission.PACKAGE_USAGE_STATS":     "GET_USAGE_STATS",
}

// progress is files/results.json, written by the app after every step.
type progress struct {
	Run        string                    `json:"run"`
	State      string                    `json:"state"` // running | done
	Begun      int                       `json:"begun"`
	Front      int                       `json:"front"` // how often the app asked to be opened again
	SDK        int                       `json:"sdk"`
	NotGranted []string                  `json:"not_granted"`
	Results    []mobile.AttackStepResult `json:"results"`
}

func parseProgress(b []byte) (*progress, error) {
	p := &progress{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("the test app's results are not readable: %w", err)
	}
	return p, nil
}

// Run installs the test app on dev, runs the scenario and returns one result per step, in order. Steps that
// were not reached have an error saying so, next to the error Run returns. The app is uninstalled at the
// end, also when ctx ends, unless keep is set.
func (a *Attacker) Run(ctx context.Context, dev mobile.Device, spec mobile.AttackSpec, keep bool) (_ []mobile.AttackStepResult, err error) {
	sc, err := parse(spec)
	if err != nil {
		return nil, err
	}
	select {
	case a.busy <- struct{}{}:
		defer func() { <-a.busy }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	st := dev.Status()
	if st.State != mobile.StateReady {
		return nil, mobile.ErrNotReady
	}
	if st.Control.Holder == mobile.ActorOperator {
		return nil, mobile.ErrOperatorControl // its windows would open over what the operator is doing
	}
	if st.SDK > 0 && st.SDK < minSDK {
		return nil, fmt.Errorf("the test app needs Android 7.0 (API %d) or later; the device has API %d", minSDK, st.SDK)
	}
	apk, err := a.build(sc)
	if err != nil {
		return nil, err
	}
	file, err := tempAPK(apk)
	if err != nil {
		return nil, err
	}
	defer os.Remove(file)

	_ = dev.Uninstall(ctx, mobile.AttackerPackage) // an earlier copy, if one was kept
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if keep && err == nil {
			return
		}
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		if e := dev.Uninstall(c, mobile.AttackerPackage); e != nil && err == nil {
			err = fmt.Errorf("the scenario ran, but the test app could not be uninstalled: %w", e)
		}
	}()
	if err := dev.Install(ctx, file); err != nil {
		return nil, fmt.Errorf("installing the test app: %w", err)
	}
	if err := grant(ctx, dev, sc.Permissions); err != nil {
		return nil, err
	}
	// An activity only comes to the front on a screen that is on and unlocked.
	if err := open(ctx, dev, "input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; "); err != nil {
		return nil, err
	}
	p, err := a.follow(ctx, dev, sc)
	return results(sc, p), err
}

// tempAPK writes the APK outside the data directory, where the installer can read it.
func tempAPK(apk []byte) (string, error) {
	f, err := os.CreateTemp("", "arcane-test-app-*.apk")
	if err != nil {
		return "", err
	}
	_, err = f.Write(apk)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// grant gives the test app the permissions of the scenario that a user could give it. Others, such as another
// app's signature permissions, stay refused, which is part of what a scenario tests.
func grant(ctx context.Context, dev mobile.Device, permissions []string) error {
	var cmds []string
	for _, p := range permissions {
		if op := specialAccess[p]; op != "" {
			cmds = append(cmds, "appops set "+mobile.AttackerPackage+" "+op+" allow")
		} else {
			cmds = append(cmds, "pm grant "+mobile.AttackerPackage+" "+p+" 2>/dev/null")
		}
	}
	if len(cmds) == 0 {
		return nil
	}
	// pm fails for permissions that are not granted at run time; the app reports which ones it holds.
	if _, err := dev.Shell(ctx, strings.Join(cmds, "; ")+"; true"); err != nil {
		return fmt.Errorf("granting permissions to the test app: %w", err)
	}
	return nil
}

func open(ctx context.Context, dev mobile.Device, before string) error {
	r, err := dev.Shell(ctx, before+openCmd)
	if err != nil {
		return fmt.Errorf("starting the test app: %w", err)
	}
	if out := r.Stdout + r.Stderr; r.Code != 0 || strings.Contains(out, "Error") {
		return fmt.Errorf("starting the test app: %s", strings.TrimSpace(out))
	}
	return nil
}

// follow reads the app's progress until the scenario is done. It opens the app again when the app asks for
// that, and when Android ended its process.
func (a *Attacker) follow(ctx context.Context, dev mobile.Device, sc *scenario) (*progress, error) {
	limit := startAllowance
	for _, s := range sc.Steps {
		limit += time.Duration(s.Timeout) * time.Millisecond
		if kinds[s.Kind].front {
			limit += frontAllowance
		}
	}
	deadline := time.Now().Add(limit)
	started := time.Now()
	last := &progress{}
	fronts, restarts := 0, 0
	lastCheck := time.Now()
	tick := time.NewTicker(a.poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-tick.C:
		}
		if b, err := dev.ReadFile(ctx, resultsPath, 8<<20); err == nil { // absent until the app has started
			if p, err := parseProgress(b); err == nil && p.Run == sc.Run {
				if len(p.Results) > len(last.Results) {
					lastCheck = time.Now()
				}
				last = p
			}
		}
		if last.State == "done" {
			return last, nil
		}
		if last.Front > fronts {
			fronts = last.Front
			if err := open(ctx, dev, ""); err != nil {
				return last, err
			}
		}
		if last.Run == "" && time.Since(started) > startAllowance {
			return last, fmt.Errorf("the test app did not start%s", crash(ctx, dev, started))
		}
		if time.Now().After(deadline) {
			return last, fmt.Errorf("the scenario did not finish within %s; %d of %d steps ran", limit.Round(time.Second), len(last.Results), len(sc.Steps))
		}
		if last.Run != "" && time.Since(lastCheck) > 10*a.poll {
			lastCheck = time.Now()
			r, err := dev.Shell(ctx, "pidof "+mobile.AttackerPackage)
			if err == nil && strings.TrimSpace(r.Stdout) == "" {
				if restarts++; restarts > len(sc.Steps)+1 {
					return last, fmt.Errorf("the test app keeps ending%s", crash(ctx, dev, started))
				}
				if err := open(ctx, dev, ""); err != nil {
					return last, err
				}
			}
		}
	}
}

// crash returns what the system logged when the app failed, as a suffix for an error.
func crash(ctx context.Context, dev mobile.Device, since time.Time) string {
	lines, err := dev.Logcat(ctx, mobile.LogcatOptions{Since: since, Level: "E", Grep: "arcane", Max: 20})
	if err != nil || len(lines) == 0 {
		return ""
	}
	var s []string
	for _, l := range lines {
		s = append(s, l.Message)
	}
	return ": " + strings.Join(s, "; ")
}

// results puts what the app reported in the order of the steps and explains refusals by missing permissions.
func results(sc *scenario, p *progress) []mobile.AttackStepResult {
	if p == nil {
		p = &progress{}
	}
	out := make([]mobile.AttackStepResult, len(sc.Steps))
	for i, s := range sc.Steps {
		out[i] = mobile.AttackStepResult{Index: i, Kind: s.Kind, Error: "not run: the scenario ended before this step"}
		if at := slices.IndexFunc(p.Results, func(r mobile.AttackStepResult) bool { return r.Index == i }); at >= 0 {
			out[i] = p.Results[at]
		}
		if len(p.NotGranted) > 0 && strings.Contains(out[i].Error, "SecurityException") {
			out[i].Output = strings.TrimSpace(out[i].Output + "\nnote: Android did not grant the test app " + strings.Join(p.NotGranted, ", "))
		}
	}
	return out
}
