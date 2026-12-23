package attacker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// fakeDevice behaves like the managed emulator as far as Run uses it. Each start of the test app calls app, which
// plays the app: it changes the progress that ReadFile returns.
type fakeDevice struct {
	mobile.Device // the rest must not be called
	status        mobile.Status
	installErr    error
	app           func(d *fakeDevice, start int, sc scenario)

	mu        sync.Mutex
	log       []string
	installed bool
	alive     bool
	starts    int
	sc        scenario
	p         progress
}

func (d *fakeDevice) Status() mobile.Status { return d.status }

func (d *fakeDevice) Install(_ context.Context, apks ...string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.log = append(d.log, "install")
	if d.installErr != nil {
		return d.installErr
	}
	b, err := os.ReadFile(apks[0])
	if err != nil {
		return err
	}
	if err := verifyV2(b); err != nil {
		return err
	}
	js, err := reverse.ZipMember(b, "assets/scenario.json")
	if err != nil {
		return err
	}
	d.installed = true
	return json.Unmarshal(js, &d.sc)
}

func (d *fakeDevice) Uninstall(ctx context.Context, pkg string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.log = append(d.log, "uninstall "+pkg)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !d.installed {
		return errors.New("not installed")
	}
	d.installed, d.alive = false, false
	return nil
}

func (d *fakeDevice) Shell(_ context.Context, cmd string) (mobile.ShellResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.HasPrefix(cmd, "pidof") {
		if d.alive {
			return mobile.ShellResult{Stdout: "123\n"}, nil
		}
		return mobile.ShellResult{Code: 1}, nil
	}
	d.log = append(d.log, cmd)
	if strings.Contains(cmd, "am start") {
		d.alive = true
		d.starts++
		d.p.Run = d.sc.Run
		d.app(d, d.starts, d.sc)
	}
	return mobile.ShellResult{}, nil
}

func (d *fakeDevice) ReadFile(_ context.Context, path string, _ int64) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if path != resultsPath || d.p.State == "" {
		return nil, os.ErrNotExist
	}
	return json.Marshal(d.p)
}

func (d *fakeDevice) Logcat(context.Context, mobile.LogcatOptions) ([]mobile.LogLine, error) {
	return []mobile.LogLine{{Message: "FATAL EXCEPTION"}}, nil
}

func (d *fakeDevice) result(ok bool, err string) {
	i := len(d.p.Results)
	d.p.Results = append(d.p.Results, mobile.AttackStepResult{Index: i, Kind: d.sc.Steps[i].Kind, OK: ok, Error: err, Output: "out"})
	if d.p.State = "running"; len(d.p.Results) == len(d.sc.Steps) {
		d.p.State = "done"
	}
}

func allAtOnce(d *fakeDevice, _ int, sc scenario) {
	for range sc.Steps {
		d.result(true, "")
	}
}

func runSpec() mobile.AttackSpec {
	return mobile.AttackSpec{Queries: []string{victim}, Permissions: []string{"SYSTEM_ALERT_WINDOW", "READ_CONTACTS"}, Steps: []mobile.AttackStep{
		{Kind: "start_activity", Class: ".A"}, {Kind: "send_broadcast", Action: "x"}, {Kind: "provider_query", Data: "content://a"},
	}}
}

func run(t *testing.T, ctx context.Context, d *fakeDevice, keep bool) ([]mobile.AttackStepResult, error) {
	t.Helper()
	if d.status.State == "" {
		d.status.State = mobile.StateReady
	}
	a := New(t.TempDir())
	a.poll = time.Millisecond
	return a.Run(ctx, d, runSpec(), keep)
}

func TestRun(t *testing.T) {
	d := &fakeDevice{app: allAtOnce}
	res, err := run(t, t.Context(), d, false)
	if err != nil || len(res) != 3 || !res[2].OK || res[2].Kind != "provider_query" || res[2].Output != "out" {
		t.Fatalf("%+v %v", res, err)
	}
	want := []string{
		"uninstall dev.arcane.attacker", "install",
		"appops set dev.arcane.attacker SYSTEM_ALERT_WINDOW allow; pm grant dev.arcane.attacker android.permission.READ_CONTACTS 2>/dev/null; true",
		"input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; " + openCmd,
		"uninstall dev.arcane.attacker",
	}
	if !slices.Equal(d.log, want) {
		t.Errorf("commands:\n%s", strings.Join(d.log, "\n"))
	}
}

func TestRunKeepsTheApp(t *testing.T) {
	d := &fakeDevice{app: allAtOnce}
	if _, err := run(t, t.Context(), d, true); err != nil || !d.installed {
		t.Errorf("installed %v, %v", d.installed, err)
	}
}

func TestRunBringsTheAppToTheFront(t *testing.T) {
	d := &fakeDevice{app: func(d *fakeDevice, start int, sc scenario) {
		d.result(true, "")
		d.p.Front = start // asks again after each step
	}}
	if res, err := run(t, t.Context(), d, false); err != nil || !res[2].OK || d.starts != 3 {
		t.Errorf("%d starts, %+v, %v", d.starts, res, err)
	}
}

func TestRunReopensAnEndedApp(t *testing.T) {
	d := &fakeDevice{app: func(d *fakeDevice, start int, sc scenario) {
		if start == 1 {
			d.result(true, "")
			d.alive = false
			return
		}
		d.result(false, "the test app's process ended during this step")
		d.result(true, "")
	}}
	if res, err := run(t, t.Context(), d, false); err != nil || d.starts != 2 || !res[2].OK || res[1].OK {
		t.Errorf("%d starts, %+v, %v", d.starts, res, err)
	}
}

func TestRunGivesUpOnAnAppThatKeepsEnding(t *testing.T) {
	d := &fakeDevice{app: func(d *fakeDevice, start int, sc scenario) {
		if start == 1 {
			d.result(true, "")
		}
		d.alive = false
	}}
	res, err := run(t, t.Context(), d, true)
	if err == nil || !strings.Contains(err.Error(), "keeps ending: FATAL EXCEPTION") || !res[0].OK || !strings.HasPrefix(res[1].Error, "not run") || d.installed {
		t.Errorf("%+v, %v, installed %v", res, err, d.installed)
	}
}

func TestRunStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	d := &fakeDevice{app: func(d *fakeDevice, _ int, sc scenario) {
		d.result(true, "")
		cancel()
	}}
	res, err := run(t, ctx, d, true)
	if !errors.Is(err, context.Canceled) || len(res) != 3 || d.installed {
		t.Errorf("%+v, %v, installed %v", res, err, d.installed)
	}
}

func TestRunExplainsMissingPermissions(t *testing.T) {
	d := &fakeDevice{app: func(d *fakeDevice, _ int, sc scenario) {
		d.p.NotGranted = []string{"com.example.victim.permission.PRIVATE"}
		d.result(false, "java.lang.SecurityException: Permission Denial")
		d.result(true, "")
		d.result(true, "")
	}}
	res, err := run(t, t.Context(), d, false)
	if err != nil || res[0].OK || res[0].Output != "out\nnote: Android did not grant the test app com.example.victim.permission.PRIVATE" || res[1].Output != "out" {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestRunRefusals(t *testing.T) {
	d := &fakeDevice{status: mobile.Status{State: mobile.StateStopped}}
	if _, err := run(t, t.Context(), d, false); !errors.Is(err, mobile.ErrNotReady) || len(d.log) != 0 {
		t.Errorf("%v, %v", err, d.log)
	}
	d = &fakeDevice{status: mobile.Status{State: mobile.StateReady, Control: mobile.Control{Holder: mobile.ActorOperator}}}
	if _, err := run(t, t.Context(), d, false); !errors.Is(err, mobile.ErrOperatorControl) || len(d.log) != 0 {
		t.Errorf("%v, %v", err, d.log)
	}
	d = &fakeDevice{installErr: errors.New("INSTALL_FAILED")}
	if _, err := run(t, t.Context(), d, false); err == nil || !strings.Contains(err.Error(), "INSTALL_FAILED") {
		t.Error(err)
	}
}

func TestParseProgress(t *testing.T) {
	p, err := parseProgress([]byte(`{"run":"r","state":"running","begun":1,"front":2,"sdk":30,"not_granted":["a.b"],
		"results":[{"index":0,"kind":"start_activity","ok":false,"error":"java.lang.SecurityException: no","output":"target: x"}]}`))
	if err != nil || p.Front != 2 || p.SDK != 30 || p.NotGranted[0] != "a.b" || p.Results[0].Error != "java.lang.SecurityException: no" {
		t.Errorf("%+v, %v", p, err)
	}
	if _, err := parseProgress([]byte(`{"run":`)); err == nil {
		t.Error("half a file was accepted")
	}
}
