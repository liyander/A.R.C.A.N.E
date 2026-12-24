package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// settle takes a started emulator to the point where the device is usable:
// booted, root, prepared, and with the recording state the caller wants.
func (m *Manager) settle(ctx context.Context, in *instance, from string) error {
	if err := m.waitAnswering(ctx, in, from); err != nil {
		return err
	}
	if err := m.provision(ctx, in); err != nil {
		return err
	}
	if err := m.refresh(ctx, in); err != nil {
		return err
	}
	if err := m.waitUsable(ctx, in); err != nil {
		return err
	}
	m.checkKept(ctx, in) // a saved state may bring a running script back
	m.setInfo(func(g *guestInfo) { g.bootedAt = time.Now() })
	go m.poll(in)
	return nil
}

// waitAnswering waits until Android has started and commands run as root. A
// resumed device was up already: when it does not answer soon it never will.
func (m *Manager) waitAnswering(ctx context.Context, in *instance, from string) error {
	wctx, cancel := ctx, context.CancelFunc(func() {})
	if from != "" {
		wctx, cancel = context.WithTimeout(ctx, resumeLimit)
	}
	defer cancel()
	err := m.waitBooted(wctx, in)
	if err == nil {
		err = m.becomeRoot(wctx, in)
	}
	if err == nil && from != "" {
		err = in.checkResumed(wctx)
	}
	if err != nil && ctx.Err() == nil && wctx.Err() != nil {
		return errBadState
	}
	return err
}

// waitUsable waits until Android's system service tells what is in front. The
// boot flags alone also hold for a device whose system service has crashed.
func (m *Manager) waitUsable(ctx context.Context, in *instance) error {
	var err error
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); {
		if err = m.look(ctx, in); err == nil {
			return nil
		}
		if perr := in.pause(ctx, 500*time.Millisecond); perr != nil {
			return perr
		}
	}
	return fmt.Errorf("Android's system service does not answer: %w", err)
}

func (m *Manager) waitBooted(ctx context.Context, in *instance) error {
	for {
		tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		out, err := in.shell(tctx, "getprop sys.boot_completed; getprop dev.bootcomplete; pm path android; service check package")
		cancel()
		if err == nil && strings.HasPrefix(out, "1") && strings.Contains(out, "package:/system/framework") {
			return nil
		}
		if err := in.pause(ctx, 400*time.Millisecond); err != nil {
			return err
		}
	}
}

// becomeRoot restarts the device's debug daemon as root, which the image
// allows, and waits until it is back.
func (m *Manager) becomeRoot(ctx context.Context, in *instance) error {
	for i := 0; i < 20; i++ {
		tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		out, err := in.shell(tctx, "id -u")
		if err == nil && out == "0" {
			cancel()
			return nil
		}
		if err == nil {
			if c, e := in.conn(tctx); e == nil {
				if s, e := c.open(tctx, "root:"); e == nil {
					_, _ = readAll(tctx, s)
					s.Close()
				}
				c.close()
			}
		}
		cancel()
		if err := in.pause(ctx, 500*time.Millisecond); err != nil {
			return err
		}
	}
	return errors.New("this device image does not allow root access")
}

// provisionScript makes the device quiet and predictable. It is safe to repeat.
// Chrome reads its switches from the file only while it is the app chosen for
// debugging; they skip the welcome screens that would cover the first page.
const provisionScript = `
mkdir -p ` + devDir + ` && chmod 700 ` + devDir + `
settings put global window_animation_scale 0
settings put global transition_animation_scale 0
settings put global animator_duration_scale 0
settings put global package_verifier_enable 0
settings put global verifier_verify_adb_installs 0
settings put global package_verifier_user_consent -1
settings put global stay_on_while_plugged_in 7
settings put system screen_off_timeout 2147483647
settings put secure immersive_mode_confirmations confirmed
settings put secure show_ime_with_hard_keyboard 0
settings put global device_provisioned 1
settings put secure user_setup_complete 1
locksettings set-disabled true >/dev/null
svc power stayon true
input keyevent KEYCODE_WAKEUP
wm dismiss-keyguard
echo "chrome --disable-fre --no-default-browser-check --no-first-run --disable-features=Translate" > /data/local/tmp/chrome-command-line
chmod 644 /data/local/tmp/chrome-command-line
am set-debug-app --persistent com.android.chrome
on=$(pm list packages -e)
for p in ` + quietApps + `; do
  case "$on" in *"package:$p"*) pm disable-user --user 0 $p >/dev/null 2>&1 ;; esac
done
exit 0`

// quietApps are turned off: nobody needs them for testing, and their background
// requests would bury those of the app under test. Google Play services, the
// browser, the keyboard and the file picker stay on, because apps rely on them.
const quietApps = `com.google.android.googlequicksearchbox com.google.android.youtube com.google.android.apps.youtube.music ` +
	`com.google.android.apps.maps com.google.android.gm com.google.android.apps.docs com.google.android.apps.photos ` +
	`com.google.android.videos com.google.android.music com.google.android.calendar com.google.android.apps.tachyon ` +
	`com.google.android.apps.wellbeing com.google.android.projection.gearhead com.google.android.feedback com.google.android.tts`

func (m *Manager) provision(ctx context.Context, in *instance) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := in.shell(ctx, provisionScript); err != nil {
		return fmt.Errorf("preparing the device: %w", err)
	}
	if err := in.write(ctx, helperJar, helperDex); err != nil {
		return fmt.Errorf("preparing the device: %w", err)
	}
	return nil
}

func (in *instance) write(ctx context.Context, path string, data []byte) error {
	var out capped
	return in.exec(ctx, "cat > "+quote(path), bytes.NewReader(data), &out)
}

// refresh re-establishes everything that a boot or a restored snapshot may
// have changed: root, clock, screen facts, proxy and certificate.
func (m *Manager) refresh(ctx context.Context, in *instance) error {
	if err := m.becomeRoot(ctx, in); err != nil {
		return err
	}
	if err := m.setClock(ctx, in); err != nil {
		m.opt.Logf("[mobile] setting the device clock: %v", err)
	}
	props, err := in.shell(ctx, "getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.product.cpu.abilist; id -u; wm size")
	if err != nil {
		return err
	}
	l := strings.Split(props, "\n")
	if len(l) < 5 {
		return fmt.Errorf("unexpected answer from the device: %q", clip(props, 200))
	}
	sdk, _ := strconv.Atoi(l[1])
	w, h := parseWMSize(strings.Join(l[4:], "\n"))
	if w == 0 {
		w, h = screenW, screenH
	}
	m.setInfo(func(g *guestInfo) {
		g.android, g.sdk, g.abis, g.rooted, g.w, g.h = l[0], sdk, l[2], l[3] == "0", w, h
	})
	m.mu.Lock()
	want := m.record
	m.mu.Unlock()
	if err := m.applyRecording(ctx, in, want); err != nil {
		if !want {
			return err
		}
		// Better a device without recording than none; the status says so.
		m.opt.Logf("[mobile] recording could not be turned on: %v", err)
		if err := m.applyRecording(ctx, in, false); err != nil {
			return err
		}
	}
	return nil
}

func parseWMSize(s string) (w, h int) {
	for _, l := range strings.Split(s, "\n") { // an override comes last and wins
		if _, v, ok := strings.Cut(l, "size:"); ok {
			_, _ = fmt.Sscanf(strings.TrimSpace(v), "%dx%d", &w, &h)
		}
	}
	return
}

// setClock matters after a restored snapshot: a device living in the past
// rejects TLS certificates and expires sessions wrongly.
func (m *Manager) setClock(ctx context.Context, in *instance) error {
	_, err := in.shell(ctx, fmt.Sprintf("date -u @%d >/dev/null", time.Now().Unix()))
	return err
}

// brokenLimit is how long Android may take to restart its system service.
const brokenLimit = 90 * time.Second

// poll keeps the status current: what is in front and how the screen is
// turned. It runs often only while someone watches or the agent works.
func (m *Manager) poll(in *instance) {
	fails, lastKept, last, good := 0, time.Now(), time.Time{}, time.Now()
	for {
		if !sleep(in.ctx, 400*time.Millisecond) {
			return
		}
		if m.live.mode() == modeOff && time.Since(last) < 5*time.Second {
			continue
		}
		last = time.Now()
		m.mu.Lock()
		current := m.in == in && m.state == mobile.StateReady
		m.mu.Unlock()
		if !current {
			continue // still booting, or a snapshot is being loaded
		}
		if err := m.look(in.ctx, in); err != nil {
			if fails++; fails == silentAfter {
				m.opt.Logf("[mobile] the device does not answer: %v", err)
			}
			if !m.guestAnswers(in, fails) {
				return
			}
			if time.Since(good) > brokenLimit && m.opMu.TryLock() {
				m.opt.Logf("[mobile] Android's system service has stopped working; ending the emulator")
				m.dropQuickboot()
				in.giveUp("Android's system service stopped working")
				m.opMu.Unlock()
				return
			}
			continue
		}
		fails, good = 0, time.Now()
		m.ensureCapture()
		m.mu.Lock()
		kept := m.unpin != ""
		m.mu.Unlock()
		if kept && time.Since(lastKept) > 5*time.Second {
			lastKept = time.Now()
			m.checkKept(in.ctx, in)
		}
	}
}

// guestAnswers restarts nothing: it ends an emulator that has been silent on
// every channel for a while, so that the status tells the truth.
func (m *Manager) guestAnswers(in *instance, fails int) bool {
	if fails < silentAfter {
		return true
	}
	ctx, cancel := context.WithTimeout(in.ctx, 12*time.Second)
	defer cancel()
	if _, err := in.shell(ctx, "true"); err == nil {
		return true
	}
	if !m.opMu.TryLock() { // a snapshot pauses the guest
		return true
	}
	defer m.opMu.Unlock()
	m.opt.Logf("[mobile] the device stopped responding; ending the emulator")
	in.giveUp("the device stopped responding")
	return false
}

// silentAfter failed looks of up to 8 seconds each, the device gets one last
// chance to answer.
const silentAfter = 3

func (m *Manager) look(ctx context.Context, in *instance) error {
	out, err := in.helper.call(ctx, in, "state", 8*time.Second)
	if err != nil {
		return err
	}
	rot, w, h, front, err := parseState(out)
	if err != nil {
		return err
	}
	if rot%2 == 1 {
		w, h = h, w // the device reports the turned size
	}
	m.setInfo(func(g *guestInfo) { g.rotation, g.w, g.h, g.front = rot, w, h, front })
	return nil
}

func parseState(s string) (rot, w, h int, front string, err error) {
	f := strings.SplitN(s, " ", 4)
	if len(f) != 4 {
		return 0, 0, 0, "", errHelperGarbled
	}
	n := make([]int, 3)
	for i := range n {
		if n[i], err = strconv.Atoi(f[i]); err != nil {
			return 0, 0, 0, "", errHelperGarbled
		}
	}
	return n[0] & 3, n[1], n[2], f[3], nil
}
