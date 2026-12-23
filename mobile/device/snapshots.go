package device

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// quickboot is the state saved when the device stops, so the next start takes
// seconds. It is ARCANE's own and not listed.
const quickboot = "arcane_quickboot"

const snapshotLimit = 3 * time.Minute

var snapshotName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func validSnapshot(name string) error {
	if !snapshotName.MatchString(name) || name == quickboot || name == "default_boot" {
		return errors.New("a snapshot name has 1 to 40 lowercase letters, digits, - and _, such as logged-in")
	}
	return nil
}

func (m *Manager) snapshotDir(name string) string {
	return m.path("avd", avdName+".avd", "snapshots", name)
}

func (m *Manager) hasSnapshot(name string) bool {
	_, err := os.Stat(filepath.Join(m.snapshotDir(name), "snapshot.pb"))
	return err == nil && m.fits(name)
}

// hwNote holds the hardware a state was saved with: it can only be resumed
// with the same.
const hwNote = "hardware.arcane"

func (m *Manager) fits(name string) bool {
	b, err := os.ReadFile(filepath.Join(m.snapshotDir(name), hwNote))
	return err != nil || string(b) == m.hardware()
}

func (m *Manager) dropQuickboot() { removeAll(m.snapshotDir(quickboot)) }

// saveQuickboot stores the running state for the next start. When it does not
// work out, the next start is simply a cold one.
func (m *Manager) saveQuickboot(ctx context.Context, in *instance) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := m.look(ctx, in); err != nil {
		m.opt.Logf("[mobile] the device state was not saved because Android does not answer properly: %v", err)
		m.dropQuickboot()
		return
	}
	began := time.Now()
	if err := in.saveState(ctx, quickboot, stopLimit); err != nil {
		m.opt.Logf("[mobile] the device state was not saved: %v", err)
		m.dropQuickboot()
		return
	}
	m.opt.Logf("[mobile] device state saved in %.1f s", time.Since(began).Seconds())
}

// Now and then a state saved while the device was very busy is bad: resumed, it
// hangs within seconds, every time. The cause is inside the emulator and not
// known, so a resumed device is checked before it is used: a short sleep on
// each processor has to end.
const probeCPUs = `i=0; for c in /sys/devices/system/cpu/cpu[0-9]*; do taskset $(printf %x $((1<<i))) sleep 0.05 & i=$((i+1)); done; wait; echo ok`

var errBadState = errors.New("the saved state is damaged: the device hangs when it is resumed")

func (in *instance) checkResumed(ctx context.Context) error {
	tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := in.shell(tctx, probeCPUs)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-in.p.done:
		return in.died()
	default:
	}
	if err != nil || !strings.HasSuffix(strings.TrimSpace(out), "ok") {
		return errBadState
	}
	return nil
}

// saveState saves the running state under name.
func (in *instance) saveState(ctx context.Context, name string, limit time.Duration) error {
	in.helper.stop()
	return in.snapshotCall(ctx, "SaveSnapshot", name, limit)
}

func (m *Manager) SaveSnapshot(ctx context.Context, name string) error {
	if err := validSnapshot(name); err != nil {
		return err
	}
	in, err := m.ready()
	if err != nil {
		return err
	}
	if err := m.look(ctx, in); err != nil {
		return fmt.Errorf("Android does not answer properly, so its state is not worth saving: %w", err)
	}
	if free := freeDisk(m.dir); free > 0 && free < 4<<30 {
		return fmt.Errorf("not enough disk space for a snapshot: %s free, 4 GB needed", human(int64(free)))
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	defer m.touch()
	if err := in.saveState(ctx, name, snapshotLimit); err != nil {
		return fmt.Errorf("saving the snapshot: %w", err)
	}
	return os.WriteFile(filepath.Join(m.snapshotDir(name), hwNote), []byte(m.hardware()), 0o644)
}

// LoadSnapshot puts the device back to a saved state by starting the emulator
// from it. The emulator can load a state while it runs, too, but then it
// sometimes locks up for good: measured with 37.3.10, the call never returns,
// it uses no processor time and twice the memory. A start takes as long and
// has the same checks as any other: root, clock, proxy, certificate, scripts.
func (m *Manager) LoadSnapshot(ctx context.Context, name string) error {
	if err := validSnapshot(name); err != nil {
		return err
	}
	in, err := m.ready()
	if err != nil {
		return err
	}
	if !m.hasSnapshot(name) {
		// The two names mean the same state: the first account, signed in.
		alias := map[string]string{"logged-in": "account-a", "account-a": "logged-in"}[name]
		if alias == "" || !m.hasSnapshot(alias) {
			if !m.fits(name) {
				return fmt.Errorf("the snapshot %q was saved with another memory size and cannot be restored", name)
			}
			return fmt.Errorf("there is no snapshot named %q", name)
		}
		name = alias
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.inMu.Lock() // no input into a device that is being replaced
	defer m.inMu.Unlock()
	defer m.touch()
	set := m.opt.Settings().normal()
	if _, err := fmt.Sscan(m.hardware(), &set.RAMMB, &set.Cores); err != nil {
		return fmt.Errorf("the device's memory size is not known: %w", err)
	}
	m.mu.Lock()
	if m.in != in || m.state != mobile.StateReady {
		m.mu.Unlock()
		return mobile.ErrNotReady
	}
	done := m.startLocked(set, name, in.end)
	m.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bootErr != nil {
		return fmt.Errorf("the device did not come back from the saved state: %w", m.bootErr)
	}
	if m.fromErr != nil {
		return fmt.Errorf("the device could not start from the saved state, so it runs without it: %w", m.fromErr)
	}
	return nil
}

// Snapshots lists what is saved on disk; the device need not run.
func (m *Manager) Snapshots(context.Context) ([]mobile.SnapshotInfo, error) {
	out := []mobile.SnapshotInfo{}
	dirs, err := os.ReadDir(filepath.Dir(m.snapshotDir("x")))
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if !d.IsDir() || validSnapshot(d.Name()) != nil || !m.fits(d.Name()) {
			continue
		}
		st, err := os.Stat(filepath.Join(m.snapshotDir(d.Name()), "snapshot.pb"))
		if err != nil {
			continue // incomplete
		}
		s := mobile.SnapshotInfo{Name: d.Name(), CreatedAt: st.ModTime()}
		files, _ := os.ReadDir(m.snapshotDir(d.Name()))
		for _, f := range files {
			if fi, err := f.Info(); err == nil {
				s.SizeBytes += fi.Size()
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}
