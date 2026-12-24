// Package device runs ARCANE's own Android emulator: it downloads and verifies
// every part, boots the device without a window, shows it live, and installs,
// drives and observes apps on it. It implements mobile.Device, mobile.Forwarder
// and mobile.Recorder.
//
// It only ever acts on the emulator process it started itself, over that
// process's own loopback ports. It does not use an adb server, so phones and
// other emulators on the machine are out of reach by construction.
package device

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// Settings can change while the device runs; memory and cores apply at the
// next boot.
type Settings struct {
	RAMMB       int // guest memory; 0 = fitted to what the host has free
	Cores       int // guest processors, default half the host's, at most 4
	IdleMinutes int // stop after this long without use; 0 = default, negative = never
}

const (
	fullRAM, smallRAM = 2048, 1536 // what Android runs well with, and the least it runs with
	defaultIdle       = 20

	bootLimit = 6 * time.Minute
	// How long a resumed device may take to answer. It needs 5 to 25 seconds.
	resumeLimit = 75 * time.Second
	stopLimit   = 60 * time.Second
	// What a comfortable start needs beside the guest's own memory. Measured: a
	// 2 GB guest takes 2.3 GB from the host once booted and about 3.1 GB while
	// apps run. With less the host moves idle programs out of the way, which
	// works too, only slower.
	ramOverheadMB = 1000
)

func (s Settings) normal() Settings {
	if s.RAMMB <= 0 {
		s.RAMMB = 0
	} else {
		s.RAMMB = min(max(s.RAMMB, smallRAM), 8192)
	}
	if s.Cores <= 0 {
		s.Cores = min(runtime.NumCPU()/2, 4)
	}
	s.Cores = min(max(s.Cores, 1), max(runtime.NumCPU(), 1), 8)
	if s.IdleMinutes == 0 {
		s.IdleMinutes = defaultIdle
	}
	return s
}

// fitRAM settles the guest's memory. Without a choice of the operator's it goes
// by what is free, and rather keeps the size used last: states saved with
// another one cannot be resumed. note is set when the host will feel it.
func fitRAM(want, last int, free uint64) (ram int, note string, err error) {
	freeMB := int(free >> 20)
	if ram = want; ram == 0 {
		ram = fullRAM
		switch {
		case free == 0: // unknown
		case last == fullRAM && freeMB < fullRAM+ramOverheadMB/2, last == smallRAM && freeMB < fullRAM+2*ramOverheadMB,
			last != fullRAM && freeMB < fullRAM+ramOverheadMB:
			ram = smallRAM
		}
	}
	if free == 0 || freeMB >= ram+ramOverheadMB {
		return ram, "", nil
	}
	if freeMB < ram {
		tip := "Close other programs"
		if want > smallRAM {
			tip += " or lower the emulator's memory setting"
		}
		return 0, "", fmt.Errorf("not enough free memory to start the emulator: %s needed, %s free. %s", human(int64(ram)<<20), human(int64(free)), tip)
	}
	return ram, fmt.Sprintf("memory is tight: %s free, so the emulator gets %s and this computer may be slow for a while", human(int64(free)), human(int64(ram)<<20)), nil
}

type Options struct {
	Dir string // <data dir>/mobile
	// Proxy returns the recording proxy's host address ("127.0.0.1:8788") and its
	// CA certificate. An empty address means there is no recording proxy.
	Proxy func() (addr, caPath string)
	// Busy keeps the device from stopping when idle, e.g. while an assessment runs.
	Busy     func() bool
	Settings func() Settings
	Logf     func(format string, args ...any)
}

type Manager struct {
	opt   Options
	dir   string
	setup *setup

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	changed chan struct{} // closed and replaced whenever the status changes
	state   mobile.State
	err     string
	in      *instance
	settled chan struct{} // while booting or stopping: closed when that ends
	bootErr error
	endBoot context.CancelFunc // ends the boot under way
	halted  bool               // the boot under way was told to stop
	from    string             // the saved state the boot under way goes back to
	fromErr error              // why the last boot did not get that state
	info    guestInfo
	record  bool // wanted by the caller; survives a restart of the device
	unpin   string
	lastUse time.Time
	closed  bool

	ctl  control
	live live

	opMu sync.Mutex // one state-changing operation at a time: snapshot, recording, install
	inMu sync.Mutex // input events in order
}

// guestInfo is what the device reported last.
type guestInfo struct {
	android   string
	sdk       int
	abis      string
	w, h      int // natural orientation
	rotation  int // 0..3, quarter turns
	rooted    bool
	recording bool
	front     string
	bootedAt  time.Time
}

var (
	_ mobile.Device    = (*Manager)(nil)
	_ mobile.Forwarder = (*Manager)(nil)
	_ mobile.Recorder  = (*Manager)(nil)
)

func New(o Options) *Manager {
	if o.Logf == nil {
		o.Logf = log.Printf
	}
	if o.Proxy == nil {
		o.Proxy = func() (string, string) { return "", "" }
	}
	if o.Busy == nil {
		o.Busy = func() bool { return false }
	}
	if o.Settings == nil {
		o.Settings = func() Settings { return Settings{} }
	}
	if abs, err := filepath.Abs(o.Dir); err == nil {
		o.Dir = abs // the emulator runs with another working directory
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{opt: o, dir: o.Dir, setup: newSetup(o.Dir, hostKey(), o.Logf), ctx: ctx, cancel: cancel,
		changed: make(chan struct{}), state: mobile.StateStopped, lastUse: time.Now()}
	m.ctl.init(m.bump)
	m.live.init()
	go m.watchIdle()
	return m
}

// Dir is the folder everything lives in.
func (m *Manager) Dir() string { return m.dir }

// Tools returns the managed programs for the static analyzer.
func (m *Manager) Tools() Tools { return ToolPaths(m.dir) }

// ---- setup ----

func (m *Manager) Setup() mobile.SetupStatus { return m.setup.status() }

func (m *Manager) StartSetup(acceptLicenses bool) error {
	m.mu.Lock()
	running := m.in != nil || m.settled != nil
	m.mu.Unlock()
	if running && !m.setup.ready() {
		return errors.New("stop the emulator before updating it")
	}
	return m.setup.start(m.ctx, acceptLicenses)
}

func (m *Manager) CancelSetup() { m.setup.stop() }

// ---- status ----

// bump wakes everyone waiting for a status change.
func (m *Manager) bump() {
	m.mu.Lock()
	m.bumpLocked()
	m.mu.Unlock()
}

func (m *Manager) bumpLocked() {
	close(m.changed)
	m.changed = make(chan struct{})
}

// Changed returns a channel that closes at the next status change.
func (m *Manager) Changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

func (m *Manager) Status() mobile.Status {
	ctl := m.ctl.get()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := mobile.Status{State: m.state, Error: m.err, Control: ctl, Recording: m.info.recording, Unpinned: m.unpin,
		Android: m.info.android, SDK: m.info.sdk, ABIs: m.info.abis, Rooted: m.info.rooted, Foreground: m.info.front}
	st.Width, st.Height = m.info.size()
	if st.Width == 0 {
		st.Width, st.Height = screenW, screenH
	}
	if m.in != nil {
		st.Serial = m.in.serial
	}
	if m.state == mobile.StateBooting {
		st.Restoring = m.from
	}
	if m.state == mobile.StateReady {
		t := m.info.bootedAt
		st.BootedAt = &t
	}
	if m.state == mobile.StateStopped && !m.setup.ready() {
		st.State = mobile.StateNotInstalled
	}
	return st
}

// size is the screen as the operator sees it, in the current orientation.
func (g guestInfo) size() (w, h int) {
	if g.rotation%2 == 1 {
		return g.h, g.w
	}
	return g.w, g.h
}

func (m *Manager) setInfo(f func(*guestInfo)) {
	m.mu.Lock()
	old := m.info
	f(&m.info)
	if m.info != old {
		m.bumpLocked()
	}
	m.mu.Unlock()
}

func (m *Manager) touch() {
	m.mu.Lock()
	m.lastUse = time.Now()
	m.mu.Unlock()
}

// ready returns the running device and counts as use.
func (m *Manager) ready() (*instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != mobile.StateReady || m.in == nil {
		if m.state == mobile.StateStopped && !m.setup.ready() {
			return nil, mobile.ErrNotInstalled
		}
		return nil, mobile.ErrNotReady
	}
	m.lastUse = time.Now()
	return m.in, nil
}

// ---- lifecycle ----

// StartBoot begins booting and returns at once.
func (m *Manager) StartBoot() error {
	_, err := m.beginBoot()
	return err
}

func (m *Manager) Boot(ctx context.Context) error {
	for {
		wait, err := m.beginBoot()
		if err != nil || wait == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait:
		}
		m.mu.Lock()
		state, bootErr := m.state, m.bootErr
		m.mu.Unlock()
		if state == mobile.StateReady {
			return nil
		}
		if bootErr != nil {
			return bootErr
		}
		// It had been stopping: now boot.
	}
}

// beginBoot returns nil when the device is ready, otherwise a channel that
// closes when the boot, or a stop still under way, has ended.
func (m *Manager) beginBoot() (<-chan struct{}, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("ARCANE is shutting down")
	}
	switch m.state {
	case mobile.StateReady:
		m.lastUse = time.Now()
		return nil, nil
	case mobile.StateBooting, mobile.StateStopping:
		return m.settled, nil
	}
	if !m.setup.ready() {
		return nil, mobile.ErrNotInstalled
	}
	if a := detectAccel(); !a.OK {
		return nil, errors.New("hardware acceleration is off: " + a.Detail)
	}
	set := m.opt.Settings().normal()
	ram, note, err := fitRAM(set.RAMMB, m.lastRAM(), freeRAM())
	if err != nil {
		return nil, err
	}
	if set.RAMMB = ram; note != "" {
		m.opt.Logf("[mobile] %s", note)
	}
	return m.startLocked(set, "", nil), nil
}

// startLocked boots in the background, from the saved state named from or, when
// that is empty, from what the last stop left. first runs before anything else.
func (m *Manager) startLocked(set Settings, from string, first func()) <-chan struct{} {
	ctx, cancel := context.WithTimeout(m.ctx, bootLimit)
	done := make(chan struct{})
	m.state, m.err, m.bootErr, m.settled = mobile.StateBooting, "", nil, done
	m.endBoot, m.halted, m.from, m.fromErr = cancel, false, from, nil
	m.lastUse = time.Now()
	m.bumpLocked()
	go func() {
		defer cancel()
		if first != nil {
			first()
		}
		in, err := m.boot(ctx, set, from)
		m.mu.Lock()
		if m.halted {
			if in != nil {
				in.kill()
			}
			err = errHalted
		}
		m.settled, m.from = nil, ""
		m.lastUse = time.Now()
		switch {
		case err == nil:
			m.state = mobile.StateReady
			go m.supervise(in)
		case err == errHalted:
			m.in, m.state, m.err, m.bootErr, m.info = nil, mobile.StateStopped, "", err, guestInfo{}
		default:
			if errors.Is(err, context.DeadlineExceeded) {
				err = fmt.Errorf("the emulator did not finish starting within %d minutes", int(bootLimit.Minutes()))
			}
			m.in, m.state, m.err, m.bootErr, m.info = nil, mobile.StateError, err.Error(), err, guestInfo{}
			m.opt.Logf("[mobile] boot failed: %v", err)
		}
		m.bumpLocked()
		m.mu.Unlock()
		close(done)
	}()
	return done
}

var errHalted = errors.New("the emulator was stopped while starting")

func (m *Manager) boot(ctx context.Context, set Settings, from string) (*instance, error) {
	began := time.Now()
	if n := killUnder(filepath.Join(m.dir, "sdk")); n > 0 {
		m.opt.Logf("[mobile] ended %d emulator processes left over from an earlier run", n)
	}
	for {
		quick, err := m.prepareAVD(set)
		if err != nil {
			return nil, err
		}
		state, kind := from, "saved state"
		if state == "" {
			if kind = "cold boot"; quick {
				state, kind = quickboot, "quick boot"
			}
		}
		in, err := m.launch(ctx, set, state)
		if err == nil {
			err = m.settle(ctx, in, state)
		}
		if err == nil {
			m.opt.Logf("[mobile] emulator ready after %.1f s (%s)", time.Since(began).Seconds(), kind)
			return in, nil
		}
		if in != nil {
			in.kill()
		}
		switch {
		case ctx.Err() != nil:
			if quick && from == "" && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				m.dropQuickboot() // or the next start would hang the same way
			}
			return nil, ctx.Err()
		case from != "":
			m.opt.Logf("[mobile] starting from the saved state %q failed: %v", from, err)
			if errors.Is(err, errBadState) {
				removeAll(m.snapshotDir(from)) // it will never work
			}
			m.mu.Lock()
			m.fromErr = err
			m.mu.Unlock()
			from = ""
		case quick:
			m.opt.Logf("[mobile] resuming the saved state failed, starting fresh: %v", err)
			m.dropQuickboot()
			if m.hasSnapshot(quickboot) {
				return nil, err // it cannot be removed: do not try it for ever
			}
		default:
			return nil, err
		}
	}
}

// supervise notices when the emulator dies on its own.
func (m *Manager) supervise(in *instance) {
	<-in.p.done
	in.cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.in != in || m.state != mobile.StateReady {
		return // a stop asked for it
	}
	m.in, m.state, m.info, m.unpin = nil, mobile.StateError, guestInfo{}, ""
	in.mu.Lock()
	m.err = in.aborted
	in.mu.Unlock()
	if m.err == "" {
		m.err = "the emulator stopped unexpectedly"
		if tail := in.logTail(); tail != "" {
			m.err += ": " + tail
		}
	}
	m.opt.Logf("[mobile] %s", m.err)
	m.bumpLocked()
}

// StartStop begins stopping and returns at once.
func (m *Manager) StartStop() { m.beginStop(true) }

func (m *Manager) Stop(ctx context.Context) error {
	wait := m.beginStop(true)
	if wait == nil {
		return nil
	}
	select {
	case <-wait:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) beginStop(save bool) <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.state {
	case mobile.StateStopping:
		return m.settled
	case mobile.StateBooting:
		// Boot owns the process; end it there and let boot clean up.
		m.halted = true
		m.endBoot()
		return m.settled
	case mobile.StateReady:
	default:
		m.state, m.err = mobile.StateStopped, ""
		m.bumpLocked()
		return nil
	}
	in, done := m.in, make(chan struct{})
	m.state, m.settled = mobile.StateStopping, done
	m.bumpLocked()
	go func() {
		if save {
			ctx, cancel := context.WithTimeout(context.Background(), stopLimit)
			m.saveQuickboot(ctx, in)
			cancel()
		}
		in.end()
		m.live.reset()
		m.mu.Lock()
		m.in, m.state, m.err, m.settled, m.info, m.unpin = nil, mobile.StateStopped, "", nil, guestInfo{}, ""
		m.bumpLocked()
		m.mu.Unlock()
		close(done)
	}()
	return done
}

// Close stops the emulator for good: without saving its state when time is short.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	m.cancel() // ends a boot, a download and the watchers
	m.setup.stop()
	for {
		wait := m.beginStop(true)
		if wait == nil {
			return nil
		}
		<-wait
	}
}

func (m *Manager) watchIdle() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		if m.idleFor(time.Now()) {
			m.opt.Logf("[mobile] stopping the emulator after it was idle")
			m.beginStop(true)
		}
	}
}

// idleFor reports whether the device has gone unused long enough to stop it.
func (m *Manager) idleFor(now time.Time) bool {
	limit := m.opt.Settings().normal().IdleMinutes
	if limit < 0 || m.live.watched() || m.ctl.get().Requested || m.opt.Busy() {
		m.touch()
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == mobile.StateReady && now.Sub(m.lastUse) > time.Duration(limit)*time.Minute
}

func removeAll(paths ...string) {
	for _, p := range paths {
		_ = os.RemoveAll(p)
	}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
