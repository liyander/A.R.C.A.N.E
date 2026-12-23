package device

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const (
	avdName = "arcane"

	// 360x740 dp at 2 px each: a common phone layout at less than half the
	// pixels of a full-HD panel, which is what software rendering costs.
	screenW, screenH, screenDPI = 720, 1480, 320

	// adb servers look for emulators on the ports 5554 to 5585. Staying above
	// keeps the operator's own tools from ever seeing this device.
	firstConsolePort, lastConsolePort = 5600, 5680
)

// instance is one run of the emulator.
type instance struct {
	p       *proc
	ctx     context.Context // ends with the process
	cancel  context.CancelFunc
	serial  string
	adbAddr string
	key     *rsa.PrivateKey
	rpc     *rpcClient
	log     string
	helper  helper

	mu      sync.Mutex
	adb     *adbConn
	aborted string
}

func (in *instance) kill() {
	in.cancel()
	in.mu.Lock()
	c := in.adb
	in.adb = nil
	in.mu.Unlock()
	if c != nil {
		c.close()
	}
	if in.rpc != nil {
		in.rpc.close()
	}
	in.p.kill()
}

// end pauses the device first, which writes its disks out, and then ends the
// emulator.
func (in *instance) end() {
	ctx, cancel := context.WithTimeout(in.ctx, 3*time.Second)
	defer cancel()
	if in.rpc != nil && in.setVM(ctx, vmPaused) == nil {
		for in.vmState(ctx) != vmPaused && sleep(ctx, 50*time.Millisecond) {
		}
	}
	in.kill()
}

// giveUp ends an emulator that no longer works; why goes into the status.
func (in *instance) giveUp(why string) {
	in.mu.Lock()
	in.aborted = why
	in.mu.Unlock()
	in.p.kill()
}

func (in *instance) died() error {
	msg := "the emulator stopped while starting"
	if t := in.logTail(); t != "" {
		msg += ": " + t
	}
	return errors.New(msg)
}

// logTail returns the emulator's last error lines, for messages to the operator.
func (in *instance) logTail() string {
	f, err := os.Open(in.log)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 64<<10 {
		_, _ = f.Seek(-64<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	return errorLines(string(b))
}

func errorLines(s string) string {
	var bad []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "adb daemon on port") {
			continue // as intended: there is no adb server to announce itself to
		}
		if strings.HasPrefix(l, "ERROR") || strings.HasPrefix(l, "FATAL") || strings.HasPrefix(l, "PANIC") {
			_, msg, ok := strings.Cut(l, "|")
			if !ok {
				msg = l
			}
			bad = append(bad, oneLine(msg))
		}
	}
	if len(bad) > 3 {
		bad = bad[len(bad)-3:]
	}
	return strings.Join(bad, "; ")
}

// conn returns the live connection to the device, making a new one if the old
// one broke. Every new connection first proves it reached ARCANE's own device.
func (in *instance) conn(ctx context.Context) (*adbConn, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.adb != nil && in.adb.alive() {
		return in.adb, nil
	}
	if in.ctx.Err() != nil {
		return nil, mobile.ErrNotReady
	}
	c, err := dialADB(ctx, in.adbAddr, in.key)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := c.run(cctx, "getprop ro.boot.qemu.avd_name; getprop ro.kernel.qemu.avd_name", nil, &out, io.Discard); err != nil {
		c.close()
		return nil, err
	}
	if !ownDevice(out.String()) {
		c.close()
		return nil, errors.New("the device that answered is not ARCANE's own emulator")
	}
	in.adb = c
	return c, nil
}

func ownDevice(props string) bool {
	found := false
	for _, l := range strings.Fields(props) {
		if l != avdName {
			return false
		}
		found = true
	}
	return found
}

// shell runs a command and returns what it printed; a failure becomes an error.
func (in *instance) shell(ctx context.Context, cmd string) (string, error) {
	var out capped
	out.max = 32 << 20
	err := in.exec(ctx, cmd, nil, &out)
	return strings.TrimSpace(out.String()), err
}

func (in *instance) exec(ctx context.Context, cmd string, stdin io.Reader, stdout io.Writer) error {
	c, err := in.conn(ctx)
	if err != nil {
		return err
	}
	var se capped
	se.max = 4 << 10
	code, err := c.run(ctx, cmd, stdin, stdout, &se)
	if err != nil {
		return err
	}
	if code != 0 {
		msg := oneLine(se.String())
		if b, ok := stdout.(*capped); ok && msg == "" {
			msg = clip(oneLine(b.String()), 300)
		}
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", code)
		}
		return errors.New(msg)
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// quote makes s one word for the device's shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ---- virtual device files ----

func (m *Manager) path(elem ...string) string {
	return filepath.Join(append([]string{m.dir}, elem...)...)
}

func avdConfig(set Settings, host string) string {
	abi, arch := guestABI(host), "x86_64"
	if abi == "arm64-v8a" {
		arch = "arm64"
	}
	lines := [][2]string{
		{"AvdId", avdName}, {"avd.ini.displayname", "ARCANE"}, {"avd.ini.encoding", "UTF-8"},
		{"abi.type", abi}, {"hw.cpu.arch", arch}, {"hw.cpu.ncore", strconv.Itoa(set.Cores)},
		{"hw.ramSize", strconv.Itoa(set.RAMMB)}, {"vm.heapSize", "256"}, {"disk.dataPartition.size", "6G"},
		{"image.sysdir.1", strings.TrimPrefix(imageDir(host), "sdk/") + "/"}, {"tag.id", imageTag}, {"tag.display", "Google APIs"},
		{"PlayStore.enabled", "false"},
		{"hw.lcd.width", strconv.Itoa(screenW)}, {"hw.lcd.height", strconv.Itoa(screenH)}, {"hw.lcd.density", strconv.Itoa(screenDPI)},
		{"skin.name", fmt.Sprintf("%dx%d", screenW, screenH)}, {"skin.path", "_no_skin"}, {"showDeviceFrame", "no"},
		{"hw.gpu.enabled", "yes"}, {"hw.gpu.mode", "auto"}, {"hw.keyboard", "yes"}, {"hw.mainKeys", "no"}, {"hw.initialOrientation", "portrait"},
		{"hw.audioInput", "no"}, {"hw.audioOutput", "no"}, {"hw.camera.back", "emulated"}, {"hw.camera.front", "emulated"},
		{"hw.sdCard", "no"}, {"hw.gps", "yes"}, {"hw.battery", "yes"}, {"hw.accelerometer", "yes"}, {"hw.gyroscope", "yes"},
		{"hw.device.manufacturer", "Google"}, {"hw.device.name", "pixel_3"},
		{"runtime.network.speed", "full"}, {"runtime.network.latency", "none"},
		{"fastboot.forceColdBoot", "no"}, {"fastboot.forceFastBoot", "yes"},
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l[0] + "=" + l[1] + "\n")
	}
	return b.String()
}

// prepareAVD writes the device definition and clears what a killed run left
// behind. quick reports whether a saved state can be resumed.
func (m *Manager) prepareAVD(set Settings) (quick bool, err error) {
	dir := m.path("avd", avdName+".avd")
	for _, d := range []string{dir, m.path("home"), m.path("tmp"), m.path("logs"), m.path("sdk", "platforms")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return false, err
		}
	}
	// Disk overlays and saved states hold absolute paths. When the data folder
	// moved they are useless, and would otherwise keep the device from starting.
	place := m.path("avd", "location")
	if b, err := os.ReadFile(place); err == nil && string(b) != m.dir {
		m.opt.Logf("[mobile] the data folder moved: starting with a fresh device")
		removeAll(dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
	}
	files := map[string]string{
		place:                            m.dir,
		m.path("avd", avdName+".ini"):    "avd.ini.encoding=UTF-8\npath=" + dir + "\ntarget=android-30\n",
		filepath.Join(dir, "config.ini"): avdConfig(set, hostKey()),
	}
	for name, content := range files {
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			return false, err
		}
	}
	locks, _ := filepath.Glob(filepath.Join(dir, "*.lock"))
	removeAll(locks...)
	removeAll(m.path("tmp"))
	if err := os.MkdirAll(m.path("tmp"), 0o755); err != nil {
		return false, err
	}
	// A state saved with other memory or processor settings cannot be resumed.
	want := fmt.Sprintf("%d %d", set.RAMMB, set.Cores)
	if m.hardware() != want {
		m.dropQuickboot()
	}
	if err := os.WriteFile(m.hardwareFile(), []byte(want), 0o644); err != nil {
		return false, err
	}
	return m.hasSnapshot(quickboot), nil
}

func (m *Manager) hardwareFile() string {
	return m.path("avd", avdName+".avd", "hardware.arcane")
}

// hardware is the memory and processor count of the last run: "2048 4".
func (m *Manager) hardware() string {
	b, _ := os.ReadFile(m.hardwareFile())
	return string(b)
}

func (m *Manager) lastRAM() (mb int) {
	_, _ = fmt.Sscan(m.hardware(), &mb)
	return mb
}

func (m *Manager) childEnv() []string {
	sdk, home := m.path("sdk"), m.path("home")
	env := append(childEnvBase(),
		"ANDROID_SDK_ROOT="+sdk, "ANDROID_HOME="+sdk, "ANDROID_USER_HOME="+home, "ANDROID_EMULATOR_HOME="+home, "ANDROID_AVD_HOME="+m.path("avd"),
		// Nothing listens here: the emulator must not announce itself to an adb server.
		"ANDROID_ADB_SERVER_PORT=1", "ANDROID_ADB_SERVER_ADDRESS=127.0.0.1")
	// Its run files, with the access token, go to ARCANE's folder as well.
	switch runtime.GOOS {
	case "windows":
		env = replaceEnv(env, "LOCALAPPDATA", home)
		env = replaceEnv(env, "TEMP", m.path("tmp"))
		env = replaceEnv(env, "TMP", m.path("tmp"))
	case "linux":
		env = replaceEnv(env, "XDG_RUNTIME_DIR", home)
		env = replaceEnv(env, "TMPDIR", m.path("tmp"))
	}
	return env
}

func replaceEnv(env []string, key, val string) []string {
	out := env[:0]
	for _, e := range env {
		if !strings.HasPrefix(strings.ToUpper(e), strings.ToUpper(key)+"=") {
			out = append(out, e)
		}
	}
	return append(out, key+"="+val)
}

func portFree(port int) bool {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func pickPorts(free func(int) bool) (console, grpc int, err error) {
	for p := firstConsolePort; p <= lastConsolePort; p += 4 {
		if free(p) && free(p+1) && free(p+2) {
			return p, p + 2, nil
		}
	}
	return 0, 0, errors.New("no free ports for the emulator between 5600 and 5682")
}

// launchArgs starts from the saved state named from, or fresh when it is empty.
func (m *Manager) launchArgs(set Settings, from string, console, grpc int) []string {
	args := []string{"-avd", avdName, "-no-window", "-no-audio", "-no-boot-anim", "-no-metrics", "-crash-report-mode", "never",
		"-ports", fmt.Sprintf("%d,%d", console, console+1), "-grpc", strconv.Itoa(grpc), "-grpc-use-token",
		"-memory", strconv.Itoa(set.RAMMB), "-cores", strconv.Itoa(set.Cores), "-gpu", "auto", "-netdelay", "none", "-netspeed", "full",
		"-no-location-ui", "-no-snapshot-save"}
	if from != "" {
		args = append(args, "-snapshot", from)
	} else {
		args = append(args, "-no-snapshot-load")
	}
	if runtime.GOOS == "darwin" {
		// macOS cannot tie a child's life to ours; the emulator ends itself when nobody talks to it.
		args = append(args, "-idle-grpc-timeout", "180")
	}
	return args
}

func (m *Manager) launch(ctx context.Context, set Settings, from string) (*instance, error) {
	key, err := adbKey(m.path("home"))
	if err != nil {
		return nil, err
	}
	console, grpc, err := pickPorts(portFree)
	if err != nil {
		return nil, err
	}
	removeAll(m.runDir())
	logPath := m.path("logs", "emulator.log")
	_ = os.Rename(logPath, m.path("logs", "emulator.previous.log"))
	lf, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	bin := m.path("sdk", "emulator", "emulator"+exeSuffix)
	cmd := exec.Command(bin, m.launchArgs(set, from, console, grpc)...)
	cmd.Dir = filepath.Dir(bin)
	cmd.Env = m.childEnv()
	cmd.Stdout, cmd.Stderr = lf, lf
	p, err := startProc(cmd)
	if err != nil {
		return nil, fmt.Errorf("the emulator could not start: %w", err)
	}
	ictx, cancel := context.WithCancel(context.Background())
	in := &instance{p: p, ctx: ictx, cancel: cancel, key: key, log: logPath,
		serial: fmt.Sprintf("emulator-%d", console), adbAddr: fmt.Sprintf("127.0.0.1:%d", console+1)}
	go func() {
		select {
		case <-p.done:
			cancel()
		case <-ictx.Done():
		}
	}()
	m.mu.Lock()
	m.in = in
	m.bumpLocked()
	m.mu.Unlock()

	token, err := m.waitToken(ctx, in, grpc)
	if err != nil {
		return in, err
	}
	in.rpc = newRPCClient(fmt.Sprintf("127.0.0.1:%d", grpc), token)
	return in, nil
}

// runDir is where the emulator writes its run files, given childEnv.
func (m *Manager) runDir() string {
	switch runtime.GOOS {
	case "windows":
		return m.path("home", "Temp", "avd", "running")
	case "linux":
		return m.path("home", "avd", "running")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Caches", "TemporaryItems", "avd", "running")
}

// waitToken reads the access token of this run's control endpoint.
func (m *Manager) waitToken(ctx context.Context, in *instance, port int) (string, error) {
	for {
		files, _ := filepath.Glob(filepath.Join(m.runDir(), "pid_*.ini"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			kv := parseINI(string(b))
			if kv["grpc.port"] == strconv.Itoa(port) && kv["grpc.token"] != "" && kv["avd.id"] == avdName {
				return kv["grpc.token"], nil
			}
		}
		if err := in.pause(ctx, 100*time.Millisecond); err != nil {
			return "", err
		}
	}
}

func parseINI(s string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// pause waits a little while booting and notices when the emulator died.
func (in *instance) pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-in.ctx.Done():
		return in.died()
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
