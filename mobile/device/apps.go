package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

var pkgName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)

func validPackage(pkg string) error {
	if len(pkg) > 255 || !pkgName.MatchString(pkg) {
		return fmt.Errorf("%q is not a package name", clip(pkg, 60))
	}
	return nil
}

// use returns the running device for an action on it.
func (m *Manager) use() (*instance, error) {
	in, err := m.ready()
	if err == nil {
		m.keepWarm()
	}
	return in, err
}

// Install streams one APK, or a split set as one package. Runtime permissions
// are granted, so tests are not held up by dialogs.
func (m *Manager) Install(ctx context.Context, apks ...string) error {
	in, err := m.use()
	if err != nil {
		return err
	}
	if len(apks) == 0 {
		return errors.New("no APK to install")
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	var total int64
	sizes := make([]int64, len(apks))
	for i, f := range apks {
		st, err := os.Stat(f)
		if err != nil {
			return err
		}
		sizes[i] = st.Size()
		total += st.Size()
	}
	const flags = " -r -t -d -g --user 0 -S "
	stream := func(cmd, file string) (string, error) {
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		var out capped
		out.max = 64 << 10
		err = in.exec(ctx, cmd, f, &out)
		return out.String(), err
	}
	if len(apks) == 1 {
		out, err := stream(fmt.Sprintf("cmd package install%s%d", flags, total), apks[0])
		return installError(out, err)
	}
	out, err := in.shell(ctx, fmt.Sprintf("cmd package install-create%s%d", flags, total))
	if err != nil {
		return installError(out, err)
	}
	sid := sessionID(out)
	if sid == "" {
		return installError(out, errors.New("no install session"))
	}
	for i, f := range apks {
		if out, err := stream(fmt.Sprintf("cmd package install-write -S %d %s split%d.apk -", sizes[i], sid, i), f); err != nil {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_, _ = in.shell(c, "cmd package install-abandon "+sid)
			cancel()
			return installError(out, err)
		}
	}
	out, err = in.shell(ctx, "cmd package install-commit "+sid)
	return installError(out, err)
}

var sessionRE = regexp.MustCompile(`\[(\d+)\]`)

func sessionID(s string) string {
	if m := sessionRE.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

var installHints = []struct{ code, text string }{
	{"INSTALL_FAILED_NO_MATCHING_ABIS", "the app has no native code for this device"},
	{"INSTALL_FAILED_OLDER_SDK", "the app needs a newer Android version than the emulator's Android 11"},
	{"INSTALL_FAILED_UPDATE_INCOMPATIBLE", "another build of this app with a different signature is installed; uninstall it first"},
	{"INSTALL_FAILED_VERSION_DOWNGRADE", "a newer version is installed; uninstall it first"},
	{"INSTALL_FAILED_INSUFFICIENT_STORAGE", "the emulator's storage is full; uninstall apps or load the clean snapshot"},
	{"INSTALL_FAILED_MISSING_SPLIT", "this APK is one part of a split app; upload the whole set (.apks or .xapk)"},
	{"INSTALL_PARSE_FAILED_NO_CERTIFICATES", "the APK is not signed"},
	{"INSTALL_PARSE_FAILED_NOT_APK", "the file is not an APK"},
}

func installError(out string, err error) error {
	all := out
	if err != nil {
		all += " " + err.Error()
	}
	if err == nil && !strings.Contains(out, "Failure") && !strings.Contains(out, "Error:") {
		return nil
	}
	for _, h := range installHints {
		if strings.Contains(all, h.code) {
			return fmt.Errorf("installing failed: %s (%s)", h.text, h.code)
		}
	}
	return fmt.Errorf("installing failed: %s", clip(oneLine(all), 400))
}

func (m *Manager) pkgShell(ctx context.Context, pkg, cmd string) (string, error) {
	if err := validPackage(pkg); err != nil {
		return "", err
	}
	in, err := m.use()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return in.shell(ctx, strings.ReplaceAll(cmd, "PKG", pkg))
}

func (m *Manager) Uninstall(ctx context.Context, pkg string) error {
	out, err := m.pkgShell(ctx, pkg, "cmd package uninstall PKG")
	if err == nil && !strings.Contains(out, "Success") {
		err = errors.New(clip(oneLine(out), 300))
	}
	if err != nil {
		return fmt.Errorf("uninstalling %s: %w", pkg, err)
	}
	m.forgetUnpinned(pkg)
	return nil
}

func (m *Manager) Launch(ctx context.Context, pkg string) error {
	out, err := m.pkgShell(ctx, pkg, `c=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER PKG | tail -n 1)
case "$c" in
*/*) am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n "$c" ;;
*) echo "Error: PKG is not installed or has no launcher activity" ;;
esac`)
	if err != nil {
		return err
	}
	if i := strings.Index(out, "Error"); i >= 0 {
		return errors.New(clip(oneLine(strings.TrimPrefix(out[i:], "Error: ")), 300))
	}
	if in, err := m.running(); err == nil {
		_ = m.look(ctx, in) // the status names the app at once
	}
	return nil
}

func (m *Manager) ForceStop(ctx context.Context, pkg string) error {
	_, err := m.pkgShell(ctx, pkg, "am force-stop PKG")
	m.forgetUnpinned(pkg)
	return err
}

func (m *Manager) ClearData(ctx context.Context, pkg string) error {
	out, err := m.pkgShell(ctx, pkg, "pm clear PKG")
	if err == nil && !strings.Contains(out, "Success") {
		err = fmt.Errorf("clearing %s: %s", pkg, clip(oneLine(out), 300))
	}
	m.forgetUnpinned(pkg)
	return err
}

func (m *Manager) forgetUnpinned(pkg string) {
	m.mu.Lock()
	if m.unpin == pkg {
		m.unpin = ""
		m.bumpLocked()
	}
	m.mu.Unlock()
}

const maxShellOutput = 8 << 20

// Shell runs cmd as root. "su <uid> <command>" inside it runs as an ordinary app.
func (m *Manager) Shell(ctx context.Context, cmd string) (mobile.ShellResult, error) {
	in, err := m.use()
	if err != nil {
		return mobile.ShellResult{}, err
	}
	c, err := in.conn(ctx)
	if err != nil {
		return mobile.ShellResult{}, err
	}
	var so, se capped
	so.max, se.max = maxShellOutput, maxShellOutput
	code, err := c.run(ctx, cmd, nil, &so, &se)
	m.touch()
	if err != nil {
		return mobile.ShellResult{Stdout: so.String(), Stderr: se.String(), Code: code}, err
	}
	if so.dropped || se.dropped {
		se.max += 100
		se.WriteString("\n[output shortened: more than 8 MB]")
	}
	return mobile.ShellResult{Stdout: so.String(), Stderr: se.String(), Code: code}, nil
}

// ---- files ----

func devicePath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", errors.New("give the full path on the device, starting with /")
	}
	return path.Clean(p), nil
}

func (m *Manager) ListFiles(ctx context.Context, dir string) ([]mobile.AppFile, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	if dir, err = devicePath(dir); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out capped
	out.max = 16 << 20
	cmd := `p=` + quote(dir) + `; if [ ! -e "$p" ]; then echo "no such file or folder" >&2; exit 1; fi
if [ -d "$p" ]; then find "$p" -mindepth 1 -maxdepth 1 -print0 | xargs -0 -r stat -c '%f %s %Y %A %n'; else stat -c '%f %s %Y %A %n' "$p"; fi`
	if err := in.exec(ctx, cmd, nil, &out); err != nil && out.Len() == 0 {
		return nil, err
	}
	return parseStat(out.String()), nil
}

func parseStat(s string) []mobile.AppFile {
	files := []mobile.AppFile{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.SplitN(l, " ", 5)
		if len(f) != 5 || !strings.HasPrefix(f[4], "/") {
			if len(files) > 0 && l != "" { // a line break inside a file name
				files[len(files)-1].Path += "\n" + l
			}
			continue
		}
		mode, err := strconv.ParseUint(f[0], 16, 32)
		if err != nil {
			continue
		}
		size, _ := strconv.ParseInt(f[1], 10, 64)
		sec, _ := strconv.ParseInt(f[2], 10, 64)
		files = append(files, mobile.AppFile{Path: f[4], Size: size, Mode: f[3], Dir: mode&0xf000 == 0x4000, ModTime: time.Unix(sec, 0)})
	}
	return files
}

const maxDeviceFile = 256 << 20

// ReadFile returns at most max bytes from the start of the file.
func (m *Manager) ReadFile(ctx context.Context, p string, max int64) ([]byte, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	if p, err = devicePath(p); err != nil {
		return nil, err
	}
	if max <= 0 || max > maxDeviceFile {
		max = maxDeviceFile
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out := capped{max: int(max)}
	if err := in.exec(ctx, fmt.Sprintf(`p=%s; if [ -d "$p" ]; then echo "is a folder" >&2; exit 1; fi; head -c %d "$p"`, quote(p), max), nil, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (m *Manager) WriteFile(ctx context.Context, p string, data []byte) error {
	in, err := m.use()
	if err != nil {
		return err
	}
	if p, err = devicePath(p); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Writing into the existing file keeps its owner, mode and label.
	return in.exec(ctx, "cat > "+quote(p), bytes.NewReader(data), &capped{max: 4 << 10})
}

func readAll(ctx context.Context, s *adbStream) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	return io.ReadAll(io.LimitReader(s, 1<<20))
}
