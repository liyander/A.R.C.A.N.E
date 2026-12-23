package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// Frida runs entirely on the device: frida-inject loads the script into the
// app. The host needs no Frida, Python or Node.

const (
	fridaBin  = devDir + "/frida-inject"
	fridaKept = devDir + "/kept" // package and pid of the script left running

	fridaDefault = 10 * time.Second
	fridaMost    = 10 * time.Minute
	fridaOutput  = 1 << 20
)

var fridaRun atomic.Int64

func (m *Manager) RunFrida(ctx context.Context, o mobile.FridaOptions) (string, error) {
	in, err := m.use()
	if err != nil {
		return "", err
	}
	if err := validPackage(o.Package); err != nil {
		return "", err
	}
	if strings.TrimSpace(o.Script) == "" {
		return "", errors.New("the script is empty")
	}
	if o.Duration <= 0 {
		o.Duration = fridaDefault
	}
	o.Duration = min(o.Duration, fridaMost)
	if err := m.pushFrida(ctx, in); err != nil {
		return "", err
	}
	script := o.Script
	if o.Spawn {
		script = releasePrelude + script
	}
	base := fmt.Sprintf("%s/run%d-%d", devDir, time.Now().Unix(), fridaRun.Add(1))
	if err := in.write(ctx, base+".js", []byte(script)); err != nil {
		return "", err
	}
	keep := false
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		files := base + ".js"
		if !keep {
			files += " " + base + ".log"
		}
		_, _ = in.shell(c, "rm -f "+files)
	}()
	if o.Keep { // one kept script per device: the new one replaces the old
		_, _ = in.shell(ctx, dropKept)
		m.setUnpinned("")
	}
	app := ""
	if o.Spawn {
		app, err = in.startPaused(ctx, o.Package)
	} else if app, err = in.shell(ctx, "pidof -s "+o.Package+" || true"); err == nil {
		if _, e := strconv.Atoi(app); e != nil {
			err = fmt.Errorf("%s is not running: launch it first or let the script start it", o.Package)
		}
	}
	if err != nil {
		return "", err
	}
	pid, err := in.shell(ctx, startDetached(fmt.Sprintf("%s -p %s -s %s.js", fridaBin, app, base), base+".log", base+".pid"))
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(pid); err != nil {
		return "", errors.New("frida did not start")
	}
	gone := false
	for end := time.Now().Add(o.Duration); time.Now().Before(end) && !gone; {
		if !sleep(ctx, min(time.Until(end), time.Second)) {
			break
		}
		m.keepWarm()
		if out, err := in.shell(ctx, "kill -0 "+pid+" 2>/dev/null && echo up || echo gone"); err == nil {
			gone = out == "gone"
		}
	}
	keep = o.Keep && !gone && ctx.Err() == nil
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if !keep && !gone {
		// Ask first: on a clean exit frida takes its hooks out of the app.
		_, _ = in.shell(c, fmt.Sprintf("kill -INT %s; for i in 1 2 3 4 5 6; do kill -0 %s 2>/dev/null || exit 0; sleep 0.3; done; kill -9 %s", pid, pid, pid))
	}
	out, _ := in.shell(c, fmt.Sprintf("head -c %d %s.log", fridaOutput, base))
	if keep {
		_, _ = in.shell(c, fmt.Sprintf("echo %s %s %s.log > %s", o.Package, pid, base, fridaKept))
		m.setUnpinned(o.Package)
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if o.Spawn && gone { // the script may have failed before it let the app go
		_, _ = in.shell(c, "logcat -d -t 2000 --pid="+app+" -s System.out:I | grep -q 'Debugger has connected' || am force-stop "+o.Package)
	}
	if gone && fridaFailed(out) {
		return out, fmt.Errorf("frida: %s", clip(oneLine(out), 400))
	}
	if gone && o.Keep {
		return out, errors.New("the app or the script ended, so nothing was left running")
	}
	return out, nil
}

// Frida's own way of starting an app patches Android's system service and app
// launcher, and can take the whole device down. ARCANE instead starts the app
// the way a debugger would: it waits before any of its own code runs. Frida
// attaches to that one process, and this first line of the script lets the app
// go once the script's hooks are in. No debugger ever connects, so checks for
// one find nothing. It stays on one line to keep the script's line numbers.
const releasePrelude = `(function(){if(!Java.available)return;` +
	`setTimeout(function(){Java.performNow(function(){var V=Java.use("dalvik.system.VMDebug");` +
	`V.isDebuggerConnected.implementation=function(){return true;};` +
	`V.lastDebuggerActivity.implementation=function(){setTimeout(function(){Java.performNow(function(){V.isDebuggerConnected.implementation=null;V.lastDebuggerActivity.implementation=null;});},50);return -1;};});},400);` +
	`Java.performNow(function(){var b=Java.use("android.app.ActivityThread").currentActivityThread().mBoundApplication.value;` +
	`if(b!==null&&b.info.value!==null)Java.classFactory.loader=b.info.value.getClassLoader();});})();`

// startPaused starts pkg from nothing and returns its process id once it waits.
func (in *instance) startPaused(ctx context.Context, pkg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	out, err := in.shell(ctx, strings.ReplaceAll(`am force-stop PKG
c=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER PKG | tail -n 1)
case "$c" in */*) ;; *) echo "PKG is not installed or has no launcher activity"; exit 0 ;; esac
since=$(date +%s.000)
am start -D -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n "$c" >/dev/null 2>&1
for i in $(seq 200); do
  p=$(pidof -s PKG) && logcat -d -T $since --pid=$p -s ActivityThread:W | grep -q 'waiting for the debugger' && { echo $p; exit 0; }
  sleep 0.1
done
am force-stop PKG
echo "PKG did not start"`, "PKG", pkg))
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(out); err != nil {
		return "", errors.New(clip(oneLine(out), 300))
	}
	return out, nil
}

// startDetached runs cmd in a session of its own and prints its process id.
// The device's setsid may fork, so $! can name a process that is already gone:
// the new session reports its own id instead.
func startDetached(cmd, log, pidFile string) string {
	return fmt.Sprintf(`setsid sh -c 'echo $$ > %[3]s.new; mv %[3]s.new %[3]s; exec %[1]s' >%[2]s 2>&1 </dev/null &
for i in $(seq 100); do [ -s %[3]s ] && break; sleep 0.05; done
cat %[3]s; rm -f %[3]s`, cmd, log, pidFile)
}

func fridaFailed(out string) bool {
	out = strings.ToLower(strings.TrimSpace(out))
	return strings.HasPrefix(out, "failed to") || strings.HasPrefix(out, "unable to")
}

const dropKept = `if read pkg pid log < ` + fridaKept + `; then grep -q frida-inject /proc/$pid/cmdline && kill -INT $pid; rm -f $log; fi 2>/dev/null; rm -f ` + fridaKept

func (m *Manager) setUnpinned(pkg string) {
	m.mu.Lock()
	if m.unpin != pkg {
		m.unpin = pkg
		m.bumpLocked()
	}
	m.mu.Unlock()
}

// checkKept updates which app still has its script: it ends with the app, and
// a restored snapshot may bring one back.
func (m *Manager) checkKept(ctx context.Context, in *instance) {
	out, err := in.shell(ctx, `if read pkg pid log < `+fridaKept+` && grep -q frida-inject /proc/$pid/cmdline; then echo $pkg; fi 2>/dev/null; true`)
	if err != nil {
		return
	}
	if validPackage(out) != nil {
		out = ""
	}
	m.setUnpinned(out)
}

func (m *Manager) pushFrida(ctx context.Context, in *instance) error {
	local := m.Tools().FridaInject
	if local == "" {
		return errors.New("Frida is not installed yet: finish the emulator setup")
	}
	st, err := os.Stat(local)
	if err != nil {
		return err
	}
	if out, err := in.shell(ctx, "stat -c %s "+fridaBin+" 2>/dev/null || true"); err == nil && out == strconv.FormatInt(st.Size(), 10) {
		return nil
	}
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	return in.exec(ctx, "cat > "+fridaBin+".new && chmod 700 "+fridaBin+".new && mv "+fridaBin+".new "+fridaBin, f, &capped{max: 4 << 10})
}
