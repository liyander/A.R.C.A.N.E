package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// Hooks into the running app with Frida. Bypasses (certificate pinning, root
// and emulator checks, biometric prompt) restart the app and stay on. Monitors
// (cryptography, preferences, files, WebViews, one method) run in the
// background while the agent uses the app; their output is read afterwards.

var mobHookScripts = map[string]struct {
	about  string
	js     string
	bypass bool
}{
	"unpin":     {about: "turns off certificate pinning, so the recording proxy can read the app's traffic", bypass: true},
	"root":      {about: "hides root and the emulator from the app", js: mobEmulatorJS, bypass: true},
	"biometric": {about: "answers the biometric prompt with success, to see whether the app relies on it alone", js: mobBiometricJS, bypass: true},
	"crypto":    {about: "shows algorithms, keys, IVs and Keystore use", js: mobCryptoJS},
	"prefs":     {about: "shows what is written to shared preferences", js: mobPrefsJS},
	"files":     {about: "shows the files and databases the app opens", js: mobFilesJS},
	"webview":   {about: "shows the pages, bridges and settings of WebViews, and makes them debuggable for mobile_webview", js: mobWebViewJS},
	"trace":     {about: "shows the arguments and result of one class or method"},
}

type mobHook struct {
	name    string
	started time.Time
	ends    time.Time
	mu      sync.Mutex
	output  string
	err     error
	done    bool
	tainted bool // ran while the operator signed in: the output is not kept
}

func (h *mobHub) hook(appID int64) *mobHook {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hooks[appID]
}

func (h *mobHub) setHook(appID int64, x *mobHook) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hooks[appID] = x
}

func (h *mobHub) taintHooks(appID int64) {
	if x := h.hook(appID); x != nil {
		x.mu.Lock()
		if !x.done {
			x.tainted = true
		}
		x.mu.Unlock()
	}
}

func (h *mobHub) toolHook() actool.CoreTool {
	var about []string
	for _, k := range mobSortedKeys(mobHookScripts) {
		about = append(about, k+" ("+mobHookScripts[k].about+")")
	}
	return h.tool(false, "mobile_hook",
		"Hook the running app. Bypasses unpin, root and biometric restart the app and stay on until it is closed: use them when a protection blocks your test. "+
			"Monitors crypto, prefs, files, webview and trace run in the background: start one, use the app with mobile_screen, then call action output. "+
			"Scripts: "+strings.Join(about, "; ")+". custom runs your own Frida script. "+
			"What a hook shows is about the app's own process: it does not prove that an attacker can do the same.",
		map[string]any{
			"action":  mobEnum("start (default) or output", "start", "output"),
			"script":  mobEnum("start: which one", "unpin", "root", "biometric", "crypto", "prefs", "files", "webview", "trace", "custom"),
			"also":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "start: more built-in scripts to run at the same time, e.g. [\"root\"]"},
			"class":   strParam("trace: full class name"),
			"method":  strParam("trace: one method; empty traces the whole class"),
			"code":    strParam("custom: the Frida script (JavaScript). Print with console.log"),
			"seconds": intParam("start: how long a monitor listens (default 60, at most 180)"),
			"spawn":   mobBool("start: restart the app with the monitor, to see its start"),
		}, nil,
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action, Script, Class, Method, Code string
				Also                                []string
				Seconds                             json.RawMessage
				Spawn                               bool
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			if a.Action == "output" {
				return c.hookOutput(ctx)
			}
			names := append([]string{a.Script}, a.Also...)
			script, bypass, monitor, err := c.hookScript(names, a.Class, a.Method, a.Code)
			if err != nil {
				return "", err
			}
			d, done, err := c.screen(ctx)
			if err != nil {
				return "", err
			}
			defer done()
			title := strings.Join(names, " and ")
			if !monitor {
				// The device starts the app with the script and leaves it running.
				out, err := d.RunFrida(ctx, mobile.FridaOptions{Package: c.pkg(), Script: script, Spawn: true, Keep: true, Duration: 4 * time.Second})
				if err != nil {
					return "", fmt.Errorf("the hook did not start: %w", err)
				}
				c.event("tool", "Restarted the app with the %s hook", title)
				return fmt.Sprintf("The app was restarted with %s and stays that way until it is closed.\n%s\n%s", title,
					clip(mobMaskAll(out), 1500), c.after(ctx, d, time.Now())), nil
			}
			if x := h.hook(c.app.ID); x != nil {
				x.mu.Lock()
				running := !x.done
				x.mu.Unlock()
				if running {
					return "", fmt.Errorf("the %s hook still runs until %s. Use the app, then read it with action output", x.name, x.ends.Format("15:04:05"))
				}
			}
			secs := int(parseProfileID(a.Seconds))
			if secs <= 0 {
				secs = 60
			}
			secs = min(secs, 180)
			dur := time.Duration(secs) * time.Second
			x := &mobHook{name: title, started: time.Now(), ends: time.Now().Add(dur)}
			h.setHook(c.app.ID, x)
			go func() {
				rctx, cancel := context.WithTimeout(h.ctx(), dur+time.Minute)
				defer cancel()
				out, err := d.RunFrida(rctx, mobile.FridaOptions{Package: c.pkg(), Script: script, Spawn: a.Spawn || bypass, Keep: bypass, Duration: dur})
				x.mu.Lock()
				x.output, x.err, x.done = out, err, true
				x.mu.Unlock()
			}()
			// A script that cannot start says so at once.
			for i := 0; i < 6; i++ {
				h.pause(ctx, h.tm.poll)
				x.mu.Lock()
				failed := x.done && x.err != nil
				err := x.err
				x.mu.Unlock()
				if failed {
					return "", fmt.Errorf("the hook did not start: %w. If the app is not running, launch it or set spawn", err)
				}
			}
			c.event("tool", "Started the %s hook for %d seconds", title, secs)
			return fmt.Sprintf("The %s hook listens for %d seconds. Use the app now (mobile_screen), then call mobile_hook action output.", title, secs), nil
		})
}

func (c *mobCall) hookOutput(ctx context.Context) (string, error) {
	x := c.h.hook(c.app.ID)
	if x == nil {
		return "", errors.New("no monitor was started. Use action start first")
	}
	// Wait a little for one that is about to end.
	for time.Until(x.ends) < 45*time.Second {
		x.mu.Lock()
		done := x.done
		x.mu.Unlock()
		if done || ctx.Err() != nil {
			break
		}
		c.h.pause(ctx, c.h.tm.poll)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case !x.done:
		return fmt.Sprintf("The %s hook still listens until %s. Go on using the app, or read it later.", x.name, x.ends.Format("15:04:05")), nil
	case x.tainted:
		return "The operator signed in while this hook was running, so its output was thrown away. Start it again.", nil
	case x.err != nil:
		return "", fmt.Errorf("the hook failed: %w", x.err)
	case strings.TrimSpace(x.output) == "":
		return "The hook saw nothing. Use the part of the app that should trigger it while the hook runs.", nil
	}
	return fmt.Sprintf("Output of the %s hook:\n%s", x.name, clip(mobMaskAll(x.output), 11000)), nil
}

// hookScript builds one script from the chosen parts, and says whether it
// contains a bypass (which must see the app start) and a monitor (which has
// output to wait for).
func (c *mobCall) hookScript(names []string, class, method, code string) (js string, bypass, monitor bool, err error) {
	var parts []string
	var opt reverse.FridaOptions
	opt.Package = c.pkg()
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "custom" {
			monitor = true
			if strings.TrimSpace(code) == "" {
				return "", false, false, errors.New("give code: the Frida script")
			}
			if len(code) > 64<<10 {
				return "", false, false, errors.New("the script is over 64 KB")
			}
			if err := c.checkHosts(code); err != nil {
				return "", false, false, err
			}
			parts = append(parts, code)
			continue
		}
		x, ok := mobHookScripts[n]
		if !ok {
			return "", false, false, fmt.Errorf("script must be one of %s or custom", strings.Join(mobSortedKeys(mobHookScripts), ", "))
		}
		bypass, monitor = bypass || x.bypass, monitor || !x.bypass
		switch n {
		case "unpin":
			opt.SSLBypass = true
		case "root":
			opt.RootBypass = true
		case "crypto":
			opt.TraceCrypto = true
		case "trace":
			if class == "" {
				return "", false, false, errors.New("give class: the full name of the class to trace")
			}
			fc := reverse.FridaClass{Name: class}
			if method != "" {
				fc.Methods = []string{method}
			}
			opt.Classes = append(opt.Classes, fc)
		}
		if x.js != "" {
			parts = append(parts, x.js)
		}
	}
	if opt.SSLBypass || opt.RootBypass || opt.TraceCrypto || len(opt.Classes) > 0 {
		gen, skipped := reverse.FridaScript(opt)
		if len(skipped) > 0 {
			return "", false, false, fmt.Errorf("not a valid name: %s", strings.Join(skipped, ", "))
		}
		parts = append([]string{gen}, parts...)
	}
	return strings.Join(parts, "\n"), bypass, monitor, nil
}

var mobURLHostRe = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://([^\s"'\\/<>?#)]+)`)

// checkHosts refuses text that names a backend host the operator did not
// confirm. ARCANE's own test pages are always allowed.
func (c *mobCall) checkHosts(text string) error {
	for _, m := range mobURLHostRe.FindAllStringSubmatch(text, -1) {
		if c.hostConfirmed(m[1]) || c.h.ownHost(m[1]) {
			continue
		}
		return fmt.Errorf("%s is not in scope: the operator confirmed %s. Leave other hosts alone", m[1], c.scopeText())
	}
	return nil
}

func (c *mobCall) scopeText() string {
	if c.assess == nil || len(c.assess.Config.Hosts) == 0 {
		return "no backend host, so only the app itself may be tested"
	}
	return "only " + strings.Join(c.assess.Config.Hosts, ", ")
}

const mobEmulatorJS = `Java.perform(function () {
  try {
    var B = Java.use('android.os.Build');
    var v = { FINGERPRINT: 'google/redfin/redfin:11/RQ3A.210905.001/7511028:user/release-keys', MODEL: 'Pixel 5', MANUFACTURER: 'Google',
      BRAND: 'google', DEVICE: 'redfin', PRODUCT: 'redfin', HARDWARE: 'redfin', BOARD: 'redfin', HOST: 'abfarm', TAGS: 'release-keys' };
    Object.keys(v).forEach(function (k) { try { B[k].value = v[k]; } catch (e) {} });
    console.log('[+] device names look like a phone');
  } catch (e) {}
  try {
    var SP = Java.use('android.os.SystemProperties');
    var fake = { 'ro.kernel.qemu': '0', 'ro.hardware': 'redfin', 'ro.product.model': 'Pixel 5', 'ro.debuggable': '0', 'ro.secure': '1', 'ro.build.tags': 'release-keys', 'ro.boot.qemu': '0' };
    SP.get.overload('java.lang.String').implementation = function (k) { return k in fake ? fake[k] : this.get(k); };
    SP.get.overload('java.lang.String', 'java.lang.String').implementation = function (k, d) { return k in fake ? fake[k] : this.get(k, d); };
    console.log('[+] system properties');
  } catch (e) {}
  try {
    var F = Java.use('java.io.File'), old = F.exists.implementation;
    var bad = /qemu|goldfish|ranchu|genymotion|geny|busybox|\/su$|magisk|frida/i;
    F.exists.implementation = function () { return bad.test(this.getAbsolutePath()) ? false : this.exists(); };
    console.log('[+] emulator files');
  } catch (e) {}
  try { Java.use('android.os.Debug').isDebuggerConnected.implementation = function () { return false; }; } catch (e) {}
});
`

const mobBiometricJS = `Java.perform(function () {
  var hit = false;
  function answer(cb, cls, crypto) {
    try {
      var R = Java.use(cls + '$AuthenticationResult');
      var r = null;
      R.$init.overloads.forEach(function (o) {
        if (r) return;
        try { r = o.argumentTypes.length === 1 ? R.$new(crypto) : (o.argumentTypes.length === 2 ? R.$new(crypto, 2) : R.$new(crypto, null, 0)); } catch (e) {}
      });
      Java.scheduleOnMainThread(function () { cb.onAuthenticationSucceeded(r); });
      console.log('[biometric] answered with success, crypto object ' + (crypto ? 'present: the app may still need the key' : 'missing: the app trusts the callback alone'));
      hit = true;
    } catch (e) { console.log('[biometric] ' + e); }
  }
  try {
    var P = Java.use('android.hardware.biometrics.BiometricPrompt');
    P.authenticate.overloads.forEach(function (o) {
      o.implementation = function () {
        var a = Array.prototype.slice.call(arguments);
        answer(a[a.length - 1], 'android.hardware.biometrics.BiometricPrompt', a.length > 3 ? a[0] : null);
      };
    });
    console.log('[+] BiometricPrompt');
  } catch (e) {}
  try {
    var M = Java.use('android.hardware.fingerprint.FingerprintManager');
    M.authenticate.overloads.forEach(function (o) {
      o.implementation = function (crypto, cancel, flags, cb) { answer(cb, 'android.hardware.fingerprint.FingerprintManager', crypto); };
    });
    console.log('[+] FingerprintManager');
  } catch (e) {}
  try {
    var B = Java.use('android.hardware.biometrics.BiometricManager');
    B.canAuthenticate.overloads.forEach(function (o) { o.implementation = function () { return 0; }; });
  } catch (e) {}
  try { Java.use('android.app.KeyguardManager').isDeviceSecure.overload().implementation = function () { return true; }; } catch (e) {}
});
`

const mobCryptoJS = `Java.perform(function () {
  function log(s) { console.log('[crypto] ' + s); }
  try {
    var KG = Java.use('android.security.keystore.KeyGenParameterSpec$Builder');
    KG.$init.overload('java.lang.String', 'int').implementation = function (a, p) { log('Keystore key "' + a + '" purposes ' + p); return this.$init(a, p); };
    KG.setUserAuthenticationRequired.implementation = function (r) { log('needs user authentication: ' + r); return this.setUserAuthenticationRequired(r); };
  } catch (e) {}
  try {
    var KS = Java.use('java.security.KeyStore');
    KS.getInstance.overload('java.lang.String').implementation = function (t) { log('KeyStore ' + t); return this.getInstance(t); };
  } catch (e) {}
  try {
    Java.use('javax.crypto.spec.PBEKeySpec').$init.overload('[C', '[B', 'int', 'int').implementation = function (p, s, i, l) {
      log('password-based key, ' + i + ' rounds, ' + l + ' bits, salt of ' + s.length + ' bytes'); return this.$init(p, s, i, l); };
  } catch (e) {}
  try {
    Java.use('java.util.Random').$init.overload('long').implementation = function (s) { log('Random with a fixed seed ' + s); return this.$init(s); };
  } catch (e) {}
});
`

const mobPrefsJS = `Java.perform(function () {
  try {
    var E = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    [['putString', 'java.lang.String'], ['putInt', 'int'], ['putBoolean', 'boolean'], ['putLong', 'long'], ['putFloat', 'float']].forEach(function (m) {
      E[m[0]].overload('java.lang.String', m[1]).implementation = function (k, v) { console.log('[prefs] ' + k + ' = ' + v); return this[m[0]](k, v); };
    });
    E.remove.implementation = function (k) { console.log('[prefs] removed ' + k); return this.remove(k); };
    E.clear.implementation = function () { console.log('[prefs] cleared'); return this.clear(); };
    console.log('[+] shared preferences');
  } catch (e) { console.log('[-] ' + e); }
});
`

const mobFilesJS = `Java.perform(function () {
  var seen = {};
  function log(s) { if (!seen[s]) { seen[s] = 1; console.log('[files] ' + s); } }
  try { Java.use('java.io.FileOutputStream').$init.overload('java.io.File', 'boolean').implementation = function (f, a) { log('writes ' + f.getAbsolutePath()); return this.$init(f, a); }; } catch (e) {}
  try { Java.use('java.io.FileInputStream').$init.overload('java.io.File').implementation = function (f) { log('reads ' + f.getAbsolutePath()); return this.$init(f); }; } catch (e) {}
  try {
    var D = Java.use('android.database.sqlite.SQLiteDatabase');
    D.openDatabase.overloads.forEach(function (o) { o.implementation = function () { log('opens database ' + arguments[0]); return o.apply(this, arguments); }; });
    D.execSQL.overloads.forEach(function (o) { o.implementation = function () { log('sql ' + arguments[0]); return o.apply(this, arguments); }; });
  } catch (e) {}
  console.log('[+] files and databases');
});
`

const mobWebViewJS = `Java.perform(function () {
  try {
    var W = Java.use('android.webkit.WebView');
    Java.scheduleOnMainThread(function () { try { W.setWebContentsDebuggingEnabled(true); console.log('[webview] debugging is on'); } catch (e) { console.log('[webview] ' + e); } });
    W.setWebContentsDebuggingEnabled.implementation = function () { return this.setWebContentsDebuggingEnabled(true); };
    W.loadUrl.overloads.forEach(function (o) { o.implementation = function () { console.log('[webview] loads ' + arguments[0]); return o.apply(this, arguments); }; });
    W.loadDataWithBaseURL.implementation = function (b, d, m, e, h) { console.log('[webview] loads data with base ' + b); return this.loadDataWithBaseURL(b, d, m, e, h); };
    W.evaluateJavascript.implementation = function (s, cb) { console.log('[webview] runs ' + String(s).slice(0, 300)); return this.evaluateJavascript(s, cb); };
    W.addJavascriptInterface.implementation = function (o, n) {
      var names = [];
      try { o.getClass().getMethods().forEach(function (m) { if (String(m.toString()).indexOf('java.lang.Object') < 0) names.push(m.getName()); }); } catch (e) {}
      console.log('[webview] bridge ' + n + ' (' + o.getClass().getName() + '): ' + names.join(', '));
      return this.addJavascriptInterface(o, n);
    };
  } catch (e) { console.log('[-] ' + e); }
  try {
    var S = Java.use('android.webkit.WebSettings');
    ['setJavaScriptEnabled', 'setAllowFileAccess', 'setAllowFileAccessFromFileURLs', 'setAllowUniversalAccessFromFileURLs', 'setAllowContentAccess', 'setMixedContentMode'].forEach(function (m) {
      try { S[m].overloads.forEach(function (o) { o.implementation = function () { console.log('[webview] ' + m + '(' + arguments[0] + ')'); return o.apply(this, arguments); }; }); } catch (e) {}
    });
  } catch (e) {}
  console.log('[+] WebViews');
});
`
