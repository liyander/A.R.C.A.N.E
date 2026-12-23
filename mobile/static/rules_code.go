package static

import (
	"fmt"
	"regexp"
	"strings"
)

// Rules that look at one method with the values its calls receive.

type ruleCtx struct {
	*flow
	out  *findings
	info *codeInfo
}

// codeInfo collects facts that only make sense across methods.
type codeInfo struct {
	bridges  []bridge
	pages    []page
	extras   []extraRead
	secure   map[string]bool // classes that set FLAG_SECURE
	lockUse  map[int32]bool  // methods that check a lock or biometrics
	uriOpen  map[string]hit  // classes that open a URI from another app
	extWrite map[string]bool // classes that write to shared storage
	pins     []string
	protect  map[string]string
	hosts    map[string]bool
	encDB    bool
	pinning  bool
}

func newCodeInfo() *codeInfo {
	return &codeInfo{secure: map[string]bool{}, lockUse: map[int32]bool{}, uriOpen: map[string]hit{}, extWrite: map[string]bool{}, protect: map[string]string{}, hosts: map[string]bool{}}
}

// merge adds the facts of another worker.
func (ci *codeInfo) merge(o *codeInfo) {
	ci.bridges = append(ci.bridges, o.bridges...)
	ci.pages = append(ci.pages, o.pages...)
	ci.extras = append(ci.extras, o.extras...)
	ci.pins = append(ci.pins, o.pins...)
	for k := range o.secure {
		ci.secure[k] = true
	}
	for k := range o.lockUse {
		ci.lockUse[k] = true
	}
	for k, v := range o.uriOpen {
		if _, ok := ci.uriOpen[k]; !ok {
			ci.uriOpen[k] = v
		}
	}
	for k := range o.extWrite {
		ci.extWrite[k] = true
	}
	for k, v := range o.protect {
		if _, ok := ci.protect[k]; !ok {
			ci.protect[k] = v
		}
	}
	for k := range o.hosts {
		ci.hosts[k] = true
	}
	ci.encDB = ci.encDB || o.encDB
	ci.pinning = ci.pinning || o.pinning
}

type bridge struct {
	m         *method
	obj, name string
}

type page struct {
	m    *method
	url  string
	open bool // from an intent another app can send
	src  *source
}

type extraRead struct {
	m         *method
	name, typ string
	query     bool // a query parameter of the link
}

func (r *ruleCtx) hit(rule string, conf int, text string) *hit {
	r.out.hits = append(r.out.hits, hit{rule: rule, conf: conf, m: r.m, text: text})
	return &r.out.hits[len(r.out.hits)-1]
}

// from describes where a value entered.
func from(v *val) string {
	if v == nil {
		return ""
	}
	if v.src != nil {
		return v.src.String()
	}
	return v.tt.String()
}

// show renders a value for evidence. Constants are shown, secrets masked.
func show(v *val) string {
	switch {
	case v == nil:
		return "?"
	case v.k == vStr:
		return quote(clip(v.s, 120))
	case v.k == vInt:
		if n, ok := v.constInt(); ok {
			return hexLit(n)
		}
	case v.k == vClass:
		return javaName(v.s)
	case v.k == vArr:
		if printableText(v.s) {
			return quote(mask(v.s))
		}
		if strings.Trim(v.s, "\x00") == "" {
			return fmt.Sprintf("%d zero bytes", v.i)
		}
		return fmt.Sprintf("%d constant bytes", v.i)
	}
	if v.src != nil {
		return v.src.desc
	}
	return "?"
}

// exposed reports whether another app, a web page or a file from outside
// controls the value: 2 surely, 1 when it only comes from an internal intent.
func exposed(v *val) int {
	t := v.taint()
	switch {
	case t&(tOpen|tJS) != 0 && t&(tExtra|tProvider|tJS) != 0:
		return 2
	case t&tUntrusted != 0:
		return 1
	}
	return 0
}

func (r *ruleCtx) finish() {
	for i := range r.calls {
		r.call(&r.calls[i])
	}
	r.method()
}

func (r *ruleCtx) call(c *call) {
	a0 := c.arg(0)
	name := javaShort(c.ref.cls) + "." + c.ref.name
	conf := func(hi, lo int) int { // lower for values from internal intents only
		if exposed(a0) == 2 {
			return hi
		}
		return lo
	}
	switch c.ref.sink {
	// ---- WebView ----
	case apiLoadURL:
		t := a0.template()
		r.info.pages = append(r.info.pages, page{m: r.m, url: t, open: exposed(a0) == 2, src: srcOf(a0)})
		if strings.HasPrefix(t, "javascript:") {
			if a0.taint()&(tUntrusted) != 0 && a0.open {
				r.hit("webview-script-injection", conf(confHigh, confLow), "loadUrl("+show(a0)+") includes "+from(a0))
			}
			return
		}
		r.httpURL(c, t)
		if a0.taint()&(tExtra|tProvider|tResult) != 0 && a0.taint()&tWeb == 0 && !fixedOrigin(t) {
			h := r.hit("webview-url-from-intent", conf(confHigh, confLow), "loadUrl("+show(a0)+") with "+from(a0))
			if exposed(a0) != 2 {
				h.sev = "medium"
			}
			if g := r.hostGuard(); g != "" {
				h.conf, h.note = max(confLow, h.conf-1), "A check is present ("+g+"): try to get around it."
			}
			h.verify = r.verifyIntent(srcOf(a0), "https://example.org/", "the WebView shows example.org")
			if len(c.args) > 2 {
				h.note += " The call adds request headers, which go to the attacker's host as well."
			}
		}
	case apiLoadData:
		for i, x := range c.args {
			if i > 0 && x.taint()&(tExtra|tProvider|tResult) != 0 {
				h := r.hit("webview-script-injection", map[bool]int{true: confHigh, false: confLow}[exposed(x) == 2], name+" gets "+from(x))
				h.verify = r.verifyIntent(srcOf(x), "<img src=x onerror=alert(document.domain)>", "the script runs")
				break
			}
		}
	case apiEvalJS:
		if a0.taint()&(tExtra|tProvider|tResult) != 0 {
			h := r.hit("webview-script-injection", conf(confHigh, confLow), "evaluateJavascript("+show(a0)+") includes "+from(a0))
			h.verify = r.verifyIntent(srcOf(a0), "');alert(document.domain);//", "the script runs")
		}
	case apiAddJSInterface:
		n, _ := c.arg(1).constStr()
		r.info.bridges = append(r.info.bridges, bridge{r.m, a0.typ(), n})
	case apiFileAccess:
		if isTrue(a0) {
			r.hit("webview-file-access", confMed, "setAllowFileAccess(true)")
		}
	case apiFileURLAccess, apiUniversalAccess:
		if isTrue(a0) {
			r.hit("webview-universal-file-access", confHigh, c.ref.name+"(true)")
		}
	case apiWebDebug:
		if isTrue(a0) {
			h := r.hit("webview-debugging", confHigh, "setWebContentsDebuggingEnabled(true)")
			if r.branches > 0 {
				h.conf, h.note = confMed, "The call may depend on a condition: check it."
			}
		}
	case apiSSLProceed:
		if r.m.name != "onReceivedSslError" {
			h := r.hit("webview-ssl-proceed", confMed, "SslErrorHandler.proceed() outside onReceivedSslError")
			h.sev, h.note = "low", "Where the user is asked first, the risk is that they accept."
		} else if r.has(apiSSLCancel) != nil {
			h := r.hit("webview-ssl-proceed", confMed, "onReceivedSslError calls proceed() in one branch and cancel() in another")
			h.sev = "medium"
		} else if r.branches > 1 {
			r.hit("webview-ssl-proceed", confMed, "onReceivedSslError calls proceed(), maybe under a condition")
		} else {
			r.hit("webview-ssl-proceed", confHigh, "onReceivedSslError calls proceed()")
		}
	case apiWebMessageListener:
		if c.ref.name == "addWebMessageListener" {
			r.hit("webview-bridge-origins", confLow, "addWebMessageListener("+show(c.arg(1))+"): check the allowed origin rules").sev = "low"
		}

	// ---- Intents ----
	case apiStartActivity, apiStartForResult, apiStartService, apiSendBroadcast, apiStickyBroadcast:
		r.start(c)
	case apiSetResult:
		r.setResult(c)
	case apiPendingIntent:
		r.pendingIntent(c)
	case apiRegisterReceiver, apiCompatRegister:
		r.register(c)
	case apiGrantURI:
		for i, what := range []string{"package", "URI"} {
			if x := c.arg(i); x.taint()&(tExtra|tResult|tProvider) != 0 {
				h := r.hit("grant-uri-untrusted", map[bool]int{true: confHigh, false: confLow}[exposed(x) == 2], "grantUriPermission with a "+what+" from "+from(x))
				h.verify = "Start the component with a test app's package and a content URI of {pkg}, then read that URI from the test app."
				break
			}
		}
	case apiFragmentInstantiate:
		for _, x := range c.args {
			if x.taint()&tExtra != 0 && x.typ() == cString {
				h := r.hit("fragment-injection", map[bool]int{true: confHigh, false: confLow}[exposed(x) == 2], name+" with a class name from "+from(x))
				h.verify = r.verifyIntent(srcOf(x), "<another fragment class of the app>", "that fragment opens")
			}
		}
	case apiCreatePackageContext:
		if fl, ok := c.arg(1).constInt(); ok && fl&3 == 3 {
			h := r.hit("foreign-package-code", confHigh, "createPackageContext("+show(a0)+", CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY)")
			h.verify = "pm list packages | grep <package> ; install a test app under that name or prefix which logs a marker from the class the code loads, start {pkg} and look for the marker in logcat."
			if r.has(apiCheckPermission) != nil {
				h.conf, h.note = confLow, "The method also checks permissions or signatures."
			}
		}

	// ---- SQL ----
	case apiRawQuery, apiExecSQL:
		r.sql(c, a0, name)
		if c.ref.sink == apiExecSQL {
			r.sqlSecrets(c, a0)
		}
	case apiDBQuery:
		if i := whereArg(c); i >= 0 {
			r.sql(c, c.arg(i), name)
		}
	case apiBuilderQuery:
		if r.has(apiBuilderStrict) != nil {
			return
		}
		for i, t := range c.params {
			if x := c.arg(i); t == cString && x.taint()&(tUntrusted|tUser) != 0 {
				r.sql(c, x, name)
				break
			}
		}

	// ---- Files ----
	case apiFileOut, apiOpenFileOutput:
		r.fileOut(c, name)
	case apiFileIn, apiFileDelete, apiOpenPrivate:
		r.fileIn(c, name)
	case apiParcelOpen:
		r.parcelOpen(c)
	case apiResolverOpen:
		if x := c.param(cURI); x.taint()&(tExtra|tResult) != 0 && r.has(apiURIHost, apiGetCaller) == nil {
			r.info.uriOpen[outerClass(r.m.cls.name)] = hit{rule: "uri-copied-out", conf: confMed, m: r.m, text: c.ref.name + " on a URI from " + from(x)}
		}
	case apiGetPrefs, apiOpenDB:
		i := len(c.params) - 1
		if c.ref.sink == apiOpenDB {
			i = 1
		}
		r.worldMode(c, c.arg(i))
	case apiFilePerms:
		own, ok := c.arg(1).constInt()
		if isTrue(a0) && ok && own == 0 && c.ref.name != "setExecutable" {
			r.hit("world-readable-file", confHigh, c.ref.name+"(true, false) opens the file to every app")
		}
	case apiOSChmod:
		if n, ok := c.arg(1).constInt(); ok && n&0o006 != 0 {
			r.hit("world-readable-file", confHigh, fmt.Sprintf("chmod %o on %s", n, show(a0)))
		}
	case apiStreamWrite:
		r.streamWrite(c)
	case apiPrefsPut:
		r.prefsPut(c)
	case apiValuesPut:
		k, _ := a0.constStr()
		if x := c.arg(1); (x.taint()&tSecret != 0 || secretName(k) && realValue(x)) && x.typ() != "Ljava/lang/Integer;" {
			r.hit("database-secret", r.secretConf(k, x), "ContentValues.put("+quote(k)+", "+showSecret(x)+")")
		}
		r.stateChange(c.arg(1), "is stored in a database record")
	case apiCipherDB:
		r.info.encDB = true

	// ---- Output ----
	case apiLog, apiTimber:
		r.log(c, name)
	case apiPrintln: // System.out goes to the log, any other stream to a file
		if recv := c.recv(); recv != nil && strings.HasPrefix(recv.s, "Ljava/lang/System;->") {
			r.log(c, name)
		}
	case apiClip:
		x := c.arg(len(c.params) - 1)
		label := a0.template()
		if x.taint()&tSecret != 0 || x.taint()&tUser != 0 && secretText(label) {
			r.hit("clipboard-secret", confMed, name+"("+showSecret(x)+")")
		}

	// ---- Crypto ----
	case apiCipherGet, apiDigestGet, apiSSLContextGet, apiKeySpec, apiIVSpec, apiGCMSpec, apiPBEKey, apiPBEParam, apiSecureSeed, apiSecureNew, apiDigestUpdate, apiKeyGenInvalidate:
		r.crypto(c, name)

	// ---- Network ----
	case apiURLNew, apiHTTPURL:
		for i, t := range c.params {
			if t == cString {
				r.httpURL(c, c.arg(i).template())
				break
			}
		}
	case apiSetHostnameVerifier:
		if x := a0; x != nil && (strings.Contains(x.s, "ALLOW_ALL_HOSTNAME_VERIFIER") || strings.Contains(x.t, "AllowAllHostnameVerifier") || strings.Contains(x.t, "NoopHostnameVerifier")) {
			r.hit("hostname-any", confHigh, c.ref.name+"(ALLOW_ALL_HOSTNAME_VERIFIER)")
		}
	case apiPinnerAdd:
		r.info.pinning = true
		h, _ := a0.constStr()
		r.info.pins = append(r.info.pins, nz(h, "?")+" in "+r.m.String())
	case apiHTTPPost:
		for _, x := range c.rest() {
			r.stateChange(x, "is sent in a "+c.ref.name+" request")
		}

	// ---- Code ----
	case apiDexLoader, apiLoadNative:
		r.codeLoad(c, name)
	case apiClassForName, apiLoadClass:
		if a0.taint()&(tExtra|tJS|tProvider) != 0 && a0.template() == "" {
			h := r.hit("reflection-injection", conf(confHigh, confLow), name+" with a name from "+from(a0))
			h.verify = r.verifyIntent(srcOf(a0), "java.lang.Runtime", "the class is loaded (hook Class.forName with Frida)")
		}
	case apiExec, apiProcessNew:
		r.exec(c, name)
	case apiReadObject:
		if x := c.recv(); x.taint()&(tUntrusted|tExtDir|tNet) != 0 {
			h := r.hit("unsafe-deserialization", confMed, "readObject() on "+from(x))
			if exposed(x) == 2 {
				h.sev, h.conf = "high", confHigh
			}
			h.verify = "Send a serialized object of an unexpected class to the component and watch logcat for a ClassCastException or a crash after the object was built."
		}
	case apiXStream:
		if x := a0; x.taint()&tUntrusted != 0 {
			r.hit("unsafe-deserialization", confMed, name+" on "+from(x)).sev = "high"
		}
	case apiStrCheck:
		r.strCheck(c)

	// ---- Reading intents ----
	case apiIntentRead, apiBundleRead:
		in, key := c.recv(), a0
		if c.static {
			in, key = a0, c.arg(1)
		}
		if in.taint()&tIntent != 0 {
			if k, ok := key.constStr(); ok {
				r.info.extras = append(r.info.extras, extraRead{m: r.m, name: k, typ: retType(c.ref.sig)})
				if in.tt&tOpen != 0 && debugName(k) {
					h := r.hit("debug-flag", confMed, c.ref.name+"("+quote(k)+")")
					h.verify = r.verifyIntent(&source{r.m, c.ref.name + "(" + quote(k) + ")"}, "true", "the app behaves differently")
				}
			}
		}
	case apiURISegment:
		if x := c.recv(); c.ref.name == "getQueryParameter" && x.taint()&tExtra != 0 {
			if k, ok := a0.constStr(); ok {
				r.info.extras = append(r.info.extras, extraRead{m: r.m, name: k, typ: cString, query: true})
				if x.tt&tOpen != 0 && debugName(k) {
					r.hit("debug-flag", confMed, "getQueryParameter("+quote(k)+")")
				}
			}
		}

	// ---- Authentication and protection ----
	case apiBiometricAuth, apiFingerprintAuth:
		r.info.lockUse[r.m.id] = true
		var co *val
		has := false
		for i, t := range c.params {
			if strings.HasSuffix(t, "$CryptoObject;") {
				co, has = c.arg(i), true
			}
		}
		if !has || co.isNull() {
			r.hit("biometric-unbound", confHigh, name+" is called without a CryptoObject")
		}
	case apiConfirmCredential:
		r.info.lockUse[r.m.id] = true
	case apiSetFlagsWindow:
		if n := a0; n != nil && n.k == vInt && n.j&0x2000 != 0 && n.j != -1 {
			r.info.secure[r.m.cls.name] = true
		}
	}
}

func srcOf(v *val) *source {
	if v == nil {
		return nil
	}
	return v.src
}

func isTrue(v *val) bool {
	n, ok := v.constInt()
	return ok && n != 0
}

func outerClass(n string) string {
	if i := strings.IndexByte(n, '$'); i > 0 {
		return n[:i] + ";"
	}
	return n
}

// fixedOrigin reports whether the part of a URL that is known already decides
// the host: "https://host/{}", but not "https://{}" or "https://host{}".
func fixedOrigin(t string) bool {
	_, rest, ok := strings.Cut(t, "://")
	if !ok {
		return strings.HasPrefix(t, "about:")
	}
	host, _, slash := strings.Cut(rest, "/")
	return slash && host != "" && !strings.Contains(host, "{}") || strings.HasPrefix(t, "file:///android_asset/")
}

var hostText = regexp.MustCompile(`^(?:https?://)?(?:[\w-]+\.)*[\w-]+\.[a-z]{2,}(?:/.*)?$|^\.[\w.-]+\.[a-z]{2,}$`)

// strCheckArgs returns the subject and the constant of a string comparison.
func strCheckArgs(c *call) (subj *val, want string, other *val) {
	x, y := c.recv(), c.arg(0)
	if c.static {
		x, y = c.arg(0), c.arg(1)
	}
	if s, ok := y.constStr(); ok {
		return x, s, y
	}
	if s, ok := x.constStr(); ok && (strings.Contains(strings.ToLower(c.ref.name), "equal")) {
		return y, s, x
	}
	return nil, "", nil
}

// hostGuard describes a check on a URL or host in the current method.
func (r *ruleCtx) hostGuard() string {
	for i := range r.calls {
		c := &r.calls[i]
		if c.ref.sink != apiStrCheck {
			continue
		}
		if x, s, _ := strCheckArgs(c); x != nil && (hostText.MatchString(s) || strings.HasPrefix(x.s, "part:")) {
			return c.ref.name + " " + quote(clip(s, 60))
		}
	}
	return ""
}

var algorithmName = regexp.MustCompile(`(?i)^(sha|md\d|hmac|aes|rsa|ecdsa|ed25519|pbkdf|argon|utf-?\d|iso-?\d|http/|tls|x509|p-?256|curve)`)

func (r *ruleCtx) strCheck(c *call) {
	x, s, _ := strCheckArgs(c)
	if x == nil || s == "" {
		return
	}
	op := strings.TrimSuffix(c.ref.name, "$default")
	if op == "equals" || op == "areEqual" || op == "contentEquals" || op == "equalsIgnoreCase" {
		// Input compared with a constant: a secret in the code.
		if x.taint()&tUser != 0 && len(s) >= 3 {
			lower := strings.ToLower(s)
			telling := x.tt&tSecret != 0 || strings.Contains(lower, "secret") || strings.Contains(lower, "pass") || strings.Contains(lower, "key") || strings.Contains(lower, "admin")
			mixed := strings.ContainsAny(s, "0123456789") && strings.ContainsAny(lower, "abcdefghijklmnopqrstuvwxyz") && !strings.Contains(s, " ") && len(s) >= 6 && !algorithmName.MatchString(s)
			if telling || mixed {
				h := r.hit("hardcoded-check", map[bool]int{true: confHigh, false: confMed}[telling], from(x)+" is compared with "+quote(mask(s)))
				if !telling {
					h.sev = "medium"
				}
				h.verify = "Type the constant from " + r.m.String() + " into that field: the check passes."
			}
		}
		return
	}
	if !hostText.MatchString(s) || strings.HasSuffix(s, ".xml") || strings.HasSuffix(s, ".json") || strings.HasSuffix(s, ".html") || strings.HasSuffix(s, ".apk") {
		return
	}
	part := strings.TrimPrefix(x.s, "part:")
	isHost := x.k != vStr && (part == "host" || part == "authority")
	if x.taint()&(tExtra|tWeb|tJS|tProvider) == 0 && !isHost {
		return
	}
	why := ""
	switch op {
	case "contains", "indexOf":
		why = "contains() matches anywhere in the address"
	case "startsWith":
		if isHost {
			why = "a host that starts with this text can belong to anyone"
		} else if _, rest, ok := strings.Cut(s, "://"); ok && !strings.Contains(rest, "/") {
			why = "without a / after the host, " + s + ".evil.tld and " + s + "@evil.tld pass"
		}
	case "endsWith":
		if !isHost {
			why = "the end of a URL is chosen by the attacker"
		} else if !strings.HasPrefix(s, ".") {
			why = "evil" + s + " passes, as there is no dot before the name"
		}
	}
	if why == "" {
		return
	}
	h := r.hit("webview-weak-host-check", confHigh, op+"("+quote(s)+") on "+nz(from(x), "a host")+": "+why)
	if x.taint()&(tExtra|tWeb|tJS|tProvider) == 0 {
		h.conf = confMed
	}
	bad := map[string]string{"contains": "https://evil.example/?" + s, "indexOf": "https://evil.example/?" + s, "startsWith": strings.TrimSuffix(s, "/") + ".evil.example/", "endsWith": "https://evil.example/?" + s}[op]
	if op == "startsWith" && isHost {
		bad = "https://" + s + ".evil.example/"
	}
	if op == "endsWith" && isHost {
		bad = "https://evil" + s + "/"
	}
	h.verify = r.verifyIntent(srcOf(x), bad, "the check lets the address through")
}

// ---- Starting components ----

func intentArg(c *call) *val {
	if v := c.param(cIntent); v != nil {
		return v
	}
	if c.ref.name == "launch" {
		if v := c.arg(0); v.typ() == cIntent {
			return v
		}
	}
	return nil
}

func (r *ruleCtx) start(c *call) {
	v := intentArg(c)
	if v == nil {
		return
	}
	what := c.ref.name
	inner := v.tt&(tExtra|tResult|tJS|tProvider|tWeb) != 0 && v.tt&tIntent == 0
	switch {
	case inner && v.tt&tWeb != 0 && v.tt&tExtra == 0:
		if v.i&ixNoSelector == 0 || v.i&ixNoComp == 0 {
			h := r.hit("webview-intent-uri", confHigh, what+" starts an intent parsed from "+from(v))
			if v.i&ixNoComp != 0 {
				h.conf, h.note = confMed, "The component is cleared, the selector is not."
			}
			if r.has(apiParseURI) == nil && v.def == 0 {
				h.conf = confMed
			}
		}
	case inner && v.i&ixExplicit == 0:
		h := r.hit("intent-redirect", map[bool]int{true: confHigh, false: confMed}[exposed(v) == 2], what+" starts an intent taken from "+from(v))
		if exposed(v) != 2 {
			h.sev = "medium"
			if v.tt&(tJS|tOpen) == 0 {
				h.conf = confLow
				h.note = "The source is not reached from an exported component, as far as the code could be followed."
			}
		}
		if v.i&ixFlagsOff == 0 {
			h.text += "; its URI permission flags are not removed"
		}
		h.verify = r.verifyRedirect(srcOf(v))
	}
	if v.j&ixTarget != 0 && !inner {
		h := r.hit("intent-target-injection", confHigh, what+": the target of the intent comes from "+from(v))
		if r.reachedBy() == nil {
			h.conf, h.sev = confLow, "medium"
		}
		h.verify = r.verifyIntent(v.src, "<a component of the app that is not exported>", "that component starts")
	}
	if v.j&ixSecret != 0 && v.j&ixExplicit == 0 {
		switch v.s {
		case "android.intent.action.SEND", "android.intent.action.CHOOSER", "android.intent.action.VIEW", "android.intent.action.SENDTO":
		default:
			h := r.hit("implicit-intent-secret", confMed, what+"(action "+quote(v.s)+") carries "+from(v))
			if c.ref.sink == apiSendBroadcast || c.ref.sink == apiStickyBroadcast {
				h.conf = confHigh
				if len(c.params) > 1 && c.arg(1) != nil && !c.arg(1).isNull() {
					h.conf, h.sev, h.note = confLow, "low", "The broadcast asks receivers for a permission: check its protection level."
				}
			}
			h.verify = "Register a test receiver or activity for the action " + quote(v.s) + ", trigger the feature and read the extras it gets."
		}
	}
	if v.j&ixGrant != 0 && v.j&ixData != 0 && v.j&ixExplicit == 0 {
		h := r.hit("grant-uri-untrusted", confMed, what+" with URI permission flags on a URI from "+from(v))
		h.verify = r.verifyIntent(v.src, "content://{pkg}.<authority>/<path>", "the receiving app can read the URI")
	}
	if c.ref.sink == apiStickyBroadcast {
		r.hit("sticky-broadcast", confHigh, what+"(action "+quote(v.s)+")")
	}
}

func (r *ruleCtx) reachedBy() *component { return r.a.reached.component(r.m) }

func (r *ruleCtx) setResult(c *call) {
	v := c.param(cIntent)
	if v == nil {
		return
	}
	comp := r.reachedBy()
	if v.tt&tIntent != 0 && v.tt&tResult == 0 || v.tt&tExtra != 0 && v.tt&tOpen != 0 && v.i&ixExplicit == 0 && v.def != 0 {
		h := r.hit("result-intent-echo", confHigh, "setResult returns "+nz(from(v), "the incoming intent"))
		if comp == nil {
			h.conf, h.sev = confLow, "medium"
		} else {
			h.verify = "From a test app: startActivityForResult to " + comp.Name + " with data content://<authority of {pkg}>/<path> and FLAG_GRANT_READ_URI_PERMISSION, then read the URI after the result arrives."
		}
	}
	if v.j&ixSecret != 0 && comp != nil {
		h := r.hit("result-leak", confMed, "setResult carries "+from(v))
		h.verify = "From a test app: startActivityForResult to " + comp.Name + " and print the extras of the result."
	}
}

const (
	flagImmutable = 0x04000000
	flagMutable   = 0x02000000
)

func (r *ruleCtx) pendingIntent(c *call) {
	var fl *val
	n := 0
	for i, t := range c.params {
		if t == "I" {
			if n++; n == 2 {
				fl = c.arg(i)
			}
		}
	}
	in := c.param(cIntent)
	if fl == nil || fl.k != vInt || in == nil {
		return
	}
	mutable := fl.i&flagMutable != 0
	if last := c.params[len(c.params)-1]; last == "Z" { // PendingIntentCompat(…, isMutable)
		mutable = isTrue(c.arg(len(c.params) - 1))
	} else if !mutable {
		mutable = fl.j&flagImmutable == 0 && r.a.targetSDK < 31
	}
	if !mutable {
		return
	}
	how := "FLAG_MUTABLE"
	if fl.i&flagMutable == 0 {
		how = "no FLAG_IMMUTABLE"
	}
	switch {
	case in.i&ixExplicit != 0:
		r.hit("pendingintent-mutable-explicit", confHigh, c.ref.name+": "+how+", explicit target")
	case in.j&ixExplicit == 0 && in.k == vObj && in.def != 0:
		text := c.ref.name + ": " + how + ", base intent without a target"
		if in.s != "" {
			text += " (action " + quote(in.s) + ")"
		}
		h := r.hit("pendingintent-mutable", confHigh, text)
		if in.s != "" {
			h.sev = "medium" // an action already set cannot be replaced
		}
	}
}

// protectedActions are broadcasts only the system can send.
func protectedAction(s string) bool {
	return strings.HasPrefix(s, "android.") || strings.HasPrefix(s, "com.android.") || strings.HasPrefix(s, "com.google.android.")
}

func (r *ruleCtx) register(c *call) {
	if strings.Contains(c.ref.cls, "LocalBroadcastManager") {
		return
	}
	rcv, filter := c.param("Landroid/content/BroadcastReceiver;"), c.param("Landroid/content/IntentFilter;")
	if rcv.isNull() {
		return
	}
	perm, flags := (*val)(nil), int64(0)
	known := true
	for i, t := range c.params {
		switch t {
		case cString:
			perm = c.arg(i)
			if !perm.isNull() {
				return // protected by a permission
			}
		case "I":
			n, ok := c.arg(i).constInt()
			flags, known = n, ok
		}
	}
	if !known || flags&4 != 0 { // RECEIVER_NOT_EXPORTED
		return
	}
	if flags&2 == 0 && r.a.targetSDK >= 34 {
		return // Android refuses this call unless the actions are protected
	}
	var actions []string
	unknown := filter == nil || filter.s == ""
	if filter != nil {
		for _, a := range strings.Fields(filter.s) {
			if a == "?" {
				unknown = true
			} else if !protectedAction(a) {
				actions = append(actions, a)
			}
		}
	}
	if len(actions) == 0 && !unknown {
		return
	}
	text := "registerReceiver(" + nz(javaName(rcv.typ()), "a receiver") + ") for "
	if len(actions) == 0 {
		r.hit("dynamic-receiver", confLow, text+"actions that could not be read").sev = "low"
		return
	}
	h := r.hit("dynamic-receiver", confHigh, text+strings.Join(actions, ", "))
	h.verify = "Open the screen that registers it, then: am broadcast -a " + actions[0] + "   and watch the app and logcat."
}

// ---- SQL ----

// whereArg finds the WHERE clause parameter of the SQLiteDatabase helpers.
func whereArg(c *call) int {
	want := 0 // the n-th String parameter
	switch c.ref.name {
	case "query", "queryWithFactory":
		want = 2
	case "delete", "update":
		want = 2
	}
	n := 0
	for i, t := range c.params {
		if t == cString {
			if n++; n == want {
				return i
			}
		}
	}
	return -1
}

func (r *ruleCtx) sql(c *call, v *val, name string) {
	if v == nil || v.k == vStr && !v.open {
		return
	}
	text := name + "(" + show(v) + ")"
	src := v.src
	switch t := v.tt; {
	case t&tProvider != 0:
		h := r.hit("provider-sql-injection", confHigh, text+" contains "+from(v))
		if t&tOpen == 0 {
			h.conf, h.sev, h.note = confMed, "low", "The provider is not exported to other apps, so this needs a second hole such as an intent redirection."
		}
		h.verify = r.verifyProvider()
	case t&(tExtra|tJS|tWeb|tResult) != 0:
		h := r.hit("sql-injection", confHigh, text+" contains "+from(v))
		if h.sev = "high"; exposed(v) != 2 {
			h.sev, h.conf = "medium", confLow
		}
		h.verify = r.verifyIntent(src, "x' OR '1'='1", "more rows come back than expected")
	case t&tUser != 0:
		h := r.hit("sql-injection", confHigh, text+" contains "+from(v))
		h.verify = "Type  1' or '1'='1  into that field: all rows come back. A single ' gives an SQLiteException in logcat."
	case v.k == vStr && quotedHole.MatchString(v.s):
		h := r.hit("sql-injection", confLow, text+" puts a value between quotes instead of binding it")
		h.sev = "low"
		h.verify = "Find out what reaches this value, then use a value with a single quote and look for an SQLiteException in logcat."
	}
}

var quotedHole = regexp.MustCompile(`(?i)(?:=|like|in\s*\()\s*['"]%?\{\}`)

var createTable = regexp.MustCompile(`(?i)create\s+table`)

func (r *ruleCtx) sqlSecrets(c *call, v *val) {
	t := v.template()
	if v.taint()&tSecret != 0 {
		r.hit("database-secret", confMed, "execSQL("+quote(clip(mask1(t), 160))+") stores "+from(v))
		return
	}
	if createTable.MatchString(t) {
		for _, col := range regexp.MustCompile(`[A-Za-z_]+`).FindAllString(t, 200) {
			if secretName(col) {
				r.hit("database-secret", confMed, "table with a column named "+col+": "+quote(clip(t, 160)))
				return
			}
		}
	}
}

// ---- Files ----

// pathArgs returns the values that say which file a call writes or reads.
func pathArgs(c *call) []*val {
	var files, strs []*val
	for i, t := range c.params {
		switch t {
		case cFile, "Ljava/nio/file/Path;":
			files = append(files, c.arg(i))
		case cString:
			strs = append(strs, c.arg(i))
		}
	}
	if len(files) > 1 { // copy(from, to)
		return files[1:2]
	}
	if len(files) == 1 {
		return files
	}
	if len(strs) > 0 && (c.ref.name == "<init>" || c.ref.sink == apiOpenFileOutput || c.ref.sink == apiOpenPrivate) {
		return strs[:1]
	}
	return nil
}

func (r *ruleCtx) pathChecked() bool { return r.has(apiCanonical) != nil }

func (r *ruleCtx) fileOut(c *call, name string) {
	if c.ref.sink == apiOpenFileOutput {
		r.worldMode(c, c.arg(1))
	}
	for _, v := range pathArgs(c) {
		if v == nil {
			continue
		}
		t := v.tt
		text := name + "(" + show(v) + ")"
		down := 0
		if r.pathChecked() {
			down = 1
		}
		switch {
		case t&tZip != 0:
			h := r.hit("zip-traversal", confHigh-down*2, text+" with "+from(v))
			if r.a.targetSDK >= 34 {
				h.sev, h.note = "medium", "Android 14 and later reject such entries for apps that target it; older versions do not."
			}
		case t&tFileName != 0:
			h := r.hit("dirty-stream", map[bool]int{true: confHigh, false: confMed}[t&(tExtra|tResult) != 0]-down, text+" with a name from "+from(v))
			h.verify = "From a test app with an exported provider that answers _display_name with ../../../../data/data/{pkg}/files/arcane.txt, send or offer a file to the app; then: find /data/data/{pkg} -name 'arcane*' -exec ls -la {} \\;"
			if t&(tExtra|tResult) == 0 {
				h.sev = "medium"
			}
		case t&(tExtra|tJS|tProvider) != 0 && t&tOpen != 0:
			h := r.hit("path-from-intent", confHigh-down*2, text+" writes to a path from "+from(v))
			h.verify = r.verifyIntent(v.src, "../../../../data/data/{pkg}/files/arcane.txt", "ls -la /data/data/{pkg}/files shows the file")
		}
		if t&tExtDir != 0 {
			r.info.extWrite[outerClass(r.m.cls.name)] = true
			for i := range c.args { // writeText(file, text)
				if x := c.args[i]; x != v && x.taint()&tSecret != 0 {
					r.hit("external-storage-secret", confHigh, text+" receives "+from(x))
					return
				}
			}
			r.hit("external-storage", confMed, text)
		} else {
			for i := range c.args {
				if x := c.args[i]; x != v && x.taint()&tSecret != 0 {
					r.hit("file-secret", confMed, text+" receives "+from(x))
					return
				}
			}
		}
	}
}

func (r *ruleCtx) fileIn(c *call, name string) {
	vs := pathArgs(c)
	what := "opens"
	if c.ref.sink == apiFileDelete {
		vs, what = []*val{c.recv()}, "deletes"
	}
	for _, v := range vs {
		if v == nil {
			continue
		}
		text := name + "(" + show(v) + ")"
		if v.tt&tWeb != 0 && r.m.name == "shouldInterceptRequest" {
			if !r.pathChecked() {
				r.hit("webview-file-response", confHigh, text+" with a path from "+from(v))
			}
			continue
		}
		if v.tt&tOpen != 0 && v.tt&(tExtra|tJS|tProvider) != 0 {
			h := r.hit("path-from-intent", confHigh, text+" "+what+" a path from "+from(v))
			if r.pathChecked() {
				h.conf = confLow
			}
			if h.sev = "medium"; what == "deletes" || v.tt&tJS != 0 {
				h.sev = "high"
			}
			h.verify = r.verifyIntent(v.src, "/data/data/{pkg}/shared_prefs/<name>.xml", "the app "+what+" that file")
			continue
		}
		if v.tt&tExtDir != 0 && what == "opens" && configName.MatchString(v.template()) {
			r.hit("writable-config-load", confMed, text)
		}
	}
}

var configName = regexp.MustCompile(`(?i)(config|settings?|prefs?|policy|\.properties|\.conf|\.cfg|\.ini|\.json|\.js|\.xml|\.yml|\.yaml|\.db|\.sqlite)(\W|$)`)

func (r *ruleCtx) parcelOpen(c *call) {
	v := c.param(cFile)
	if v == nil || v.tt&(tProvider|tExtra) == 0 {
		return
	}
	h := r.hit("provider-path-traversal", confHigh, "ParcelFileDescriptor.open("+show(v)+") with "+from(v))
	if r.pathChecked() {
		h.conf, h.sev, h.note = confLow, "low", "The method resolves the canonical path: check that it also compares it."
	} else if v.tt&tOpen == 0 {
		h.sev, h.note = "medium", "The provider is not exported to other apps; a URI permission or an intent redirection still opens it."
	}
	auth := r.authority()
	h.verify = "content read --uri 'content://" + auth + "/..%2F..%2F..%2F..%2Fdata%2Fdata%2F{pkg}%2Fshared_prefs%2F<name>.xml'   (also try ../ unencoded)"
}

func (r *ruleCtx) worldMode(c *call, v *val) {
	if n, ok := v.constInt(); ok && n&3 != 0 && n < 0x8000 {
		how := []string{"", "MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE", "world readable and writable"}[n&3]
		h := r.hit("world-readable-file", confHigh, c.ref.name+"("+show(c.arg(0))+", "+how+")")
		if r.a.targetSDK >= 24 {
			h.conf, h.note = confMed, "For apps that target Android 7 or later these modes throw a SecurityException, so this code may not run."
		}
	}
}

func (r *ruleCtx) streamWrite(c *call) {
	x := c.arg(0)
	if x.taint()&tSecret == 0 && !(x.taint()&tUser != 0 && secretText(x.template())) {
		return
	}
	recv := c.recv()
	if recv == nil || !strings.Contains(recv.t, "File") && recv.tt&tExtDir == 0 && !strings.Contains(recv.t, "Writer") && !strings.Contains(recv.t, "OutputStream") {
		return
	}
	if strings.Contains(recv.t, "ByteArray") || strings.Contains(recv.t, "StringWriter") || strings.Contains(recv.t, "DataOutput") {
		return
	}
	if recv.tt&tExtDir != 0 {
		r.hit("external-storage-secret", confHigh, "writes "+from(x)+" to shared storage")
		return
	}
	if strings.Contains(recv.t, "File") || r.has(apiFileOut, apiOpenFileOutput) != nil {
		r.hit("file-secret", confHigh, "writes "+from(x)+" to a file")
	}
}

func (r *ruleCtx) prefsPut(c *call) {
	k, _ := c.arg(0).constStr()
	x := c.arg(1)
	r.stateChange(x, "is saved as preference "+quote(k))
	if recv := c.recv(); recv.taint()&tSafe != 0 {
		return // EncryptedSharedPreferences
	}
	if x.taint()&tSecret == 0 && !(secretName(k) && realValue(x)) {
		return
	}
	if r.has(apiCipherFinal) != nil {
		return
	}
	for i := range r.calls {
		if n := strings.ToLower(r.calls[i].ref.name); strings.Contains(n, "encrypt") {
			return
		}
	}
	r.hit("prefs-secret", r.secretConf(k, x), "putString("+quote(k)+", "+showSecret(x)+")")
}

// realValue rejects constants and nulls, which clear or initialise a value.
func realValue(v *val) bool {
	if v == nil {
		return true
	}
	if v.isNull() {
		return false
	}
	if s, ok := v.constStr(); ok {
		return len(s) > 3
	}
	return true
}

func (r *ruleCtx) secretConf(key string, v *val) int {
	switch {
	case v.taint()&tSecret != 0 && (v.taint()&tUser != 0 || secretName(key)):
		return confHigh
	case secretName(key) || v.taint()&tUser != 0 || key == "":
		return confMed
	}
	return confLow // stored under a name that says something else
}

func showSecret(v *val) string {
	if v == nil {
		return "a value"
	}
	if s, ok := v.constStr(); ok {
		return quote(mask(s))
	}
	return nz(from(v), "a value")
}

// ---- Output ----

func (r *ruleCtx) log(c *call, name string) {
	for i, x := range c.args {
		if x == nil || i == 0 && !c.static {
			continue
		}
		t := x.template()
		switch {
		case x.tt&tSecret != 0 && x.tt&tUser != 0, x.tt&tUser != 0 && secretText(t):
			r.hit("log-secret", confHigh, name+"("+quote(clip(nz(t, "{}"), 120))+") prints "+from(x))
			return
		case x.tt&tSecret != 0:
			r.hit("log-secret", confMed, name+"("+quote(clip(nz(t, "{}"), 120))+") prints "+from(x))
			return
		case x.k == vStr && x.open && secretLabel.MatchString(t):
			r.hit("log-secret", confMed, name+"("+quote(clip(t, 120))+")")
			return
		}
	}
}

// secretLabel matches a log text that announces the secret it prints.
var secretLabel = regexp.MustCompile(`(?i)\b(pass(word|wd|phrase|code)?|pwd|pin( ?code)?|otp|cvv|secret|(access|auth|refresh|bearer|session|api)[ _-]?(token|key|id)|credit ?card|card ?number|private ?key)\b[^{}]{0,12}\{\}`)

// secretText reports whether a sentence talks about credentials or cards.
func secretText(s string) bool {
	return secretSentence.MatchString(s)
}

var secretSentence = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|passcode|pin ?code|otp|cvv|secret|credential|credit ?card|card ?number|api[ _-]?key|token)s?\b`)

// ---- Commands ----

func (r *ruleCtx) exec(c *call, name string) {
	for _, x := range c.rest() {
		if x == nil {
			continue
		}
		switch t := x.tt; {
		case t&(tUntrusted) != 0:
			h := r.hit("command-injection", confHigh, name+"("+show(x)+") contains "+from(x))
			if exposed(x) != 2 {
				h.conf = confMed
			}
			h.verify = r.verifyIntent(x.src, "x; id > /sdcard/arcane.txt", "the command runs: cat /sdcard/arcane.txt")
			return
		case t&tUser != 0:
			h := r.hit("command-injection", confHigh, name+"("+show(x)+") contains "+from(x))
			h.sev = "medium"
			h.verify = "Type  127.0.0.1; id  into that field: the output of id appears."
			return
		}
	}
	if len(c.args) > 0 {
		x := c.arg(0)
		if t := x.template(); t != "" {
			if strings.HasPrefix(t, "chmod") && (strings.Contains(t, "777") || strings.Contains(t, "666") || strings.Contains(t, "644")) {
				r.hit("world-readable-file", confHigh, name+"("+quote(clip(t, 100))+")")
			}
			r.hit("command-exec", confHigh, name+"("+quote(clip(t, 100))+")")
		} else {
			r.hit("command-exec", confMed, name)
		}
	}
}

// ---- Dynamic code ----

func (r *ruleCtx) codeLoad(c *call, name string) {
	v := c.arg(0)
	if v == nil {
		if c.ref.sink == apiDexLoader && !strings.Contains(c.ref.cls, "InMemory") {
			r.hit("private-code-load", confLow, name+": the path could not be followed").sev = "low"
		}
		return
	}
	text := name + "(" + show(v) + ")"
	verify := "Place a DEX or library that logs a marker at that path, start the feature and look for the marker in logcat."
	switch {
	case exposed(v) == 2:
		h := r.hit("writable-code-load", confHigh, text+" with a path from "+from(v))
		h.sev, h.verify = "critical", r.verifyIntent(v.src, "/data/local/tmp/arcane.dex", "the marker of that DEX appears in logcat")
	case v.tt&tExtDir != 0:
		r.hit("writable-code-load", confHigh, text).verify = verify
	case v.k == vStr && (strings.HasPrefix(v.s, "<") || strings.HasPrefix(v.s, "/data/")):
		r.hit("private-code-load", confMed, text)
	case v.tt&tUntrusted != 0:
		r.hit("writable-code-load", confLow, text+" with a path from "+from(v)).verify = verify
	case c.ref.sink == apiDexLoader && v.k != vStr:
		r.hit("private-code-load", confLow, text+": the path could not be followed").sev = "low"
	}
}

// ---- Links that act ----

func (r *ruleCtx) stateChange(v *val, what string) {
	if v.taint()&tOpen == 0 || v.taint()&tExtra == 0 {
		return
	}
	comp := r.reachedBy()
	if comp == nil {
		return
	}
	web := false
	for i := range comp.filters {
		web = web || comp.filters[i].browsable()
	}
	conf, by := confLow, "an intent"
	if web {
		conf, by = confMed, "a link"
	}
	h := r.hit("deeplink-state-change", conf, from(v)+" "+what+", on "+by+" to "+comp.Name)
	if !web {
		h.sev = "low"
	}
	h.verify = r.verifyIntent(v.src, "arcane-marker", "the stored or sent value changes without a question")
}

func (r *ruleCtx) httpURL(c *call, t string) {
	if !strings.HasPrefix(t, "http://") {
		return
	}
	host := strings.ToLower(strings.TrimPrefix(t, "http://"))
	if i := strings.IndexAny(host, "/:?#"); i >= 0 {
		host = host[:i]
	}
	if localHost(host) || host == "" {
		return
	}
	r.hit("http-url", confHigh, c.ref.name+"("+quote(clip(t, 160))+")")
}

func localHost(h string) bool {
	return h == "localhost" || h == "10.0.2.2" || strings.HasPrefix(h, "127.") || h == "0.0.0.0" || h == "schemas.android.com" || h == "www.w3.org" || h == "ns.adobe.com" || h == "xmlpull.org"
}

// ---- Whole-method rules ----

func (r *ruleCtx) method() {
	m := r.m
	k := m.cls.kind
	sig := m.sig()
	switch m.name {
	case "checkServerTrusted":
		if k&kTrustManager != 0 {
			r.trustManager()
		}
	case "verify":
		if k&kHostVerifier != 0 && sig == "(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z" {
			if n, ok := r.ret.constInt(); ok && n == 1 {
				h := r.hit("hostname-any", confHigh, "verify() always returns true")
				r.usedClass(h)
			}
		}
	case "isValidFragment":
		if n, ok := r.ret.constInt(); ok && n == 1 && k&kActivity != 0 {
			for _, c := range r.a.man.comps {
				if c.Exported && descriptor(c.class()) == m.cls.name {
					h := r.hit("fragment-injection", confHigh, "isValidFragment accepts every fragment")
					h.verify = "am start -n {pkg}/" + c.Name + " --es ':android:show_fragment' <fragment class of the app>"
				}
			}
		}
	}
	// A generator of tokens that relies on a predictable source.
	if r.retSet && r.ret.taint()&tWeakRand != 0 && r.ret.taint()&tSafe == 0 && isRef(m.ret()) && randomName(m.name) {
		r.weakRandom("returned by "+m.name+"()", r.ret)
	}
	for i := range r.puts {
		p := &r.puts[i]
		if p.v.taint()&tWeakRand != 0 && p.v.taint()&tSafe == 0 && randomName(p.f.name) {
			r.weakRandom("stored in field "+p.f.name, p.v)
		}
	}
	for i := range r.calls {
		c := &r.calls[i]
		if c.ref.sink != apiCollPut && c.ref.sink != apiPrefsPut && c.ref.sink != apiBundlePut {
			continue
		}
		if key, ok := c.arg(0).constStr(); ok && randomName(key) {
			if v := c.arg(1); v.taint()&tWeakRand != 0 && v.tt&tSafe == 0 {
				r.weakRandom("used as "+quote(key), v)
			}
		}
	}
}

func (r *ruleCtx) weakRandom(where string, v *val) {
	conf := confHigh
	if v.tt&tRandom == 0 {
		conf = confLow // the clock alone: often a timestamp
	}
	h := r.hit("insecure-random", conf, from(v)+" is "+where)
	if v.tt&tRandom == 0 {
		h.sev = "low"
	}
}

// randomName reports whether a name stands for a value that must not be guessed.
func randomName(s string) bool {
	ws := words(s)
	for i, w := range ws {
		switch w {
		case "time", "date", "expires", "expiry", "expire", "expiration", "ttl", "at", "until", "last", "updated", "timestamp", "age", "interval", "delay", "timeout", "index", "count", "color", "test":
			return false
		case "verifier", "nonce", "challenge", "salt", "csrf", "otp", "iv", "jti":
			return true
		case "state":
			if len(ws) == 1 || i > 0 && (ws[i-1] == "auth" || ws[i-1] == "oauth" || ws[i-1] == "random") {
				return true
			}
		}
	}
	return secretName(s)
}

func (r *ruleCtx) usedClass(h *hit) {
	cls := r.m.cls
	for _, m := range cls.meths {
		if m.name == "<init>" {
			n := 0
			r.p.callersOf(m.ref, func(e *edge) bool { n++; return n < 2 })
			if n > 0 {
				return
			}
		}
	}
	if len(r.p.subs[cls.name]) > 0 {
		return
	}
	h.conf, h.note = confLow, "The class is never created in the code that was read, so it may be unused."
}

func (r *ruleCtx) trustManager() {
	if r.throws > 0 {
		return
	}
	calls := 0
	for i := range r.calls {
		c := &r.calls[i]
		switch c.ref.sink {
		case apiLog, apiTimber, apiPrintln, apiAppend, apiBuilderNew, apiToString:
			continue
		case apiValidate:
			if c.ref.name == "checkValidity" {
				h := r.hit("trust-all-certs", confMed, "checkServerTrusted only looks at the dates of the certificate")
				r.usedClass(h)
			}
			return
		}
		if strings.HasPrefix(c.ref.name, "checkNotNull") || strings.HasPrefix(c.ref.name, "checkParameter") || c.ref.name == "<init>" {
			continue
		}
		calls++
	}
	if calls == 0 {
		h := r.hit("trust-all-certs", confHigh, "checkServerTrusted does nothing, so every certificate is accepted")
		r.usedClass(h)
	} else if r.returns > 0 && calls <= 2 {
		// It calls something that cannot reject: only library calls that never throw.
		for i := range r.calls {
			c := &r.calls[i]
			for _, x := range c.args {
				if x != nil && x.par&2 != 0 { // the chain is handed on
					return
				}
			}
		}
		r.usedClass(r.hit("trust-all-certs", confMed, "checkServerTrusted never looks at the certificate chain"))
	}
}

// ---- Names ----

func debugName(s string) bool {
	for _, w := range words(s) {
		switch w {
		case "debug", "debuggable", "bypass", "backdoor", "admin", "isadmin", "staging", "mock", "dev", "devmode", "testmode", "root", "superuser", "god", "internal":
			return true
		}
	}
	l := strings.ToLower(s)
	return strings.Contains(l, "skip") && (strings.Contains(l, "auth") || strings.Contains(l, "login") || strings.Contains(l, "pin") || strings.Contains(l, "check"))
}

// mask hides the middle of a secret but keeps enough to find it.
func mask(s string) string {
	s = strings.TrimSpace(s)
	n := len(s)
	switch {
	case n <= 3:
		return strings.Repeat("•", n)
	case n <= 8:
		return clipRaw(s, 2) + strings.Repeat("•", n-2)
	case n <= 16:
		return strings.ToValidUTF8(clipRaw(s, 3)+strings.Repeat("•", n-5)+s[n-2:], "?")
	}
	return strings.ToValidUTF8(clipRaw(s, 6)+strings.Repeat("•", 8)+s[n-4:], "?") + fmt.Sprintf(" (%d characters)", n)
}

func clipRaw(s string, n int) string {
	return strings.TrimSuffix(clip(s, n), "…")
}

var quoted = regexp.MustCompile(`'[^']{3,}'`)

// mask1 masks the quoted values inside a longer text such as SQL.
func mask1(s string) string {
	return quoted.ReplaceAllStringFunc(s, func(q string) string { return "'" + mask(q[1:len(q)-1]) + "'" })
}
