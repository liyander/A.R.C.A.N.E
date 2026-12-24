package static

import (
	"fmt"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// ruleInfo is the fixed text of a rule. In verify, {pkg} is the package name;
// commands are written for a root shell on the emulator.
type ruleInfo struct {
	title, sev, masvs, cwe string
	detail, fix, verify    string
}

// confidence levels
const (
	confLow = iota + 1
	confMed
	confHigh
)

var confName = [...]string{"", "low", "medium", "high"}

var sevWeight = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

// hit is one place where a rule matched.
type hit struct {
	rule   string
	conf   int
	sev    string // overrides the rule's severity
	m      *method
	cls    string // class descriptor, when there is no method
	text   string
	verify string // a more concrete step than the rule's
	note   string // added once to the detail
}

type findings struct {
	a    *analysis
	hits []hit
}

func (f *findings) add(h hit) { f.hits = append(f.hits, h) }

// app adds a manifest or file hit, which has no code location.
func (f *findings) app(rule string, conf int, text string) {
	f.hits = append(f.hits, hit{rule: rule, conf: conf, text: text})
}

const maxEvidence = 14

// tag says whose code a class is, so that upstream issues can be told apart
// from the app's own.
func (a *analysis) tag(cls string) string {
	c := a.p.byName[cls]
	o, sdk := originOther, ""
	if c != nil {
		o, sdk = c.origin, c.sdk
	} else {
		o, sdk = a.p.origins.of(cls)
	}
	switch o {
	case originApp:
		return "app code"
	case originLib:
		return "third-party SDK: " + sdk
	}
	return "origin unclear: shrunk or bundled code"
}

func (a *analysis) evidence(h *hit) string {
	if h.m == nil {
		if h.cls != "" {
			return javaName(h.cls) + ": " + h.text + " [" + a.tag(h.cls) + "]"
		}
		return h.text
	}
	s := h.m.String() + ": " + h.text + " [" + a.tag(h.m.cls.name)
	if d := a.reached.describe(a.p, h.m); d != "" {
		s += "; reachable from " + d
	} else {
		s += "; not reached from an exported component"
	}
	return s + "]"
}

// issues groups the hits by rule into the report's issues.
func (f *findings) issues() []mobile.Issue {
	a := f.a
	by := map[string][]*hit{}
	var order []string
	for i := range f.hits {
		h := &f.hits[i]
		if h.m != nil || h.cls != "" {
			cls := h.cls
			if h.m != nil {
				cls = h.m.cls.name
			}
			switch c := a.p.byName[cls]; {
			case c == nil || c.origin == originApp:
			case c.origin == originLib:
				h.conf = confLow
			default:
				h.conf = max(confLow, h.conf-1)
			}
		}
		if by[h.rule] == nil {
			order = append(order, h.rule)
		}
		by[h.rule] = append(by[h.rule], h)
	}
	var out []mobile.Issue
	for _, id := range order {
		ri, ok := rulebook[id]
		if !ok {
			panic("static: rule without a rulebook entry: " + id)
		}
		hs := by[id]
		rank := func(h *hit) int {
			s := sevWeight[nz(h.sev, ri.sev)]*10 + h.conf*3
			if h.m != nil && a.reached.component(h.m) != nil {
				s++
			}
			return s
		}
		sort.SliceStable(hs, func(i, j int) bool { return rank(hs[i]) > rank(hs[j]) })
		best := hs[0]
		is := mobile.Issue{ID: id, Title: ri.title, Severity: nz(best.sev, ri.sev), Confidence: confName[best.conf], MASVS: ri.masvs, CWE: ri.cwe, Fix: ri.fix, Verify: nz(best.verify, ri.verify)}
		seen := map[string]bool{}
		more, own, sdk, code := 0, 0, 0, 0
		notes := map[string]bool{}
		detail := []string{ri.detail}
		for _, h := range hs {
			if h.note != "" && !notes[h.note] && len(notes) < 4 {
				notes[h.note] = true
				detail = append(detail, h.note)
			}
			e := clip(a.evidence(h), 700)
			if seen[e] {
				continue
			}
			seen[e] = true
			if h.m != nil || h.cls != "" {
				code++
				if t := e[strings.LastIndexByte(e, '[')+1:]; strings.HasPrefix(t, "app code") {
					own++
				} else if strings.HasPrefix(t, "third-party") {
					sdk++
				}
			}
			if len(is.Evidence) >= maxEvidence {
				more++
				continue
			}
			is.Evidence = append(is.Evidence, e)
		}
		if more > 0 {
			is.Evidence = append(is.Evidence, fmt.Sprintf("… and %d more", more))
		}
		if code > 0 && own == 0 {
			if sdk == code {
				detail = append(detail, "Only bundled third-party SDK code is affected; many programs treat that as an upstream issue.")
			} else {
				detail = append(detail, "The affected code could not be tied to the app's own packages: check whose it is before reporting it.")
			}
		}
		is.Detail = strings.TrimSpace(strings.Join(detail, " "))
		if is.Verify == "" {
			is.Verify = "Open the listed code and confirm it on the running app."
		}
		is.Verify = strings.ReplaceAll(is.Verify, "{pkg}", a.man.pkg)
		out = append(out, is)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if x, y := sevWeight[out[i].Severity], sevWeight[out[j].Severity]; x != y {
			return x > y
		}
		return confRank(out[i].Confidence) > confRank(out[j].Confidence)
	})
	return out
}

func confRank(c string) int {
	for i, n := range confName {
		if n == c {
			return i
		}
	}
	return 0
}

// score condenses the issues into 0..100, higher is safer. Each further issue
// of the same severity weighs less, so a long list of small ones does not
// outweigh one serious hole.
func score(issues []mobile.Issue) int {
	base := map[string]float64{"critical": 35, "high": 18, "medium": 7, "low": 2}
	conf := map[string]float64{"high": 1, "medium": 0.7, "low": 0.3}
	var cost float64
	n := map[string]int{}
	for _, i := range issues {
		w := base[i.Severity] * conf[i.Confidence]
		for k := 0; k < n[i.Severity]; k++ {
			w *= 0.85
		}
		n[i.Severity]++
		cost += w
	}
	// A saturating scale: 100 points of cost leave about a third.
	return max(0, min(100, int(100/(1+cost/55)+0.5)))
}

const readPrefs = "Use the feature, then read the app's storage: grep -rn . /data/data/{pkg}/shared_prefs/ ; ls -laR /data/data/{pkg}/files /data/data/{pkg}/databases"

var rulebook = map[string]ruleInfo{
	// ---- Manifest ----
	"debuggable": {"Release build is debuggable", "high", "MASVS-RESILIENCE-4", "CWE-489",
		"android:debuggable=\"true\" lets anyone with USB access, and on old versions any app, attach a debugger, run code as the app and read its private data.",
		"Remove android:debuggable and ship a release build type.", "run-as {pkg} ls -la /data/data/{pkg}  (works without root only when the app is debuggable)"},
	"backup-allowed": {"App data can be backed up", "low", "MASVS-STORAGE-2", "CWE-530",
		"android:allowBackup is not false, so private files leave the device in cloud and device-to-device backups (and with adb backup up to Android 11).",
		"Set android:allowBackup=\"false\", or exclude sensitive files with dataExtractionRules and fullBackupContent.",
		"bmgr enable true; bmgr transport com.android.localtransport/.LocalTransport; bmgr backupnow {pkg}; then look for secrets under /data/data/com.android.localtransport/files"},
	"cleartext-traffic": {"Unencrypted HTTP is allowed", "medium", "MASVS-NETWORK-1", "CWE-319",
		"The app's configuration permits plain HTTP, so a network attacker can read and change that traffic.",
		"Set android:usesCleartextTraffic=\"false\" or cleartextTrafficPermitted=\"false\" and use HTTPS everywhere.",
		"Turn on recording, use the app and look for http:// requests in the traffic log."},
	"nsc-user-ca": {"User-installed certificates are trusted", "medium", "MASVS-NETWORK-1", "CWE-295",
		"The network security config trusts certificates the user (or whoever holds the phone) installed, so a proxy certificate is enough to read all TLS traffic.",
		"Trust only system certificates outside debug-overrides.", "Install the recording proxy's certificate as a user certificate, turn on recording and check that HTTPS requests are readable without root."},
	"nsc-pin-expired": {"Certificate pins have expired", "low", "MASVS-NETWORK-2", "CWE-295",
		"A pin-set with a past expiration date is ignored by Android, so there is no pinning any more.", "Renew the pins and their expiration date.",
		"Turn on recording without the unpinning script: requests to the listed domain are readable."},
	"no-pinning": {"No certificate pinning found", "info", "MASVS-NETWORK-2", "CWE-295",
		"Neither the network security config nor the code pins certificates. Anyone who can add a trusted certificate can read the traffic. This matters mostly for high-risk apps.",
		"Pin the public keys of your own backends, with a backup pin.", "Turn on recording without the unpinning script: HTTPS requests to the app's own hosts are readable."},
	"exported-activity": {"Exported activities without a permission", "low", "MASVS-PLATFORM-1", "CWE-926",
		"Any installed app can start these activities. That is a problem where they skip a login, act on extras or show private data.",
		"Set android:exported=\"false\" where other apps have no need, and check the caller and its input elsewhere.", ""},
	"exported-service": {"Exported services without a permission", "medium", "MASVS-PLATFORM-1", "CWE-926",
		"Any installed app can start or bind these services and send them data.", "Set android:exported=\"false\" or require a signature permission.", ""},
	"exported-receiver": {"Exported broadcast receivers without a permission", "low", "MASVS-PLATFORM-1", "CWE-926",
		"Any installed app can send these receivers a crafted broadcast.", "Set android:exported=\"false\" or require a signature permission.", ""},
	"exported-provider": {"Exported content providers without a permission", "high", "MASVS-PLATFORM-1", "CWE-926",
		"Any installed app can query these content providers, and change their data where they allow it.", "Set android:exported=\"false\" or require signature-level read and write permissions.", ""},
	"weak-permission": {"Components are guarded by a permission any app can get", "medium", "MASVS-PLATFORM-1", "CWE-732",
		"The permission protecting these components has a normal or dangerous protection level, or no app defines it, so it does not keep other apps out.",
		"Define the permission with android:protectionLevel=\"signature\".", "Install a test app that requests the permission and call the component from it; dumpsys package {pkg} | grep -A3 'declared permissions'"},
	"task-hijacking": {"Screens can be hijacked through task affinity", "medium", "MASVS-PLATFORM-3", "CWE-1021",
		"An activity with launchMode singleTask, or one that allows task reparenting, with the default task affinity lets a malicious app place its own screen in this app's task on Android 10 and older (StrandHogg).",
		"Set android:taskAffinity=\"\" on the application, avoid singleTask, or raise minSdkVersion to 30.",
		"On Android 10 or older, start a test app whose activity has android:taskAffinity=\"{pkg}\" and allowTaskReparenting, then open the app: dumpsys activity activities shows both in one task."},
	"custom-scheme": {"Custom URL scheme can be claimed by another app", "low", "MASVS-PLATFORM-1", "CWE-939",
		"Any app can register the same custom scheme and receive the links meant for this one, with everything in them. Web pages can also open these links.",
		"Use verified App Links (https with autoVerify) and never put secrets in custom-scheme links.", ""},
	"login-link-unverified": {"Login links are not verified App Links", "medium", "MASVS-PLATFORM-1", "CWE-939",
		"A link that looks like part of a login or password flow comes back through a custom scheme or an unverified web link. Another app can register for it and receive the code or token.",
		"Receive login callbacks on verified App Links and use PKCE.",
		"Check whether another handler can be chosen: pm query-activities -a android.intent.action.VIEW -d '<link>' ; pm get-app-links {pkg}"},
	"app-links-unverified": {"Web links are handled without verification", "low", "MASVS-PLATFORM-1", "CWE-939",
		"These intent filters accept http(s) links but do not set android:autoVerify=\"true\", so Android does not check that the app owns the domain and other apps can take the links.",
		"Add android:autoVerify=\"true\" and publish /.well-known/assetlinks.json.", "pm get-app-links {pkg}   (the domains should be listed as verified)"},
	"shared-user-id": {"Shares its user ID with other apps", "low", "MASVS-PLATFORM-1", "CWE-250",
		"With android:sharedUserId every app signed with the same key and ID reads this app's private data. The feature is deprecated.", "Remove sharedUserId.",
		"dumpsys package {pkg} | grep -E 'sharedUser|userId'"},
	"old-min-sdk": {"Runs on Android versions without security updates", "low", "MASVS-CODE-1", "CWE-1104",
		"The minimum SDK level admits Android versions whose known holes stay open.", "Raise minSdkVersion; 28 or later is a sensible floor.", "dumpsys package {pkg} | grep -E 'minSdk|targetSdk'"},
	"old-target-sdk": {"Targets an old Android version", "low", "MASVS-CODE-1", "CWE-1104",
		"A low target SDK level switches off protections that newer Android versions apply by default.", "Raise targetSdkVersion to a current level and handle the behaviour changes.",
		"dumpsys package {pkg} | grep targetSdk"},
	"test-only": {"Test-only build", "medium", "MASVS-CODE-4", "CWE-489", "android:testOnly=\"true\" marks a build that was never meant for users.", "Ship a release build.", "dumpsys package {pkg} | grep -i test"},
	"leftover-component": {"Debug, test or demo components were left in", "medium", "MASVS-CODE-4", "CWE-489",
		"The names of these components suggest that they serve development or testing. Such code often has extra power or fewer checks.",
		"Remove them from release builds with a source set or build type.", ""},
	"debug-flag": {"Hidden debug switch in an exposed component", "medium", "MASVS-CODE-4", "CWE-489",
		"A component that other apps can start reads an extra or link parameter whose name suggests a debug, test or bypass switch.",
		"Remove the switch from release builds.", ""},
	"debug-build": {"Built with debugging turned on", "low", "MASVS-CODE-4", "CWE-489", "BuildConfig.DEBUG is true in this build, so debug-only code paths run.", "Ship a release build type.",
		"Watch logcat while using the app: debug output appears."},
	"test-endpoints": {"Test, staging or internal endpoints in the app", "low", "MASVS-CODE-4", "CWE-1295",
		"The app names development or internal hosts. They are often less protected than production and may accept production accounts.",
		"Remove non-production endpoints from release builds.", "Check whether any setting or intent extra switches the app to these hosts, with recording on. Only test hosts the operator confirmed."},
	"fileprovider-root": {"FileProvider exposes the whole file system", "high", "MASVS-STORAGE-2", "CWE-552",
		"A FileProvider path covers the file system root or all private files. Anything that hands out one of its URIs, or copies a file it is given, can leak private files of the app.",
		"List only the one directory that holds files meant for sharing.", ""},
	"fileprovider-broad": {"FileProvider paths are broader than needed", "low", "MASVS-STORAGE-2", "CWE-552",
		"The provider can serve every file below these directories, not only the ones meant for sharing.", "Use a dedicated subdirectory for shared files.", ""},
	"grant-uri-broad": {"Any file of a provider can be shared by URI permission", "low", "MASVS-PLATFORM-1", "CWE-732",
		"The provider allows temporary URI permissions for everything it holds. Together with an intent redirection that carries grant flags, another app gets access to it.",
		"Limit grants with <grant-uri-permission> to the paths that need them.", "Look for an intent redirection in this report and try it with FLAG_GRANT_READ_URI_PERMISSION and a content URI of the listed authority."},

	// ---- WebView ----
	"webview-js-interface": {"JavaScript can call native code in a WebView", "medium", "MASVS-PLATFORM-2", "CWE-749",
		"addJavascriptInterface exposes these methods to every page and frame the WebView shows, whatever its origin.",
		"Expose bridges only to pages you control, check the origin on the native side, or use WebMessageListener with allowed origins.", ""},
	"webview-bridge-origins": {"JavaScript bridge without a sound origin check", "medium", "MASVS-PLATFORM-2", "CWE-346",
		"The bridge decides who may call it with a rule that other origins can satisfy.", "Allow exact origins only, and never \"*\".",
		"Serve a page from a host that satisfies the rule and call the bridge from it."},
	"webview-url-from-intent": {"WebView loads a URL supplied by another app", "high", "MASVS-PLATFORM-2", "CWE-939",
		"The address comes from an intent or link that any app or web page can send. The attacker's page then runs inside the app, with its cookies, bridges and trust.",
		"Load only https URLs whose exact host is on a list; reject everything else.", ""},
	"webview-script-injection": {"Untrusted data is placed into page script", "high", "MASVS-PLATFORM-2", "CWE-79",
		"Data from outside the app becomes part of JavaScript or HTML that the WebView runs.", "Pass data as JSON through postMessage, or encode it for its context.", ""},
	"webview-file-access": {"WebView can read local files", "medium", "MASVS-PLATFORM-2", "CWE-200",
		"File access is on in a WebView. A page loaded from file:// can then read the app's private files, and an attacker who controls the URL can point it there.",
		"Call setAllowFileAccess(false) and use WebViewAssetLoader for bundled content.", "Load file:///data/data/{pkg}/shared_prefs/<name>.xml in that WebView (through the intent, if it takes a URL) and see whether it is shown."},
	"webview-universal-file-access": {"Local pages in a WebView can read every file and site", "high", "MASVS-PLATFORM-2", "CWE-200",
		"setAllowFileAccessFromFileURLs or setAllowUniversalAccessFromFileURLs lets JavaScript in a file:// page read any private file and send it anywhere.",
		"Leave both settings off.", "Write an HTML file that fetches file:///data/data/{pkg}/shared_prefs/<name>.xml to shared storage, open it in this WebView and check that the content reaches your listener."},
	"webview-ssl-proceed": {"WebView continues after TLS errors", "high", "MASVS-NETWORK-1", "CWE-295",
		"onReceivedSslError calls proceed(), so any network attacker can present a false certificate and read or change the page.",
		"Call handler.cancel().", "Turn on recording without installing the proxy certificate and open the WebView: the page still loads."},
	"webview-debugging": {"WebView debugging is on", "low", "MASVS-RESILIENCE-4", "CWE-489",
		"setWebContentsDebuggingEnabled(true) lets anyone with USB access inspect and control the app's web pages.", "Enable it only in debug builds.",
		"Open a WebView screen, then: cat /proc/net/unix | grep webview_devtools_remote"},
	"webview-weak-host-check": {"URL check can be bypassed", "medium", "MASVS-PLATFORM-2", "CWE-20",
		"A URL or host is checked with contains, startsWith or endsWith. Addresses such as https://trusted.example.evil.tld, https://trusted.example@evil.tld or https://eviltrusted.example pass such checks.",
		"Parse the URL, require https and compare the whole host with a list.", ""},
	"webview-intent-uri": {"Web pages can start app components through intent: links", "high", "MASVS-PLATFORM-2", "CWE-939",
		"A page's intent: URL is parsed with Intent.parseUri and started. Without clearing the component and selector, a web page reaches components that are not exported.",
		"Add CATEGORY_BROWSABLE and set component and selector to null before starting it.",
		"Open a page in the WebView with a link such as intent:#Intent;component={pkg}/<unexported activity>;end and tap it."},
	"webview-file-response": {"Page requests can read files of the app", "high", "MASVS-PLATFORM-2", "CWE-22",
		"shouldInterceptRequest builds a file path from the requested URL. With ../ or encoded slashes a page reads any private file.",
		"Use WebViewAssetLoader, or compare the canonical path with the allowed directory.", "From a page in that WebView, fetch a URL with ..%2F..%2Fshared_prefs%2F<name>.xml as its last part."},

	// ---- IPC ----
	"intent-redirect": {"Intent redirection", "high", "MASVS-PLATFORM-1", "CWE-926",
		"The app starts an intent that another app supplied. The attacker reaches components that are not exported, and URI permission flags on the inner intent hand over access to the app's content providers.",
		"Do not start intents from extras. If you must, resolve them, require an exported target or your own package, and remove the URI permission flags (IntentSanitizer).", ""},
	"intent-target-injection": {"Untrusted data picks the component to start", "high", "MASVS-PLATFORM-1", "CWE-470",
		"The package, class or action of an intent comes from outside the app, so another app decides which screen or service is started.", "Map outside input to a fixed list of targets.", ""},
	"pendingintent-mutable": {"Mutable PendingIntent with an implicit intent", "high", "MASVS-PLATFORM-1", "CWE-927",
		"The base intent names no component, and the PendingIntent can be changed by whoever receives it. A receiving app can fill in its own target and have it started with this app's identity.",
		"Add FLAG_IMMUTABLE, or make the base intent explicit.", "dumpsys activity intents | grep -A6 {pkg}   shows the pending intents; a notification listener app can fill in the empty fields and send it."},
	"pendingintent-mutable-explicit": {"Mutable PendingIntent", "info", "MASVS-PLATFORM-1", "CWE-927",
		"The PendingIntent is mutable. Its target is fixed, so the receiver can only change extras.", "Add FLAG_IMMUTABLE unless the feature needs to change the intent.", "dumpsys activity intents | grep -A6 {pkg}"},
	"dynamic-receiver": {"Broadcast receiver registered at run time without protection", "medium", "MASVS-PLATFORM-1", "CWE-925",
		"registerReceiver was called without a permission and without RECEIVER_NOT_EXPORTED, so any app can send it these broadcasts while it is active.",
		"Pass RECEIVER_NOT_EXPORTED or a signature permission.", ""},
	"implicit-intent-secret": {"Sensitive data leaves in an implicit intent", "medium", "MASVS-PLATFORM-1", "CWE-927",
		"The intent names no receiver, so any app that registers for its action gets the sensitive extras.", "Send it to an explicit component, or require a signature permission.", ""},
	"sticky-broadcast": {"Sticky broadcast", "low", "MASVS-PLATFORM-1", "CWE-927", "Any app can read, replace or remove a sticky broadcast.", "Use a normal broadcast with a permission.", "dumpsys activity broadcasts | grep -i sticky"},
	"provider-sql-injection": {"SQL injection in a content provider", "high", "MASVS-PLATFORM-1", "CWE-89",
		"Arguments of the provider become part of an SQL statement. A caller can read other tables and columns.",
		"Use SQLiteQueryBuilder with a projection map and strict mode, bind values, and keep the provider private.", ""},
	"sql-injection": {"SQL injection", "medium", "MASVS-CODE-4", "CWE-89", "A statement is built from text that comes from outside the code instead of being bound as a value.", "Use ? placeholders and selectionArgs.", ""},
	"provider-path-traversal": {"Content provider serves files outside its directory", "high", "MASVS-PLATFORM-1", "CWE-22",
		"openFile builds the path from the URI without checking where it ends up. With ../ or ..%2F a caller reads any file the app can read.",
		"Compare the canonical path with the allowed directory before opening the file.", ""},
	"result-intent-echo": {"Incoming intent is sent back as the result", "high", "MASVS-PLATFORM-1", "CWE-441",
		"setResult returns the caller's own intent. A caller that put a content URI of this app and grant flags on it receives access to that URI.",
		"Return a new Intent that holds only the result.", ""},
	"result-leak": {"Sensitive data is returned to the calling app", "medium", "MASVS-PLATFORM-1", "CWE-200", "An exposed activity puts sensitive values into its result, which any app that starts it receives.",
		"Check the caller, or keep the activity private.", ""},
	"grant-uri-untrusted": {"URI access is granted on request of another app", "high", "MASVS-PLATFORM-1", "CWE-732",
		"The package or URI passed to grantUriPermission, or put on an outgoing intent with grant flags, comes from outside the app.", "Grant fixed URIs to known packages only.", ""},
	"fragment-injection": {"Another app chooses which fragment is loaded", "medium", "MASVS-PLATFORM-1", "CWE-470", "The class name of a fragment comes from an intent, or isValidFragment accepts every name.",
		"Accept only fragment names from a fixed list.", ""},
	"deeplink-state-change": {"A link or intent changes state without asking", "medium", "MASVS-PLATFORM-1", "CWE-352",
		"Data from a link or intent that any page or app can send is stored or sent to a server by the handler. If no confirmation follows, one tap (or none) performs the action for the user.",
		"Ask the user to confirm, and check who sent the link.", ""},
	"cert-derived-key": {"Key is derived from the app's signing certificate", "high", "MASVS-CRYPTO-2", "CWE-321",
		"The signing certificate ships in every copy of the APK, so anyone can compute this key and forge what it signs or read what it protects.",
		"Verify signatures made by the server with a private key, or keep keys in the Android Keystore.",
		"Take the certificate digest from the Signing section, derive the key the same way and create a valid parameter for the link or message."},

	// ---- Files and storage ----
	"dirty-stream": {"A file name from another app is used as a write path (Dirty Stream)", "high", "MASVS-CODE-4", "CWE-22",
		"The name comes from another app's content provider (_display_name) or URI. A malicious app answers with ../ and overwrites private files, such as settings or libraries that are loaded later.",
		"Generate the file name yourself, or keep only the last path component and check the canonical path.", ""},
	"zip-traversal": {"Archive entries can be written outside the target directory", "high", "MASVS-CODE-4", "CWE-22",
		"Entry names of an archive are used in a file path without a check, so an entry named ../../x overwrites files of the app.",
		"Compare the canonical path of each entry with the target directory.", "Feed the import or download a ZIP with an entry named ../../../../data/data/{pkg}/files/arcane.txt, then: ls -la /data/data/{pkg}/files/arcane.txt"},
	"path-from-intent": {"File path comes from an incoming intent", "high", "MASVS-CODE-4", "CWE-73",
		"Another app chooses which file is opened, written or deleted with this app's rights.", "Accept only names from a fixed list or check the canonical path.", ""},
	"uri-copied-out": {"A file picked through another app is copied without a check", "medium", "MASVS-PLATFORM-1", "CWE-610",
		"The app opens a URI it got from another app and writes the content to a place others can read. A malicious picker returns file:///data/data/{pkg}/… and so has the app copy out its own private files.",
		"Reject file: URIs and URIs of your own authorities, and keep copies in private storage.",
		"Answer the pick request from a test app with file:///data/data/{pkg}/shared_prefs/<name>.xml, then look for the copy on shared storage."},
	"world-readable-file": {"Private data is readable by other apps", "high", "MASVS-STORAGE-2", "CWE-732",
		"A file, preference or database is created with world-readable or world-writable access.", "Use MODE_PRIVATE and share through a FileProvider.", "find /data/data/{pkg} -perm -o+r -type f -exec ls -la {} \\;"},
	"external-storage": {"Data is written to shared storage", "low", "MASVS-STORAGE-2", "CWE-921",
		"Files on shared storage can be read, and on older versions changed, by other apps, and they stay after the app is removed.", "Keep files in the app's private directory.",
		"Use the feature, then: find /sdcard -newer /data/system/packages.xml -type f"},
	"external-storage-secret": {"Sensitive data is written to shared storage", "high", "MASVS-STORAGE-1", "CWE-922", "Values that look like credentials end up in a file other apps can read.",
		"Keep them in the Android Keystore or encrypted private storage.", "Use the feature, then: grep -rn '<the value you typed>' /sdcard"},
	"prefs-secret": {"Sensitive data in plain SharedPreferences", "medium", "MASVS-STORAGE-1", "CWE-312", "Values that look like credentials are saved unencrypted in an XML file.",
		"Store a server-issued token encrypted with a Keystore key; never store the password.", readPrefs},
	"database-secret": {"Sensitive data in a plain database", "medium", "MASVS-STORAGE-1", "CWE-312", "Values that look like credentials are saved in an unencrypted SQLite database.",
		"Encrypt the values with a Keystore key or use SQLCipher with a key that is not in the code.", "Use the feature, then: for d in /data/data/{pkg}/databases/*; do strings $d | grep -i '<the value you typed>' && echo $d; done"},
	"file-secret": {"Sensitive data in a plain file", "medium", "MASVS-STORAGE-1", "CWE-312", "Values that look like credentials are written to a file without encryption.",
		"Encrypt with a Keystore key, or do not store them.", "Use the feature, then: grep -rn '<the value you typed>' /data/data/{pkg}"},
	"log-secret": {"Sensitive data is written to the log", "medium", "MASVS-STORAGE-2", "CWE-532",
		"Values that look like credentials go to logcat, where USB access, support tools and crash reporters read them.", "Remove the log statement.", "logcat -c; use the feature with a marker value; logcat -d | grep '<marker>'"},
	"clipboard-secret": {"Sensitive data is copied to the clipboard", "low", "MASVS-STORAGE-2", "CWE-200", "Clipboard content is visible to the keyboard, to the app in front and, on older versions, to every app.",
		"Do not copy secrets, or mark them with ClipDescription.EXTRA_IS_SENSITIVE and clear them soon.", "Tap copy, then paste into another app's text field."},
	"keyboard-cache": {"Keyboard may learn sensitive input", "low", "MASVS-STORAGE-2", "CWE-524", "These inputs look sensitive but do not turn off suggestions, so the keyboard may store what is typed.",
		"Set inputType to textPassword, numberPassword or textNoSuggestions.", "Type a marker word into the field several times, then see whether the keyboard suggests it elsewhere."},
	"screenshots-allowed": {"Sensitive screens can be captured", "low", "MASVS-PLATFORM-3", "CWE-200",
		"Screens with password or card fields do not set FLAG_SECURE, so screenshots, screen recorders and the recent-apps view show them.", "Set WindowManager.LayoutParams.FLAG_SECURE on these screens.",
		"Open the screen, then: dumpsys window windows | grep -E 'mCurrentFocus|SECURE'; screencap -p /sdcard/x.png gives a readable picture"},
	"writable-code-load": {"Code is loaded from a place others can write", "high", "MASVS-CODE-4", "CWE-94",
		"A library or DEX file is loaded from shared storage, or from a path taken from outside the app. Whoever writes that file runs code as this app.",
		"Load code only from the APK. Check a signature on anything downloaded and keep it read-only in private storage.", ""},
	"private-code-load": {"Code is loaded from a file the app writes itself", "medium", "MASVS-CODE-4", "CWE-494",
		"The app loads code from its writable data directory. Any bug that writes a file there (Dirty Stream, archive traversal) turns into code execution, and so does an unsigned download.",
		"Check a signature before loading and make the file read-only.", "ls -laR /data/data/{pkg} | grep -E '\\.(dex|jar|apk|so)$' ; replace the file with a harmless one that logs a marker and restart the app"},
	"writable-config-load": {"Configuration is read from shared storage", "medium", "MASVS-CODE-4", "CWE-15",
		"The app reads a file from shared storage, where other apps can write on older Android versions or with storage permission, and acts on it.", "Keep configuration in private storage or check its integrity.",
		"Change the file on /sdcard, restart the app and watch its behaviour."},
	"foreign-package-code": {"Loads code from another package", "high", "MASVS-CODE-4", "CWE-829",
		"createPackageContext with code inclusion runs classes of another installed app inside this one. If that package is absent, an attacker can install one with the same name.",
		"Check the other package's signing certificate first, or avoid it.", ""},

	// ---- Crypto ----
	"crypto-ecb": {"Encryption in ECB mode", "medium", "MASVS-CRYPTO-1", "CWE-327", "ECB encrypts equal blocks to equal output, so patterns stay visible. A transformation without a mode, such as \"AES\", means ECB.",
		"Use AES/GCM/NoPadding with a fresh random nonce.", "Hook javax.crypto.Cipher.doFinal with Frida and encrypt two equal blocks: the output repeats."},
	"crypto-weak-cipher": {"Broken encryption algorithm", "medium", "MASVS-CRYPTO-1", "CWE-327", "DES, 3DES, RC2, RC4 and Blowfish no longer protect data.", "Use AES-GCM or ChaCha20-Poly1305.",
		"Hook javax.crypto.Cipher.getInstance with Frida and note what data passes through this cipher."},
	"crypto-static-iv": {"Constant IV", "medium", "MASVS-CRYPTO-1", "CWE-329", "The initialization vector never changes, so equal messages give equal output, and with GCM the key can be recovered.",
		"Generate the IV with SecureRandom for every message.", "Hook the IvParameterSpec constructor with Frida: the same bytes appear every time."},
	"crypto-hardcoded-key": {"Encryption key in the code", "high", "MASVS-CRYPTO-2", "CWE-321", "The key is a constant (or computed from constants), so everyone who has the app has the key.",
		"Generate keys in the Android Keystore, or derive them from a secret the user knows.", "Hook the SecretKeySpec constructor with Frida, compare the key with the constant, then decrypt the app's stored data with it."},
	"crypto-weak-hash": {"Password or secret hashed with a fast, broken hash", "medium", "MASVS-CRYPTO-1", "CWE-328", "MD5 and SHA-1 are fast and broken; hashed secrets can be guessed.",
		"Use Argon2id, scrypt or PBKDF2 for passwords, HMAC-SHA-256 for integrity.", "Hook MessageDigest.digest with Frida and compare the input with what you typed."},
	"crypto-weak-hash-use": {"MD5 or SHA-1 in use", "info", "MASVS-CRYPTO-1", "CWE-328", "Fine for cache keys and checksums, not for anything an attacker must not forge.", "Use SHA-256 where security depends on it.",
		"Hook MessageDigest.getInstance with Frida and see what the digest is used for."},
	"insecure-random": {"Predictable random values used for security", "high", "MASVS-CRYPTO-1", "CWE-338",
		"java.util.Random, Math.random or the clock can be predicted, and here they feed a key, token, code verifier or password.", "Use SecureRandom.",
		"Hook java.util.Random with Frida, note the seed and compute the next value; compare it with the token the app sends."},
	"seeded-secure-random": {"SecureRandom with a fixed seed", "medium", "MASVS-CRYPTO-1", "CWE-335", "Setting a constant or clock-based seed can make the output repeat on older Android versions.", "Use new SecureRandom() without a seed.",
		"Restart the app and compare the generated values."},
	"weak-kdf": {"Weak password-based key derivation", "medium", "MASVS-CRYPTO-1", "CWE-916", "Too few iterations or a constant salt make guessing the password cheap.", "Use at least 600,000 iterations of PBKDF2-HMAC-SHA256 with a random salt, or Argon2id.",
		"Hook the PBEKeySpec constructor with Frida and read the salt and iteration count."},
	"rsa-padding": {"RSA with weak padding", "low", "MASVS-CRYPTO-1", "CWE-780", "RSA without OAEP is open to padding-oracle and related attacks.", "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.", "Hook javax.crypto.Cipher.getInstance with Frida."},

	// ---- Network ----
	"trust-all-certs": {"TLS certificates are not checked", "high", "MASVS-NETWORK-1", "CWE-295", "A TrustManager accepts every certificate, so any network attacker can read and change the traffic.",
		"Remove the custom TrustManager.", "Turn on recording without installing the proxy certificate and without the unpinning script: HTTPS requests still succeed and are readable."},
	"hostname-any": {"TLS host names are not checked", "high", "MASVS-NETWORK-1", "CWE-297", "The HostnameVerifier accepts every name, so a valid certificate for any domain is enough to intercept the traffic.",
		"Use the default verifier.", "Redirect the host to a server that has a valid certificate for another name: the app still connects."},
	"http-url": {"Requests over plain HTTP", "medium", "MASVS-NETWORK-1", "CWE-319", "The code requests http:// addresses.", "Use https:// everywhere.", "Turn on recording, use the feature and look for http:// requests in the traffic log."},
	"old-tls":  {"Old TLS or SSL version requested", "low", "MASVS-NETWORK-1", "CWE-326", "The code asks for SSL or an early TLS version by name.", "Use SSLContext.getInstance(\"TLS\") or \"TLSv1.3\".", "Offer only TLS 1.0 on a test server: the app still connects."},

	// ---- Code ----
	"command-injection":      {"Outside data in a shell command", "high", "MASVS-CODE-4", "CWE-78", "A command line is built from data that comes from outside the code.", "Avoid shell commands; pass fixed arguments as an array.", ""},
	"command-exec":           {"Runs shell commands", "info", "MASVS-CODE-4", "CWE-78", "The code starts other programs. The commands are constant or could not be followed.", "Use platform APIs instead.", "Hook java.lang.Runtime.exec with Frida and note the commands."},
	"unsafe-deserialization": {"Java objects are read from outside data", "medium", "MASVS-CODE-4", "CWE-502", "Deserializing an attacker's object can crash the app or call unexpected code.", "Use JSON or Parcelable with fixed types; check the type before reading.", ""},
	"reflection-injection":   {"Outside data chooses a class to load", "medium", "MASVS-CODE-4", "CWE-470", "A class name for reflection comes from outside the app.", "Map input to a fixed list of classes.", ""},
	"native-hardening": {"Native libraries lack hardening", "low", "MASVS-CODE-4", "CWE-693", "Without these compiler protections a memory bug in the library is easier to exploit.", "Build with -fstack-protector-strong, -D_FORTIFY_SOURCE=2, -Wl,-z,relro,-z,now and a non-executable stack.",
		"readelf -lW and -dW on the library show the missing protection."},
	"native-unsafe-calls": {"Native library uses unbounded string functions", "low", "MASVS-CODE-4", "CWE-120", "The library imports functions that write without a length limit. Input that reaches them overflows memory.",
		"Use the bounded variants.", "Pass a very long string to the feature that calls the native method and watch logcat for a SIGSEGV or 'stack corruption detected'."},
	"hardcoded-check": {"Input is compared with a secret in the code", "high", "MASVS-RESILIENCE-3", "CWE-798", "What the user types is compared with a constant. The constant, and so the secret, is in every copy of the app.",
		"Check secrets on the server.", ""},

	// ---- Authentication ----
	"biometric-unbound": {"Biometric check is not tied to a key", "medium", "MASVS-AUTH-2", "CWE-287",
		"The app only looks at the success callback. On a rooted or hooked device the callback can be called without a finger, and nothing stays locked.",
		"Authenticate a CryptoObject whose Keystore key requires user authentication, and use its result to unlock data.",
		"Hook BiometricPrompt$AuthenticationCallback.onAuthenticationSucceeded with Frida and call it with a null CryptoObject: the app unlocks."},
	"biometric-enrolment": {"Key survives new fingerprints", "low", "MASVS-AUTH-2", "CWE-287", "setInvalidatedByBiometricEnrollment(false) lets a newly added fingerprint use the old key.", "Leave the default (true).",
		"Add a fingerprint in the settings, then unlock the app with it."},
	"app-lock-partial": {"App lock does not cover every way in", "medium", "MASVS-AUTH-3", "CWE-288", "Some screens check the app lock, but these exposed ones do not seem to.", "Enforce the lock in one place for all activities, and at the data it protects.", ""},

	// ---- Secrets ----
	"secret-private-key": {"Private key in the app", "critical", "MASVS-CRYPTO-2", "CWE-321", "Everyone who has the app has this private key.", "Remove it and replace the key everywhere it is used.", "Extract the file and check whether it matches a certificate or SSH server in scope: openssl pkey -in key.pem -pubout"},
	"secret-cloud-key": {"Cloud or service credential in the app", "high", "MASVS-STORAGE-1", "CWE-798", "The value matches the format of a credential that gives access to a service.", "Revoke it and call the service through your backend.",
		"Find the full value at the listed place. Test it only if its service is in scope, with a read-only identity call."},
	"secret-api-key": {"API keys in the app", "info", "MASVS-STORAGE-1", "CWE-798", "Client keys such as these are often meant to be public, but must be restricted to this app and to the needed APIs.",
		"Restrict each key by package name, certificate and API.", "Send one harmless request with the key from outside the app: it should be refused."},
	"secret-hardcoded": {"Hard-coded credentials", "medium", "MASVS-STORAGE-1", "CWE-798", "Constants whose names say password, secret or token are in every copy of the app.", "Move them to the server.", "Find the full value at the listed place and see what it opens."},
	"firebase-config": {"Firebase project referenced", "info", "MASVS-NETWORK-1", "CWE-200", "The app names a Firebase database or storage bucket. That is normal; open access rules are the risk.",
		"Check the security rules.", "With the operator's consent for this host, one GET request: <database URL>/.json?shallow=true should answer \"Permission denied\"."},

	// ---- Signing ----
	"sign-debug": {"Signed with the Android debug certificate", "medium", "MASVS-RESILIENCE-2", "CWE-321", "Development tools make this key on a developer's computer and protect it with a well-known password. Whoever gets a copy of that file can sign an update of this app. Stores refuse such a build.", "Sign releases with a private release key.", "See the Signing section of this report."},
	"sign-weak":  {"Weak signing algorithm", "low", "MASVS-CRYPTO-1", "CWE-328", "The package is signed with MD5 or SHA-1, or with a short RSA key.", "Sign with SHA-256 and at least RSA 2048.", "See the Signing section of this report."},
	"janus": {"Signature check can be bypassed on old Android versions (Janus)", "medium", "MASVS-RESILIENCE-2", "CWE-347",
		"The package has only a v1 signature. On Android 5.0 to 8.0 without the December 2017 update, code can be added without breaking it (CVE-2017-13156).",
		"Sign with scheme v2 or later as well.", "On an Android 5.0 to 7.1 image, prepend a DEX file to the APK, fix the ZIP offsets and install it as an update."},
	"unsigned": {"Package is not signed", "info", "MASVS-RESILIENCE-2", "CWE-347", "No signature was found; Android refuses to install it as it is.", "Sign the release.", "pm install reports INSTALL_PARSE_FAILED_NO_CERTIFICATES"},

	// ---- Cross-platform ----
	"cordova-access": {"Hybrid app lets any site use native features", "medium", "MASVS-PLATFORM-2", "CWE-346", "The hybrid app's configuration allows navigation or requests to any address, so a page outside the app can run with its plugins.",
		"List only your own hosts in allow-navigation and server.allowNavigation.", "Make the app open an outside page (a link in user content) and check that window.cordova or window.Capacitor exists there."},
	"hybrid-dev-server": {"Hybrid app loads its code from a development server", "high", "MASVS-CODE-4", "CWE-489", "The configuration names a server.url, so the app's code comes from the network instead of the package.", "Remove server.url from release builds.",
		"Turn on recording and start the app: it requests its pages from that address."},
	"js-secret": {"Credentials in the JavaScript bundle", "high", "MASVS-STORAGE-1", "CWE-798", "The JavaScript code of the app contains values that look like credentials.", "Move them to the server.", "Find the full value in the listed file and see what it opens."},
}
