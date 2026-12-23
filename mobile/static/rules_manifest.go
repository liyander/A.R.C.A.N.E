package static

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Rules on the manifest of the app and of every split, and on the XML files it names.

func (f *findings) manifest() {
	a, m := f.a, f.a.man
	app := m.app
	if app["debuggable"] == "true" {
		f.app("debuggable", confHigh, `<application android:debuggable="true">`)
	}
	if app["testOnly"] == "true" {
		f.app("test-only", confHigh, `<application android:testOnly="true">`)
	}
	f.backup()
	f.network()
	if m.sharedUser != "" {
		f.app("shared-user-id", confHigh, `<manifest android:sharedUserId="`+m.sharedUser+`">`)
	}
	if m.minSDK > 0 && m.minSDK < 26 {
		f.app("old-min-sdk", confHigh, fmt.Sprintf("minSdkVersion %d (Android %s)", m.minSDK, androidName(m.minSDK)))
	}
	if m.targetSDK > 0 && m.targetSDK < 33 {
		f.app("old-target-sdk", confHigh, fmt.Sprintf("targetSdkVersion %d (Android %s)", m.targetSDK, androidName(m.targetSDK)))
		if m.targetSDK < 28 {
			f.hits[len(f.hits)-1].sev = "medium"
		}
	}
	f.components()
	f.links()
	f.providers()
	_ = a
}

func androidName(sdk int) string {
	n := map[int]string{14: "4.0", 15: "4.0.3", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 20: "4.4W", 21: "5.0", 22: "5.1", 23: "6", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11",
		31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16"}[sdk]
	return nz(n, "?")
}

func (f *findings) backup() {
	m := f.a.man
	if m.app["allowBackup"] == "false" {
		return
	}
	set := `android:allowBackup is not set (the default is true)`
	if m.app["allowBackup"] == "true" {
		set = `<application android:allowBackup="true">`
	}
	h := hit{rule: "backup-allowed", conf: confHigh, text: set}
	for _, k := range []string{"dataExtractionRules", "fullBackupContent"} {
		if doc, name := f.a.b.xml(m.appRaw[k]); doc != nil {
			n := 0
			for _, el := range doc.Elements {
				if el.Name == "exclude" || el.Name == "include" {
					n++
				}
			}
			if n > 0 {
				h.sev, h.conf = "info", confMed
				h.text += fmt.Sprintf("; %s (%s) limits it with %d rules", k, name, n)
				h.note = "Backup rules exist: check that they leave out tokens and databases."
			} else {
				h.text += "; " + k + " (" + name + ") excludes nothing"
			}
		}
	}
	f.add(h)
}

// ---- Network security config ----

func (f *findings) network() {
	a, m := f.a, f.a.man
	doc, name := a.b.xml(m.appRaw["networkSecurityConfig"])
	if doc == nil {
		switch {
		case m.app["usesCleartextTraffic"] == "true":
			f.app("cleartext-traffic", confHigh, `<application android:usesCleartextTraffic="true">`)
		case m.app["usesCleartextTraffic"] == "" && m.targetSDK > 0 && m.targetSDK < 28:
			f.app("cleartext-traffic", confHigh, fmt.Sprintf("targetSdkVersion %d allows plain HTTP by default, and no network security config forbids it", m.targetSDK))
		}
		if m.targetSDK > 0 && m.targetSDK < 24 {
			f.app("nsc-user-ca", confHigh, fmt.Sprintf("targetSdkVersion %d trusts user certificates by default", m.targetSDK))
		}
		return
	}
	domains := func(i int) string {
		var ds []string
		doc.children(i, func(j int) {
			if doc.Elements[j].Name == "domain" {
				d := doc.Text[j]
				if doc.Elements[j].Attrs["includeSubdomains"] == "true" {
					d = "*." + d
				}
				ds = append(ds, d)
			}
		})
		if len(ds) > 8 {
			ds = append(ds[:8:8], fmt.Sprintf("and %d more", len(ds)-8))
		}
		return strings.Join(ds, ", ")
	}
	base := false
	for i, el := range doc.Elements {
		scope := "every host"
		if el.Name == "domain-config" {
			scope = domains(i)
		}
		if el.Name != "base-config" && el.Name != "domain-config" {
			continue
		}
		if el.Name == "base-config" {
			base = true
		}
		switch ct := a.b.attr(el.Attrs["cleartextTrafficPermitted"]); {
		case ct == "true":
			h := hit{rule: "cleartext-traffic", conf: confHigh, text: name + ": <" + el.Name + ` cleartextTrafficPermitted="true"> for ` + scope}
			if el.Name == "domain-config" {
				h.sev = "low"
				if localOnly(scope) {
					h.sev = "info"
				}
			}
			f.add(h)
		case ct == "" && el.Name == "base-config" && m.targetSDK < 28 && m.targetSDK > 0:
			f.app("cleartext-traffic", confHigh, name+": <base-config> does not forbid plain HTTP, which this target SDK level allows by default")
		}
		doc.children(i, func(j int) {
			switch doc.Elements[j].Name {
			case "trust-anchors":
				doc.children(j, func(k int) {
					if doc.Elements[k].Attrs["src"] == "user" {
						h := hit{rule: "nsc-user-ca", conf: confHigh, text: name + ": <" + el.Name + "> trusts user certificates for " + scope}
						if doc.Elements[k].Attrs["overridePins"] == "true" {
							h.note = "User certificates also override the pins."
						}
						f.add(h)
					}
				})
			case "pin-set":
				exp := doc.Elements[j].Attrs["expiration"]
				a.nscPins = append(a.nscPins, scope)
				if t, err := time.Parse("2006-01-02", exp); err == nil && t.Before(time.Now()) {
					f.app("nsc-pin-expired", confHigh, name+": pins for "+scope+" expired on "+exp)
				}
			}
		})
	}
	if !base && m.targetSDK > 0 && m.targetSDK < 28 {
		f.app("cleartext-traffic", confHigh, name+" has no <base-config>, so plain HTTP stays allowed at this target SDK level")
	}
}

func localOnly(scope string) bool {
	for _, d := range strings.Split(scope, ", ") {
		if d = strings.TrimPrefix(d, "*."); !localHost(d) && !strings.HasPrefix(d, "192.168.") && !strings.HasPrefix(d, "10.") && !strings.HasSuffix(d, ".onion") && !strings.HasSuffix(d, ".local") {
			return false
		}
	}
	return true
}

// ---- Components ----

var devWords = map[string]bool{"debug": true, "test": true, "tests": true, "testing": true, "demo": true, "sample": true, "staging": true, "dev": true, "mock": true, "playground": true, "sandbox": true, "backdoor": true}

// devComponents are tools that belong in debug builds only.
var devComponents = []string{"com.facebook.react.devsupport.DevSettingsActivity", "com.chuckerteam.chucker.", "com.readystatesoftware.chuck.", "leakcanary.", "com.squareup.leakcanary.", "com.facebook.flipper.",
	"com.facebook.stetho.", "com.willowtreeapps.hyperion.", "au.com.gridstone.debugdrawer.", "com.pandulapeter.beagle.", "androidx.compose.ui.tooling.PreviewActivity", "androidx.activity.ComponentActivity", "androidx.test."}

func (f *findings) components() {
	a, m := f.a, f.a.man
	where := func(c *component) string {
		s := "<" + c.Type + ` android:name="` + c.Name + `"> `
		switch {
		case c.Why == `android:exported="true"`:
			s += c.Why
		default:
			s += c.Why
		}
		var acts []string
		for i := range c.filters {
			for _, x := range c.filters[i].actions {
				acts = appendNew(acts, strings.TrimPrefix(x, "android.intent.action."))
			}
		}
		if len(acts) > 0 {
			s += ", actions " + strings.Join(acts[:min(len(acts), 5)], ", ")
		}
		if c.split != "" && c.split != a.b.parts[0].name {
			s += ", declared in split " + c.split
		}
		if k := a.p.byName[descriptor(c.class())]; k == nil && len(a.p.classes) > 0 {
			s += " (its class is not in the package)"
		}
		return s + " [" + a.tag(descriptor(c.class())) + "]"
	}
	lib := func(c *component) bool {
		o, _ := a.p.origins.of(descriptor(c.class()))
		return o == originLib
	}
	for _, c := range m.comps {
		if !c.enabled {
			continue
		}
		name := javaShort(c.class())
		dev := false
		for _, w := range words(name) {
			dev = dev || devWords[w]
		}
		for _, p := range devComponents {
			dev = dev || strings.HasPrefix(c.class(), p)
		}
		if dev && !(lib(c) && !c.Exported) {
			h := hit{rule: "leftover-component", conf: confMed, text: where(c), verify: a.command(c, "", "", nil)}
			if !c.Exported {
				h.sev, h.conf = "low", confLow
				h.text = "<" + c.Type + ` android:name="` + c.Name + `"> not exported [` + a.tag(descriptor(c.class())) + "]"
				h.verify = a.command(c, "", "", nil) + "   (works from a root shell although it is not exported)"
			}
			f.add(h)
		}
		if !c.Exported {
			continue
		}
		perm := c.Permission
		if c.Type == "provider" {
			perm = nz(c.readPerm, c.writePerm)
			if c.readPerm == "" || c.writePerm == "" {
				perm = ""
			}
		}
		if perm != "" {
			if ok, why := m.attackerCanHold(perm); ok {
				f.add(hit{rule: "weak-permission", conf: confMed, text: where(c) + ": " + why})
			}
			continue
		}
		if c.launcher() || c.Type == "receiver" && protectedOnly(c) {
			continue
		}
		h := hit{rule: "exported-" + c.Type, conf: confHigh, text: where(c)}
		action := ""
		if len(c.filters) > 0 && len(c.filters[0].actions) > 0 {
			action = c.filters[0].actions[0]
		}
		h.verify = a.command(c, action, "", nil)
		if lib(c) || c.Type == "service" && systemBound(c) {
			h.conf, h.sev = confLow, "info"
		} else if c.Type == "activity" && len(c.filters) > 0 && c.filters[0].browsable() {
			h.sev = "info" // meant to be reached; the links are judged on their own
		} else if c.Type == "provider" {
			data := ""
			if len(c.authorities) > 0 {
				data = a.providerPath(c.authorities[0])
			}
			h.verify = a.command(c, "", data, nil)
			if c.readPerm != "" || c.writePerm != "" {
				h.sev = "medium"
				h.text += "; read permission " + nz(c.readPerm, "none") + ", write permission " + nz(c.writePerm, "none")
			}
			if len(a.p.classes) > 0 && a.providerInert(c) {
				h.sev, h.conf = "low", confMed
				h.note = "Its query and file methods return nothing."
			}
		}
		f.add(h)
	}

	// Task hijacking
	if m.minSDK < 30 {
		for _, c := range m.comps {
			if c.Type != "activity" || !c.enabled || c.alias {
				continue
			}
			if c.affinitySet && c.affinity == "" {
				continue
			}
			if c.launchMode == 2 && (c.Exported || c.launcher()) || c.reparent {
				why := `android:launchMode="singleTask"`
				if c.reparent {
					why = `android:allowTaskReparenting="true"`
				}
				h := hit{rule: "task-hijacking", conf: confMed, text: "<activity android:name=\"" + c.Name + "\"> " + why + ", task affinity " + nz(c.affinity, "default ("+m.pkg+")") + " [" + a.tag(descriptor(c.class())) + "]"}
				if m.minSDK >= 28 {
					h.sev = "low"
				}
				f.add(h)
			}
		}
	}
}

// protectedOnly reports whether every action of a receiver can only be sent by the system.
func protectedOnly(c *component) bool {
	n := 0
	for i := range c.filters {
		for _, x := range c.filters[i].actions {
			n++
			if !systemAction[x] {
				return false
			}
		}
	}
	return n > 0
}

var systemAction = map[string]bool{"android.intent.action.BOOT_COMPLETED": true, "android.intent.action.LOCKED_BOOT_COMPLETED": true, "android.intent.action.MY_PACKAGE_REPLACED": true,
	"android.intent.action.PACKAGE_REPLACED": true, "android.intent.action.PACKAGE_ADDED": true, "android.intent.action.PACKAGE_REMOVED": true, "android.intent.action.TIMEZONE_CHANGED": true,
	"android.intent.action.TIME_SET": true, "android.intent.action.DATE_CHANGED": true, "android.intent.action.LOCALE_CHANGED": true, "android.intent.action.USER_PRESENT": true, "android.net.conn.CONNECTIVITY_CHANGE": true,
	"android.intent.action.ACTION_POWER_CONNECTED": true, "android.intent.action.ACTION_POWER_DISCONNECTED": true, "android.intent.action.BATTERY_LOW": true, "android.intent.action.BATTERY_OKAY": true,
	"android.intent.action.DEVICE_STORAGE_LOW": true, "android.intent.action.DEVICE_STORAGE_OK": true, "android.appwidget.action.APPWIDGET_UPDATE": false, "android.intent.action.DOWNLOAD_COMPLETE": true,
	"android.app.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED": true, "android.intent.action.PHONE_STATE": true, "android.provider.Telephony.SMS_RECEIVED": true, "android.bluetooth.adapter.action.STATE_CHANGED": true,
	"android.media.AUDIO_BECOMING_NOISY": true, "android.net.wifi.STATE_CHANGE": true, "android.app.action.NEXT_ALARM_CLOCK_CHANGED": true}

// systemBound reports whether a service exists for the system to bind, such as an account authenticator.
func systemBound(c *component) bool {
	for i := range c.filters {
		for _, x := range c.filters[i].actions {
			switch {
			case strings.HasPrefix(x, "android.accounts."), strings.HasPrefix(x, "android.content.SyncAdapter"), strings.HasPrefix(x, "android.service."), strings.HasPrefix(x, "android.media.browse."), strings.HasPrefix(x, "android.telecom."),
				strings.HasPrefix(x, "androidx.media3.session."):
				return true
			}
		}
	}
	return false
}

// providerInert reports whether an exported provider only has empty methods.
func (a *analysis) providerInert(c *component) bool {
	k := a.p.byName[descriptor(c.class())]
	if k == nil {
		return false
	}
	busy := false
	for _, m := range k.meths {
		switch m.name {
		case "query", "openFile", "openAssetFile", "call", "insert", "update", "delete", "openTypedAssetFile":
			busy = busy || m.e1 > m.e0
		}
	}
	return !busy && k.super == cProvider
}

// ---- Links ----

var loginWords = regexp.MustCompile(`(?i)(oauth|openid|sso|login|log-in|signin|sign-in|callback|redirect|auth(?:enticat|orize|$|[/_.:-])|reset.?pass|magic.?link|verify|token)`)

func (f *findings) links() {
	a := f.a
	for _, c := range a.man.comps {
		if !c.enabled || !c.Exported || c.Type != "activity" {
			continue
		}
		for i := range c.filters {
			fl := &c.filters[i]
			if !fl.browsable() || len(fl.schemes) == 0 {
				continue
			}
			link := fl.link("")
			var custom []string
			for _, s := range fl.schemes {
				if s != "http" && s != "https" && !platformScheme[s] {
					custom = append(custom, s)
				}
			}
			tag := " [" + a.tag(descriptor(c.class())) + "]"
			open := "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d " + sh(link) + "   opens " + c.Name + "; pm query-activities -a android.intent.action.VIEW -d " + sh(link) + "   lists every app that claims it"
			unverified := fl.web() && !fl.autoVerify
			if len(custom) > 0 {
				h := hit{rule: "custom-scheme", conf: confHigh, text: c.Name + ": " + strings.Join(custom, "://, ") + ":// " + strings.Join(fl.hosts, ", ") + tag, verify: open}
				if o, _ := a.p.origins.of(descriptor(c.class())); o == originLib {
					h.sev, h.conf = "info", confMed
				}
				f.add(h)
			}
			if unverified && len(fl.hosts) > 0 && fl.hosts[0] != "*" {
				f.add(hit{rule: "app-links-unverified", conf: confHigh, text: c.Name + ": " + strings.Join(fl.hosts[:min(len(fl.hosts), 8)], ", ") + tag})
			}
			if len(custom) > 0 || unverified {
				hay := strings.Join(fl.hosts, " ") + " " + strings.Join(fl.paths, " ") + " " + strings.Join(custom, " ") + " " + javaShort(c.class())
				if w := loginWords.FindString(hay); w != "" {
					h := hit{rule: "login-link-unverified", conf: confMed, text: c.Name + ": " + link + " (" + strings.Trim(w, "/_.:-") + ")" + tag, verify: open}
					if o, _ := a.p.origins.of(descriptor(c.class())); o == originLib {
						h.conf, h.sev = confLow, "low"
						h.note = "The handler belongs to an SDK; what counts is which app receives the link."
					}
					f.add(h)
				}
			}
		}
	}
}

var platformScheme = map[string]bool{"file": true, "content": true, "mailto": true, "tel": true, "sms": true, "smsto": true, "geo": true, "market": true, "about": true, "javascript": true, "data": true, "mms": true, "mmsto": true,
	"sip": true, "xmpp": true, "magnet": true, "rtsp": true, "webcal": true, "ftp": true, "bitcoin": true, "app": false, "package": true, "feed": true, "matrix": true, "gemini": true}

// ---- Providers ----

func (f *findings) providers() {
	a := f.a
	for _, c := range a.man.comps {
		if c.Type != "provider" || !c.enabled {
			continue
		}
		auth := a.man.pkg + ".provider"
		if len(c.authorities) > 0 {
			auth = c.authorities[0]
		}
		paths := false
		for _, md := range c.meta {
			if !strings.HasSuffix(md.name, "FILE_PROVIDER_PATHS") {
				continue
			}
			doc, name := a.b.xml(md.resource)
			if doc == nil {
				continue
			}
			paths = true
			f.fileProvider(c, auth, name, doc)
		}
		if c.grantURI && !paths && !c.Exported {
			o, _ := a.p.origins.of(descriptor(c.class()))
			if o != originLib {
				f.app("grant-uri-broad", confMed, `<provider android:name="`+c.Name+`" android:authorities="`+auth+`" android:grantUriPermissions="true"> [`+a.tag(descriptor(c.class()))+"]")
			}
		}
	}
}

func (f *findings) fileProvider(c *component, auth, file string, doc *xmlDoc) {
	pkg := f.a.man.pkg
	tag := " [" + f.a.tag(descriptor(c.class())) + "]"
	for _, el := range doc.Elements {
		p := f.a.b.attr(el.Attrs["path"])
		alias := el.Attrs["name"]
		text := fmt.Sprintf(`%s: <%s name="%s" path="%s"/> in provider %s`, file, el.Name, alias, p, auth) + tag
		whole := strings.Trim(p, "./") == ""
		uri := func(rel string) string {
			return "content://" + auth + "/" + strings.Trim(alias, "/") + "/" + rel
		}
		if c.Exported {
			text += ", and the provider is exported"
		}
		switch el.Name {
		case "root-path":
			h := hit{rule: "fileprovider-root", conf: confHigh, text: text}
			if whole || strings.HasPrefix("data/data/", strings.TrimPrefix(p, "/")) {
				h.verify = f.copyOut(uri("data/data/" + pkg + "/shared_prefs/<name>.xml"))
			} else {
				h.sev, h.conf = "medium", confMed
				h.verify = f.copyOut(uri("<file below " + p + ">"))
			}
			f.add(h)
		case "files-path", "cache-path":
			if whole {
				h := hit{rule: "fileprovider-broad", conf: confMed, text: text, verify: f.copyOut(uri("<file>")) + " ls -laR /data/data/" + pkg + "/files /data/data/" + pkg + "/cache shows what is there."}
				if el.Name == "files-path" {
					h.sev = "medium"
					h.note = "path=\".\" on files-path covers every file in the app's private files directory."
				}
				f.add(h)
			}
		case "external-path", "external-files-path", "external-cache-path", "external-media-path":
			if whole && el.Name == "external-path" {
				f.add(hit{rule: "fileprovider-broad", conf: confMed, sev: "info", text: text, verify: f.copyOut(uri("<file on shared storage>"))})
			}
		}
	}
}

// copyOut says how a provider's files could leave the app: directly through a
// component that hands URIs or files on, or by an intent redirection.
func (f *findings) copyOut(uri string) string {
	var via []string
	for _, c := range f.a.man.comps {
		if !c.Exported || !c.enabled || c.Type != "activity" {
			continue
		}
		for i := range c.filters {
			fl := &c.filters[i]
			if fl.has(fl.actions, "android.intent.action.SEND") || fl.has(fl.actions, "android.intent.action.SEND_MULTIPLE") || fl.has(fl.schemes, "content") || len(fl.types) > 0 && fl.has(fl.actions, "android.intent.action.VIEW") {
				via = appendNew(via, c.Name)
			}
		}
	}
	sort.Strings(via)
	s := "content read --uri '" + uri + "' as root shows that the provider serves it."
	if len(via) > 0 {
		s += " These exported handlers accept such a URI: hand it to them (am start -n " + f.a.man.pkg + "/" + via[0] + " -a android.intent.action.SEND -t '*/*' --eu android.intent.extra.STREAM '" + uri + "' ) and look for a copy in shared storage or an upload: " + strings.Join(via[:min(len(via), 6)], ", ") + "."
	} else {
		s += " Then look for an intent redirection or a result echo in this report that hands it to another app."
	}
	return s
}
