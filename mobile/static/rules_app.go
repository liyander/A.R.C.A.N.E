package static

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// Rules that combine facts from several methods, and the ones on resources,
// strings and files.

// code runs the per-method rules on all analyzed methods, in parallel, and
// returns the hits in method order.
func (f *findings) code(ctx context.Context) (*codeInfo, error) {
	a := f.a
	const chunk = 64
	n := (len(a.own) + chunk - 1) / chunk
	hits := make([][]hit, n)
	info := newCodeInfo()
	infos := make([]*codeInfo, n)
	err := parallel(ctx, n, func(k int) {
		fl := a.flows.Get().(*flow)
		out := &findings{a: a}
		ci := newCodeInfo()
		for _, m := range a.own[k*chunk : min((k+1)*chunk, len(a.own))] {
			if !a.guard(fl, m) {
				continue
			}
			rc := &ruleCtx{flow: fl, out: out, info: ci}
			a.guardRules(rc)
		}
		hits[k], infos[k] = out.hits, ci
		a.flows.Put(fl)
	})
	if err != nil {
		return nil, err
	}
	for k := range hits {
		for _, h := range hits[k] {
			if a.keepHit(&h) {
				f.hits = append(f.hits, h)
			}
		}
		info.merge(infos[k])
	}
	return info, nil
}

func (a *analysis) guardRules(rc *ruleCtx) {
	defer func() {
		if r := recover(); r != nil {
			a.panics.Add(1)
			if debugPanics {
				panic(r)
			}
		}
	}()
	rc.finish()
}

// keepHit drops hits inside library components unless the rule is about what
// such a component does for other apps: the code itself is not the app's.
func (a *analysis) keepHit(h *hit) bool {
	if h.m == nil || h.m.cls.origin != originLib {
		return true
	}
	switch h.rule {
	case "intent-redirect", "intent-target-injection", "result-intent-echo", "provider-sql-injection", "provider-path-traversal", "webview-url-from-intent", "path-from-intent", "dirty-stream", "grant-uri-untrusted", "command-injection":
		return a.reached.component(h.m) != nil
	}
	return false
}

func (f *findings) crossMethod(info *codeInfo) {
	f.bridges(info)
	for cls, h := range info.uriOpen {
		if info.extWrite[cls] {
			if h.m.cls.origin == originOther {
				h.sev = "low"
			}
			f.add(h)
		}
	}
	f.appLock(info)
	f.inputs(info)
}

// ---- WebView bridges ----

func (f *findings) bridges(info *codeInfo) {
	a := f.a
	pages := map[string][]page{}
	for _, p := range info.pages {
		k := outerClass(p.m.cls.name)
		pages[k] = append(pages[k], p)
	}
	for _, b := range info.bridges {
		var methods []string
		if c := a.p.byName[b.obj]; c != nil {
			for depth := 0; c != nil && depth < 6; depth++ {
				for _, m := range c.meths {
					if a.jsMethods[m.id] || a.minSDK < 17 && m.flags&accPublic != 0 && m.name[0] != '<' {
						methods = appendNew(methods, m.name)
					}
				}
				c = a.p.byName[c.super]
			}
		}
		sort.Strings(methods)
		text := "addJavascriptInterface(" + nz(javaName(b.obj), "?") + ", " + quote(nz(b.name, "?")) + ")"
		if len(methods) > 0 {
			text += " exposes " + strings.Join(methods[:min(len(methods), 12)], ", ")
		}
		var urls []string
		open, http, unknown := false, false, false
		for _, p := range pages[outerClass(b.m.cls.name)] {
			open = open || p.open
			http = http || strings.HasPrefix(p.url, "http://")
			switch {
			case strings.HasPrefix(p.url, "javascript:"):
			case p.url != "" && p.url != "{}":
				urls = appendNew(urls, clip(p.url, 80))
			default:
				unknown = true
			}
		}
		if len(urls) > 0 {
			text += "; pages loaded in this class: " + strings.Join(urls[:min(len(urls), 5)], ", ")
		}
		h := hit{rule: "webview-js-interface", conf: confMed, m: b.m, text: text}
		switch {
		case open:
			h.sev, h.conf = "high", confHigh
			h.text += "; the page address can come from another app, so any origin reaches the bridge"
		case http:
			h.sev, h.conf = "high", confHigh
			h.text += "; a page is loaded over plain HTTP, so a network attacker reaches the bridge"
		case unknown:
			h.text += "; where the other pages come from could not be followed"
		case len(urls) > 0 && allLocal(urls):
			h.sev = "low"
			h.text += "; only bundled pages were seen"
		}
		if a.minSDK < 17 {
			h.note = "Before Android 4.2 every public method is reachable, which gives a page full code execution."
		}
		call := "…"
		if len(methods) > 0 {
			call = methods[0] + "()"
		}
		h.verify = "Hook android.webkit.WebView.addJavascriptInterface with Frida to see the live object, load a page of your own in that WebView (link, redirect or recording proxy) and call window." + nz(b.name, "<name>") + "." + call + " from it, also from an iframe."
		f.add(h)
	}
}

func allLocal(urls []string) bool {
	for _, u := range urls {
		if !strings.HasPrefix(u, "file:///android_asset/") && !strings.HasPrefix(u, "https://appassets.androidplatform.net") && !strings.HasPrefix(u, "about:") {
			return false
		}
	}
	return true
}

// ---- App lock ----

var lockName = regexp.MustCompile(`(?i)(app.?lock|pass.?code|pin.?(lock|check|code)|lock.?(screen|manager|activity)|biometric|unlock.?(activity|screen))`)

// appLock compares the exposed screens: when some of them run the lock check
// and others never get to it, the others are worth a look.
func (f *findings) appLock(info *codeInfo) {
	a := f.a
	if len(info.lockUse) == 0 {
		return
	}
	isLock := func(m *method) bool {
		return info.lockUse[m.id] || m.cls.origin != originLib && lockName.MatchString(javaShort(m.cls.name))
	}
	covered := func(c *component) bool {
		r := a.p.reachable([]*component{c})
		for i, from := range r.from {
			if from >= 0 && isLock(a.p.methods[i]) {
				return true
			}
		}
		return false
	}
	// A check for the whole process covers every screen.
	for i := range a.p.refs {
		if r := &a.p.refs[i]; r.sink == apiLifecycleCallbacks {
			global := false
			a.p.callersOf(r.id, func(e *edge) bool {
				global = a.p.methods[e.caller].cls.origin != originLib
				return !global
			})
			if global {
				return
			}
		}
	}
	var with, without []*component
	for _, c := range a.man.comps {
		k := a.p.byName[descriptor(c.class())]
		if c.Type != "activity" || !c.enabled || k == nil || k.origin == originLib || !c.Exported && !c.launcher() || len(with)+len(without) > 60 {
			continue
		}
		if covered(c) {
			with = append(with, c)
		} else {
			without = append(without, c)
		}
	}
	if len(with) == 0 {
		return
	}
	for _, c := range without {
		if lockName.MatchString(c.Name) {
			continue
		}
		f.add(hit{rule: "app-lock-partial", conf: confMed, cls: descriptor(c.class()), text: "exported activity never reaches the lock check that " + javaShort(descriptor(with[0].class())) + " runs",
			verify: "Turn the app lock on, close the app, then: " + a.command(c, "", "", nil) + "   (the screen must ask for the lock first; try the share sheet and links too)"})
	}
}

// ---- Inputs ----

func (f *findings) inputs(info *codeInfo) {
	a := f.a
	lib := func(l string) bool {
		l = strings.TrimPrefix(l, "layout/")
		for _, p := range []string{"abc_", "mtrl_", "design_", "com_facebook", "browser_actions", "notification_", "m3_", "test_", "material_", "preference_"} {
			if strings.HasPrefix(l, p) {
				return true
			}
		}
		return false
	}
	pwdLayout := map[string]string{}
	for _, in := range a.inputs {
		if lib(in.layout) {
			continue
		}
		secret := secretInput(strings.TrimPrefix(in.id, "id/")) || secretSentence.MatchString(in.hint)
		if in.password || secret {
			pwdLayout[in.layout] = in.id
		}
		if in.password || !secret {
			continue
		}
		class, noSuggest := in.inputType&0xf, in.inputType&0x80000 != 0
		if in.typed && (class != 1 || noSuggest) {
			continue // numbers, dates and phone numbers are not learnt
		}
		f.app("keyboard-cache", confMed, "res/"+in.layout+": "+nz(in.id, "an input without an id")+hintText(in.hint))
	}
	if len(pwdLayout) == 0 || len(info.secure) > 0 {
		return // some screens are protected: which ones is for the tester to see
	}
	var ls []string
	for l, id := range pwdLayout {
		ls = append(ls, "res/"+l+" ("+nz(id, "password input")+")")
	}
	sort.Strings(ls)
	for _, l := range ls {
		f.app("screenshots-allowed", confMed, l+"; FLAG_SECURE is not used anywhere in the app's code")
	}
}

func hintText(h string) string {
	if h == "" {
		return ""
	}
	return ", hint " + quote(clip(h, 60))
}

// ---- Strings: hosts, endpoints, secrets ----

// text is a string constant with a place to look for it.
type text struct {
	s, where string
	lib      bool
}

// secretKind adds formats to the shared secret finder.
type secretKind struct {
	name, rule string
	re         *regexp.Regexp
}

var secretKinds = []secretKind{
	{"AWS access key", "secret-cloud-key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Google OAuth client secret", "secret-cloud-key", regexp.MustCompile(`\bGOCSPX-[0-9A-Za-z_-]{28}\b`)},
	{"Google service account key", "secret-cloud-key", regexp.MustCompile(`"type"\s*:\s*"service_account"`)},
	{"FCM server key", "secret-cloud-key", regexp.MustCompile(`\bAAAA[A-Za-z0-9_-]{7}:APA91[A-Za-z0-9_-]{100,}`)},
	{"Azure storage key", "secret-cloud-key", regexp.MustCompile(`AccountKey=[A-Za-z0-9+/=]{60,}`)},
	{"Stripe secret key", "secret-cloud-key", regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}`)},
	{"Slack token", "secret-cloud-key", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}`)},
	{"Slack webhook", "secret-cloud-key", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Za-z0-9_/]{20,}`)},
	{"GitHub token", "secret-cloud-key", regexp.MustCompile(`\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})`)},
	{"GitLab token", "secret-cloud-key", regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20}\b`)},
	{"SendGrid key", "secret-cloud-key", regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b`)},
	{"Mailgun key", "secret-cloud-key", regexp.MustCompile(`\bkey-[0-9a-f]{32}\b`)},
	{"Twilio key", "secret-cloud-key", regexp.MustCompile(`\bSK[0-9a-f]{32}\b`)},
	{"OpenAI or Anthropic key", "secret-cloud-key", regexp.MustCompile(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b`)},
	{"Telegram bot token", "secret-cloud-key", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b`)},
	{"Mapbox secret token", "secret-cloud-key", regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)},
	{"Facebook access token", "secret-cloud-key", regexp.MustCompile(`\bEAACEdEose0cBA[0-9A-Za-z]+`)},
	{"URL with a password", "secret-cloud-key", regexp.MustCompile(`\b[a-z][a-z0-9+.-]{1,12}://[^\s/:@"'{}<>$]{1,64}:[^\s/@"'{}<>$]{3,64}@[A-Za-z0-9.-]+\.[a-z]{2,}`)},
	{"private key", "secret-private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\\nr]*[A-Za-z0-9+/=]{16,}`)},
	{"JSON Web Token", "secret-hardcoded", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}`)},
	{"Google API key", "secret-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"Google OAuth client ID", "secret-api-key", regexp.MustCompile(`\b\d{6,}-[0-9a-z]{32}\.apps\.googleusercontent\.com\b`)},
	{"Mapbox public token", "secret-api-key", regexp.MustCompile(`\bpk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)},
	{"Stripe publishable key", "secret-api-key", regexp.MustCompile(`\bpk_live_[0-9A-Za-z]{20,}`)},
	{"Algolia or Sentry address with key", "secret-api-key", regexp.MustCompile(`https://[0-9a-f]{32}@[a-z0-9.-]+/\d+`)},
	{"Firebase database", "firebase-config", regexp.MustCompile(`https://[a-z0-9-]+(?:\.[a-z0-9-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)\b`)},
	{"Firebase storage bucket", "firebase-config", regexp.MustCompile(`\b[a-z0-9-]+\.(?:appspot\.com|firebasestorage\.app)\b`)},
}

// quick is a cheap test that a string can match any of secretKinds at all.
var quick = regexp.MustCompile(`AKIA|ASIA|GOCSPX|service_account|APA91|AccountKey=|[sr]k_|pk_live|xox[abprs]-|hooks\.slack|gh[pousr]_|github_pat|glpat-|SG\.|key-|SK[0-9a-f]|sk-|:AA|[sp]k\.eyJ|EAACE|://[^\s/]*@|PRIVATE KEY|eyJ|AIza|googleusercontent|firebase|appspot`)

type secretFind struct{ kind, rule, value string }

func findSecrets(s string) []secretFind {
	if len(s) < 12 || !quick.MatchString(s) {
		return nil
	}
	var out []secretFind
	seen := map[string]bool{}
	for _, k := range secretKinds {
		for _, v := range k.re.FindAllString(s, 20) {
			if !seen[v] && !placeholder(v) {
				seen[v] = true
				out = append(out, secretFind{k.name, k.rule, v})
			}
		}
	}
	for _, m := range reverse.FindSecrets(s, 20) { // the finder of the Reverse engineering page
		if m.Kind == "Credential assignment" && !seen[m.Value] && len(m.Value) < 200 {
			_, v, _ := strings.Cut(strings.NewReplacer(":", "=").Replace(m.Value), "=")
			if v = strings.Trim(v, " \"'"); plausibleSecret(v) {
				seen[m.Value] = true
				out = append(out, secretFind{"credential in text", "secret-hardcoded", m.Value})
			}
		}
	}
	return out
}

func placeholder(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{"example", "xxxx", "your_", "your-", "placeholder", "user:pass", "username:password", "123456789012345678", "aaaaaaaaaaaa"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// plausibleSecret rejects names, sentences and other text that cannot be a
// credential, for constants whose name says they are one.
func plausibleSecret(s string) bool {
	if len(s) < 6 || len(s) > 512 || strings.ContainsAny(s, " \n\t{}<>") || placeholder(s) || strings.Contains(s, "://") {
		return false
	}
	l := strings.ToLower(s)
	for _, p := range []string{"com.", "org.", "android", "kotlin", "java", "@", "res/", "sha", "hmac", "aes/", "rsa/", "bearer"} {
		if strings.HasPrefix(l, p) {
			return false
		}
	}
	if secretName(s) && !strings.ContainsAny(s, "0123456789!#$%&*") {
		return false // the name of a field or key, not a value
	}
	digits, upper, lower, other := 0, 0, 0, 0
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		default:
			other++
		}
	}
	if digits == 0 && (upper == 0 || lower == 0) && other <= strings.Count(s, "_")+strings.Count(s, "-")+strings.Count(s, ".") {
		return false // one word, or words joined by _ - .
	}
	if digits == 0 && other == 0 && upper == 1 && s[0] >= 'A' && s[0] <= 'Z' {
		return false // a word as shown on the screen
	}
	if digits == 0 && other == 0 && len(words(s)) >= 2 && len(s) < 24 {
		return false // camelCase
	}
	return true
}

var (
	devHost  = regexp.MustCompile(`(?i)^(?:[a-z0-9-]+\.)*(?:[a-z0-9]+-)?(?:staging|stage|stg|dev|devel|develop|test|testing|uat|qa|qas|sit|preprod|pre-prod|sandbox|internal|intranet|beta|alpha|local)(?:[0-9]*|-[a-z0-9]+)\.(?:[a-z0-9-]+\.)*[a-z]{2,}(?::\d+)?$`)
	privIP   = regexp.MustCompile(`^(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)(?::\d+)?$`)
	docHosts = regexp.MustCompile(`(?i)(^|\.)(?:apache\.org|w3\.org|schemas\.android\.com|developer\.android\.com|kotlinlang\.org|github\.com|github\.io|stackoverflow\.com|googlesource\.com|goo\.gl|g\.co|issuetracker\.google\.com|youtrack\.jetbrains\.com|jetbrains\.com|xml\.org|xmlpull\.org|slf4j\.org|bouncycastle\.org|ietf\.org|json\.org|json-schema\.org|mozilla\.org|wikipedia\.org|example\.(?:com|org|net)|crashlytics\.com|app-measurement\.com|googlesyndication\.com|doubleclick\.net|googleadservices\.com|google-analytics\.com|fonts\.googleapis\.com|play\.google\.com|dagger\.dev|reactnative\.dev|fb\.me|medium\.com|oracle\.com|sun\.com|adobe\.com|openssl\.org|ns\.useplus\.org|cipa\.jp|npes\.org|aiim\.org|iptc\.org|purl\.org|opensource\.org|creativecommons\.org|gnu\.org)$`)
)

// isLibString reports whether a string constant is only used by library code.
// Library strings would fill the host list with documentation links.
func (a *analysis) stringOwners(ctx context.Context) []text {
	type slot struct {
		mu   sync.Mutex
		seen map[string]text
	}
	all := slot{seen: map[string]text{}}
	const chunk = 512
	n := (len(a.p.methods) + chunk - 1) / chunk
	_ = parallel(ctx, n, func(k int) {
		var buf []insn
		local := map[string]text{}
		for _, m := range a.p.methods[k*chunk : min((k+1)*chunk, len(a.p.methods))] {
			d := m.cls.dex
			ci, ok := d.codeItem(m.code)
			if !ok {
				continue
			}
			buf = d.decode(ci, buf[:0])
			for i := range buf {
				if op := buf[i].op; op != opConstString && op != opConstStringJ {
					continue
				}
				s := d.str(buf[i].idx)
				if len(s) < 4 {
					continue
				}
				lib := m.cls.origin == originLib
				if t, ok := local[s]; !ok || t.lib && !lib {
					local[s] = text{s, m.String(), lib}
				}
			}
		}
		all.mu.Lock()
		for s, t := range local {
			if o, ok := all.seen[s]; !ok || o.lib && !t.lib || o.lib == t.lib && t.where < o.where {
				all.seen[s] = t
			}
		}
		all.mu.Unlock()
	})
	for _, c := range a.p.classes {
		for i := range c.fields {
			if v := c.fields[i].init; v != nil && v.kind == 'S' && len(v.s) >= 4 {
				lib := c.origin == originLib
				if o, ok := all.seen[v.s]; !ok || o.lib && !lib {
					all.seen[v.s] = text{v.s, javaName(c.name) + "." + c.fields[i].name, lib}
				}
			}
		}
	}
	out := make([]text, 0, len(all.seen))
	for _, t := range all.seen {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

// strings examines the constants of the code and the resources.
func (f *findings) strings(texts []text) (hosts, endpoints []string) {
	a := f.a
	// Resources: string values with their names.
	for _, p := range a.b.parts {
		if p.res == nil {
			continue
		}
		p.res.all("string", func(id uint32, name string, v resValue) bool {
			if v.typ != typeString {
				return true
			}
			s := p.res.pool.get(v.data)
			key := strings.TrimPrefix(name, "string/")
			lib := libraryString(key)
			texts = append(texts, text{s, p.label("resources.arsc") + " " + name, lib})
			if !lib && secretName(key) && plausibleSecret(s) && !quick.MatchString(s) {
				f.app("secret-hardcoded", confMed, p.label("resources.arsc")+" "+name+" = "+quote(mask(s)))
			}
			return true
		})
	}
	for _, md := range a.man.meta {
		texts = append(texts, text{md.value, "AndroidManifest.xml meta-data " + md.name, false})
		if secretName(md.name) && plausibleSecret(md.value) && !quick.MatchString(md.value) {
			f.app("secret-api-key", confMed, "AndroidManifest.xml meta-data "+md.name+" = "+quote(mask(md.value)))
		}
	}
	var own []reverse.String
	seen := map[string]bool{}
	for _, t := range texts {
		for _, s := range findSecrets(t.s) {
			if seen[s.value] {
				continue
			}
			seen[s.value] = true
			v := mask(s.value)
			if s.rule == "firebase-config" {
				v = s.value
			}
			conf := confHigh
			if t.lib {
				conf = confLow
				if s.rule == "secret-hardcoded" || s.rule == "secret-private-key" {
					continue // test vectors and format markers of libraries
				}
			}
			f.app(s.rule, conf, s.kind+" "+v+" in "+t.where)
		}
		if !t.lib {
			own = append(own, reverse.String{Value: t.s})
		}
	}
	// Constants whose field name says what they are.
	for _, c := range a.p.classes {
		if c.origin == originLib {
			continue
		}
		for i := range c.fields {
			fd := &c.fields[i]
			if fd.init == nil || fd.init.kind != 'S' || !secretName(fd.name) || !plausibleSecret(fd.init.s) || seen[fd.init.s] {
				continue
			}
			seen[fd.init.s] = true
			f.add(hit{rule: "secret-hardcoded", conf: confHigh, cls: c.name, text: "field " + fd.name + " = " + quote(mask(fd.init.s))})
		}
	}
	return f.surface(own)
}

func (f *findings) surface(own []reverse.String) (hosts, endpoints []string) {
	s := reverse.ExtractSurface(&reverse.Report{APK: f.a.apkInfo()}, own, 4000)
	keep := map[string]bool{}
	for _, h := range s.Hosts {
		if strings.HasSuffix(h, ".") || docHosts.MatchString(h) || !strings.Contains(h, ".") || strings.Contains(h, "..") {
			continue
		}
		keep[h] = true
	}
	// Bare host names count as well: base URLs are often put together from parts.
	for _, t := range own {
		if v := strings.ToLower(t.Value); len(v) < 100 && (devHost.MatchString(v) || privIP.MatchString(v)) && !docHosts.MatchString(v) && !strings.HasPrefix(v, "com.") && !strings.HasPrefix(v, "org.") && knownTLD(v) {
			keep[strings.SplitN(v, ":", 2)[0]] = true
		}
	}
	for h := range keep {
		hosts = append(hosts, h)
		if (devHost.MatchString(h) || privIP.MatchString(h)) && !strings.HasSuffix(h, ".local") {
			f.app("test-endpoints", confMed, h)
		}
	}
	sort.Strings(hosts)
	for _, u := range s.URLs {
		_, rest, _ := strings.Cut(u, "://")
		h := strings.ToLower(rest)
		if i := strings.IndexAny(h, "/:?"); i >= 0 {
			h = h[:i]
		}
		if keep[h] {
			endpoints = append(endpoints, u)
		}
	}
	endpoints = append(endpoints, s.APIPaths...)
	if len(hosts) > 500 {
		hosts = hosts[:500]
	}
	if len(endpoints) > 1000 {
		endpoints = endpoints[:1000]
	}
	return hosts, endpoints
}

func knownTLD(h string) bool {
	h, _, _ = strings.Cut(h, ":")
	if privIP.MatchString(h) {
		return true
	}
	switch h[strings.LastIndexByte(h, '.')+1:] {
	case "com", "net", "org", "io", "co", "app", "dev", "cloud", "in", "uk", "de", "fr", "eu", "us", "me", "ai", "xyz", "tech", "info", "biz", "local", "internal", "lan", "corp", "jp", "kr", "cn", "ru", "br", "au", "ca", "it", "es", "nl", "ch", "se", "no", "pl", "id", "sg", "my", "ph", "vn", "th", "tr", "za", "ng", "ae", "sa", "il", "mx", "ar", "cl":
		return true
	}
	return false
}

// apkInfo gives the shared surface finder the manifest in its own shape.
func (a *analysis) apkInfo() *reverse.APKInfo {
	i := &reverse.APKInfo{Package: a.man.pkg}
	for _, c := range a.man.comps {
		i.Components = append(i.Components, c.Component)
	}
	return i
}

// libraryString recognises string resources that libraries bring along.
func libraryString(key string) bool {
	for _, p := range []string{"abc_", "mtrl_", "common_google", "com_facebook", "exo_", "androidx_", "material_", "m3_", "gcm_", "fcm_", "library_", "firebase_common", "com_crashlytics", "zxing_", "biometric_", "fingerprint_", "confirm_device_"} {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// debugBuild looks at the generated BuildConfig class.
func (f *findings) debugBuild() {
	for _, c := range f.a.p.classes {
		if c.origin != originApp || !strings.HasSuffix(c.name, "/BuildConfig;") {
			continue
		}
		on, build := false, ""
		if fd := c.field("DEBUG"); fd != nil {
			on = fd.init != nil && fd.init.kind == 'I' && fd.init.i == 1
			if m := c.method("<clinit>"); m != nil && fd.init == nil { // DEBUG = Boolean.parseBoolean("true")
				for _, s := range f.a.p.use(m).Strings {
					on = on || s == "true"
				}
			}
		}
		if fd := c.field("BUILD_TYPE"); fd != nil && fd.init != nil {
			build = fd.init.s
		}
		if on {
			f.add(hit{rule: "debug-build", conf: confHigh, cls: c.name, text: "DEBUG = true" + map[bool]string{true: ", BUILD_TYPE = " + quote(build)}[build != ""]})
		}
	}
}

// weakHashes keeps the informational hash rule short: one line per class.
func (f *findings) weakHashes() {
	seen := map[string]bool{}
	out := f.hits[:0]
	for _, h := range f.hits {
		if (h.rule == "crypto-weak-hash-use" || h.rule == "command-exec" || h.rule == "external-storage") && h.m != nil {
			k := h.rule + outerClass(h.m.cls.name) + h.text
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		out = append(out, h)
	}
	f.hits = out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
