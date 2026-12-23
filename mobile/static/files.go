package static

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// Rules on what lies beside the code: frameworks, native libraries, script
// bundles, bundled files and the signature.

// eachFile visits every member of every part, in name order.
func (b *bundle) eachFile(fn func(p *part, name string)) {
	for _, p := range b.parts {
		names := make([]string, 0, len(p.files))
		for n := range p.files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fn(p, n)
		}
	}
}

// ---- Frameworks and protections ----

var libFrameworks = map[string]string{
	"libflutter.so": "Flutter", "libreactnativejni.so": "React Native", "libreactnative.so": "React Native", "libhermes.so": "Hermes",
	"libunity.so": "Unity", "libUE4.so": "Unreal Engine", "libUnreal.so": "Unreal Engine", "libmonodroid.so": "Xamarin / .NET", "libmonosgen-2.0.so": "Xamarin / .NET",
	"libil2cpp.so": "Unity IL2CPP", "libNativeScript.so": "NativeScript", "libcocos2dcpp.so": "Cocos2d-x", "libgdx.so": "libGDX", "libgodot_android.so": "Godot",
	"libsqlcipher.so": "SQLCipher", "librealm-jni.so": "Realm", "libkroll-v8.so": "Titanium",
}

// packers are recognised by the native library that unpacks the app.
var packers = map[string]string{
	"libjiagu.so": "Qihoo 360 Jiagu", "libjiagu_art.so": "Qihoo 360 Jiagu", "libDexHelper.so": "SecNeo (Bangcle)", "libsecexe.so": "Bangcle", "libsecmain.so": "Bangcle",
	"libshell.so": "Tencent Legu", "libshella.so": "Tencent Legu", "libshellx.so": "Tencent Legu", "libexec.so": "iJiami", "libexecmain.so": "iJiami", "libbaiduprotect.so": "Baidu",
	"libmobisec.so": "Alibaba", "libdexprotector.so": "DexProtector", "libAppGuard.so": "AppGuard", "libcovault-appsec.so": "AppSealing", "libloader.so": "Appdome",
	"libnesec.so": "NetEase", "libtup.so": "Tencent", "libvdog.so": "Dingxiang", "libchaosvmp.so": "Nagapt",
}

var codeFrameworks = []struct{ prefix, name string }{
	{"Lkotlin/", "Kotlin"}, {"Landroidx/compose/", "Jetpack Compose"}, {"Lio/flutter/", "Flutter"}, {"Lcom/facebook/react/", "React Native"}, {"Lorg/apache/cordova/", "Cordova"},
	{"Lcom/getcapacitor/", "Capacitor"}, {"Lcom/tns/", "NativeScript"}, {"Lokhttp3/", "OkHttp"}, {"Lretrofit2/", "Retrofit"}, {"Lcom/google/firebase/", "Firebase"},
	{"Lcom/unity3d/player/", "Unity"}, {"Lexpo/", "Expo"},
}

func (a *analysis) frameworks() []string {
	got := map[string]bool{}
	a.b.eachFile(func(p *part, n string) {
		if f := libFrameworks[path.Base(n)]; f != "" && strings.HasPrefix(n, "lib/") {
			got[f] = true
		}
		switch {
		case strings.HasPrefix(n, "assets/flutter_assets/"):
			got["Flutter"] = true
		case n == "assets/index.android.bundle":
			got["React Native"] = true
		case n == "assets/capacitor.config.json":
			got["Capacitor"] = true
		case n == "assets/www/cordova.js":
			got["Cordova"] = true
		case strings.HasPrefix(n, "assemblies/"):
			got["Xamarin / .NET"] = true
		}
	})
	for _, c := range a.p.classes {
		for _, f := range codeFrameworks {
			if strings.HasPrefix(c.name, f.prefix) {
				got[f.name] = true
			}
		}
	}
	return sortedKeys(got)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var protectionText = []struct {
	name string
	re   *regexp.Regexp
}{
	{"root detection", regexp.MustCompile(`^(?:/(?:system|sbin|su|data/local|vendor|cache|dev|data)?(?:/[\w.]+)*/su|/system/app/Superuser(?:/Superuser)?\.apk|eu\.chainfire\.supersu|com\.noshufou\.android\.su|com\.koushikdutta\.superuser|com\.topjohnwu\.magisk|test-keys|which su)$`)},
	{"emulator detection", regexp.MustCompile(`^(?:goldfish|ranchu|vbox86p?|google_sdk|Genymotion|Android SDK built for x86(?:_64)?|/dev/qemu_pipe|/dev/socket/qemud|ro\.kernel\.qemu|nox|sdk_x86|com\.bluestacks)$`)},
	{"hook detection", regexp.MustCompile(`(?i)^(?:.*frida.*|.*xposed.*|.*com\.saurik\.substrate.*|27042)$`)},
	{"debugger detection", regexp.MustCompile(`^(?:TracerPid.*|/proc/self/status)$`)},
}

func (a *analysis) protections(info *codeInfo, texts []text) []string {
	got := map[string]string{}
	note := func(k, v string) {
		if got[k] == "" {
			got[k] = v
		}
	}
	var pins []string
	for _, p := range info.pins {
		pins = appendNew(pins, p)
	}
	if len(pins) > 0 {
		note("certificate pinning", "in code: "+strings.Join(pins[:min(3, len(pins))], ", "))
	} else if info.pinning {
		note("certificate pinning", "in code")
	}
	if len(a.nscPins) > 0 {
		note("certificate pinning", "network security config: "+strings.Join(a.nscPins[:min(3, len(a.nscPins))], "; "))
	}
	for _, t := range texts {
		if t.lib && !strings.Contains(t.where, "rootbeer") || len(t.s) > 200 {
			continue
		}
		for _, p := range protectionText {
			if p.re.MatchString(t.s) {
				note(p.name, quote(clip(t.s, 60))+" in "+t.where)
			}
		}
	}
	callers := func(cls, name string) string {
		for i := range a.p.refs {
			r := &a.p.refs[i]
			if r.cls != cls || r.name != name {
				continue
			}
			found := ""
			a.p.callersOf(r.id, func(e *edge) bool {
				if m := a.p.methods[e.caller]; m.cls.origin != originLib {
					found = m.String()
				}
				return found == ""
			})
			if found != "" {
				return found
			}
		}
		return ""
	}
	if m := callers("Landroid/os/Debug;", "isDebuggerConnected"); m != "" {
		note("debugger detection", "Debug.isDebuggerConnected() in "+m)
	}
	if len(info.secure) > 0 {
		note("screenshot protection", "FLAG_SECURE in "+javaName(sortedKeys(info.secure)[0]))
	}
	if info.encDB {
		note("encrypted database", "")
	}
	short, own := 0, 0
	for _, c := range a.p.classes {
		n := c.name
		if strings.HasPrefix(n, "Lcom/scottyab/rootbeer/") {
			note("root detection", "RootBeer library")
		}
		if strings.HasPrefix(n, "Lcom/google/android/play/core/integrity/") {
			note("device attestation", "Play Integrity library")
		}
		if strings.HasPrefix(n, "Lcom/google/android/gms/safetynet/") {
			note("device attestation", "SafetyNet library")
		}
		if c.origin != originLib {
			own++
			if s := strings.TrimSuffix(n[strings.LastIndexByte(n, '/')+1:], ";"); len(strings.TrimPrefix(s, "L")) <= 2 {
				short++
			}
		}
	}
	if own > 40 && short*3 > own {
		note("name obfuscation", fmt.Sprintf("%d%% of the class names are shortened", short*100/own))
	}
	a.b.eachFile(func(p *part, n string) {
		if k := packers[path.Base(n)]; k != "" && strings.HasSuffix(n, ".so") {
			note("packer", k+" ("+p.label(n)+")")
		}
	})
	if len(a.p.packed) > 0 {
		note("unreadable code", clip(strings.Join(a.p.packed, "; "), 200))
	}
	var out []string
	for _, k := range sortedKeys(got) {
		if got[k] == "" {
			out = append(out, k)
		} else {
			out = append(out, k+": "+got[k])
		}
	}
	return out
}

// ---- Native libraries ----

var abiOrder = []string{"arm64-v8a", "x86_64", "armeabi-v7a", "x86", "armeabi"}

func (a *analysis) abis() []string {
	got := map[string]bool{}
	a.b.eachFile(func(_ *part, n string) {
		if s := strings.Split(n, "/"); len(s) == 3 && s[0] == "lib" && strings.HasSuffix(n, ".so") {
			got[s[1]] = true
		}
	})
	return sortedKeys(got)
}

// knownLibs are native libraries that come from frameworks and SDKs.
var knownLibs = regexp.MustCompile(`^lib(?:flutter|c\+\+_shared|hermes.*|react.*|jsc.*|jscexecutor|fb.*|folly.*|glog.*|yoga|unity|il2cpp|main|UE4|Unreal|mono.*|xamarin.*|sqlcipher|realm-jni|crashlytics.*|sentry.*|bugsnag.*|datastore_shared_counter|androidx\..*|barhopper.*|tensorflow.*|mlkit.*|maps?box.*|jniPdfium|pdfium|conscrypt.*|gif|pl_droidsonroids_gif|imagepipeline|native-imagetranscoder|native-filters|webp.*|static-webp|jnidispatch|av(?:codec|format|util|filter|device)|sw(?:scale|resample)|ffmpeg.*|vlc.*|exo.*|toolChecker|image_processing_util_jni|surface_util_jni|graphics-core|rnscreens|reanimated|worklets|expo.*|turbo.*|gestures?handler|NativeScript|v8.*)\.so$`)

var unboundedCalls = map[string]bool{"strcpy": true, "strcat": true, "sprintf": true, "vsprintf": true, "gets": true, "stpcpy": true}

// native checks the app's own native libraries, one ABI of each.
func (f *findings) native(ctx context.Context) []text {
	type lib struct {
		p    *part
		name string
	}
	byName := map[string]map[string]lib{}
	f.a.b.eachFile(func(p *part, n string) {
		if s := strings.Split(n, "/"); len(s) == 3 && s[0] == "lib" && strings.HasSuffix(n, ".so") {
			if byName[s[2]] == nil {
				byName[s[2]] = map[string]lib{}
			}
			byName[s[2]][s[1]] = lib{p, n}
		}
	})
	var texts []text
	for _, base := range sortedKeys(byName) {
		if ctx.Err() != nil {
			return texts
		}
		if knownLibs.MatchString(base) || packers[base] != "" {
			continue
		}
		var l lib
		for _, abi := range abiOrder {
			if x, ok := byName[base][abi]; ok {
				l = x
				break
			}
		}
		if l.p == nil {
			continue
		}
		raw, err := l.p.read(l.name, 96<<20)
		if err != nil {
			continue
		}
		data := []byte(raw)
		where := l.p.label(l.name)
		f.elf(where, data)
		for _, s := range reverse.ExtractStrings(data, 6, 200000) {
			texts = append(texts, text{s: s.Value, where: where})
		}
	}
	return texts
}

func (f *findings) elf(where string, data []byte) {
	defer func() { _ = recover() }() // debug/elf may panic on damaged files
	e, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return
	}
	var missing []string
	stack, relro := false, false
	for _, p := range e.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			stack = p.Flags&elf.PF_X == 0
		case elf.PT_GNU_RELRO:
			relro = true
		}
	}
	syms, err := e.ImportedSymbols()
	if err != nil {
		return
	}
	canary := false
	var unsafe []string
	for _, s := range syms {
		if s.Name == "__stack_chk_fail" {
			canary = true
		}
		if unboundedCalls[s.Name] {
			unsafe = append(unsafe, s.Name)
		}
	}
	if !stack {
		missing = append(missing, "executable stack")
	}
	if !relro {
		missing = append(missing, "no RELRO")
	}
	if !canary && len(syms) > 12 { // tiny libraries often have no buffer to protect
		missing = append(missing, "no stack canary")
	}
	if len(missing) > 0 {
		c := confMed
		if !stack {
			c = confHigh
		}
		f.app("native-hardening", c, where+": "+strings.Join(missing, ", "))
	}
	if len(unsafe) > 0 {
		sort.Strings(unsafe)
		f.app("native-unsafe-calls", confLow, where+" imports "+strings.Join(unsafe, ", "))
	}
}

// ---- Script bundles and bundled files ----

var scriptURL = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[a-z0-9][a-z0-9.\-]*[a-z0-9](?::\d{2,5})?(?:/[A-Za-z0-9._~%!$&*+,;=:@/\-]*)?`)

var scriptPath = regexp.MustCompile("[\"'`](/(?:api|v[0-9]+|graphql|rest|auth|oauth2?|login|users?|admin|account|internal|mobile)(?:/[A-Za-z0-9._{}:$\\-]+)*/?)[\"'`?]")

func scriptFile(n string) bool {
	return strings.HasSuffix(n, ".bundle") || strings.HasSuffix(n, ".jsbundle") ||
		(strings.HasPrefix(n, "assets/") && (strings.HasSuffix(n, ".js") || strings.HasSuffix(n, ".mjs") || strings.HasSuffix(n, ".html") || strings.HasSuffix(n, ".htm")))
}

func configFile(n string) bool {
	if !strings.HasPrefix(n, "assets/") && !strings.HasPrefix(n, "res/raw") {
		return false
	}
	switch strings.ToLower(path.Ext(n)) {
	case ".json", ".properties", ".xml", ".yml", ".yaml", ".env", ".txt", ".ini", ".conf", ".cfg", ".plist", ".pem", ".key", ".sql", "":
		return true
	}
	return strings.HasSuffix(n, ".env")
}

// bundled reads scripts and configuration files. Secrets are reported right
// away; addresses come back for the host list.
func (f *findings) bundled(ctx context.Context) []text {
	b := f.a.b
	var texts []text
	budget := int64(256 << 20)
	b.eachFile(func(p *part, n string) {
		script := scriptFile(n)
		if ctx.Err() != nil || !script && !configFile(n) {
			return
		}
		limit := int64(64 << 20)
		if !script {
			limit = 4 << 20
		}
		size := int64(p.files[n].UncompressedSize64)
		if size > limit || size > budget {
			return
		}
		budget -= size
		s, err := p.read(n, limit)
		if err != nil || s == "" {
			return
		}
		where := p.label(n)
		if strings.HasPrefix(s, "\xc6\x1f\xbc\x03\xc1\x03\x19\x1f") { // Hermes bytecode
			var sb strings.Builder
			for _, x := range reverse.ExtractStrings([]byte(s), 6, 400000) {
				sb.WriteString(x.Value + "\n")
			}
			s = sb.String()
		} else if !script && strings.IndexByte(s, 0) >= 0 {
			return
		}
		for _, x := range findSecrets(s) {
			if x.rule == "secret-hardcoded" && x.kind == "credential in text" && script {
				continue // minified code is full of token=… assignments
			}
			rule, v := x.rule, mask(x.value)
			if script && rule != "secret-api-key" && rule != "firebase-config" {
				rule = "js-secret"
			}
			if rule == "firebase-config" {
				v = x.value
			}
			f.app(rule, confHigh, x.kind+" "+v+" in "+where)
		}
		seen := map[string]bool{}
		for _, u := range scriptURL.FindAllString(s, 5000) {
			if !seen[u] {
				seen[u] = true
				texts = append(texts, text{s: u, where: where})
			}
		}
		if script {
			for _, m := range scriptPath.FindAllStringSubmatch(s, 5000) {
				if !seen[m[1]] {
					seen[m[1]] = true
					texts = append(texts, text{s: m[1], where: where})
				}
			}
		}
	})
	return texts
}

// hybrid checks the access rules of Cordova and Capacitor apps.
func (f *findings) hybrid() {
	for _, p := range f.a.b.parts {
		if raw, err := p.read("res/xml/config.xml", maxXMLBytes); err == nil {
			if doc, err := parseXML(raw); err == nil {
				for _, el := range doc.Elements {
					v := el.Attrs["href"]
					if el.Name == "access" {
						v = el.Attrs["origin"]
					}
					if (el.Name == "access" || el.Name == "allow-navigation") && (v == "*" || v == "http://*/*" || v == "https://*/*" || v == "http://*" || v == "https://*") {
						h := hit{rule: "cordova-access", conf: confHigh, text: p.label("res/xml/config.xml") + ": <" + el.Name + "> allows " + quote(v)}
						if el.Name == "access" { // requests only; the pages stay where they are
							h.sev = "low"
						}
						f.add(h)
					}
				}
			}
		}
		raw, err := p.read("assets/capacitor.config.json", 1<<20)
		if err != nil {
			continue
		}
		var c struct {
			Server struct {
				URL             string
				Cleartext       bool
				AllowNavigation []string
			}
		}
		if json.Unmarshal([]byte(raw), &c) != nil {
			continue
		}
		where := p.label("assets/capacitor.config.json")
		if c.Server.URL != "" {
			f.app("hybrid-dev-server", confHigh, where+": server.url = "+quote(c.Server.URL))
		}
		for _, n := range c.Server.AllowNavigation {
			if n == "*" || n == "*.*" || strings.HasPrefix(n, "*.") && strings.Count(n, ".") < 2 {
				f.app("cordova-access", confHigh, where+": server.allowNavigation allows "+quote(n))
			}
		}
	}
}

func (f *findings) pinning(info *codeInfo, hosts []string) {
	a := f.a
	if info.pinning || len(a.nscPins) > 0 || len(hosts) == 0 {
		return
	}
	for _, p := range a.man.perms {
		if p == "android.permission.INTERNET" {
			f.app("no-pinning", confMed, "no pin-set and no CertificatePinner were found")
			return
		}
	}
}

// ---- Signature ----

type signature struct {
	schemes []string // v1, v2, v3, v3.1
	certs   []*x509.Certificate
}

const (
	blockV2  = 0x7109871a
	blockV3  = 0xf05368c0
	blockV31 = 0x1b93ad61
)

func (p *part) signature() signature {
	var out signature
	var v1 []*x509.Certificate
	hasSF := false
	for n := range p.files {
		if d, base := path.Split(n); d == "META-INF/" {
			switch strings.ToUpper(path.Ext(base)) {
			case ".SF":
				hasSF = true
			case ".RSA", ".DSA", ".EC":
				if raw, err := p.read(n, 4<<20); err == nil {
					v1 = append(v1, pkcs7Certs([]byte(raw))...)
				}
			}
		}
	}
	if hasSF && len(v1) > 0 {
		out.schemes = append(out.schemes, "v1")
	}
	blocks := p.signingBlocks()
	for _, id := range []struct {
		id   uint32
		name string
	}{{blockV2, "v2"}, {blockV3, "v3"}, {blockV31, "v3.1"}} {
		if v, ok := blocks[id.id]; ok {
			out.schemes = append(out.schemes, id.name)
			if len(out.certs) == 0 {
				out.certs = schemeCerts(v)
			}
		}
	}
	if len(out.certs) == 0 {
		out.certs = v1
	}
	return out
}

// signingBlocks returns the entries of the APK Signing Block, which sits right
// before the ZIP's central directory.
func (p *part) signingBlocks() map[uint32][]byte {
	out := map[uint32][]byte{}
	n := min(p.size, 65557)
	tail := make([]byte, n)
	if _, err := p.r.ReadAt(tail, p.size-n); err != nil {
		return out
	}
	i := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if i < 0 || i+20 > len(tail) {
		return out
	}
	cd := int64(binary.LittleEndian.Uint32(tail[i+16:]))
	if cd < 32 || cd > p.size {
		return out
	}
	foot := make([]byte, 24)
	if _, err := p.r.ReadAt(foot, cd-24); err != nil || string(foot[8:]) != "APK Sig Block 42" {
		return out
	}
	size := int64(binary.LittleEndian.Uint64(foot))
	if size < 24 || size > 64<<20 || size > cd-8 {
		return out
	}
	data := make([]byte, size-24)
	if _, err := p.r.ReadAt(data, cd-size); err != nil {
		return out
	}
	for len(data) >= 12 {
		l := binary.LittleEndian.Uint64(data)
		if l < 4 || l > uint64(len(data)-8) {
			break
		}
		out[binary.LittleEndian.Uint32(data[8:])] = data[12 : 8+l]
		data = data[8+l:]
	}
	return out
}

// lp cuts one length-prefixed value off b.
func lp(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.LittleEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func schemeCerts(block []byte) (out []*x509.Certificate) {
	signers, _, ok := lp(block)
	for ok && len(signers) > 0 {
		var signer, signed, certs []byte
		if signer, signers, ok = lp(signers); !ok {
			break
		}
		if signed, _, ok = lp(signer); !ok {
			break
		}
		if _, signed, ok = lp(signed); !ok { // digests
			break
		}
		if certs, _, ok = lp(signed); !ok {
			break
		}
		if first, _, ok := lp(certs); ok {
			if c, err := x509.ParseCertificate(first); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

func pkcs7Certs(raw []byte) []*x509.Certificate {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(raw, &ci); err != nil {
		return nil
	}
	var sd struct {
		Version int
		Digests []pkix.AlgorithmIdentifier `asn1:"set"`
		Info    asn1.RawValue
		Certs   asn1.RawValue `asn1:"optional,tag:0"`
		CRLs    asn1.RawValue `asn1:"optional,tag:1"`
		Signers asn1.RawValue
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil
	}
	certs, err := x509.ParseCertificates(sd.Certs.Bytes)
	if err != nil {
		return nil
	}
	return certs
}

func (f *findings) signing() []string {
	p := f.a.b.parts[0]
	s := p.signature()
	if len(s.schemes) == 0 {
		f.app("unsigned", confHigh, "no v1, v2 or v3 signature was found")
		return []string{"not signed"}
	}
	out := []string{"schemes: " + strings.Join(s.schemes, ", ")}
	if len(s.schemes) == 1 && s.schemes[0] == "v1" && f.a.minSDK < 27 {
		f.app("janus", confHigh, fmt.Sprintf("only a v1 signature, and minSdkVersion is %d", f.a.minSDK))
	}
	for _, c := range s.certs {
		out = append(out, "certificate: "+c.Subject.String(), "algorithm: "+c.SignatureAlgorithm.String(),
			fmt.Sprintf("valid: %s to %s", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02")))
		if strings.EqualFold(c.Subject.CommonName, "Android Debug") {
			out = append(out, "debug certificate")
			f.app("sign-debug", confHigh, "certificate subject "+c.Subject.String())
		}
		var weak []string
		switch c.SignatureAlgorithm {
		case x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			weak = append(weak, c.SignatureAlgorithm.String())
		}
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			weak = append(weak, fmt.Sprintf("RSA key of %d bits", k.N.BitLen()))
		}
		if len(weak) > 0 {
			f.app("sign-weak", confMed, strings.Join(weak, ", "))
		}
	}
	return out
}
