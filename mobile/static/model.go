package static

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"
)

// How calls change abstract values: constant folding for strings and arrays,
// where untrusted data enters, and how it spreads.

// State bits of an Intent object (val.i holds what is certain, val.j what is possible).
const (
	ixExplicit   = 1 << iota // a package, class or component is set
	ixTarget                 // … from untrusted data
	ixData                   // carries a data URI from untrusted data
	ixGrant                  // URI permission flags are set
	ixSecret                 // an extra holds sensitive data
	ixNoSelector             // the selector was cleared
	ixNoComp                 // the component or package was cleared
	ixFlagsOff               // flags were removed or replaced
	ixUntrustedX             // an extra holds untrusted data
)

const grantFlags = 0x1 | 0x2 | 0x40 | 0x80 // read, write, persistable, prefix

func retType(sig string) string {
	if i := strings.IndexByte(sig, ')'); i >= 0 {
		return sig[i+1:]
	}
	return "V"
}

func isRef(t string) bool { return len(t) > 1 }

// union merges the origin of several values into one of type t.
func (f *flow) union(t string, args []*val) *val {
	var v val
	bot := false
	for _, a := range args {
		if a == nil {
			continue
		}
		v.tt |= a.tt &^ tIntent
		v.par |= a.par
		if v.src == nil || a.tt&tUntrusted != 0 && v.src != nil && a.src != nil && v.tt&tUntrusted == a.tt&tUntrusted {
			if a.src != nil {
				v.src = a.src
			}
		}
		bot = bot || a.k == vBot
	}
	v.t = t
	if bot && v.tt == 0 {
		v.k = vBot
	}
	return f.mk(v)
}

func (f *flow) model(c *call) *val {
	ref := c.ref
	rt := retType(ref.sig)
	if ts := f.a.targets(ref); len(ts) > 0 {
		r := f.summary(c, ts, rt)
		if ref.sink == apiNone {
			return r
		}
		// A platform method overridden by the app: both meanings apply.
		if m := f.api(c, rt); m != nil {
			return joinVal(&f.sl, r, m)
		}
		return r
	}
	return f.api(c, rt)
}

// summary applies what is known about the app methods a call may reach.
func (f *flow) summary(c *call, ts []*method, rt string) *val {
	var out *val
	for _, x := range c.args {
		if x != nil && blank(x) {
			f.touch(x)
		}
	}
	for i, t := range ts {
		if f.collect {
			f.usedRet = append(f.usedRet, t)
		}
		if rt == "V" {
			continue
		}
		s := &f.a.sums[t.id]
		var v *val
		switch {
		case s.retSet && s.ret != nil:
			n := *s.ret
			n.def = c.def
			if n.t == "" {
				n.t = rt
			}
			for b, par := 0, n.par; par != 0 && b < len(c.args); b, par = b+1, par>>1 {
				if a := c.args[b]; par&1 != 0 && a != nil {
					n.tt |= a.tt &^ tIntent
					if n.src == nil {
						n.src = a.src
					}
					n.par |= a.par
					if ts[0].cls.name == a.t && a.def != 0 && rt == a.t { // a builder returning itself
						n.def = a.def
					}
				}
			}
			if s.ret.par != 0 {
				var own uint32
				for b := 0; b < len(c.args) && b < 32; b++ {
					if s.ret.par>>b&1 != 0 && c.args[b] != nil {
						own |= c.args[b].par
					}
				}
				n.par = own
			}
			v = f.mk(n)
		case !s.retSet && !f.a.settled:
			v = f.mk(val{k: vBot, t: rt, def: c.def})
		case isRef(rt):
			v = f.mk(val{t: rt, def: c.def})
		}
		if i == 0 {
			out = v
		} else {
			out = joinVal(&f.sl, out, v)
		}
	}
	if isRef(rt) && secretName(c.ref.name) && !strings.HasPrefix(c.ref.name, "set") {
		n := val{t: rt, def: c.def}
		if out != nil {
			n = *out
		}
		if n.tt&tSecret == 0 && rt == cString {
			n.tt |= tSecret
			if n.src == nil {
				n.src = f.a.src(f.m, c.ref.name+"()")
			}
			out = f.mk(n)
		}
	}
	return out
}

// set replaces the receiver by a changed copy and returns it.
func (f *flow) update(recv *val, fn func(v *val)) *val {
	if recv == nil {
		return nil
	}
	n := *recv
	fn(&n)
	v := f.mk(n)
	f.replace(recv, v)
	return v
}

func (f *flow) api(c *call, rt string) *val {
	ref := c.ref
	recv := c.recv()
	a0 := c.arg(0)
	isBot := func(vs ...*val) bool {
		for _, v := range vs {
			if v != nil && v.k == vBot {
				return true
			}
		}
		return false
	}
	bot := func() *val { return f.mk(val{k: vBot, t: rt, def: c.def}) }
	switch ref.sink {
	case apiGetIntent:
		return f.mk(val{k: vObj, t: cIntent, tt: tIntent | f.a.open(f.m), def: c.def})

	case apiIntentRead, apiBundleRead:
		in, key := recv, a0
		if c.static {
			in, key = a0, c.arg(1)
		}
		if in.taint()&tIntent != 0 {
			if !isRef(rt) {
				return nil
			}
			v := val{t: rt, def: c.def, tt: tExtra | in.tt&(tOpen|tResult|tProvider)}
			desc := ref.name + "()"
			if k, ok := key.constStr(); ok {
				desc = ref.name + "(" + quote(clip(k, 60)) + ")"
				if secretName(k) {
					v.tt |= tSecret
				}
			}
			if ref.name == "getBundle" {
				v.tt |= tIntent
			}
			v.src = f.a.src(f.m, desc)
			return f.mk(v)
		}
		return f.dflt(c, rt)

	case apiIntentBag:
		if recv.taint()&tIntent != 0 {
			return f.mk(val{k: vObj, t: rt, def: c.def, tt: recv.tt, src: recv.src})
		}
		return f.dflt(c, rt)

	case apiColumnIndex:
		if k, ok := a0.constStr(); ok {
			return f.mk(val{s: "column:" + k})
		}
		return nil
	case apiCursorString:
		v := f.union(rt, c.args[:min(1, len(c.args))])
		if a0 != nil && strings.HasPrefix(a0.s, "column:") {
			col := a0.s[7:]
			n := *v
			if col == "_display_name" {
				n.tt |= tFileName
				n.src = f.a.src(f.m, "the _display_name column")
			} else if secretName(col) {
				n.tt |= tSecret
				n.src = f.a.src(f.m, "column "+col)
			}
			return f.mk(n)
		}
		return v

	case apiURISegment:
		if recv != nil && recv.k == vStr && ref.name == "toString" {
			n := *recv
			n.t = cString
			return f.mk(n)
		}
		v := *f.union(rt, c.args)
		if (ref.name == "getLastPathSegment" || ref.name == "getName") && v.tt&(tExtra|tResult) != 0 {
			v.tt |= tFileName
			v.src = f.a.src(f.m, "Uri."+ref.name+"()")
		}
		if ref.name == "getQueryParameter" {
			if k, ok := a0.constStr(); ok && v.tt&tUntrusted != 0 {
				v.src = f.a.src(f.m, "getQueryParameter("+quote(clip(k, 60))+")")
				if secretName(k) {
					v.tt |= tSecret
				}
			}
		}
		v.def = c.def
		return f.mk(v)
	case apiURIHost:
		v := *f.union(rt, c.args)
		v.s = "part:" + strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(ref.name, "getEncoded"), "get"))
		return f.mk(v)
	case apiURIBuild:
		if a0 != nil && (a0.k == vStr || a0.k == vBot) && ref.name != "withAppendedPath" {
			n := *a0
			n.t, n.def = rt, c.def
			if ref.name == "fromFile" && n.k == vStr {
				n.s = "file://" + n.s
			}
			return f.mk(n)
		}
		return f.dflt(c, rt)

	case apiZipName:
		return f.mk(val{t: rt, tt: tZip, src: f.a.src(f.m, "ZipEntry.getName()"), def: c.def})
	case apiFindView:
		id := c.param("I")
		v := val{k: vObj, t: rt, def: c.def}
		if n, ok := id.constInt(); ok {
			v.s = f.a.b.resName(uint32(n))
		}
		return f.mk(v)
	case apiGetText:
		v := val{t: rt, tt: tUser, def: c.def}
		if ref.cls == "Landroid/widget/TextView;" && (recv == nil || recv.t != "Landroid/widget/EditText;") {
			v.tt = 0
		}
		name := ""
		if recv != nil {
			name = strings.TrimPrefix(recv.s, "id/")
			if name == "" && recv.fld != nil {
				name = recv.fld.name
			}
			if recv.fld != nil && secretInput(recv.fld.name) || secretInput(name) || f.a.pwdInputs[recv.s] {
				v.tt |= tSecret | tUser
			}
		}
		v.src = f.a.src(f.m, "the input field "+nz(name, "(unnamed)"))
		return f.mk(v)
	case apiPrefsGet:
		v := val{t: rt, def: c.def, tt: tStorage}
		if k, ok := a0.constStr(); ok {
			v.src = f.a.src(f.m, "preference "+quote(clip(k, 60)))
			if secretName(k) {
				v.tt |= tSecret
			}
		}
		return f.mk(v)
	case apiJSONGet:
		v := *f.union(rt, c.args)
		v.def = c.def
		if k, ok := a0.constStr(); ok && secretName(k) {
			v.tt |= tSecret
			if v.src == nil {
				v.src = f.a.src(f.m, "JSON value "+quote(clip(k, 60)))
			}
		}
		return f.mk(v)

	case apiRandomNew:
		// Seeded with the clock or a constant, or not seeded: predictable either way.
		return nil
	case apiRandom, apiSecureRandom:
		v := val{tt: tRandom, src: f.a.src(f.m, javaShort(ref.cls)+"."+ref.name+"()")}
		if ref.sink == apiSecureRandom || recv != nil && f.p.isA(recv.t, "Ljava/security/SecureRandom;") {
			v = val{tt: tSafe}
		}
		if ref.name == "nextBytes" && a0 != nil {
			f.touch(a0)
			f.update(a0, func(x *val) {
				x.k, x.s = vObj, ""
				x.tt = x.tt&^(tRandom|tSafe) | v.tt
				if v.src != nil {
					x.src = v.src
				}
			})
		}
		v.t = rt
		return f.mk(v)
	case apiClock:
		return f.mk(val{tt: tClock, src: f.a.src(f.m, ref.name+"()")})
	case apiExtDir:
		return f.mk(val{k: vStr, s: "<shared storage>", t: rt, tt: tExtDir, def: c.def, src: f.a.src(f.m, ref.name+"()")})
	case apiAppDir:
		s := map[string]string{"getFilesDir": "<files>", "getCacheDir": "<cache>", "getCodeCacheDir": "<code cache>", "getNoBackupFilesDir": "<no backup>", "getDataDir": "<data>",
			"getDatabasePath": "<databases>", "getFileStreamPath": "<files>/", "getDir": "<data>/app_"}[ref.name]
		v := val{k: vStr, s: s, t: rt, def: c.def}
		if a0 != nil && a0.t == cString || a0.template() != "" {
			if a0.k == vStr {
				v.s += a0.s
				v.open = a0.open
			} else {
				v.s, v.open = v.s+"{}", true
			}
			v.tt, v.src = a0.tt, a0.src
		}
		return f.mk(v)
	case apiSignatures:
		return f.mk(val{t: rt, tt: tCert, src: f.a.src(f.m, "the signing certificate"), def: c.def})
	case apiDeviceID:
		v := val{t: rt, tt: tDevID, def: c.def, src: f.a.src(f.m, ref.name+"()")}
		if ref.name == "getString" {
			if k, ok := c.arg(1).constStr(); !ok || k != "android_id" {
				return f.dflt(c, rt)
			}
		}
		return f.mk(v)

	case apiGetBytes:
		if isBot(recv) {
			return bot()
		}
		if s, ok := recv.constStr(); ok {
			n := *recv
			n.k, n.s, n.i, n.t, n.def = vArr, s, int64(len(s)), rt, c.def
			return f.mk(n)
		}
		return f.dflt(c, rt)
	case apiStringNew:
		if a0 != nil && (a0.k == vArr || a0.k == vStr) {
			f.update(recv, func(v *val) {
				v.k, v.s, v.open = vStr, clip(a0.s, maxText), a0.open
				v.tt, v.src, v.par = a0.tt, a0.src, a0.par
			})
			return nil
		}
		return f.dflt(c, rt)
	case apiBuilderNew:
		f.update(recv, func(v *val) {
			v.k, v.s, v.open = vStr, "", false
			if a0 != nil && len(c.params) == 1 && c.params[0] != "I" {
				if a0.k == vStr {
					v.s, v.open = a0.s, a0.open
				} else if a0.k == vBot {
					v.k = vBot
				} else {
					v.s, v.open = "{}", true
				}
				v.tt, v.src, v.par = a0.tt, a0.src, a0.par
			} else if len(c.params) == 1 && c.params[0] != "I" {
				v.s, v.open = "{}", true
			}
		})
		return nil
	case apiAppend, apiConcat:
		x := a0
		if ref.name == "stringPlus" {
			recv, x = a0, c.arg(1)
		}
		if isBot(recv, x) {
			if ref.sink == apiConcat {
				return bot()
			}
			return f.update(recv, func(v *val) { v.k, v.s = vBot, "" })
		}
		if recv == nil {
			return f.union(rt, []*val{x})
		}
		n := *recv
		if n.k == vStr {
			s, open := textOf(x, firstParam(c.params))
			n.s, n.open = n.s+s, n.open || open
			if len(n.s) > maxText {
				n.s, n.open = clip(n.s, maxText), true
			}
		}
		if x != nil {
			n.tt |= x.tt &^ tIntent
			n.par |= x.par
			if n.src == nil || x.tt&tUntrusted != 0 && recv.tt&tUntrusted == 0 {
				if x.src != nil {
					n.src = x.src
				}
			}
		}
		v := f.mk(n)
		if ref.sink == apiAppend {
			f.replace(recv, v)
		}
		return v
	case apiToString:
		x := recv
		if c.static {
			x = a0
		}
		if x == nil {
			return nil
		}
		if x.k == vStr || x.k == vBot || x.k == vInt {
			n := *x
			if x.k == vInt {
				s, open := textOf(x, firstParam(c.params))
				n = val{k: vStr, s: s, open: open}
			}
			n.t = cString
			if n.def == x.def && x.t != cString {
				n.def = c.def
			}
			return f.mk(n)
		}
		if x.k == vArr && x.t == "[C" {
			n := *x
			n.k, n.t, n.def = vStr, cString, c.def
			return f.mk(n)
		}
		v := *f.union(rt, c.args)
		v.def = c.def
		return f.mk(v)
	case apiFormat:
		k := 0
		if len(c.params) > 0 && c.params[0] != cString {
			k = 1
		}
		fm, arr := c.arg(k), c.arg(k+1)
		v := *f.union(rt, []*val{fm, arr})
		if s, ok := fm.constStr(); ok {
			v.k, v.s, v.open = vStr, formatHoles(s), true
		}
		v.def = c.def
		return f.mk(v)
	case apiCaseTrim, apiSubstring:
		x := recv
		if c.static {
			x = a0
		}
		if x == nil {
			return nil
		}
		n := *x
		n.def, n.t = c.def, rt
		if n.k == vStr {
			switch {
			case ref.name == "toLowerCase":
				n.s = strings.ToLower(n.s)
			case ref.name == "toUpperCase":
				n.s = strings.ToUpper(n.s)
			case ref.sink == apiSubstring:
				i, ok := a0.constInt()
				j, ok2 := c.arg(1).constInt()
				if n.open || !ok || i < 0 || i > int64(len(n.s)) || len(c.params) > 1 && (!ok2 || j < i || j > int64(len(n.s))) {
					n.s, n.open = "{}", true
				} else if len(c.params) > 1 {
					n.s = n.s[i:j]
				} else {
					n.s = n.s[i:]
				}
			default:
				n.s = strings.TrimSpace(n.s)
			}
		}
		return f.mk(n)
	case apiStrCheck, apiMatches, apiCanonical, apiParseNumber:
		if ref.name == "matcher" || ref.sink == apiCanonical {
			return f.dflt(c, rt)
		}
		if ref.sink == apiParseNumber && rt == cString {
			s, open := textOf(a0, firstParam(c.params))
			v := val{k: vStr, s: s, open: open, t: rt, tt: a0.taint() & (tWeakRand | tSafe)}
			if a0 != nil {
				v.src = a0.src
			}
			return f.mk(v)
		}
		return nil
	case apiReplace:
		v := *f.union(rt, c.args)
		v.def = c.def
		if s, ok := a0.constStr(); ok && (strings.Contains(s, "..") || strings.Contains(s, "/") || strings.Contains(s, "[^")) {
			v.tt &^= tFileName | tZip | tProvider | tExtra // path parts removed
		}
		if s, ok := a0.constStr(); ok && s == "'" {
			v.tt &^= tUntrusted
		}
		return f.mk(v)
	case apiB64Decode:
		if isBot(a0) {
			return bot()
		}
		if a0 != nil && (a0.k == vStr && !a0.open || a0.k == vArr) {
			n := *a0
			n.k, n.t, n.def = vArr, "[B", c.def
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a0.s)); err == nil {
				n.s = string(raw)
			}
			n.i = int64(len(n.s))
			return f.mk(n)
		}
		return f.dflt(c, rt)
	case apiValuesPut:
		f.absorb(recv, c.args)
		return nil
	case apiCollPut:
		v := f.absorb(recv, c.args)
		if retType(ref.sig) == recv.typ() || strings.HasSuffix(ref.cls, "Builder;") || ref.cls == "Lorg/json/JSONObject;" {
			return v
		}
		return nil
	case apiBundlePut:
		if c.static {
			return f.dflt(c, rt)
		}
		f.absorb(recv, c.args)
		return nil
	case apiArraysFill:
		return nil
	case apiArrayCopy:
		src, dst := a0, c.arg(2)
		if dst == nil {
			return nil
		}
		f.update(dst, func(v *val) {
			if src != nil && src.k == vArr && dst.k == vArr {
				v.s = src.s // still derived from constants only
			} else if dst.k == vArr {
				v.k, v.s = vObj, ""
			}
			if src != nil {
				v.tt |= src.tt &^ tIntent
				if v.src == nil {
					v.src = src.src
				}
			}
		})
		if src == nil || src.k != vArr {
			f.touch(dst)
		}
		return nil
	case apiKeyDecode:
		if a0 != nil && (a0.k == vArr || a0.k == vBot) {
			n := *a0
			n.def = c.def
			return f.mk(n)
		}
		return f.dflt(c, rt)

	case apiFileNew:
		return f.newFile(c, rt)
	case apiFileGetName:
		v := *f.union(rt, c.args)
		v.tt &^= tUntrusted | tOpen // only the last path component is left
		return f.mk(v)

	case apiIntentNew:
		f.update(recv, func(v *val) {
			for i, t := range c.params {
				x := c.arg(i)
				switch t {
				case "Ljava/lang/Class;":
					v.i |= ixExplicit
					v.j |= ixExplicit
				case cIntent:
					if x != nil {
						v.i, v.j, v.s, v.tt, v.src = x.i, x.j, x.s, x.tt&^tIntent, x.src
						if x.tt&tIntent != 0 { // a copy of the incoming intent
							v.tt = tExtra | x.tt&(tOpen|tResult)
							v.src = f.a.src(f.m, "a copy of the incoming intent")
						}
					}
				case cString:
					if s, ok := x.constStr(); ok {
						v.s = s
					} else if x.taint()&tUntrusted != 0 {
						v.j |= ixTarget
						v.src = x.src
					}
				case cURI:
					if x.taint()&tUntrusted != 0 {
						v.j |= ixData
						if v.src == nil {
							v.src = x.src
						}
					}
				}
			}
		})
		return nil
	case apiIntentSetExplicit:
		return f.update(recv, func(v *val) {
			clear := len(c.params) > 0
			for i, t := range c.params {
				x := c.arg(i)
				clear = clear && x.isNull()
				if t != cContext && x.taint()&tUntrusted != 0 {
					v.j |= ixTarget
					v.src = x.src
				}
			}
			if clear {
				v.i |= ixNoComp
				v.j |= ixNoComp
				return
			}
			v.i |= ixExplicit
			v.j |= ixExplicit
		})
	case apiIntentSetData:
		return f.update(recv, func(v *val) {
			for _, x := range c.rest() {
				if x.taint()&(tUntrusted) != 0 {
					v.j |= ixData
					if v.src == nil {
						v.src = x.src
					}
				}
			}
		})
	case apiIntentPutExtra:
		return f.update(recv, func(v *val) {
			for _, x := range c.rest() {
				if x.taint()&tSecret != 0 {
					v.j |= ixSecret
					if v.src == nil {
						v.src = x.src
					}
				}
				if x.taint()&tUntrusted != 0 {
					v.j |= ixUntrustedX
				}
			}
		})
	case apiIntentFlags:
		if ref.name == "getFlags" {
			return nil
		}
		return f.update(recv, func(v *val) {
			n, ok := a0.constInt()
			switch {
			case ref.name == "removeFlags" || ref.name == "setFlags":
				v.i |= ixFlagsOff
				v.j |= ixFlagsOff
				if ref.name == "setFlags" && ok && n&grantFlags != 0 {
					v.j |= ixGrant
				}
			case ok && n&grantFlags != 0:
				v.j |= ixGrant
			}
		})
	case apiIntentAction:
		return f.update(recv, func(v *val) {
			if s, ok := a0.constStr(); ok && ref.name == "setAction" {
				v.s = s
			}
		})
	case apiIntentSelector:
		f.update(recv, func(v *val) {
			if a0.isNull() {
				v.i |= ixNoSelector
				v.j |= ixNoSelector
			}
		})
		return nil
	case apiFilterNew, apiFilterAdd:
		f.update(recv, func(v *val) {
			if s, ok := a0.constStr(); ok {
				if v.s != "" {
					v.s += " "
				}
				v.s += s
			} else if len(c.params) > 0 {
				v.s = strings.TrimSpace(v.s + " ?")
			}
		})
		return nil

	case apiCipherGet, apiDigestGet, apiSSLContextGet:
		s, _ := a0.constStr()
		return f.mk(val{k: vObj, t: rt, s: s, def: c.def})
	case apiDigestUpdate:
		if ref.name == "update" {
			f.update(recv, func(v *val) {
				if a0 != nil {
					v.tt |= a0.tt
					v.par |= a0.par
					if a0.k == vArr {
						v.j |= 1
					} else {
						v.j |= 2
					}
				}
			})
			return nil
		}
		v := *f.union(rt, c.args)
		v.tt &^= tSecret | tUser
		v.k, v.def = vObj, c.def
		if a0 != nil && a0.k == vArr || a0 == nil && recv != nil && recv.j == 1 {
			v.k, v.s = vArr, "digest of a constant"
			if a0 != nil {
				v.s = a0.s
			}
		}
		return f.mk(v)
	case apiCipherFinal:
		v := *f.union(rt, c.args)
		v.tt &^= tSecret | tUser
		v.k = vObj
		return f.mk(v)
	}
	return f.dflt(c, rt)
}

// rest is the arguments after the receiver.
func (c *call) rest() []*val { return c.args[min(1, len(c.args)):] }

func firstParam(ps []string) string {
	if len(ps) > 0 {
		return ps[0]
	}
	return ""
}

// textOf is how a value reads when appended to a string.
func textOf(x *val, t string) (string, bool) {
	if x == nil {
		return "{}", true
	}
	switch x.k {
	case vStr:
		return x.s, x.open
	case vInt:
		if n, ok := x.constInt(); ok {
			switch t {
			case "C":
				if n > 0 && n < unicode.MaxRune {
					return string(rune(n)), false
				}
			case "Z":
				return fmt.Sprint(n != 0), false
			case "I", "J", "S", "B":
				return fmt.Sprint(n), false
			default:
				if n == 0 {
					return "null", false
				}
			}
		}
	case vArr:
		if x.t == "[C" {
			return x.s, false
		}
	}
	return "{}", true
}

// formatHoles replaces the conversions of a format string by {}.
func formatHoles(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		j := i + 1
		for j < len(s) && strings.IndexByte("0123456789$-+ #,(.", s[j]) >= 0 {
			j++
		}
		if j < len(s) && s[j] == '%' {
			b.WriteByte('%')
		} else if j < len(s) && s[j] == 'n' {
			b.WriteByte('\n')
		} else {
			b.WriteString("{}")
		}
		i = j
	}
	return b.String()
}

// newFile models File and Path construction: the text is the path as far as it
// is known, and the origin of a name stays visible.
func (f *flow) newFile(c *call, rt string) *val {
	parts := c.args
	if c.ref.name == "<init>" {
		parts = c.args[min(1, len(c.args)):]
	}
	var n val
	n.k = vStr
	for i, x := range parts {
		s, open := textOf(x, "")
		if x != nil {
			if x.k == vBot {
				n.k = vBot
			}
			n.tt |= x.tt &^ tIntent
			n.par |= x.par
			if n.src == nil || x.tt&tUntrusted != 0 {
				if x.src != nil {
					n.src = x.src
				}
			}
			if x.k == vInt {
				s = ""
			}
		}
		if i > 0 && n.s != "" && !strings.HasSuffix(n.s, "/") && !strings.HasPrefix(s, "/") {
			n.s += "/"
		}
		n.s += s
		n.open = n.open || open
	}
	n.s = clip(n.s, maxText)
	if c.ref.name == "<init>" {
		if r := c.recv(); r != nil {
			n.t, n.def = r.t, r.def
			f.replace(r, f.mk(n))
		}
		return nil
	}
	n.t, n.def = rt, c.def
	return f.mk(n)
}

// absorb adds the origin of the arguments to a container.
func (f *flow) absorb(recv *val, args []*val) *val {
	if recv == nil {
		return nil
	}
	n := *recv
	for _, x := range args[min(1, len(args)):] {
		if x != nil {
			n.tt |= x.tt &^ tIntent
			n.par |= x.par
			if n.src == nil {
				n.src = x.src
			}
		}
	}
	if n == *recv {
		return recv
	}
	v := f.mk(n)
	f.replace(recv, v)
	return v
}

// dflt models a call nothing specific is known about: the result comes from
// whatever went in, and arrays passed along may have been filled.
func (f *flow) dflt(c *call, rt string) *val {
	recv := c.recv()
	for i, x := range c.args {
		if x != nil && ((x.k == vArr || i > 0 && strings.HasPrefix(x.t, "[")) && fills(c.ref.name) || blank(x)) {
			f.touch(x)
		}
	}
	if c.ref.name == "<init>" {
		if recv != nil {
			n := *f.union(recv.t, c.rest())
			n.k, n.def = vObj, recv.def
			f.replace(recv, f.mk(n))
		}
		return nil
	}
	if rt == "V" {
		return nil
	}
	if !isRef(rt) {
		return numeric(f, recv, c.arg(0))
	}
	// A fluent call returns the object it was made on.
	if recv != nil && recv.def != 0 && rt == c.ref.cls && (strings.HasSuffix(rt, "Builder;") || rt == cIntent) {
		return f.absorb(recv, c.args)
	}
	v := *f.union(rt, c.args)
	v.def = c.def
	if v.k == vTop {
		v.k = vObj
	}
	if c.ref.cls == "Landroidx/security/crypto/EncryptedSharedPreferences;" {
		v.tt |= tSafe
	}
	return f.mk(v)
}

// blank reports whether an array still holds only the zeros it was made with.
// Passed to a method, it is most likely the place for that method's result.
func blank(x *val) bool { return x.k == vArr && strings.Trim(x.s, "\x00") == "" }

// fills reports whether an unknown method with this name may write into an
// array argument.
func fills(name string) bool {
	switch name {
	case "read", "readFully", "nextBytes", "get", "getBytes", "doFinal", "update", "digest", "engineNextBytes", "getChars", "generateSeed":
		return true
	}
	return false
}

// javaShort is the simple class name of a descriptor.
func javaShort(t string) string {
	n := javaName(t)
	return n[strings.LastIndexByte(n, '.')+1:]
}

// ---- Names that suggest secrets ----

var secretWords = map[string]bool{"password": true, "passwd": true, "pwd": true, "passphrase": true, "passcode": true, "secret": true, "otp": true, "pin": true, "cvv": true,
	"cvc": true, "ssn": true, "credential": true, "credentials": true, "apikey": true, "mnemonic": true, "jwt": true, "bearer": true, "pincode": true, "iban": true, "creditcard": true,
	"cardnumber": true, "ccno": true, "privatekey": true, "userpass": true, "pass": true, "aadhaar": true, "vendorkey": true}

// secretName reports whether an identifier, key or resource name suggests a
// secret value: it looks at whole words, so "tokenizer" and "spinner" do not count.
func secretName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	ws := words(s)
	for _, w := range ws {
		if w == "encrypted" || w == "ciphertext" || w == "reminder" {
			return false
		}
	}
	for i, w := range ws {
		next := ""
		if i+1 < len(ws) {
			next = ws[i+1]
		}
		if secretWords[w] {
			if (w == "pin" || w == "pass") && !shortSecret(ws, i) {
				continue
			}
			for _, x := range ws[i+1:] {
				if noSecret[x] {
					return false
				}
			}
			return true
		}
		if w == "token" || w == "tokens" {
			for _, x := range ws {
				if noToken[x] {
					return false
				}
			}
			return true
		}
		if (w == "api" || w == "private" || w == "encryption" || w == "secret" || w == "aes" || w == "master" || w == "auth" || w == "access") && next == "key" {
			return true
		}
		if (w == "card" && next == "number") || (w == "credit" && next == "card") || (w == "session" && next == "id") || w == "sessionid" {
			return true
		}
	}
	return false
}

// "pin" and "pass" have many innocent meanings (pinned chats, map pins, render
// passes), so they only count next to words that go with credentials.
func shortSecret(ws []string, i int) bool {
	if len(ws) == 1 {
		return true
	}
	if i > 0 && nearSecret[ws[i-1]] {
		return true
	}
	return i+1 < len(ws) && nearSecret[ws[i+1]]
}

var nearSecret = map[string]bool{"user": true, "enter": true, "entered": true, "old": true, "new": true, "confirm": true, "card": true, "atm": true, "login": true, "current": true,
	"correct": true, "security": true, "id": true, "code": true, "number": true, "hash": true, "input": true, "value": true, "edit": true, "et": true, "txt": true, "db": true, "admin": true,
	"account": true, "email": true, "word": true, "stored": true, "saved": true, "my": true, "text": true, "secret": true}

// secretInput is secretName for input fields, whose names often end in the
// kind of widget ("passwordField", "pin_layout").
func secretInput(s string) bool {
	ws := words(s)
	for i, w := range ws {
		if secretWords[w] && (w != "pin" && w != "pass" || shortSecret(ws, i)) {
			return true
		}
		if i+1 < len(ws) && (w == "card" && ws[i+1] == "number" || w == "credit" && ws[i+1] == "card") {
			return true
		}
	}
	return false
}

// Words after which a name describes something about the secret, not the secret.
var noSecret = map[string]bool{"field": true, "layout": true, "view": true, "button": true, "btn": true, "label": true, "hint": true, "error": true, "visible": true, "visibility": true,
	"enabled": true, "enable": true, "length": true, "count": true, "type": true, "strength": true, "dialog": true, "fragment": true, "activity": true, "listener": true, "changed": true,
	"title": true, "message": true, "required": true, "toggle": true, "icon": true, "text": false, "url": true, "screen": true, "expired": true, "expiry": true, "attempts": true,
	"provider": true, "manager": true, "helper": true, "util": true, "utils": true, "callback": true, "request": true, "policy": true, "wrong": true, "invalid": true, "reset": true,
	"state": true, "mode": true, "status": true, "name": true, "alias": true, "set": true, "exists": true, "valid": true, "validator": true, "factory": true, "builder": true, "handler": true,
	"service": true, "preference": true, "setting": true, "settings": true, "option": true, "options": true, "failed": true, "success": true, "description": true, "header": true, "min": true, "max": true}

var noToken = map[string]bool{"push": true, "fcm": true, "gcm": true, "registration": true, "window": true, "binder": true, "cancellation": true, "cancel": true, "page": true, "next": true,
	"continuation": true, "sync": true, "type": true, "url": true, "endpoint": true, "expiry": true, "expires": true, "expired": true, "count": true, "manager": true, "provider": true, "helper": true,
	"listener": true, "callback": true, "factory": true, "builder": true, "handler": true, "service": true, "parser": true, "stream": true, "error": true, "invalid": true, "required": true, "kind": true,
	"filter": true, "span": true, "syntax": true, "lock": true, "wake": true, "media": true, "name": true, "receiver": true, "job": true, "observer": true, "json": true, "end": true, "start": true}

// words splits an identifier into lower-case words.
func words(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r):
			flush()
			continue
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1]) && unicode.IsUpper(rs[i-1])):
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return out
}
