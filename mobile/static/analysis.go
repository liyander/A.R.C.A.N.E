package static

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
)

// analysis is one app under examination: package, code and what the data-flow
// rounds learned.
type analysis struct {
	b       *bundle
	man     *manifest
	p       *program
	reached *reach // reachability from the exported components

	sums    []methodSum
	called  []bool // has a call site in analyzed code
	cha     [][]*method
	own     []*method // methods outside known libraries, with code
	settled bool
	heap    slab
	fields  []*fieldSum
	panics  panicCount

	minSDK, targetSDK int
	pwdInputs         map[string]bool // "id/x" of inputs whose layout says password
	inputs            []inputField
	nscPins           []string          // hosts pinned by the network security config
	uriPaths          map[string]string // provider authority → a path seen in the code
	jsMethods         map[int32]bool    // methods callable from JavaScript
	flows             sync.Pool
}

type classKind uint16

const (
	kActivity classKind = 1 << iota
	kService
	kReceiver
	kProvider
	kFragment
	kWebClient
	kChromeClient
	kBinder
	kTrustManager
	kHostVerifier
	kResultCallback
	kFrameworkSub // extends or implements something outside the app
)

var kindOf = map[string]classKind{
	cActivity: kActivity, "Landroid/app/Service;": kService, "Landroid/content/BroadcastReceiver;": kReceiver, cProvider: kProvider,
	cFragment: kFragment, "Landroid/app/Fragment;": kFragment, "Landroid/support/v4/app/Fragment;": kFragment,
	"Landroid/webkit/WebViewClient;": kWebClient, "Landroidx/webkit/WebViewClientCompat;": kWebClient, "Landroid/webkit/WebChromeClient;": kChromeClient,
	"Landroid/os/Binder;": kBinder, "Ljavax/net/ssl/X509TrustManager;": kTrustManager, "Ljavax/net/ssl/X509ExtendedTrustManager;": kTrustManager,
	"Ljavax/net/ssl/HostnameVerifier;": kHostVerifier, "Landroidx/activity/result/ActivityResultCallback;": kResultCallback,
	// Where the support library itself was shrunk away or is missing.
	"Landroidx/appcompat/app/AppCompatActivity;": kActivity, "Landroidx/fragment/app/FragmentActivity;": kActivity, "Landroidx/activity/ComponentActivity;": kActivity,
	"Landroid/support/v7/app/AppCompatActivity;": kActivity, "Landroid/app/IntentService;": kService, "Landroidx/core/app/JobIntentService;": kService, "Landroid/preference/PreferenceActivity;": kActivity,
	"Landroid/app/ListActivity;": kActivity, "Landroidx/core/content/FileProvider;": kProvider,
}

func newAnalysis(b *bundle, man *manifest, p *program) *analysis {
	a := &analysis{b: b, man: man, p: p, minSDK: man.minSDK, targetSDK: man.targetSDK, jsMethods: map[int32]bool{}, pwdInputs: map[string]bool{}}
	a.flows.New = func() any { return &flow{a: a, p: p} }
	return a
}

func (a *analysis) prepare(ctx context.Context) error {
	p := a.p
	var exported []*component
	for _, c := range a.man.comps {
		if c.Exported && c.enabled {
			if ok, _ := a.man.attackerCanHold(c.Permission); ok || c.Type == "provider" {
				exported = append(exported, c)
			}
		}
	}
	a.reached = p.reachable(exported)
	comp := map[string]bool{}
	for _, c := range a.man.comps {
		comp[descriptor(c.class())] = true
	}

	a.sums = make([]methodSum, len(p.methods))
	a.called = make([]bool, len(p.methods))
	for _, c := range p.classes {
		if c.origin == originLib && !comp[c.name] {
			continue
		}
		p.supers(c.name, func(n string) bool {
			c.kind |= kindOf[n]
			return false
		})
		if p.callback(c) {
			c.kind |= kFrameworkSub
		}
		for _, m := range c.meths {
			if m.code > 0 {
				a.own = append(a.own, m)
			}
		}
		if c.anno > 0 {
			ann := c.methodAnnotations()
			for _, m := range c.meths {
				for _, x := range ann[m.name+m.sig()] {
					if x.typ == "Landroid/webkit/JavascriptInterface;" {
						a.jsMethods[m.id] = true
					}
				}
			}
		}
	}
	// What each reference may reach in analyzed code, and which API it is.
	a.cha = make([][]*method, len(p.refs))
	inOwn := make([]bool, len(p.methods))
	for _, m := range a.own {
		inOwn[m.id] = true
	}
	const chunk = 4096
	n := (len(p.refs) + chunk - 1) / chunk
	if err := parallel(ctx, n, func(k int) {
		for i := k * chunk; i < min((k+1)*chunk, len(p.refs)); i++ {
			r := &p.refs[i]
			r.sink = p.matchAPI(r)
			if r.target == nil && p.byName[r.cls] == nil {
				continue
			}
			var ts []*method
			if t := r.target; t != nil && (!t.virt || t.flags&(accPrivate|accFinal) != 0) {
				ts = []*method{t}
			} else {
				ts = p.overrides(r.cls, r.name, r.sig, 8)
			}
			for _, t := range ts {
				if inOwn[t.id] {
					a.cha[i] = append(a.cha[i], t)
				}
			}
		}
	}); err != nil {
		return err
	}
	for _, m := range a.own {
		for _, e := range p.edges[m.e0:m.e1] {
			for _, t := range a.cha[e.callee] {
				a.called[t.id] = true
			}
		}
	}
	a.linkFields()
	a.readLayouts(ctx)
	return ctx.Err()
}

// linkFields gives every field of the analyzed code one summary, shared by all
// references to it, whichever subclass or DEX file they go through.
func (a *analysis) linkFields() {
	type key struct{ cls, name, typ string }
	all := map[key]*fieldSum{}
	for _, d := range a.p.dexes {
		d.fieldSum = make([]*fieldSum, len(d.fields))
		for i := range d.fields {
			f := &d.fields[i]
			cls := f.cls
			for depth := 0; depth < 64; depth++ {
				c := a.p.byName[cls]
				if c == nil || c.origin == originLib {
					break
				}
				fd := c.field(f.name)
				if fd == nil || fd.typ != f.typ {
					found := false
					for _, ifc := range c.ifaces { // constants declared in interfaces
						if ic := a.p.byName[ifc]; ic != nil && ic.origin != originLib {
							if x := ic.field(f.name); x != nil && x.typ == f.typ {
								cls, found = ifc, true
								break
							}
						}
					}
					if !found {
						cls = c.super
					}
					continue
				}
				k := key{cls, f.name, f.typ}
				fs := all[k]
				if fs == nil {
					fs = &fieldSum{cls: cls, name: f.name, typ: f.typ, static: fd.flags&accStatic != 0}
					if fd.init != nil && fd.init.kind != 'A' {
						if v := initVal(fd.init, f.typ); v != nil {
							fs.v, fs.set, fs.final = v, true, fd.flags&accFinal != 0
						}
					}
					all[k] = fs
				}
				d.fieldSum[i] = fs
				break
			}
		}
	}
	a.fields = make([]*fieldSum, 0, len(all))
	for _, fs := range all {
		a.fields = append(a.fields, fs)
	}
}

func initVal(c *constVal, typ string) *val {
	switch c.kind {
	case 'I':
		return &val{k: vInt, i: c.i, j: c.i, t: typ}
	case 'S':
		return &val{k: vStr, s: c.s, t: cString}
	case 'T':
		return &val{k: vClass, s: c.s, t: "Ljava/lang/Class;"}
	case 'N':
		return &val{k: vInt, t: typ}
	}
	return nil
}

// targets returns the analyzed methods a reference may reach.
func (a *analysis) targets(r *mref) []*method { return a.cha[r.id] }

func (a *analysis) src(m *method, desc string) *source { return &source{m, desc} }

// open returns tOpen when another app can send the intent that m handles.
func (a *analysis) open(m *method) taint {
	if a.reached.component(m) != nil {
		return tOpen
	}
	return 0
}

// outcome is what one method contributes to the summaries of others.
type outcome struct {
	m      *method
	ret    *val
	retSet bool
	calls  []outCall
	puts   []outPut
	dirty  []*fieldSum
	rets   []*method
	flds   []*fieldSum
}

type outCall struct {
	t    *method
	args []*val
}

type outPut struct {
	f *fieldSum
	v *val
}

const maxRounds = 10

// solve runs the data-flow rounds until the summaries settle.
func (a *analysis) solve(ctx context.Context) error {
	work := a.own
	queued := make([]bool, len(a.p.methods))
	bot := &val{k: vBot}
	for round := 0; round < maxRounds && len(work) > 0; round++ {
		const chunk = 64
		n := (len(work) + chunk - 1) / chunk
		outs := make([][]outcome, n)
		if err := parallel(ctx, n, func(k int) {
			f := a.flows.Get().(*flow)
			for _, m := range work[k*chunk : min((k+1)*chunk, len(work))] {
				if a.guard(f, m) {
					outs[k] = append(outs[k], f.outcome())
				}
			}
			a.flows.Put(f)
		}); err != nil {
			return err
		}
		clear(queued)
		var next []*method
		add := func(id int32) {
			if !queued[id] {
				queued[id] = true
				next = append(next, a.p.methods[id])
			}
		}
		for _, chunk := range outs {
			for i := range chunk {
				o := &chunk[i]
				for _, t := range o.rets {
					s := &a.sums[t.id]
					if n := len(s.deps); n == 0 || s.deps[n-1] != o.m.id {
						if n < 4096 {
							s.deps = append(s.deps, o.m.id)
						}
					}
				}
				for _, fs := range o.flds {
					if n := len(fs.deps); n == 0 || fs.deps[n-1] != o.m.id {
						if n < 4096 {
							fs.deps = append(fs.deps, o.m.id)
						}
					}
				}
			}
		}
		for _, chunk := range outs {
			for i := range chunk {
				o := &chunk[i]
				if s := &a.sums[o.m.id]; o.retSet {
					v := o.ret
					if s.retSet {
						v = joinVal(&a.heap, s.ret, v)
					}
					if !s.retSet || v != s.ret {
						s.ret, s.retSet = v, true
						for _, d := range s.deps {
							add(d)
						}
					}
				}
				for _, c := range o.calls {
					s := &a.sums[c.t.id]
					changed := s.params == nil
					if s.params == nil {
						s.params = make([]*val, len(c.args))
						for i := range s.params {
							s.params[i] = bot
						}
					}
					for i := 0; i < len(c.args) && i < len(s.params); i++ {
						if v := joinVal(&a.heap, s.params[i], c.args[i]); v != s.params[i] {
							s.params[i], changed = v, true
						}
					}
					if changed {
						add(c.t.id)
					}
				}
				for _, p := range o.puts {
					v := p.v
					if p.f.set {
						v = joinVal(&a.heap, p.f.v, v)
					}
					if !p.f.set || v != p.f.v {
						p.f.v, p.f.set = v, true
						for _, d := range p.f.deps {
							add(d)
						}
					}
				}
				for _, fs := range o.dirty {
					if !fs.dirty {
						fs.dirty = true
						for _, d := range fs.deps {
							add(d)
						}
					}
				}
			}
		}
		work = next
	}
	for _, fs := range a.fields {
		if !fs.set && fs.static && numericType(fs.typ) { // never written: Java's default
			fs.set, fs.v = true, &val{k: vInt, t: fs.typ}
		}
	}
	a.settled = true
	return ctx.Err()
}

// guard runs the data-flow engine on one method; a defect in the engine must
// cost that method, not the analysis.
func (a *analysis) guard(f *flow, m *method) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			a.panics.Add(1)
			if debugPanics {
				panic(r)
			}
			ok = false
		}
	}()
	return f.run(m)
}

// debugPanics makes the tests fail on an engine defect instead of hiding it.
var debugPanics = false

type panicCount struct{ atomic.Int32 }

// export copies a value out of the method that produced it.
func export(v *val, keepPar bool) *val {
	if v == nil {
		return nil
	}
	n := *v
	n.def, n.fld = 0, nil
	if !keepPar {
		n.par = 0
	}
	if n.k == vSDK {
		n = val{}
	}
	if len(n.s) > 1024 && n.k == vStr {
		n.s, n.open = clip(n.s, 1024), true
	}
	if n.k == vTop && n.tt == 0 && n.par == 0 {
		return nil
	}
	return &n
}

func (f *flow) outcome() outcome {
	o := outcome{m: f.m, retSet: f.retSet}
	if f.retSet {
		o.ret = export(f.ret, true)
	}
	for i := range f.calls {
		c := &f.calls[i]
		ts := f.a.targets(c.ref)
		if len(ts) == 0 {
			continue
		}
		args := make([]*val, len(c.args))
		for k, x := range c.args {
			args[k] = export(x, false)
		}
		for _, t := range ts {
			o.calls = append(o.calls, outCall{t, args})
		}
	}
	for _, p := range f.puts {
		o.puts = append(o.puts, outPut{p.f, export(p.v, false)})
	}
	o.dirty = append(o.dirty, f.dirtied...)
	o.rets = dedupMethods(f.usedRet)
	o.flds = append(o.flds, f.usedFld...)
	return o
}

func dedupMethods(in []*method) []*method {
	if len(in) == 0 {
		return nil
	}
	out := make([]*method, 0, len(in))
	for _, m := range in {
		if len(out) == 0 || out[len(out)-1] != m {
			out = append(out, m)
		}
	}
	return out
}

// paramSource marks parameters that the platform fills with outside data.
func (a *analysis) paramSource(m *method, pos int, t string, v *val) {
	c := m.cls
	if pos == 0 || m.flags&accStatic != 0 {
		return
	}
	mark := func(tt taint, desc string) {
		v.tt |= tt
		if desc != "" && (v.src == nil || v.src.m != m) {
			v.src = a.src(m, desc)
		}
		if v.k == vBot {
			v.k = vTop
		}
	}
	if a.jsMethods[m.id] {
		if isRef(t) {
			mark(tJS|tOpen, "an argument passed from JavaScript")
		}
		return
	}
	k := c.kind
	if k == 0 || !m.virt {
		return
	}
	switch m.name {
	case "onNewIntent", "onReceive", "onStartCommand", "onBind", "onHandleIntent", "onHandleWork", "onRebind", "onUnbind", "onStart":
		if t == cIntent && k&(kActivity|kReceiver|kService) != 0 {
			mark(tIntent|a.open(m), "")
		}
	case "onActivityResult":
		if t == cIntent && k&(kActivity|kFragment) != 0 {
			mark(tIntent|tResult, "")
		}
		if t == "Ljava/lang/Object;" && k&kResultCallback != 0 { // the result of a contract
			mark(tResult|tExtra, "an activity result")
		}
	case "query", "insert", "update", "delete", "openFile", "openAssetFile", "openTypedAssetFile", "bulkInsert", "call", "openPipeHelper", "getType", "openFileHelper":
		if k&kProvider != 0 && (isRef(t) && !strings.HasPrefix(t, "Landroid/os/CancellationSignal")) {
			tt := tProvider
			if a.providerOpen(c) {
				tt |= tOpen
			}
			mark(tt, "argument "+providerArg(m.name, pos)+" of "+m.name+"()")
		}
	case "shouldOverrideUrlLoading", "shouldInterceptRequest", "onPageFinished", "onPageStarted", "onLoadResource":
		if k&kWebClient != 0 && pos >= 2 && isRef(t) && t != "Landroid/graphics/Bitmap;" {
			mark(tWeb, "the page URL")
		}
	case "onJsPrompt", "onJsAlert", "onJsConfirm", "onConsoleMessage", "onDownloadStart":
		if k&kChromeClient != 0 && pos >= 2 && t == cString {
			mark(tWeb, "a page dialog")
		}
	default:
		// The methods of a Binder that an exported service hands out.
		if k&kBinder != 0 && isRef(t) && m.name != "onTransact" && m.name[0] != '<' {
			if comp := a.reached.component(m); comp != nil && comp.Type == "service" {
				mark(tExtra|tOpen, "a binder call argument")
			}
		}
	}
}

func (a *analysis) providerOpen(c *class) bool {
	for _, comp := range a.man.comps {
		if comp.Type == "provider" && comp.Exported && descriptor(comp.class()) == c.name {
			if ok, _ := a.man.attackerCanHold(comp.readPerm); ok {
				return true
			}
			if ok, _ := a.man.attackerCanHold(comp.writePerm); ok {
				return true
			}
		}
	}
	return false
}

func providerArg(method string, pos int) string {
	names := map[string][]string{"query": {"uri", "projection", "selection", "selectionArgs", "sortOrder"}, "insert": {"uri", "values"}, "update": {"uri", "values", "selection", "selectionArgs"},
		"delete": {"uri", "selection", "selectionArgs"}, "openFile": {"uri", "mode"}, "openAssetFile": {"uri", "mode"}, "call": {"method", "arg", "extras"}}[method]
	if pos-1 < len(names) {
		return names[pos-1]
	}
	return "value"
}

// ---- Layouts ----

// inputField is a text input found in a layout.
type inputField struct {
	layout, id, hint string
	inputType        int64
	typed            bool
	password         bool
}

// readLayouts collects the text inputs of all layouts: their ids and hints say
// which values typed by the user are secret.
func (a *analysis) readLayouts(ctx context.Context) {
	for _, pt := range a.b.parts {
		if pt.res == nil {
			continue
		}
		seen := map[string]bool{}
		n := 0
		pt.res.all("layout", func(id uint32, name string, v resValue) bool {
			if ctx.Err() != nil || n > 4000 {
				return false
			}
			if v.typ != typeString {
				return true
			}
			file := pt.res.pool.get(v.data)
			if seen[file] || pt.files[file] == nil {
				return true
			}
			seen[file] = true
			n++
			raw, err := pt.read(file, 1<<20)
			if err != nil || !strings.Contains(raw, "E\x00d\x00i\x00t") && !strings.Contains(raw, "EditText") && !strings.Contains(raw, "Edit") {
				return true
			}
			doc, err := parseXML(raw)
			if err != nil {
				return true
			}
			for _, el := range doc.Elements {
				if !strings.HasSuffix(el.Name, "EditText") && !strings.HasSuffix(el.Name, "AutoCompleteTextView") && !strings.HasSuffix(el.Name, "TextInputEditText") {
					continue
				}
				f := inputField{layout: name, hint: a.b.attr(el.Attrs["hint"])}
				if rid, ok := refID(el.Attrs["id"]); ok {
					f.id = a.b.resName(rid)
				}
				if t := el.Attrs["inputType"]; t != "" {
					f.typed = true
					f.inputType = parseInt(t)
					variation, class := f.inputType&0xff0, f.inputType&0xf
					f.password = class == 1 && (variation == 0x80 || variation == 0x90 || variation == 0xe0) || class == 2 && variation == 0x10
				}
				if el.Attrs["password"] == "true" {
					f.password = true
				}
				if f.password && f.id != "" {
					a.pwdInputs[f.id] = true
				}
				a.inputs = append(a.inputs, f)
			}
			return true
		})
	}
}
