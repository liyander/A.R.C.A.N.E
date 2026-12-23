package static

import (
	"context"
	"fmt"
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// program is the code of an app: every class of every DEX file, with a call graph.
type program struct {
	dexes   []*dexFile
	classes []*class
	byName  map[string]*class
	methods []*method
	subs    map[string][]*class // direct subclasses and implementers, for classes in the app

	refs   []mref
	refIDs map[refKey]int32
	intern map[string]uint32

	edges    []edge  // grouped by caller
	callerIx []int32 // refs → start in callerEd
	callerEd []int32 // edge numbers, grouped by callee

	origins  *originFinder
	warnings []string
	packed   []string // DEX files that could not be read
}

// mref is a method reference, shared by all DEX files.
type mref struct {
	cls, name, sig string
	id             int32
	target         *method // the definition it resolves to, nil outside the app
	sink           sinkID
}

func (r *mref) String() string { return r.cls + "->" + r.name + r.sig }

type refKey struct{ cls, name, sig uint32 }

type edge struct {
	callee int32 // ref id
	caller int32 // method id
	off    uint32
	kind   uint8 // edgeCall …
}

const (
	edgeCall   = iota
	edgeStatic // reads a static field: runs the class initializer
)

func (p *program) id(s string) uint32 {
	if v, ok := p.intern[s]; ok {
		return v
	}
	v := uint32(len(p.intern))
	p.intern[s] = v
	return v
}

func (p *program) ref(cls, name, sig string) int32 {
	k := refKey{p.id(cls), p.id(name), p.id(sig)}
	if r, ok := p.refIDs[k]; ok {
		return r
	}
	r := int32(len(p.refs))
	p.refIDs[k] = r
	p.refs = append(p.refs, mref{cls: cls, name: name, sig: sig, id: r})
	return r
}

// findRef looks a reference up without adding it.
func (p *program) findRef(cls, name, sig string) (int32, bool) {
	a, ok1 := p.intern[cls]
	b, ok2 := p.intern[name]
	c, ok3 := p.intern[sig]
	if !ok1 || !ok2 || !ok3 {
		return 0, false
	}
	r, ok := p.refIDs[refKey{a, b, c}]
	return r, ok
}

func dexMember(n string) bool {
	return strings.HasSuffix(n, ".dex") && !strings.Contains(n, "/") && strings.HasPrefix(n, "classes")
}

// loadProgram parses all DEX files of the bundle and links them.
func loadProgram(ctx context.Context, b *bundle, origins *originFinder) (*program, error) {
	p := &program{byName: map[string]*class{}, subs: map[string][]*class{}, refIDs: map[refKey]int32{}, intern: map[string]uint32{}, origins: origins}
	var total int64
	for _, pt := range b.parts {
		var names []string
		for n := range pt.files {
			if dexMember(n) {
				names = append(names, n)
			}
		}
		sort.Slice(names, func(i, j int) bool { // classes.dex, classes2.dex, … classes10.dex
			if len(names[i]) != len(names[j]) {
				return len(names[i]) < len(names[j])
			}
			return names[i] < names[j]
		})
		for _, n := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if total += int64(pt.files[n].UncompressedSize64); total > maxAllDexBytes {
				p.warnings = append(p.warnings, "more DEX code than the analyzer reads; "+pt.label(n)+" was skipped")
				continue
			}
			data, err := pt.read(n, maxDexBytes)
			if err != nil {
				p.packed = append(p.packed, pt.label(n)+": "+err.Error())
				continue
			}
			ds, err := parseDEX(pt.label(n), data)
			if err != nil {
				p.packed = append(p.packed, pt.label(n)+": "+err.Error())
				continue
			}
			p.dexes = append(p.dexes, ds...)
		}
	}
	return p, p.link(ctx)
}

// parallel runs fn(0..n-1) on a few goroutines and stops early when ctx ends.
func parallel(ctx context.Context, n int, fn func(i int)) error {
	w := min(runtime.GOMAXPROCS(0), 8, n)
	if w <= 1 {
		for i := 0; i < n && ctx.Err() == nil; i++ {
			fn(i)
		}
		return ctx.Err()
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (p *program) link(ctx context.Context) error {
	loaded := make([][]*class, len(p.dexes))
	if err := parallel(ctx, len(p.dexes), func(i int) { loaded[i] = p.dexes[i].loadClasses() }); err != nil {
		return err
	}
	for i, d := range p.dexes {
		d.methRef = make([]int32, len(d.meths))
		for j, m := range d.meths {
			d.methRef[j] = p.ref(m.cls, m.name, d.protoSig(m.proto))
		}
		for _, c := range loaded[i] {
			if p.byName[c.name] != nil {
				continue // like the class loader, the first definition wins
			}
			p.byName[c.name] = c
			c.origin, c.sdk = p.origins.of(c.name)
			p.classes = append(p.classes, c)
			for _, m := range c.meths {
				m.id = int32(len(p.methods))
				m.ref = p.ref(c.name, m.name, m.sig())
				p.refs[m.ref].target = m
				p.methods = append(p.methods, m)
			}
		}
	}
	for _, c := range p.classes {
		if c.super != "" && p.byName[c.super] != nil {
			p.subs[c.super] = append(p.subs[c.super], c)
		}
		for _, i := range c.ifaces {
			if p.byName[i] != nil {
				p.subs[i] = append(p.subs[i], c)
			}
		}
	}
	for i := range p.refs {
		if r := &p.refs[i]; r.target == nil {
			r.target = p.lookupMethod(r.cls, r.name, r.sig)
		}
	}
	return p.scanCalls(ctx)
}

// lookupMethod finds the definition a call on cls reaches, up the class hierarchy.
func (p *program) lookupMethod(cls, name, sig string) *method {
	for depth := 0; depth < 64; depth++ {
		c := p.byName[cls]
		if c == nil {
			return nil
		}
		for _, m := range c.meths {
			if m.name == name && m.sig() == sig {
				return m
			}
		}
		for _, i := range c.ifaces { // default methods
			if ic := p.byName[i]; ic != nil {
				for _, m := range ic.meths {
					if m.name == name && m.code > 0 && m.sig() == sig {
						return m
					}
				}
			}
		}
		cls = c.super
	}
	return nil
}

func (c *class) method(name string) *method {
	for _, m := range c.meths {
		if m.name == name {
			return m
		}
	}
	return nil
}

func (c *class) field(name string) *fieldDef {
	for i := range c.fields {
		if c.fields[i].name == name {
			return &c.fields[i]
		}
	}
	return nil
}

// scanCalls records every call of every method.
func (p *program) scanCalls(ctx context.Context) error {
	const chunk = 2000
	n := (len(p.methods) + chunk - 1) / chunk
	parts := make([][]edge, n)
	err := parallel(ctx, n, func(k int) {
		var buf []insn
		var out []edge
		for _, m := range p.methods[k*chunk : min((k+1)*chunk, len(p.methods))] {
			m.e0 = int32(len(out))
			d := m.cls.dex
			ci, ok := d.codeItem(m.code)
			if ok {
				buf = d.decode(ci, buf[:0])
				for i := range buf {
					in := &buf[i]
					switch {
					case in.isInvoke():
						if int64(in.idx) < int64(len(d.methRef)) {
							out = append(out, edge{d.methRef[in.idx], m.id, in.off, edgeCall})
						}
					case in.op >= opSget && in.op < opSput:
						if int64(in.idx) < int64(len(d.fields)) {
							if c := p.byName[d.fields[in.idx].cls]; c != nil && c != m.cls {
								if ini := c.method("<clinit>"); ini != nil {
									out = append(out, edge{ini.ref, m.id, in.off, edgeStatic})
								}
							}
						}
					}
				}
			}
			m.e1 = int32(len(out))
		}
		parts[k] = out
	})
	if err != nil {
		return err
	}
	total := 0
	for _, x := range parts {
		total += len(x)
	}
	p.edges = make([]edge, 0, total)
	for k, x := range parts {
		base := int32(len(p.edges))
		for _, m := range p.methods[k*chunk : min((k+1)*chunk, len(p.methods))] {
			m.e0 += base
			m.e1 += base
		}
		p.edges = append(p.edges, x...)
		parts[k] = nil
	}
	// Group by callee with a counting sort.
	p.callerIx = make([]int32, len(p.refs)+1)
	for i := range p.edges {
		p.callerIx[p.edges[i].callee+1]++
	}
	for i := 1; i < len(p.callerIx); i++ {
		p.callerIx[i] += p.callerIx[i-1]
	}
	p.callerEd = make([]int32, len(p.edges))
	pos := append([]int32(nil), p.callerIx...)
	for i := range p.edges {
		c := p.edges[i].callee
		p.callerEd[pos[c]] = int32(i)
		pos[c]++
	}
	return nil
}

// callersOf visits the call sites of a reference.
func (p *program) callersOf(ref int32, fn func(e *edge) bool) {
	for _, i := range p.callerEd[p.callerIx[ref]:p.callerIx[ref+1]] {
		if !fn(&p.edges[i]) {
			return
		}
	}
}

// supers visits cls and everything it extends or implements, by name; classes
// outside the app are visited but not followed.
func (p *program) supers(cls string, fn func(name string) bool) bool {
	seen := map[string]bool{}
	queue := []string{cls}
	for len(queue) > 0 && len(seen) < 512 {
		n := queue[0]
		queue = queue[1:]
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if fn(n) {
			return true
		}
		if c := p.byName[n]; c != nil {
			queue = append(queue, c.super)
			queue = append(queue, c.ifaces...)
		}
	}
	return false
}

// isA reports whether cls is, extends or implements any of the named types.
func (p *program) isA(cls string, names ...string) bool {
	return p.supers(cls, func(n string) bool {
		for _, w := range names {
			if n == w {
				return true
			}
		}
		return false
	})
}

// overrides returns the definitions a virtual call to m may reach (class
// hierarchy analysis), at most max of them, m itself first when it has code.
func (p *program) overrides(cls, name, sig string, max int) []*method {
	var out []*method
	if m := p.lookupMethod(cls, name, sig); m != nil && m.code > 0 {
		out = append(out, m)
	}
	queue := p.subs[cls]
	seen := map[*class]bool{}
	for i := 0; i < len(queue) && len(out) < max && i < 2000; i++ {
		c := queue[i]
		if seen[c] {
			continue
		}
		seen[c] = true
		for _, m := range c.meths {
			if m.name == name && m.code > 0 && m.sig() == sig {
				out = append(out, m)
				break
			}
		}
		if s := p.subs[c.name]; len(s) > 0 {
			queue = append(queue[:len(queue):len(queue)], s...)
		}
	}
	return out
}

// ---- Reachability from exported components ----

// reach says how an attacker-visible entry point gets to each method.
type reach struct {
	from  []int32 // method id → the method it was reached from; -1 unreached, own id for an entry
	entry []int32 // method id → index into comps
	comps []*component
}

func (r *reach) component(m *method) *component {
	if r == nil || r.entry[m.id] < 0 {
		return nil
	}
	return r.comps[r.entry[m.id]]
}

// path lists the methods from the entry point to m.
func (r *reach) path(p *program, m *method) []*method {
	var out []*method
	for id := m.id; len(out) < 64; id = r.from[id] {
		out = append(out, p.methods[id])
		if r.from[id] == id || r.from[id] < 0 {
			break
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// describe is "exported activity com.x.Foo: onCreate → load".
func (r *reach) describe(p *program, m *method) string {
	c := r.component(m)
	if c == nil {
		return ""
	}
	steps := r.path(p, m)
	var names []string
	for _, s := range steps {
		n := s.name
		if javaName(s.cls.name) != c.class() {
			cn := javaName(s.cls.name)
			n = cn[strings.LastIndexByte(cn, '.')+1:] + "." + n
		}
		names = append(names, n)
	}
	if len(names) > 5 {
		names = append(append(names[:2:2], "…"), names[len(names)-2:]...)
	}
	return fmt.Sprintf("exported %s %s: %s", c.Type, c.Name, strings.Join(names, " → "))
}

// reachable walks the call graph from the lifecycle methods of the components.
// A class that is instantiated on the way counts as reached with all the
// methods the framework could call back (listeners, runnables, lambdas).
// Library code is not entered.
func (p *program) reachable(comps []*component) *reach {
	r := &reach{from: make([]int32, len(p.methods)), entry: make([]int32, len(p.methods)), comps: comps}
	for i := range r.from {
		r.from[i], r.entry[i] = -1, -1
	}
	var queue []int32
	visit := func(m *method, from int32, comp int32) {
		if r.from[m.id] >= 0 || m.code == 0 || m.cls.origin == originLib && from != m.id {
			return
		}
		r.from[m.id], r.entry[m.id] = from, comp
		queue = append(queue, m.id)
	}
	for i, c := range comps {
		cls := p.byName[descriptor(c.class())]
		for depth := 0; cls != nil && depth < 16; depth++ {
			if depth > 0 && cls.origin == originLib {
				break
			}
			for _, m := range cls.meths {
				if m.virt && m.flags&accPrivate == 0 || m.name == "<init>" || m.name == "<clinit>" {
					if p.lookupMethod(descriptor(c.class()), m.name, m.sig()) == m || m.name[0] == '<' {
						visit(m, m.id, int32(i))
					}
				}
			}
			cls = p.byName[cls.super]
		}
		for h := 0; h < len(queue); h++ {
			id := queue[h]
			m := p.methods[id]
			for _, e := range p.edges[m.e0:m.e1] {
				ref := &p.refs[e.callee]
				t := ref.target
				if t == nil || t.cls.origin == originLib && t.code > 0 {
					continue
				}
				if t.name == "<init>" || t.name == "<clinit>" && e.kind == edgeStatic {
					visit(t, id, int32(i))
					if ref.name == "<init>" && ref.cls == m.cls.super && m.name == "<init>" {
						continue // super(…), not a new object
					}
					for depth, c := 0, t.cls; c != nil && c.origin != originLib && depth < 8; depth, c = depth+1, p.byName[c.super] {
						if !p.callback(c) {
							continue
						}
						for _, cm := range c.meths {
							if cm.virt && cm.flags&accPrivate == 0 {
								visit(cm, id, int32(i))
							}
						}
					}
					continue
				}
				if t.code > 0 {
					visit(t, id, int32(i))
				}
				if t.virt && t.flags&(accFinal|accPrivate) == 0 {
					for _, o := range p.overrides(ref.cls, ref.name, ref.sig, 12) {
						visit(o, id, int32(i))
					}
				}
			}
		}
		queue = queue[:0]
	}
	return r
}

// callback reports whether something outside the app's code may call into c:
// it extends or implements a type the app does not define itself. Components are
// started by intents, so creating one is not a call into it.
func (p *program) callback(c *class) bool {
	ext := func(n string) bool {
		if n == "" || n == "Ljava/lang/Object;" || n == "Ljava/io/Serializable;" || n == "Landroid/os/Parcelable;" || n == "Ljava/lang/Enum;" || n == "Ljava/lang/Cloneable;" {
			return false
		}
		s := p.byName[n]
		return s == nil || s.origin == originLib
	}
	if ext(c.super) {
		return true
	}
	for _, i := range c.ifaces {
		if ext(i) {
			return true
		}
	}
	return false
}

// ---- What one method uses ----

// methodUse is the constants, calls and field accesses of one method.
type methodUse struct {
	Strings []string
	Ints    []int64
	Calls   []string
	Reads   []string
	Writes  []string
}

func (p *program) use(m *method) methodUse {
	var u methodUse
	d := m.cls.dex
	ci, ok := d.codeItem(m.code)
	if !ok {
		return u
	}
	for _, in := range d.decode(ci, nil) {
		switch {
		case in.op == opConstString || in.op == opConstStringJ:
			u.Strings = append(u.Strings, d.str(in.idx))
		case in.op >= opConst4 && in.op <= opConstWideHigh:
			u.Ints = append(u.Ints, in.lit)
		case in.isInvoke():
			u.Calls = append(u.Calls, d.methName(in.idx))
		case in.op >= opIget && in.op < opIput, in.op >= opSget && in.op < opSput:
			u.Reads = append(u.Reads, d.fieldName(in.idx))
		case in.op >= opIput && in.op < opSget, in.op >= opSput && in.op <= opSputShort:
			u.Writes = append(u.Writes, d.fieldName(in.idx))
		}
	}
	return u
}

// where names a member of the bundle by its base name.
func where(n string) string { return path.Base(n) }
