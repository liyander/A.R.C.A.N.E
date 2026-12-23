package static

import (
	"strings"
)

// The data-flow engine. It interprets a method over abstract values: constants,
// object identities, and where a value came from ("taint"). Values cross
// methods through summaries (parameters, return values, fields) that are
// computed in rounds until they settle. It is an approximation built to find
// leads: it follows no aliases beyond registers and fields.

type vkind uint8

const (
	vTop   vkind = iota // nothing known about the value itself
	vBot                // not computed yet
	vInt                // integer: bits always set in i, bits possibly set in j; constant when equal
	vStr                // string: s is its text, with {} where part of it is unknown (open)
	vClass              // class literal: s is the descriptor
	vObj                // object of type t
	vArr                // array with constant content s and length i
	vSDK                // Build.VERSION.SDK_INT
)

type taint uint32

const (
	tIntent   taint = 1 << iota // an incoming Intent, or its extras Bundle
	tExtra                      // read from an incoming Intent, binder call or activity result
	tOpen                       // … that any installed app can send
	tResult                     // came back from another app through onActivityResult
	tProvider                   // argument of a content provider call
	tJS                         // passed in by JavaScript
	tWeb                        // URL or content of a web page
	tFileName                   // a file name another app chose
	tZip                        // name of an archive entry
	tUser                       // typed by the user
	tSecret                     // looks like a password, token or similar
	tRandom                     // java.util.Random, Math.random
	tClock                      // the current time
	tExtDir                     // path on shared storage
	tCert                       // the app's own signing certificate, which is public
	tStorage                    // read from a file on shared storage or a preference
	tDevID                      // device identifier
	tSafe                       // SecureRandom output
	tNet                        // received from the network

	tUntrusted = tExtra | tProvider | tJS | tWeb | tFileName | tZip | tResult
	tWeakRand  = tRandom | tClock
)

var taintNames = []struct {
	t taint
	n string
}{{tJS, "JavaScript"}, {tProvider, "a content provider argument"}, {tFileName, "a file name chosen by another app"}, {tZip, "an archive entry name"},
	{tResult, "an activity result"}, {tWeb, "a web page"}, {tExtra, "an incoming intent"}, {tUser, "user input"}, {tCert, "the app's signing certificate"},
	{tRandom, "java.util.Random"}, {tClock, "the clock"}, {tExtDir, "shared storage"}, {tSecret, "sensitive data"}}

func (t taint) String() string {
	for _, n := range taintNames {
		if t&n.t != 0 {
			return n.n
		}
	}
	return "unknown data"
}

// source is where tainted data entered, for evidence.
type source struct {
	m    *method
	desc string // `getStringExtra("url")`
}

func (s *source) String() string {
	if s == nil {
		return ""
	}
	return s.desc + " in " + s.m.String()
}

type val struct {
	k    vkind
	open bool // vStr: contains {} placeholders
	def  int32
	i, j int64
	s    string // text, class name, array content, or the resource name of a view
	t    string // type descriptor
	tt   taint
	par  uint32 // parameters that flow into this value, by position
	src  *source
	fld  *fieldSum
}

func (v *val) taint() taint {
	if v == nil {
		return 0
	}
	return v.tt
}

// constInt returns a constant integer.
func (v *val) constInt() (int64, bool) {
	if v != nil && v.k == vInt && v.i == v.j {
		return v.i, true
	}
	return 0, false
}

// constStr returns a fully known string.
func (v *val) constStr() (string, bool) {
	if v != nil && v.k == vStr && !v.open {
		return v.s, true
	}
	return "", false
}

// template returns a string that is at least partly known.
func (v *val) template() string {
	if v != nil && v.k == vStr {
		return v.s
	}
	return ""
}

func (v *val) isNull() bool {
	i, ok := v.constInt()
	return ok && i == 0
}

func (v *val) typ() string {
	if v == nil {
		return ""
	}
	return v.t
}

const maxText = 4096

func joinVal(sl *slab, a, b *val) *val {
	if a == b {
		return a
	}
	if a == nil || b == nil {
		x := a
		if a == nil {
			x = b
		}
		if x.tt == 0 && x.par == 0 {
			return nil
		}
		if x.k == vTop && x.def == 0 && x.fld == nil {
			return x
		}
		r := sl.new()
		*r = val{t: x.t, tt: x.tt, par: x.par, src: x.src}
		return r
	}
	var r val
	aBot, bBot := a.k == vBot, b.k == vBot
	aNull, bNull := a.isNull(), b.isNull()
	switch {
	case aBot || aNull && (b.k == vObj || b.k == vStr || b.k == vArr || b.k == vClass || b.k == vTop && b.t != ""):
		r = *b
	case bBot || bNull && (a.k == vObj || a.k == vStr || a.k == vArr || a.k == vClass || a.k == vTop && a.t != ""):
		r = *a
	case a.k == vInt && b.k == vInt:
		r = val{k: vInt, i: a.i & b.i, j: a.j | b.j, t: a.t}
	case a.k == vObj && b.k == vObj: // i and j are state bits, as for integers
		r = val{k: vObj, i: a.i & b.i, j: a.j | b.j}
		if a.s == b.s {
			r.s = a.s
		}
	case a.k == b.k && a.s == b.s && a.open == b.open && (a.k != vArr || a.i == b.i):
		r = val{k: a.k, s: a.s, open: a.open, i: a.i, j: a.j}
	}
	if r.def == 0 && a.def == b.def {
		r.def = a.def
	}
	if r.t == "" && a.t == b.t {
		r.t = a.t
	}
	if a.fld == b.fld {
		r.fld = a.fld
	}
	r.tt, r.par = a.tt|b.tt, a.par|b.par
	r.src = a.src
	if r.src == nil {
		r.src = b.src
	}
	if r == *a {
		return a
	}
	if r == *b {
		return b
	}
	n := sl.new()
	*n = r
	return n
}

// slab hands out values in blocks; it is reset between methods.
type slab struct {
	blocks [][]val
	b, n   int
}

const slabSize = 512

func (s *slab) new() *val {
	if s.b >= len(s.blocks) {
		s.blocks = append(s.blocks, make([]val, slabSize))
	}
	v := &s.blocks[s.b][s.n]
	if s.n++; s.n == slabSize {
		s.b, s.n = s.b+1, 0
	}
	return v
}

func (s *slab) reset() {
	if len(s.blocks) > 64 {
		s.blocks = s.blocks[:64]
	}
	s.b, s.n = 0, 0
}

// ---- Summaries ----

type methodSum struct {
	params []*val // joined over the call sites seen so far
	ret    *val
	retSet bool
	deps   []int32 // methods that used ret
}

type fieldSum struct {
	cls, name, typ string
	v              *val
	set            bool
	static         bool
	final          bool // static final with a compile-time value
	dirty          bool // its array content is changed somewhere
	deps           []int32
}

// call is one invocation with the abstract values passed.
type call struct {
	ref    *mref
	in     *insn
	i      int    // instruction index
	args   []*val // logical arguments; the receiver first unless static
	params []string
	static bool
	ret    *val
	def    int32
}

// arg returns the n-th declared parameter (0 is the first after the receiver).
func (c *call) arg(n int) *val {
	if !c.static {
		n++
	}
	if n < len(c.args) {
		return c.args[n]
	}
	return nil
}

func (c *call) recv() *val {
	if c.static || len(c.args) == 0 {
		return nil
	}
	return c.args[0]
}

// param finds the first parameter of the given type.
func (c *call) param(typ string) *val {
	for i, t := range c.params {
		if t == typ {
			return c.arg(i)
		}
	}
	return nil
}

type fieldPut struct {
	f   *fieldSum
	v   *val
	in  *insn
	obj *val
}

type block struct {
	start, end int32 // instruction indexes
	succ       []int32
	handlers   []int32
	in         []*val
	seen, work bool
}

// flow holds the state of one method's analysis; a worker reuses it.
type flow struct {
	a  *analysis
	p  *program
	m  *method
	d  *dexFile
	ci codeItem
	sl slab

	ins    []insn
	at     []int32 // code unit → instruction index
	blocks []block
	st     []*val

	// results of the final pass
	collect  bool
	calls    []call
	puts     []fieldPut
	dirtied  []*fieldSum
	ret      *val
	retSet   bool
	throws   int
	returns  int
	branches int
	usedRet  []*method
	usedFld  []*fieldSum
	argBuf   []*val
	regBuf   []uint32
	linear   bool
	storedIn map[int32][]*fieldSum // object → fields it was stored in
	calledBy map[int32][]int32     // object → calls (indexes) on it, built on demand
}

const (
	maxFlowUnits  = 60000   // methods larger than this are generated tables
	maxFlowStates = 1 << 21 // registers × blocks
)

// run analyzes one method. It returns false when the method has no code.
func (f *flow) run(m *method) bool {
	f.m, f.d = m, m.cls.dex
	f.sl.reset()
	f.calls, f.puts, f.dirtied = f.calls[:0], f.puts[:0], f.dirtied[:0]
	f.usedRet, f.usedFld = f.usedRet[:0], f.usedFld[:0]
	f.ret, f.retSet, f.throws, f.returns, f.branches = nil, false, 0, 0, 0
	f.storedIn, f.calledBy = nil, nil
	ci, ok := f.d.codeItem(m.code)
	if !ok || ci.units > maxFlowUnits || ci.regs < ci.ins {
		return false
	}
	f.ci = ci
	f.ins = f.d.decode(ci, f.ins[:0])
	if len(f.ins) == 0 {
		return false
	}
	f.buildBlocks()
	n := ci.regs + 1 // the last slot holds the result of an invoke
	if cap(f.st) < n {
		f.st = make([]*val, n)
	}
	f.st = f.st[:n]
	entry := make([]*val, n)
	f.enter(entry)
	f.blocks[0].in = entry
	f.collect = false
	if n*len(f.blocks) > maxFlowStates {
		// Too large to track per block: one straight pass over the code.
		copy(f.st, entry)
		f.collect = true
		for i := range f.ins {
			f.step(i)
		}
		return true
	}
	work := []int32{0}
	f.blocks[0].work = true
	steps := 0
	limit := 40*len(f.ins) + 4000
	for len(work) > 0 && steps < limit {
		// The lowest block first approximates reverse post-order.
		k := 0
		for i := range work {
			if work[i] < work[k] {
				k = i
			}
		}
		b := work[k]
		work[k] = work[len(work)-1]
		work = work[:len(work)-1]
		f.blocks[b].work = false
		f.blocks[b].seen = true
		steps += int(f.blocks[b].end-f.blocks[b].start) + 1
		f.runBlock(b, func(to int32, st []*val) {
			t := &f.blocks[to]
			if t.in == nil {
				t.in = append([]*val(nil), st...)
			} else {
				changed := false
				for r := range st {
					if x := joinVal(&f.sl, t.in[r], st[r]); x != t.in[r] {
						t.in[r], changed = x, true
					}
				}
				if !changed {
					return
				}
			}
			if !t.work {
				t.work = true
				work = append(work, to)
			}
		})
	}
	f.collect = true
	for b := range f.blocks {
		if f.blocks[b].seen {
			f.runBlock(int32(b), nil)
		}
	}
	return true
}

func (f *flow) runBlock(b int32, out func(int32, []*val)) {
	bl := &f.blocks[b]
	copy(f.st, bl.in)
	if len(bl.handlers) > 0 && out != nil {
		for _, h := range bl.handlers {
			out(h, f.st)
		}
	}
	for i := bl.start; i < bl.end; i++ {
		f.step(int(i))
		if out != nil && len(bl.handlers) > 0 && f.writes(&f.ins[i]) {
			for _, h := range bl.handlers {
				out(h, f.st)
			}
		}
	}
	if out == nil {
		return
	}
	last := &f.ins[bl.end-1]
	if len(bl.succ) == 2 && last.op >= opIfEq && last.op <= opIfLez {
		if taken, known := f.decide(last); known {
			// succ[0] falls through, succ[1] is the branch target
			i := 0
			if taken {
				i = 1
			}
			out(bl.succ[i], f.st)
			return
		}
	}
	for _, s := range bl.succ {
		out(s, f.st)
	}
}

func (f *flow) writes(in *insn) bool {
	return in.op != opNop && in.op < opGoto || in.op >= opAget && in.op < opAput || in.op >= opIget && in.op < opIput || in.op >= opSget && in.op < opSput || in.isInvoke()
}

// decide evaluates a branch whose operands are known: constants, or the SDK
// level against the app's minimum.
func (f *flow) decide(in *insn) (taken, known bool) {
	a := f.st[in.a]
	var y int64
	op := in.op
	if op < 0x38 { // two registers
		b := f.st[in.b]
		if c, ok := b.constInt(); ok {
			y = c
		} else if c, ok := a.constInt(); ok && b != nil && b.k == vSDK {
			a, y = b, c
			op = [...]uint8{0x32, 0x33, 0x36, 0x37, 0x34, 0x35}[op-0x32] // mirror the comparison
		} else {
			return false, false
		}
	} else {
		op -= 6
	}
	if a != nil && a.k == vSDK {
		min := int64(f.a.minSDK)
		if min <= 0 {
			return false, false
		}
		switch op {
		case 0x34: // sdk < y
			if y <= min {
				return false, true
			}
		case 0x35: // sdk >= y
			if y <= min {
				return true, true
			}
		case 0x36: // sdk > y
			if y < min {
				return true, true
			}
		case 0x37: // sdk <= y
			if y < min {
				return false, true
			}
		}
		return false, false
	}
	x, ok := a.constInt()
	if !ok || a.def != 0 && a.k != vInt {
		return false, false
	}
	switch op {
	case 0x32:
		return x == y, true
	case 0x33:
		return x != y, true
	case 0x34:
		return x < y, true
	case 0x35:
		return x >= y, true
	case 0x36:
		return x > y, true
	}
	return x <= y, true
}

func (f *flow) buildBlocks() {
	n := len(f.ins)
	units := f.ci.units
	if cap(f.at) < units+1 {
		f.at = make([]int32, units+1)
	}
	f.at = f.at[:units+1]
	for i := range f.at {
		f.at[i] = -1
	}
	for i := range f.ins {
		f.at[f.ins[i].off] = int32(i)
	}
	lead := make([]bool, n+1)
	lead[0] = true
	target := func(off int64) int32 {
		if off < 0 || off >= int64(units) {
			return -1
		}
		return f.at[off]
	}
	mark := func(off int64) {
		if t := target(off); t >= 0 {
			lead[t] = true
		}
	}
	budget := maxSwitchTargets
	sw := map[int][]uint32{}
	for i := range f.ins {
		in := &f.ins[i]
		switch {
		case in.op >= opGoto && in.op <= opGoto32:
			mark(in.lit)
			lead[i+1] = true
		case in.op >= opIfEq && in.op <= opIfLez:
			mark(in.lit)
			lead[i+1] = true
			f.branches++
		case in.op == opPackedSwitch || in.op == opSparseSwitch:
			_, ts := f.d.switchTargets(f.ci, in)
			if budget -= len(ts); budget >= 0 {
				sw[i] = ts
				for _, t := range ts {
					mark(int64(t))
				}
			}
			lead[i+1] = true
			f.branches++
		case in.op == opThrow || in.op >= opReturnVoid && in.op <= opReturnObj:
			lead[i+1] = true
		}
	}
	tries := f.d.tryBlocks(f.ci)
	for _, t := range tries {
		mark(int64(t.start))
		mark(int64(t.end))
		for _, h := range t.handlers {
			mark(int64(h.addr))
		}
	}
	f.blocks = f.blocks[:0]
	blockOf := make([]int32, n)
	for i := 0; i < n; i++ {
		if lead[i] {
			f.blocks = append(f.blocks, block{start: int32(i)})
		}
		blockOf[i] = int32(len(f.blocks) - 1)
	}
	for b := range f.blocks {
		end := int32(n)
		if b+1 < len(f.blocks) {
			end = f.blocks[b+1].start
		}
		bl := &f.blocks[b]
		bl.end = end
		add := func(off int64) {
			if t := target(off); t >= 0 {
				bl.succ = append(bl.succ, blockOf[t])
			}
		}
		next := func() {
			if int(end) < n {
				bl.succ = append(bl.succ, int32(b+1))
			}
		}
		last := &f.ins[end-1]
		switch {
		case last.op >= opGoto && last.op <= opGoto32:
			add(last.lit)
		case last.op >= opIfEq && last.op <= opIfLez:
			next()
			add(last.lit)
		case last.op == opPackedSwitch || last.op == opSparseSwitch:
			next()
			seen := map[uint32]bool{}
			for _, t := range sw[int(end-1)] {
				if !seen[t] {
					seen[t] = true
					add(int64(t))
				}
			}
		case last.op == opThrow || last.op >= opReturnVoid && last.op <= opReturnObj:
		default:
			next()
		}
	}
	for _, t := range tries {
		for b := range f.blocks {
			off := f.ins[f.blocks[b].start].off
			if off < t.start || off >= t.end {
				continue
			}
			for _, h := range t.handlers {
				if x := target(int64(h.addr)); x >= 0 {
					bl := &f.blocks[b]
					dup := false
					for _, e := range bl.handlers {
						dup = dup || e == blockOf[x]
					}
					if !dup && len(bl.handlers) < 32 {
						bl.handlers = append(bl.handlers, blockOf[x])
					}
				}
			}
		}
	}
}

// enter sets up the parameter registers.
func (f *flow) enter(st []*val) {
	r := f.ci.regs - f.ci.ins
	sum := &f.a.sums[f.m.id]
	pos := 0
	put := func(t string, isThis bool) {
		if r >= f.ci.regs {
			return
		}
		v := f.sl.new()
		*v = val{t: t, def: int32(-1 - pos)}
		if pos < 32 {
			v.par = 1 << pos
		}
		if isThis {
			v.k = vObj
		} else {
			if sum.params == nil {
				if f.a.called[f.m.id] && !f.a.settled {
					v.k = vBot
				}
			} else if pos < len(sum.params) && sum.params[pos] != nil {
				q := *sum.params[pos]
				q.def, q.par = v.def, v.par
				if q.t == "" || q.t == "Ljava/lang/Object;" {
					q.t = t
				}
				if q.k == vBot && f.a.settled {
					q.k = vTop
				}
				*v = q
			}
			f.a.paramSource(f.m, pos, t, v)
		}
		st[r] = v
		r++
		if t == "J" || t == "D" {
			r++
		}
		pos++
	}
	if f.m.flags&accStatic == 0 {
		put(f.m.cls.name, true)
	}
	for _, t := range f.m.params() {
		put(t, false)
	}
}

func (f *flow) reg(r uint32) *val {
	if int64(r) < int64(f.ci.regs) {
		return f.st[r]
	}
	return nil
}

func (f *flow) set(r uint32, v *val) {
	if int64(r) < int64(f.ci.regs) {
		f.st[r] = v
	}
}

func (f *flow) mk(v val) *val {
	n := f.sl.new()
	*n = v
	return n
}

// replace swaps every register that holds the same object for its new state.
func (f *flow) replace(old, nv *val) {
	if old == nil {
		return
	}
	for r, v := range f.st {
		if v == old || v != nil && old.def != 0 && v.def == old.def {
			f.st[r] = nv
		}
	}
}

// touch forgets the constant content of an array that is about to be changed.
func (f *flow) touch(v *val) {
	if v == nil {
		return
	}
	if f.collect && (v.k == vArr || strings.HasPrefix(v.t, "[")) {
		if v.fld != nil {
			f.dirtied = append(f.dirtied, v.fld)
		}
		f.dirtied = append(f.dirtied, f.storedIn[v.def]...)
	}
	if v.k == vArr {
		n := *v
		n.k, n.s = vObj, ""
		f.replace(v, f.mk(n))
	}
}

func (f *flow) step(i int) {
	in := &f.ins[i]
	def := int32(i + 1)
	switch op := in.op; {
	case op == opNop:
	case op <= 0x09: // moves
		f.set(in.a, f.reg(in.b))
	case op >= opMoveResult && op <= opMoveResultObj:
		f.set(in.a, f.st[f.ci.regs])
	case op == opMoveException:
		f.set(in.a, f.mk(val{k: vObj, t: "Ljava/lang/Throwable;", def: def}))
	case op >= opReturnVoid && op <= opReturnObj:
		if f.collect {
			f.returns++
			if op != opReturnVoid {
				v := f.reg(in.a)
				if !f.retSet {
					f.ret, f.retSet = v, true
				} else {
					f.ret = joinVal(&f.sl, f.ret, v)
				}
			}
		}
	case op >= opConst4 && op <= opConstWideHigh:
		f.set(in.a, f.mk(val{k: vInt, i: in.lit, j: in.lit}))
	case op == opConstString || op == opConstStringJ:
		s := f.d.str(in.idx)
		v := val{k: vStr, s: s, t: "Ljava/lang/String;"}
		if strings.HasPrefix(s, "/sdcard") || strings.HasPrefix(s, "/storage/emulated") || strings.HasPrefix(s, "/mnt/sdcard") {
			v.tt = tExtDir
		}
		f.set(in.a, f.mk(v))
	case op == opConstClass:
		f.set(in.a, f.mk(val{k: vClass, s: f.d.typ(in.idx), t: "Ljava/lang/Class;"}))
	case op == opCheckCast:
		if v := f.reg(in.a); v != nil {
			t := f.d.typ(in.idx)
			if v.t != t && (v.k != vObj || v.t == "" || v.def == 0 || !f.p.isA(v.t, t)) {
				n := *v
				n.t = t
				f.set(in.a, f.mk(n))
			}
		} else {
			f.set(in.a, f.mk(val{t: f.d.typ(in.idx)}))
		}
	case op == opInstanceOf || op == opArrayLength:
		if v := f.reg(in.b); op == opArrayLength && v != nil && v.k == vArr {
			f.set(in.a, f.mk(val{k: vInt, i: v.i, j: v.i}))
		} else {
			f.set(in.a, nil)
		}
	case op == opNewInstance:
		f.set(in.a, f.mk(val{k: vObj, t: f.d.typ(in.idx), def: def}))
	case op == opNewArray:
		t := f.d.typ(in.idx)
		v := val{k: vObj, t: t, def: def}
		if n, ok := f.reg(in.b).constInt(); ok && n >= 0 && n <= 4096 && (t == "[B" || t == "[C") {
			v.k, v.i, v.s = vArr, n, strings.Repeat("\x00", int(n))
		}
		f.set(in.a, f.mk(v))
	case op == opFilledNewArray || op == opFilledNewArrayR:
		v := val{k: vObj, t: f.d.typ(in.idx), def: def}
		f.regBuf = in.args(f.regBuf)
		for _, r := range f.regBuf {
			if x := f.reg(r); x != nil {
				v.tt |= x.tt &^ tIntent
				v.par |= x.par
				if v.src == nil {
					v.src = x.src
				}
			}
		}
		f.st[f.ci.regs] = f.mk(v)
	case op == opFillArrayData:
		if v := f.reg(in.a); v != nil {
			raw, w := f.d.arrayData(f.ci, in)
			n := *v
			if w == 1 && len(raw) <= 1<<16 {
				n.k, n.s, n.i = vArr, raw, int64(len(raw))
			} else {
				n.k, n.s = vObj, ""
			}
			f.replace(v, f.mk(n))
		}
	case op == opThrow:
		f.throws++
	case op >= 0x2d && op <= 0x31: // comparisons
		f.set(in.a, nil)
	case op >= opAget && op < opAput:
		arr := f.reg(in.b)
		var v *val
		if arr != nil && (op == opAgetObj || arr.tt != 0) {
			v = f.mk(val{t: strings.TrimPrefix(arr.t, "["), tt: arr.tt, par: arr.par, src: arr.src})
			if op != opAgetObj {
				v.t = ""
			}
		}
		f.set(in.a, v)
	case op >= opAput && op <= opAputShort:
		f.arrayPut(in)
	case op >= opIget && op < opIput:
		f.set(in.a, f.fieldGet(in, f.reg(in.b), def))
	case op >= opIput && op < opSget:
		f.fieldPut(in, f.reg(in.a), f.reg(in.b))
	case op >= opSget && op < opSput:
		f.set(in.a, f.fieldGet(in, nil, def))
	case op >= opSput && op <= opSputShort:
		f.fieldPut(in, f.reg(in.a), nil)
	case in.isInvoke():
		f.invoke(i, in, def)
	case op == opInvokeCustom || op == opInvokeCustomR:
		f.st[f.ci.regs] = nil
	case op >= 0x7b && op <= 0x8f: // conversions
		if c, ok := f.reg(in.b).constInt(); ok && op >= 0x81 {
			switch op {
			case 0x84, 0x81:
			case 0x8d:
				c = int64(int8(c))
			case 0x8e:
				c = int64(uint16(c))
			case 0x8f:
				c = int64(int16(c))
			}
			f.set(in.a, f.mk(val{k: vInt, i: c, j: c}))
		} else {
			f.set(in.a, numeric(f, f.reg(in.b), nil))
		}
	case op >= 0x90 && op <= 0xaf:
		f.set(in.a, f.arith(op, f.reg(in.b), f.reg(in.c)))
	case op >= 0xb0 && op <= 0xcf:
		f.set(in.a, f.arith(op-0x20, f.reg(in.a), f.reg(in.b)))
	case op >= 0xd0 && op <= 0xe2:
		// lit16: add rsub mul div rem and or xor; lit8 adds shl shr ushr
		k := op - 0xd0
		if op >= 0xd8 {
			k = op - 0xd8
		}
		lit := val{k: vInt, i: in.lit, j: in.lit}
		if k == 1 { // reversed subtraction
			f.set(in.a, f.arith(0x91, &lit, f.reg(in.b)))
		} else {
			f.set(in.a, f.arith(0x90+k, f.reg(in.b), &lit))
		}
	}
}

// numeric carries only what a number can still tell: that it is random or a clock value.
func numeric(f *flow, a, b *val) *val {
	t := (a.taint() | b.taint()) & (tWeakRand | tSafe)
	if t == 0 {
		return nil
	}
	src := (*source)(nil)
	for _, v := range []*val{a, b} {
		if v != nil && src == nil && v.tt&tWeakRand != 0 {
			src = v.src
		}
	}
	return f.mk(val{tt: t, src: src})
}

func (f *flow) arith(op uint8, a, b *val) *val {
	if op >= 0xa6 { // floating point
		return numeric(f, a, b)
	}
	kind := (op - 0x90) % 11
	x, xo := a.constInt()
	y, yo := b.constInt()
	var r int64
	if xo && yo {
		switch kind {
		case 0:
			r = x + y
		case 1:
			r = x - y
		case 2:
			r = x * y
		case 3, 4:
			if y == 0 || y == -1 {
				return nil
			}
			if kind == 3 {
				r = x / y
			} else {
				r = x % y
			}
		case 5:
			r = x & y
		case 6:
			r = x | y
		case 7:
			r = x ^ y
		case 8:
			r = x << (uint64(y) & 63)
		case 9:
			r = x >> (uint64(y) & 63)
		case 10:
			r = int64(uint64(uint32(x)) >> (uint64(y) & 31))
		}
		if op < 0x9b {
			r = int64(int32(r))
		}
		return f.mk(val{k: vInt, i: r, j: r})
	}
	// Bits known to be set, or to be clear, survive an unknown operand.
	bits := func(v *val) (int64, int64) {
		if v != nil && v.k == vInt {
			return v.i, v.j
		}
		return 0, -1
	}
	if kind == 5 || kind == 6 {
		am, ay := bits(a)
		bm, by := bits(b)
		if kind == 5 {
			return f.mk(val{k: vInt, i: am & bm, j: ay & by})
		}
		return f.mk(val{k: vInt, i: am | bm, j: ay | by})
	}
	return numeric(f, a, b)
}

func (f *flow) arrayPut(in *insn) {
	arr, x := f.reg(in.b), f.reg(in.a)
	if arr == nil {
		return
	}
	if arr.k == vArr {
		idx, ok1 := f.reg(in.c).constInt()
		c, ok2 := x.constInt()
		if ok1 && ok2 && idx >= 0 && idx < int64(len(arr.s)) && len(arr.s) <= 256 {
			n := *arr
			b := []byte(arr.s)
			b[idx] = byte(c)
			n.s = string(b)
			f.replace(arr, f.mk(n))
			return
		}
		f.touch(arr)
		return
	}
	if x != nil && x.tt&^arr.tt&^tIntent != 0 {
		n := *arr
		n.tt |= x.tt &^ tIntent
		n.par |= x.par
		if n.src == nil {
			n.src = x.src
		}
		f.replace(arr, f.mk(n))
	}
}

func (f *flow) fieldGet(in *insn, obj *val, def int32) *val {
	if int64(in.idx) >= int64(len(f.d.fields)) {
		return nil
	}
	fd := &f.d.fields[in.idx]
	if fd.name == "SDK_INT" && fd.cls == "Landroid/os/Build$VERSION;" {
		return f.mk(val{k: vSDK})
	}
	fs := f.d.fieldSum[in.idx]
	if fs == nil {
		v := val{t: fd.typ, s: "", def: def}
		if obj != nil && obj.tt != 0 {
			v.tt, v.src = obj.tt&^tIntent, obj.src
		}
		if fd.name == "signatures" && fd.cls == "Landroid/content/pm/PackageInfo;" {
			v.tt |= tCert
			v.src = &source{f.m, "PackageInfo.signatures"}
		}
		if fd.cls == "Landroid/provider/Settings$Secure;" || v.tt != 0 || fd.typ[0:min(1, len(fd.typ))] == "L" {
			if in.op >= opSget && in.op < opSput { // a constant of another class, such as ALLOW_ALL_HOSTNAME_VERIFIER
				v.k, v.s = vObj, fd.cls+"->"+fd.name
			}
			return f.mk(v)
		}
		return nil
	}
	if f.collect {
		f.usedFld = append(f.usedFld, fs)
	}
	v := val{t: fd.typ, fld: fs, def: def}
	if fs.set {
		if fs.v != nil {
			v = *fs.v
			v.fld, v.def = fs, def
			if v.t == "" {
				v.t = fd.typ
			}
			if v.k == vArr && fs.dirty {
				v.k, v.s = vObj, ""
			}
		}
	} else if !f.a.settled {
		v.k = vBot
	}
	if secretName(fd.name) && !numericType(fd.typ) {
		if v.tt&tSecret == 0 && v.src == nil {
			v.src = f.a.src(f.m, "field "+fd.name)
		}
		v.tt |= tSecret
	}
	return f.mk(v)
}

func numericType(t string) bool { return len(t) == 1 }

func (f *flow) fieldPut(in *insn, v, obj *val) {
	if !f.collect || int64(in.idx) >= int64(len(f.d.fields)) {
		return
	}
	fd := &f.d.fields[in.idx]
	fs := f.d.fieldSum[in.idx]
	if fs == nil {
		return
	}
	f.puts = append(f.puts, fieldPut{fs, v, in, obj})
	if v != nil && v.def != 0 && strings.HasPrefix(fd.typ, "[") {
		if f.storedIn == nil {
			f.storedIn = map[int32][]*fieldSum{}
		}
		f.storedIn[v.def] = append(f.storedIn[v.def], fs)
	}
}

func (f *flow) invoke(i int, in *insn, def int32) {
	f.st[f.ci.regs] = nil
	if int64(in.idx) >= int64(len(f.d.meths)) {
		return
	}
	mi := f.d.meths[in.idx]
	ref := &f.p.refs[f.d.methRef[in.idx]]
	var params []string
	if int64(mi.proto) < int64(len(f.d.protos)) {
		params = f.d.protos[mi.proto].params
	}
	c := call{ref: ref, in: in, i: i, params: params, def: def, static: in.op == opInvokeStatic || in.op == opInvokeStatic+6}
	f.regBuf = in.args(f.regBuf)
	f.argBuf = f.argBuf[:0]
	k := 0
	if !c.static && len(f.regBuf) > 0 {
		f.argBuf = append(f.argBuf, f.reg(f.regBuf[0]))
		k = 1
	}
	for _, t := range params {
		if k >= len(f.regBuf) {
			break
		}
		f.argBuf = append(f.argBuf, f.reg(f.regBuf[k]))
		k++
		if t == "J" || t == "D" {
			k++
		}
	}
	c.args = f.argBuf
	if f.collect {
		c.args = append(make([]*val, 0, len(f.argBuf)), f.argBuf...)
	}
	ret := f.model(&c)
	f.st[f.ci.regs] = ret
	if f.collect {
		c.ret = ret
		f.calls = append(f.calls, c)
	}
}

// on returns the calls made on an object in this method, in code order.
func (f *flow) on(v *val) []*call {
	if v == nil || v.def == 0 {
		return nil
	}
	if f.calledBy == nil {
		f.calledBy = map[int32][]int32{}
		for i := range f.calls {
			if r := f.calls[i].recv(); r != nil && r.def != 0 {
				f.calledBy[r.def] = append(f.calledBy[r.def], int32(i))
			}
		}
	}
	var out []*call
	for _, i := range f.calledBy[v.def] {
		out = append(out, &f.calls[i])
	}
	return out
}

// has reports whether the method calls an API with one of the given ids.
func (f *flow) has(ids ...sinkID) *call {
	for i := range f.calls {
		for _, id := range ids {
			if f.calls[i].ref.sink == id {
				return &f.calls[i]
			}
		}
	}
	return nil
}
