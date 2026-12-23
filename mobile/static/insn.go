package static

import (
	"fmt"
	"strings"
)

// The Dalvik instruction decoder: every opcode of DEX versions 035 to 041.

// Instruction formats (see "Dalvik executable instruction formats").
const (
	f10x = iota
	f12x
	f11n
	f11x
	f10t
	f20t
	f22x
	f21t
	f21s
	f21h
	f21c
	f23x
	f22b
	f22t
	f22s
	f22c
	f30t
	f32x
	f31i
	f31t
	f31c
	f35c
	f3rc
	f45cc
	f4rcc
	f51l
)

var formatUnits = [...]uint32{f10x: 1, f12x: 1, f11n: 1, f11x: 1, f10t: 1, f20t: 2, f22x: 2, f21t: 2, f21s: 2, f21h: 2, f21c: 2, f23x: 2,
	f22b: 2, f22t: 2, f22s: 2, f22c: 2, f30t: 3, f32x: 3, f31i: 3, f31t: 3, f31c: 3, f35c: 3, f3rc: 3, f45cc: 4, f4rcc: 4, f51l: 5}

// What an instruction's index refers to.
const (
	ixNone = iota
	ixString
	ixType
	ixField
	ixMethod
	ixProto
	ixCallSite
	ixHandle
)

type opInfo struct {
	name   string
	format uint8
	index  uint8
}

const (
	opNop             = 0x00
	opMoveResult      = 0x0a
	opMoveResultObj   = 0x0c
	opMoveException   = 0x0d
	opReturnVoid      = 0x0e
	opReturn          = 0x0f
	opReturnWide      = 0x10
	opReturnObj       = 0x11
	opConst4          = 0x12
	opConstHigh16     = 0x15
	opConstWide16     = 0x16
	opConstWideHigh   = 0x19
	opConstString     = 0x1a
	opConstStringJ    = 0x1b
	opConstClass      = 0x1c
	opCheckCast       = 0x1f
	opInstanceOf      = 0x20
	opArrayLength     = 0x21
	opNewInstance     = 0x22
	opNewArray        = 0x23
	opFilledNewArray  = 0x24
	opFilledNewArrayR = 0x25
	opFillArrayData   = 0x26
	opThrow           = 0x27
	opGoto            = 0x28
	opGoto32          = 0x2a
	opPackedSwitch    = 0x2b
	opSparseSwitch    = 0x2c
	opIfEq            = 0x32
	opIfLez           = 0x3d
	opAget            = 0x44
	opAgetObj         = 0x46
	opAput            = 0x4b
	opAputShort       = 0x51
	opIget            = 0x52
	opIput            = 0x59
	opSget            = 0x60
	opSput            = 0x67
	opSputShort       = 0x6d
	opInvokeVirtual   = 0x6e
	opInvokeSuper     = 0x6f
	opInvokeDirect    = 0x70
	opInvokeStatic    = 0x71
	opInvokeInterface = 0x72
	opInvokeVirtualR  = 0x74
	opInvokeInterR    = 0x78
	opPolymorphic     = 0xfa
	opPolymorphicR    = 0xfb
	opInvokeCustom    = 0xfc
	opInvokeCustomR   = 0xfd
)

var opcodes = buildOpcodes()

func buildOpcodes() [256]opInfo {
	var t [256]opInfo
	for i := range t {
		t[i] = opInfo{name: fmt.Sprintf("unused-%02x", i), format: f10x}
	}
	set := func(op int, format, index uint8, names ...string) {
		for i, n := range names {
			t[op+i] = opInfo{n, format, index}
		}
	}
	set(0x00, f10x, 0, "nop")
	set(0x01, f12x, 0, "move")
	set(0x02, f22x, 0, "move/from16")
	set(0x03, f32x, 0, "move/16")
	set(0x04, f12x, 0, "move-wide")
	set(0x05, f22x, 0, "move-wide/from16")
	set(0x06, f32x, 0, "move-wide/16")
	set(0x07, f12x, 0, "move-object")
	set(0x08, f22x, 0, "move-object/from16")
	set(0x09, f32x, 0, "move-object/16")
	set(0x0a, f11x, 0, "move-result", "move-result-wide", "move-result-object", "move-exception")
	set(0x0e, f10x, 0, "return-void")
	set(0x0f, f11x, 0, "return", "return-wide", "return-object")
	set(0x12, f11n, 0, "const/4")
	set(0x13, f21s, 0, "const/16")
	set(0x14, f31i, 0, "const")
	set(0x15, f21h, 0, "const/high16")
	set(0x16, f21s, 0, "const-wide/16")
	set(0x17, f31i, 0, "const-wide/32")
	set(0x18, f51l, 0, "const-wide")
	set(0x19, f21h, 0, "const-wide/high16")
	set(0x1a, f21c, ixString, "const-string")
	set(0x1b, f31c, ixString, "const-string/jumbo")
	set(0x1c, f21c, ixType, "const-class")
	set(0x1d, f11x, 0, "monitor-enter", "monitor-exit")
	set(0x1f, f21c, ixType, "check-cast")
	set(0x20, f22c, ixType, "instance-of")
	set(0x21, f12x, 0, "array-length")
	set(0x22, f21c, ixType, "new-instance")
	set(0x23, f22c, ixType, "new-array")
	set(0x24, f35c, ixType, "filled-new-array")
	set(0x25, f3rc, ixType, "filled-new-array/range")
	set(0x26, f31t, 0, "fill-array-data")
	set(0x27, f11x, 0, "throw")
	set(0x28, f10t, 0, "goto")
	set(0x29, f20t, 0, "goto/16")
	set(0x2a, f30t, 0, "goto/32")
	set(0x2b, f31t, 0, "packed-switch", "sparse-switch")
	set(0x2d, f23x, 0, "cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long")
	set(0x32, f22t, 0, "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le")
	set(0x38, f21t, 0, "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez")
	suffix := []string{"", "-wide", "-object", "-boolean", "-byte", "-char", "-short"}
	for i, s := range suffix {
		set(0x44+i, f23x, 0, "aget"+s)
		set(0x4b+i, f23x, 0, "aput"+s)
		set(0x52+i, f22c, ixField, "iget"+s)
		set(0x59+i, f22c, ixField, "iput"+s)
		set(0x60+i, f21c, ixField, "sget"+s)
		set(0x67+i, f21c, ixField, "sput"+s)
	}
	for i, s := range []string{"virtual", "super", "direct", "static", "interface"} {
		set(0x6e+i, f35c, ixMethod, "invoke-"+s)
		set(0x74+i, f3rc, ixMethod, "invoke-"+s+"/range")
	}
	set(0x7b, f12x, 0, "neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double", "int-to-long", "int-to-float", "int-to-double",
		"long-to-int", "long-to-float", "long-to-double", "float-to-int", "float-to-long", "float-to-double", "double-to-int", "double-to-long",
		"double-to-float", "int-to-byte", "int-to-char", "int-to-short")
	arith := []string{"add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"}
	op := 0x90
	for _, ty := range []string{"int", "long", "float", "double"} {
		names := arith
		if ty == "float" || ty == "double" {
			names = arith[:5]
		}
		for _, n := range names {
			set(op, f23x, 0, n+"-"+ty)
			set(op+0x20, f12x, 0, n+"-"+ty+"/2addr")
			op++
		}
	}
	set(0xd0, f22s, 0, "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16")
	set(0xd8, f22b, 0, "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8",
		"shl-int/lit8", "shr-int/lit8", "ushr-int/lit8")
	set(0xfa, f45cc, ixMethod, "invoke-polymorphic")
	set(0xfb, f4rcc, ixMethod, "invoke-polymorphic/range")
	set(0xfc, f35c, ixCallSite, "invoke-custom")
	set(0xfd, f3rc, ixCallSite, "invoke-custom/range")
	set(0xfe, f21c, ixHandle, "const-method-handle")
	set(0xff, f21c, ixProto, "const-method-type")
	return t
}

// insn is one decoded instruction. Branch targets are absolute, in code units.
type insn struct {
	op      uint8
	n       uint8 // registers used in regs (35c, 45cc)
	off     uint32
	size    uint32 // code units
	a, b, c uint32 // registers; for range formats c is the first and a the count
	idx     uint32
	idx2    uint32 // proto of invoke-polymorphic
	lit     int64  // literal, or branch target
	regs    [5]uint8
}

func (in *insn) isInvoke() bool {
	return in.op >= opInvokeVirtual && in.op <= opInvokeInterface || in.op >= opInvokeVirtualR && in.op <= opInvokeInterR || in.op == opPolymorphic || in.op == opPolymorphicR
}

// args returns the registers an invoke or filled-new-array reads.
func (in *insn) args(buf []uint32) []uint32 {
	buf = buf[:0]
	switch opcodes[in.op].format {
	case f35c, f45cc:
		for i := 0; i < int(in.n); i++ {
			buf = append(buf, uint32(in.regs[i]))
		}
	case f3rc, f4rcc:
		for i := uint32(0); i < in.a; i++ {
			buf = append(buf, in.c+i)
		}
	}
	return buf
}

// codeItem is the header of a method body.
type codeItem struct {
	regs, ins int
	tries     int
	debug     int
	insns     int // byte offset of the first instruction
	units     int // number of 16-bit code units
}

func (d *dexFile) codeItem(off int) (codeItem, bool) {
	if off <= 0 || off+16 > len(d.data) {
		return codeItem{}, false
	}
	c := codeItem{regs: int(u16(d.data, off)), ins: int(u16(d.data, off+2)), tries: int(u16(d.data, off+6)), debug: int(u32(d.data, off+8)), insns: off + 16}
	c.units = min(int(u32(d.data, off+12)), (len(d.data)-c.insns)/2)
	return c, c.units > 0
}

// decode appends the instructions of a method body to out. Switch and array
// payloads are skipped; they are read through the instructions that use them.
func (d *dexFile) decode(c codeItem, out []insn) []insn {
	for p := 0; p < c.units; {
		in, ok := d.decodeAt(c, p)
		if !ok {
			break
		}
		p += int(in.size)
		if in.op == opNop && in.idx != 0 {
			continue // payload
		}
		out = append(out, in)
	}
	return out
}

func signExt(v uint32, bits uint) int64 { return int64(int32(v<<(32-bits)) >> (32 - bits)) }

func (d *dexFile) decodeAt(c codeItem, p int) (insn, bool) {
	s := d.data
	base := c.insns + p*2
	w0 := u16(s, base)
	op := uint8(w0)
	hi := w0 >> 8
	in := insn{op: op, off: uint32(p)}
	if op == opNop && hi != 0 { // payload pseudo-instruction
		units := payloadUnits(s, base, hi, c.units-p)
		if units == 0 {
			units = 1 // not a payload: a nop with a stray operand
		} else {
			in.idx = hi
		}
		in.size = uint32(units)
		return in, true
	}
	f := opcodes[op].format
	in.size = formatUnits[f]
	if p+int(in.size) > c.units {
		return in, false
	}
	w := func(i int) uint32 { return u16(s, base+i*2) }
	switch f {
	case f12x:
		in.a, in.b = hi&0xf, hi>>4
	case f11n:
		in.a, in.lit = hi&0xf, signExt(hi>>4, 4)
	case f11x:
		in.a = hi
	case f10t:
		in.lit = int64(p) + signExt(hi, 8)
	case f20t:
		in.lit = int64(p) + signExt(w(1), 16)
	case f22x:
		in.a, in.b = hi, w(1)
	case f21t:
		in.a, in.lit = hi, int64(p)+signExt(w(1), 16)
	case f21s:
		in.a, in.lit = hi, signExt(w(1), 16)
	case f21h:
		in.a = hi
		if op == opConstWideHigh {
			in.lit = int64(uint64(w(1)) << 48)
		} else {
			in.lit = int64(int32(w(1) << 16))
		}
	case f21c:
		in.a, in.idx = hi, w(1)
	case f23x:
		in.a, in.b, in.c = hi, w(1)&0xff, w(1)>>8
	case f22b:
		in.a, in.b, in.lit = hi, w(1)&0xff, signExt(w(1)>>8, 8)
	case f22t:
		in.a, in.b, in.lit = hi&0xf, hi>>4, int64(p)+signExt(w(1), 16)
	case f22s:
		in.a, in.b, in.lit = hi&0xf, hi>>4, signExt(w(1), 16)
	case f22c:
		in.a, in.b, in.idx = hi&0xf, hi>>4, w(1)
	case f30t:
		in.lit = int64(p) + int64(int32(w(1)|w(2)<<16))
	case f32x:
		in.a, in.b = w(1), w(2)
	case f31i:
		in.a, in.lit = hi, int64(int32(w(1)|w(2)<<16))
	case f31t:
		in.a, in.lit = hi, int64(p)+int64(int32(w(1)|w(2)<<16))
	case f31c:
		in.a, in.idx = hi, w(1)|w(2)<<16
	case f35c, f45cc:
		in.n = uint8(min(hi>>4, 5))
		in.idx = w(1)
		r := w(2)
		in.regs = [5]uint8{uint8(r & 0xf), uint8(r >> 4 & 0xf), uint8(r >> 8 & 0xf), uint8(r >> 12), uint8(hi & 0xf)}
		if f == f45cc {
			in.idx2 = w(3)
		}
	case f3rc, f4rcc:
		in.a, in.idx, in.c = hi, w(1), w(2)
		if f == f4rcc {
			in.idx2 = w(3)
		}
	case f51l:
		in.a, in.lit = hi, int64(uint64(w(1))|uint64(w(2))<<16|uint64(w(3))<<32|uint64(w(4))<<48)
	}
	return in, true
}

// payloadUnits returns the size of the payload at base, or 0 when it is not one.
func payloadUnits(s string, base int, ident uint32, left int) int {
	n := 0
	switch ident {
	case 1:
		n = int(u16(s, base+2))*2 + 4
	case 2:
		n = int(u16(s, base+2))*4 + 2
	case 3:
		total := int64(u16(s, base+2)) * int64(u32(s, base+4))
		if total > int64(left)*2 {
			return left
		}
		n = int((total+1)/2) + 4
	default:
		return 0
	}
	return min(n, left)
}

// maxSwitchTargets bounds the switch targets followed in one method: a hostile
// method can point thousands of switches at one large table.
const maxSwitchTargets = 1 << 17

// switchTargets returns the absolute branch targets and keys of a switch.
func (d *dexFile) switchTargets(c codeItem, in *insn) (keys []int32, targets []uint32) {
	p := int(in.lit)
	if p < 0 || p+2 > c.units {
		return nil, nil
	}
	base := c.insns + p*2
	n := int(u16(d.data, base+2))
	end := c.insns + c.units*2
	switch u16(d.data, base) {
	case 0x0100:
		n = min(n, (end-base-8)/4)
		first := int32(u32(d.data, base+4))
		for i := 0; i < n; i++ {
			keys = append(keys, first+int32(i))
			targets = append(targets, in.off+u32(d.data, base+8+i*4))
		}
	case 0x0200:
		n = min(n, (end-base-4)/8)
		for i := 0; i < n; i++ {
			keys = append(keys, int32(u32(d.data, base+4+i*4)))
			targets = append(targets, in.off+u32(d.data, base+4+n*4+i*4))
		}
	}
	return keys, targets
}

// arrayData returns the raw bytes and element width of a fill-array-data payload.
func (d *dexFile) arrayData(c codeItem, in *insn) (string, int) {
	p := int(in.lit)
	if p < 0 || p+4 > c.units {
		return "", 0
	}
	base := c.insns + p*2
	if u16(d.data, base) != 0x0300 {
		return "", 0
	}
	w := int(u16(d.data, base+2))
	size := int64(w) * int64(u32(d.data, base+4))
	room := int64(c.units-p)*2 - 8
	if w == 0 || size > room {
		return "", 0
	}
	return d.data[base+8 : base+8+int(size)], w
}

type tryBlock struct {
	start, end uint32 // code units, end exclusive
	handlers   []catchHandler
}

type catchHandler struct {
	typ  string // "" for catch-all
	addr uint32
}

func (d *dexFile) tryBlocks(c codeItem) []tryBlock {
	if c.tries == 0 {
		return nil
	}
	p := c.insns + c.units*2
	if c.units%2 != 0 {
		p += 2
	}
	n := min(c.tries, (len(d.data)-p)/8)
	if n <= 0 {
		return nil
	}
	lists := p + n*8
	out := make([]tryBlock, 0, n)
	seen := map[int][]catchHandler{} // several tries share one handler list
	for i := 0; i < n; i++ {
		o := p + i*8
		start := u32(d.data, o)
		t := tryBlock{start: start, end: start + u16(d.data, o+4)}
		h := lists + int(u16(d.data, o+6))
		hs, ok := seen[h]
		if !ok {
			hs = d.catchHandlers(h)
			seen[h] = hs
		}
		t.handlers = hs
		out = append(out, t)
	}
	return out
}

func (d *dexFile) catchHandlers(p int) []catchHandler {
	size, p := sleb(d.data, p)
	n := int64(size)
	if n < 0 {
		n = -n
	}
	var out []catchHandler
	for i := int64(0); i < min(n, 512) && p < len(d.data); i++ {
		var t, a uint32
		t, p = uleb(d.data, p)
		a, p = uleb(d.data, p)
		out = append(out, catchHandler{d.typ(t), a})
	}
	if size <= 0 && p < len(d.data) {
		a, _ := uleb(d.data, p)
		out = append(out, catchHandler{"", a})
	}
	return out
}

// lineTable maps code offsets to source lines from the debug info, in code order.
func (d *dexFile) lineTable(c codeItem) (addrs []uint32, lines []int) {
	if c.debug <= 0 || c.debug >= len(d.data) {
		return nil, nil
	}
	s := d.data
	v, p := uleb(s, c.debug)
	line := int(int32(v))
	n, p := uleb(s, p)
	for i := uint32(0); i < n && p < len(s); i++ {
		_, p = uleb(s, p)
	}
	addr := uint32(0)
	for p < len(s) && len(addrs) < c.units+1 {
		op := s[p]
		p++
		switch op {
		case 0x00:
			return addrs, lines
		case 0x01:
			v, p = uleb(s, p)
			addr += v
		case 0x02:
			var sv int32
			sv, p = sleb(s, p)
			line += int(sv)
		case 0x03, 0x04: // start_local(_extended)
			k := 3
			if op == 0x04 {
				k = 4
			}
			for i := 0; i < k; i++ {
				_, p = uleb(s, p)
			}
		case 0x05, 0x06: // end_local, restart_local
			_, p = uleb(s, p)
		case 0x07, 0x08: // prologue end, epilogue begin
		case 0x09:
			_, p = uleb(s, p)
		default:
			adj := int(op) - 0x0a
			line += -4 + adj%15
			addr += uint32(adj / 15)
			addrs, lines = append(addrs, addr), append(lines, line)
		}
		if int(addr) > c.units {
			break
		}
	}
	return addrs, lines
}

func lineAt(addrs []uint32, lines []int, off uint32) int {
	line := 0
	for i, a := range addrs {
		if a > off {
			break
		}
		line = lines[i]
	}
	return line
}

// ---- Smali output ----

var accessNames = []struct {
	bit                  uint32
	class, field, method string
}{
	{0x1, "public", "public", "public"}, {0x2, "private", "private", "private"}, {0x4, "protected", "protected", "protected"},
	{0x8, "static", "static", "static"}, {0x10, "final", "final", "final"}, {0x20, "", "", "synchronized"}, {0x40, "", "volatile", "bridge"},
	{0x80, "", "transient", "varargs"}, {0x100, "", "", "native"}, {0x200, "interface", "", ""}, {0x400, "abstract", "", "abstract"},
	{0x800, "", "", "strictfp"}, {0x1000, "synthetic", "synthetic", "synthetic"}, {0x2000, "annotation", "", ""}, {0x4000, "enum", "enum", ""},
	{0x10000, "", "", "constructor"}, {0x20000, "", "", "declared-synchronized"},
}

func access(fl uint32, kind byte) string {
	var b strings.Builder
	for _, a := range accessNames {
		if fl&a.bit == 0 {
			continue
		}
		n := a.method
		switch kind {
		case 'c':
			n = a.class
		case 'f':
			n = a.field
		}
		if n != "" {
			b.WriteString(n)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// smali renders a class in the style of baksmali.
func (c *class) smali() string {
	var b strings.Builder
	fmt.Fprintf(&b, ".class %s%s\n", access(c.flags, 'c'), c.name)
	if c.super != "" {
		fmt.Fprintf(&b, ".super %s\n", c.super)
	}
	if c.source != "" {
		fmt.Fprintf(&b, ".source %s\n", quote(c.source))
	}
	for _, i := range c.ifaces {
		fmt.Fprintf(&b, ".implements %s\n", i)
	}
	for _, a := range c.classAnnotations() {
		writeAnnotation(&b, "", a)
	}
	for i := range c.fields {
		f := &c.fields[i]
		fmt.Fprintf(&b, "\n.field %s%s:%s", access(f.flags, 'f'), f.name, f.typ)
		if f.init != nil {
			b.WriteString(" = " + f.init.String())
		}
	}
	if len(c.fields) > 0 {
		b.WriteByte('\n')
	}
	annos := c.methodAnnotations()
	for _, m := range c.meths {
		b.WriteByte('\n')
		c.dex.writeMethod(&b, m, annos[m.name+m.sig()])
	}
	return b.String()
}

func writeAnnotation(b *strings.Builder, indent string, a annot) {
	if len(a.elems) == 0 {
		fmt.Fprintf(b, "%s.annotation %s .end annotation\n", indent, a.typ)
		return
	}
	fmt.Fprintf(b, "%s.annotation %s\n", indent, a.typ)
	for _, e := range a.elems {
		v := e.val.String()
		if len(v) > 400 {
			v = clip(v, 400) // Kotlin metadata blobs
		}
		fmt.Fprintf(b, "%s    %s = %s\n", indent, e.name, v)
	}
	fmt.Fprintf(b, "%s.end annotation\n", indent)
}

func (d *dexFile) writeMethod(b *strings.Builder, m *method, annos []annot) {
	fmt.Fprintf(b, ".method %s%s%s\n", access(m.flags, 'm'), m.name, m.sig())
	for _, a := range annos {
		writeAnnotation(b, "    ", a)
	}
	if ci, ok := d.codeItem(m.code); ok {
		d.writeCode(b, ci)
	}
	b.WriteString(".end method\n")
}

func (d *dexFile) writeCode(b *strings.Builder, ci codeItem) {
	fmt.Fprintf(b, "    .registers %d\n", ci.regs)
	ins := d.decode(ci, nil)
	labels := map[uint32]string{}
	label := func(prefix string, at int64) string {
		if at < 0 || at > int64(ci.units) {
			return fmt.Sprintf(":%s_out_of_range_%d", prefix, at)
		}
		if l, ok := labels[uint32(at)]; ok {
			return l
		}
		l := fmt.Sprintf(":%s_%x", prefix, at)
		labels[uint32(at)] = l
		return l
	}
	budget := maxSwitchTargets
	for i := range ins {
		in := &ins[i]
		switch f := opcodes[in.op].format; {
		case f == f10t || f == f20t || f == f30t:
			label("goto", in.lit)
		case f == f21t || f == f22t:
			label("cond", in.lit)
		case in.op == opPackedSwitch || in.op == opSparseSwitch:
			_, ts := d.switchTargets(ci, in)
			if budget -= len(ts); budget < 0 {
				continue
			}
			for _, t := range ts {
				label("switch", int64(t))
			}
		}
	}
	tries := d.tryBlocks(ci)
	starts, ends := map[uint32][]string{}, map[uint32][]string{}
	for i, t := range tries {
		starts[t.start] = append(starts[t.start], fmt.Sprintf("    :try_start_%x\n", i))
		s := fmt.Sprintf("    :try_end_%x\n", i)
		for _, h := range t.handlers {
			l := label("catch", int64(h.addr))
			if h.typ == "" {
				s += fmt.Sprintf("    .catchall {:try_start_%x .. :try_end_%x} %s\n", i, i, l)
			} else {
				s += fmt.Sprintf("    .catch %s {:try_start_%x .. :try_end_%x} %s\n", h.typ, i, i, l)
			}
		}
		ends[t.end] = append(ends[t.end], s)
	}
	addrs, lines := d.lineTable(ci)
	li := 0
	for i := range ins {
		in := &ins[i]
		for _, s := range ends[in.off] {
			b.WriteString(s)
		}
		for li < len(addrs) && addrs[li] <= in.off {
			if li+1 >= len(addrs) || addrs[li+1] > in.off {
				fmt.Fprintf(b, "\n    .line %d\n", lines[li])
			}
			li++
		}
		if l, ok := labels[in.off]; ok {
			b.WriteString("    " + l + "\n")
		}
		for _, s := range starts[in.off] {
			b.WriteString(s)
		}
		b.WriteString("    ")
		d.writeInsn(b, ci, in, labels)
		b.WriteByte('\n')
	}
	for off, ss := range ends {
		if len(ins) > 0 && off > ins[len(ins)-1].off {
			for _, s := range ss {
				b.WriteString(s)
			}
		}
	}
}

func regName(r uint32, ci codeItem) string {
	if first := ci.regs - ci.ins; int(r) >= first && ci.ins > 0 && int(r) < ci.regs {
		return fmt.Sprintf("p%d", int(r)-first)
	}
	return fmt.Sprintf("v%d", r)
}

func (d *dexFile) indexName(kind uint8, i uint32) string {
	switch kind {
	case ixString:
		return quote(d.str(i))
	case ixType:
		return d.typ(i)
	case ixField:
		return d.fieldName(i)
	case ixMethod:
		return d.methName(i)
	case ixProto:
		return d.protoSig(i)
	case ixCallSite:
		return fmt.Sprintf("call_site@%d", i)
	case ixHandle:
		return fmt.Sprintf("method_handle@%d", i)
	}
	return ""
}

func (d *dexFile) writeInsn(b *strings.Builder, ci codeItem, in *insn, labels map[uint32]string) {
	oi := opcodes[in.op]
	b.WriteString(oi.name)
	r := func(x uint32) string { return regName(x, ci) }
	target := func() string {
		if l, ok := labels[uint32(in.lit)]; ok && in.lit >= 0 {
			return l
		}
		return fmt.Sprintf(":addr_%x", in.lit)
	}
	switch oi.format {
	case f12x, f22x, f32x:
		b.WriteString(" " + r(in.a) + ", " + r(in.b))
	case f11n, f21s, f21h, f31i, f51l:
		b.WriteString(" " + r(in.a) + ", " + hexLit(in.lit))
	case f11x:
		b.WriteString(" " + r(in.a))
	case f10t, f20t, f30t:
		b.WriteString(" " + target())
	case f21t:
		b.WriteString(" " + r(in.a) + ", " + target())
	case f22t:
		b.WriteString(" " + r(in.a) + ", " + r(in.b) + ", " + target())
	case f21c, f31c:
		b.WriteString(" " + r(in.a) + ", " + d.indexName(oi.index, in.idx))
	case f23x:
		b.WriteString(" " + r(in.a) + ", " + r(in.b) + ", " + r(in.c))
	case f22b, f22s:
		b.WriteString(" " + r(in.a) + ", " + r(in.b) + ", " + hexLit(in.lit))
	case f22c:
		b.WriteString(" " + r(in.a) + ", " + r(in.b) + ", " + d.indexName(oi.index, in.idx))
	case f35c, f45cc:
		b.WriteString(" {")
		for i := 0; i < int(in.n); i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(r(uint32(in.regs[i])))
		}
		b.WriteString("}, " + d.indexName(oi.index, in.idx))
		if oi.format == f45cc {
			b.WriteString(", " + d.protoSig(in.idx2))
		}
	case f3rc, f4rcc:
		if in.a == 0 {
			b.WriteString(" {}")
		} else {
			b.WriteString(" {" + r(in.c) + " .. " + r(in.c+in.a-1) + "}")
		}
		b.WriteString(", " + d.indexName(oi.index, in.idx))
		if oi.format == f4rcc {
			b.WriteString(", " + d.protoSig(in.idx2))
		}
	case f31t:
		b.WriteString(" " + r(in.a))
		if in.op == opFillArrayData {
			raw, w := d.arrayData(ci, in)
			b.WriteString(" " + arrayText(raw, w))
			return
		}
		keys, ts := d.switchTargets(ci, in)
		b.WriteString(" {")
		for i := range ts {
			if i > 0 {
				b.WriteString(",")
			}
			l, ok := labels[ts[i]]
			if !ok { // past the budget of writeCode
				b.WriteString(" …")
				break
			}
			fmt.Fprintf(b, " %d -> %s", keys[i], l)
		}
		b.WriteString(" }")
	}
}

func hexLit(v int64) string {
	if v < 0 {
		return fmt.Sprintf("-0x%x", -v)
	}
	return fmt.Sprintf("0x%x", v)
}

// arrayText shows a constant array: as text when it reads as text, else as hex values.
func arrayText(raw string, w int) string {
	if w == 0 {
		return "{ ? }"
	}
	n := len(raw) / w
	var b strings.Builder
	fmt.Fprintf(&b, "{")
	for i := 0; i < n && i < 256; i++ {
		var v uint64
		for j := 0; j < w && j < 8; j++ {
			v |= uint64(raw[i*w+j]) << (8 * j)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, " 0x%x", v)
	}
	if n > 256 {
		fmt.Fprintf(&b, ", … (%d values)", n)
	}
	b.WriteString(" }")
	if w == 1 && printableText(raw) {
		b.WriteString(" # " + quote(clip(raw, 200)))
	}
	return b.String()
}

func printableText(s string) bool {
	if len(s) < 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// clip cuts s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}
