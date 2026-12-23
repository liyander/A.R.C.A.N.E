package static

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The DEX container parser. A file is held as a Go string, so the names and
// constants read from it are substrings that cost no extra memory. Every read
// goes through the bounds-checked u8/u16/u32 helpers: a malformed file yields
// missing data, never a panic.

const (
	accPublic      = 0x1
	accPrivate     = 0x2
	accProtected   = 0x4
	accStatic      = 0x8
	accFinal       = 0x10
	accInterface   = 0x200
	accAbstract    = 0x400
	accNative      = 0x100
	accSynthetic   = 0x1000
	accConstructor = 0x10000
	noIndex        = 0xffffffff
)

type dexFile struct {
	name    string // "classes2.dex", prefixed with the split it came from
	data    string // the whole file; for version 041 the whole container
	hdr     int    // offset of this DEX's header inside data
	version int

	strs   []string
	types  []uint32 // string index
	protos []protoID
	fields []fieldID
	meths  []methodID

	classDefs int // offset of class_defs
	classN    int

	// Filled by the program loader: global ids of this file's method references.
	methRef []int32
	// fieldSum holds what the data-flow engine learned about each field, nil for
	// fields declared outside the app's own code.
	fieldSum []*fieldSum

	// What a well-formed file cannot exceed, so that tables pointing at the same
	// data over and over cannot blow up time or memory.
	strBudget, listBudget, memberBudget, sigBudget int
}

type protoID struct {
	ret    string
	params []string
	sig    string // "(Ljava/lang/String;I)V"
}

type fieldID struct {
	cls, typ, name string
}

type methodID struct {
	cls, name string
	proto     uint32
}

func u8(s string, off int) (byte, bool) {
	if off < 0 || off >= len(s) {
		return 0, false
	}
	return s[off], true
}

func u16(s string, off int) uint32 {
	if off < 0 || off+2 > len(s) {
		return 0
	}
	return uint32(s[off]) | uint32(s[off+1])<<8
}

func u32(s string, off int) uint32 {
	if off < 0 || off+4 > len(s) {
		return 0
	}
	return uint32(s[off]) | uint32(s[off+1])<<8 | uint32(s[off+2])<<16 | uint32(s[off+3])<<24
}

func u64(s string, off int) uint64 { return uint64(u32(s, off)) | uint64(u32(s, off+4))<<32 }

// uleb reads an unsigned LEB128 value and returns the offset after it. Past the
// end it returns len(s), so loops that advance by it always terminate.
func uleb(s string, off int) (uint32, int) {
	var v uint32
	if off < 0 {
		return 0, len(s)
	}
	for shift := uint(0); shift < 35; shift += 7 {
		if off >= len(s) {
			return v, len(s)
		}
		c := s[off]
		off++
		v |= uint32(c&0x7f) << shift
		if c < 0x80 {
			break
		}
	}
	return v, off
}

func sleb(s string, off int) (int32, int) {
	var v uint32
	shift := uint(0)
	if off < 0 {
		return 0, len(s)
	}
	for shift < 35 {
		if off >= len(s) {
			return int32(v), len(s)
		}
		c := s[off]
		off++
		v |= uint32(c&0x7f) << shift
		shift += 7
		if c < 0x80 {
			if c&0x40 != 0 && shift < 32 {
				v |= ^uint32(0) << shift
			}
			break
		}
	}
	return int32(v), off
}

// table clamps a (count, offset) pair from a header to what the file can hold.
func table(size int, n, off uint32, item int) (int, int) {
	o := int(off)
	if n == 0 || o <= 0 || o >= size {
		return 0, 0
	}
	return min(int(n), (size-o)/item), o
}

var errNotDEX = errors.New("not a DEX file")

// parseDEX reads every DEX file in data: one for versions 035 to 040, one or
// more for a version 041 container.
func parseDEX(name, data string) ([]*dexFile, error) {
	var out []*dexFile
	for off, i := 0, 0; off < len(data); i++ {
		d, size, err := parseDEXAt(name, data, off)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			break // trailing bytes after the last DEX
		}
		if i > 0 {
			d.name = fmt.Sprintf("%s#%d", name, i+1)
		}
		out = append(out, d)
		if d.version < 41 || size < 0x70 || i >= 255 {
			break
		}
		off += size
	}
	if len(out) == 0 {
		return nil, errNotDEX
	}
	return out, nil
}

func parseDEXAt(name, data string, hdr int) (*dexFile, int, error) {
	if hdr+0x70 > len(data) || !strings.HasPrefix(data[hdr:], "dex\n") || data[hdr+7] != 0 {
		return nil, 0, errNotDEX
	}
	ver := 0
	for _, c := range []byte(data[hdr+4 : hdr+7]) {
		if c < '0' || c > '9' {
			return nil, 0, errNotDEX
		}
		ver = ver*10 + int(c-'0')
	}
	if tag := u32(data, hdr+0x28); tag == 0x78563412 {
		return nil, 0, errors.New("byte-swapped DEX files are not supported")
	}
	// Offsets are relative to the start of the file: for a version 041 container
	// that is the container, not this header. Tolerate writers that disagree.
	size := int(u32(data, hdr+0x20))
	if so := int(u32(data, hdr+0x3c)); hdr > 0 && so > 0 && so < hdr {
		data, hdr = data[hdr:], 0
	}
	d := &dexFile{name: name, data: data, hdr: hdr, version: ver,
		strBudget: 2*len(data) + 1024, listBudget: 4 << 20, memberBudget: len(data), sigBudget: 64 << 20}

	n, off := table(len(data), u32(data, hdr+0x38), u32(data, hdr+0x3c), 4)
	d.strs = make([]string, n)
	for i := range d.strs {
		d.strs[i] = d.readString(int(u32(data, off+i*4)))
	}
	n, off = table(len(data), u32(data, hdr+0x40), u32(data, hdr+0x44), 4)
	d.types = make([]uint32, n)
	for i := range d.types {
		d.types[i] = u32(data, off+i*4)
	}
	n, off = table(len(data), u32(data, hdr+0x48), u32(data, hdr+0x4c), 12)
	d.protos = make([]protoID, n)
	var sb strings.Builder
	for i := range d.protos {
		p := &d.protos[i]
		p.ret = d.typ(u32(data, off+i*12+4))
		sb.Reset()
		sb.WriteByte('(')
		if pl := int(u32(data, off+i*12+8)); pl > 0 {
			p.params = d.typeList(pl)
			for _, t := range p.params {
				if d.sigBudget -= len(t); d.sigBudget < 0 {
					break
				}
				sb.WriteString(t)
			}
		}
		sb.WriteByte(')')
		sb.WriteString(p.ret)
		p.sig = sb.String()
	}
	n, off = table(len(data), u32(data, hdr+0x50), u32(data, hdr+0x54), 8)
	d.fields = make([]fieldID, n)
	for i := range d.fields {
		o := off + i*8
		d.fields[i] = fieldID{d.typ(u16(data, o)), d.typ(u16(data, o+2)), d.str(u32(data, o+4))}
	}
	n, off = table(len(data), u32(data, hdr+0x58), u32(data, hdr+0x5c), 8)
	d.meths = make([]methodID, n)
	for i := range d.meths {
		o := off + i*8
		d.meths[i] = methodID{d.typ(u16(data, o)), d.str(u32(data, o+4)), u16(data, o+2)}
	}
	d.classN, d.classDefs = table(len(data), u32(data, hdr+0x60), u32(data, hdr+0x64), 32)
	return d, size, nil
}

// maxTypeList bounds one parameter or interface list; the format allows 255 parameters.
const maxTypeList = 1024

func (d *dexFile) typeList(off int) []string {
	n := min(int(u32(d.data, off)), maxTypeList, (len(d.data)-off-4)/2, d.listBudget)
	if n <= 0 {
		return nil
	}
	d.listBudget -= n
	out := make([]string, n)
	for i := range out {
		out[i] = d.typ(u16(d.data, off+4+i*2))
	}
	return out
}

func (d *dexFile) str(i uint32) string {
	if int64(i) < int64(len(d.strs)) {
		return d.strs[i]
	}
	return ""
}

func (d *dexFile) typ(i uint32) string {
	if int64(i) < int64(len(d.types)) {
		return d.str(d.types[i])
	}
	return ""
}

func (d *dexFile) readString(off int) string {
	if off <= 0 || off >= len(d.data) {
		return ""
	}
	_, p := uleb(d.data, off)
	end := strings.IndexByte(d.data[p:], 0)
	if end < 0 {
		return ""
	}
	if d.strBudget -= end + 1; d.strBudget < 0 {
		return ""
	}
	s := d.data[p : p+end]
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			if utf8.ValidString(s) {
				return s
			}
			return decodeMUTF8(s)
		}
	}
	return s
}

// decodeMUTF8 converts Java's modified UTF-8 (encoded NUL and surrogate pairs).
func decodeMUTF8(s string) string {
	u := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c < 0x80:
			u = append(u, uint16(c))
			i++
		case c&0xe0 == 0xc0 && i+1 < len(s):
			u = append(u, uint16(c&0x1f)<<6|uint16(s[i+1]&0x3f))
			i += 2
		case c&0xf0 == 0xe0 && i+2 < len(s):
			u = append(u, uint16(c&0x0f)<<12|uint16(s[i+1]&0x3f)<<6|uint16(s[i+2]&0x3f))
			i += 3
		default:
			u = append(u, 0xfffd)
			i++
		}
	}
	return string(utf16.Decode(u))
}

// ---- Classes ----

type class struct {
	dex    *dexFile
	name   string // "Lcom/a/B;"
	super  string
	ifaces []string
	flags  uint32
	source string
	fields []fieldDef // static first, then instance
	meths  []*method  // direct, then virtual
	anno   int        // annotations directory offset
	origin origin
	sdk    string // the library name when origin is originLib
	kind   classKind
}

type fieldDef struct {
	name, typ string
	flags     uint32
	init      *constVal // static initial value
}

type method struct {
	cls    *class
	name   string
	proto  uint32 // index into cls.dex.protos
	flags  uint32
	code   int   // code_item offset, 0 when abstract or native
	id     int32 // position in program.methods
	ref    int32 // global reference id
	e0, e1 int32 // its outgoing edges in program.edges
	virt   bool
}

func (m *method) sig() string {
	if int64(m.proto) < int64(len(m.cls.dex.protos)) {
		return m.cls.dex.protos[m.proto].sig
	}
	return "()V"
}

func (m *method) params() []string {
	if int64(m.proto) < int64(len(m.cls.dex.protos)) {
		return m.cls.dex.protos[m.proto].params
	}
	return nil
}

func (m *method) ret() string {
	if int64(m.proto) < int64(len(m.cls.dex.protos)) {
		return m.cls.dex.protos[m.proto].ret
	}
	return "V"
}

// smaliName is "Lcom/a/B;->c(I)V".
func (m *method) smaliName() string { return m.cls.name + "->" + m.name + m.sig() }

// String is "com.a.B.c()", the form used in evidence.
func (m *method) String() string { return javaName(m.cls.name) + "." + m.name + "()" }

// loadClasses reads the class definitions with their members.
func (d *dexFile) loadClasses() []*class {
	out := make([]*class, 0, d.classN)
	for i := 0; i < d.classN; i++ {
		o := d.classDefs + i*32
		c := &class{dex: d, name: d.typ(u32(d.data, o)), flags: u32(d.data, o+4), anno: int(u32(d.data, o+20))}
		if c.name == "" {
			continue
		}
		if s := u32(d.data, o+8); s != noIndex {
			c.super = d.typ(s)
		}
		if t := int(u32(d.data, o+12)); t > 0 {
			c.ifaces = d.typeList(t)
		}
		if s := u32(d.data, o+16); s != noIndex {
			c.source = d.str(s)
		}
		d.loadClassData(c, int(u32(d.data, o+24)))
		if v := int(u32(d.data, o+28)); v > 0 {
			d.loadStaticValues(c, v)
		}
		out = append(out, c)
	}
	return out
}

func (d *dexFile) loadClassData(c *class, off int) {
	if off <= 0 || off >= len(d.data) {
		return
	}
	var sizes [4]int
	p := off
	for i := range sizes {
		var v uint32
		v, p = uleb(d.data, p)
		sizes[i] = int(v)
	}
	// Every member takes at least two bytes, so the file size bounds the counts.
	left := (len(d.data) - p) / 2
	for i := range sizes {
		sizes[i] = max(0, min(sizes[i], left, 1<<16, d.memberBudget))
		d.memberBudget -= sizes[i]
	}
	c.fields = make([]fieldDef, 0, sizes[0]+sizes[1])
	for g := 0; g < 2; g++ {
		idx := uint32(0)
		for i := 0; i < sizes[g] && p < len(d.data); i++ {
			var diff, fl uint32
			diff, p = uleb(d.data, p)
			fl, p = uleb(d.data, p)
			idx += diff
			if int64(idx) >= int64(len(d.fields)) {
				continue
			}
			f := d.fields[idx]
			c.fields = append(c.fields, fieldDef{name: f.name, typ: f.typ, flags: fl})
		}
	}
	c.meths = make([]*method, 0, sizes[2]+sizes[3])
	block := make([]method, 0, sizes[2]+sizes[3])
	for g := 2; g < 4; g++ {
		idx := uint32(0)
		for i := 0; i < sizes[g] && p < len(d.data); i++ {
			var diff, fl, code uint32
			diff, p = uleb(d.data, p)
			fl, p = uleb(d.data, p)
			code, p = uleb(d.data, p)
			idx += diff
			if int64(idx) >= int64(len(d.meths)) {
				continue
			}
			mi := d.meths[idx]
			block = append(block, method{cls: c, name: mi.name, proto: mi.proto, flags: fl, code: int(code), virt: g == 3})
			c.meths = append(c.meths, &block[len(block)-1])
		}
	}
}

// ---- Constants ----

// constVal is a decoded encoded_value.
type constVal struct {
	kind byte // 'I' integer or boolean, 'F' float, 'S' string, 'T' type, 'M' member, 'A' array, 'N' null
	i    int64
	s    string
	arr  []constVal
}

func (v *constVal) String() string {
	switch v.kind {
	case 'I':
		return fmt.Sprintf("%#x", v.i)
	case 'S':
		return quote(v.s)
	case 'T', 'M', 'F':
		return v.s
	case 'A':
		parts := make([]string, 0, len(v.arr))
		for i := range v.arr {
			parts = append(parts, v.arr[i].String())
		}
		return "{ " + strings.Join(parts, ", ") + " }"
	}
	return "null"
}

func (d *dexFile) loadStaticValues(c *class, off int) {
	vals, _ := d.encodedArray(off, 0, &d.memberBudget)
	j := 0
	for i := range vals {
		for j < len(c.fields) && c.fields[j].flags&accStatic == 0 {
			j++
		}
		if j >= len(c.fields) {
			return
		}
		v := vals[i]
		c.fields[j].init = &v
		j++
	}
}

const maxValueDepth = 8

func (d *dexFile) encodedArray(off, depth int, budget *int) ([]constVal, int) {
	n, p := uleb(d.data, off)
	cnt := min(int(n), len(d.data)-p, *budget) // at least one byte each
	if cnt <= 0 || depth > maxValueDepth {
		return nil, p
	}
	*budget -= cnt
	out := make([]constVal, 0, min(cnt, 1024))
	for i := 0; i < cnt && p < len(d.data); i++ {
		var v constVal
		v, p = d.encodedValue(p, depth+1, budget)
		out = append(out, v)
	}
	return out, p
}

func (d *dexFile) encodedValue(p, depth int, budget *int) (constVal, int) {
	h, ok := u8(d.data, p)
	if !ok {
		return constVal{kind: 'N'}, len(d.data)
	}
	p++
	arg, typ := int(h>>5), h&0x1f
	if typ == 0x1c {
		a, q := d.encodedArray(p, depth, budget)
		return constVal{kind: 'A', arr: a}, q
	}
	if typ == 0x1d {
		_, q := d.annotation(p, depth, budget)
		return constVal{kind: 'N'}, q
	}
	if typ == 0x1e {
		return constVal{kind: 'N'}, p
	}
	if typ == 0x1f {
		return constVal{kind: 'I', i: int64(arg)}, p
	}
	n := arg + 1
	var raw uint64
	for i := 0; i < n && i < 8; i++ {
		b, ok := u8(d.data, p+i)
		if !ok {
			return constVal{kind: 'N'}, len(d.data)
		}
		raw |= uint64(b) << (8 * i)
	}
	p += n
	bits := uint(8 * min(n, 8))
	switch typ {
	case 0x00, 0x02, 0x04, 0x06: // byte, short, int, long: sign-extended
		return constVal{kind: 'I', i: int64(raw<<(64-bits)) >> (64 - bits)}, p
	case 0x03: // char
		return constVal{kind: 'I', i: int64(raw)}, p
	case 0x10: // float, zero-extended to the right
		return constVal{kind: 'F', s: fmt.Sprintf("%gf", math.Float32frombits(uint32(raw<<(64-bits)>>32)))}, p
	case 0x11:
		return constVal{kind: 'F', s: fmt.Sprintf("%g", math.Float64frombits(raw<<(64-bits)))}, p
	case 0x17:
		return constVal{kind: 'S', s: d.str(uint32(raw))}, p
	case 0x18:
		return constVal{kind: 'T', s: d.typ(uint32(raw))}, p
	case 0x19, 0x1b:
		return constVal{kind: 'M', s: d.fieldName(uint32(raw))}, p
	case 0x1a:
		return constVal{kind: 'M', s: d.methName(uint32(raw))}, p
	}
	return constVal{kind: 'N'}, p
}

func (d *dexFile) fieldName(i uint32) string {
	if int64(i) >= int64(len(d.fields)) {
		return fmt.Sprintf("field@%d", i)
	}
	f := d.fields[i]
	return f.cls + "->" + f.name + ":" + f.typ
}

func (d *dexFile) methName(i uint32) string {
	if int64(i) >= int64(len(d.meths)) {
		return fmt.Sprintf("method@%d", i)
	}
	m := d.meths[i]
	return m.cls + "->" + m.name + d.protoSig(m.proto)
}

func (d *dexFile) protoSig(i uint32) string {
	if int64(i) >= int64(len(d.protos)) {
		return "()"
	}
	return d.protos[i].sig
}

// ---- Annotations ----

type annot struct {
	typ   string
	elems []annotElem
}

type annotElem struct {
	name string
	val  constVal
}

func (d *dexFile) annotation(p, depth int, budget *int) (annot, int) {
	t, p := uleb(d.data, p)
	n, p := uleb(d.data, p)
	a := annot{typ: d.typ(t)}
	cnt := min(int(n), (len(d.data)-p)/2)
	if depth > maxValueDepth {
		return a, p
	}
	for i := 0; i < cnt && p < len(d.data); i++ {
		var ni uint32
		ni, p = uleb(d.data, p)
		var v constVal
		v, p = d.encodedValue(p, depth+1, budget)
		if len(a.elems) < 256 {
			a.elems = append(a.elems, annotElem{d.str(ni), v})
		}
	}
	return a, p
}

func (d *dexFile) annotationSet(off int) []annot {
	if off <= 0 || off+4 > len(d.data) {
		return nil
	}
	n := min(int(u32(d.data, off)), (len(d.data)-off-4)/4, 256)
	var out []annot
	budget := 1 << 14
	for i := 0; i < n; i++ {
		o := int(u32(d.data, off+4+i*4))
		if o <= 0 || o+1 >= len(d.data) {
			continue
		}
		a, _ := d.annotation(o+1, 0, &budget) // the first byte is the visibility
		out = append(out, a)
	}
	return out
}

// classAnnotations returns the class's own annotations.
func (c *class) classAnnotations() []annot {
	if c.anno <= 0 {
		return nil
	}
	return c.dex.annotationSet(int(u32(c.dex.data, c.anno)))
}

// methodAnnotations returns the annotations of each method, keyed by name and signature.
func (c *class) methodAnnotations() map[string][]annot {
	if c.anno <= 0 || c.anno+16 > len(c.dex.data) {
		return nil
	}
	d := c.dex
	nf, nm := int(u32(d.data, c.anno+4)), int(u32(d.data, c.anno+8))
	room := (len(d.data) - c.anno - 16) / 8
	if nf > room || nm > room || nm == 0 {
		return nil
	}
	out := make(map[string][]annot, nm)
	for i := 0; i < nm; i++ {
		o := c.anno + 16 + (nf+i)*8
		mi := u32(d.data, o)
		if int64(mi) >= int64(len(d.meths)) {
			continue
		}
		m := d.meths[mi]
		out[m.name+d.protoSig(m.proto)] = d.annotationSet(int(u32(d.data, o+4)))
	}
	return out
}

// ---- Names ----

// javaName turns "Lcom/a/B;" into "com.a.B" ("[I" into "int[]").
func javaName(t string) string {
	dims := 0
	for strings.HasPrefix(t, "[") {
		t, dims = t[1:], dims+1
	}
	if len(t) > 2 && t[0] == 'L' && t[len(t)-1] == ';' {
		t = strings.ReplaceAll(t[1:len(t)-1], "/", ".")
	} else if len(t) == 1 {
		if n := map[string]string{"V": "void", "Z": "boolean", "B": "byte", "S": "short", "C": "char", "I": "int", "J": "long", "F": "float", "D": "double"}[t]; n != "" {
			t = n
		}
	}
	return t + strings.Repeat("[]", dims)
}

// descriptor turns "com.a.B", "com/a/B" or "Lcom/a/B;" into "Lcom/a/B;".
func descriptor(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "[") || strings.HasPrefix(name, "L") && strings.HasSuffix(name, ";") {
		return name
	}
	return "L" + strings.ReplaceAll(name, ".", "/") + ";"
}

// quote writes a string constant on one line, as smali does.
func quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
