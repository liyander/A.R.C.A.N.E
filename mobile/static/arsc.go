package static

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// resources.arsc and the compiled XML that goes with it. Values are read from
// the raw table on demand, so a large table costs little more than its size.

type resTable struct {
	data string
	pool strPool
	pkgs []*resPkg
}

type resPkg struct {
	id    uint32
	name  string
	types strPool
	keys  strPool
	chunk map[uint32][]resType // by type id
}

type resType struct {
	off     int // chunk offset
	hdr     int
	size    int
	entries int // entryCount
	start   int // entriesStart, relative to the chunk
	flags   byte
	cfg     resConfig
}

type resConfig struct {
	locale  string
	density uint32
	sdk     uint32
	night   bool
	other   bool // qualified by something else (orientation, size, country …)
}

const (
	densityAny  = 0xfffe
	densityNone = 0xffff
)

type resValue struct {
	cfg   resConfig
	typ   byte
	data  uint32
	items []resItem // for complex values (arrays, styles, plurals)
}

type resItem struct {
	name uint32
	typ  byte
	data uint32
}

const (
	typeNull   = 0x00
	typeRef    = 0x01
	typeAttr   = 0x02
	typeString = 0x03
	typeFloat  = 0x04
	typeDimen  = 0x05
	typeFrac   = 0x06
	typeDec    = 0x10
	typeHex    = 0x11
	typeBool   = 0x12
	typeColor0 = 0x1c
	typeColor3 = 0x1f
)

// strPool is a ResStringPool, read lazily.
type strPool struct {
	data         string
	n            int
	index, start int
	utf8         bool
}

func parsePool(data string, off, limit int) strPool {
	if off < 0 || off+28 > len(data) || u16(data, off) != 0x0001 {
		return strPool{}
	}
	hdr, size := int(u16(data, off+2)), int(u32(data, off+4))
	end := min(off+size, limit, len(data))
	if size < 28 || hdr < 28 || end <= off+hdr {
		return strPool{}
	}
	return strPool{data: data[:end], n: min(int(u32(data, off+8)), (end-off-hdr)/4), index: off + hdr, start: off + int(u32(data, off+20)),
		utf8: u32(data, off+16)&0x100 != 0}
}

func (p *strPool) get(i uint32) string {
	if int64(i) >= int64(p.n) {
		return ""
	}
	o := p.start + int(u32(p.data, p.index+int(i)*4))
	d := p.data
	if o < 0 || o+2 > len(d) {
		return ""
	}
	if p.utf8 {
		if d[o]&0x80 != 0 { // UTF-16 length, unused
			o++
		}
		o++
		b, _ := u8(d, o)
		n := int(b)
		o++
		if n&0x80 != 0 {
			b, _ := u8(d, o)
			n = (n&0x7f)<<8 | int(b)
			o++
		}
		if o+n > len(d) {
			return ""
		}
		return strings.ToValidUTF8(d[o:o+n], "\uFFFD")
	}
	n := int(u16(d, o))
	o += 2
	if n&0x8000 != 0 {
		n = (n&0x7fff)<<16 | int(u16(d, o))
		o += 2
	}
	if n < 0 || o+n*2 > len(d) {
		return ""
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = uint16(u16(d, o+i*2))
	}
	return string(utf16.Decode(u))
}

func parseResTable(data string) (*resTable, error) {
	if len(data) < 12 || u16(data, 0) != 0x0002 {
		return nil, errors.New("not a resource table")
	}
	t := &resTable{data: data}
	chunks(data, int(u16(data, 2)), len(data), func(typ uint32, off, hdr, size int) {
		switch typ {
		case 0x0001:
			if t.pool.n == 0 {
				t.pool = parsePool(data, off, off+size)
			}
		case 0x0200:
			if hdr < 284 || len(t.pkgs) >= 64 {
				return
			}
			p := &resPkg{id: u32(data, off+8), chunk: map[uint32][]resType{}}
			name := make([]uint16, 0, 128)
			for i := 0; i < 128; i++ {
				c := u16(data, off+12+i*2)
				if c == 0 {
					break
				}
				name = append(name, uint16(c))
			}
			p.name = string(utf16.Decode(name))
			p.types = parsePool(data, off+int(u32(data, off+268)), off+size)
			p.keys = parsePool(data, off+int(u32(data, off+276)), off+size)
			n := 0
			chunks(data, off+hdr, off+size, func(typ uint32, o, h, s int) {
				if typ != 0x0201 || h < 20+4 || n >= 1<<16 {
					return
				}
				n++
				id, _ := u8(data, o+8)
				fl, _ := u8(data, o+9)
				p.chunk[uint32(id)] = append(p.chunk[uint32(id)], resType{off: o, hdr: h, size: s, flags: fl,
					entries: int(u32(data, o+12)), start: int(u32(data, o+16)), cfg: parseConfig(data, o+20, o+h)})
			})
			t.pkgs = append(t.pkgs, p)
		}
	})
	if len(t.pkgs) == 0 {
		return nil, errors.New("no resource package")
	}
	return t, nil
}

// chunks walks the chunks between off and end.
func chunks(data string, off, end int, fn func(typ uint32, off, hdr, size int)) {
	end = min(end, len(data))
	for off >= 0 && off+8 <= end {
		hdr, size := int(u16(data, off+2)), int(u32(data, off+4))
		if size < 8 || hdr < 8 || hdr > size || off+size > end {
			return
		}
		fn(u16(data, off), off, hdr, size)
		off += size
	}
}

func parseConfig(d string, o, end int) resConfig {
	var c resConfig
	size := int(u32(d, o))
	if size < 4 || o+size > end {
		size = end - o
	}
	at := func(i int) byte {
		if i < size {
			b, _ := u8(d, o+i)
			return b
		}
		return 0
	}
	if u32(d, o+4) != 0 { // mcc, mnc
		c.other = true
	}
	if a, b := at(8), at(9); a != 0 && a&0x80 == 0 {
		c.locale = string([]byte{a, b})
	} else if a != 0 { // packed three-letter language
		c.locale = string([]byte{'a' + b&0x1f, 'a' + (b&0xe0)>>5 + (a&3)<<3, 'a' + (a&0x7c)>>2})
	}
	if a, b := at(10), at(11); a != 0 && a&0x80 == 0 {
		c.locale += "-" + string([]byte{a, b})
	}
	if at(12) != 0 || at(13) != 0 {
		c.other = true
	}
	if size >= 16 {
		c.density = u16(d, o+14)
	}
	if size >= 26 {
		c.sdk = u16(d, o+24)
	}
	if size >= 24 && (u32(d, o+16) != 0 || u32(d, o+20) != 0) {
		c.other = true
	}
	if size >= 32 {
		if at(28) != 0 || at(30) != 0 || at(31) != 0 {
			c.other = true
		}
		c.night = at(29)&0x30 == 0x20
		if at(29)&0x0f != 0 {
			c.other = true
		}
	}
	return c
}

func (t *resTable) pkg(id uint32) *resPkg {
	for _, p := range t.pkgs {
		if p.id == id>>24 {
			return p
		}
	}
	return nil
}

// entry returns the offset of entry e of a type chunk, or 0.
func (t *resTable) entry(rt *resType, e int) int {
	d := t.data
	idx := rt.off + rt.hdr
	end := rt.off + rt.size
	rel := -1
	switch {
	case rt.flags&1 != 0: // sparse: sorted (index, offset/4) pairs
		n := min(rt.entries, (end-idx)/4)
		i := sort.Search(n, func(i int) bool { return int(u16(d, idx+i*4)) >= e })
		if i < n && int(u16(d, idx+i*4)) == e {
			rel = int(u16(d, idx+i*4+2)) * 4
		}
	case rt.flags&2 != 0: // 16-bit offsets
		if e < rt.entries && idx+e*2+2 <= end {
			if v := u16(d, idx+e*2); v != 0xffff {
				rel = int(v) * 4
			}
		}
	default:
		if e < rt.entries && idx+e*4+4 <= end {
			if v := u32(d, idx+e*4); v != noIndex {
				rel = int(v)
			}
		}
	}
	if rel < 0 {
		return 0
	}
	if o := rt.off + rt.start + rel; o > 0 && o+8 <= end {
		return o
	}
	return 0
}

func (t *resTable) key(o int) uint32 {
	if u16(t.data, o+2)&8 != 0 {
		return u16(t.data, o)
	}
	return u32(t.data, o+4)
}

func (t *resTable) value(rt *resType, o int) resValue {
	d := t.data
	v := resValue{cfg: rt.cfg}
	fl := u16(d, o+2)
	switch {
	case fl&8 != 0: // compact entry
		v.typ, v.data = byte(fl>>8), u32(d, o+4)
	case fl&1 != 0:
		n := min(int(u32(d, o+12)), (rt.off+rt.size-o-16)/12, 4096)
		for i := 0; i < n; i++ {
			q := o + 16 + i*12
			ty, _ := u8(d, q+7)
			v.items = append(v.items, resItem{u32(d, q), ty, u32(d, q+8)})
		}
	default:
		q := o + int(u16(d, o))
		ty, _ := u8(d, q+3)
		v.typ, v.data = ty, u32(d, q+4)
	}
	return v
}

// lookup returns every configuration's value of a resource.
func (t *resTable) lookup(id uint32) []resValue {
	p := t.pkg(id)
	if p == nil {
		return nil
	}
	var out []resValue
	ts := p.chunk[id>>16&0xff]
	for i := range ts {
		if o := t.entry(&ts[i], int(id&0xffff)); o > 0 {
			out = append(out, t.value(&ts[i], o))
			if len(out) >= 512 {
				break
			}
		}
	}
	return out
}

// name returns "string/app_name", or "" when the id is unknown.
func (t *resTable) name(id uint32) string {
	p := t.pkg(id)
	if p == nil {
		return ""
	}
	ty := id >> 16 & 0xff
	if ty == 0 {
		return ""
	}
	ts := p.chunk[ty]
	for i := range ts {
		if o := t.entry(&ts[i], int(id&0xffff)); o > 0 {
			return p.types.get(ty-1) + "/" + p.keys.get(t.key(o))
		}
	}
	return ""
}

// best picks the default value: no locale first, then English, then anything.
func best(vs []resValue) (resValue, bool) {
	score := func(c resConfig) int {
		s := 0
		if c.locale != "" {
			s += 4
			if !strings.HasPrefix(c.locale, "en") {
				s += 4
			}
		}
		if c.other {
			s += 2
		}
		if c.night {
			s++
		}
		return s
	}
	if len(vs) == 0 {
		return resValue{}, false
	}
	b := vs[0]
	for _, v := range vs[1:] {
		if s, t := score(v.cfg), score(b.cfg); s < t || s == t && v.cfg.sdk > b.cfg.sdk {
			b = v
		}
	}
	return b, true
}

// text renders a simple value.
func (t *resTable) text(ty byte, data uint32) string {
	switch {
	case ty == typeString:
		return t.pool.get(data)
	case ty == typeRef:
		return fmt.Sprintf("@0x%08x", data)
	case ty == typeAttr:
		return fmt.Sprintf("?0x%08x", data)
	case ty == typeDec:
		return fmt.Sprint(int32(data))
	case ty == typeBool:
		return fmt.Sprint(data != 0)
	case ty >= typeColor0 && ty <= typeColor3:
		return fmt.Sprintf("#%08x", data)
	case ty == typeNull:
		return ""
	}
	return fmt.Sprintf("0x%x", data)
}

// all visits the default value of every resource of the named type ("string",
// "bool", "xml" …), or of every type when kind is "".
func (t *resTable) all(kind string, fn func(id uint32, name string, v resValue) bool) {
	for _, p := range t.pkgs {
		ids := make([]uint32, 0, len(p.chunk))
		for ty := range p.chunk {
			ids = append(ids, ty)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, ty := range ids {
			if ty == 0 {
				continue
			}
			tn := p.types.get(ty - 1)
			if kind != "" && tn != kind {
				continue
			}
			ts := p.chunk[ty]
			n := 0
			for i := range ts {
				m := ts[i].entries
				if ts[i].flags&1 != 0 {
					m = 1 << 16
				}
				n = max(n, min(m, 1<<16))
			}
			for e := 0; e < n; e++ {
				var vs []resValue
				key := ""
				for i := range ts {
					// Translations are skipped: the default says what matters.
					if ts[i].cfg.locale != "" && !strings.HasPrefix(ts[i].cfg.locale, "en") {
						continue
					}
					if o := t.entry(&ts[i], e); o > 0 {
						vs = append(vs, t.value(&ts[i], o))
						if key == "" {
							key = p.keys.get(t.key(o))
						}
					}
				}
				if v, ok := best(vs); ok && !fn(p.id<<24|ty<<16|uint32(e), tn+"/"+key, v) {
					return
				}
			}
		}
	}
}

// ---- Resources across the base APK and its splits ----

func (b *bundle) resName(id uint32) string {
	for _, p := range b.parts {
		if p.res != nil {
			if n := p.res.name(id); n != "" {
				return n
			}
		}
	}
	return ""
}

func (b *bundle) resValues(id uint32) []resValue {
	var out []resValue
	for _, p := range b.parts {
		if p.res == nil {
			continue
		}
		for _, v := range p.res.lookup(id) {
			if v.typ == typeString { // the pool differs per table: carry the text
				v.items = nil
			}
			out = append(out, v)
		}
	}
	return out
}

// resolve follows a resource to its default value as text. ok is false when the
// resource does not exist here.
func (b *bundle) resolve(id uint32) (string, bool) {
	for depth := 0; depth < 10; depth++ {
		found := false
		for _, p := range b.parts {
			if p.res == nil {
				continue
			}
			v, ok := best(p.res.lookup(id))
			if !ok {
				continue
			}
			found = true
			if v.typ == typeRef && v.data != 0 && v.data != id {
				id = v.data
				break
			}
			if len(v.items) > 0 {
				var parts []string
				for _, it := range v.items {
					parts = append(parts, p.res.text(it.typ, it.data))
				}
				return strings.Join(parts, ", "), true
			}
			return p.res.text(v.typ, v.data), true
		}
		if !found {
			return "", false
		}
	}
	return "", false
}

// refID parses the "@0x7f010203" form that the binary XML parser writes.
func refID(s string) (uint32, bool) {
	var id uint32
	if !strings.HasPrefix(s, "@0x") {
		return 0, false
	}
	if _, err := fmt.Sscanf(s[3:], "%x", &id); err != nil || id == 0 {
		return 0, false
	}
	return id, true
}

// attr resolves an XML attribute value: a reference becomes the value it points
// to, anything else stays as it is.
func (b *bundle) attr(v string) string {
	if id, ok := refID(v); ok {
		if s, ok := b.resolve(id); ok {
			return s
		}
		if n := frameworkRes[id]; n != "" {
			return n
		}
	}
	return v
}

var frameworkRes = map[uint32]string{0x01040000: "Cancel", 0x0106000d: "#00000000", 0x0106000b: "#ffffffff", 0x0106000c: "#ff000000"}

// file finds the member a file resource (XML, drawable, raw) points to.
func (b *bundle) file(id uint32) (*part, string) {
	name, ok := b.resolve(id)
	if !ok {
		return nil, ""
	}
	for _, p := range b.parts {
		if p.files[name] != nil {
			return p, name
		}
	}
	return nil, ""
}

// xml reads and decodes the XML resource with the given reference.
func (b *bundle) xml(ref string) (*xmlDoc, string) {
	id, ok := refID(ref)
	if !ok {
		return nil, ""
	}
	p, name := b.file(id)
	if p == nil {
		return nil, ""
	}
	raw, err := p.read(name, maxXMLBytes)
	if err != nil {
		return nil, ""
	}
	doc, err := parseXML(raw)
	if err != nil {
		return nil, ""
	}
	return doc, p.label(name)
}
