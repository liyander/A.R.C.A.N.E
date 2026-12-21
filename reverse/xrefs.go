package reverse

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// XRef is one reference to an address: a call, a jump into another function, or
// a data reference (an instruction that loads or computes the address, such as
// lea/mov rip-relative on x86 or adrp+add/ldr on ARM64).
type XRef struct {
	From     uint64 `json:"from"`
	To       uint64 `json:"to"`
	Kind     string `json:"kind"` // call | jump | data
	Function string `json:"function,omitempty"`
	Via      uint64 `json:"via,omitempty"` // for strings: the data slot holding a pointer to it
}

// XrefIndex holds every reference found by one linear sweep of the code.
type XrefIndex struct {
	im   *image
	data []byte
	refs []XRef // sorted by To, then From
}

type xrefRaw struct {
	from, to uint64
	kind     uint8 // 0 call, 1 jump, 2 data
}

var xrefKinds = [...]string{"call", "jump", "data"}

// maxXrefs bounds memory on very large binaries.
const maxXrefs = 4_000_000

// BuildXrefs decodes all executable code once and indexes its references.
// Supported: x86, x86-64 and ARM64. Linear sweep: data embedded in code can add
// a few spurious references, which is the usual trade-off of static xrefs.
func BuildXrefs(data []byte) (*XrefIndex, error) {
	im, err := loadImage(data)
	if err != nil {
		return nil, err
	}
	if len(im.code) == 0 {
		return nil, errors.New("no executable sections found")
	}
	mapped := func(a uint64) bool {
		_, _, ok := im.addrToOff(a)
		return ok
	}
	isFunc := func(a uint64) bool {
		_, ok := im.names[a]
		return ok
	}
	raw := make([]xrefRaw, 0, 1<<16)
	add := func(from, to uint64, kind uint8) {
		if len(raw) < maxXrefs && mapped(to) {
			raw = append(raw, xrefRaw{from, to, kind})
		}
	}
	switch im.arch {
	case "x86-64", "x86":
		mode := 64
		if im.arch == "x86" {
			mode = 32
		}
		for _, seg := range im.code {
			code := segBytes(data, seg)
			pc := seg.addr
			for i := 0; i < len(code); {
				inst, err := x86asm.Decode(code[i:], mode)
				if err != nil || inst.Len == 0 {
					i++
					pc++
					continue
				}
				next := pc + uint64(inst.Len)
				isCall := inst.Op == x86asm.CALL
				isJump := inst.Op == x86asm.JMP || inst.Op >= x86asm.JA && inst.Op <= x86asm.JS
				for _, arg := range inst.Args {
					switch a := arg.(type) {
					case x86asm.Rel:
						t := uint64(int64(next) + int64(a))
						if isCall {
							add(pc, t, 0)
						} else if isJump && isFunc(t) {
							add(pc, t, 1) // tail call / jump into another function
						}
					case x86asm.Mem:
						var t uint64
						switch {
						case a.Base == x86asm.RIP:
							t = uint64(int64(next) + a.Disp)
						case a.Base == 0 && a.Index == 0 && a.Disp > 0:
							t = uint64(a.Disp)
						default:
							continue
						}
						if isCall {
							add(pc, t, 0) // call [import slot]
						} else {
							add(pc, t, 2)
						}
					case x86asm.Imm:
						if mode == 32 && a > 0x10000 && !isCall && !isJump {
							add(pc, uint64(a), 2) // absolute address pushed or moved (32-bit code)
						}
					}
				}
				i += inst.Len
				pc = next
			}
		}
	case "arm64":
		for _, seg := range im.code {
			code := segBytes(data, seg)
			var page [32]uint64 // last ADRP page per register
			var pageOK [32]bool
			for i := 0; i+4 <= len(code); i += 4 {
				pc := seg.addr + uint64(i)
				w := binary.LittleEndian.Uint32(code[i:])
				switch {
				case w&0xFC000000 == 0x94000000: // BL
					add(pc, pc+uint64(sext(uint64(w&0x3FFFFFF), 26)*4), 0)
				case w&0xFC000000 == 0x14000000: // B
					if t := pc + uint64(sext(uint64(w&0x3FFFFFF), 26)*4); isFunc(t) {
						add(pc, t, 1)
					}
				case w&0x9F000000 == 0x90000000: // ADRP
					rd := w & 31
					imm := sext(uint64((w>>5)&0x7FFFF)<<2|uint64((w>>29)&3), 21) << 12
					page[rd] = uint64(int64(pc&^0xFFF) + imm)
					pageOK[rd] = true
				case w&0x9F000000 == 0x10000000: // ADR
					imm := sext(uint64((w>>5)&0x7FFFF)<<2|uint64((w>>29)&3), 21)
					add(pc, uint64(int64(pc)+imm), 2)
				case w&0xFF800000 == 0x91000000: // ADD Xd, Xn, #imm (no shift / lsl 12)
					rn := (w >> 5) & 31
					if pageOK[rn] {
						imm := uint64((w >> 10) & 0xFFF)
						if w&(1<<22) != 0 {
							imm <<= 12
						}
						add(pc, page[rn]+imm, 2)
					}
				case w&0xFFC00000 == 0xF9400000, w&0xFFC00000 == 0xB9400000, w&0xFFC00000 == 0x39400000: // LDR X/W/B [Xn, #imm]
					rn := (w >> 5) & 31
					if pageOK[rn] {
						scale := map[uint32]uint64{0xF9400000: 8, 0xB9400000: 4, 0x39400000: 1}[w&0xFFC00000]
						add(pc, page[rn]+uint64((w>>10)&0xFFF)*scale, 2)
					}
				}
			}
		}
	default:
		return nil, fmt.Errorf("cross-references are not supported for %s", im.arch)
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].to != raw[j].to {
			return raw[i].to < raw[j].to
		}
		return raw[i].from < raw[j].from
	})
	idx := &XrefIndex{im: im, data: data, refs: make([]XRef, 0, len(raw))}
	for _, r := range raw {
		idx.refs = append(idx.refs, XRef{From: r.from, To: r.to, Kind: xrefKinds[r.kind]})
	}
	return idx, nil
}

func segBytes(data []byte, s segment) []byte {
	if s.off >= uint64(len(data)) {
		return nil
	}
	end := s.off + s.size
	if end > uint64(len(data)) {
		end = uint64(len(data))
	}
	return data[s.off:end]
}

func sext(v uint64, bits uint) int64 {
	shift := 64 - bits
	return int64(v<<shift) >> shift
}

// Count is the number of indexed references.
func (x *XrefIndex) Count() int { return len(x.refs) }

// containing names the function an address belongs to: exact when sizes are
// known, otherwise the nearest preceding function marked with "~".
func (x *XrefIndex) containing(a uint64) string {
	if f, ok := x.im.funcAt(a); ok {
		return f.Name
	}
	fs := x.im.funcs
	i := sort.Search(len(fs), func(i int) bool { return fs[i].Addr > a })
	if i > 0 && fs[i-1].Size == 0 {
		return "~" + fs[i-1].Name
	}
	return ""
}

// Range returns references to any address in [lo, hi).
func (x *XrefIndex) Range(lo, hi uint64, limit int) ([]XRef, int) {
	i := sort.Search(len(x.refs), func(i int) bool { return x.refs[i].To >= lo })
	out := []XRef{}
	total := 0
	for ; i < len(x.refs) && x.refs[i].To < hi; i++ {
		total++
		if limit > 0 && len(out) >= limit {
			continue
		}
		r := x.refs[i]
		r.Function = x.containing(r.From)
		out = append(out, r)
	}
	return out, total
}

// XrefResult answers "who references this?".
type XrefResult struct {
	Target   string   `json:"target"`
	Address  uint64   `json:"address"`
	Size     uint64   `json:"size,omitempty"`
	Refs     []XRef   `json:"refs"`
	Total    int      `json:"total"`
	Callers  []string `json:"callers"`            // distinct functions holding the references
	Pointers []uint64 `json:"pointers,omitempty"` // data slots that point at the target (strings)
}

// To resolves a target and lists its references. Target forms:
//   - a function name, "entry", 0x address or name+0xoff (as in Disassemble);
//   - "str:0x<file offset>:<length>" for a string found by ExtractStrings;
//   - "@0x<address>" for one exact address.
func (x *XrefIndex) To(target string, limit int) (*XrefResult, error) {
	t := strings.TrimSpace(target)
	var lo, hi uint64
	res := &XrefResult{Target: t}
	switch {
	case strings.HasPrefix(t, "str:"):
		var off, n uint64
		if _, err := fmt.Sscanf(strings.TrimPrefix(t, "str:"), "0x%x:%d", &off, &n); err != nil || n == 0 {
			return nil, fmt.Errorf("string target must look like str:0x<offset>:<length>")
		}
		a, ok := x.offToAddr(off)
		if !ok {
			return nil, fmt.Errorf("file offset 0x%x is not mapped into memory", off)
		}
		lo, hi = a, a+n
		res.Address, res.Size = lo, hi-lo
		res.Refs, res.Total = x.Range(lo, hi, limit)
		// Strings held in globals (Go string headers, C pointer tables) are reached
		// through a pointer in data: find those slots, then the code that loads them.
		for _, slot := range x.pointersTo(lo, hi, 16) {
			res.Pointers = append(res.Pointers, slot)
			refs, n := x.Range(slot, slot+8, limit)
			for i := range refs {
				refs[i].Via = slot
			}
			res.Refs = append(res.Refs, refs...)
			res.Total += n
		}
		x.fillCallers(res, lo, hi)
		return res, nil
	case strings.HasPrefix(t, "@"):
		a, _, _, err := x.im.resolveTarget(strings.TrimPrefix(t, "@"))
		if err != nil {
			return nil, err
		}
		lo, hi = a, a+1
	default:
		a, name, _, err := x.im.resolveTarget(t)
		if err != nil {
			return nil, err
		}
		if name != "" {
			res.Target = name
		}
		lo, hi = a, a+1 // calls and jumps land on the start of a function
	}
	res.Address, res.Size = lo, hi-lo
	res.Refs, res.Total = x.Range(lo, hi, limit)
	x.fillCallers(res, lo, hi)
	return res, nil
}

func (x *XrefIndex) fillCallers(res *XrefResult, lo, hi uint64) {
	seen := map[string]bool{}
	all, _ := x.Range(lo, hi, 0)
	for _, slot := range res.Pointers {
		more, _ := x.Range(slot, slot+8, 0)
		all = append(all, more...)
	}
	for _, r := range all {
		if r.Function != "" && !seen[r.Function] {
			seen[r.Function] = true
			res.Callers = append(res.Callers, r.Function)
		}
	}
	sort.Strings(res.Callers)
	if res.Callers == nil {
		res.Callers = []string{}
	}
	if res.Refs == nil {
		res.Refs = []XRef{}
	}
}

// pointersTo scans the non-code mapped data for aligned pointer-sized values
// that point into [lo, hi), returning the addresses of those slots.
func (x *XrefIndex) pointersTo(lo, hi uint64, limit int) []uint64 {
	if x.data == nil {
		return nil
	}
	size := 8
	if x.im.bits == 32 {
		size = 4
	}
	var out []uint64
	for _, s := range x.im.segs {
		if x.isCode(s.addr) {
			continue
		}
		b := segBytes(x.data, s)
		for i := 0; i+size <= len(b); i += size {
			var v uint64
			if size == 8 {
				v = binary.LittleEndian.Uint64(b[i:])
			} else {
				v = uint64(binary.LittleEndian.Uint32(b[i:]))
			}
			if v >= lo && v < hi {
				out = append(out, s.addr+uint64(i))
				if len(out) >= limit {
					return out
				}
			}
		}
	}
	return out
}

func (x *XrefIndex) isCode(a uint64) bool {
	for _, c := range x.im.code {
		if a >= c.addr && a < c.addr+c.size {
			return true
		}
	}
	return false
}

// offToAddr maps a file offset to its virtual address.
func (x *XrefIndex) offToAddr(off uint64) (uint64, bool) {
	for _, s := range x.im.segs {
		if off >= s.off && off < s.off+s.size {
			return s.addr + (off - s.off), true
		}
	}
	return 0, false
}
