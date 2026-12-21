package reverse

import (
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// FuncChange is one function in a binary diff.
type FuncChange struct {
	Name   string `json:"name"`
	Status string `json:"status"` // added | removed | changed
	AddrA  uint64 `json:"addr_a,omitempty"`
	AddrB  uint64 `json:"addr_b,omitempty"`
	SizeA  uint64 `json:"size_a,omitempty"`
	SizeB  uint64 `json:"size_b,omitempty"`
	// Similarity of the normalized instruction sequences, 0..1 (changed only).
	Similarity float64 `json:"similarity,omitempty"`
}

// BinaryDiff compares two builds of a program function by function.
type BinaryDiff struct {
	ArchA     string       `json:"arch_a"`
	ArchB     string       `json:"arch_b"`
	FuncsA    int          `json:"funcs_a"`
	FuncsB    int          `json:"funcs_b"`
	Same      int          `json:"same"`
	Changed   int          `json:"changed"`
	Added     int          `json:"added"`
	Removed   int          `json:"removed"`
	Changes   []FuncChange `json:"changes"`
	Truncated bool         `json:"truncated"`
	Note      string       `json:"note,omitempty"`
}

// Operands that differ between builds without a code change: addresses,
// immediates, displacements and resolved symbol names in angle brackets.
var diffNoise = regexp.MustCompile(`0x[0-9a-f]+|\b\d+\b|<[^>]*>|#-?[0-9a-fx]+`)

// fingerprint returns the normalized instruction lines of a function.
func (im *image) fingerprint(data []byte, f Function) []string {
	off, avail, ok := im.addrToOff(f.Addr)
	if !ok || f.Size == 0 {
		return nil
	}
	if f.Size < avail {
		avail = f.Size
	}
	if avail > 1<<16 {
		avail = 1 << 16
	}
	end := off + avail
	if end > uint64(len(data)) {
		end = uint64(len(data))
	}
	code := data[off:end]
	var out []string
	for _, ins := range decodeRange(im, code, f.Addr, 20000) {
		t := strings.ToLower(ins.Text)
		// drop the symbolized target of calls/jumps but keep the mnemonic
		t = diffNoise.ReplaceAllString(t, "N")
		out = append(out, t)
	}
	return out
}

// decodeRange decodes code without symbol lookups (cheap, for fingerprints).
func decodeRange(im *image, code []byte, addr uint64, max int) []Instruction {
	saved := im.names
	im.names = map[uint64]string{}
	savedFuncs := im.funcs
	im.funcs = nil
	defer func() { im.names, im.funcs = saved, savedFuncs }()
	d, err := disassembleCode(im, code, addr, max)
	if err != nil {
		return nil
	}
	return d.Instructions
}

// withSizes fills unknown function sizes from the distance to the next function.
func withSizes(fs []Function) []Function {
	out := make([]Function, len(fs))
	copy(out, fs)
	for i := range out {
		if out[i].Size == 0 && i+1 < len(out) {
			if d := out[i+1].Addr - out[i].Addr; d > 0 && d < 1<<16 {
				out[i].Size = d
			}
		}
	}
	return out
}

// DiffBinaries compares two executables of the same program. Functions are
// matched by name (stripped binaries without recoverable names cannot be
// matched); a function is "changed" when its normalized instructions differ.
func DiffBinaries(a, b []byte, limit int) (*BinaryDiff, error) {
	ia, err := loadImage(a)
	if err != nil {
		return nil, err
	}
	ib, err := loadImage(b)
	if err != nil {
		return nil, err
	}
	res := &BinaryDiff{ArchA: ia.arch, ArchB: ib.arch, Changes: []FuncChange{}}
	fa, fb := withSizes(ia.funcs), withSizes(ib.funcs)
	res.FuncsA, res.FuncsB = len(fa), len(fb)
	if ia.arch != ib.arch {
		res.Note = "different architectures: only added/removed names are meaningful"
	}
	byName := func(fs []Function) map[string]Function {
		m := make(map[string]Function, len(fs))
		for _, f := range fs {
			if _, dup := m[f.Name]; !dup && f.Name != "" {
				m[f.Name] = f
			}
		}
		return m
	}
	ma, mb := byName(fa), byName(fb)
	if len(ma) == 0 || len(mb) == 0 {
		res.Note = "one of the files has no named functions (stripped): functions cannot be matched"
	}
	var changes []FuncChange
	for name, f := range ma {
		g, ok := mb[name]
		if !ok {
			changes = append(changes, FuncChange{Name: name, Status: "removed", AddrA: f.Addr, SizeA: f.Size})
			continue
		}
		if ia.arch != ib.arch {
			continue
		}
		pa, pb := ia.fingerprint(a, f), ib.fingerprint(b, g)
		if hashLines(pa) == hashLines(pb) {
			res.Same++
			continue
		}
		changes = append(changes, FuncChange{Name: name, Status: "changed", AddrA: f.Addr, AddrB: g.Addr, SizeA: f.Size, SizeB: g.Size, Similarity: similarity(pa, pb)})
	}
	for name, g := range mb {
		if _, ok := ma[name]; !ok {
			changes = append(changes, FuncChange{Name: name, Status: "added", AddrB: g.Addr, SizeB: g.Size})
		}
	}
	for _, c := range changes {
		switch c.Status {
		case "added":
			res.Added++
		case "removed":
			res.Removed++
		case "changed":
			res.Changed++
		}
	}
	// Most interesting first: changed (least similar first), then added, then removed.
	rank := map[string]int{"changed": 0, "added": 1, "removed": 2}
	sort.Slice(changes, func(i, j int) bool {
		if rank[changes[i].Status] != rank[changes[j].Status] {
			return rank[changes[i].Status] < rank[changes[j].Status]
		}
		if changes[i].Status == "changed" && changes[i].Similarity != changes[j].Similarity {
			return changes[i].Similarity < changes[j].Similarity
		}
		return changes[i].Name < changes[j].Name
	})
	if limit > 0 && len(changes) > limit {
		changes = changes[:limit]
		res.Truncated = true
	}
	res.Changes = changes
	return res, nil
}

func hashLines(l []string) string {
	h := sha1.New()
	for _, s := range l {
		h.Write([]byte(s))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// similarity is 2*LCS/(len a + len b) over instruction lines, bounded for speed.
func similarity(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	if len(a) > 2000 {
		a = a[:2000]
	}
	if len(b) > 2000 {
		b = b[:2000]
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			if a[i-1] == b[j-1] {
				cur[j] = prev[j-1] + 1
			} else if prev[j] > cur[j-1] {
				cur[j] = prev[j]
			} else {
				cur[j] = cur[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return float64(2*prev[len(b)]) / float64(len(a)+len(b))
}
