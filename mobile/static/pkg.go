package static

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Opening packages: a single .apk, or an .apks/.xapk/.apkm bundle (a ZIP of APKs).

const (
	maxDexBytes    = 256 << 20 // one DEX file
	maxAllDexBytes = 768 << 20 // all DEX files of an app
	maxXMLBytes    = 16 << 20
	maxArscBytes   = 256 << 20
	maxAPKBytes    = 2 << 30 // one APK inside a bundle
	maxBundleAPKs  = 512
)

// ErrNotAPK is returned for files that hold no Android app.
var ErrNotAPK = errors.New("not an APK, .apks or .xapk file")

// part is one APK: the app itself, or one split of it.
type part struct {
	name     string // "" for a plain APK, else its name inside the bundle
	zr       *zip.Reader
	r        io.ReaderAt
	size     int64
	files    map[string]*zip.File
	manifest *manifest
	res      *resTable
	base     bool
}

// bundle is an opened app: its base APK first, then its splits.
type bundle struct {
	path    string
	parts   []*part
	closers []func()
}

func (b *bundle) close() {
	for i := len(b.closers) - 1; i >= 0; i-- {
		b.closers[i]()
	}
	b.closers = nil
}

func newPart(name string, r io.ReaderAt, size int64) (*part, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAPK, err)
	}
	p := &part{name: name, zr: zr, r: r, size: size, files: make(map[string]*zip.File, len(zr.File))}
	for _, f := range zr.File {
		if _, dup := p.files[f.Name]; !dup {
			p.files[f.Name] = f
		}
	}
	return p, nil
}

// openBundle opens an APK or a bundle of APKs. tmp is where splits that are
// compressed inside the bundle are unpacked; they are deleted on close.
func openBundle(file, tmp string) (*bundle, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	b := &bundle{path: file, closers: []func(){func() { f.Close() }}}
	fail := func(err error) (*bundle, error) { b.close(); return nil, err }
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	outer, err := newPart("", f, st.Size())
	if err != nil {
		return fail(err)
	}
	if outer.files["AndroidManifest.xml"] != nil {
		outer.base = true
		b.parts = []*part{outer}
		return b, nil
	}
	list := chooseAPKs(outer.zr)
	if len(list) == 0 {
		return fail(ErrNotAPK)
	}
	for _, a := range list {
		var p *part
		var perr error
		if a.f.Method == zip.Store {
			off, err := a.f.DataOffset()
			if err != nil {
				continue
			}
			n := int64(a.f.UncompressedSize64)
			if off < 0 || n < 0 || off+n > st.Size() {
				continue
			}
			p, perr = newPart(a.Name, io.NewSectionReader(f, off, n), n)
		} else {
			t, err := os.CreateTemp(tmp, "split-*.apk")
			if err != nil {
				return fail(err)
			}
			b.closers = append(b.closers, func() { t.Close(); os.Remove(t.Name()) })
			n, err := copyEntry(t, a.f, maxAPKBytes)
			if err != nil {
				return fail(fmt.Errorf("unpacking %s: %w", a.Name, err))
			}
			p, perr = newPart(a.Name, t, n)
		}
		if perr != nil || p.files["AndroidManifest.xml"] == nil {
			continue
		}
		p.base = a.Base
		b.parts = append(b.parts, p)
	}
	if len(b.parts) == 0 {
		return fail(ErrNotAPK)
	}
	return b, nil
}

// openEntry opens a ZIP member. Like Android, it treats an unknown compression
// method as stored: packers use that to hide files from ordinary ZIP tools.
func openEntry(f *zip.File) (io.ReadCloser, error) {
	rc, err := f.Open()
	if errors.Is(err, zip.ErrAlgorithm) {
		raw, rerr := f.OpenRaw()
		if rerr != nil {
			return nil, rerr
		}
		return io.NopCloser(raw), nil
	}
	return rc, err
}

func copyEntry(w io.Writer, f *zip.File, limit int64) (int64, error) {
	if limit <= 0 || f.UncompressedSize64 > uint64(limit) {
		return 0, fmt.Errorf("larger than %d MB", limit>>20)
	}
	rc, err := openEntry(f)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	n, err := io.Copy(w, io.LimitReader(rc, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("larger than %d MB", limit>>20)
	}
	return n, err
}

// readEntry reads up to limit bytes of a member as a string (without a second
// copy). A checksum error still returns the data: packers break checksums too.
func readEntry(f *zip.File, limit int64) (string, error) {
	if f == nil {
		return "", os.ErrNotExist
	}
	rc, err := openEntry(f)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	var b strings.Builder
	// Deflate expands at most 1032 times, so a false size cannot reserve much.
	b.Grow(int(min(f.UncompressedSize64, f.CompressedSize64*1040+64, uint64(limit))))
	_, err = io.Copy(&b, io.LimitReader(rc, limit))
	if b.Len() > 0 && (errors.Is(err, zip.ErrChecksum) || errors.Is(err, io.ErrUnexpectedEOF)) {
		err = nil
	}
	return b.String(), err
}

func (p *part) read(name string, limit int64) (string, error) { return readEntry(p.files[name], limit) }

// label names a member for evidence: "config.arm64_v8a.apk!lib/…" in a bundle.
func (p *part) label(member string) string {
	if p.name == "" || p.base {
		return member
	}
	return path.Base(p.name) + "!" + member
}

// ---- Split packages ----

// PackagedAPK is one APK inside an .apks, .xapk or .apkm file.
type PackagedAPK struct {
	Name string `json:"name"` // path inside the bundle
	Base bool   `json:"base"`
	ABI  string `json:"abi,omitempty"` // "arm64-v8a" for a native-code split
	Size int64  `json:"size"`

	f *zip.File
}

var (
	abiSplit   = regexp.MustCompile(`(?i)(?:^|[._-])(arm64[_-]v8a|armeabi[_-]v7a|armeabi|x86[_-]64|x86|mips64|mips)(?:_\d+)?\.apk$`)
	otherSplit = regexp.MustCompile(`(?i)(?:^|[/._-])(?:split_)?config\.|(?:^|[/-])(?:[a-z]{2,3}|[lmhxtv]+dpi|nodpi|tvdpi)(?:_\d+)?\.apk$|^split_`)
)

// chooseAPKs picks the APKs that together form the app. A bundletool .apks file
// may hold several ways to install it: one universal APK, standalone APKs per
// device, or a set of splits. Only one of them is returned.
func chooseAPKs(zr *zip.Reader) []PackagedAPK {
	var all []PackagedAPK
	baseName := ""
	for _, f := range zr.File {
		n := f.Name
		if strings.EqualFold(n, "manifest.json") && f.UncompressedSize64 < 1<<20 { // .xapk
			if s, err := readEntry(f, 1<<20); err == nil {
				var m struct {
					Package string `json:"package_name"`
					Splits  []struct{ File, ID string }
				}
				if json.Unmarshal([]byte(s), &m) == nil {
					baseName = m.Package + ".apk"
					for _, sp := range m.Splits {
						if sp.ID == "base" {
							baseName = sp.File
						}
					}
				}
			}
		}
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(n), ".apk") || len(all) >= maxBundleAPKs {
			continue
		}
		a := PackagedAPK{Name: n, Size: int64(f.UncompressedSize64), f: f}
		if m := abiSplit.FindStringSubmatch(path.Base(n)); m != nil {
			a.ABI = normalABI(m[1])
		}
		all = append(all, a)
	}
	pick := func(keep func(n string) bool) []PackagedAPK {
		var out []PackagedAPK
		for _, a := range all {
			if keep(strings.ToLower(a.Name)) {
				out = append(out, a)
			}
		}
		return out
	}
	set := pick(func(n string) bool { return path.Base(n) == "universal.apk" })
	if len(set) == 0 {
		// Variants of one module repeat with a numeric suffix (base-master_2.apk).
		set = pick(func(n string) bool { return strings.HasPrefix(n, "splits/") && !variantSuffix.MatchString(n) })
	}
	if len(set) == 0 {
		set = pick(func(n string) bool { return strings.HasPrefix(n, "standalones/") })
		sort.SliceStable(set, func(i, j int) bool { return set[i].Size > set[j].Size })
		if len(set) > 1 {
			set = set[:1]
		}
	}
	if len(set) == 0 {
		set = all
	}
	base := -1
	for i, a := range set {
		n := strings.ToLower(path.Base(a.Name))
		switch {
		case baseName != "" && a.Name == baseName, n == "base.apk", n == "base-master.apk", n == "universal.apk":
			base = i
		}
		if base >= 0 {
			break
		}
	}
	if base < 0 { // the largest APK that does not look like a configuration split
		for i, a := range set {
			if a.ABI == "" && !otherSplit.MatchString(path.Base(a.Name)) && (base < 0 || a.Size > set[base].Size) {
				base = i
			}
		}
	}
	if base < 0 {
		for i, a := range set {
			if base < 0 || a.Size > set[base].Size {
				base = i
			}
		}
	}
	if base > 0 {
		b := set[base]
		copy(set[1:base+1], set[:base])
		set[0] = b
	}
	if len(set) > 0 {
		set[0].Base = true
	}
	return set
}

var variantSuffix = regexp.MustCompile(`_\d+\.apk$`)

func normalABI(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, "_", "-"))
	if s == "x86-64" {
		return "x86_64"
	}
	return s
}

// ListAPKs lists the APKs that form the app in a .apks, .xapk or .apkm file, the
// base APK first. For a plain .apk it returns nil and no error.
func ListAPKs(file string) ([]PackagedAPK, error) {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAPK, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == "AndroidManifest.xml" {
			return nil, nil
		}
	}
	list := chooseAPKs(&zr.Reader)
	if len(list) == 0 {
		return nil, ErrNotAPK
	}
	for i := range list {
		list[i].f = nil
	}
	return list, nil
}

// ExtractAPKs writes the APKs of a bundle into dir and returns their paths, the
// base APK first, ready for an install of several APKs at once. When abis is
// given ("x86_64", "arm64-v8a"), native-code splits for other ABIs are left out,
// unless that would leave none. A plain .apk is returned as it is. File names
// come from ARCANE, never from the archive.
func ExtractAPKs(ctx context.Context, file, dir string, abis ...string) ([]string, error) {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAPK, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == "AndroidManifest.xml" {
			return []string{file}, nil
		}
	}
	list := chooseAPKs(&zr.Reader)
	if len(list) == 0 {
		return nil, ErrNotAPK
	}
	want := map[string]bool{}
	for _, a := range abis {
		want[normalABI(a)] = true
	}
	match := false
	for _, a := range list {
		match = match || a.ABI != "" && want[a.ABI]
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var out []string
	var total int64
	fail := func(err error) ([]string, error) {
		for _, p := range out {
			os.Remove(p)
		}
		return nil, err
	}
	for i, a := range list {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if match && a.ABI != "" && !want[a.ABI] {
			continue
		}
		name := "base.apk"
		if i > 0 {
			name = fmt.Sprintf("split_%03d.apk", i)
			if a.ABI != "" {
				name = fmt.Sprintf("split_%03d_%s.apk", i, a.ABI)
			}
		}
		dst := filepath.Join(dir, name)
		w, err := os.Create(dst)
		if err != nil {
			return fail(err)
		}
		out = append(out, dst)
		n, err := copyEntry(w, a.f, maxAPKBytes-total)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(fmt.Errorf("unpacking %s: %w", a.Name, err))
		}
		total += n
	}
	return out, nil
}

// fileSHA256 hashes a file; the hash keys every cache.
func fileSHA256(ctx context.Context, file string) (string, int64, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		k, err := f.Read(buf)
		h.Write(buf[:k])
		n += int64(k)
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func parseInt(s string) int64 {
	n, _ := strconv.ParseInt(s, 0, 64)
	return n
}
