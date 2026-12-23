// Package static reads Android apps without running them: manifest, resources,
// DEX code with a data-flow engine, native libraries, scripts and signature.
package static

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// Options configures an Analyzer.
type Options struct {
	Dir string // cache folder: decompiled sources and unpacked splits
	// Decompiler returns the managed Java program and jadx library; empty while
	// they are not installed.
	Decompiler func() (java, jar string)
	Logf       func(format string, args ...any)
}

// Analyzer implements mobile.Analyzer. It keeps the last opened app in memory
// for a few minutes, because reading code comes in bursts.
type Analyzer struct {
	o Options

	mu    sync.Mutex
	last  *loaded
	shas  map[fileKey]string
	jobs  map[string]*sync.Mutex // one decompiler run per app
	index map[string]map[string]string
}

var _ mobile.Analyzer = (*Analyzer)(nil)

type fileKey struct {
	path string
	size int64
	mod  time.Time
}

type loaded struct {
	key   fileKey
	p     *program
	man   *manifest
	timer *time.Timer
}

const (
	keepLoaded     = 5 * time.Minute
	decompileLimit = 30 * time.Minute
	doneMarker     = ".arcane-done"
)

func New(o Options) *Analyzer {
	if o.Logf == nil {
		o.Logf = log.Printf
	}
	if o.Decompiler == nil {
		o.Decompiler = func() (string, string) { return "", "" }
	}
	return &Analyzer{o: o, shas: map[fileKey]string{}, jobs: map[string]*sync.Mutex{}, index: map[string]map[string]string{}}
}

func keyOf(apk string) (fileKey, error) {
	st, err := os.Stat(apk)
	if err != nil {
		return fileKey{}, err
	}
	return fileKey{apk, st.Size(), st.ModTime()}, nil
}

// open reads the package's manifests, resources and code.
func (an *Analyzer) open(ctx context.Context, apk string) (*bundle, *manifest, *program, error) {
	tmp := filepath.Join(an.o.Dir, "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return nil, nil, nil, err
	}
	b, err := openBundle(apk, tmp)
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (*bundle, *manifest, *program, error) { b.close(); return nil, nil, nil, err }
	for _, p := range b.parts {
		if raw, err := p.read("resources.arsc", maxArscBytes); err == nil {
			if t, err := parseResTable(raw); err == nil {
				p.res = t
			} else {
				an.o.Logf("[mobile] %s: %v", p.label("resources.arsc"), err)
			}
		}
	}
	for i, p := range b.parts {
		m, err := parseManifest(b, p)
		if err != nil {
			if i == 0 {
				return fail(err)
			}
			continue
		}
		p.manifest = m
	}
	man := mergeManifests(b.parts)
	if man == nil || man.pkg == "" {
		return fail(errors.New("the manifest names no package"))
	}
	p, err := loadProgram(ctx, b, newOriginFinder(man))
	if err != nil {
		return fail(err)
	}
	return b, man, p, nil
}

func (an *Analyzer) Analyze(ctx context.Context, apk string) (rep *mobile.StaticReport, err error) {
	began := time.Now()
	defer func() { // a damaged package must not take ARCANE down
		if r := recover(); r != nil {
			if debugPanics {
				panic(r)
			}
			an.o.Logf("[mobile] analysis of %s: %v", filepath.Base(apk), r)
			rep, err = nil, fmt.Errorf("the package could not be analyzed: %v", r)
		}
	}()
	sha, size, err := fileSHA256(ctx, apk)
	if err != nil {
		return nil, err
	}
	b, man, p, err := an.open(ctx, apk)
	if err != nil {
		return nil, err
	}
	defer b.close()
	a := newAnalysis(b, man, p)
	if err := a.prepare(ctx); err != nil {
		return nil, err
	}
	a.findProviderPaths()
	if err := a.solve(ctx); err != nil {
		return nil, err
	}
	f := &findings{a: a}
	f.manifest()
	info, err := f.code(ctx)
	if err != nil {
		return nil, err
	}
	f.crossMethod(info)
	f.debugBuild()
	f.weakHashes()
	f.hybrid()
	texts := a.stringOwners(ctx)
	texts = append(texts, f.bundled(ctx)...)
	texts = append(texts, f.native(ctx)...)
	hosts, endpoints := f.strings(texts)
	f.pinning(info, hosts)
	signing := f.signing()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n := a.panics.Load(); n > 0 {
		an.o.Logf("[mobile] %s: %d methods could not be followed", man.pkg, n)
	}
	r := &mobile.StaticReport{
		Package: man.pkg, Label: a.label(), VersionName: man.versionName, VersionCode: man.versionCode, MinSDK: man.minSDK, TargetSDK: man.targetSDK,
		SHA256: sha, SizeBytes: size, Permissions: list(man.perms), Frameworks: list(a.frameworks()), ABIs: list(a.abis()),
		Protections: list(a.protections(info, texts)), Signing: list(signing), Hosts: list(hosts), Endpoints: list(endpoints),
		EntryPoints: list(a.entryPoints(info)), Issues: list(f.issues()), Decompiled: an.decompiled(sha),
	}
	r.Score = score(r.Issues)
	r.DurationMS = time.Since(began).Milliseconds()
	return r, nil
}

// list turns nil into an empty list, for JSON.
func list[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (a *analysis) label() string {
	for _, v := range []string{a.man.app["label"], a.man.pkg} {
		if v != "" && !strings.HasPrefix(v, "@") {
			return clip(v, 120)
		}
	}
	return a.man.pkg
}

// ---- Reading code ----

func (an *Analyzer) load(ctx context.Context, apk string) (*loaded, error) {
	k, err := keyOf(apk)
	if err != nil {
		return nil, err
	}
	an.mu.Lock()
	defer an.mu.Unlock()
	if l := an.last; l != nil && l.key == k {
		l.timer.Reset(keepLoaded)
		return l, nil
	}
	b, man, p, err := an.open(ctx, apk)
	if err != nil {
		return nil, err
	}
	b.close() // the program holds its own copy of the code
	l := &loaded{key: k, p: p, man: man}
	l.timer = time.AfterFunc(keepLoaded, func() {
		an.mu.Lock()
		if an.last == l {
			an.last = nil
		}
		an.mu.Unlock()
	})
	if an.last != nil {
		an.last.timer.Stop()
	}
	an.last = l
	return l, nil
}

func (an *Analyzer) sha(ctx context.Context, apk string) (string, error) {
	k, err := keyOf(apk)
	if err != nil {
		return "", err
	}
	an.mu.Lock()
	s := an.shas[k]
	an.mu.Unlock()
	if s != "" {
		return s, nil
	}
	if s, _, err = fileSHA256(ctx, apk); err != nil {
		return "", err
	}
	an.mu.Lock()
	an.shas[k] = s
	an.mu.Unlock()
	return s, nil
}

// Classes lists class names that contain filter, the app's own first.
func (an *Analyzer) Classes(ctx context.Context, apk, filter string, max int) ([]string, error) {
	l, err := an.load(ctx, apk)
	if err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 500
	}
	filter = strings.ToLower(strings.TrimSpace(filter))
	var by [3][]string
	for _, c := range l.p.classes {
		if n := javaName(c.name); filter == "" || strings.Contains(strings.ToLower(n), filter) {
			by[c.origin] = append(by[c.origin], n)
		}
	}
	out := []string{}
	for _, o := range []origin{originApp, originOther, originLib} {
		sort.Strings(by[o])
		out = append(out, by[o]...)
	}
	return out[:min(len(out), max)], nil
}

// Source returns the class as Java when it was decompiled, else as smali.
func (an *Analyzer) Source(ctx context.Context, apk, class string) (code, lang string, err error) {
	name := javaName(descriptor(class))
	if sha, err := an.sha(ctx, apk); err == nil && an.decompiled(sha) {
		if f := an.javaFile(sha, name); f != "" {
			if b, err := os.ReadFile(f); err == nil {
				return string(b), "java", nil
			}
		}
	}
	l, err := an.load(ctx, apk)
	if err != nil {
		return "", "", err
	}
	c := l.p.byName[descriptor(class)]
	if c == nil { // "com.a.B.C" for the inner class com.a.B$C
		for n := name; c == nil; {
			i := strings.LastIndexByte(n, '.')
			if i < 0 {
				return "", "", fmt.Errorf("there is no class %q", clip(class, 200))
			}
			n = n[:i] + "$" + n[i+1:]
			c = l.p.byName[descriptor(n)]
		}
	}
	return c.smali(), "smali", nil
}

const searchLine = 300

// Search greps the app's own code: Java when decompiled, else smali.
func (an *Analyzer) Search(ctx context.Context, apk, expr string, max int) ([]mobile.CodeHit, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("not a valid regular expression: %w", err)
	}
	if max <= 0 {
		max = 200
	}
	if sha, err := an.sha(ctx, apk); err == nil && an.decompiled(sha) {
		return an.searchJava(ctx, sha, re, max)
	}
	l, err := an.load(ctx, apk)
	if err != nil {
		return nil, err
	}
	var own []*class
	for _, o := range []origin{originApp, originOther} {
		for _, c := range l.p.classes {
			if c.origin == o {
				own = append(own, c)
			}
		}
	}
	const chunk = 64
	n := (len(own) + chunk - 1) / chunk
	found := make([][]mobile.CodeHit, n)
	if err := parallel(ctx, n, func(k int) {
		for _, c := range own[k*chunk : min((k+1)*chunk, len(own))] {
			method, note := "", false
			for i, line := range strings.Split(c.smali(), "\n") {
				// Annotations are compiler metadata, not code that runs.
				if t := strings.TrimSpace(line); strings.HasPrefix(t, ".annotation") {
					note = !strings.HasSuffix(t, ".end annotation")
					continue
				} else if note {
					note = t != ".end annotation"
					continue
				}
				if strings.HasPrefix(line, ".method ") {
					method = line[strings.LastIndexByte(line, ' ')+1:]
					method, _, _ = strings.Cut(method, "(")
				} else if line == ".end method" {
					method = ""
				}
				if len(found[k]) < max && re.MatchString(line) {
					found[k] = append(found[k], mobile.CodeHit{Class: javaName(c.name), Method: method, Line: i + 1, Text: clip(strings.TrimSpace(line), searchLine)})
				}
			}
		}
	}); err != nil {
		return nil, err
	}
	out := []mobile.CodeHit{}
	for _, h := range found {
		out = append(out, h...)
	}
	return out[:min(len(out), max)], nil
}

func (an *Analyzer) searchJava(ctx context.Context, sha string, re *regexp.Regexp, max int) ([]mobile.CodeHit, error) {
	root := an.sources(sha)
	out := []mobile.CodeHit{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." {
				if _, lib := library("L" + rel + "/x;"); lib {
					return fs.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".java") {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		cls := strings.ReplaceAll(strings.TrimSuffix(rel, ".java"), "/", ".")
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for n := 1; sc.Scan(); n++ {
			if re.Match(sc.Bytes()) {
				out = append(out, mobile.CodeHit{Class: cls, Line: n, Text: clip(strings.TrimSpace(sc.Text()), searchLine)})
				if len(out) >= max {
					return fs.SkipAll
				}
			}
		}
		return nil
	})
	return out, err
}

// Callers lists the call sites of a method, given as "Lcom/a/B;->c" or "com.a.B.c".
func (an *Analyzer) Callers(ctx context.Context, apk, method string, max int) ([]mobile.CodeHit, error) {
	l, err := an.load(ctx, apk)
	if err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 200
	}
	method = strings.TrimSpace(method)
	cls, name, ok := strings.Cut(method, "->")
	if !ok {
		method, _, _ = strings.Cut(method, "(")
		i := strings.LastIndexByte(method, '.')
		if i <= 0 {
			return nil, errors.New(`give the method as com.app.Crypto.decrypt or Lcom/app/Crypto;->decrypt`)
		}
		cls, name = method[:i], method[i+1:]
	}
	name, sig, hasSig := strings.Cut(name, "(")
	cls = descriptor(cls)
	out := []mobile.CodeHit{}
	for i := range l.p.refs {
		r := &l.p.refs[i]
		if r.name != name || hasSig && r.sig != "("+sig || r.cls != cls && (r.target == nil || r.target.cls.name != cls) {
			continue
		}
		l.p.callersOf(r.id, func(e *edge) bool {
			m := l.p.methods[e.caller]
			h := mobile.CodeHit{Class: javaName(m.cls.name), Method: m.name, Text: "calls " + r.String()}
			if e.kind == edgeStatic {
				return true
			}
			if ci, ok := m.cls.dex.codeItem(m.code); ok {
				h.Line = lineAt2(m.cls.dex, ci, e.off)
			}
			out = append(out, h)
			return len(out) < max
		})
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

func lineAt2(d *dexFile, ci codeItem, off uint32) int {
	addrs, lines := d.lineTable(ci)
	return lineAt(addrs, lines, off)
}

// ---- Icon ----

// Icon returns the launcher icon as it is in the package: PNG or WebP.
func (an *Analyzer) Icon(ctx context.Context, apk string) ([]byte, error) {
	tmp := filepath.Join(an.o.Dir, "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return nil, err
	}
	b, err := openBundle(apk, tmp)
	if err != nil {
		return nil, err
	}
	defer b.close()
	for _, p := range b.parts {
		if raw, err := p.read("resources.arsc", maxArscBytes); err == nil {
			p.res, _ = parseResTable(raw)
		}
	}
	man, err := parseManifest(b, b.parts[0])
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"icon", "roundIcon", "logo"} {
		if id, ok := refID(man.appRaw[k]); ok {
			if img := b.image(id, 0); img != nil {
				return img, nil
			}
		}
	}
	return nil, fs.ErrNotExist
}

// image finds the largest picture a drawable leads to. An adaptive icon is
// followed to its foreground.
func (b *bundle) image(id uint32, depth int) []byte {
	if depth > 5 {
		return nil
	}
	type cand struct {
		density uint32
		p       *part
		file    string
	}
	var imgs []cand
	var xmls []string
	var refs []uint32
	for _, p := range b.parts {
		if p.res == nil {
			continue
		}
		for _, v := range p.res.lookup(id) {
			switch v.typ {
			case typeRef:
				refs = append(refs, v.data)
			case typeString:
				n := p.res.pool.get(v.data)
				if strings.HasSuffix(n, ".xml") {
					xmls = append(xmls, n)
					continue
				}
				d := v.cfg.density
				if d >= densityAny {
					d = 1
				}
				for _, q := range b.parts { // a density split holds its own files
					if q.files[n] != nil {
						imgs = append(imgs, cand{d, q, n})
						break
					}
				}
			}
		}
	}
	sort.SliceStable(imgs, func(i, j int) bool { return imgs[i].density > imgs[j].density })
	for _, c := range imgs {
		if raw, err := c.p.read(c.file, 8<<20); err == nil && isImage(raw) {
			return []byte(raw)
		}
	}
	for _, n := range xmls {
		for _, p := range b.parts {
			raw, err := p.read(n, maxXMLBytes)
			if err != nil {
				continue
			}
			doc, err := parseXML(raw)
			if err != nil {
				continue
			}
			for _, want := range []string{"foreground", "bitmap", "item", "background"} {
				for _, el := range doc.Elements {
					if el.Name != want {
						continue
					}
					ref := nz(el.Attrs["drawable"], el.Attrs["src"])
					if x, ok := refID(ref); ok && x != id {
						if img := b.image(x, depth+1); img != nil {
							return img
						}
					}
				}
			}
		}
	}
	for _, r := range refs {
		if r != id {
			if img := b.image(r, depth+1); img != nil {
				return img
			}
		}
	}
	return nil
}

func isImage(s string) bool {
	switch http.DetectContentType([]byte(s[:min(len(s), 512)])) {
	case "image/png", "image/webp", "image/jpeg", "image/gif":
		return true
	}
	return false
}

// ---- Decompiling ----

func (an *Analyzer) javaDir(sha string) string { return filepath.Join(an.o.Dir, "java", sha) }
func (an *Analyzer) sources(sha string) string { return filepath.Join(an.javaDir(sha), "sources") }

func (an *Analyzer) decompiled(sha string) bool {
	_, err := os.Stat(filepath.Join(an.javaDir(sha), doneMarker))
	return err == nil
}

// Forget deletes what was cached for an app.
func (an *Analyzer) Forget(ctx context.Context, apk string) error {
	sha, err := an.sha(ctx, apk)
	if err != nil {
		return err
	}
	an.mu.Lock()
	if an.last != nil && an.last.key.path == apk {
		an.last.timer.Stop()
		an.last = nil
	}
	delete(an.index, sha)
	an.mu.Unlock()
	return os.RemoveAll(an.javaDir(sha))
}

func (an *Analyzer) Decompile(ctx context.Context, apk string) error {
	java, jar := an.o.Decompiler()
	if java == "" || jar == "" {
		return errors.New("the decompiler is not installed yet: finish the setup on the Mobile testing page")
	}
	sha, err := an.sha(ctx, apk)
	if err != nil {
		return err
	}
	an.mu.Lock()
	job := an.jobs[sha]
	if job == nil {
		job = &sync.Mutex{}
		an.jobs[sha] = job
	}
	an.mu.Unlock()
	job.Lock()
	defer job.Unlock()
	if an.decompiled(sha) {
		return nil
	}
	dir := an.javaDir(sha)
	work := dir + ".new"
	state := filepath.Join(an.o.Dir, "jadx")
	if err := errors.Join(os.RemoveAll(work), os.MkdirAll(work, 0o755), os.MkdirAll(state, 0o755)); err != nil {
		return err
	}
	defer os.RemoveAll(work)
	abs, err := filepath.Abs(apk)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, decompileLimit)
	defer cancel()
	threads := max(1, min(runtime.NumCPU()/2, 4))
	// Two processors less than the machine has keep the console and the emulator quick.
	cmd := exec.CommandContext(ctx, java, "-Xmx2g", "-XX:+UseSerialGC", "-Djava.awt.headless=true", "-Djava.io.tmpdir="+work, "-cp", jar, "jadx.cli.JadxCLI",
		"--no-res", "--show-bad-code", "--log-level", "error", "--comments-level", "info", "-j", fmt.Sprint(threads), "-d", work, abs)
	cmd.Dir = work
	cmd.Env = childEnv(state)
	background(cmd)
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	if err := ctx.Err(); err != nil {
		return err
	}
	// jadx also exits with an error when only a few classes failed.
	if st, err := os.ReadDir(filepath.Join(work, "sources")); err != nil || len(st) == 0 {
		if runErr == nil {
			runErr = errors.New("no Java code came out")
		}
		return fmt.Errorf("decompiling failed: %w: %s", runErr, clip(strings.TrimSpace(out.String()), 400))
	}
	if err := os.WriteFile(filepath.Join(work, doneMarker), nil, 0o644); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return rename(ctx, work, dir)
}

// rename retries: virus scanners hold fresh files for a moment.
func rename(ctx context.Context, from, to string) error {
	var err error
	for i := 0; i < 40; i++ {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return err
}

// childEnv is what the decompiler gets to see: none of ARCANE's keys or tokens,
// and its own folder for settings.
func childEnv(state string) []string {
	var env []string
	for _, k := range []string{"SystemRoot", "SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, "JADX_CONFIG_DIR="+state, "JADX_CACHE_DIR="+state)
}

// tail keeps the last part of the decompiler's output.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 32<<10 {
		t.b = append(t.b[:0], t.b[len(t.b)-16<<10:]...)
	}
	return len(p), nil
}

func (t *tail) String() string { return string(t.b) }

var renamedFrom = regexp.MustCompile(`/\* renamed from: ([\w.$]+)`)

// javaFile finds the source of a class. The decompiler renames classes whose
// names clash or are not valid, and notes the old name above the class.
func (an *Analyzer) javaFile(sha, class string) string {
	outer, _, _ := strings.Cut(class, "$")
	root := an.sources(sha)
	f := filepath.Join(root, filepath.FromSlash(strings.ReplaceAll(outer, ".", "/"))+".java")
	if rel, err := filepath.Rel(root, f); err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	if _, err := os.Stat(f); err == nil {
		return f
	}
	an.mu.Lock()
	ix := an.index[sha]
	an.mu.Unlock()
	if ix == nil {
		ix = map[string]string{}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".java") {
				return nil
			}
			h, err := os.Open(p)
			if err != nil {
				return nil
			}
			defer h.Close()
			sc := bufio.NewScanner(h)
			sc.Buffer(make([]byte, 16<<10), 1<<20)
			for sc.Scan() {
				if l := sc.Text(); strings.HasPrefix(l, "/* renamed from: ") {
					if m := renamedFrom.FindStringSubmatch(l); m != nil {
						ix[m[1]] = p
					}
					return nil
				} else if strings.HasSuffix(l, "{") {
					return nil
				}
			}
			return nil
		})
		an.mu.Lock()
		an.index[sha] = ix
		an.mu.Unlock()
	}
	return ix[outer]
}
