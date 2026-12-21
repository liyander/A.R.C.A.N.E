package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Decompilation with external tools, used only when installed:
//   - jadx for APK, DEX, JAR and AAR (Java/Kotlin source),
//   - Ghidra headless (analyzeHeadless) for ELF, PE and Mach-O (C pseudocode).
// A job decompiles the whole file once into <data>/reverse-decompiled/<sha12>/<tool>/,
// then classes or functions are read from there.

const decompileDir = "reverse-decompiled"

type decompiler struct {
	Name      string   `json:"name"`
	Available bool     `json:"available"`
	Path      string   `json:"path,omitempty"`
	Formats   []string `json:"formats"`
	Hint      string   `json:"hint,omitempty"`
	cmd       []string // argv prefix
}

// decompilers finds jadx and Ghidra: a configured path first, then PATH, then
// GHIDRA_INSTALL_DIR, then a jadx-gui install that ships the all-in-one jar.
func (s *Server) decompilers() map[string]*decompiler {
	get := func(k string) string {
		if s.m.pg == nil {
			return ""
		}
		v, _, _ := s.m.pg.GetSetting(k)
		return strings.TrimSpace(v)
	}
	jadx := &decompiler{Name: "jadx", Formats: []string{"APK", "DEX", "JAR"}, Hint: "Install jadx (github.com/skylot/jadx) and put it on PATH, or set its path (jadx executable or jadx-*-all.jar) in the Decompile tab."}
	jadx.cmd = findJadx(get("reverse_jadx_path"))
	if len(jadx.cmd) > 0 {
		jadx.Available, jadx.Path, jadx.Hint = true, strings.Join(jadx.cmd, " "), ""
	}
	ghidra := &decompiler{Name: "ghidra", Formats: []string{"ELF", "PE", "Mach-O"}, Hint: "Install Ghidra (needs a JDK 21) and set its install folder in the Decompile tab, or set GHIDRA_INSTALL_DIR."}
	if p := findGhidra(get("reverse_ghidra_path")); p != "" {
		ghidra.Available, ghidra.Path, ghidra.Hint, ghidra.cmd = true, p, "", []string{p}
	}
	return map[string]*decompiler{"jadx": jadx, "ghidra": ghidra}
}

func findJadx(conf string) []string {
	asJar := func(jar string) []string {
		java, err := exec.LookPath("java")
		if err != nil {
			return nil
		}
		return []string{java, "-Xmx4g", "-cp", jar, "jadx.cli.JadxCLI"}
	}
	if conf != "" {
		if strings.HasSuffix(strings.ToLower(conf), ".jar") {
			if _, err := os.Stat(conf); err == nil {
				return asJar(conf)
			}
			return nil
		}
		if p, err := exec.LookPath(conf); err == nil {
			return []string{p}
		}
		return nil
	}
	if p, err := exec.LookPath("jadx"); err == nil {
		return []string{p}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !strings.Contains(strings.ToLower(dir), "jadx") {
			continue
		}
		if m, _ := filepath.Glob(filepath.Join(dir, "lib", "jadx*-all.jar")); len(m) > 0 {
			return asJar(m[len(m)-1])
		}
	}
	return nil
}

func findGhidra(conf string) string {
	name := "analyzeHeadless"
	if runtime.GOOS == "windows" {
		name += ".bat"
	}
	for _, dir := range []string{conf, os.Getenv("GHIDRA_INSTALL_DIR")} {
		if dir == "" {
			continue
		}
		for _, c := range []string{dir, filepath.Join(dir, name), filepath.Join(dir, "support", name)} {
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c
			}
		}
	}
	if p, err := exec.LookPath("analyzeHeadless"); err == nil {
		return p
	}
	return ""
}

func decompilerFor(format string) string {
	switch format {
	case "APK", "DEX", "JAR", "AAR", "ZIP":
		return "jadx"
	case "ELF", "PE", "Mach-O":
		return "ghidra"
	}
	return ""
}

// ── jobs ─────────────────────────────────────────────────────────────────────

type decompJob struct {
	Tool     string    `json:"tool"`
	Status   string    `json:"status"` // running | done | failed
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Error    string    `json:"error,omitempty"`
	Log      []string  `json:"log,omitempty"`
	out      string
	cancel   context.CancelFunc
}

var (
	decompMu   sync.Mutex
	decompJobs = map[string]*decompJob{} // sha256 -> job
)

func (s *Server) decompOut(sha, tool string) string {
	return filepath.Join(s.m.dir, decompileDir, sha[:12], tool)
}

// decompState reports a file's decompile job, recovering a finished one from
// disk after a restart.
func (s *Server) decompState(sha, tool string) *decompJob {
	decompMu.Lock()
	defer decompMu.Unlock()
	if j := decompJobs[sha]; j != nil {
		return j
	}
	out := s.decompOut(sha, tool)
	if _, err := os.Stat(filepath.Join(out, ".done")); err == nil {
		j := &decompJob{Tool: tool, Status: "done", out: out}
		decompJobs[sha] = j
		return j
	}
	return nil
}

// startDecompile launches the tool in the background (one job per file).
func (s *Server) startDecompile(abs, sha, format string) (*decompJob, error) {
	tool := decompilerFor(format)
	if tool == "" {
		return nil, fmt.Errorf("no decompiler for %s files", format)
	}
	d := s.decompilers()[tool]
	if !d.Available {
		return nil, fmt.Errorf("%s is not installed. %s", tool, d.Hint)
	}
	if j := s.decompState(sha, tool); j != nil && j.Status != "failed" {
		return j, nil
	}
	out := s.decompOut(sha, tool)
	_ = os.RemoveAll(out)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Minute)
	j := &decompJob{Tool: tool, Status: "running", Started: time.Now(), out: out, cancel: cancel}
	decompMu.Lock()
	decompJobs[sha] = j
	decompMu.Unlock()

	var argv []string
	switch tool {
	case "jadx":
		argv = append(append([]string{}, d.cmd...), "--no-res", "--show-bad-code", "--threads-count", "4", "-d", filepath.Join(out, "src"), abs)
	case "ghidra":
		scripts := filepath.Join(s.m.dir, decompileDir, "scripts")
		if err := os.MkdirAll(scripts, 0o755); err != nil {
			cancel()
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(scripts, "ArcaneDecompile.java"), []byte(ghidraScript), 0o644); err != nil {
			cancel()
			return nil, err
		}
		proj := filepath.Join(out, "project")
		_ = os.MkdirAll(proj, 0o755)
		argv = []string{d.cmd[0], proj, "arcane", "-import", abs, "-overwrite", "-deleteProject",
			"-scriptPath", scripts, "-postScript", "ArcaneDecompile.java", filepath.Join(out, "src"), "4000"}
	}
	go func() {
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Dir = out
		pr, pw, _ := os.Pipe()
		cmd.Stdout, cmd.Stderr = pw, pw
		err := cmd.Start()
		pw.Close()
		if err == nil {
			sc := bufio.NewScanner(pr)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			sc.Split(scanProgressLines)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				decompMu.Lock()
				j.Log = append(j.Log, line)
				if len(j.Log) > 40 {
					j.Log = j.Log[len(j.Log)-40:]
				}
				decompMu.Unlock()
			}
			err = cmd.Wait()
		}
		pr.Close()
		n := countFiles(filepath.Join(out, "src"))
		decompMu.Lock()
		defer decompMu.Unlock()
		j.Finished = time.Now()
		// jadx exits non-zero when some classes fail; partial output is still useful.
		if n > 0 {
			j.Status = "done"
			_ = os.WriteFile(filepath.Join(out, ".done"), []byte(strconv.Itoa(n)), 0o644)
			return
		}
		j.Status = "failed"
		if err != nil {
			j.Error = err.Error()
		} else {
			j.Error = "the decompiler produced no output"
		}
	}()
	return j, nil
}

func countFiles(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

// decompEntry is one class (jadx) or function (Ghidra) in the output.
type decompEntry struct {
	Name string `json:"name"`
	File string `json:"file"`
	Addr string `json:"addr,omitempty"`
}

// decompList lists classes or functions whose name contains q.
func decompList(j *decompJob, q string, limit int) ([]decompEntry, int) {
	q = strings.ToLower(strings.TrimSpace(q))
	src := filepath.Join(j.out, "src")
	var all []decompEntry
	if j.Tool == "ghidra" {
		f, err := os.Open(filepath.Join(src, "index.tsv"))
		if err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				p := strings.Split(sc.Text(), "\t")
				if len(p) == 3 {
					all = append(all, decompEntry{Addr: "0x" + strings.TrimLeft(p[0], "0"), Name: p[1], File: p[2]})
				}
			}
			f.Close()
		}
	} else {
		_ = filepath.WalkDir(filepath.Join(src, "sources"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".java") {
				return nil
			}
			rel, _ := filepath.Rel(filepath.Join(src, "sources"), p)
			rel = filepath.ToSlash(rel)
			all = append(all, decompEntry{Name: strings.ReplaceAll(strings.TrimSuffix(rel, ".java"), "/", "."), File: "sources/" + rel})
			return nil
		})
		sort.Slice(all, func(a, b int) bool { return all[a].Name < all[b].Name })
	}
	out := []decompEntry{}
	total := 0
	for _, e := range all {
		if q != "" && !strings.Contains(strings.ToLower(e.Name), q) && !strings.Contains(strings.ToLower(e.Addr), q) {
			continue
		}
		total++
		if len(out) < limit {
			out = append(out, e)
		}
	}
	return out, total
}

// decompSource reads one decompiled file by class/function name, address or file.
func decompSource(j *decompJob, name string) (string, string, error) {
	name = strings.TrimSpace(name)
	list, _ := decompList(j, "", 1<<30)
	var hit *decompEntry
	for i := range list {
		e := &list[i]
		if e.Name == name || e.File == name || (e.Addr != "" && strings.EqualFold(e.Addr, name)) {
			hit = e
			break
		}
	}
	if hit == nil {
		// a short class name, e.g. "LoginActivity"
		for i := range list {
			if strings.HasSuffix(list[i].Name, "."+name) {
				hit = &list[i]
				break
			}
		}
	}
	if hit == nil {
		return "", "", fmt.Errorf("%q not found in the decompiled output; list names first", name)
	}
	b, err := os.ReadFile(filepath.Join(j.out, "src", filepath.FromSlash(hit.File)))
	if err != nil {
		return "", "", err
	}
	const max = 200 << 10
	if len(b) > max {
		b = append(b[:max], []byte("\n/* … truncated */\n")...)
	}
	return hit.Name, string(b), nil
}

// ── tool and API ─────────────────────────────────────────────────────────────

func (s *Server) toolREDecompile() actool.CoreTool {
	return wrTool("re_decompile",
		"Decompile with jadx (APK/DEX/JAR → Java) or Ghidra (ELF/PE/Mach-O → C), when the operator has installed them. The first call starts a background job and returns; "+
			"call again until status is done. Then pass name (a class like com.app.LoginActivity, a short class name, or a function name/0x address) to read its source, or query to search class/function names.",
		objSchema(map[string]any{"path": pathParam(), "name": strParam("Class or function to read"), "query": strParam("Substring to search class/function names")}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Path, Name, Query string }
			_ = json.Unmarshal(in, &a)
			abs, err := s.reResolve(ctx, a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e, err := reLoad(abs, false)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			j, err := s.startDecompile(abs, e.report.SHA256, e.report.Format)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			decompMu.Lock()
			st, msg := j.Status, j.Error
			decompMu.Unlock()
			switch st {
			case "running":
				return actool.Text(fmt.Sprintf("%s is decompiling this file (started %s ago). Keep working with re_* tools and call re_decompile again in a minute.", j.Tool, time.Since(j.Started).Round(time.Second))), nil
			case "failed":
				return actool.Errorf("decompilation failed: " + msg), nil
			}
			if a.Name != "" {
				name, src, err := decompSource(j, a.Name)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("// " + name + "\n" + src), nil
			}
			list, total := decompList(j, a.Query, 200)
			var b strings.Builder
			fmt.Fprintf(&b, "%d matching %s (showing %d). Pass name=… to read one.\n", total, map[string]string{"jadx": "classes", "ghidra": "functions"}[j.Tool], len(list))
			for _, x := range list {
				if x.Addr != "" {
					fmt.Fprintf(&b, "%s  %s\n", x.Addr, x.Name)
				} else {
					b.WriteString(x.Name + "\n")
				}
			}
			return actool.Text(b.String()), nil
		})
}

// reverseDecompileAPI: GET status/list/source, POST start.
func (s *Server) reverseDecompileAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	path := q.Get("path")
	if r.Method == http.MethodPost {
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		path = req.Path
	}
	abs, ok := s.wsResolve(path)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	e, err := reLoad(abs, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sha, tool := e.report.SHA256, decompilerFor(e.report.Format)
	if r.Method == http.MethodPost {
		if _, err := s.startDecompile(abs, sha, e.report.Format); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	tools := s.decompilers()
	resp := map[string]any{"tool": tool, "tools": tools}
	if tool == "" {
		resp["note"] = "No decompiler handles " + e.report.Format + " files."
		writeJSON(w, 200, resp)
		return
	}
	j := s.decompState(sha, tool)
	if j == nil {
		writeJSON(w, 200, resp)
		return
	}
	decompMu.Lock()
	snap := *j
	snap.Log = append([]string(nil), j.Log...)
	decompMu.Unlock()
	resp["job"] = snap
	if snap.Status == "done" {
		if name := q.Get("name"); name != "" {
			n, src, err := decompSource(j, name)
			if err != nil {
				writeErr(w, 404, err.Error())
				return
			}
			resp["name"], resp["source"] = n, src
		} else {
			list, total := decompList(j, q.Get("q"), 500)
			resp["entries"], resp["total"] = list, total
		}
	}
	writeJSON(w, 200, resp)
}

// ghidraScript decompiles every non-thunk function into one .c file each and
// writes index.tsv (entry, name, file).
const ghidraScript = `// Written by Arcane: decompile all functions to C files.
//@category Arcane
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ArcaneDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args[0]);
        out.mkdirs();
        int max = args.length > 1 ? Integer.parseInt(args[1]) : 4000;
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        PrintWriter idx = new PrintWriter(new FileWriter(new File(out, "index.tsv")));
        int n = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && n < max && !monitor.isCancelled()) {
            Function f = it.next();
            if (f.isExternal() || f.isThunk()) continue;
            DecompileResults r = ifc.decompileFunction(f, 60, monitor);
            if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
            String addr = f.getEntryPoint().toString();
            String file = "f_" + addr.replace(':', '_') + ".c";
            try (PrintWriter w = new PrintWriter(new FileWriter(new File(out, file)))) {
                w.print(r.getDecompiledFunction().getC());
            }
            idx.println(addr + "\t" + f.getName() + "\t" + file);
            n++;
        }
        idx.close();
        ifc.dispose();
        println("Arcane: decompiled " + n + " functions");
    }
}
`

// scanProgressLines splits output on \n and on a bare \r, so the progress
// lines jadx redraws in place become separate log lines.
func scanProgressLines(data []byte, atEOF bool) (int, []byte, error) {
	for i, b := range data {
		if b == '\n' || b == '\r' {
			return i + 1, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}
