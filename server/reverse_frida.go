package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/reverse"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Frida script generator and crypto-misuse finder on top of the reverse
// engineering workspace.

// fridaFor builds a script for a file; with no classes chosen it suggests some.
func (s *Server) fridaFor(ctx context.Context, path string, o reverse.FridaOptions, suggest bool) (map[string]any, error) {
	abs, err := s.reResolve(ctx, path)
	if err != nil {
		return nil, err
	}
	e, err := reLoad(abs, false)
	if err != nil {
		return nil, err
	}
	if o.Package == "" && e.report.APK != nil {
		o.Package = e.report.APK.Package
	}
	out := map[string]any{"format": e.report.Format, "package": o.Package}
	if suggest || len(o.Classes) == 0 {
		switch e.report.Format {
		case "APK", "DEX", "JAR", "AAR":
			classes := reverse.DexClasses(e.data, 0)
			out["app_classes"] = len(classes)
			out["suggested_classes"] = reverse.SuggestFridaTargets(classes, o.Package, 40)
		default:
			var ex []string
			for _, x := range e.report.Exports {
				if len(ex) >= 60 {
					break
				}
				ex = append(ex, x)
			}
			out["exports"] = ex
		}
	}
	script, skipped := reverse.FridaScript(o)
	out["script"] = script
	if len(skipped) > 0 {
		out["skipped"] = skipped
	}
	return out, nil
}

func (s *Server) toolREFrida() actool.CoreTool {
	return roTool("re_frida",
		"Generate a Frida script for an app or library in the reverse-engineering workspace: hook Java classes (all methods, or chosen ones), hook native exports, "+
			"bypass SSL pinning and root detection, and trace crypto calls (keys, IVs, plaintext). The script is returned for the operator to run with frida on their own test device. "+
			"Call once with no classes to get suggested classes (login, auth, crypto, pinning…).",
		objSchema(map[string]any{
			"path": pathParam(),
			"classes": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
				"name": strParam("Fully qualified class"), "methods": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}}},
			"natives":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Native exports, \"libfoo.so!symbol\" or \"symbol\""},
			"ssl_bypass":   map[string]any{"type": "boolean"},
			"root_bypass":  map[string]any{"type": "boolean"},
			"trace_crypto": map[string]any{"type": "boolean"},
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
				reverse.FridaOptions
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := s.fridaFor(ctx, a.Path, a.FridaOptions, false)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (s *Server) reverseFridaAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Suggest bool   `json:"suggest"`
		reverse.FridaOptions
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	out, err := s.fridaFor(r.Context(), req.Path, req.FridaOptions, req.Suggest)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// libraryPath reports decompiled files of well-known libraries, which are skipped.
func libraryPath(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, p := range []string{"android/", "androidx/", "kotlin/", "kotlinx/", "com/google/", "okhttp3/", "okio/", "retrofit2/", "com/squareup/",
		"io/reactivex/", "org/apache/", "org/jetbrains/", "org/intellij/", "com/facebook/", "j$/"} {
		if strings.Contains(rel, "sources/"+p) || strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// cryptoScan scans decompiled sources when available, else strings.
func (s *Server) cryptoScan(ctx context.Context, path string, limit int) (map[string]any, error) {
	abs, err := s.reResolve(ctx, path)
	if err != nil {
		return nil, err
	}
	e, err := reLoad(abs, true)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	var issues []reverse.CryptoIssue
	source := "strings"
	scanned := 0
	tool := decompilerFor(e.report.Format)
	if tool != "" {
		j := s.decompState(e.report.SHA256, tool)
		done := false
		if j != nil {
			decompMu.Lock()
			done = j.Status == "done"
			decompMu.Unlock()
		}
		if done {
			source = tool + " source"
			_ = filepath.WalkDir(j.out, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if ctx.Err() != nil || len(issues) >= limit || scanned >= 30000 {
					return filepath.SkipAll
				}
				rel, _ := filepath.Rel(j.out, p)
				if d.IsDir() {
					if libraryPath(rel + "/") {
						return filepath.SkipDir
					}
					return nil
				}
				ext := strings.ToLower(filepath.Ext(p))
				if ext != ".java" && ext != ".c" && ext != ".kt" {
					return nil
				}
				info, err := d.Info()
				if err != nil || info.Size() > 2<<20 {
					return nil
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return nil
				}
				scanned++
				issues = append(issues, reverse.ScanCryptoSource(filepath.ToSlash(rel), string(b), limit-len(issues))...)
				return nil
			})
		}
	}
	if source == "strings" {
		vals := make([]string, 0, len(e.strings))
		for _, st := range e.strings {
			vals = append(vals, st.Value)
		}
		issues = reverse.ScanCryptoStrings(vals, limit)
	}
	reverse.SortCryptoIssues(issues)
	if issues == nil {
		issues = []reverse.CryptoIssue{}
	}
	out := map[string]any{"source": source, "files_scanned": scanned, "issues": issues}
	if source == "strings" && tool != "" {
		out["hint"] = fmt.Sprintf("Only strings were scanned. Decompile with %s (re_decompile) for a full source scan with file and line numbers.", tool)
	}
	return out, nil
}

func (s *Server) toolRECrypto() actool.CoreTool {
	return roTool("re_crypto",
		"Find cryptography misuse in an app or binary: ECB mode, DES/RC4, MD5/SHA-1, hard-coded keys and IVs, trust-all TrustManagers, disabled hostname checks, "+
			"WebView TLS bypass, weak PBKDF2, seeded SecureRandom, RSA without OAEP, embedded private keys. Uses the decompiled source when re_decompile has finished, otherwise strings.",
		objSchema(map[string]any{"path": pathParam(), "limit": intParam("Most issues to return, default 300")}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path  string `json:"path"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			out, err := s.cryptoScan(ctx, a.Path, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (s *Server) reverseCryptoAPI(w http.ResponseWriter, r *http.Request) {
	out, err := s.cryptoScan(r.Context(), r.URL.Query().Get("path"), 500)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, out)
}
