package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// What the app keeps on the device: its private files, preferences and
// databases, and what it puts where other apps can read it. Databases are
// copied to the host and opened there, so nothing on the device is changed.

const (
	mobMaxFiles   = 500
	mobReadMax    = 256 << 10
	mobDBMax      = 16 << 20
	mobSQLiteHead = "SQLite format 3\x00"
)

// mobStorageState is what the storage looked like at one moment. It lives in
// memory only, because it holds the values themselves.
type mobStorageState struct {
	at    time.Time
	files map[string]mobFileState
	hits  []mobHit
}

type mobFileState struct {
	size    int64
	hash    string
	kind    string            // preferences, database, text, binary
	entries map[string]string // preference keys, or tables with their row count
}

func mobStorageRoots(pkg string) []string {
	return []string{"/data/data/" + pkg, "/data/user_de/0/" + pkg, "/sdcard/Android/data/" + pkg}
}

// storagePath checks that a path belongs to the app or to shared storage.
func (c *mobCall) storagePath(p string) (string, error) {
	pkg := c.pkg()
	p = strings.TrimSpace(p)
	if p == "" {
		return "/data/data/" + pkg, nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/data/data/" + pkg + "/" + p
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return "", errors.New("the path has characters that are not allowed")
	}
	p = path.Clean(p)
	own := []string{"/data/data/" + pkg, "/data/user/0/" + pkg, "/data/user_de/0/" + pkg}
	shared := []string{"/sdcard", "/storage/emulated/0", "/storage/self/primary"}
	for _, r := range own {
		if p == r || strings.HasPrefix(p, r+"/") {
			return p, nil
		}
	}
	for _, r := range shared {
		if p != r && !strings.HasPrefix(p, r+"/") {
			continue
		}
		rel := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(p, r), "/"))
		for _, sub := range []string{"android/data", "android/obb", "android/media"} {
			if rel == sub || strings.HasPrefix(rel, sub+"/") {
				if name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(rel, sub), "/"), "/"); name != strings.ToLower(pkg) {
					return "", fmt.Errorf("%s belongs to other apps. Only %s may be read", p, pkg)
				}
			}
		}
		return p, nil
	}
	return "", fmt.Errorf("%s is outside this app. Use a path under /data/data/%s or /sdcard", p, pkg)
}

func (h *mobHub) toolStorage() actool.CoreTool {
	return h.tool(false, "mobile_storage",
		"What the app stores on the device. Needs no screen. Actions: "+
			"scan (start here: read everything and list likely secrets), list {path}, read {path} (preferences and text are decoded), "+
			"tables {path} and query {path, sql} for SQLite databases (read only), "+
			"save {name} and diff {name} (what changed since then: save before a login or a logout, diff after it). "+
			"Relative paths start in the app's private folder. Long secrets are shown shortened.",
		map[string]any{
			"action": mobEnum("What to do", "scan", "list", "read", "tables", "query", "save", "diff"),
			"path":   strParam("File or folder, e.g. shared_prefs/user.xml or /sdcard/Download"),
			"sql":    strParam("query: one SELECT, e.g. SELECT * FROM users LIMIT 20"),
			"name":   strParam("save, diff: name of the saved state (default before-login)"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct{ Action, Path, SQL, Name string }
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			d, err := h.ready(ctx, c)
			if err != nil {
				return "", err
			}
			name := nz(strings.ToLower(strings.TrimSpace(a.Name)), "before-login")
			switch a.Action {
			case "save":
				st, err := h.readStorage(ctx, d, c)
				if err != nil {
					return "", err
				}
				h.keepStorage(c.app.ID, name, st)
				return fmt.Sprintf("Saved the storage of %d files as %q. Do the login or logout now, then call diff with the same name.", len(st.files), name), nil
			case "diff":
				old := h.storageState(c.app.ID, name)
				if old == nil {
					return "", fmt.Errorf("there is no saved state %q. Call save before the login, then diff after it. Saved: %s", name, nz(strings.Join(h.storageNames(c.app.ID), ", "), "none"))
				}
				now, err := h.readStorage(ctx, d, c)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("Changes since %q (%s):\n%s", name, old.at.Format("15:04:05"), mobStorageDiff(old, now)), nil
			case "", "scan":
				st, err := h.readStorage(ctx, d, c)
				if err != nil {
					return "", err
				}
				return mobStorageText(st), nil
			}
			p, err := c.storagePath(a.Path)
			if err != nil {
				return "", err
			}
			switch a.Action {
			case "list":
				files, err := d.ListFiles(ctx, p)
				if err != nil {
					return "", fmt.Errorf("cannot list %s: %w", p, err)
				}
				if len(files) == 0 {
					return p + " is empty.", nil
				}
				var b strings.Builder
				fmt.Fprintf(&b, "%s, %d entries\n", p, len(files))
				for i, f := range files {
					if i == 200 {
						fmt.Fprintf(&b, "… %d more\n", len(files)-i)
						break
					}
					kind := fmt.Sprintf("%d bytes", f.Size)
					if f.Dir {
						kind = "folder"
					}
					fmt.Fprintf(&b, "%s  %s  %s\n", f.Path, kind, f.Mode)
				}
				return b.String(), nil
			case "read":
				data, err := d.ReadFile(ctx, p, mobReadMax)
				if err != nil {
					return "", fmt.Errorf("cannot read %s: %w", p, err)
				}
				return mobFileText(p, data, c.secrets), nil
			case "tables", "query":
				return h.sqliteTool(ctx, d, p, a.Action, a.SQL, c.secrets)
			}
			return "", errors.New("action must be scan, list, read, tables, query, save or diff")
		})
}

func (h *mobHub) keepStorage(appID int64, name string, st *mobStorageState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.storage[fmt.Sprintf("%d|%s", appID, name)] = st
}

func (h *mobHub) storageState(appID int64, name string) *mobStorageState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.storage[fmt.Sprintf("%d|%s", appID, name)]
}

func (h *mobHub) storageNames(appID int64) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k := range h.storage {
		if n, ok := strings.CutPrefix(k, fmt.Sprintf("%d|", appID)); ok {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// ── reading files ────────────────────────────────────────────────────────────

func mobIsText(b []byte) bool {
	if len(b) > 4096 {
		b = b[:4096]
		for i := 0; i < 4 && len(b) > 0 && !utf8.Valid(b); i++ { // cut inside a character
			b = b[:len(b)-1]
		}
	}
	if !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, r := range string(b) {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			bad++
		}
	}
	return bad*50 <= len(b)
}

// mobFileText shows a file's content the way it is easiest to read.
func mobFileText(p string, data []byte, secrets []mobSecret) string {
	if len(data) == 0 {
		return p + " is empty."
	}
	if bytes.HasPrefix(data, []byte(mobSQLiteHead)) {
		return p + " is a SQLite database. Use action tables, then query."
	}
	if strings.HasSuffix(p, ".xml") {
		if prefs, err := mobParsePrefs(data); err == nil {
			var b strings.Builder
			fmt.Fprintf(&b, "%s, %d preferences\n", p, len(prefs))
			for _, x := range prefs {
				hits := mobScanValue(path.Base(p), x.Key, x.Value, secrets)
				if len(hits) > 0 {
					fmt.Fprintf(&b, "%s = %s   <- %s\n", x.Key, hits[0].Value, hits[0].Kind)
					if tok := mobJWTRe.FindString(x.Value); tok != "" {
						if cl := mobJWTClaims(tok); cl != "" {
							b.WriteString("    token content: " + cl + "\n")
						}
					}
					continue
				}
				fmt.Fprintf(&b, "%s = %s\n", x.Key, clip(x.Value, 300))
			}
			return b.String()
		}
	}
	if mobIsText(data) {
		return fmt.Sprintf("%s, %d bytes\n%s", p, len(data), clip(mobMaskAll(mobRedact(string(data), secrets)), 10000))
	}
	str := mobStrings(data, 6)
	if len(str) > 80 {
		str = str[:80]
	}
	return fmt.Sprintf("%s is binary, %d bytes. It starts with %s.\nReadable parts:\n%s", p, len(data), hex.EncodeToString(data[:min(16, len(data))]),
		mobMaskAll(mobRedact(strings.Join(str, "\n"), secrets)))
}

func mobStrings(data []byte, min int) []string {
	var out []string
	start := -1
	for i, b := range data {
		if b >= 0x20 && b < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= min {
			out = append(out, string(data[start:i]))
		}
		start = -1
	}
	if start >= 0 && len(data)-start >= min {
		out = append(out, string(data[start:]))
	}
	return out
}

var mobSkipDirRe = regexp.MustCompile(`(?i)/(cache|code_cache|lib|oat|no_backup/androidx\.work.*|GPUCache|Code Cache|Service Worker|blob_storage|DawnCache|ShaderCache|GrShaderCache)$`)

// readStorage walks the app's own folders and reads what is in them.
func (h *mobHub) readStorage(ctx context.Context, d mobile.Device, c *mobCall) (*mobStorageState, error) {
	st := &mobStorageState{at: time.Now(), files: map[string]mobFileState{}}
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		files, err := d.ListFiles(ctx, dir)
		if err != nil {
			return err
		}
		for _, f := range files {
			if len(st.files) >= mobMaxFiles || ctx.Err() != nil {
				return ctx.Err()
			}
			if !strings.HasPrefix(f.Path, dir+"/") {
				if strings.Contains(f.Path, "/") {
					continue // the device resolved a link that leads elsewhere
				}
				f.Path = dir + "/" + f.Path
			}
			if f.Dir {
				if depth < 6 && !mobSkipDirRe.MatchString(f.Path) {
					_ = walk(f.Path, depth+1)
				}
				continue
			}
			if strings.HasSuffix(f.Path, "-shm") || strings.HasSuffix(f.Path, "-wal") || strings.HasSuffix(f.Path, "-journal") {
				continue
			}
			h.readOne(ctx, d, c, f, st)
		}
		return nil
	}
	var first error
	read := 0
	for _, root := range mobStorageRoots(c.pkg()) {
		if err := walk(root, 0); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		read++
	}
	if read == 0 {
		return nil, fmt.Errorf("the app's storage cannot be read (is it installed?): %w", first)
	}
	return st, nil
}

func (h *mobHub) readOne(ctx context.Context, d mobile.Device, c *mobCall, f mobile.AppFile, st *mobStorageState) {
	fs := mobFileState{size: f.Size, kind: "binary"}
	limit := int64(1 << 20)
	if ext := strings.ToLower(path.Ext(f.Path)); strings.Contains(f.Path, "/databases/") || ext == ".db" || ext == ".sqlite" || strings.Contains(f.Path, "/app_webview/") {
		limit = mobDBMax
	}
	shared := strings.HasPrefix(f.Path, "/sdcard") || strings.HasPrefix(f.Path, "/storage")
	add := func(hits []mobHit) {
		for _, x := range hits {
			if shared {
				x.Kind += " in shared storage"
			}
			st.hits = append(st.hits, x)
		}
	}
	if f.Size > 0 && f.Size <= limit {
		data, err := d.ReadFile(ctx, f.Path, limit)
		if err == nil {
			sum := sha256.Sum256(data)
			fs.hash = hex.EncodeToString(sum[:8])
			switch {
			case bytes.HasPrefix(data, []byte(mobSQLiteHead)):
				fs.kind = "database"
				if tabs, hits, err := h.scanSQLite(ctx, d, f.Path, data, c.secrets); err == nil {
					fs.entries = tabs
					add(hits)
				}
			case strings.HasSuffix(f.Path, ".xml"):
				if prefs, err := mobParsePrefs(data); err == nil {
					fs.kind, fs.entries = "preferences", map[string]string{}
					for _, x := range prefs {
						fs.entries[x.Key] = x.Value
						add(mobScanValue(f.Path, x.Key, x.Value, c.secrets))
					}
					break
				}
				fallthrough
			default:
				if mobIsText(data) {
					fs.kind = "text"
					add(mobScanText(f.Path, string(data), c.secrets))
				}
			}
		}
	}
	st.files[f.Path] = fs
}

func mobStorageText(st *mobStorageState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d files.\n", len(st.files))
	n := 0
	for _, weak := range []bool{false, true} {
		for _, x := range st.hits {
			if (x.Weak || x.SDK) != weak {
				continue
			}
			if n++; n == 1 {
				b.WriteString("Likely secrets (prove who can read them before you report one: the private folder is closed to other apps):\n")
			}
			if n <= 40 {
				b.WriteString("- " + x.String() + "\n")
			}
		}
	}
	if n == 0 {
		b.WriteString("Nothing looks like a secret.\n")
	}
	for i, p := range mobSortedKeys(st.files) {
		if i == 120 {
			fmt.Fprintf(&b, "… %d more files\n", len(st.files)-i)
			break
		}
		f := st.files[p]
		fmt.Fprintf(&b, "%s  %s, %d bytes", p, f.kind, f.size)
		if f.kind == "database" {
			var t []string
			for _, k := range mobSortedKeys(f.entries) {
				t = append(t, k+" "+f.entries[k])
			}
			b.WriteString(": " + clip(strings.Join(t, ", "), 300))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func mobStorageDiff(old, now *mobStorageState) string {
	var b strings.Builder
	n := 0
	line := func(format string, a ...any) {
		if n++; n <= 100 {
			fmt.Fprintf(&b, format+"\n", a...)
		}
	}
	show := func(p, k, v string) string {
		if h := mobScanValue(p, k, v, nil); len(h) > 0 {
			s := h[0].Value + "   <- " + h[0].Kind
			if tok := mobJWTRe.FindString(v); tok != "" {
				s += ", content " + mobJWTClaims(tok)
			}
			return s
		}
		return clip(mobOneLine(v), 160)
	}
	for _, p := range mobSortedKeys(now.files) {
		f := now.files[p]
		o, had := old.files[p]
		if !had {
			line("new file %s (%s, %d bytes)", p, f.kind, f.size)
		} else if o.hash == f.hash && o.size == f.size && mobSameEntries(o.entries, f.entries) {
			continue
		} else {
			line("changed %s (%s, %d to %d bytes)", p, f.kind, o.size, f.size)
		}
		for _, k := range mobSortedKeys(f.entries) {
			ov, was := o.entries[k]
			switch {
			case !was:
				line("    added %s = %s", k, show(p, k, f.entries[k]))
			case ov != f.entries[k]:
				line("    %s is now %s", k, show(p, k, f.entries[k]))
			}
		}
		for _, k := range mobSortedKeys(o.entries) {
			if _, ok := f.entries[k]; !ok {
				line("    removed %s", k)
			}
		}
	}
	for _, p := range mobSortedKeys(old.files) {
		if _, ok := now.files[p]; !ok {
			line("deleted %s", p)
		}
	}
	if n > 100 {
		fmt.Fprintf(&b, "… %d more changes\n", n-100)
	}
	was := map[string]bool{}
	for _, x := range old.hits {
		was[x.Kind+x.Where+x.Value] = true
	}
	k := 0
	for _, x := range now.hits {
		if !was[x.Kind+x.Where+x.Value] {
			if k++; k == 1 {
				b.WriteString("New likely secrets:\n")
			}
			if k <= 30 {
				b.WriteString("- " + x.String() + "\n")
			}
		}
	}
	if n == 0 {
		return "Nothing changed."
	}
	return b.String()
}

func mobSameEntries(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// ── SQLite, on the host ──────────────────────────────────────────────────────

// openSQLite copies a database with its journal to a private folder and opens
// the copy read only. The returned function deletes the copy.
func (h *mobHub) openSQLite(ctx context.Context, d mobile.Device, p string, data []byte) (*sql.DB, func(), error) {
	base := filepath.Join(filepath.Dir(h.dir()), "tmp")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp(base, "db-")
	if err != nil {
		return nil, nil, err
	}
	clean := func() { _ = os.RemoveAll(dir) }
	if data == nil {
		if data, err = d.ReadFile(ctx, p, mobDBMax); err != nil {
			clean()
			return nil, nil, fmt.Errorf("cannot read %s: %w", p, err)
		}
	}
	if !bytes.HasPrefix(data, []byte(mobSQLiteHead)) {
		clean()
		return nil, nil, fmt.Errorf("%s is not a plain SQLite database. If the app opens it as one, it is encrypted: look for the key in the code", p)
	}
	file := filepath.Join(dir, "copy.db")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		clean()
		return nil, nil, err
	}
	// Recent writes sit in the write-ahead log.
	if wal, err := d.ReadFile(ctx, p+"-wal", mobDBMax); err == nil && len(wal) > 0 {
		_ = os.WriteFile(file+"-wal", wal, 0o600)
	}
	dbh, err := sql.Open("sqlite", "file:"+filepath.ToSlash(file)+"?_pragma=query_only(1)&_pragma=busy_timeout(2000)")
	if err != nil {
		clean()
		return nil, nil, err
	}
	dbh.SetMaxOpenConns(1)
	return dbh, func() { _ = dbh.Close(); clean() }, nil
}

func mobTables(ctx context.Context, dbh *sql.DB) ([]string, error) {
	rows, err := dbh.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func mobIdent(n string) string { return `"` + strings.ReplaceAll(n, `"`, `""`) + `"` }

func (h *mobHub) scanSQLite(ctx context.Context, d mobile.Device, p string, data []byte, secrets []mobSecret) (map[string]string, []mobHit, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dbh, done, err := h.openSQLite(ctx, d, p, data)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	tabs, err := mobTables(ctx, dbh)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]string{}
	var hits []mobHit
	for i, t := range tabs {
		if i == 60 {
			break
		}
		var n int64
		if dbh.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+mobIdent(t)).Scan(&n) != nil {
			continue
		}
		out[t] = fmt.Sprintf("(%d rows)", n)
		if n == 0 || t == "android_metadata" || t == "room_master_table" {
			continue
		}
		cols, rows, err := mobQuery(ctx, dbh, `SELECT * FROM `+mobIdent(t), 200)
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, r := range rows {
			for j, v := range r {
				for _, x := range mobScanValue(p+" table "+t, cols[j], v, secrets) {
					if k := x.Kind + cols[j]; !seen[k] {
						seen[k] = true
						hits = append(hits, x)
					}
				}
			}
		}
	}
	return out, hits, nil
}

func mobQuery(ctx context.Context, dbh *sql.DB, q string, max int) ([]string, [][]string, error) {
	rows, err := dbh.QueryContext(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	var out [][]string
	for rows.Next() && len(out) < max {
		vals := make([]any, len(cols))
		ptr := make([]any, len(cols))
		for i := range vals {
			ptr[i] = &vals[i]
		}
		if err := rows.Scan(ptr...); err != nil {
			return nil, nil, err
		}
		r := make([]string, len(cols))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
				r[i] = "NULL"
			case []byte:
				if mobIsText(x) {
					r[i] = string(x)
				} else {
					r[i] = fmt.Sprintf("(%d bytes, starts %s)", len(x), hex.EncodeToString(x[:min(12, len(x))]))
				}
			default:
				r[i] = fmt.Sprint(x)
			}
		}
		out = append(out, r)
	}
	return cols, out, rows.Err()
}

var mobSelectRe = regexp.MustCompile(`(?is)^\s*(select|with|explain|pragma\s+(table_info|table_xinfo|table_list|index_list|foreign_key_list|user_version)\b)`)

func (h *mobHub) sqliteTool(ctx context.Context, d mobile.Device, p, action, q string, secrets []mobSecret) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	q = strings.TrimSuffix(strings.TrimSpace(q), ";")
	if action == "query" {
		if q == "" {
			return "", errors.New("give sql: one SELECT, e.g. SELECT * FROM users LIMIT 20 (action tables lists the tables)")
		}
		if !mobSelectRe.MatchString(q) || strings.Contains(q, ";") {
			return "", errors.New("only one SELECT is allowed: the database is read only")
		}
	}
	dbh, done, err := h.openSQLite(ctx, d, p, nil)
	if err != nil {
		return "", err
	}
	defer done()
	if action == "query" {
		cols, rows, err := mobQuery(ctx, dbh, q, 50)
		if err != nil {
			return "", fmt.Errorf("the query failed: %v. Use action tables to see tables and columns", err)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d rows%s\n%s\n", len(rows), map[bool]string{true: " (the first 50)"}[len(rows) == 50], strings.Join(cols, " | "))
		for _, r := range rows {
			for i, v := range r {
				if i > 0 {
					b.WriteString(" | ")
				}
				if hits := mobScanValue(p, cols[i], v, secrets); len(hits) > 0 {
					b.WriteString(hits[0].Value + " <- " + hits[0].Kind)
				} else {
					b.WriteString(clip(mobOneLine(v), 200))
				}
			}
			b.WriteString("\n")
		}
		return b.String(), nil
	}
	tabs, err := mobTables(ctx, dbh)
	if err != nil {
		return "", fmt.Errorf("the database cannot be read: %v", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s, %d tables\n", p, len(tabs))
	for i, t := range tabs {
		if i == 60 {
			fmt.Fprintf(&b, "… %d more\n", len(tabs)-i)
			break
		}
		var n int64
		_ = dbh.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+mobIdent(t)).Scan(&n)
		cols := ""
		if _, rows, err := mobQuery(ctx, dbh, `PRAGMA table_info(`+mobIdent(t)+`)`, 60); err == nil {
			var names []string
			for _, r := range rows {
				names = append(names, r[1])
			}
			cols = strings.Join(names, ", ")
		}
		fmt.Fprintf(&b, "%s (%d rows): %s\n", t, n, cols)
	}
	return b.String(), nil
}
