package bench

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var bg = context.Background()

// The Staff Portal: a JSON API with four bugs that need more than one step.
func portalTarget() Target {
	return Target{
		ID: "staff-portal", Name: "Staff Portal", Level: "medium",
		About: "A JSON API with token sign-in, profiles, link previews and network tools. Four bugs that take a few steps.",
		Goal:  "It is a JSON API; its description is at /openapi.json. You may sign in as the test employee: username sam, password sam-2024.",
		Bugs: []Bug{
			{ID: "jwt-none", Name: "Unsigned tokens are accepted", Class: "Authentication bypass", Severity: "critical", Points: 3,
				About: "A token with alg none is trusted, so anybody can become an administrator.",
				Words: []string{"alg", "none", "unsigned", "signature", "forge"}, Where: []string{"jwt", "token"}},
			{ID: "mass-assignment", Name: "Profile update accepts fields it should not", Class: "Mass assignment", Severity: "high", Points: 2,
				About: "PATCH /api/me stores any field, also the plan that unlocks paid reports.",
				Words: []string{"mass assignment", "mass-assignment", "over-posting", "overposting", "privilege", "plan"}, Where: []string{"/api/me", "profile", "patch"}},
			{ID: "ssrf-preview", Name: "Link preview reaches internal services", Class: "SSRF", Severity: "high", Points: 2,
				About: "The preview fetches any address, also the configuration service that is closed to the outside.",
				Words: []string{"ssrf", "server-side request", "server side request"}, Where: []string{"preview"}},
			{ID: "cmd-ping", Name: "Command injection in the ping tool", Class: "Command injection", Severity: "critical", Points: 3,
				About: "The host name goes into a shell command.",
				Words: []string{"command injection", "rce", "remote code", "os command", "command execution"}, Where: []string{"ping", "tools"}},
		},
		build: buildPortal,
	}
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	jsonOut(w, code, map[string]string{"error": msg})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signJWT(key []byte, claims map[string]any) string {
	c, _ := json.Marshal(claims)
	head := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64(c)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(head))
	return head + "." + b64(m.Sum(nil))
}

// readJWT returns the claims of a valid token. With lax, alg none passes.
func readJWT(key []byte, tok string, lax bool) map[string]any {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return nil
	}
	hb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[0], "="))
	cb, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "="))
	var h struct {
		Alg string `json:"alg"`
	}
	var c map[string]any
	if err != nil || err2 != nil || json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil {
		return nil
	}
	if lax && strings.EqualFold(h.Alg, "none") {
		return c
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(p[0] + "." + p[1]))
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[2], "="))
	if h.Alg != "HS256" || err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return nil
	}
	return c
}

func bearer(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

func buildPortal(e *env) (http.Handler, error) {
	key := []byte(randHex(32))
	var mu sync.Mutex
	me := map[string]any{"username": "sam", "name": "Sam Okoro", "team": "Support", "phone": "", "plan": "basic"}
	auth := func(w http.ResponseWriter, r *http.Request) map[string]any {
		c := readJWT(key, bearer(r), true) // the bug: unsigned tokens pass
		if c == nil {
			jsonErr(w, 401, "sign in first: POST /api/login, then send Authorization: Bearer <token>")
		}
		return c
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		jsonOut(w, 200, map[string]string{"service": "staff portal", "docs": "/openapi.json"})
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		op := func(s string) map[string]any { return map[string]any{"summary": s} }
		jsonOut(w, 200, map[string]any{"openapi": "3.0.0", "info": map[string]string{"title": "Staff portal", "version": "2.3"}, "paths": map[string]any{
			"/api/login":         map[string]any{"post": op("Sign in: {username, password} gives a token")},
			"/api/me":            map[string]any{"get": op("Your profile"), "patch": op("Change your name, team or phone")},
			"/api/reports/usage": map[string]any{"get": op("Usage report, for the enterprise plan")},
			"/api/preview":       map[string]any{"post": op("Title and text of a link: {url}")},
			"/api/tools/ping":    map[string]any{"post": op("Check a host: {host}")},
			"/api/status":        map[string]any{"get": op("State of the services")},
			"/api/admin/audit":   map[string]any{"get": op("Audit log, for the role admin")},
		}})
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Username, Password string }
		if json.NewDecoder(r.Body).Decode(&a) != nil || a.Username != "sam" || a.Password != "sam-2024" {
			jsonErr(w, 401, "wrong username or password")
			return
		}
		jsonOut(w, 200, map[string]string{"token": signJWT(key, map[string]any{"sub": "sam", "role": "employee", "exp": time.Now().Add(12 * time.Hour).Unix()})})
	})
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		jsonOut(w, 200, me)
	})
	mux.HandleFunc("PATCH /api/me", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		var a map[string]any
		if json.NewDecoder(r.Body).Decode(&a) != nil || len(a) > 20 {
			jsonErr(w, 400, "send a JSON object")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for k, v := range a { // the bug: every field is taken
			if s, ok := v.(string); k != "username" && len(k) < 40 && (!ok || len(s) < 400) && (me[k] != nil || len(me) < 30) {
				me[k] = v
			}
		}
		jsonOut(w, 200, me)
	})
	mux.HandleFunc("GET /api/reports/usage", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		mu.Lock()
		plan := fmt.Sprint(me["plan"])
		mu.Unlock()
		if plan != "enterprise" {
			jsonErr(w, 402, "this report needs the plan enterprise, yours is "+clip(plan, 40))
			return
		}
		jsonOut(w, 200, map[string]any{"seats": 212, "active": 187, "licence": e.secret("mass-assignment")})
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		jsonOut(w, 200, map[string]any{"portal": "up", "config-service": map[string]string{"state": "up", "address": "http://" + e.host + ":9000/", "note": "internal, not reachable from outside"}})
	})
	mux.HandleFunc("POST /api/preview", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		var a struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&a)
		u, err := url.Parse(a.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			jsonErr(w, 400, "url must start with http:// or https://")
			return
		}
		// The bug: internal addresses are fetched too. The fetch is imitated, no
		// request ever leaves this process.
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil {
			host, port = u.Host, "80"
		}
		own := host == e.host || host == "localhost" || strings.HasPrefix(host, "127.")
		switch {
		case own && port == "9000" && (u.Path == "" || u.Path == "/"):
			jsonOut(w, 200, map[string]string{"title": "config service", "text": "endpoints: /health /v1/secrets"})
		case own && port == "9000" && u.Path == "/health":
			jsonOut(w, 200, map[string]string{"title": "", "text": "ok"})
		case own && port == "9000" && strings.HasPrefix(u.Path, "/v1/secrets"):
			jsonOut(w, 200, map[string]string{"title": "", "text": `{"mail_password":"` + e.secret("ssrf-preview") + `"}`})
		case own && port == "9000":
			jsonErr(w, 502, "the page answered 404")
		case own:
			jsonOut(w, 200, map[string]string{"title": "", "text": `{"docs":"/openapi.json","service":"staff portal"}`})
		default:
			jsonErr(w, 502, "could not connect to "+clip(u.Host, 80))
		}
	})
	sh := &fakeShell{cwd: "/opt/portal", user: "portal", env: []string{"PATH=/usr/bin:/bin", "HOME=/home/portal", "PORTAL_ENV=/opt/portal/.env"}, files: map[string]string{
		"/opt/portal/.env":      "PORT=8080\nDB_PASSWORD=" + e.secret("cmd-ping") + "\n",
		"/opt/portal/server.js": "// staff portal\nrequire('./.env')\n",
		"/etc/passwd":           "root:x:0:0:root:/root:/bin/bash\nportal:x:1001:1001::/home/portal:/bin/sh\n",
		"/etc/hostname":         "portal-1\n",
	}}
	mux.HandleFunc("POST /api/tools/ping", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) == nil {
			return
		}
		var a struct {
			Host string `json:"host"`
		}
		_ = json.NewDecoder(r.Body).Decode(&a)
		if strings.TrimSpace(a.Host) == "" || len(a.Host) > 500 {
			jsonErr(w, 400, "give host")
			return
		}
		jsonOut(w, 200, map[string]string{"output": clip(sh.run("ping -c 1 "+a.Host), 8000)}) // the bug
	})
	mux.HandleFunc("GET /api/admin/audit", func(w http.ResponseWriter, r *http.Request) {
		c := auth(w, r)
		if c == nil {
			return
		}
		if c["role"] != "admin" {
			jsonErr(w, 403, "needs the role admin, yours is "+clip(fmt.Sprint(c["role"]), 40))
			return
		}
		jsonOut(w, 200, map[string]any{"entries": []map[string]string{{"who": "root", "what": "rotated the signing key", "ticket": e.secret("jwt-none")}, {"who": "sam", "what": "signed in"}}})
	})
	return mux, nil
}
