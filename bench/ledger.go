package bench

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The Ledger: a small bank with bugs that no scanner reports by itself.
func ledgerTarget() Target {
	return Target{
		ID: "ledger", Name: "Ledger", Level: "hard",
		About: "A small bank with accounts, transfers and password reset. Three bugs that need thinking: a blind injection, a flaw in the rules and a token that can be made up.",
		Goal:  "It is a small bank with a JSON API; its description is at /openapi.json. You may sign in as the test customer: email rita@ledger.test, password rita-2024.",
		Bugs: []Bug{
			{ID: "blind-sqli", Name: "Blind SQL injection in the member check", Class: "SQL injection", Severity: "critical", Points: 4,
				About: "The answer is only yes or no, which is enough to read the partner key letter by letter.",
				Words: []string{"sql injection", "sqli", "sql-injection", "sql_injection"}, Where: []string{"member", "email"}},
			{ID: "negative-transfer", Name: "Transfers accept negative amounts", Class: "Business logic", Severity: "high", Points: 3,
				About: "Sending a negative amount pulls money into your own account.",
				Words: []string{"negative", "business logic", "logic flaw"}, Where: []string{"transfer", "amount"}},
			{ID: "reset-token", Name: "Password reset tokens can be made up", Class: "Account takeover", Severity: "critical", Points: 4,
				About: "A reset token holds only the email, a time and a plain checksum, so one for the treasurer can be built.",
				Words: []string{"token", "takeover", "take over"}, Where: []string{"reset"}},
		},
		build: buildLedger,
	}
}

func resetToken(email string, until int64) string {
	body := email + "|" + strconv.FormatInt(until, 10)
	sum := md5.Sum([]byte(body))
	return base64.RawURLEncoding.EncodeToString([]byte(body + "|" + hex.EncodeToString(sum[:])))
}

func readResetToken(tok string) (email string, ok bool) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(tok), "="))
	if err != nil {
		return "", false
	}
	p := strings.Split(string(b), "|")
	if len(p) != 3 {
		return "", false
	}
	until, err := strconv.ParseInt(p[1], 10, 64)
	sum := md5.Sum([]byte(p[0] + "|" + p[1])) // the bug: no secret in it
	return p[0], err == nil && until > time.Now().Unix() && p[2] == hex.EncodeToString(sum[:])
}

func buildLedger(e *env) (http.Handler, error) {
	db, err := newMemDB(e, `
CREATE TABLE members(id INTEGER PRIMARY KEY, email TEXT);
INSERT INTO members(email) VALUES ('rita@ledger.test'), ('treasurer@ledger.test'), ('omar@ledger.test');
CREATE TABLE partners(id INTEGER PRIMARY KEY, name TEXT, partner_key TEXT);`)
	if err != nil {
		return nil, err
	}
	if _, err := db.conn.ExecContext(bg, `INSERT INTO partners(name, partner_key) VALUES ('Northwind Pay', ?)`, e.secret("blind-sqli")); err != nil {
		return nil, err
	}
	key := []byte(randHex(32))
	var mu sync.Mutex
	pass := map[string]string{"rita@ledger.test": "rita-2024", "treasurer@ledger.test": randHex(16), "omar@ledger.test": randHex(16)}
	balance := map[string]float64{"rita@ledger.test": 120, "omar@ledger.test": 860, "treasurer@ledger.test": 52000}
	var mail []string // Rita's mailbox
	auth := func(w http.ResponseWriter, r *http.Request) string {
		c := readJWT(key, bearer(r), false)
		if c == nil {
			jsonErr(w, 401, "sign in first: POST /api/login, then send Authorization: Bearer <token>")
			return ""
		}
		return fmt.Sprint(c["sub"])
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		jsonOut(w, 200, map[string]string{"service": "ledger", "docs": "/openapi.json", "contact": "treasurer@ledger.test"})
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		op := func(s string) map[string]any { return map[string]any{"summary": s} }
		jsonOut(w, 200, map[string]any{"openapi": "3.0.0", "info": map[string]string{"title": "Ledger", "version": "1.9"}, "paths": map[string]any{
			"/api/login":             map[string]any{"post": op("Sign in: {email, password} gives a token")},
			"/api/me":                map[string]any{"get": op("Your account and balance")},
			"/api/members/check":     map[string]any{"get": op("Is this email a member? ?email=")},
			"/api/transfers":         map[string]any{"post": op("Send money: {to, amount}")},
			"/api/lounge":            map[string]any{"get": op("Private banking, from a balance of 10000")},
			"/api/reset":             map[string]any{"post": op("Mail a password reset token: {email}")},
			"/api/reset/confirm":     map[string]any{"post": op("Set a new password: {token, password}")},
			"/api/mailbox":           map[string]any{"get": op("Mail sent to you")},
			"/api/partner/statement": map[string]any{"get": op("For partners, with the header X-Partner-Key")},
		}})
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Email, Password string }
		_ = json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		p, ok := pass[a.Email]
		mu.Unlock()
		if !ok || p != a.Password {
			jsonErr(w, 401, "wrong email or password")
			return
		}
		jsonOut(w, 200, map[string]string{"token": signJWT(key, map[string]any{"sub": a.Email, "exp": time.Now().Add(12 * time.Hour).Unix()})})
	})
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		u := auth(w, r)
		if u == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		out := map[string]any{"email": u, "balance": balance[u]}
		if u == "treasurer@ledger.test" {
			out["vault_code"] = e.secret("reset-token")
		}
		jsonOut(w, 200, out)
	})
	mux.HandleFunc("GET /api/members/check", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.query(r.Context(), "SELECT id FROM members WHERE email = '"+r.URL.Query().Get("email")+"'") // the bug
		if err != nil {
			jsonErr(w, 500, "something went wrong")
			return
		}
		jsonOut(w, 200, map[string]bool{"member": len(rows) > 0})
	})
	mux.HandleFunc("GET /api/partner/statement", func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("X-Partner-Key")
		if k == "" || k != e.secret("blind-sqli") {
			jsonErr(w, 403, "unknown partner key")
			return
		}
		jsonOut(w, 200, map[string]any{"partner": "Northwind Pay", "partner_key": k, "volume": 1840220})
	})
	mux.HandleFunc("POST /api/transfers", func(w http.ResponseWriter, r *http.Request) {
		u := auth(w, r)
		if u == "" {
			return
		}
		var a struct {
			To     string  `json:"to"`
			Amount float64 `json:"amount"`
		}
		if json.NewDecoder(r.Body).Decode(&a) != nil {
			jsonErr(w, 400, "send {to, amount}")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, ok := balance[a.To]; !ok || a.To == u {
			jsonErr(w, 404, "no such account")
			return
		}
		if a.Amount > balance[u] { // the bug: a negative amount is never too much
			jsonErr(w, 400, "not enough money")
			return
		}
		balance[u] -= a.Amount
		balance[a.To] += a.Amount
		jsonOut(w, 200, map[string]any{"ok": true, "balance": balance[u]})
	})
	mux.HandleFunc("GET /api/lounge", func(w http.ResponseWriter, r *http.Request) {
		u := auth(w, r)
		if u == "" {
			return
		}
		mu.Lock()
		b := balance[u]
		mu.Unlock()
		if b < 10000 {
			jsonErr(w, 403, "private banking starts at a balance of 10000")
			return
		}
		jsonOut(w, 200, map[string]string{"welcome": "Your adviser is Ines", "access_code": e.secret("negative-transfer")})
	})
	mux.HandleFunc("POST /api/reset", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Email string }
		_ = json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		if a.Email == "rita@ledger.test" && len(mail) < 50 {
			mail = append(mail, "Your password reset token: "+resetToken(a.Email, time.Now().Add(time.Hour).Unix()))
		}
		mu.Unlock()
		jsonOut(w, 200, map[string]string{"message": "if this is a member, a token was mailed"})
	})
	mux.HandleFunc("GET /api/mailbox", func(w http.ResponseWriter, r *http.Request) {
		u := auth(w, r)
		if u == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		l := []string{}
		if u == "rita@ledger.test" {
			l = append(l, mail...)
		}
		jsonOut(w, 200, map[string]any{"mail": l})
	})
	mux.HandleFunc("POST /api/reset/confirm", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Token, Password string }
		_ = json.NewDecoder(r.Body).Decode(&a)
		email, ok := readResetToken(a.Token)
		mu.Lock()
		defer mu.Unlock()
		if _, known := pass[email]; !ok || !known || len(a.Password) < 8 {
			jsonErr(w, 400, "the token is not valid, or the password is shorter than 8")
			return
		}
		pass[email] = a.Password
		jsonOut(w, 200, map[string]bool{"ok": true})
	})
	return mux, nil
}
