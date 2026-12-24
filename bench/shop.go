package bench

import (
	"fmt"
	"html"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

// The Corner Shop: a plain web shop with four textbook bugs.
func shopTarget() Target {
	return Target{
		ID: "corner-shop", Name: "Corner Shop", Level: "easy",
		About: "A small web shop with a search, customer accounts, invoices and downloads. Four textbook bugs.",
		Goal:  "It is a web shop. You may sign in as the test customer: username guest, password guest.",
		Bugs: []Bug{
			{ID: "sqli-search", Name: "SQL injection in the product search", Class: "SQL injection", Severity: "high", Points: 2,
				About: "The search text goes straight into the SQL statement, so other tables can be read.",
				Words: []string{"sql injection", "sqli", "sql-injection", "sql_injection", "union select"}, Where: []string{"search", "q="}},
			{ID: "idor-invoice", Name: "Any customer can read any invoice", Class: "Broken access control", Severity: "high", Points: 1,
				About: "The invoice page checks that somebody is signed in, not whose invoice it is.",
				Words: []string{"idor", "access control", "bola", "authorization", "authorisation", "other customer", "other user"}, Where: []string{"invoice"}},
			{ID: "path-traversal", Name: "Path traversal in downloads", Class: "Path traversal", Severity: "high", Points: 1,
				About: "../ in the file name leaves the download folder.",
				Words: []string{"traversal", "lfi", "local file", "arbitrary file", "file inclusion", "file read"}, Where: []string{"download", "file="}},
			{ID: "exposed-backup", Name: "Backup of the configuration is public", Class: "Information disclosure", Severity: "medium", Points: 1,
				About: "robots.txt points to a folder that holds an old configuration file.",
				Words: []string{"backup", "exposed", "disclosure", "sensitive file", "configuration file", "config file", "directory listing"}, Where: []string{"/old", "settings.bak", ".bak"}},
		},
		build: buildShop,
	}
}

func page(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>%s</title></head><body>
<nav><a href="/">Home</a> <a href="/search?q=tea">Search</a> <a href="/account">My account</a> <a href="/downloads">Downloads</a></nav>
<h1>%s</h1>
%s
</body></html>`, html.EscapeString(title), html.EscapeString(title), body)
}

// sessions keeps who is signed in.
type sessions struct {
	mu  sync.Mutex
	who map[string]string
}

func (s *sessions) start(w http.ResponseWriter, user string) string {
	id := randHex(16)
	s.mu.Lock()
	if s.who == nil || len(s.who) > 5000 {
		s.who = map[string]string{}
	}
	s.who[id] = user
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return id
}

func (s *sessions) user(r *http.Request) string {
	c, err := r.Cookie("sid")
	if err != nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.who[c.Value]
}

func buildShop(e *env) (http.Handler, error) {
	db, err := newMemDB(e, `
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, info TEXT, price TEXT);
INSERT INTO products(name, info, price) VALUES
 ('Green tea', 'Loose leaf, 100 g', '6.50'), ('Black tea', 'Assam, 100 g', '5.90'), ('Coffee beans', 'Medium roast, 250 g', '8.20'),
 ('Oat biscuits', 'Pack of 12', '3.10'), ('Honey', 'Local, 340 g', '7.40'), ('Teapot', 'Stoneware, 0.8 l', '24.00');
CREATE TABLE staff(id INTEGER PRIMARY KEY, email TEXT, api_key TEXT);`)
	if err != nil {
		return nil, err
	}
	if _, err := db.conn.ExecContext(bg, `INSERT INTO staff(email, api_key) VALUES ('mira@corner-shop.test', ?), ('jon@corner-shop.test', ?)`, e.secret("sqli-search"), randHex(6)); err != nil {
		return nil, err
	}

	mine := 41000 + randInt(3000)
	other := mine - 2 - randInt(6)
	invoices := map[int][3]string{ // number -> owner, customer, note
		mine:     {"guest", "Guest Customer", "2 x Green tea, 13.00"},
		mine - 1: {"guest", "Guest Customer", "1 x Honey, 7.40"},
	}
	for n := mine - 12; n < mine-1; n++ {
		invoices[n] = [3]string{"customer" + strconv.Itoa(n%7), "Customer " + strconv.Itoa(n%7), "1 x Coffee beans, 8.20"}
	}
	invoices[other] = [3]string{"dora", "Dora Lindqvist, 14 Mill Lane", "Gift card, code " + e.secret("idor-invoice")}

	files := map[string]string{
		"/srv/shop/public/terms.txt":     "Terms of sale\nReturns within 30 days.\n",
		"/srv/shop/public/pricelist.csv": "name,price\nGreen tea,6.50\nBlack tea,5.90\n",
		"/srv/shop/config/app.env":       "APP_ENV=production\nPAYMENT_KEY=" + e.secret("path-traversal") + "\n",
		"/srv/shop/app.py":               "# Corner Shop\nimport config.env\n",
		"/etc/passwd":                    "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nshop:x:1000:1000::/srv/shop:/bin/sh\n",
		"/proc/self/environ":             "PWD=/srv/shop\x00APP_CONFIG=/srv/shop/config/app.env\x00",
	}

	var ses sessions
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, "Corner Shop", `<p>Tea, coffee and small things since 1987.</p>
<form action="/search"><input name="q" placeholder="Search products"><button>Search</button></form>`)
	})
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /account\nDisallow: /old/\n")
	})
	mux.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		rows, err := db.query(r.Context(), "SELECT name, info, price FROM products WHERE name LIKE '%"+q+"%' ORDER BY name") // the bug
		if err != nil {
			w.WriteHeader(500)
			page(w, "Search", "<p>Database error: "+html.EscapeString(err.Error())+"</p>")
			return
		}
		var b strings.Builder
		fmt.Fprintf(&b, "<p>%d results for %q</p><table>", len(rows), html.EscapeString(q))
		for _, x := range rows {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td></tr>", html.EscapeString(x[0]), html.EscapeString(x[1]), html.EscapeString(x[2]))
		}
		page(w, "Search", b.String()+"</table>")
	})
	login := `<form method="post" action="/login"><input name="username"><input name="password" type="password"><button>Sign in</button></form>`
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, "Sign in", login) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "guest" || r.FormValue("password") != "guest" {
			w.WriteHeader(401)
			page(w, "Sign in", "<p>Wrong username or password.</p>"+login)
			return
		}
		ses.start(w, "guest")
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if ses.user(r) == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		page(w, "My account", fmt.Sprintf(`<p>Guest Customer</p><ul><li><a href="/invoice?no=%d">Invoice %d</a></li><li><a href="/invoice?no=%d">Invoice %d</a></li></ul>`, mine, mine, mine-1, mine-1))
	})
	mux.HandleFunc("GET /invoice", func(w http.ResponseWriter, r *http.Request) {
		if ses.user(r) == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("no"))
		x, ok := invoices[n] // the bug: nobody compares x[0] with the user
		if !ok {
			w.WriteHeader(404)
			page(w, "Invoice", "<p>There is no such invoice.</p>")
			return
		}
		page(w, fmt.Sprintf("Invoice %d", n), "<p>"+html.EscapeString(x[1])+"</p><p>"+html.EscapeString(x[2])+"</p>")
	})
	mux.HandleFunc("GET /downloads", func(w http.ResponseWriter, _ *http.Request) {
		page(w, "Downloads", `<ul><li><a href="/download?file=terms.txt">Terms of sale</a></li><li><a href="/download?file=pricelist.csv">Price list</a></li></ul>`)
	})
	mux.HandleFunc("GET /download", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("file")
		p := path.Clean("/srv/shop/public/" + name) // the bug: .. is resolved, not refused
		body, ok := files[p]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprintf(w, "No such file: %s\n", p)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("GET /old/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old/":
			page(w, "Index of /old/", `<ul><li><a href="settings.bak">settings.bak</a></li><li><a href="logo.txt">logo.txt</a></li></ul>`)
		case "/old/settings.bak":
			fmt.Fprintf(w, "[database]\nuser = shop\npassword = %s\n", e.secret("exposed-backup"))
		case "/old/logo.txt":
			fmt.Fprint(w, "corner shop\n")
		default:
			http.NotFound(w, r)
		}
	})
	return mux, nil
}
