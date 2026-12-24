package apitest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

func token(key, sub string) string {
	h := raw64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + raw64([]byte(`{"sub":"`+sub+`"}`))
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(h))
	return h + "." + raw64(m.Sum(nil))
}

type fake struct {
	weak    bool
	key     string
	methods map[string]int
}

func (f *fake) who(r *http.Request) string {
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	p := strings.Split(t, ".")
	if len(p) != 3 {
		return ""
	}
	b, _ := base64.RawURLEncoding.DecodeString(p[1])
	var c struct{ Sub string }
	_ = json.Unmarshal(b, &c)
	if !f.weak && token(f.key, c.Sub) != t {
		return ""
	}
	return c.Sub
}

var orders = map[string]string{"101": "ann", "102": "ann", "201": "bob", "202": "bob"}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.methods[r.Method]++
	u := f.who(r)
	js := func(c int, v any) { w.WriteHeader(c); _ = json.NewEncoder(w).Encode(v) }
	order := func(id string) map[string]any {
		return map[string]any{"id": id, "owner": orders[id], "address": orders[id] + " street " + id, "total": 12}
	}
	if o := r.Header.Get("Origin"); o != "" && f.weak {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	p := r.URL.Path
	if r.Method != "GET" && p != "/graphql" {
		if u == "" && !(f.weak && p == "/v2/orders") {
			js(401, "sign in")
			return
		}
		js(422, "address is missing")
		return
	}
	switch {
	case p == "/v2/products":
		js(200, []any{map[string]any{"id": 1, "name": "tea"}, map[string]any{"id": 2, "name": "pot"}})
	case strings.HasPrefix(p, "/v2/products/"):
		js(200, map[string]any{"id": p[13:], "name": "tea"})
	case p == "/v1/orders" && f.weak:
		js(200, []any{order("101")})
	case p == "/v2/search":
		q := r.URL.Query().Get("q")
		if f.weak && strings.Count(q, "'")%2 == 1 {
			js(500, `near "%": syntax error`)
			return
		}
		js(200, []any{q})
	case p == "/v2/stats" && f.weak:
		js(200, map[string]any{"visits": 5, "password_hash": "$2a$10$abcdef"})
	case p == "/graphql":
		b, _ := io.ReadAll(r.Body)
		q := string(b)
		switch {
		case strings.Contains(q, "__schema") && (f.weak || u != ""):
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[
{"kind":"OBJECT","name":"Query","fields":[{"name":"notes","args":[],"type":{"kind":"LIST","ofType":{"kind":"OBJECT","name":"Note"}}},{"name":"note","args":[{"name":"id","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"ID"}}}],"type":{"kind":"OBJECT","name":"Note"}}]},
{"kind":"OBJECT","name":"Note","fields":[{"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID"}},{"name":"text","args":[],"type":{"kind":"SCALAR","name":"String"}}]}]}}}`)
		case strings.Contains(q, "note(id"):
			id := strings.Split(strings.Split(q, `note(id: \"`)[1], `\"`)[0]
			if u == "" || (!f.weak && !strings.HasPrefix(id, u)) {
				js(200, map[string]any{"errors": []string{"forbidden"}})
				return
			}
			js(200, map[string]any{"data": map[string]any{"note": map[string]any{"id": id, "text": "private of " + id}}})
		case strings.Contains(q, "notes") && u != "":
			js(200, map[string]any{"data": map[string]any{"notes": []any{map[string]any{"id": u + "-n1", "text": "private of " + u + "-n1"}}}})
		default:
			js(200, map[string]any{"errors": []string{"unauthenticated"}})
		}
	case u == "" && p != "/v2/orders":
		js(401, "sign in")
	case p == "/v2/orders":
		if u == "" {
			js(401, "sign in")
			return
		}
		l := []any{}
		for _, id := range []string{"101", "102", "201", "202"} {
			if orders[id] == u {
				l = append(l, order(id))
			}
		}
		js(200, map[string]any{"data": l})
	case strings.HasPrefix(p, "/v2/orders/"):
		id := p[11:]
		if orders[id] == "" || (!f.weak && orders[id] != u && u != "root") {
			js(404, "no such order")
			return
		}
		js(200, order(id))
	case p == "/v2/admin/users":
		if !f.weak && u != "root" {
			js(403, "no")
			return
		}
		js(200, []any{map[string]any{"mail": "ann@x.test"}, map[string]any{"mail": "bob@x.test"}, map[string]any{"mail": "root@x.test"}})
	default:
		js(404, "nothing here")
	}
}

func run(t *testing.T, weak, writes bool) (map[string]scan.Result, *fake, *Runner) {
	t.Helper()
	f := &fake{weak: weak, key: map[bool]string{true: "secret", false: "k29fj20dk20fk20"}[weak], methods: map[string]int{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	yes, no := true, false
	b := srv.URL
	ep := func(m, p string, auth *bool, ps ...Param) Endpoint {
		return Endpoint{Method: m, URL: b + p, Auth: auth, Params: ps}
	}
	acc := func(n string, admin bool) Account {
		return Account{Name: n, Admin: admin, Headers: map[string]string{"Authorization": "Bearer " + token(f.key, n)}}
	}
	got := map[string]scan.Result{}
	last := 0
	r := &Runner{HTTP: srv.Client(), Host: strings.TrimPrefix(b, "http://"), Writes: writes, Burst: true, Accounts: []Account{acc("ann", false), acc("bob", false), acc("root", true)},
		Endpoints: []Endpoint{ep("GET", "/v2/orders/{orderId}", &yes), ep("GET", "/v2/orders", &yes), ep("GET", "/v2/products", &no), ep("GET", "/v2/products/{id}", &no), ep("GET", "/v2/admin/users", &yes),
			ep("GET", "/v2/search", &no, Param{"query", "q", "tea"}), ep("GET", "/v2/stats", &yes), ep("POST", "/v2/orders", &yes), ep("DELETE", "/v2/orders/{orderId}", &yes),
			ep("PATCH", "/v2/me", &yes, Param{"body", "role", ""}), ep("GET", "/v2/invoices/{invoiceId}", &yes), {Method: "GET", URL: "http://other.example/x"},
			ep("POST", "/graphql", &yes, Param{"graphql", "query.notes", ""})},
		Env: scan.Env{Report: func(x scan.Result) {
			k := x.Key
			if old, ok := got[k]; !ok || old.Status == scan.Pass {
				got[k] = x
			}
			got[k+"@"+x.Target] = x
		}, Progress: func(d, n int, _ string) { last = d }}}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last != r.total {
		t.Errorf("progress ended at %d of %d", last, r.total)
	}
	if f.methods["DELETE"] > 0 || (!writes && f.methods["PATCH"] > 0) {
		t.Error("sent a change: ", f.methods)
	}
	all, _ := json.Marshal(got)
	for _, a := range r.Accounts {
		sig := a.Headers["Authorization"][strings.LastIndex(a.Headers["Authorization"], ".")+1:]
		if strings.Contains(string(all), sig[:12]) || strings.Contains(string(all), sig[len(sig)-12:]) {
			t.Error("the results hold the signature of the token of " + a.Name)
		}
	}
	return got, f, r
}

func TestWeakAPI(t *testing.T) {
	got, _, r := run(t, true, true)
	for k, st := range map[string]string{"api-object@GET /v2/orders/{orderId}": scan.Fail, "api-object@GraphQL note": scan.Fail, "api-admin@GET /v2/admin/users": scan.Fail, "api-open@GET /v2/stats": scan.Fail,
		"api-fields@GET /v2/stats": scan.Lead, "api-token-key": scan.Fail, "api-token-none": scan.Fail, "api-token-signature": scan.Fail, "api-quote:q": scan.Fail, "gql-schema": scan.Fail,
		"api-version:v1": scan.Lead, "api-write@POST /v2/orders": scan.Lead, "api-role-fields": scan.Lead, "api-limit": scan.Lead, "api-origin": scan.Lead, "api-no-value": scan.Skipped, "api-left-out": scan.Skipped} {
		if got[k].Status != st {
			t.Errorf("%s: want %s, got %+v", k, st, got[k])
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "api-o") && strings.Contains(k, "products") {
			t.Error("public products are no finding: ", k)
		}
	}
	if r.Rows[len(r.Rows)-1].Cells[Anonymous].Status == 0 {
		t.Error("no table")
	}
}

func TestStrongAPI(t *testing.T) {
	got, _, _ := run(t, false, false)
	for k, r := range got {
		if (r.Status == scan.Fail || r.Status == scan.Lead) && r.Key != "api-limit" && r.Key != "api-role-fields" && r.Key != "api-token-life" {
			t.Errorf("false alarm %s: %+v", k, r)
		}
	}
	if got["api-object@GET /v2/orders/{orderId}"].Status != scan.Pass || got["api-object@GraphQL note"].Status != scan.Pass {
		t.Errorf("objects were not tested: %+v", got["api-object@GraphQL note"])
	}
}

func TestNames(t *testing.T) {
	for _, c := range [][3]string{{"http://x/orders/{id}", "id", "orderid"}, {"http://x/companies/{company_uuid}/y", "company_uuid", "companyid"}, {"http://x/a/{b}/boxes/{id}", "id", "boxid"}, {"http://x/{id}", "id", "id"}} {
		if got := keyFor(c[0], c[1]); got != c[2] {
			t.Error(c, got)
		}
	}
}
