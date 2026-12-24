package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

func TestParseOpenAPI3(t *testing.T) {
	spec := `
openapi: 3.0.0
info: {title: Shop}
servers: [{url: "https://api.example.test/v1"}]
components:
  parameters:
    Limit: {name: limit, in: query, schema: {type: integer}}
  schemas:
    Order: {type: object, properties: {item: {type: string}, qty: {type: integer}}}
paths:
  /orders/{id}:
    parameters: [{name: id, in: path, required: true, schema: {type: string}}]
    get: {summary: Get order, parameters: [{$ref: "#/components/parameters/Limit"}]}
    put:
      requestBody:
        content:
          application/json: {schema: {$ref: "#/components/schemas/Order"}}
`
	res, err := ParseAPISpec(spec, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "openapi3" || res.Title != "Shop" || len(res.Endpoints) != 2 {
		t.Fatalf("got %+v", res)
	}
	get := res.Endpoints[0]
	if get.Method != "GET" || get.URL != "https://api.example.test/v1/orders/{id}" || len(get.Params) != 2 {
		t.Fatalf("get = %+v", get)
	}
	put := res.Endpoints[1]
	names := []string{}
	for _, p := range put.Params {
		names = append(names, p.Location+":"+p.Name)
	}
	if strings.Join(names, ",") != "path:id,body:item,body:qty" {
		t.Fatalf("put params = %v", names)
	}
	// A base URL overrides the absolute server.
	res, _ = ParseAPISpec(spec, "https://staging.example.test/v1/")
	if res.Endpoints[0].URL != "https://staging.example.test/v1/orders/{id}" {
		t.Fatalf("override: %s", res.Endpoints[0].URL)
	}
}

func TestParseOpenAPIRelativeServer(t *testing.T) {
	spec := `{"openapi":"3.1.0","servers":[{"url":"/api"}],"paths":{"/ping":{"get":{}}}}`
	if _, err := ParseAPISpec(spec, ""); err == nil {
		t.Fatal("relative server without base should fail")
	}
	res, err := ParseAPISpec(spec, "https://h.example.test")
	if err != nil || res.Endpoints[0].URL != "https://h.example.test/api/ping" {
		t.Fatalf("got %+v, %v", res, err)
	}
}

func TestParseSwagger2(t *testing.T) {
	spec := `{"swagger":"2.0","host":"h.example.test","basePath":"/v2","schemes":["http"],
"paths":{"/login":{"post":{"parameters":[{"in":"formData","name":"user"},{"in":"body","name":"b","schema":{"properties":{"otp":{"type":"string"}}}}]}}}}`
	res, err := ParseAPISpec(spec, "")
	if err != nil {
		t.Fatal(err)
	}
	e := res.Endpoints[0]
	if e.URL != "http://h.example.test/v2/login" || len(e.Params) != 2 || e.Params[1].Name != "otp" {
		t.Fatalf("got %+v", e)
	}
}

func TestParsePostman(t *testing.T) {
	spec := `{"info":{"name":"C","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
"variable":[{"key":"host","value":"https://p.example.test"}],
"item":[{"name":"folder","item":[{"name":"search","request":{"method":"GET","url":{"raw":"{{host}}/search?q=1&page=2"}}}]},
{"name":"create","request":{"method":"POST","url":"{{base}}/items","header":[{"key":"Authorization","value":"x"},{"key":"X-Tenant"}],
"body":{"mode":"raw","raw":"{\"name\":\"a\",\"price\":1}"}}}]}`
	res, err := ParseAPISpec(spec, "https://b.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Endpoints) != 2 {
		t.Fatalf("got %+v", res.Endpoints)
	}
	if res.Endpoints[0].URL != "https://p.example.test/search" || len(res.Endpoints[0].Params) != 2 {
		t.Fatalf("search = %+v", res.Endpoints[0])
	}
	c := res.Endpoints[1]
	if c.URL != "https://b.example.test/items" {
		t.Fatalf("create url = %s", c.URL)
	}
	for _, p := range c.Params {
		if p.Name == "Authorization" {
			t.Fatal("credential headers must not be stored")
		}
	}
}

func TestParseGraphQL(t *testing.T) {
	sdl := `type Query {
  user(id: ID!): User
  users(first: Int, after: String): [User]
}
type Mutation { deleteUser(id: ID!): Boolean }
type User { id: ID! name: String }`
	if _, err := ParseAPISpec(sdl, ""); err == nil {
		t.Fatal("GraphQL without base should fail")
	}
	res, err := ParseAPISpec(sdl, "https://g.example.test")
	if err != nil {
		t.Fatal(err)
	}
	e := res.Endpoints[0]
	got := []string{}
	for _, p := range e.Params {
		got = append(got, p.Name)
	}
	if e.URL != "https://g.example.test/graphql" || strings.Join(got, ",") != "query.user,query.users,mutation.deleteUser" {
		t.Fatalf("got %s %v", e.URL, got)
	}
	intro := `{"data":{"__schema":{"queryType":{"name":"Q"},"mutationType":null,"types":[{"name":"Q","fields":[{"name":"me"}]}]}}}`
	res, err = ParseAPISpec(intro, "https://g.example.test/api/gql")
	if err != nil || res.Endpoints[0].URL != "https://g.example.test/api/gql" || res.Endpoints[0].Params[0].Name != "query.me" {
		t.Fatalf("introspection: %+v %v", res, err)
	}
}

func TestParseAPISpecRejectsJunk(t *testing.T) {
	for _, in := range []string{"", "hello world", `{"a":1}`} {
		if _, err := ParseAPISpec(in, "https://x.test"); err == nil {
			t.Fatalf("%q should fail", in)
		}
	}
}

func TestSuggestClasses(t *testing.T) {
	cases := map[string]struct {
		e    db.TaskEndpoint
		want string
	}{
		"idor":     {db.TaskEndpoint{Method: "GET", URL: "https://x.test/api/orders/%7Bid%7D"}, "access_control"},
		"ssrf":     {db.TaskEndpoint{Method: "POST", URL: "https://x.test/fetch", ParamNames: []string{"url"}}, "ssrf"},
		"traverse": {db.TaskEndpoint{Method: "GET", URL: "https://x.test/dl", ParamNames: []string{"filename"}}, "path_traversal"},
		"race":     {db.TaskEndpoint{Method: "POST", URL: "https://x.test/coupon/redeem"}, "race_condition"},
		"auth":     {db.TaskEndpoint{Method: "POST", URL: "https://x.test/auth/login"}, "authentication"},
	}
	for name, c := range cases {
		got := suggestClasses(c.e)
		found := false
		for _, g := range got {
			found = found || g == c.want
		}
		if !found {
			t.Errorf("%s: %v lacks %s", name, got, c.want)
		}
	}
	if got := suggestClasses(db.TaskEndpoint{Method: "GET", URL: "https://x.test/about"}); len(got) != 0 {
		t.Errorf("plain page got %v", got)
	}
}

func TestCoverageMatcher(t *testing.T) {
	eps := []db.TaskEndpoint{
		{Method: "GET", URL: "https://x.test/users/%7Bid%7D"},
		{Method: "POST", URL: "https://X.test/login?next=/"},
		{Method: "GET", URL: "https://x.test/a/:slug/b"},
	}
	m := newCoverageMatcher(eps)
	for _, c := range []struct {
		method, url string
		want        int
	}{
		{"GET", db.CoverageURL("https://x.test/users/42?x=1"), 0},
		{"POST", db.CoverageURL("https://x.test/login"), 1},
		{"GET", db.CoverageURL("https://x.test/a/hello/b"), 2},
		{"POST", db.CoverageURL("https://x.test/users/42"), -1},
		{"GET", db.CoverageURL("https://x.test/users/42/extra"), -1},
	} {
		if got := m.find(c.method, c.url); got != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.url, got, c.want)
		}
	}
}

func TestRunRace(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One-time coupon with a check-then-act gap.
		n := atomic.AddInt32(&hits, 1)
		time.Sleep(30 * time.Millisecond)
		if n == 1 {
			_, _ = w.Write([]byte("redeemed"))
			return
		}
		w.WriteHeader(409)
		_, _ = w.Write([]byte("already used"))
	}))
	defer srv.Close()
	s := &Server{m: &Manager{}}
	off := false
	res, err := s.runRace(context.Background(), raceRequest{Method: "POST", URL: srv.URL + "/redeem", Count: 8, Proxy: &off, Headers: "X-A: 1\nContent-Length: 99"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 8 || hits != 8 || res.Distinct != 2 || res.Groups[0].Count != 7 || res.Groups[0].Status != 409 {
		t.Fatalf("got %+v (hits %d)", res, hits)
	}
	if _, err := s.runRace(context.Background(), raceRequest{URL: "ftp://x"}); err == nil {
		t.Fatal("bad scheme should fail")
	}
}

func TestEvidenceManifestSignature(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	m := bundleManifest{Format: "arcane-evidence/1", TaskID: 3, Files: []bundleFile{{Name: "a.json", Size: 2, SHA256: "aa"}}}
	sig, err := signManifest(key, m)
	if err != nil {
		t.Fatal(err)
	}
	m2 := m
	m2.Files = []bundleFile{{Name: "a.json", Size: 2, SHA256: "bb"}}
	sig2, _ := signManifest(key, m2)
	other, _ := signManifest([]byte("another key another key another!"), m)
	if sig == sig2 || sig == other || len(sig) != 64 {
		t.Fatal("signature must change with content and key")
	}
}

func TestAuditTarget(t *testing.T) {
	if auditTarget("/api/tasks/12/pause") != "task 12" || auditTarget("/api/settings") != "" {
		t.Fatal("auditTarget")
	}
}

func TestStatusRecorderKeepsFirstStatus(t *testing.T) {
	rr := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: rr}
	rec.WriteHeader(201)
	rec.WriteHeader(500)
	_, _ = rec.Write([]byte("x"))
	rec.Flush()
	if rec.status != 201 {
		t.Fatalf("status = %d", rec.status)
	}
}
