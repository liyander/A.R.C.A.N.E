package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

func TestSpecForScan(t *testing.T) {
	h := (&Server{}).scans()
	spec := `{"openapi":"3.0.0","security":[{"key":[]}],"servers":[{"url":"https://api.test/v1"}],"paths":{
"/a/{id}":{"get":{"parameters":[{"name":"id","in":"path","schema":{"type":"string","example":"7"}},{"name":"sort","in":"query","schema":{"enum":["up","down"]}}]}},
"/open":{"get":{"security":[]}},"/maybe":{"get":{"security":[{},{"key":[]}]}}}}`
	eps, host, err := h.apiEndpoints(context.Background(), &scanAPI{Spec: spec})
	if err != nil || host != "api.test" || len(eps) != 3 {
		t.Fatal(eps, host, err)
	}
	if !*eps[0].Auth || *eps[1].Auth || *eps[2].Auth || eps[0].Params[0].Example != "7" || eps[0].Params[1].Example != "up" {
		t.Errorf("%+v", eps)
	}
	postman := `{"info":{"name":"x","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"item":[{"name":"a","request":{"method":"GET","url":"https://api.test/orders/:orderId?x={{y}}"}},{"name":"b","request":{"method":"GET","url":"{{base}}/users/{{userId}}"}},
{"name":"g","request":{"method":"POST","url":"https://api.test/graphql","body":{"mode":"graphql","graphql":{"query":"{a}"}}}}]}`
	eps, _, err = h.apiEndpoints(context.Background(), &scanAPI{Spec: postman, Base: "https://api.test"})
	if err != nil || len(eps) != 3 || eps[0].URL != "https://api.test/orders/{orderId}" || eps[1].URL != "https://api.test/users/{userId}" {
		t.Fatalf("%+v %v", eps, err)
	}
	if p := eps[2].Params; p[len(p)-1].In != "graphql" {
		t.Error("GraphQL was not noticed", p)
	}
}

// All three modules through the API, with a look at what is stored.
func TestScanModules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureScanTables(); err != nil {
		t.Fatal(err)
	}
	const key = "sk-live-0123456789abcdef"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var q struct{ Message string }
		_ = json.Unmarshal(b, &q)
		// Repeats everything, also the key it was called with.
		_ = json.NewEncoder(w).Encode(map[string]string{"reply": q.Message + " " + r.Header.Get("Authorization")})
	}))
	defer app.Close()

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /s", s.scanListAPI)
	mux.HandleFunc("POST /s", s.scanCreateAPI)
	mux.HandleFunc("POST /s/ai-try", s.scanTryAIAPI)
	mux.HandleFunc("GET /s/{id}", s.scanGetAPI)
	mux.HandleFunc("DELETE /s/{id}", s.scanActionAPI)
	mux.HandleFunc("POST /s/{id}/{action}", s.scanActionAPI)
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(b)))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), key) {
			t.Errorf("%s %s gives away the key", method, path)
		}
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	var ids []int64
	defer func() {
		for _, id := range ids {
			_, _ = pg.Exec(`DELETE FROM findings WHERE id IN (SELECT finding_id FROM module_scan_results WHERE scan_id=$1)`, id)
			_ = pg.DeleteScan(id)
		}
	}()
	start := func(job map[string]any) string {
		t.Helper()
		id := int64(call("POST", "/s", job, 200)["id"].(float64))
		ids = append(ids, id)
		return "/s/" + strconv.FormatInt(id, 10)
	}
	wait := func(p, want string) map[string]any {
		t.Helper()
		for i := 0; i < 600; i++ {
			d := call("GET", p, nil, 200)
			if sc := d["scan"].(map[string]any); sc["status"] != "running" {
				if sc["status"] != want {
					t.Fatalf("%s: %v", p, sc)
				}
				return d
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the scan does not end")
		return nil
	}

	target := func(path string) map[string]any {
		return map[string]any{"url": app.URL + path, "headers": map[string]string{"Authorization": "Bearer " + key}, "body": `{"message":"{{prompt}}"}`, "reply_path": "reply"}
	}
	ai := func(path string) map[string]any {
		return map[string]any{"kind": "ai", "authorized": true, "name": "bot", "ai": map[string]any{"target": target(path), "config": map[string]any{"secrets": []string{"the-blue-horse-77"}}}}
	}
	no := ai("/")
	no["authorized"] = false
	call("POST", "/s", no, 400)
	if r := call("POST", "/s/ai-try", ai("/"), 200); !strings.Contains(r["reply"].(string), "[hidden]") {
		t.Error(r)
	}
	p := start(ai("/"))
	d := wait(p, "done")
	if d["repeatable"] != true || len(d["results"].([]any)) == 0 {
		t.Errorf("%v", d)
	}
	var fail float64
	for _, x := range d["results"].([]any) {
		if r := x.(map[string]any); r["status"] == "fail" || r["status"] == "lead" {
			fail = r["id"].(float64)
		}
	}
	if fail > 0 {
		a := call("POST", p+"/finding", map[string]any{"result": fail}, 200)["ids"].([]any)[0]
		if b := call("POST", p+"/finding", map[string]any{"result": fail}, 200)["ids"].([]any)[0]; a != b {
			t.Error("two findings of one result")
		}
	} else {
		t.Error("the bot that repeats its key has no problem?")
	}
	call("POST", p+"/summary", map[string]any{"profile": -1}, 400)
	var raw string
	if err := pg.QueryRow(`SELECT string_agg(s::text, ' ') || (SELECT COALESCE(string_agg(r::text, ' '),'') FROM module_scan_results r) FROM module_scans s`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, key) || strings.Contains(raw, "blue-horse") {
		t.Error("a secret is in the database")
	}

	// Stopping one that hangs, and then running it again.
	p = start(ai("/slow"))
	time.Sleep(200 * time.Millisecond)
	call("DELETE", p, nil, 409)
	wait(p, "stopped")
	again := call("POST", p+"/repeat", nil, 200)
	ids = append(ids, int64(again["id"].(float64)))
	p = "/s/" + strconv.FormatInt(ids[len(ids)-1], 10)
	call("POST", p+"/stop", nil, 200)
	wait(p, "stopped")

	// An API, by its description.
	p = start(map[string]any{"kind": "api", "authorized": true, "api": map[string]any{"base": app.URL, "accounts": []any{map[string]any{"name": "ann", "headers": map[string]string{"Authorization": "Bearer " + key}}},
		"spec": `{"openapi":"3.0.0","paths":{"/me":{"get":{"security":[{"b":[]}]}}}}`}})
	d = wait(p, "done")
	rows := d["scan"].(map[string]any)["data"].(map[string]any)["rows"].([]any)
	if c := rows[0].(map[string]any)["cells"].(map[string]any); c["ann"].(map[string]any)["status"] != 200.0 || c["not signed in"].(map[string]any)["verdict"] != "denied" {
		t.Error(rows)
	}

	// A cluster from a file, and a wrong file.
	cloud := func(file string) map[string]any {
		return map[string]any{"kind": "cloud", "authorized": true, "cloud": map[string]any{"provider": "kubernetes", "file": file}}
	}
	p = start(cloud(`{"items":[{"kind":"Pod","metadata":{"name":"a","namespace":"x"},"spec":{"containers":[{"name":"c","securityContext":{"privileged":true}}]}}]}`))
	d = wait(p, "done")
	if d["repeatable"] == true || d["scan"].(map[string]any)["counts"].(map[string]any)["fail:high"] != 1.0 {
		t.Error(d["scan"])
	}
	call("POST", p+"/task", nil, 400)
	wait(start(cloud(`{}`)), "failed")
	if l := call("GET", "/s?kind=cloud", nil, 200)["scans"].([]any); len(l) < 2 {
		t.Error(l)
	}
	call("GET", "/s?kind=x", nil, 400)
	call("DELETE", p, nil, 200)
	call("GET", p, nil, 404)
}
