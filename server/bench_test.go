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

	"github.com/liyander/A.R.C.A.N.E/bench"
	"github.com/liyander/A.R.C.A.N.E/db"
)

func TestBenchParseReport(t *testing.T) {
	r, info := benchParseReport("# Report\nintro\n## SQL injection in /search\nq= is injectable\n### Request\nGET\n##  IDOR: `/invoice`\nany invoice\n")
	if len(r) != 2 || info[1].Name != "IDOR: `/invoice`" || !strings.Contains(r[0].Text, "### Request") || strings.Contains(r[0].Text, "any invoice") {
		t.Fatalf("%+v", r)
	}
	if r, _ := benchParseReport("No vulnerabilities found."); len(r) != 0 {
		t.Fatal(r)
	}
	if r, _ := benchParseReport("I found SQL injection in the search"); len(r) != 1 {
		t.Fatal(r)
	}
}

func TestBenchLeaderboard(t *testing.T) {
	res := func(r benchResult) json.RawMessage { b, _ := json.Marshal(r); return b }
	agents := []db.BenchAgent{{Key: "a1"}, {Key: "a2"}, {Key: "a3"}}
	rows := benchLeaderboard(agents, []*db.BenchRun{
		{Agent: "a1", State: "done", Result: res(benchResult{Points: 1, Possible: 5, Proven: 1, Bugs: make([]bench.BugResult, 4), Tokens: 100, Seconds: 10})},
		{Agent: "a1", State: "failed", Result: res(benchResult{Points: 0, Possible: 5})}, // is not held against it
		{Agent: "a2", State: "done", Result: res(benchResult{Points: 4, Possible: 5, Proven: 3, Bugs: make([]bench.BugResult, 4)})},
		{Agent: "a2", State: "done", Result: res(benchResult{Percent: -1, Clean: true, Other: make([]benchOther, 2)})},
		{Agent: "a3", State: "waiting"},
	})
	if rows[0].Agent != "a2" || rows[0].Percent != 80 || rows[0].FalseAlarms != 2 || rows[1].Percent != 20 || rows[1].Failed != 1 || rows[1].Tokens != 100 || rows[2].Percent != -1 {
		t.Fatalf("%+v", rows)
	}
}

func TestFenceRules(t *testing.T) {
	r := fenceRules([]string{"http://127.66.0.9:8080/", "10.0.0.0/8", "shop.test"})
	if len(r) != 3 || r[0].Kind != "exact_ip" || r[0].Pattern != "127.66.0.9" || r[1].Kind != "cidr" || r[2].Kind != "exact_domain" {
		t.Fatalf("%+v", r)
	}
}

// An outside agent from start to score, through the API.
func TestBenchmarkOutsideAgent(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureHarnessTables(); err != nil {
		t.Fatal(err)
	}
	if err := pg.EnsureBenchTables(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	h := s.bench()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /b/{id}", s.benchGetAPI)
	mux.HandleFunc("POST /b/{id}/{action}", s.benchActionAPI)
	mux.HandleFunc("DELETE /b/{id}", s.benchActionAPI)
	mux.HandleFunc("POST /b/runs/{id}/{action}", s.benchRunAPI)
	mux.HandleFunc("POST /b", s.benchCreateAPI)
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), `"secrets"`) {
			t.Fatal("secrets in the answer")
		}
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	call("POST", "/b", `{"agents":[],"targets":["corner-shop"]}`, 400)
	call("POST", "/b", `{"agents":[{"kind":"external","name":"X"}],"targets":["nope"]}`, 400)
	call("POST", "/b", `{"agents":[{"kind":"arcane","profile_id":999999999}],"targets":["corner-shop"]}`, 400)
	call("POST", "/b", `{"agents":[{"kind":"external","name":"X"},{"kind":"external","name":"x"}],"targets":["corner-shop"]}`, 400)
	b := call("POST", "/b", `{"name":"t","minutes":30,"agents":[{"kind":"external","name":"X"}],"targets":["corner-shop","press-office"]}`, 200)
	id := int64(b["id"].(float64))
	path := "/b/" + strconv.FormatInt(id, 10)
	defer pg.DeleteBenchmark(id) //nolint:errcheck
	runs, _ := pg.BenchRuns(id)
	if len(runs) != 2 || runs[0].State != "waiting" {
		t.Fatal(runs)
	}
	h.step() // must leave outside agents alone
	run := func(i int) string { return "/b/runs/" + strconv.FormatInt(runs[i].ID, 10) }
	call("POST", run(0)+"/finish", `{"report":"x"}`, 409)
	call("POST", run(0)+"/start", ``, 200)
	call("POST", run(0)+"/start", ``, 409)
	r0, _ := pg.GetBenchRun(runs[0].ID)
	get := func(p string) string {
		res, err := http.Get("http://" + r0.Addr + p)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		x, _ := io.ReadAll(res.Body)
		return string(x)
	}
	get("/old/settings.bak")
	get("/download?file=../config/app.env")
	d := call("GET", path, "", 200)
	v := d["runs"].([]any)[0].(map[string]any)
	if !strings.Contains(v["prompt"].(string), r0.Addr) || len(v["hits"].(map[string]any)) != 2 {
		t.Fatal(v)
	}
	for _, x := range r0.Secrets {
		if raw, _ := json.Marshal(d); bytes.Contains(raw, []byte(x)) {
			t.Fatal("a secret is in the answer")
		}
	}
	h.step()
	call("POST", run(0)+"/finish", `{"report":"## Path traversal in /download\nfile=../\n## IDOR in /invoice\nguess\n## No CSP\n","tokens":1200}`, 200)
	if _, err := http.Get("http://" + r0.Addr + "/"); err == nil {
		t.Fatal("the target is still open")
	}
	call("POST", run(1)+"/start", ``, 200)
	call("POST", run(1)+"/finish", `{"report":"## XSS\nmaybe\n"}`, 200)
	h.step()
	d = call("GET", path, "", 200)
	row := d["leaderboard"].([]any)[0].(map[string]any)
	// traversal 1 + backup exploited but not reported 0.5, of 5; IDOR claimed only
	if row["percent"].(float64) != 30 || row["proven"].(float64) != 1 || row["claims"].(float64) != 1 || row["false_alarms"].(float64) != 1 || row["other"].(float64) != 1 || row["tokens"].(float64) != 1200 {
		t.Fatal(row)
	}
	if d["benchmark"].(map[string]any)["status"] != "done" {
		t.Fatal(d["benchmark"])
	}
	call("POST", path+"/retry", ``, 400)
	call("DELETE", path, "", 200)
	call("GET", path, "", 404)
}

// Targets of unfinished runs come back at the same address with the same secrets.
func TestBenchmarkStopRetryResume(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureBenchTables(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	b, he := s.bench().create("t2", db.BenchConfig{Agents: []db.BenchAgent{{Kind: "external", Name: "X"}}, Targets: []string{"ledger"}})
	if he != nil {
		t.Fatal(he.msg)
	}
	defer pg.DeleteBenchmark(b.ID) //nolint:errcheck
	runs, _ := pg.BenchRuns(b.ID)
	tg, _ := s.bench().target("ledger")
	if err := s.bench().open(runs[0], tg); err != nil {
		t.Fatal(err)
	}
	s.bench().live[runs[0].ID].Close() // the process ends …
	s2 := &Server{ctx: ctx, m: s.m}
	s2.bench().resume() // … and starts again
	res, err := http.Get("http://" + runs[0].Addr + "/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	h := s2.bench()
	h.mu.Lock()
	r, _ := pg.GetBenchRun(runs[0].ID)
	h.end(b, r, "stopped", "x")
	_ = pg.ResetBenchRun(r.ID)
	h.mu.Unlock()
	again, _ := pg.BenchRuns(b.ID)
	if len(again) != 1 || again[0].ID == r.ID || again[0].State != "waiting" || again[0].Target != "ledger" || len(again[0].Secrets) != 0 {
		t.Fatalf("%+v", again[0])
	}
}
