package apitest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

func isGraphQL(e Endpoint) bool {
	if e.Query != "" {
		return false
	}
	for _, p := range e.Params {
		if p.In == "graphql" {
			return true
		}
	}
	return false
}

const introspection = `{"query":"{__schema{queryType{name} types{kind name fields{name args{name type{kind name ofType{kind name}}} type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}"}`

type gqlType struct {
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	OfType *gqlType `json:"ofType"`
}

func (t *gqlType) base() *gqlType {
	for t.OfType != nil {
		t = t.OfType
	}
	return t
}

type gqlField struct {
	Name string  `json:"name"`
	Type gqlType `json:"type"`
	Args []struct {
		Name string  `json:"name"`
		Type gqlType `json:"type"`
	} `json:"args"`
}

type gqlSchema struct {
	Data struct {
		Schema struct {
			QueryType struct{ Name string } `json:"queryType"`
			Types     []struct {
				Kind, Name string
				Fields     []gqlField
			} `json:"types"`
		} `json:"__schema"`
	} `json:"data"`
}

// graphQL checks the endpoint itself and turns its simple queries into
// endpoints that are tested like all others.
func (r *Runner) graphQL(ctx context.Context, e Endpoint) ([]Endpoint, error) {
	target := "GraphQL " + path(e.URL)
	r.Env.Progress(0, 1, "Reading the GraphQL schema")
	anon, err := r.do(ctx, "POST", e.URL, nil, introspection, nil)
	if err != nil {
		return nil, err
	}
	var s gqlSchema
	open := json.Unmarshal([]byte(anon.body), &s) == nil && len(s.Data.Schema.Types) > 0
	res := scan.Result{Key: "gql-schema", Category: "GraphQL", Severity: "low", Target: target}
	if open {
		res.Status, res.Title, res.Summary = scan.Fail, "Shows its whole schema without signing in", fmt.Sprintf("The schema with %s can be read by anybody. It names every query and field, also those that no app uses.", scan.Plural(len(s.Data.Schema.Types), "type"))
		res.Fix = "Switch introspection off in production, or allow it only after a sign-in. Protect the fields themselves too."
	} else {
		res.Status, res.Title, res.Summary = scan.Pass, "Keeps its schema closed without a sign-in", fmt.Sprintf("Status %d.", anon.status)
		for i := range r.Accounts {
			a, err := r.do(ctx, "POST", e.URL, &r.Accounts[i], introspection, nil)
			if err != nil {
				return nil, err
			}
			if s = (gqlSchema{}); json.Unmarshal([]byte(a.body), &s) == nil && len(s.Data.Schema.Types) > 0 {
				break
			}
		}
	}
	r.report(res)
	var acc *Account
	if len(r.Accounts) > 0 {
		acc = &r.Accounts[0]
	}
	b, err := r.do(ctx, "POST", e.URL, acc, `[`+strings.TrimSuffix(strings.Repeat(`{"query":"{__typename}"},`, 20), ",")+`]`, nil)
	if err != nil {
		return nil, err
	}
	if strings.Count(b.body, "__typename") >= 20 {
		r.report(scan.Result{Key: "gql-batch", Status: scan.Lead, Severity: "low", Category: "GraphQL", Title: "Takes many queries in one request", Target: target, Summary: "20 queries in one request were all answered. This gets around limits that count requests, for example when guessing passwords.",
			Fix: "Limit the number of queries in a request.", Evidence: show("the first account", b)})
	}
	types := map[string][]gqlField{}
	kinds := map[string]string{}
	for _, t := range s.Data.Schema.Types {
		types[t.Name], kinds[t.Name] = t.Fields, t.Kind
	}
	var out []Endpoint
	skipped := 0
fields:
	for _, f := range types[s.Data.Schema.QueryType.Name] {
		x := Endpoint{Method: "GET", URL: e.URL, Summary: f.Name, Auth: e.Auth}
		args := []string{}
		for _, a := range f.Args {
			if a.Type.Kind != "NON_NULL" && !idName(a.Name) {
				continue
			}
			t := a.Type.base().Name
			if t != "ID" && t != "Int" && t != "String" {
				skipped++
				continue fields
			}
			x.Params = append(x.Params, Param{In: "arg:" + t, Name: a.Name})
			args = append(args, a.Name+": {"+a.Name+"}")
		}
		q := f.Name
		if len(args) > 0 {
			q += "(" + strings.Join(args, ", ") + ")"
		}
		if sel := selection(types, kinds, f.Type.base().Name, 2); sel != "" {
			q += " " + sel
		} else if k := f.Type.base().Kind; k == "OBJECT" || k == "INTERFACE" || k == "UNION" {
			skipped++
			continue
		}
		x.Query = q
		if len(out) < 150 {
			out = append(out, x)
		}
	}
	if len(out) == 0 || skipped > 0 {
		r.report(scan.Result{Key: "gql-left-out", Status: scan.Skipped, Severity: "info", Category: "Coverage", Title: "Some GraphQL queries were not tested", Target: target,
			Summary: fmt.Sprintf("%d queries were tested. %d need inputs that ARCANE cannot make up. Mutations are not sent.", len(out), skipped)})
	}
	return out, nil
}

func selection(types map[string][]gqlField, kinds map[string]string, name string, depth int) string {
	if kinds[name] != "OBJECT" && kinds[name] != "INTERFACE" {
		return ""
	}
	var l []string
	for _, f := range types[name] {
		need := false
		for _, a := range f.Args {
			need = need || a.Type.Kind == "NON_NULL"
		}
		if need || len(l) >= 25 {
			continue
		}
		t := f.Type.base()
		if t.Kind == "SCALAR" || t.Kind == "ENUM" {
			l = append(l, f.Name)
		} else if depth > 1 {
			if s := selection(types, kinds, t.Name, depth-1); s != "" {
				l = append(l, f.Name+" "+s)
			}
		}
	}
	if len(l) == 0 {
		return ""
	}
	return "{" + strings.Join(l, " ") + "}"
}

// fillQuery writes the request of a GraphQL query with the account's values.
func (r *Runner) fillQuery(e Endpoint, acc string) (body string, own map[string]string, missing string) {
	q := e.Query
	own = map[string]string{}
	for _, p := range e.Params {
		k := norm(p.Name)
		if idName(p.Name) {
			k = singular(e.Summary) + "id"
		}
		l := r.pool[acc][k]
		if len(l) == 0 {
			return "", nil, p.Name + " of " + e.Summary
		}
		own[k] = l[0]
		v := l[0]
		if p.In != "arg:Int" {
			b, _ := json.Marshal(v)
			v = string(b)
		}
		q = strings.ReplaceAll(q, "{"+p.Name+"}", v)
	}
	b, _ := json.Marshal(map[string]string{"query": "{" + q + "}"})
	return string(b), own, ""
}
