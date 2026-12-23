package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// The printable report. It is one file: pictures are inside, nothing is loaded
// from elsewhere, and html/template escapes every text of the app.

var mobEvidenceRe = regexp.MustCompile(`/api/evidence/(screens|clips)/([a-f0-9]{64}\.(png|gif))`)

const mobReportImages = 24

type mobRepFinding struct {
	Severity, Name, Class, Status, Summary, Evidence string
	Report                                           string
	Images                                           []template.URL
}

type mobRepGroup struct {
	Name string
	Rows []mobCheckRow
}

type mobRep struct {
	App        *db.MobileApp
	Report     *mobile.StaticReport
	Assess     *db.MobileAssessment
	Made       string
	Counts     []struct{ Name, N any }
	Findings   []mobRepFinding
	Groups     []mobRepGroup
	Tested     int
	Failed     int
	Total      int
	Issues     []mobile.Issue
	Events     []db.MobileEvent
	Scope      string
	Started    string
	Entry      map[string]int
	StaticOnly bool
}

func (h *mobHub) reportHTML(ctx context.Context, app *db.MobileApp) ([]byte, error) {
	p := &mobRep{App: app, Made: time.Now().Format("2 January 2006, 15:04"), Entry: map[string]int{}}
	if len(app.Report) > 0 {
		var r mobile.StaticReport
		if json.Unmarshal(app.Report, &r) == nil {
			p.Report = &r
			p.Issues = issuesBySeverity(r.Issues)
			for _, e := range r.EntryPoints {
				p.Entry[e.Kind]++
			}
		}
	}
	a, err := h.pg().LatestMobileAssessment(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	var id int64
	var secrets []mobSecret
	images := 0
	if a != nil {
		id, p.Assess = a.ID, a
		p.StaticOnly = a.Config.Mode == "static"
		p.Scope = nz(strings.Join(a.Config.Hosts, ", "), "the app only, no backend host")
		p.Started = a.CreatedAt.Format("2 January 2006, 15:04")
		secrets = h.secretsOf(ctx, a, 0)
		refs, err := h.pg().TaskFindingRefs(ctx, a.TaskID)
		if err != nil {
			return nil, err
		}
		n := mobSevCounts()
		sort.SliceStable(refs, func(i, j int) bool { return mobSevRank(refs[i].Severity) < mobSevRank(refs[j].Severity) })
		for _, f := range refs {
			if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingDuplicate {
				continue
			}
			sev := strings.ToLower(f.Severity)
			if _, ok := n[sev]; !ok {
				sev = "info"
			}
			n[sev]++
			x := mobRepFinding{Severity: sev, Name: nz(f.Name, f.Class), Class: f.Class, Status: strings.ReplaceAll(f.Status, "_", " "),
				Summary: mobRedact(f.Summary, secrets), Evidence: clip(mobRedact(f.Evidence, secrets), 8000)}
			if full, err := h.pg().GetFinding(f.ID); err == nil && full != nil {
				x.Report = clip(mobRedact(full.Report, secrets), 20000)
			}
			seen := map[string]bool{}
			for _, m := range mobEvidenceRe.FindAllStringSubmatch(f.Evidence+"\n"+x.Report, 6) {
				if seen[m[2]] || images >= mobReportImages {
					continue
				}
				seen[m[2]] = true
				if u := h.evidenceData(m[1], m[2], m[3]); u != "" {
					images++
					x.Images = append(x.Images, u)
				}
			}
			p.Findings = append(p.Findings, x)
		}
		for _, s := range []string{"critical", "high", "medium", "low", "info"} {
			p.Counts = append(p.Counts, struct{ Name, N any }{s, n[s]})
		}
		ev, err := h.pg().MobileEvents(ctx, app.ID, 0, 500)
		if err == nil {
			for _, e := range ev {
				if e.Kind == "phase" || e.Kind == "login" || e.Kind == "finding" || e.Kind == "error" {
					p.Events = append(p.Events, e)
				}
			}
		}
	}
	rows, err := h.checklist(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		p.Total++
		if r.Status != "untested" {
			p.Tested++
		}
		if r.Status == "fail" {
			p.Failed++
		}
		if n := len(p.Groups); n == 0 || p.Groups[n-1].Name != r.Group {
			p.Groups = append(p.Groups, mobRepGroup{Name: r.Group})
		}
		g := &p.Groups[len(p.Groups)-1]
		g.Rows = append(g.Rows, r)
	}
	var b bytes.Buffer
	if err := mobReportTmpl.Execute(&b, p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// evidenceData puts a picture into the page. Names come from the pattern above,
// so the path cannot leave the evidence folder.
func (h *mobHub) evidenceData(kind, name, ext string) template.URL {
	file := filepath.Join(h.s.m.dir, "evidence", kind, name)
	st, err := os.Stat(file)
	if err != nil || st.Size() > 3<<20 {
		return ""
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	return template.URL("data:image/" + ext + ";base64," + base64.StdEncoding.EncodeToString(data)) //nolint:gosec // our own bytes, fixed type
}

var mobReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": strings.Join,
	"when": func(t time.Time) string { return t.Local().Format("15:04:05") },
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mobile security report: {{.App.Name}}</title>
<style>
:root{--ink:#1b1f24;--soft:#5b6470;--line:#d9dde2;--paper:#fff;--bg:#f5f6f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:48px 40px;background:var(--paper)}
h1{font-size:30px;line-height:1.2;margin:0 0 6px}h2{font-size:20px;margin:44px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}h3{font-size:16px;margin:26px 0 6px}
p{margin:0 0 10px}.soft{color:var(--soft)}table{width:100%;border-collapse:collapse;margin:8px 0 16px}th,td{text-align:left;vertical-align:top;padding:7px 10px 7px 0;border-bottom:1px solid var(--line)}
th{font-weight:600}td.k{width:190px;color:var(--soft)}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:12px;border-radius:6px;font:12.5px/1.5 ui-monospace,Consolas,monospace;margin:8px 0}
.sev{display:inline-block;min-width:62px;padding:1px 8px;border-radius:4px;font-size:12px;font-weight:600;text-align:center;color:#fff;background:#6b7280}
.critical{background:#8f1239}.high{background:#c2410c}.medium{background:#a16207}.low{background:#1d6fa5}.fail{color:#b42318;font-weight:600}.pass{color:#1a7f4b;font-weight:600}
.counts{display:flex;gap:22px;flex-wrap:wrap;margin:14px 0}.counts b{font-size:22px;display:block}img{max-width:240px;max-height:480px;border:1px solid var(--line);border-radius:6px;margin:6px 10px 6px 0;vertical-align:top}
td,p,li{overflow-wrap:anywhere}
@media(max-width:640px){main{padding:24px 16px}td.k{width:120px}}
@media print{body,main{background:#fff}main{padding:0;max-width:none}h2,h3{break-after:avoid}img,tr{break-inside:avoid}}
</style></head><body><main>
<h1>{{if .App.Name}}{{.App.Name}}{{else}}{{.App.FileName}}{{end}}</h1>
<p class="soft">Mobile application security report, {{.Made}}</p>
{{if .Assess}}<div class="counts">{{range .Counts}}<div><b>{{.N}}</b>{{.Name}}</div>{{end}}</div>
<p>{{.Tested}} of {{.Total}} MASVS controls were decided, {{.Failed}} failed. {{.Assess.PhaseDetail}}</p>
{{else}}<p>This app was analysed from its code only. No assessment has been run.</p>{{end}}
<table>
<tr><td class="k">Package</td><td>{{.App.Package}}</td></tr><tr><td class="k">Version</td><td>{{.App.VersionName}}{{with .Report}} ({{.VersionCode}}){{end}}</td></tr>
<tr><td class="k">SHA-256</td><td>{{.App.SHA256}}</td></tr>
{{with .Report}}<tr><td class="k">Android versions</td><td>API {{.MinSDK}} to {{.TargetSDK}}</td></tr><tr><td class="k">Code score</td><td>{{.Score}} of 100, higher is safer</td></tr>{{end}}
{{if .Assess}}<tr><td class="k">Scope</td><td>{{.Scope}}</td></tr><tr><td class="k">Method</td><td>{{if .StaticOnly}}Code analysis only{{else}}Code analysis and testing on an Android emulator{{end}}</td></tr><tr><td class="k">Started</td><td>{{.Started}}</td></tr>{{end}}
</table>
{{if .Assess}}<h2>Findings</h2>
{{range .Findings}}<h3><span class="sev {{.Severity}}">{{.Severity}}</span> {{.Name}}</h3><p class="soft">{{.Class}}, {{.Status}}</p><p>{{.Summary}}</p>
{{if .Report}}<pre>{{.Report}}</pre>{{else if .Evidence}}<pre>{{.Evidence}}</pre>{{end}}{{range .Images}}<img src="{{.}}" alt="Evidence screenshot">{{end}}
{{else}}<p>No vulnerability was proven.</p>{{end}}
<h2>MASVS checklist</h2>
{{range .Groups}}<h3>{{.Name}}</h3><table>{{range .Rows}}<tr><td class="k">{{.ID}}</td><td>{{.Title}}{{if .Note}}<br><span class="soft">{{.Note}}</span>{{end}}</td><td class="{{.Status}}">{{.Status}}</td></tr>{{end}}</table>{{end}}{{end}}
{{with .Report}}<h2>Code analysis</h2>
<p class="soft">These are leads from the code. Only the findings above were proven.</p>
<table>{{range $.Issues}}<tr><td><span class="sev {{.Severity}}">{{.Severity}}</span></td><td><b>{{.Title}}</b><br>{{.Detail}}{{if .Evidence}}<pre>{{range $i, $e := .Evidence}}{{if lt $i 5}}{{$e}}
{{end}}{{end}}</pre>{{end}}<span class="soft">{{.MASVS}}, {{.CWE}}. {{.Fix}}</span></td></tr>{{end}}</table>
<h3>Attack surface</h3><table><tr><td class="k">Entry points</td><td>{{range $k, $n := $.Entry}}{{$n}} {{$k}} {{end}}</td></tr><tr><td class="k">Permissions</td><td>{{join .Permissions ", "}}</td></tr>
<tr><td class="k">Hosts in the code</td><td>{{join .Hosts ", "}}</td></tr><tr><td class="k">Protections</td><td>{{join .Protections ", "}}</td></tr><tr><td class="k">Signing</td><td>{{join .Signing ", "}}</td></tr></table>{{end}}
{{if .Events}}<h2>Course of the test</h2><table>{{range .Events}}<tr><td class="k">{{when .At}}</td><td>{{.Text}}</td></tr>{{end}}</table>{{end}}
</main></body></html>`))
