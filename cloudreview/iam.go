package cloudreview

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// doc is a policy. AWS sends it as URL-encoded text, its command line tool as
// an object.
type doc struct{ Statement []statement }

type statement struct {
	Effect                                   string
	Action, NotAction, Resource, NotResource texts
	Principal                                principal
	Condition                                map[string]map[string]any
}

type texts []string

func (t *texts) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = texts{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(t))
}

type principal map[string]texts

func (p *principal) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*p = principal{"AWS": {s}}
		return nil
	}
	return json.Unmarshal(b, (*map[string]texts)(p))
}

func (d *doc) parse(b []byte) error {
	var raw struct{ Statement json.RawMessage }
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw.Statement) == 0 {
		return nil
	}
	var one statement
	if raw.Statement[0] == '{' {
		if err := json.Unmarshal(raw.Statement, &one); err != nil {
			return err
		}
		d.Statement = []statement{one}
		return nil
	}
	return json.Unmarshal(raw.Statement, &d.Statement)
}

func (d *doc) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		return d.text(s)
	}
	return d.parse(b)
}

func (d *doc) text(s string) error {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	if u, err := url.QueryUnescape(s); err == nil && strings.HasPrefix(strings.TrimSpace(s), "%7B") {
		s = u
	}
	return d.parse([]byte(s))
}

func (d *doc) UnmarshalXML(x *xml.Decoder, start xml.StartElement) error {
	var s string
	if err := x.DecodeElement(&s, &start); err != nil {
		return err
	}
	return d.text(s)
}

type inline struct {
	PolicyName     string
	PolicyDocument doc
}

type attached struct{ PolicyName, PolicyArn string }

type boundary struct{ PermissionsBoundaryArn string }

type iamEntity struct {
	Arn, UserName, RoleName, GroupName string
	GroupList                          []string   `xml:"GroupList>member"`
	UserPolicyList                     []inline   `xml:"UserPolicyList>member"`
	RolePolicyList                     []inline   `xml:"RolePolicyList>member"`
	GroupPolicyList                    []inline   `xml:"GroupPolicyList>member"`
	AttachedManagedPolicies            []attached `xml:"AttachedManagedPolicies>member"`
	AssumeRolePolicyDocument           doc
	PermissionsBoundary                *boundary
	InstanceProfileList                []struct{ Arn string } `xml:"InstanceProfileList>member"`
}

type managed struct {
	Arn, PolicyName   string
	PolicyVersionList []struct {
		Document         doc
		IsDefaultVersion bool
	} `xml:"PolicyVersionList>member"`
}

// IAM is the answer of GetAccountAuthorizationDetails.
type IAM struct {
	UserDetailList  []iamEntity `xml:"UserDetailList>member"`
	GroupDetailList []iamEntity `xml:"GroupDetailList>member"`
	RoleDetailList  []iamEntity `xml:"RoleDetailList>member"`
	Policies        []managed   `xml:"Policies>member"`
	IsTruncated     bool        `json:"-"`
	Marker          string      `json:"-"`
}

// who is a user or role with everything it is allowed.
type who struct {
	arn, name, kind string
	rules, limit    []statement
	limited         bool // has a boundary
	trust           []statement
	profiles        []string
}

func (w *who) String() string { return w.kind + " " + w.name }

func wild(pattern, s string) bool {
	if pattern == "*" || pattern == s {
		return true
	}
	re, err := regexp.Compile(`(?i)^` + strings.NewReplacer(`\*`, `.*`, `\?`, `.`).Replace(regexp.QuoteMeta(pattern)) + `$`)
	return err == nil && re.MatchString(s)
}

func matches(l []string, s string) bool {
	for _, p := range l {
		if wild(p, s) {
			return true
		}
	}
	return false
}

func (s statement) covers(action, resource string) bool {
	act := matches(s.Action, action)
	if len(s.NotAction) > 0 {
		act = !matches(s.NotAction, action)
	}
	res := len(s.Resource) == 0 && len(s.NotResource) == 0 || matches(s.Resource, resource)
	if len(s.NotResource) > 0 {
		res = !matches(s.NotResource, resource)
	}
	return act && res
}

func allows(l []statement, action, resource string) bool {
	yes := false
	for _, s := range l {
		if !s.covers(action, resource) {
			continue
		}
		if s.Effect == "Deny" && len(s.Condition) == 0 {
			return false
		}
		// A condition may keep it from working, so it counts as a no.
		if s.Effect == "Allow" && len(s.Condition) == 0 {
			yes = true
		}
	}
	return yes
}

func (w *who) can(action, resource string) bool {
	return allows(w.rules, action, resource) && (!w.limited || allows(w.limit, action, resource))
}

// admin: may do anything, tried with a few far apart operations.
func (w *who) admin() bool {
	for _, a := range []string{"iam:CreateUser", "s3:DeleteBucket", "ec2:RunInstances", "kms:ScheduleKeyDeletion", "sts:AssumeRole"} {
		if !w.can(a, "arn:aws:any:::arcane-any-resource") {
			return false
		}
	}
	return true
}

func (d *IAM) principals() (out []*who) {
	docs := map[string][]statement{}
	for _, p := range d.Policies {
		for _, v := range p.PolicyVersionList {
			if v.IsDefaultVersion {
				docs[p.Arn] = v.Document.Statement
			}
		}
	}
	docs["arn:aws:iam::aws:policy/AdministratorAccess"] = []statement{{Effect: "Allow", Action: texts{"*"}, Resource: texts{"*"}}}
	take := func(w *who, in []inline, at []attached) {
		for _, p := range in {
			w.rules = append(w.rules, p.PolicyDocument.Statement...)
		}
		for _, p := range at {
			w.rules = append(w.rules, docs[p.PolicyArn]...)
		}
	}
	groups := map[string]iamEntity{}
	for _, g := range d.GroupDetailList {
		groups[g.GroupName] = g
	}
	limit := func(w *who, b *boundary) {
		if b != nil && b.PermissionsBoundaryArn != "" {
			w.limited, w.limit = true, docs[b.PermissionsBoundaryArn]
		}
	}
	for _, u := range d.UserDetailList {
		w := &who{arn: u.Arn, name: u.UserName, kind: "user"}
		take(w, u.UserPolicyList, u.AttachedManagedPolicies)
		for _, g := range u.GroupList {
			take(w, groups[g].GroupPolicyList, groups[g].AttachedManagedPolicies)
		}
		limit(w, u.PermissionsBoundary)
		out = append(out, w)
	}
	for _, x := range d.RoleDetailList {
		w := &who{arn: x.Arn, name: x.RoleName, kind: "role", trust: x.AssumeRolePolicyDocument.Statement}
		take(w, x.RolePolicyList, x.AttachedManagedPolicies)
		limit(w, x.PermissionsBoundary)
		for _, p := range x.InstanceProfileList {
			w.profiles = append(w.profiles, p.Arn)
		}
		out = append(out, w)
	}
	return out
}

func (w *who) serviceRole() bool { return strings.Contains(w.arn, ":role/aws-service-role/") }

// trusts says whether the role lets this principal in, and whether the
// principal needs the right to assume it besides.
func (w *who) trusts(p *who) (yes, needs bool) {
	for _, s := range w.trust {
		if s.Effect != "Allow" || len(s.Condition) > 0 || !matches(s.Action, "sts:AssumeRole") {
			continue
		}
		for _, a := range s.Principal["AWS"] {
			switch {
			case a == p.arn:
				return true, false
			case a == "*" || a == account(p.arn) || a == "arn:aws:iam::"+account(p.arn)+":root":
				yes, needs = true, true
			}
		}
	}
	return yes, needs
}

func (w *who) service(name string) bool {
	for _, s := range w.trust {
		if s.Effect == "Allow" && matches(s.Principal["Service"], name) {
			return true
		}
	}
	return false
}

func account(arn string) string {
	if p := strings.Split(arn, ":"); len(p) > 4 {
		return p[4]
	}
	return ""
}

type edge struct {
	to  *who // nil: administrator at once
	how string
}

func policyFix() string {
	return "Take the named right away, or limit it to the resources that are really needed. A permissions boundary stops this for good."
}

func (w *who) ways(all []*who) (out []edge) {
	self := func(kind string, actions ...string) {
		for _, a := range actions {
			if w.kind == kind && w.can("iam:"+a, w.arn) {
				out = append(out, edge{nil, "may use iam:" + a + " on itself, and so give itself every right"})
				return
			}
		}
	}
	self("user", "AttachUserPolicy", "PutUserPolicy")
	self("role", "AttachRolePolicy", "PutRolePolicy")
	any := "arn:aws:iam::" + account(w.arn)
	if w.can("iam:CreatePolicyVersion", any+":policy/arcane-any-resource") {
		out = append(out, edge{nil, "may use iam:CreatePolicyVersion on every policy, and so rewrite one that applies to it"})
	}
	if w.kind == "user" && w.can("iam:AddUserToGroup", any+":group/arcane-any-resource") {
		out = append(out, edge{nil, "may use iam:AddUserToGroup on every group, and so join the administrators"})
	}
	for _, t := range all {
		if t == w || t.serviceRole() {
			continue
		}
		if t.kind == "user" {
			for _, a := range []string{"CreateAccessKey", "UpdateLoginProfile", "CreateLoginProfile"} {
				if w.can("iam:"+a, t.arn) {
					out = append(out, edge{t, "may use iam:" + a + " on user " + t.name + ", and so sign in as this user"})
					break
				}
			}
			continue
		}
		if yes, needs := t.trusts(w); yes && (!needs || w.can("sts:AssumeRole", t.arn)) {
			out = append(out, edge{t, "may take on role " + t.name})
			continue
		}
		if w.can("iam:UpdateAssumeRolePolicy", t.arn) {
			out = append(out, edge{t, "may use iam:UpdateAssumeRolePolicy on role " + t.name + ", and so let itself in"})
			continue
		}
		x := "arn:aws:any:::arcane-any-resource"
		if w.can("iam:PassRole", t.arn) {
			for _, v := range []struct{ svc, a, b, what string }{
				{"lambda.amazonaws.com", "lambda:CreateFunction", "lambda:InvokeFunction", "start a function"},
				{"ec2.amazonaws.com", "ec2:RunInstances", "ec2:RunInstances", "start a server"},
				{"cloudformation.amazonaws.com", "cloudformation:CreateStack", "cloudformation:CreateStack", "start a stack"},
				{"ecs-tasks.amazonaws.com", "ecs:RegisterTaskDefinition", "ecs:RunTask", "start a container"},
				{"glue.amazonaws.com", "glue:CreateJob", "glue:StartJobRun", "start a job"},
				{"codebuild.amazonaws.com", "codebuild:CreateProject", "codebuild:StartBuild", "start a build"},
			} {
				if t.service(v.svc) && w.can(v.a, x) && w.can(v.b, x) {
					out = append(out, edge{t, "may " + v.what + " with role " + t.name + " (iam:PassRole and " + v.a + "), and so act with its rights"})
					break
				}
			}
			continue
		}
		if t.service("lambda.amazonaws.com") && w.can("lambda:UpdateFunctionCode", x) {
			out = append(out, edge{t, "may use lambda:UpdateFunctionCode on every function, and so act with role " + t.name + " if a function uses it"})
		} else if t.service("ec2.amazonaws.com") && len(t.profiles) > 0 && (w.can("ssm:SendCommand", x) || w.can("ssm:StartSession", x)) {
			out = append(out, edge{t, "may run commands on every server (ssm), and so act with role " + t.name + " if a server uses it"})
		}
	}
	return out
}

// route finds the shortest way from w to an administrator, nil for none.
func route(w *who, all []*who, ways map[*who][]edge) []string {
	type at struct {
		w     *who
		steps []string
	}
	seen := map[*who]bool{w: true}
	for q := []at{{w, nil}}; len(q) > 0; q = q[1:] {
		x := q[0]
		l, ok := ways[x.w]
		if !ok {
			l = x.w.ways(all)
			ways[x.w] = l
		}
		for _, e := range l {
			s := append(append([]string{}, x.steps...), strings.ToUpper(x.w.kind[:1])+x.w.kind[1:]+" "+x.w.name+" "+e.how+".")
			if e.to == nil {
				return s
			}
			if e.to.admin() {
				return append(s, strings.ToUpper(e.to.kind[:1])+e.to.kind[1:]+" "+e.to.name+" is an administrator.")
			}
			if !seen[e.to] {
				seen[e.to] = true
				q = append(q, at{e.to, s})
			}
		}
	}
	return nil
}

// ReviewIAM checks users, roles and policies. It returns the ways to
// administrator by role, for the servers and functions that use them.
func (r *Review) reviewIAM(d *IAM) map[string][]string {
	all := d.principals()
	r.Data.Counts["users"], r.Data.Counts["roles"] = len(d.UserDetailList), len(d.RoleDetailList)
	ways := map[*who][]edge{}
	reach := map[string][]string{}
	var admins []string
	// The same way for many roles is one result.
	type group struct {
		steps []string
		names []string
		arn   string
	}
	found := map[string]*group{}
	var order []string
	for _, w := range all {
		if w.serviceRole() {
			continue
		}
		if w.admin() {
			admins = append(admins, w.String())
			reach[w.arn] = []string{strings.ToUpper(w.kind[:1]) + w.kind[1:] + " " + w.name + " is an administrator."}
			continue
		}
		s := route(w, all, ways)
		if s == nil {
			continue
		}
		reach[w.arn] = s
		k := strings.ReplaceAll(strings.Join(s, "|"), w.name, "")
		if g := found[k]; g != nil {
			g.names = append(g.names, w.String())
			continue
		}
		found[k] = &group{s, []string{w.String()}, w.arn}
		order = append(order, k)
	}
	for _, k := range order {
		g := found[k]
		title := g.names[0] + " can become administrator"
		if n := len(g.names); n > 1 {
			title = fmt.Sprintf("%s and %d more can become administrator", g.names[0], n-1)
		}
		r.path("high", "aws-escalation", g.arn, title, policyFix(), g.steps...)
	}
	if len(admins) > 0 {
		st, sev := scan.Pass, "info"
		if len(admins) > 5 {
			st, sev = scan.Lead, "low"
		}
		r.add(st, sev, "aws-admins", "Users and rights", "IAM", scan.Plural(len(admins), "administrator"), "They may do everything: "+some(admins, 30)+".", "Keep the number of administrators small.")
	}
	if len(order) == 0 && len(all) > 0 {
		r.pass("aws-escalation", "Ways to administrator", "IAM", "No user or role was found that can make itself administrator")
	}
	for _, w := range all {
		for _, s := range w.trust {
			if s.Effect != "Allow" {
				continue
			}
			r.trust(w, s, reach[w.arn] != nil)
		}
	}
	return reach
}

func (r *Review) trust(w *who, s statement, strong bool) {
	keys := []string{}
	for _, c := range s.Condition {
		for k := range c {
			keys = append(keys, strings.ToLower(k))
		}
	}
	sort.Strings(keys)
	cond := strings.Join(keys, " ")
	for _, a := range s.Principal["AWS"] {
		switch {
		case a == "*" && cond == "":
			r.add(scan.Fail, map[bool]string{true: "critical", false: "high"}[strong], "aws-trust-all", "Users and rights", w.arn, "Anybody with an AWS account can take on role "+w.name,
				"The role trusts every AWS account, without a condition.", "Name the accounts or roles that may use it.", s)
		case account(a) != "" && account(a) != account(w.arn), regexp.MustCompile(`^\d{12}$`).MatchString(a) && a != account(w.arn):
			if !strings.Contains(cond, "externalid") && !strings.Contains(cond, "principalorg") {
				r.add(scan.Lead, map[bool]string{true: "high", false: "low"}[strong], "aws-trust-foreign", "Users and rights", w.arn, "Role "+w.name+" trusts another account",
					"Account "+a+" may use the role, and no external id is asked for. Check that you know this account.", "Remove unknown accounts. For service providers, ask for an external id.", s)
			}
		}
	}
	for _, a := range s.Principal["Federated"] {
		if strings.Contains(a, "token.actions.githubusercontent.com") {
			wide := true
			for _, c := range s.Condition {
				for k, v := range c {
					if strings.HasSuffix(strings.ToLower(k), ":sub") {
						b, _ := json.Marshal(v)
						wide = strings.Contains(string(b), `"*"`) || strings.Contains(string(b), `"repo:*`)
					}
				}
			}
			if wide {
				r.add(scan.Fail, map[bool]string{true: "critical", false: "high"}[strong], "aws-trust-github", "Users and rights", w.arn, "Any GitHub repository can take on role "+w.name,
					"The role trusts GitHub Actions and does not say which repository.", "Add a condition on token.actions.githubusercontent.com:sub with your repository and branch.", s)
			}
		}
	}
}

// ReadIAM reads the output of "aws iam get-account-authorization-details".
func ReadIAM(b []byte) (*IAM, error) {
	var d IAM
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	if len(d.UserDetailList)+len(d.RoleDetailList) == 0 {
		return nil, errors.New("this is not the output of: aws iam get-account-authorization-details")
	}
	return &d, nil
}
