package cloudreview

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

const googleToken = "https://oauth2.googleapis.com/token"

// googleLogin trades a service account's key file for a token that may read.
func (r *Review) googleLogin(ctx context.Context, file []byte) (token, project, who string, err error) {
	var k struct {
		Email   string `json:"client_email"`
		Key     string `json:"private_key"`
		Project string `json:"project_id"`
	}
	if json.Unmarshal(file, &k) != nil || k.Email == "" || k.Key == "" {
		return "", "", "", errors.New("this is not the key file of a service account")
	}
	p, _ := pem.Decode([]byte(k.Key))
	if p == nil {
		return "", "", "", errors.New("the key file holds no readable key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return "", "", "", errors.New("the key file holds no readable key")
	}
	now := time.Now().Unix()
	// The address is fixed: the file does not decide where the proof goes.
	claims, _ := json.Marshal(map[string]any{"iss": k.Email, "scope": "https://www.googleapis.com/auth/cloud-platform.read-only", "aud": googleToken, "iat": now, "exp": now + 3600})
	text := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims)
	h := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		return "", "", "", err
	}
	f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {text + "." + base64.RawURLEncoding.EncodeToString(sig)}}
	q, _ := http.NewRequestWithContext(ctx, "POST", googleToken, strings.NewReader(f.Encode()))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err := r.do("login", "", q)
	if err != nil {
		return "", "", "", fmt.Errorf("Google does not accept the key: %w", err)
	}
	var t struct {
		Token string `json:"access_token"`
	}
	if json.Unmarshal(b, &t) != nil || t.Token == "" {
		return "", "", "", errors.New("Google gave no token")
	}
	return t.Token, k.Project, k.Email, nil
}

type gcpPolicy struct {
	Bindings []struct {
		Role      string
		Members   []string
		Condition *struct{ Expression string }
	}
}

// Google reviews one project, with a service account's key file or a token.
func (r *Review) Google(ctx context.Context, file []byte, token, project string) error {
	r.init(6)
	r.step("Signing in")
	who := ""
	if token == "" {
		t, p, w, err := r.googleLogin(ctx, file)
		if err != nil {
			return err
		}
		token, who = t, w
		if project == "" {
			project = p
		}
	}
	if project == "" {
		return errors.New("name the project")
	}
	r.Data.Account = project
	if who != "" {
		r.Data.Account += " as " + who
	}
	get := func(u string, v any) error { return r.getJSON(ctx, "gcp", "GET", u, token, v) }
	each := func(u string, page func(b json.RawMessage) error) error {
		next := ""
		for i := 0; i < 100; i++ {
			x := u
			if next != "" {
				x += map[bool]string{true: "&", false: "?"}[strings.Contains(u, "?")] + "pageToken=" + url.QueryEscape(next)
			}
			var raw json.RawMessage
			if err := get(x, &raw); err != nil {
				return err
			}
			if err := page(raw); err != nil {
				return err
			}
			var n struct{ NextPageToken string }
			_ = json.Unmarshal(raw, &n)
			if next = n.NextPageToken; next == "" {
				return nil
			}
		}
		return nil
	}
	pe := url.PathEscape(project)

	r.step("Rights")
	strong := map[string]string{} // service account -> how it owns the project
	var pol gcpPolicy
	if err := r.getJSON(ctx, "gcp", "POST", "https://cloudresourcemanager.googleapis.com/v1/projects/"+pe+":getIamPolicy", token, &pol); err != nil {
		var se *statusError
		if errors.As(err, &se) && se.code == 401 {
			return fmt.Errorf("Google does not accept the sign-in: %w", err)
		}
		if err := r.miss(ctx, "the rights in the project", err); err != nil {
			return err
		}
	} else {
		r.gcpRights(pol, project, strong)
	}

	r.step("Storage")
	var buckets []string
	if err := each("https://storage.googleapis.com/storage/v1/b?project="+url.QueryEscape(project), func(b json.RawMessage) error {
		var l struct{ Items []struct{ Name string } }
		err := json.Unmarshal(b, &l)
		for _, x := range l.Items {
			buckets = append(buckets, x.Name)
		}
		return err
	}); err != nil {
		if err := r.miss(ctx, "the list of storage buckets", err); err != nil {
			return err
		}
	} else {
		r.Data.Counts["buckets"] = len(buckets)
		bad, unread := 0, []string{}
		var why error
		for _, n := range buckets {
			var p gcpPolicy
			if err := get("https://storage.googleapis.com/storage/v1/b/"+url.PathEscape(n)+"/iam", &p); err != nil {
				unread, why = append(unread, n), err
				continue
			}
			for _, b := range p.Bindings {
				for _, m := range b.Members {
					if m != "allUsers" && m != "allAuthenticatedUsers" {
						continue
					}
					bad++
					sev := "high"
					if strings.Contains(b.Role, "dmin") || strings.Contains(b.Role, "Writer") || strings.Contains(b.Role, "Owner") || strings.Contains(b.Role, "Creator") {
						sev = "critical"
					}
					r.add(scan.Fail, sev, "gcp-bucket", "Open to the internet", "gs://"+n+" "+b.Role, "Bucket "+n+" is public", m+" has "+b.Role+". ARCANE did not look at the files.", "Remove the member, and switch on public access prevention.")
				}
			}
		}
		if len(unread) > 0 {
			if err := r.miss(ctx, "the rights on "+some(unread, 10), why); err != nil {
				return err
			}
		} else if bad == 0 {
			r.pass("gcp-bucket", "Open to the internet", project, fmt.Sprintf("None of the %d buckets is public", len(buckets)))
		}
	}

	r.step("Servers")
	if err := r.gcpServers(ctx, each, pe, project, strong); err != nil {
		return err
	}

	r.step("Databases")
	if err := each("https://sqladmin.googleapis.com/v1/projects/"+pe+"/instances", func(b json.RawMessage) error {
		var l struct {
			Items []struct {
				Name     string
				Settings struct {
					IPConfiguration struct {
						AuthorizedNetworks []struct{ Value string }
					}
				}
			}
		}
		err := json.Unmarshal(b, &l)
		r.Data.Counts["databases"] += len(l.Items)
		for _, d := range l.Items {
			for _, n := range d.Settings.IPConfiguration.AuthorizedNetworks {
				if everybody(n.Value) {
					r.add(scan.Fail, "high", "gcp-sql", "Open to the internet", d.Name, "Database "+d.Name+" can be reached by everybody", "Its list of allowed networks holds "+n.Value+".", "Use a private address or the Cloud SQL proxy.")
				}
			}
		}
		return err
	}); err != nil {
		if err := r.miss(ctx, "databases", err); err != nil {
			return err
		}
	}

	r.step("Keys of service accounts")
	var accs []string
	if err := each("https://iam.googleapis.com/v1/projects/"+pe+"/serviceAccounts?pageSize=100", func(b json.RawMessage) error {
		var l struct{ Accounts []struct{ Email string } }
		err := json.Unmarshal(b, &l)
		for _, a := range l.Accounts {
			accs = append(accs, a.Email)
		}
		return err
	}); err != nil {
		return r.miss(ctx, "service accounts", err)
	}
	r.Data.Counts["service accounts"] = len(accs)
	old := []string{}
	for _, a := range accs {
		var l struct {
			Keys []struct {
				Name           string
				ValidAfterTime time.Time
				Disabled       bool
			}
		}
		if err := get("https://iam.googleapis.com/v1/projects/"+pe+"/serviceAccounts/"+url.PathEscape(a)+"/keys?keyTypes=USER_MANAGED", &l); err != nil {
			if err := r.miss(ctx, "the keys of "+a, err); err != nil {
				return err
			}
			continue
		}
		for _, k := range l.Keys {
			if d := time.Since(k.ValidAfterTime); !k.Disabled && d > 180*24*time.Hour {
				old = append(old, fmt.Sprintf("%s: %d days old", a, int(d.Hours()/24)))
			}
		}
	}
	if len(old) > 0 {
		r.add(scan.Lead, "low", "gcp-old-keys", "Users and rights", project, scan.Plural(len(old), "service account key")+" older than half a year", strings.Join(old[:min(len(old), 40)], "\n"), "Replace old keys. Workload identity needs no keys at all.")
	}
	return nil
}

func (r *Review) gcpRights(pol gcpPolicy, project string, strong map[string]string) {
	var owners []string
	seen := map[string]bool{}
	type step struct{ who, role string }
	var impersonate []step
	for _, b := range pol.Bindings {
		short := last(b.Role, "/")
		for _, m := range b.Members {
			kind, name, _ := strings.Cut(m, ":")
			if m == "allUsers" || m == "allAuthenticatedUsers" {
				r.add(scan.Fail, "critical", "gcp-everybody", "Users and rights", project+" "+b.Role, "Everybody has role "+short+" in the project", m+" has "+b.Role+".", "Remove the member.")
				continue
			}
			if b.Condition != nil || strings.HasPrefix(name, "service-") && strings.Contains(name, "gcp-sa-") {
				continue
			}
			switch b.Role {
			case "roles/owner", "roles/editor", "roles/resourcemanager.projectIamAdmin", "roles/iam.securityAdmin":
				if kind == "serviceAccount" {
					if strong[name] == "" || b.Role == "roles/owner" {
						strong[name] = short
					}
				}
				if b.Role == "roles/owner" {
					owners = append(owners, m)
				}
				if kind == "serviceAccount" && !strings.HasSuffix(name, "@cloudservices.gserviceaccount.com") {
					r.add(scan.Lead, "medium", "gcp-strong", "Users and rights", project+" "+name, "Service account "+name+" has role "+short+" over the whole project", "Every program that runs with it can change nearly everything.", "Give it only the roles it needs.")
				}
			case "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin", "roles/iam.serviceAccountAdmin":
				impersonate = append(impersonate, step{m, short})
			}
		}
	}
	targets := []string{}
	for s, role := range strong {
		targets = append(targets, "Service account "+s+" is "+role+" of the project.")
	}
	sort.Strings(targets)
	if len(targets) > 0 {
		for _, s := range impersonate {
			name := s.who[strings.Index(s.who, ":")+1:]
			if seen[s.who] || strong[name] != "" {
				continue
			}
			seen[s.who] = true
			r.path("high", "gcp-escalation", s.who, s.who+" can become administrator of the project", "Give the role on single service accounts, not on the whole project.", s.who+" has role "+s.role+" on the whole project, and so can act as every service account in it.", targets[0])
			strong[name] = "able to act as every service account"
		}
	}
	if len(owners) > 0 {
		st, sev := scan.Pass, "info"
		if len(owners) > 3 {
			st, sev = scan.Lead, "low"
		}
		r.add(st, sev, "gcp-owners", "Users and rights", project, scan.Plural(len(owners), "owner")+" of the project", some(owners, 30), "Keep the number of owners small.")
	}
}

func (r *Review) gcpServers(ctx context.Context, each func(string, func(json.RawMessage) error) error, pe, project string, strong map[string]string) error {
	type rule struct {
		Name, Direction, Network string
		Disabled                 bool
		SourceRanges, TargetTags []string
		TargetServiceAccounts    []string
		Allowed                  []struct {
			IPProtocol string
			Ports      []string
		}
	}
	var rules []rule
	compute := "https://compute.googleapis.com/compute/v1/projects/" + pe
	if err := each(compute+"/global/firewalls", func(b json.RawMessage) error {
		var l struct{ Items []rule }
		err := json.Unmarshal(b, &l)
		for _, x := range l.Items {
			world := false
			for _, s := range x.SourceRanges {
				world = world || everybody(s)
			}
			if x.Direction == "INGRESS" && !x.Disabled && world && len(x.Allowed) > 0 {
				rules = append(rules, x)
			}
		}
		return err
	}); err != nil {
		return r.miss(ctx, "firewalls and servers", err)
	}
	type server struct {
		Name, Status      string
		Tags              struct{ Items []string }
		NetworkInterfaces []struct {
			Network       string
			AccessConfigs []struct{ NatIP string }
		}
		ServiceAccounts []struct {
			Email  string
			Scopes []string
		}
	}
	var servers []server
	if err := each(compute+"/aggregated/instances", func(b json.RawMessage) error {
		var l struct {
			Items map[string]struct{ Instances []server }
		}
		err := json.Unmarshal(b, &l)
		for _, z := range l.Items {
			servers = append(servers, z.Instances...)
		}
		return err
	}); err != nil {
		if err := r.miss(ctx, "servers", err); err != nil {
			return err
		}
	}
	r.Data.Counts["servers"] = len(servers)
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	behind := map[string][]string{}
	for _, s := range servers {
		ip, door := "", ""
		for _, n := range s.NetworkInterfaces {
			for _, a := range n.AccessConfigs {
				if a.NatIP == "" {
					continue
				}
				ip = a.NatIP
				for _, x := range rules {
					hit := len(x.TargetTags)+len(x.TargetServiceAccounts) == 0
					for _, t := range x.TargetTags {
						hit = hit || has(s.Tags.Items, t)
					}
					for _, a := range s.ServiceAccounts {
						hit = hit || has(x.TargetServiceAccounts, a.Email)
					}
					if !hit || last(x.Network, "/") != last(n.Network, "/") {
						continue
					}
					behind[x.Name] = append(behind[x.Name], s.Name)
					for _, p := range x.Allowed {
						if p.IPProtocol != "icmp" {
							door = x.Name
						}
					}
				}
			}
		}
		for _, a := range s.ServiceAccounts {
			wide := false
			for _, c := range a.Scopes {
				wide = wide || strings.HasSuffix(c, "/auth/cloud-platform")
			}
			if role := strong[a.Email]; role != "" && wide {
				steps := []string{"Server " + s.Name + " is open to the internet at " + ip + " through firewall rule " + door + ".", "Who takes over a service on it can ask for a token of " + a.Email + ".", "This service account is " + role + " of the project."}
				sev, title := "critical", "From the internet over server "+s.Name+" to administrator of "+project
				if door == "" {
					sev, title = "high", "From server "+s.Name+" to administrator of "+project
					steps[0] = "Somebody can run programs on server " + s.Name + "."
				}
				r.path(sev, "gcp-server-admin", s.Name, title, "Run the server with a service account of its own that has only the roles it needs.", steps...)
			}
		}
	}
	for _, x := range rules {
		names := []string{}
		for _, a := range x.Allowed {
			if a.IPProtocol == "all" || ((a.IPProtocol == "tcp" || a.IPProtocol == "udp") && len(a.Ports) == 0) {
				names = append(names, "every port")
				continue
			}
			for _, p := range a.Ports {
				names = append(names, open(ports(p))...)
			}
		}
		if len(names) == 0 {
			continue
		}
		fix := "Allow only the addresses that need it, or use Identity-Aware Proxy."
		if b := behind[x.Name]; len(b) > 0 {
			r.add(scan.Fail, portSeverity(names), "gcp-ports", "Open to the internet", x.Name, "Firewall rule "+x.Name+" lets everybody reach "+some(names, 5), "Public servers behind it: "+some(b, 10)+".", fix)
		} else {
			r.add(scan.Lead, "low", "gcp-ports", "Open to the internet", x.Name, "Firewall rule "+x.Name+" would let everybody reach "+some(names, 5), "No server with a public address is behind it at the moment.", fix)
		}
	}
	return nil
}
