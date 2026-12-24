package cloudreview

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// AWSKeys are the credentials of one review.
type AWSKeys struct{ ID, Secret, Session string }

type awsClient struct {
	*Review
	keys AWSKeys
}

func mac(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func sum(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }

func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// sign adds an AWS signature, version 4.
func sign(q *http.Request, k AWSKeys, region, service, body string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	q.Header.Set("X-Amz-Date", stamp)
	q.Header.Set("X-Amz-Content-Sha256", sum(body))
	if k.Session != "" {
		q.Header.Set("X-Amz-Security-Token", k.Session)
	}
	heads := map[string]string{"host": q.URL.Host}
	for n, v := range q.Header {
		if l := strings.ToLower(n); l == "content-type" || strings.HasPrefix(l, "x-amz-") {
			heads[l] = strings.TrimSpace(v[0])
		}
	}
	names := []string{}
	for n := range heads {
		names = append(names, n)
	}
	sort.Strings(names)
	hs := ""
	for _, n := range names {
		hs += n + ":" + heads[n] + "\n"
	}
	var qs []string
	for n, v := range q.URL.Query() {
		for _, x := range v {
			qs = append(qs, escape(n)+"="+escape(x))
		}
	}
	sort.Strings(qs)
	p := q.URL.EscapedPath()
	if p == "" {
		p = "/"
	}
	list := strings.Join(names, ";")
	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	text := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + sum(strings.Join([]string{q.Method, p, strings.Join(qs, "&"), hs, list, sum(body)}, "\n"))
	key := mac(mac(mac(mac([]byte("AWS4"+k.Secret), stamp[:8]), region), service), "aws4_request")
	q.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.ID+"/"+scope+", SignedHeaders="+list+", Signature="+hex.EncodeToString(mac(key, text)))
}

func (c *awsClient) send(ctx context.Context, service, region, action, method, u, body string, head map[string]string) ([]byte, error) {
	q, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range head {
		q.Header.Set(k, v)
	}
	sign(q, c.keys, region, service, body, time.Now())
	return c.do("aws", action, q)
}

// query calls an operation of the services that answer in XML.
func (c *awsClient) query(ctx context.Context, service, region, action, version string, args map[string]string, v any) error {
	f := url.Values{"Action": {action}, "Version": {version}}
	for k, x := range args {
		f.Set(k, x)
	}
	host := service + "." + region + ".amazonaws.com"
	if service == "iam" {
		host, region = "iam.amazonaws.com", "us-east-1"
	}
	b, err := c.send(ctx, service, region, action, "POST", "https://"+host+"/", f.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"})
	if err != nil {
		return err
	}
	return xml.Unmarshal(b, v)
}

func (c *awsClient) target(ctx context.Context, service, region, prefix, action string, args, v any) error {
	in, _ := json.Marshal(args)
	b, err := c.send(ctx, service, region, action, "POST", "https://"+service+"."+region+".amazonaws.com/", string(in), map[string]string{"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": prefix + "." + action})
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func code(err error, l ...string) bool {
	var se *statusError
	if !errors.As(err, &se) {
		return false
	}
	for _, s := range l {
		if strings.Contains(se.body, s) {
			return true
		}
	}
	return false
}

type (
	ipPerm struct {
		Protocol string `xml:"ipProtocol"`
		From     int    `xml:"fromPort"`
		To       int    `xml:"toPort"`
		V4       []struct {
			CIDR string `xml:"cidrIp"`
		} `xml:"ipRanges>item"`
		V6 []struct {
			CIDR string `xml:"cidrIpv6"`
		} `xml:"ipv6Ranges>item"`
	}
	secGroup struct {
		ID    string   `xml:"groupId"`
		Name  string   `xml:"groupName"`
		Perms []ipPerm `xml:"ipPermissions>item"`
	}
	instance struct {
		ID      string `xml:"instanceId"`
		IP      string `xml:"ipAddress"`
		State   string `xml:"instanceState>name"`
		Profile string `xml:"iamInstanceProfile>arn"`
		Tokens  string `xml:"metadataOptions>httpTokens"`
		Meta    string `xml:"metadataOptions>httpEndpoint"`
		Groups  []struct {
			ID string `xml:"groupId"`
		} `xml:"groupSet>item"`
	}
)

func (g secGroup) world() (names []string, all bool) {
	for _, p := range g.Perms {
		open4 := false
		for _, r := range p.V4 {
			open4 = open4 || everybody(r.CIDR)
		}
		for _, r := range p.V6 {
			open4 = open4 || everybody(r.CIDR)
		}
		if !open4 || p.Protocol == "icmp" || p.Protocol == "icmpv6" {
			continue
		}
		from, to := p.From, p.To
		if p.Protocol == "-1" {
			from, to = 0, 65535
		}
		all = true
		names = append(names, open(from, to)...)
	}
	return names, all
}

// AWS reviews an account. Without regions it takes all that are switched on.
func (r *Review) AWS(ctx context.Context, keys AWSKeys, regions []string) error {
	r.init(8)
	c := &awsClient{r, keys}
	r.step("Signing in")
	var id struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
		Arn     string `xml:"GetCallerIdentityResult>Arn"`
	}
	home := "us-east-1"
	if len(regions) > 0 {
		home = regions[0]
	}
	if err := c.query(ctx, "sts", home, "GetCallerIdentity", "2011-06-15", nil, &id); err != nil {
		return fmt.Errorf("AWS does not accept the keys: %w", err)
	}
	r.Data.Account = id.Account + " as " + last(id.Arn, ":")
	if len(regions) == 0 {
		var l struct {
			Names []string `xml:"regionInfo>item>regionName"`
		}
		if err := c.query(ctx, "ec2", home, "DescribeRegions", "2016-11-15", nil, &l); err != nil {
			if err := r.miss(ctx, "the list of regions", err); err != nil {
				return err
			}
			l.Names = []string{home}
		}
		regions = l.Names
	}
	r.total = 5 + len(regions)

	r.step("Users, roles and policies")
	reach := map[string][]string{}
	profiles := map[string]string{} // instance profile -> role
	var all IAM
	marker := ""
	for {
		var x struct {
			R IAM `xml:"GetAccountAuthorizationDetailsResult"`
		}
		args := map[string]string{"MaxItems": "1000"}
		if marker != "" {
			args["Marker"] = marker
		}
		if err := c.query(ctx, "iam", home, "GetAccountAuthorizationDetails", "2010-05-08", args, &x); err != nil {
			if err := r.miss(ctx, "users, roles and policies", err); err != nil {
				return err
			}
			break
		}
		all.UserDetailList = append(all.UserDetailList, x.R.UserDetailList...)
		all.GroupDetailList = append(all.GroupDetailList, x.R.GroupDetailList...)
		all.RoleDetailList = append(all.RoleDetailList, x.R.RoleDetailList...)
		all.Policies = append(all.Policies, x.R.Policies...)
		if !x.R.IsTruncated || x.R.Marker == "" || x.R.Marker == marker {
			reach = r.reviewIAM(&all)
			break
		}
		marker = x.R.Marker
	}
	for _, x := range all.RoleDetailList {
		for _, p := range x.InstanceProfileList {
			profiles[p.Arn] = x.Arn
		}
	}
	r.step("Passwords and keys")
	if err := c.logins(ctx); err != nil {
		return err
	}
	r.step("Storage")
	if err := c.buckets(ctx, id.Account, home); err != nil {
		return err
	}
	r.step("Logging")
	if err := c.trails(ctx, home); err != nil {
		return err
	}
	for _, g := range regions {
		r.step("Region " + g)
		if err := c.region(ctx, g, reach, profiles); err != nil {
			return err
		}
	}
	return nil
}

func (c *awsClient) logins(ctx context.Context) error {
	var sm struct {
		E []struct {
			Key   string `xml:"key"`
			Value int    `xml:"value"`
		} `xml:"GetAccountSummaryResult>SummaryMap>entry"`
	}
	if err := c.query(ctx, "iam", "", "GetAccountSummary", "2010-05-08", nil, &sm); err != nil {
		if err := c.miss(ctx, "the summary of the account", err); err != nil {
			return err
		}
	} else {
		m := map[string]int{}
		for _, e := range sm.E {
			m[e.Key] = e.Value
		}
		if m["AccountMFAEnabled"] == 0 {
			c.add(scan.Fail, "high", "aws-root-mfa", "Users and rights", "root", "The root user signs in without a second factor", "A stolen password is enough to own the whole account.", "Set up a hardware key or an authenticator app for the root user.")
		} else {
			c.pass("aws-root-mfa", "Users and rights", "root", "The root user has a second factor")
		}
		if m["AccountAccessKeysPresent"] > 0 {
			c.add(scan.Fail, "high", "aws-root-keys", "Users and rights", "root", "The root user has access keys", "These keys may do everything and cannot be limited.", "Delete the access keys of the root user.")
		}
	}
	var pw struct {
		Min int `xml:"GetAccountPasswordPolicyResult>PasswordPolicy>MinimumPasswordLength"`
	}
	if err := c.query(ctx, "iam", "", "GetAccountPasswordPolicy", "2010-05-08", nil, &pw); err == nil && pw.Min < 12 || code(err, "NoSuchEntity") {
		c.add(scan.Lead, "low", "aws-password", "Users and rights", "IAM", "The rules for passwords are weak", fmt.Sprintf("The shortest password allowed has %d characters.", max(pw.Min, 8)), "Ask for at least 14 characters.")
	} else if ctx.Err() != nil {
		return ctx.Err()
	}
	var rep struct {
		Content string `xml:"GetCredentialReportResult>Content"`
	}
	var err error
	for i := 0; i < 8; i++ {
		if err = c.query(ctx, "iam", "", "GetCredentialReport", "2010-05-08", nil, &rep); err == nil || !code(err, "ReportNotPresent", "ReportInProgress", "ReportExpired") {
			break
		}
		// This only makes AWS write the report that is read here.
		if e := c.query(ctx, "iam", "", "GenerateCredentialReport", "2010-05-08", nil, &struct{}{}); e != nil {
			err = e
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return c.miss(ctx, "the report on passwords and keys", err)
	}
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(rep.Content))
	rows, _ := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	var noMFA, old []string
	for i, row := range rows {
		if i == 0 {
			continue
		}
		f := map[string]string{}
		for j, h := range rows[0] {
			if j < len(row) {
				f[h] = row[j]
			}
		}
		if f["password_enabled"] == "true" && f["mfa_active"] != "true" && f["user"] != "<root_account>" {
			noMFA = append(noMFA, f["user"])
		}
		for _, n := range []string{"1", "2"} {
			if f["access_key_"+n+"_active"] != "true" {
				continue
			}
			t, err := time.Parse(time.RFC3339, f["access_key_"+n+"_last_rotated"])
			if d := time.Since(t); err == nil && d > 180*24*time.Hour {
				used := f["access_key_"+n+"_last_used_date"]
				if used == "N/A" || used == "" {
					used = "never"
				}
				old = append(old, fmt.Sprintf("%s: %d days old, last used %s", f["user"], int(d.Hours()/24), used))
			}
		}
	}
	if len(noMFA) > 0 {
		c.add(scan.Fail, "medium", "aws-mfa", "Users and rights", "IAM", scan.Plural(len(noMFA), "user")+" can sign in without a second factor", some(noMFA, 40), "Ask every user for a second factor.")
	}
	if len(old) > 0 {
		c.add(scan.Lead, "low", "aws-old-keys", "Users and rights", "IAM", scan.Plural(len(old), "access key")+" older than half a year", strings.Join(old[:min(len(old), 40)], "\n"), "Replace old keys and delete unused ones. Roles need no keys at all.")
	}
	return nil
}

type accessBlock struct {
	BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets bool
}

func (c *awsClient) buckets(ctx context.Context, acct, home string) error {
	var l struct {
		Names []string `xml:"Buckets>Bucket>Name"`
	}
	b, err := c.send(ctx, "s3", "us-east-1", "ListBuckets", "GET", "https://s3.us-east-1.amazonaws.com/", "", nil)
	if err == nil {
		err = xml.Unmarshal(b, &l)
	}
	if err != nil {
		return c.miss(ctx, "the list of storage buckets", err)
	}
	c.Data.Counts["buckets"] = len(l.Names)
	var whole accessBlock
	if b, err = c.send(ctx, "s3", home, "GetPublicAccessBlock", "GET", "https://"+acct+".s3-control."+home+".amazonaws.com/v20180820/configuration/publicAccessBlock", "", map[string]string{"X-Amz-Account-Id": acct}); err == nil {
		_ = xml.Unmarshal(b, &whole)
	}
	bad, unread := 0, []string{}
	var why error
	for i, n := range l.Names {
		if i == 500 {
			c.add(scan.Skipped, "info", "aws-bucket-many", "Coverage", "S3", "Only the first 500 buckets were checked", "", "")
			break
		}
		region := "us-east-1"
		get := func(action, sub string, v any) error {
			b, err := c.send(ctx, "s3", region, action, "GET", "https://s3."+region+".amazonaws.com/"+n+"?"+sub, "", nil)
			if err != nil {
				return err
			}
			return xml.Unmarshal(b, v)
		}
		var loc struct {
			Name string `xml:",chardata"`
		}
		if err := get("GetBucketLocation", "location", &loc); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			unread, why = append(unread, n), err
			continue
		}
		if loc.Name == "EU" {
			region = "eu-west-1"
		} else if loc.Name != "" {
			region = loc.Name
		}
		var own accessBlock
		if err := get("GetPublicAccessBlock", "publicAccessBlock", &own); err != nil && !code(err, "NoSuchPublicAccessBlockConfiguration") {
			unread, why = append(unread, n), err
			continue
		}
		var st struct{ IsPublic bool }
		if err := get("GetBucketPolicyStatus", "policyStatus", &st); err != nil && !code(err, "NoSuchBucketPolicy") {
			unread, why = append(unread, n), err
		}
		var acl struct {
			Grants []struct {
				URI        string `xml:"Grantee>URI"`
				Permission string
			} `xml:"AccessControlList>Grant"`
		}
		if err := get("GetBucketAcl", "acl", &acl); err != nil {
			unread, why = append(unread, n), err
		}
		how := []string{}
		if st.IsPublic && !own.RestrictPublicBuckets && !whole.RestrictPublicBuckets {
			how = append(how, "its policy lets everybody in")
		}
		write := false
		if !own.IgnorePublicAcls && !whole.IgnorePublicAcls {
			for _, g := range acl.Grants {
				if who := map[string]string{"AllUsers": "everybody", "AuthenticatedUsers": "everybody with an AWS account"}[last(g.URI, "/")]; who != "" {
					how = append(how, "its access list gives "+g.Permission+" to "+who)
					write = write || strings.HasPrefix(g.Permission, "WRITE") || g.Permission == "FULL_CONTROL"
				}
			}
		}
		if len(how) == 0 {
			continue
		}
		bad++
		var pol string
		if b, err := c.send(ctx, "s3", region, "GetBucketPolicy", "GET", "https://s3."+region+".amazonaws.com/"+n+"?policy", "", nil); err == nil {
			pol = string(b)
		}
		sev := "high"
		if write {
			sev = "critical"
		}
		c.add(scan.Fail, sev, "aws-bucket", "Open to the internet", "s3://"+n, "Bucket "+n+" is public", "The bucket is open: "+strings.Join(how, "; ")+". ARCANE did not look at the files.",
			"Switch on Block Public Access for the bucket, better for the whole account. Give public files out through CloudFront.", pol)
	}
	if len(unread) > 0 {
		if err := c.miss(ctx, "the settings of "+some(unread, 10), why); err != nil {
			return err
		}
	} else if bad == 0 {
		c.pass("aws-bucket", "Open to the internet", "S3", fmt.Sprintf("None of the %d buckets is public", len(l.Names)))
	}
	return nil
}

func (c *awsClient) trails(ctx context.Context, home string) error {
	var l struct {
		TrailList []struct {
			Name, TrailARN, HomeRegion string
			IsMultiRegionTrail         bool
		} `json:"trailList"`
	}
	const p = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101"
	if err := c.target(ctx, "cloudtrail", home, p, "DescribeTrails", map[string]any{}, &l); err != nil {
		return c.miss(ctx, "the settings of CloudTrail", err)
	}
	for _, t := range l.TrailList {
		var s struct{ IsLogging bool }
		if t.IsMultiRegionTrail && c.target(ctx, "cloudtrail", t.HomeRegion, p, "GetTrailStatus", map[string]string{"Name": t.TrailARN}, &s) == nil && s.IsLogging {
			c.pass("aws-trail", "Logging", "CloudTrail", "Actions in all regions are logged")
			return nil
		}
	}
	c.add(scan.Fail, "medium", "aws-trail", "Logging", "CloudTrail", "Actions are not logged in all regions", "No trail was found that covers all regions and is switched on. After an attack nobody can tell what happened.", "Set up one CloudTrail trail for all regions.")
	return ctx.Err()
}

func (c *awsClient) region(ctx context.Context, g string, reach map[string][]string, profiles map[string]string) error {
	const v = "2016-11-15"
	pages := func(action string, args map[string]string, page func(b string) (next string, err error)) error {
		next := ""
		for i := 0; i < 50; i++ {
			a := map[string]string{}
			for k, x := range args {
				a[k] = x
			}
			if next != "" {
				a["NextToken"] = next
			}
			var raw struct {
				Next  string `xml:"nextToken"`
				Inner string `xml:",innerxml"`
			}
			if err := c.query(ctx, "ec2", g, action, v, a, &raw); err != nil {
				return err
			}
			if _, err := page("<x>" + raw.Inner + "</x>"); err != nil {
				return err
			}
			if raw.Next == "" {
				return nil
			}
			next = raw.Next
		}
		return nil
	}
	groups := map[string]secGroup{}
	if err := pages("DescribeSecurityGroups", nil, func(b string) (string, error) {
		var x struct {
			L []secGroup `xml:"securityGroupInfo>item"`
		}
		err := xml.Unmarshal([]byte(b), &x)
		for _, s := range x.L {
			groups[s.ID] = s
		}
		return "", err
	}); err != nil {
		// A region the account may not use fails here already.
		return c.miss(ctx, "servers and firewalls in "+g, err)
	}
	var servers []instance
	if err := pages("DescribeInstances", nil, func(b string) (string, error) {
		var x struct {
			L []instance `xml:"reservationSet>item>instancesSet>item"`
		}
		err := xml.Unmarshal([]byte(b), &x)
		servers = append(servers, x.L...)
		return "", err
	}); err != nil {
		if err := c.miss(ctx, "servers in "+g, err); err != nil {
			return err
		}
	}
	used := map[string][]string{}
	oldMeta := []string{}
	for _, s := range servers {
		if s.State == "terminated" {
			continue
		}
		c.Data.Counts["servers"]++
		if s.Tokens == "optional" && s.Meta != "disabled" {
			oldMeta = append(oldMeta, s.ID)
		}
		if s.IP == "" {
			continue
		}
		reachable := false
		names := []string{}
		for _, x := range s.Groups {
			used[x.ID] = append(used[x.ID], s.ID)
			n, all := groups[x.ID].world()
			names, reachable = append(names, n...), reachable || all
		}
		if way := reach[profiles[s.Profile]]; reachable && len(way) > 0 {
			sev := "high"
			first := "Server " + s.ID + " is open to the internet at " + s.IP + "."
			if len(names) > 0 {
				first = "Server " + s.ID + " is open to the internet at " + s.IP + ": " + some(names, 8) + "."
			}
			if s.Tokens == "optional" {
				sev = "critical"
			}
			c.path(sev, "aws-server-admin", s.ID, "From the internet over server "+s.ID+" to administrator", "Give the server a role with only the rights it needs, and close its ports.",
				append([]string{first, "Who takes over a service on it can ask the server for the keys of role " + last(profiles[s.Profile], "/") + "."}, way...)...)
		}
	}
	ids := []string{}
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := groups[id]
		names, _ := s.world()
		if len(names) == 0 {
			continue
		}
		fix := "Allow only the addresses that need it, or use a VPN or Session Manager."
		if u := used[id]; len(u) > 0 {
			c.add(scan.Fail, portSeverity(names), "aws-ports", "Open to the internet", g+" "+id, "Firewall "+s.Name+" lets everybody reach "+some(names, 5), "Public servers behind it: "+some(u, 10)+".", fix)
		} else {
			c.add(scan.Lead, "low", "aws-ports-unused", "Open to the internet", g+" "+id, "Firewall "+s.Name+" would let everybody reach "+some(names, 5), "No server with a public address uses it at the moment. A load balancer or database may.", fix)
		}
	}
	if len(oldMeta) > 0 {
		c.add(scan.Lead, "medium", "aws-metadata", "Servers", g, scan.Plural(len(oldMeta), "server")+" give out keys over the old metadata service", some(oldMeta, 30)+". A web application on them that can be made to fetch addresses gives away the keys of the server's role.", "Ask for tokens (IMDSv2) on every server.")
	}
	for _, x := range []struct{ action, title string }{{"DescribeSnapshots", "Disk snapshot"}, {"DescribeImages", "Server image"}} {
		args := map[string]string{"Owner.1": "self", "RestorableBy.1": "all"}
		if x.action == "DescribeImages" {
			args = map[string]string{"Owner.1": "self", "Filter.1.Name": "is-public", "Filter.1.Value.1": "true"}
		}
		if err := pages(x.action, args, func(b string) (string, error) {
			var l struct {
				S []string `xml:"snapshotSet>item>snapshotId"`
				I []string `xml:"imagesSet>item>imageId"`
			}
			err := xml.Unmarshal([]byte(b), &l)
			for _, id := range append(l.S, l.I...) {
				c.add(scan.Fail, "high", "aws-public-copy", "Open to the internet", g+" "+id, x.title+" "+id+" is public", "Everybody with an AWS account can copy it and read everything on it.", "Make it private. Treat every password and key on it as known.")
			}
			return "", err
		}); err != nil {
			if err := c.miss(ctx, "disk snapshots and images in "+g, err); err != nil {
				return err
			}
		}
	}
	return c.managed(ctx, g, groups, reach)
}

// managed looks at databases and functions.
func (c *awsClient) managed(ctx context.Context, g string, groups map[string]secGroup, reach map[string][]string) error {
	marker := ""
	for i := 0; i < 50; i++ {
		var x struct {
			L []struct {
				ID      string   `xml:"DBInstanceIdentifier"`
				Engine  string   `xml:"Engine"`
				Public  bool     `xml:"PubliclyAccessible"`
				Crypted bool     `xml:"StorageEncrypted"`
				Groups  []string `xml:"VpcSecurityGroups>VpcSecurityGroupMembership>VpcSecurityGroupId"`
			} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
			Marker string `xml:"DescribeDBInstancesResult>Marker"`
		}
		args := map[string]string{}
		if marker != "" {
			args["Marker"] = marker
		}
		if err := c.query(ctx, "rds", g, "DescribeDBInstances", "2014-10-31", args, &x); err != nil {
			if err := c.miss(ctx, "databases in "+g, err); err != nil {
				return err
			}
			break
		}
		for _, d := range x.L {
			c.Data.Counts["databases"]++
			world := false
			for _, id := range d.Groups {
				_, all := groups[id].world()
				world = world || all
			}
			if d.Public && world {
				c.add(scan.Fail, "high", "aws-database", "Open to the internet", g+" "+d.ID, "Database "+d.ID+" can be reached by everybody", "The "+d.Engine+" database has a public address, and its firewall lets everybody in.", "Switch off public access.")
			} else if d.Public {
				c.add(scan.Lead, "medium", "aws-database", "Open to the internet", g+" "+d.ID, "Database "+d.ID+" has a public address", "Only the firewall protects it.", "Switch off public access.")
			}
			if !d.Crypted {
				c.add(scan.Lead, "low", "aws-database-plain", "Encryption", g+" "+d.ID, "Database "+d.ID+" is stored unencrypted", "", "Copy it into an encrypted one.")
			}
		}
		if marker = x.Marker; marker == "" {
			break
		}
	}
	rest := func(action, path string, v any) error {
		b, err := c.send(ctx, "lambda", g, action, "GET", "https://lambda."+g+".amazonaws.com"+path, "", nil)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, v)
	}
	marker = ""
	for n := 0; n < 20; {
		var x struct {
			Functions []struct {
				FunctionName, Role string
				Environment        struct{ Variables map[string]string }
			}
			NextMarker string
		}
		p := "/2015-03-31/functions/?MaxItems=50"
		if marker != "" {
			p += "&Marker=" + url.QueryEscape(marker)
		}
		if err := rest("ListFunctions", p, &x); err != nil {
			return c.miss(ctx, "functions in "+g, err)
		}
		for _, f := range x.Functions {
			c.Data.Counts["functions"]++
			names := []string{}
			for k, v := range f.Environment.Variables {
				if secretName.MatchString(k) && len(v) > 5 && !strings.HasPrefix(v, "arn:") && !strings.HasPrefix(v, "/") {
					names = append(names, k)
				}
			}
			sort.Strings(names)
			if len(names) > 0 {
				c.add(scan.Lead, "medium", "aws-function-secrets", "Secrets", g+" "+f.FunctionName, "Function "+f.FunctionName+" keeps secrets in its settings", "Variables: "+some(names, 20)+". Everybody who may look at the function can read them. ARCANE did not keep the values.", "Keep them in Secrets Manager.")
			}
			var u struct {
				FunctionUrlConfigs []struct{ FunctionUrl, AuthType string }
			}
			if err := rest("ListFunctionUrlConfigs", "/2021-10-31/functions/"+url.PathEscape(f.FunctionName)+"/urls", &u); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				continue
			}
			for _, y := range u.FunctionUrlConfigs {
				if y.AuthType != "NONE" {
					continue
				}
				c.add(scan.Lead, "medium", "aws-function-open", "Open to the internet", g+" "+f.FunctionName, "Everybody can call function "+f.FunctionName, "Its address "+y.FunctionUrl+" asks for no sign-in. Check that the function does.", "Set the sign-in of the address to AWS_IAM, or check a token in the function.")
				if way := reach[f.Role]; len(way) > 0 {
					c.path("high", "aws-function-admin", g+" "+f.FunctionName, "From the internet over function "+f.FunctionName+" to administrator", "Give the function a role with only the rights it needs.",
						append([]string{"Everybody can call function " + f.FunctionName + ".", "A flaw in its code gives away the keys of role " + last(f.Role, "/") + "."}, way...)...)
				}
			}
		}
		n++
		if marker = x.NextMarker; marker == "" {
			break
		}
	}
	return ctx.Err()
}

// AWSFile reviews the output of "aws iam get-account-authorization-details".
func (r *Review) AWSFile(b []byte) error {
	d, err := ReadIAM(b)
	if err != nil {
		return err
	}
	r.init(1)
	r.step("Users, roles and policies")
	for _, x := range append(append([]iamEntity{}, d.UserDetailList...), d.RoleDetailList...) {
		if a := account(x.Arn); a != "" {
			r.Data.Account = a
			break
		}
	}
	r.reviewIAM(d)
	r.add(scan.Skipped, "info", "aws-file", "Coverage", "AWS", "Only users, roles and policies were checked", "The file holds nothing about storage, servers or databases.", "Use a read-only key for the whole review.")
	return nil
}
