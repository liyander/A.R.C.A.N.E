package cloudreview

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

type cloud func(q *http.Request, body string) (int, string)

func (c cloud) RoundTrip(q *http.Request) (*http.Response, error) {
	b := ""
	if q.Body != nil {
		x, _ := io.ReadAll(q.Body)
		b = string(x)
	}
	code, s := c(q, b)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(s)), Request: q}, nil
}

func review(c cloud) (*Review, map[string]scan.Result) {
	got := map[string]scan.Result{}
	r := &Review{Env: scan.Env{Report: func(x scan.Result) { got[x.Key] = x; got[x.Key+"@"+x.Target] = x }, Progress: func(int, int, string) {}}}
	if c != nil {
		r.HTTP = &http.Client{Transport: c}
	}
	return r, got
}

func expect(t *testing.T, got map[string]scan.Result, want map[string]string) {
	t.Helper()
	for k, st := range want {
		if got[k].Status != st {
			t.Errorf("%s: want %q, got %+v", k, st, got[k])
		}
	}
}

func TestGuard(t *testing.T) {
	for _, c := range []struct {
		p, m, path, a string
		ok            bool
	}{
		{"aws", "POST", "/", "DescribeInstances", true}, {"aws", "GET", "/b", "GetBucketAcl", true}, {"aws", "POST", "/", "GenerateCredentialReport", true},
		{"aws", "POST", "/", "CreateUser", false}, {"aws", "GET", "/b/file", "GetObject", false}, {"aws", "POST", "/", "GetSecretValue", false}, {"aws", "DELETE", "/", "GetBucketAcl", false}, {"aws", "POST", "/", "", false},
		{"aws", "POST", "/", "GetParameters", false}, {"azure", "GET", "/subscriptions", "", true}, {"azure", "POST", "/x/listKeys", "", false}, {"azure", "GET", "/vaults/v/secrets/x", "", false},
		{"gcp", "POST", "/v1/projects/p:getIamPolicy", "", true}, {"gcp", "POST", "/v1/projects/p:setIamPolicy", "", false}, {"gcp", "DELETE", "/x", "", false},
		{"kubernetes", "GET", "/api/v1/pods", "", true}, {"kubernetes", "GET", "/api/v1/secrets", "", false}, {"kubernetes", "GET", "/api/v1/namespaces/x/pods/y/exec", "", false}, {"kubernetes", "POST", "/api/v1/pods", "", false}, {"other", "GET", "/", "", false},
	} {
		if (guard(c.p, c.m, c.path, c.a) == nil) != c.ok {
			t.Error(c)
		}
	}
}

// The worked examples of the AWS documentation for S3.
func TestSignature(t *testing.T) {
	now, _ := time.Parse("20060102T150405Z", "20130524T000000Z")
	for query, want := range map[string]string{
		"lifecycle":           "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		"max-keys=2&prefix=J": "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
	} {
		q, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?"+query, nil)
		sign(q, AWSKeys{ID: "AKIAIOSFODNN7EXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, "us-east-1", "s3", "", now)
		if a := q.Header.Get("Authorization"); !strings.HasSuffix(a, "Signature="+want) {
			t.Error(query, a)
		}
	}
}

func esc(s string) string { return url.QueryEscape(s) }

const trustEC2 = `{"Statement":{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`

func awsMock(weak bool, seen *[]string) cloud {
	return func(q *http.Request, body string) (int, string) {
		f, _ := url.ParseQuery(body)
		a := f.Get("Action")
		if a == "" {
			a = last(q.Header.Get("X-Amz-Target"), ".")
		}
		*seen = append(*seen, q.Method+" "+q.URL.Host+" "+a)
		if !strings.Contains(q.Header.Get("Authorization"), "Credential=AKIA1/") {
			return 403, "no signature"
		}
		pick := func(w, s string) string {
			if weak {
				return w
			}
			return s
		}
		switch a {
		case "GetCallerIdentity":
			return 200, `<R><GetCallerIdentityResult><Arn>arn:aws:iam::111122223333:user/audit</Arn><Account>111122223333</Account></GetCallerIdentityResult></R>`
		case "DescribeRegions":
			return 200, `<R><regionInfo><item><regionName>eu-west-1</regionName></item></regionInfo></R>`
		case "GetAccountAuthorizationDetails":
			if f.Get("Marker") == "" {
				return 200, `<R><GetAccountAuthorizationDetailsResult><IsTruncated>true</IsTruncated><Marker>m2</Marker><UserDetailList><member><UserName>dev</UserName><Arn>arn:aws:iam::111122223333:user/dev</Arn><GroupList><member>devs</member></GroupList></member></UserDetailList></GetAccountAuthorizationDetailsResult></R>`
			}
			return 200, `<R><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated>
<GroupDetailList><member><GroupName>devs</GroupName><GroupPolicyList><member><PolicyName>p</PolicyName><PolicyDocument>` + esc(pick(`{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:*"],"Resource":"*"}]}`, `{"Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"}]}`)) + `</PolicyDocument></member></GroupPolicyList></member></GroupDetailList>
<RoleDetailList><member><RoleName>web</RoleName><Arn>arn:aws:iam::111122223333:role/web</Arn><AssumeRolePolicyDocument>` + esc(trustEC2) + `</AssumeRolePolicyDocument><InstanceProfileList><member><Arn>arn:aws:iam::111122223333:instance-profile/web</Arn></member></InstanceProfileList>
<AttachedManagedPolicies><member><PolicyName>x</PolicyName><PolicyArn>` + pick("arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/ReadOnly") + `</PolicyArn></member></AttachedManagedPolicies></member>
<member><RoleName>fn</RoleName><Arn>arn:aws:iam::111122223333:role/fn</Arn><AssumeRolePolicyDocument>` + esc(strings.Replace(trustEC2, "ec2", "lambda", 1)) + `</AssumeRolePolicyDocument><AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies></member></RoleDetailList></GetAccountAuthorizationDetailsResult></R>`
		case "GetAccountSummary":
			return 200, `<R><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>` + pick("0", "1") + `</value></entry></SummaryMap></GetAccountSummaryResult></R>`
		case "GetAccountPasswordPolicy":
			return 200, `<R><GetAccountPasswordPolicyResult><PasswordPolicy><MinimumPasswordLength>` + pick("6", "14") + `</MinimumPasswordLength></PasswordPolicy></GetAccountPasswordPolicyResult></R>`
		case "GetCredentialReport":
			return 200, `<R><GetCredentialReportResult><Content>` + base64.StdEncoding.EncodeToString([]byte("user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date\ndev,true,"+pick("false", "true")+","+pick("true", "false")+",2020-01-01T00:00:00+00:00,N/A\n")) + `</Content></GetCredentialReportResult></R>`
		case "DescribeTrails":
			return 200, `{"trailList":[` + pick("", `{"Name":"t","TrailARN":"a","HomeRegion":"eu-west-1","IsMultiRegionTrail":true}`) + `]}`
		case "GetTrailStatus":
			return 200, `{"IsLogging":true}`
		case "DescribeSecurityGroups":
			return 200, `<R><securityGroupInfo><item><groupId>sg-1</groupId><groupName>web</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>` + pick("0.0.0.0/0", "10.0.0.0/8") + `</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></R>`
		case "DescribeInstances":
			return 200, `<R><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><ipAddress>198.51.100.7</ipAddress><instanceState><name>running</name></instanceState><iamInstanceProfile><arn>arn:aws:iam::111122223333:instance-profile/web</arn></iamInstanceProfile><metadataOptions><httpTokens>` + pick("optional", "required") + `</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions><groupSet><item><groupId>sg-1</groupId></item></groupSet></item></instancesSet></item></reservationSet></R>`
		case "DescribeSnapshots":
			return 200, `<R><snapshotSet>` + pick(`<item><snapshotId>snap-1</snapshotId></item>`, "") + `</snapshotSet></R>`
		case "DescribeImages":
			return 200, `<R/>`
		case "DescribeDBInstances":
			return 200, `<R><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>db1</DBInstanceIdentifier><Engine>mysql</Engine><StorageEncrypted>true</StorageEncrypted><PubliclyAccessible>` + pick("true", "false") + `</PubliclyAccessible><VpcSecurityGroups><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-1</VpcSecurityGroupId></VpcSecurityGroupMembership></VpcSecurityGroups></DBInstance></DBInstances></DescribeDBInstancesResult></R>`
		}
		switch h := q.URL.Host; {
		case strings.HasPrefix(h, "lambda") && strings.HasSuffix(q.URL.Path, "/urls"):
			return 200, `{"FunctionUrlConfigs":[{"FunctionUrl":"https://f.example/","AuthType":"` + pick("NONE", "AWS_IAM") + `"}]}`
		case strings.HasPrefix(h, "lambda"):
			return 200, `{"Functions":[{"FunctionName":"hook","Role":"arn:aws:iam::111122223333:role/fn","Environment":{"Variables":{"` + pick("DB_PASSWORD", "STAGE") + `":"hunter2hunter2"}}}]}`
		case strings.Contains(h, "s3-control"):
			return 404, "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>"
		case q.URL.Path == "/":
			return 200, `<R><Buckets><Bucket><Name>files</Name></Bucket><Bucket><Name>listed</Name></Bucket></Buckets></R>`
		case q.URL.Query().Has("location"):
			return 200, `<LocationConstraint>eu-west-1</LocationConstraint>`
		case q.URL.Query().Has("publicAccessBlock"):
			if weak {
				return 404, "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>"
			}
			return 200, `<P><IgnorePublicAcls>true</IgnorePublicAcls><RestrictPublicBuckets>true</RestrictPublicBuckets></P>`
		case q.URL.Query().Has("policyStatus"):
			if q.URL.Path == "/listed" {
				return 404, "<Error><Code>NoSuchBucketPolicy</Code></Error>"
			}
			return 200, `<P><IsPublic>true</IsPublic></P>`
		case q.URL.Query().Has("acl"):
			if q.URL.Path == "/files" {
				return 200, `<A/>`
			}
			return 200, `<A><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>WRITE</Permission></Grant></AccessControlList></A>`
		case q.URL.Query().Has("policy"):
			return 200, `{"Statement":[]}`
		}
		return 400, "unknown " + a
	}
}

func TestAWS(t *testing.T) {
	var seen []string
	r, got := review(awsMock(true, &seen))
	if err := r.AWS(context.Background(), AWSKeys{ID: "AKIA1", Secret: "s"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, got, map[string]string{"aws-escalation": scan.Fail, "aws-root-mfa": scan.Fail, "aws-password": scan.Lead, "aws-mfa": scan.Fail, "aws-old-keys": scan.Lead, "aws-bucket@s3://files": scan.Fail, "aws-bucket@s3://listed": scan.Fail, "aws-trail": scan.Fail,
		"aws-ports": scan.Fail, "aws-server-admin": scan.Fail, "aws-metadata": scan.Lead, "aws-public-copy": scan.Fail, "aws-database": scan.Fail, "aws-function-secrets": scan.Lead, "aws-function-open": scan.Lead, "aws-function-admin": scan.Fail, "cloud-unread": ""})
	if got["aws-server-admin"].Severity != "critical" || got["aws-bucket@s3://listed"].Severity != "critical" || len(r.Data.Paths) != 3 {
		t.Errorf("%+v", r.Data)
	}
	all, _ := json.Marshal(got)
	if strings.Contains(string(all), "hunter2") {
		t.Error("the value of a secret got out")
	}
	for _, s := range seen {
		if strings.HasPrefix(s, "PUT") || strings.HasPrefix(s, "DELETE") {
			t.Error(s)
		}
	}
	r, got = review(awsMock(false, &seen))
	if err := r.AWS(context.Background(), AWSKeys{ID: "AKIA1", Secret: "s"}, []string{"eu-west-1"}); err != nil {
		t.Fatal(err)
	}
	for k, x := range got {
		if x.Status == scan.Fail || x.Status == scan.Lead || x.Status == scan.Skipped {
			t.Errorf("false alarm %s: %+v", k, x)
		}
	}
	r, got = review(func(*http.Request, string) (int, string) { return 403, "InvalidClientTokenId" })
	if err := r.AWS(context.Background(), AWSKeys{}, nil); err == nil {
		t.Error("wrong keys were taken")
	}
}

func TestRightsAreLimited(t *testing.T) {
	user := func(rules, limit string) string {
		return `{"UserDetailList":[{"UserName":"u","Arn":"arn:aws:iam::111122223333:user/u","UserPolicyList":[{"PolicyName":"p","PolicyDocument":{"Statement":` + rules + `}}]` + limit + `}],"Policies":[{"Arn":"b","PolicyVersionList":[{"IsDefaultVersion":true,"Document":{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}}]}]}`
	}
	full := `[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]`
	for _, c := range []struct {
		doc string
		way bool
	}{
		{user(full, ""), true}, {user(full, `,"PermissionsBoundary":{"PermissionsBoundaryArn":"b"}`), false},
		{user(`[{"Effect":"Allow","Action":"iam:*","Resource":"*"},{"Effect":"Deny","Action":"iam:*","Resource":"*"}]`, ""), false},
		{user(`[{"Effect":"Allow","Action":"iam:AttachUserPolicy","Resource":"arn:aws:iam::111122223333:user/other"}]`, ""), false},
		{user(`[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]`, ""), true},
		{user(`[{"Effect":"Allow","Action":"iam:*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]`, ""), false},
	} {
		r, got := review(nil)
		if err := r.AWSFile([]byte(c.doc)); err != nil {
			t.Fatal(err)
		}
		if (got["aws-escalation"].Status == scan.Fail) != c.way {
			t.Errorf("%s: %+v", c.doc, got["aws-escalation"])
		}
	}
}

const kubeWeak = `{"items":[
{"kind":"Namespace","metadata":{"name":"shop"}},
{"kind":"Pod","metadata":{"name":"web-7d-x1","namespace":"shop","labels":{"app":"web","pod-template-hash":"7d"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-7d"}]},"spec":{"serviceAccountName":"deployer","containers":[{"name":"c","env":[{"name":"DB_PASSWORD","value":"hunter2hunter2"}]}]}},
{"kind":"Pod","metadata":{"name":"agent","namespace":"shop"},"spec":{"containers":[{"name":"c","securityContext":{"privileged":true}}],"volumes":[{"name":"d","hostPath":{"path":"/var/run/docker.sock"}}]}},
{"kind":"Service","metadata":{"name":"web","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
{"kind":"ServiceAccount","metadata":{"name":"deployer","namespace":"shop"}},
{"kind":"ClusterRole","metadata":{"name":"reader"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get","list"]}]},
{"kind":"ClusterRoleBinding","metadata":{"name":"b1"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"deployer","namespace":"shop"}]},
{"kind":"ClusterRoleBinding","metadata":{"name":"b2"},"roleRef":{"kind":"ClusterRole","name":"reader"},"subjects":[{"kind":"Group","name":"system:unauthenticated"}]},
{"kind":"Role","metadata":{"name":"x","namespace":"shop"}},{"kind":"RoleBinding","metadata":{"name":"x","namespace":"shop"},"roleRef":{"kind":"Role","name":"x"}},
{"kind":"Ingress","metadata":{"name":"i","namespace":"shop"},"spec":{"rules":[{"http":{"paths":[{"backend":{"service":{"name":"other"}}}]}}]}}]}`

const kubeStrong = `{"items":[
{"kind":"Namespace","metadata":{"name":"shop"}},
{"kind":"Pod","metadata":{"name":"web","namespace":"shop","labels":{"app":"web"}},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true},"containers":[{"name":"c"}]}},
{"kind":"Service","metadata":{"name":"web","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
{"kind":"ServiceAccount","metadata":{"name":"default","namespace":"shop"}},{"kind":"ClusterRole","metadata":{"name":"r"}},
{"kind":"ClusterRoleBinding","metadata":{"name":"system:discovery"},"roleRef":{"kind":"ClusterRole","name":"system:discovery"},"subjects":[{"kind":"Group","name":"system:authenticated"}]},
{"kind":"Role","metadata":{"name":"x","namespace":"shop"}},{"kind":"RoleBinding","metadata":{"name":"x","namespace":"shop"}},{"kind":"Ingress","metadata":{"name":"i","namespace":"shop"}},
{"kind":"NetworkPolicy","metadata":{"name":"n","namespace":"shop"}}]}`

func TestKubernetes(t *testing.T) {
	r, got := review(nil)
	if err := r.KubernetesFile([]byte(kubeWeak)); err != nil {
		t.Fatal(err)
	}
	expect(t, got, map[string]string{"kube-pod-admin@shop/web": scan.Fail, "kube-node@shop/agent": scan.Fail, "kube-everybody": scan.Fail, "kube-strong": scan.Lead, "kube-env": scan.Lead, "kube-root": scan.Lead, "kube-file": scan.Skipped})
	if got["kube-pod-admin"].Severity != "critical" || got["kube-everybody"].Severity != "critical" {
		t.Errorf("%+v", got["kube-pod-admin"])
	}
	all, _ := json.Marshal(got)
	if strings.Contains(string(all), "hunter2") {
		t.Error("the value of a secret got out")
	}
	r, got = review(nil)
	if err := r.KubernetesFile([]byte(kubeStrong)); err != nil {
		t.Fatal(err)
	}
	for k, x := range got {
		if x.Status != scan.Pass {
			t.Errorf("false alarm %s: %+v", k, x)
		}
	}

	// The same over the API.
	var l struct{ Items []map[string]any }
	_ = json.Unmarshal([]byte(kubeWeak), &l)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if q.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"gitVersion":"v1.31.0"}`))
			return
		}
		out := []any{}
		for _, k := range kubeLists {
			for _, i := range l.Items {
				if k.path == q.URL.Path && i["kind"] == k.kind {
					out = append(out, i)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": out})
	}))
	defer srv.Close()
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	conf := "current-context: a\ncontexts: [{name: a, context: {cluster: c, user: u}}]\nclusters: [{name: c, cluster: {server: '" + srv.URL + "', certificate-authority-data: " + ca + "}}]\nusers: [{name: u, user: {token: tok}}]\n"
	r, got = review(nil)
	if err := r.Kubernetes(context.Background(), []byte(conf)); err != nil {
		t.Fatal(err)
	}
	expect(t, got, map[string]string{"kube-open": scan.Pass, "kube-pod-admin@shop/web": scan.Fail, "kube-network": scan.Lead})
	if _, _, _, err := connect([]byte(strings.Replace(conf, "token: tok", "exec: {command: evil}", 1))); err == nil || !strings.Contains(err.Error(), "does not run") {
		t.Error(err)
	}
}

func azureMock(weak bool) cloud {
	return func(q *http.Request, body string) (int, string) {
		if q.URL.Host == "login.microsoftonline.com" {
			return 200, `{"access_token":"tok"}`
		}
		if q.Header.Get("Authorization") != "Bearer tok" || q.URL.Host != "management.azure.com" {
			return 401, "no"
		}
		pick := func(w, s string) string {
			if weak {
				return w
			}
			return s
		}
		p := q.URL.Path
		switch {
		case p == "/subscriptions":
			return 200, `{"value":[{"subscriptionId":"s1","displayName":"Main"}]}`
		case strings.HasSuffix(p, "/roleAssignments"):
			return 200, `{"value":[{"properties":{"roleDefinitionId":"/x/` + pick("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "acdd72a7-3385-48ef-bd42-f606fba81ae7") + `","principalId":"p1","principalType":"ServicePrincipal","scope":"/subscriptions/s1"}}]}`
		case strings.HasSuffix(p, "/storageAccounts"):
			return 200, `{"value":[{"id":"/subscriptions/s1/st","name":"files","properties":{"allowBlobPublicAccess":` + pick("true", "false") + `,"supportsHttpsTrafficOnly":true}}]}`
		case strings.HasSuffix(p, "/containers"):
			return 200, `{"value":[{"name":"pub","properties":{"publicAccess":"Container"}}]}`
		case strings.HasSuffix(p, "/networkSecurityGroups"):
			return 200, `{"value":[{"id":"/nsg1","name":"nsg1","properties":{"networkInterfaces":[{"id":"n"}],"securityRules":[{"name":"r","properties":{"direction":"Inbound","access":"Allow","protocol":"Tcp","sourceAddressPrefix":"` + pick("*", "10.0.0.0/8") + `","destinationPortRange":"3389"}}]}}]}`
		case strings.HasSuffix(p, "/networkInterfaces"):
			return 200, `{"value":[{"properties":{"virtualMachine":{"id":"/VM1"},"networkSecurityGroup":{"id":"/NSG1"},"ipConfigurations":[{"properties":{"publicIPAddress":{"id":"ip"}}}]}}]}`
		case strings.HasSuffix(p, "/virtualMachines"):
			return 200, `{"value":[{"id":"/vm1","name":"vm1","identity":{"principalId":"p1"}}]}`
		case strings.HasSuffix(p, "/firewallRules"):
			return 200, `{"value":[{"name":"all","properties":{"startIpAddress":"0.0.0.0","endIpAddress":"` + pick("255.255.255.255", "0.0.0.1") + `"}}]}`
		case strings.HasSuffix(p, "Sql/servers"):
			return 200, `{"value":[{"id":"/sql1","name":"sql1","properties":{}}]}`
		case strings.HasSuffix(p, "/sites"):
			return 200, `{"value":[{"id":"/app","name":"app","identity":{"userAssignedIdentities":{"x":{"principalId":"p1"}}},"properties":{"httpsOnly":` + pick("false", "true") + `}}]}`
		}
		return 200, `{"value":[]}`
	}
}

func TestAzure(t *testing.T) {
	keys := AzureKeys{Tenant: "t", Client: "c", Secret: "s"}
	r, got := review(azureMock(true))
	if err := r.Azure(context.Background(), keys, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, got, map[string]string{"az-storage": scan.Fail, "az-ports": scan.Fail, "az-server-admin": scan.Fail, "az-app-admin": scan.Fail, "az-sql": scan.Fail, "az-app-owner": scan.Lead, "az-app-http": scan.Fail, "cloud-unread": ""})
	if got["az-server-admin"].Severity != "critical" {
		t.Error(got["az-server-admin"])
	}
	r, got = review(azureMock(false))
	if err := r.Azure(context.Background(), keys, nil); err != nil {
		t.Fatal(err)
	}
	for k, x := range got {
		if x.Status != scan.Pass {
			t.Errorf("false alarm %s: %+v", k, x)
		}
	}
}

func googleMock(weak bool) cloud {
	return func(q *http.Request, body string) (int, string) {
		pick := func(w, s string) string {
			if weak {
				return w
			}
			return s
		}
		u := q.URL.Host + q.URL.Path
		if u == "oauth2.googleapis.com/token" {
			return 200, `{"access_token":"tok"}`
		}
		if q.Header.Get("Authorization") != "Bearer tok" {
			return 401, "no"
		}
		switch {
		case strings.HasSuffix(u, ":getIamPolicy"):
			return 200, `{"bindings":[{"role":"` + pick("roles/editor", "roles/viewer") + `","members":["serviceAccount:sa@p.iam.gserviceaccount.com"]},{"role":"` + pick("roles/iam.serviceAccountTokenCreator", "roles/viewer") + `","members":["user:dev@x.test"]}]}`
		case strings.HasSuffix(u, "/b"):
			return 200, `{"items":[{"name":"files"}]}`
		case strings.HasSuffix(u, "/iam"):
			return 200, `{"bindings":[{"role":"roles/storage.objectViewer","members":["` + pick("allUsers", "user:a@x.test") + `"]}]}`
		case strings.HasSuffix(u, "/firewalls"):
			return 200, `{"items":[{"name":"ssh","direction":"INGRESS","network":"x/default","sourceRanges":["` + pick("0.0.0.0/0", "10.0.0.0/8") + `"],"targetTags":["web"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]}`
		case strings.HasSuffix(u, "/aggregated/instances"):
			return 200, `{"items":{"zones/a":{"instances":[{"name":"vm","tags":{"items":["web"]},"networkInterfaces":[{"network":"y/default","accessConfigs":[{"natIP":"198.51.100.9"}]}],"serviceAccounts":[{"email":"sa@p.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}]}]}}}`
		case strings.HasSuffix(u, "/instances"):
			return 200, `{"items":[{"name":"db","settings":{"ipConfiguration":{"authorizedNetworks":[{"value":"` + pick("0.0.0.0/0", "10.1.1.1/32") + `"}]}}}]}`
		case strings.HasSuffix(u, "/serviceAccounts"):
			return 200, `{"accounts":[{"email":"sa@p.iam.gserviceaccount.com"}]}`
		case strings.HasSuffix(u, "/keys"):
			return 200, `{"keys":[` + pick(`{"name":"k","validAfterTime":"2020-01-01T00:00:00Z"}`, "") + `]}`
		}
		return 404, "?"
	}
}

func TestGoogle(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	file, _ := json.Marshal(map[string]string{"client_email": "audit@p.iam", "project_id": "p", "token_uri": "https://evil.example/", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	r, got := review(googleMock(true))
	if err := r.Google(context.Background(), file, "", ""); err != nil {
		t.Fatal(err)
	}
	expect(t, got, map[string]string{"gcp-bucket": scan.Fail, "gcp-ports": scan.Fail, "gcp-server-admin": scan.Fail, "gcp-escalation": scan.Fail, "gcp-sql": scan.Fail, "gcp-old-keys": scan.Lead, "cloud-unread": ""})
	if got["gcp-server-admin"].Severity != "critical" {
		t.Error(got["gcp-server-admin"])
	}
	r, got = review(googleMock(false))
	if err := r.Google(context.Background(), nil, "tok", "p"); err != nil {
		t.Fatal(err)
	}
	for k, x := range got {
		if x.Status != scan.Pass {
			t.Errorf("false alarm %s: %+v", k, x)
		}
	}
}
