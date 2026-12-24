package cloudreview

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

type kubeMeta struct {
	Name, Namespace string
	Labels          map[string]string
	OwnerReferences []struct{ Kind, Name string }
}

type kubeSec struct {
	Privileged, AllowPrivilegeEscalation, RunAsNonRoot *bool
	RunAsUser                                          *int64
	Capabilities                                       *struct{ Add []string }
}

type kubeBox struct {
	Name            string
	SecurityContext *kubeSec
	Env             []struct{ Name, Value string }
	VolumeMounts    []struct{ Name string }
}

type kubeSubject struct{ Kind, Name, Namespace string }

type kubeRule struct {
	Verbs, Resources, APIGroups, ResourceNames []string
}

type kubeObj struct {
	Kind     string
	Metadata kubeMeta
	Spec     struct {
		// pods
		ServiceAccountName, ServiceAccount string
		AutomountServiceAccountToken       *bool
		HostNetwork, HostPID, HostIPC      bool
		SecurityContext                    *kubeSec
		Containers, InitContainers         []kubeBox
		Volumes                            []struct {
			Name     string
			HostPath *struct{ Path string }
		}
		// services
		Type     string
		Selector json.RawMessage
		Ports    []struct{ Port, NodePort int }
		// ingresses
		DefaultBackend *kubeBackend
		Rules          []struct {
			HTTP *struct {
				Paths []struct{ Backend kubeBackend }
			}
		}
	}
	Automount *bool `json:"automountServiceAccountToken"`
	Subjects  []kubeSubject
	RoleRef   struct{ Kind, Name string }
	Rules     []kubeRule
}

type kubeBackend struct{ Service *struct{ Name string } }

type kubeConfig struct {
	Current  string `yaml:"current-context"`
	Contexts []struct {
		Name    string
		Context struct{ Cluster, User string }
	}
	Clusters []struct {
		Name    string
		Cluster struct {
			Server     string
			CA         string `yaml:"certificate-authority-data"`
			CAFile     string `yaml:"certificate-authority"`
			Insecure   bool   `yaml:"insecure-skip-tls-verify"`
			ServerName string `yaml:"tls-server-name"`
		}
	}
	Users []struct {
		Name string
		User struct {
			Token     string
			TokenFile string `yaml:"tokenFile"`
			Cert      string `yaml:"client-certificate-data"`
			Key       string `yaml:"client-key-data"`
			CertFile  string `yaml:"client-certificate"`
			Exec      any
		}
	}
}

// connect reads a kubeconfig. It never runs the programs one may name.
func connect(b []byte) (server, token string, conf *tls.Config, err error) {
	var k kubeConfig
	if err = yaml.Unmarshal(b, &k); err != nil {
		return "", "", nil, fmt.Errorf("this is not a kubeconfig: %w", err)
	}
	if k.Current == "" && len(k.Contexts) > 0 {
		k.Current = k.Contexts[0].Name
	}
	cluster, user := "", ""
	for _, c := range k.Contexts {
		if c.Name == k.Current {
			cluster, user = c.Context.Cluster, c.Context.User
		}
	}
	conf = &tls.Config{MinVersion: tls.VersionTLS12}
	const flat = "the kubeconfig points to files on another computer. Write a complete one with: kubectl config view --raw --flatten --minify"
	for _, c := range k.Clusters {
		if c.Name != cluster {
			continue
		}
		server = strings.TrimRight(c.Cluster.Server, "/")
		conf.InsecureSkipVerify, conf.ServerName = c.Cluster.Insecure, c.Cluster.ServerName
		if c.Cluster.CA != "" {
			ca, _ := base64.StdEncoding.DecodeString(c.Cluster.CA)
			conf.RootCAs = x509.NewCertPool()
			if !conf.RootCAs.AppendCertsFromPEM(ca) {
				return "", "", nil, errors.New("the certificate of the cluster in the kubeconfig cannot be read")
			}
		} else if c.Cluster.CAFile != "" {
			return "", "", nil, errors.New(flat)
		}
	}
	if server == "" {
		return "", "", nil, errors.New("the kubeconfig names no cluster")
	}
	for _, u := range k.Users {
		if u.Name != user {
			continue
		}
		token = u.User.Token
		if u.User.Cert != "" {
			c, _ := base64.StdEncoding.DecodeString(u.User.Cert)
			key, _ := base64.StdEncoding.DecodeString(u.User.Key)
			p, err := tls.X509KeyPair(c, key)
			if err != nil {
				return "", "", nil, fmt.Errorf("the client certificate in the kubeconfig cannot be used: %w", err)
			}
			conf.Certificates = []tls.Certificate{p}
		}
		if token == "" && u.User.Cert == "" {
			if u.User.Exec != nil {
				return "", "", nil, errors.New("this kubeconfig starts a program to sign in, and ARCANE does not run it. Create a token for a read-only service account with: kubectl create token NAME, and put it in as token")
			}
			if u.User.CertFile != "" || u.User.TokenFile != "" {
				return "", "", nil, errors.New(flat)
			}
		}
	}
	if token == "" && len(conf.Certificates) == 0 {
		return "", "", nil, errors.New("the kubeconfig holds no token and no client certificate")
	}
	return server, token, conf, nil
}

var kubeLists = []struct{ kind, path string }{
	{"Namespace", "/api/v1/namespaces"}, {"Pod", "/api/v1/pods"}, {"Service", "/api/v1/services"}, {"ServiceAccount", "/api/v1/serviceaccounts"},
	{"ClusterRole", "/apis/rbac.authorization.k8s.io/v1/clusterroles"}, {"ClusterRoleBinding", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
	{"Role", "/apis/rbac.authorization.k8s.io/v1/roles"}, {"RoleBinding", "/apis/rbac.authorization.k8s.io/v1/rolebindings"},
	{"NetworkPolicy", "/apis/networking.k8s.io/v1/networkpolicies"}, {"Ingress", "/apis/networking.k8s.io/v1/ingresses"},
}

// Kubernetes reviews a cluster with a kubeconfig.
func (r *Review) Kubernetes(ctx context.Context, config []byte) error {
	server, token, conf, err := connect(config)
	if err != nil {
		return err
	}
	r.HTTP = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: conf, Proxy: http.ProxyFromEnvironment}}
	r.init(len(kubeLists) + 2)
	r.Data.Account = server
	r.step("Signing in")
	var v struct{ GitVersion string }
	if err := r.getJSON(ctx, "kubernetes", "GET", server+"/version", token, &v); err != nil {
		return fmt.Errorf("the cluster does not answer: %w", err)
	}
	r.Data.Account += ", Kubernetes " + v.GitVersion

	// The same question without signing in.
	open := conf.Clone()
	open.Certificates = nil
	anon := &Review{HTTP: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: open, Proxy: http.ProxyFromEnvironment}}}
	var l struct{ Items []kubeObj }
	if err := anon.getJSON(ctx, "kubernetes", "GET", server+"/api/v1/pods?limit=1", "", &l); err == nil {
		r.add(scan.Fail, "critical", "kube-open", "Open to the internet", server, "The cluster answers without a sign-in", "The list of pods can be read by everybody who reaches this address.", "Switch off anonymous access, and remove the rights of system:anonymous and system:unauthenticated.")
	} else {
		r.pass("kube-open", "Sign-in", server, "The cluster asks for a sign-in")
	}
	var all []kubeObj
	unread := map[string]bool{}
	for _, k := range kubeLists {
		r.step(k.kind + " list")
		next := ""
		for {
			var l struct {
				Metadata struct{ Continue string }
				Items    []kubeObj
			}
			u := server + k.path + "?limit=500"
			if next != "" {
				u += "&continue=" + url.QueryEscape(next)
			}
			if err := r.getJSON(ctx, "kubernetes", "GET", u, token, &l); err != nil {
				if err := r.miss(ctx, "the list of "+k.kind+" objects", err); err != nil {
					return err
				}
				unread[k.kind] = true
				break
			}
			for _, o := range l.Items {
				o.Kind = k.kind
				all = append(all, o)
			}
			if next = l.Metadata.Continue; next == "" {
				break
			}
		}
	}
	r.step("Checking")
	r.cluster(all, unread)
	return nil
}

// KubernetesFile reviews the output of "kubectl get ... -o json".
func (r *Review) KubernetesFile(b []byte) error {
	var l struct{ Items []kubeObj }
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("this is not the output of kubectl get -o json: %w", err)
	}
	if len(l.Items) == 0 {
		return errors.New("the file holds no objects")
	}
	r.init(1)
	r.step("Checking")
	r.Data.Account = "From a file"
	seen, unread := map[string]bool{}, map[string]bool{}
	for _, o := range l.Items {
		seen[o.Kind] = true
	}
	missing := []string{}
	for _, k := range kubeLists {
		if !seen[k.kind] {
			unread[k.kind] = true
			missing = append(missing, k.kind)
		}
	}
	if len(missing) > 0 {
		r.add(scan.Skipped, "info", "kube-file", "Coverage", "Kubernetes", "The file does not hold everything", "Not in it: "+strings.Join(missing, ", ")+". Checks that need them were left out.", "")
	}
	r.cluster(l.Items, unread)
	return nil
}

func covers(l []string, s string) bool {
	for _, x := range l {
		if x == "*" || x == s {
			return true
		}
	}
	return false
}

// power says how far the rules reach. admin means: all of the cluster.
func power(rules []kubeRule, whole bool) (what []string, admin bool) {
	add := map[string]bool{}
	for _, u := range rules {
		if len(u.ResourceNames) > 0 {
			continue
		}
		core := covers(u.APIGroups, "")
		rbac := covers(u.APIGroups, "rbac.authorization.k8s.io")
		has := func(res string, verbs ...string) bool {
			if !covers(u.Resources, res) {
				return false
			}
			for _, v := range verbs {
				if covers(u.Verbs, v) {
					return true
				}
			}
			return false
		}
		if covers(u.APIGroups, "*") && covers(u.Resources, "*") && covers(u.Verbs, "*") {
			add["do everything"] = true
			admin = admin || whole
			continue
		}
		if core && has("secrets", "get", "list", "watch") {
			add["read all secrets"] = true
			admin = admin || whole
		}
		if core && has("pods", "create") {
			add["start pods, also ones that own the node"] = true
			admin = admin || whole
		}
		if g := covers(u.APIGroups, "apps"); g && (has("deployments", "create", "patch", "update") || has("daemonsets", "create", "patch", "update")) {
			add["start pods through deployments"] = true
			admin = admin || whole
		}
		if core && has("pods/exec", "create", "get") {
			add["run commands in pods"] = true
			admin = admin || whole
		}
		if core && has("serviceaccounts/token", "create") {
			add["make tokens for service accounts"] = true
			admin = admin || whole
		}
		if core && (has("users", "impersonate") || has("groups", "impersonate") || has("serviceaccounts", "impersonate")) {
			add["act as other users"] = true
			admin = admin || whole
		}
		if rbac && (has("clusterroles", "escalate", "bind") || has("clusterrolebindings", "create", "update", "patch") && has("clusterroles", "bind")) {
			add["raise its own rights"] = true
			admin = admin || whole
		}
		if core && has("nodes/proxy", "get", "create") {
			add["run commands through the nodes"] = true
			admin = admin || whole
		}
	}
	for k := range add {
		what = append(what, k)
	}
	sort.Strings(what)
	return what, admin
}

// built in: bindings every cluster has.
func builtin(o kubeObj) bool {
	return strings.HasPrefix(o.Metadata.Name, "system:") || strings.HasPrefix(o.Metadata.Name, "kubeadm:") || o.Metadata.Labels["kubernetes.io/bootstrapping"] != ""
}

var systemNS = map[string]bool{"kube-system": true, "kube-public": true, "kube-node-lease": true, "gke-system": true, "calico-system": true, "tigera-operator": true}

func (r *Review) cluster(all []kubeObj, unread map[string]bool) {
	kinds := map[string][]kubeObj{}
	roles := map[string][]kubeRule{}
	auto := map[string]bool{} // service accounts that hand out no token
	for _, o := range all {
		kinds[o.Kind] = append(kinds[o.Kind], o)
		switch o.Kind {
		case "ClusterRole":
			roles["/"+o.Metadata.Name] = o.Rules
		case "Role":
			roles[o.Metadata.Namespace+"/"+o.Metadata.Name] = o.Rules
		}
	}
	r.Data.Counts["namespaces"], r.Data.Counts["pods"], r.Data.Counts["services"] = len(kinds["Namespace"]), len(kinds["Pod"]), len(kinds["Service"])
	r.Data.Counts["roles"] = len(kinds["ClusterRole"]) + len(kinds["Role"])

	// Who may do what.
	admins := map[string]string{} // namespace/account -> through what
	badGroup := 0
	for _, b := range append(append([]kubeObj{}, kinds["ClusterRoleBinding"]...), kinds["RoleBinding"]...) {
		whole := b.Kind == "ClusterRoleBinding"
		key := "/" + b.RoleRef.Name
		if b.RoleRef.Kind == "Role" {
			key = b.Metadata.Namespace + key
		}
		rules := roles[key]
		if b.RoleRef.Name == "cluster-admin" {
			rules = []kubeRule{{Verbs: []string{"*"}, Resources: []string{"*"}, APIGroups: []string{"*"}}}
		}
		what, admin := power(rules, whole)
		where := "in the whole cluster"
		if !whole {
			where = "in namespace " + b.Metadata.Namespace
		}
		for _, s := range b.Subjects {
			if s.Name == "system:anonymous" || s.Name == "system:unauthenticated" || s.Name == "system:authenticated" {
				if builtin(b) || b.RoleRef.Name == "system:public-info-viewer" || b.RoleRef.Name == "system:discovery" || b.RoleRef.Name == "system:basic-user" {
					continue
				}
				badGroup++
				who, sev := "Everybody, without a sign-in,", "high"
				if s.Name == "system:authenticated" {
					who, sev = "Everybody who can sign in", "medium"
				}
				if admin {
					sev = "critical"
				}
				can := "use role " + b.RoleRef.Name
				if len(what) > 0 {
					can = strings.Join(what, ", ")
				}
				r.add(scan.Fail, sev, "kube-everybody", "Users and rights", b.Kind+" "+b.Metadata.Name, who+" may "+can, "The binding gives role "+b.RoleRef.Name+" to "+s.Name+", "+where+".", "Delete the binding, or name the accounts that need it.")
				continue
			}
			if s.Kind != "ServiceAccount" || len(what) == 0 {
				continue
			}
			ns := s.Namespace
			if ns == "" {
				ns = b.Metadata.Namespace
			}
			sa := ns + "/" + s.Name
			if admin {
				admins[sa] = "Service account " + sa + " has role " + b.RoleRef.Name + " " + where + " and may " + strings.Join(what, ", ") + "."
			}
			if systemNS[ns] {
				continue
			}
			sev := "low"
			if admin {
				sev = "medium"
			}
			r.add(scan.Lead, sev, "kube-strong", "Users and rights", "ServiceAccount "+sa+" through "+b.Metadata.Name, "Service account "+sa+" may "+strings.Join(what, ", "), "Role "+b.RoleRef.Name+", "+where+".", "Give it only the operations and objects it needs.")
		}
	}
	if !unread["ClusterRoleBinding"] && badGroup == 0 {
		r.pass("kube-everybody", "Users and rights", "Role bindings", "No rights for everybody")
	}
	for _, a := range kinds["ServiceAccount"] {
		if x := a.Automount; x != nil && !*x {
			auto[a.Metadata.Namespace+"/"+a.Metadata.Name] = true
		}
	}

	// What can be reached from outside.
	outside := func(p kubeObj) string {
		for _, s := range kinds["Service"] {
			if s.Metadata.Namespace != p.Metadata.Namespace {
				continue
			}
			var sel map[string]string
			if json.Unmarshal(s.Spec.Selector, &sel) != nil || len(sel) == 0 {
				continue
			}
			fits := true
			for k, v := range sel {
				fits = fits && p.Metadata.Labels[k] == v
			}
			if !fits {
				continue
			}
			if s.Spec.Type == "LoadBalancer" || s.Spec.Type == "NodePort" {
				return "service " + s.Metadata.Name + " (" + s.Spec.Type + ")"
			}
			for _, i := range kinds["Ingress"] {
				if i.Metadata.Namespace != p.Metadata.Namespace {
					continue
				}
				is := func(b *kubeBackend) bool { return b != nil && b.Service != nil && b.Service.Name == s.Metadata.Name }
				hit := is(i.Spec.DefaultBackend)
				for _, u := range i.Spec.Rules {
					if u.HTTP != nil {
						for _, x := range u.HTTP.Paths {
							hit = hit || is(&x.Backend)
						}
					}
				}
				if hit {
					return "ingress " + i.Metadata.Name
				}
			}
		}
		return ""
	}

	seen := map[string]bool{}
	var root, secrets []string
	bad := 0
	for _, p := range kinds["Pod"] {
		ns := p.Metadata.Namespace
		if systemNS[ns] {
			continue
		}
		// Copies of one deployment are one result.
		name := p.Metadata.Name
		if len(p.Metadata.OwnerReferences) > 0 {
			o := p.Metadata.OwnerReferences[0]
			name = o.Name
			if h := p.Metadata.Labels["pod-template-hash"]; h != "" {
				name = strings.TrimSuffix(name, "-"+h)
			}
		}
		id := ns + "/" + name
		if seen[id] {
			continue
		}
		seen[id] = true
		own := []string{} // ways to the node
		weak := []string{}
		if p.Spec.HostPID {
			weak = append(weak, "sees the processes of the node")
		}
		if p.Spec.HostNetwork {
			weak = append(weak, "uses the network of the node")
		}
		for _, v := range p.Spec.Volumes {
			if v.HostPath == nil {
				continue
			}
			h := "/" + strings.Trim(v.HostPath.Path, "/")
			switch {
			case h == "/" || h == "/etc" || h == "/root" || h == "/proc" || h == "/var" || h == "/var/run" || h == "/run" || strings.HasPrefix(h, "/var/lib/kubelet") || strings.HasPrefix(h, "/etc/kubernetes") || strings.HasSuffix(h, "docker.sock") || strings.HasSuffix(h, "containerd.sock") || strings.HasSuffix(h, "crio.sock"):
				own = append(own, "gets "+h+" of the node")
			default:
				weak = append(weak, "gets "+h+" of the node")
			}
		}
		isRoot := false
		for _, c := range append(append([]kubeBox{}, p.Spec.InitContainers...), p.Spec.Containers...) {
			s := c.SecurityContext
			if s != nil && s.Privileged != nil && *s.Privileged {
				own = append(own, "container "+c.Name+" is privileged")
			}
			if s != nil && s.Capabilities != nil {
				for _, x := range s.Capabilities.Add {
					switch strings.TrimPrefix(strings.ToUpper(x), "CAP_") {
					case "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "ALL":
						own = append(own, "container "+c.Name+" has capability "+x)
					}
				}
			}
			non := func(s *kubeSec) bool {
				return s != nil && (s.RunAsNonRoot != nil && *s.RunAsNonRoot || s.RunAsUser != nil && *s.RunAsUser > 0)
			}
			isRoot = isRoot || !non(s) && !non(p.Spec.SecurityContext)
			for _, e := range c.Env {
				if e.Value != "" && len(e.Value) > 5 && secretName.MatchString(e.Name) && !strings.HasPrefix(e.Value, "/") && !strings.HasPrefix(e.Value, "http") {
					secrets = append(secrets, id+": "+e.Name)
				}
			}
		}
		if isRoot {
			root = append(root, id)
		}
		fix := "Remove the setting. If the program really needs it, keep it in a namespace of its own that nobody else can use."
		if len(own) > 0 {
			bad++
			r.add(scan.Fail, "high", "kube-node", "Pods", id, name+" can take over its node", "It "+strings.Join(append(own, weak...), "; ")+".", fix)
		} else if len(weak) > 0 {
			r.add(scan.Lead, "medium", "kube-host", "Pods", id, name+" is not kept apart from its node", "It "+strings.Join(weak, "; ")+".", fix)
		}
		door := outside(p)
		sa := p.Spec.ServiceAccountName
		if sa == "" {
			sa = "default"
		}
		way := admins[ns+"/"+sa]
		token := (p.Spec.AutomountServiceAccountToken == nil && !auto[ns+"/"+sa]) || (p.Spec.AutomountServiceAccountToken != nil && *p.Spec.AutomountServiceAccountToken)
		steps := []string{"Pod " + id + " can be reached from outside through " + door + ".", "Who takes over the program in it finds the token of its service account there."}
		if door == "" {
			steps[0] = "Somebody takes over the program in pod " + id + "."
			steps[1] = "The token of its service account lies in the pod."
		}
		if way != "" && token {
			sev := "high"
			if door != "" {
				sev = "critical"
			}
			r.path(sev, "kube-pod-admin", id, "From pod "+name+" to administrator of the cluster", "Give the service account only the rights it needs, and switch off its token where the program does not use it.", append(steps, way)...)
		} else if door != "" && len(own) > 0 {
			r.path("critical", "kube-pod-node", id, "From outside over pod "+name+" to its node", fix, steps[0], "Who takes over the program in it gets out of the container: it "+strings.Join(own, "; ")+".", "On the node lie the tokens of all pods that run there.")
		}
	}
	if !unread["Pod"] && bad == 0 {
		r.pass("kube-node", "Pods", "Pods", "No pod can take over its node by its settings")
	}
	if len(root) > 0 {
		r.add(scan.Lead, "low", "kube-root", "Pods", "Pods", scan.Plural(len(root), "program")+" may run as root", some(root, 40), "Set runAsNonRoot.")
	}
	if len(secrets) > 0 {
		r.add(scan.Lead, "medium", "kube-env", "Secrets", "Pods", "Secrets stand openly in the settings of pods", some(secrets, 40)+". Everybody who may list pods can read them. ARCANE did not keep the values.", "Keep them in Secret objects or in a vault.")
	}
	if !unread["NetworkPolicy"] && !unread["Pod"] {
		with, without := map[string]bool{}, map[string]bool{}
		for _, n := range kinds["NetworkPolicy"] {
			with[n.Metadata.Namespace] = true
		}
		l := []string{}
		for _, p := range kinds["Pod"] {
			if ns := p.Metadata.Namespace; !with[ns] && !without[ns] && !systemNS[ns] {
				without[ns] = true
				l = append(l, ns)
			}
		}
		if len(l) > 0 {
			sort.Strings(l)
			r.add(scan.Lead, "low", "kube-network", "Network", "Namespaces", scan.Plural(len(l), "namespace")+" without network rules", some(l, 40)+". Every pod can reach every other one.", "Add a network policy that forbids everything, and then allow what is needed.")
		}
	}
}
