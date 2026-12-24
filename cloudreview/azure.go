package cloudreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// AzureKeys sign in an app, or hold a ready token.
type AzureKeys struct{ Tenant, Client, Secret, Token string }

const arm = "https://management.azure.com"

type azItem struct {
	ID, Name   string
	Identity   *azIdentity
	Properties json.RawMessage
}

type azIdentity struct {
	PrincipalID string `json:"principalId"`
	User        map[string]struct {
		PrincipalID string `json:"principalId"`
	} `json:"userAssignedIdentities"`
}

func (i *azIdentity) all() (l []string) {
	if i == nil {
		return nil
	}
	if i.PrincipalID != "" {
		l = append(l, i.PrincipalID)
	}
	for _, u := range i.User {
		l = append(l, u.PrincipalID)
	}
	return l
}

func (r *Review) azList(ctx context.Context, token, path, version string) (out []azItem, err error) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	next := arm + path + sep + "api-version=" + version
	for i := 0; next != "" && i < 100; i++ {
		// The token goes to Azure only, wherever the next page is said to be.
		if !strings.HasPrefix(next, arm+"/") {
			return out, errors.New("the next page is on another host")
		}
		var l struct {
			Value    []azItem
			NextLink string
		}
		if err := r.getJSON(ctx, "azure", "GET", next, token, &l); err != nil {
			return out, err
		}
		out = append(out, l.Value...)
		next = l.NextLink
	}
	return out, nil
}

func ports(s string) (from, to int) {
	if s == "*" {
		return 0, 65535
	}
	a, b, two := strings.Cut(s, "-")
	from, _ = strconv.Atoi(a)
	if to = from; two {
		to, _ = strconv.Atoi(b)
	}
	return from, to
}

// Azure reviews the subscriptions the credentials can see, or the given ones.
func (r *Review) Azure(ctx context.Context, k AzureKeys, only []string) error {
	r.init(7)
	r.step("Signing in")
	if k.Token == "" {
		f := url.Values{"grant_type": {"client_credentials"}, "client_id": {k.Client}, "client_secret": {k.Secret}, "scope": {arm + "/.default"}}
		q, err := http.NewRequestWithContext(ctx, "POST", "https://login.microsoftonline.com/"+url.PathEscape(k.Tenant)+"/oauth2/v2.0/token", strings.NewReader(f.Encode()))
		if err != nil {
			return err
		}
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		b, err := r.do("login", "", q)
		if err != nil {
			return fmt.Errorf("Azure does not accept the sign-in: %w", err)
		}
		var t struct {
			Token string `json:"access_token"`
		}
		if json.Unmarshal(b, &t) != nil || t.Token == "" {
			return errors.New("Azure gave no token")
		}
		k.Token = t.Token
	}
	var subs struct {
		Value []struct{ SubscriptionID, DisplayName string }
	}
	if err := r.getJSON(ctx, "azure", "GET", arm+"/subscriptions?api-version=2022-12-01", k.Token, &subs); err != nil {
		return fmt.Errorf("Azure does not accept the sign-in: %w", err)
	}
	names := []string{}
	type sub struct{ id, name string }
	var l []sub
	for _, s := range subs.Value {
		if len(only) == 0 || has(only, s.SubscriptionID) {
			l = append(l, sub{s.SubscriptionID, s.DisplayName})
			names = append(names, s.DisplayName)
		}
	}
	if len(l) == 0 {
		return errors.New("the account sees none of these subscriptions. Give it the role Reader on them")
	}
	r.Data.Account = some(names, 5)
	r.total = 1 + 6*len(l)
	for _, s := range l {
		if err := r.subscription(ctx, k.Token, s.id, s.name); err != nil {
			return err
		}
	}
	return nil
}

func has(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

var azStrong = map[string]string{"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner", "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator"}

func (r *Review) subscription(ctx context.Context, token, id, name string) error {
	sub := "/subscriptions/" + id
	list := func(what, path, version string) ([]azItem, bool, error) {
		l, err := r.azList(ctx, token, path, version)
		if err != nil {
			return nil, false, r.miss(ctx, what+" in "+name, err)
		}
		return l, true, nil
	}

	r.step(name + ": rights")
	strong := map[string]string{} // principal -> role over the subscription
	as, ok, err := list("role assignments", sub+"/providers/Microsoft.Authorization/roleAssignments", "2022-04-01")
	if err != nil {
		return err
	}
	owners := []string{}
	for _, a := range as {
		var p struct{ RoleDefinitionID, PrincipalID, PrincipalType, Scope string }
		_ = json.Unmarshal(a.Properties, &p)
		role := azStrong[last(p.RoleDefinitionID, "/")]
		wide := !strings.Contains(strings.ToLower(p.Scope), "/resourcegroups/")
		if role == "" || !wide {
			continue
		}
		if strong[p.PrincipalID] != "Owner" {
			strong[p.PrincipalID] = role
		}
		if role != "Contributor" {
			owners = append(owners, p.PrincipalType+" "+p.PrincipalID+" ("+role+")")
		}
		if p.PrincipalType == "ServicePrincipal" && role != "Contributor" {
			r.add(scan.Lead, "medium", "az-app-owner", "Users and rights", name+" "+p.PrincipalID, "An app is "+role+" of subscription "+name, "Its secret alone is enough to own the subscription.", "Give the app only the roles it needs, on the resource groups it needs.", a.Properties)
		}
	}
	if ok {
		r.Data.Counts["role assignments"] += len(as)
		st, sev := scan.Pass, "info"
		if len(owners) > 3 {
			st, sev = scan.Lead, "low"
		}
		r.add(st, sev, "az-owners", "Users and rights", name, scan.Plural(len(owners), "owner")+" of subscription "+name, some(owners, 30), "Keep the number of owners at three or less, and use groups.")
	}

	r.step(name + ": storage")
	stores, ok, err := list("storage accounts", sub+"/providers/Microsoft.Storage/storageAccounts", "2023-01-01")
	if err != nil {
		return err
	}
	r.Data.Counts["storage accounts"] += len(stores)
	bad := 0
	for _, s := range stores {
		var p struct {
			AllowBlobPublicAccess  *bool
			SupportsHTTPSOnly      *bool `json:"supportsHttpsTrafficOnly"`
			MinimumTLSVersion      string
			AllowSharedKeyAccess   *bool
			PublicNetworkAccess    string
			NetworkAcls            struct{ DefaultAction string }
			AllowCrossTenantCopies *bool `json:"allowCrossTenantReplication"`
		}
		_ = json.Unmarshal(s.Properties, &p)
		if p.SupportsHTTPSOnly != nil && !*p.SupportsHTTPSOnly {
			r.add(scan.Fail, "medium", "az-storage-http", "Encryption", s.ID, "Storage "+s.Name+" takes unencrypted connections", "", "Switch on secure transfer.")
		}
		if p.AllowBlobPublicAccess == nil || !*p.AllowBlobPublicAccess || p.PublicNetworkAccess == "Disabled" || p.NetworkAcls.DefaultAction == "Deny" {
			continue
		}
		boxes, err := r.azList(ctx, token, s.ID+"/blobServices/default/containers", "2023-01-01")
		if err != nil {
			if err := r.miss(ctx, "containers of storage "+s.Name, err); err != nil {
				return err
			}
			continue
		}
		open := []string{}
		listable := false
		for _, b := range boxes {
			var q struct{ PublicAccess string }
			_ = json.Unmarshal(b.Properties, &q)
			if q.PublicAccess == "Container" || q.PublicAccess == "Blob" {
				open = append(open, b.Name+" ("+q.PublicAccess+")")
				listable = listable || q.PublicAccess == "Container"
			}
		}
		if len(open) == 0 {
			r.add(scan.Lead, "low", "az-storage-allow", "Open to the internet", s.ID, "Storage "+s.Name+" allows public containers", "None is public at the moment.", "Switch off public access for the storage account.")
			continue
		}
		bad++
		sev, more := "medium", " Files can be read by everybody who knows their names."
		if listable {
			sev, more = "high", " Everybody can list and read the files."
		}
		r.add(scan.Fail, sev, "az-storage", "Open to the internet", s.ID, "Storage "+s.Name+" has public containers", some(open, 20)+"."+more+" ARCANE did not look at the files.", "Switch off public access for the storage account.")
	}
	if ok && bad == 0 {
		r.pass("az-storage", "Open to the internet", name, fmt.Sprintf("None of the %d storage accounts has public containers", len(stores)))
	}

	r.step(name + ": firewalls and servers")
	if err := r.azServers(ctx, list, sub, name, strong); err != nil {
		return err
	}

	r.step(name + ": databases")
	dbs, _, err := list("SQL servers", sub+"/providers/Microsoft.Sql/servers", "2021-11-01")
	if err != nil {
		return err
	}
	r.Data.Counts["SQL servers"] += len(dbs)
	for _, d := range dbs {
		var p struct{ PublicNetworkAccess string }
		_ = json.Unmarshal(d.Properties, &p)
		if p.PublicNetworkAccess == "Disabled" {
			continue
		}
		rules, err := r.azList(ctx, token, d.ID+"/firewallRules", "2021-11-01")
		if err != nil {
			if err := r.miss(ctx, "firewall of database server "+d.Name, err); err != nil {
				return err
			}
			continue
		}
		for _, x := range rules {
			var q struct{ StartIPAddress, EndIPAddress string }
			_ = json.Unmarshal(x.Properties, &q)
			if q.StartIPAddress == "0.0.0.0" && q.EndIPAddress == "255.255.255.255" {
				r.add(scan.Fail, "high", "az-sql", "Open to the internet", d.ID, "Database server "+d.Name+" can be reached by everybody", "Firewall rule "+x.Name+" allows every address.", "Allow only the addresses that need it, or use a private endpoint.", x.Properties)
			} else if q.StartIPAddress == "0.0.0.0" && q.EndIPAddress == "0.0.0.0" {
				r.add(scan.Lead, "medium", "az-sql-azure", "Open to the internet", d.ID, "Database server "+d.Name+" lets all of Azure in", "Also the servers of other customers.", "Use a private endpoint.", x.Properties)
			}
		}
	}

	r.step(name + ": key vaults")
	vaults, _, err := list("key vaults", sub+"/providers/Microsoft.KeyVault/vaults", "2022-07-01")
	if err != nil {
		return err
	}
	r.Data.Counts["key vaults"] += len(vaults)
	for _, v := range vaults {
		var p struct {
			PublicNetworkAccess   string
			EnablePurgeProtection *bool
			NetworkAcls           *struct{ DefaultAction string }
		}
		_ = json.Unmarshal(v.Properties, &p)
		if p.PublicNetworkAccess != "Disabled" && (p.NetworkAcls == nil || p.NetworkAcls.DefaultAction != "Deny") {
			r.add(scan.Lead, "low", "az-vault", "Open to the internet", v.ID, "Key vault "+v.Name+" can be reached from every network", "Who gets hold of a token can use it from everywhere.", "Allow only your own networks.")
		}
		if p.EnablePurgeProtection == nil || !*p.EnablePurgeProtection {
			r.add(scan.Lead, "low", "az-vault-purge", "Encryption", v.ID, "Key vault "+v.Name+" can be deleted for good", "", "Switch on purge protection.")
		}
	}

	r.step(name + ": web apps")
	apps, _, err := list("web apps", sub+"/providers/Microsoft.Web/sites", "2022-09-01")
	if err != nil {
		return err
	}
	r.Data.Counts["web apps"] += len(apps)
	for _, a := range apps {
		var p struct {
			HTTPSOnly           bool `json:"httpsOnly"`
			PublicNetworkAccess string
			DefaultHostName     string
		}
		_ = json.Unmarshal(a.Properties, &p)
		if !p.HTTPSOnly {
			r.add(scan.Fail, "low", "az-app-http", "Encryption", a.ID, "Web app "+a.Name+" takes unencrypted connections", "", "Switch on HTTPS only.")
		}
		for _, i := range a.Identity.all() {
			if role := strong[i]; role != "" && p.PublicNetworkAccess != "Disabled" {
				r.path("high", "az-app-admin", a.ID, "From the internet over web app "+a.Name+" to "+role+" of "+name, "Give the identity of the app only the roles it needs.",
					"Web app "+a.Name+" can be reached at "+p.DefaultHostName+".", "Who takes over the app can ask for a token of its identity.", "The identity is "+role+" of the whole subscription "+name+".")
			}
		}
	}
	return nil
}

func (r *Review) azServers(ctx context.Context, list func(what, path, version string) ([]azItem, bool, error), sub, name string, strong map[string]string) error {
	nsgs, _, err := list("firewalls", sub+"/providers/Microsoft.Network/networkSecurityGroups", "2023-09-01")
	if err != nil {
		return err
	}
	open4 := map[string][]string{} // firewall -> services
	for _, g := range nsgs {
		var p struct {
			SecurityRules []struct {
				Name       string
				Properties struct {
					Direction, Access, Protocol, SourceAddressPrefix, DestinationPortRange string
					SourceAddressPrefixes, DestinationPortRanges                           []string
				}
			}
			NetworkInterfaces, Subnets []struct{ ID string }
		}
		_ = json.Unmarshal(g.Properties, &p)
		services, rules := []string{}, []string{}
		for _, x := range p.SecurityRules {
			q := x.Properties
			world := false
			for _, s := range append(q.SourceAddressPrefixes, q.SourceAddressPrefix) {
				world = world || s == "*" || s == "Internet" || s == "Any" || everybody(s)
			}
			if q.Direction != "Inbound" || q.Access != "Allow" || !world || strings.EqualFold(q.Protocol, "Icmp") {
				continue
			}
			for _, s := range append(q.DestinationPortRanges, q.DestinationPortRange) {
				if s != "" {
					services = append(services, open(ports(s))...)
				}
			}
			rules = append(rules, x.Name)
		}
		if len(rules) > 0 {
			open4[strings.ToLower(g.ID)] = append([]string{""}, services...)
		}
		if len(services) == 0 {
			continue
		}
		st, sev, more := scan.Fail, portSeverity(services), "Rules: "+some(rules, 10)+"."
		if len(p.NetworkInterfaces)+len(p.Subnets) == 0 {
			st, sev, more = scan.Lead, "low", more+" Nothing uses the firewall at the moment."
		}
		r.add(st, sev, "az-ports", "Open to the internet", g.ID, "Firewall "+g.Name+" lets everybody reach "+some(services, 5), more, "Allow only the addresses that need it, or use Azure Bastion.")
	}
	cards, _, err := list("network cards", sub+"/providers/Microsoft.Network/networkInterfaces", "2023-09-01")
	if err != nil {
		return err
	}
	public := map[string]bool{}
	for _, c := range cards {
		var p struct {
			VirtualMachine       struct{ ID string }
			NetworkSecurityGroup *struct{ ID string }
			IPConfigurations     []struct {
				Properties struct{ PublicIPAddress *struct{ ID string } }
			}
		}
		_ = json.Unmarshal(c.Properties, &p)
		for _, i := range p.IPConfigurations {
			if i.Properties.PublicIPAddress != nil && p.NetworkSecurityGroup != nil && len(open4[strings.ToLower(p.NetworkSecurityGroup.ID)]) > 0 {
				public[strings.ToLower(p.VirtualMachine.ID)] = true
			}
		}
	}
	vms, _, err := list("servers", sub+"/providers/Microsoft.Compute/virtualMachines", "2023-09-01")
	if err != nil {
		return err
	}
	r.Data.Counts["servers"] += len(vms)
	for _, v := range vms {
		for _, i := range v.Identity.all() {
			role := strong[i]
			if role == "" {
				continue
			}
			steps := []string{"Server " + v.Name + " has a public address, and its firewall lets everybody in.", "Who takes over a service on it can ask for a token of the server's identity.", "The identity is " + role + " of the whole subscription " + name + "."}
			sev, title := "critical", "From the internet over server "+v.Name+" to "+role+" of "+name
			if !public[strings.ToLower(v.ID)] {
				sev, title = "high", "From server "+v.Name+" to "+role+" of "+name
				steps[0] = "Somebody can run programs on server " + v.Name + "."
			}
			r.path(sev, "az-server-admin", v.ID, title, "Give the identity of the server only the roles it needs.", steps...)
		}
	}
	return nil
}
