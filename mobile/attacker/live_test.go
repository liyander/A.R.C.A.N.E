package attacker

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/mobile/device"
)

// TestLive runs the test app on ARCANE's own emulator against apps every Android image has. It is off unless the
// folder of a finished emulator setup is given:
//
//	ARCANE_TEST_MOBILE=<data dir>/mobile go test -run TestLive -v ./mobile/attacker
func TestLive(t *testing.T) {
	dir := os.Getenv("ARCANE_TEST_MOBILE")
	if dir == "" {
		t.Skip("ARCANE_TEST_MOBILE is not set")
	}
	d := device.New(device.Options{Dir: dir, Logf: t.Logf})
	defer d.Close()
	if err := d.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	const settings, provider, contacts = "com.android.settings", "com.android.providers.settings", "com.android.providers.contacts"
	steps := []struct {
		mobile.AttackStep
		ok   bool
		want string // a regular expression for the error and output
	}{
		{mobile.AttackStep{Kind: "start_activity", Package: settings, Class: ".Settings"}, true, "a window opened after"},
		{mobile.AttackStep{Kind: "start_activity", Package: settings, Class: ".SubSettings"}, false, "SecurityException.*not exported"},
		{mobile.AttackStep{Kind: "start_activity", Package: settings, Class: ".DoesNotExist"}, false, "ActivityNotFoundException"},
		{mobile.AttackStep{Kind: "send_broadcast", Package: mobile.AttackerPackage, Class: ".CatchReceiver", Action: "arcane.TEST", Extras: []mobile.AttackExtra{
			{Name: "s", Type: "string", Value: "hello"}, {Name: "n", Type: "intent", Inner: &mobile.AttackStep{Package: settings, Action: "inner.ACTION"}}}}, true, "finished the broadcast"},
		{mobile.AttackStep{Kind: "wait_intent", MS: 5000}, true, `(?s)a broadcast arrived.*inner\.ACTION.*hello`},
		{mobile.AttackStep{Kind: "wait_intent", MS: 500}, false, "no intent arrived"},
		{mobile.AttackStep{Kind: "provider_query", Package: contacts, Data: "content://com.android.contacts/contacts"}, false, "SecurityException"},
		{mobile.AttackStep{Kind: "provider_query", Package: provider, Data: "content://settings/system", Args: map[string]string{"projection": "name,value", "max": "3"}}, true, `row\(s\); columns: name \| value`},
		{mobile.AttackStep{Kind: "provider_query", Package: settings, Data: "content://telephony/carriers"}, false, "out of scope|no provider"}, // of an app that is not named
		{mobile.AttackStep{Kind: "provider_call", Package: provider, Data: "content://settings/system", Args: map[string]string{"method": "GET_system", "arg": "screen_brightness"}}, true, `value \(String\) = \d+`},
		{mobile.AttackStep{Kind: "media_store_query", Package: settings}, true, `row\(s\)`},
		{mobile.AttackStep{Kind: "read_file", Args: map[string]string{"path": "/data/data/" + settings + "/x"}}, false, "FileNotFoundException.*(denied|No such)"},
		{mobile.AttackStep{Kind: "read_file", Args: map[string]string{"path": "/system/build.prop"}}, false, ""},
		{mobile.AttackStep{Kind: "overlay", MS: 1000}, true, "shown for 1000 ms"},
		{mobile.AttackStep{Kind: "open_url", Data: "https://example.com/"}, true, `browser: \w+`},
		{mobile.AttackStep{Kind: "start_activity", Package: settings, Action: "android.settings.WIFI_SETTINGS"}, true, "a window opened after"},
	}
	spec := mobile.AttackSpec{Name: "live test", Permissions: []string{"SYSTEM_ALERT_WINDOW", "com.example.NOT_HELD"}, Queries: []string{settings, provider, contacts}}
	for _, s := range steps {
		spec.Steps = append(spec.Steps, s.AttackStep)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	start := time.Now()
	res, err := New(t.TempDir()).Run(ctx, d, spec, false)
	t.Logf("took %s", time.Since(start).Round(time.Second))
	if err != nil {
		t.Errorf("run: %v", err)
	}
	for i, r := range res {
		t.Logf("%d %s ok=%v error=%q\n%s", i, r.Kind, r.OK, r.Error, r.Output)
		s := steps[i]
		if s.want == "" { // depends on the image
			continue
		}
		if r.OK != s.ok || !regexp.MustCompile(s.want).MatchString(r.Error+"\n"+r.Output) {
			t.Errorf("step %d (%s): ok=%v, want ok=%v and /%s/", i, r.Kind, r.OK, s.ok, s.want)
		}
	}
	if r, _ := d.Shell(ctx, "pm path "+mobile.AttackerPackage); strings.Contains(r.Stdout, "package:") {
		t.Error("the test app is still installed")
	}
}
