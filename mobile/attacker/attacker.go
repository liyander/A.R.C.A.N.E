// Package attacker builds and runs the ARCANE test app: an ordinary, unprivileged app that plays "a
// malicious app on the same phone" on ARCANE's own emulator. A weakness in an exported component, a
// provider or a deep link only counts when such an app can use it, and adb's shell has more rights.
//
// The app is generic. Its code (app/src, embedded as classes.dex) reads a scenario from its assets, runs
// the steps in order and writes down what happened. Go adds a manifest and the scenario and signs the
// result, so building one needs nothing on the host. The app touches only the packages its scenario
// names, has no network code (open_url hands an address to the device's browser), never starts by
// itself, and shows the name "ARCANE test app" on every window. app/rebuild.sh compiles the source.
//
// # Steps
//
// MS is how long a step waits: for its result, its service, an intent, or how long an overlay stays or a new
// window gets before the next step. Args by kind (true and false are written as text):
//
//   - start_activity, start_activity_for_result, start_service, bind_service, send_broadcast: categories
//     (comma-separated, short names allowed), clip (a URI for the ClipData, which grant flags cover too).
//     An app that was never started only gets a broadcast with the flag INCLUDE_STOPPED_PACKAGES.
//   - The activity and service starts and open_url first bring the test app back to the front, because Android 10
//     and later silently ignore activity starts from the background; front=false leaves it in the background.
//   - start_activity_for_result, wait_intent: a content:// address that comes back is opened; open=false prevents it.
//   - start_service: foreground=true uses startForegroundService.
//   - bind_service: what, arg1, arg2 send a Message whose data are the extras; code calls an AIDL method by
//     number with the extras as parameters.
//   - send_broadcast: ordered=false sends it without waiting for the receivers' result.
//   - provider_query: projection and selection_args (JSON lists or simple text), selection, sort, max (rows).
//   - provider_insert: the extras are the new row. provider_call: method, arg, and the extras.
//   - provider_open_file: max (bytes, 1 MB by default), preview (characters); mode=w with text writes.
//   - media_store_query: collection (files, images, video, audio, downloads), selection, max; open=true also reads
//     the first five files; owner=any lists files of every app and not just the package's.
//   - read_file: path, max, preview. A directory is listed.
//   - overlay: needs SYSTEM_ALERT_WINDOW. x, y, width, height, alpha (fractions), text, color; through=false keeps
//     touches on the overlay; keep=true leaves it up for the next steps.
//   - wait_intent: takes the next intent that reached the test app, also one from before the step. The app claims
//     activity_filters and receiver_filters; a redirected intent can name package dev.arcane.attacker directly.
//
// With task_affinity, the class .HijackActivity of the test app carries that affinity. Start it with NEW_TASK, start
// the other app, and wait_intent reports when Android puts the test app's window in front.
package attacker

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

//go:embed app/classes.dex
var classesDex []byte

// Attacker implements mobile.Attacker.
type Attacker struct {
	dir  string
	poll time.Duration
	busy chan struct{} // one scenario at a time: there is one device and one package id

	mu     sync.Mutex
	signer *signer
}

var _ mobile.Attacker = (*Attacker)(nil)

// New returns an Attacker that keeps its signing key in dir, a folder in ARCANE's data directory.
func New(dir string) *Attacker {
	return &Attacker{dir: dir, poll: 500 * time.Millisecond, busy: make(chan struct{}, 1)}
}

// Build returns a signed APK that runs the scenario when it is opened.
func (a *Attacker) Build(spec mobile.AttackSpec) ([]byte, error) {
	sc, err := parse(spec)
	if err != nil {
		return nil, err
	}
	return a.build(sc)
}

func (a *Attacker) build(sc *scenario) ([]byte, error) {
	sc.Run = rand.Text()
	js, err := json.Marshal(sc)
	if err != nil {
		return nil, err
	}
	apk, err := writeZip([]zipEntry{
		{"AndroidManifest.xml", encodeAXML(sc.manifest())},
		{"classes.dex", classesDex},
		{"assets/scenario.json", js},
	})
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.signer == nil {
		if a.signer, err = loadSigner(a.dir); err != nil {
			return nil, err
		}
	}
	return a.signer.sign(apk)
}
