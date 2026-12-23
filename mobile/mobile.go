// Package mobile holds the contracts of the mobile application testing module:
// the managed Android device (mobile/device implements Device), the static
// analyzer (mobile/static implements Analyzer), and the types they share with
// the server and the agents. It has no dependencies of its own.
package mobile

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotInstalled = errors.New("the emulator is not set up yet")
	ErrNotReady     = errors.New("the emulator is not running")
	// ErrOperatorControl is returned to agent input while the operator holds the device.
	ErrOperatorControl = errors.New("the operator is using the device")
)

// ---- Setup ----

// SetupComponent is one piece ARCANE downloads and manages itself.
type SetupComponent struct {
	ID        string `json:"id"` // emulator | platform_tools | system_image | frida | jre | jadx
	Name      string `json:"name"`
	Version   string `json:"version"`
	SizeBytes int64  `json:"size_bytes"` // download size
	License   string `json:"license"`    // "" or a license id the operator must accept
	Required  bool   `json:"required"`   // needed to run the emulator at all
	State     string `json:"state"`      // missing | downloading | extracting | ready | error
	DoneBytes int64  `json:"done_bytes"`
	Error     string `json:"error,omitempty"`
}

type SetupStatus struct {
	State      string           `json:"state"` // missing | installing | ready | error | unsupported
	Error      string           `json:"error,omitempty"`
	Components []SetupComponent `json:"components"`
	Accel      AccelStatus      `json:"accel"`
	FreeBytes  int64            `json:"free_bytes"`
	NeedBytes  int64            `json:"need_bytes"` // disk needed for what is missing, unpacked
	LicenseURL string           `json:"license_url"`
}

// AccelStatus says whether this host can run the emulator at full speed.
type AccelStatus struct {
	OK     bool   `json:"ok"`
	Kind   string `json:"kind"`    // whpx | kvm | hvf | ""
	Detail string `json:"detail"`  // what is wrong and what fixes it, when !OK
	CanFix bool   `json:"can_fix"` // POST /setup/accel can turn it on (asks for administrator rights)
}

// ---- Device ----

type State string

const (
	StateNotInstalled State = "not_installed"
	StateStopped      State = "stopped"
	StateBooting      State = "booting"
	StateReady        State = "ready"
	StateStopping     State = "stopping"
	StateError        State = "error"
)

// Actor is who sends input. Agent input is refused while the operator has control.
type Actor string

const (
	ActorAgent    Actor = "agent"
	ActorOperator Actor = "operator"
)

// Control describes who drives the device, and why the agent asked for help.
type Control struct {
	Holder Actor  `json:"holder"`
	Reason string `json:"reason,omitempty"` // e.g. "Sign in so testing can continue as a user"
	// Requested is true while an agent waits for the operator (login handoff).
	Requested bool      `json:"requested"`
	Since     time.Time `json:"since"`
}

type Status struct {
	State      State      `json:"state"`
	Error      string     `json:"error,omitempty"`
	Restoring  string     `json:"restoring,omitempty"` // while booting: the saved state it goes back to
	Serial     string     `json:"serial,omitempty"`
	Android    string     `json:"android,omitempty"` // "11"
	SDK        int        `json:"sdk,omitempty"`
	ABIs       string     `json:"abis,omitempty"`
	Width      int        `json:"width"`
	Height     int        `json:"height"`
	Rooted     bool       `json:"rooted"`
	Recording  bool       `json:"recording"`            // app traffic goes through the recording proxy
	Unpinned   string     `json:"unpinned,omitempty"`   // package running with the TLS unpinning script
	Foreground string     `json:"foreground,omitempty"` // package/activity in front
	Control    Control    `json:"control"`
	BootedAt   *time.Time `json:"booted_at,omitempty"`
}

// Input is one touch, key or text event. X and Y are fractions of the screen (0..1).
type Input struct {
	Type string  `json:"type"` // down | move | up | tap | swipe | text | key | rotate
	X    float64 `json:"x"`
	Y    float64 `json:"y"`
	X2   float64 `json:"x2,omitempty"` // swipe end
	Y2   float64 `json:"y2,omitempty"`
	MS   int     `json:"ms,omitempty"`   // swipe duration / tap hold
	Text string  `json:"text,omitempty"` // text
	Key  string  `json:"key,omitempty"`  // back | home | recents | enter | backspace | tab | del | power | volume_up | volume_down | menu
}

type ShellResult struct {
	Stdout string
	Stderr string
	Code   int
}

// UINode is one element of the current screen, flattened, in reading order.
type UINode struct {
	Ref                                                                             int // [n] shown to the agent; valid until the next UITree call
	Class                                                                           string
	Text                                                                            string
	Desc                                                                            string // content description
	ResourceID                                                                      string
	Package                                                                         string
	Hint                                                                            string
	Clickable, Editable, Scrollable, Checkable, Checked, Password, Enabled, Focused bool
	X1, Y1, X2, Y2                                                                  int // pixels
}

type LogcatOptions struct {
	Package string // only this app's processes
	Since   time.Time
	Level   string // V D I W E F
	Grep    string
	Max     int
}

type LogLine struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Tag     string    `json:"tag"`
	PID     int       `json:"pid"`
	Message string    `json:"message"`
}

// AppFile is one entry of an app's private storage or of shared storage.
type AppFile struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	Dir     bool      `json:"dir"`
	ModTime time.Time `json:"mod_time"`
}

type FridaOptions struct {
	Package  string
	Script   string
	Spawn    bool          // start the app with the script instead of attaching
	Keep     bool          // leave the script running after Duration (e.g. TLS unpinning)
	Duration time.Duration // how long to collect output
}

type SnapshotInfo struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	SizeBytes int64     `json:"size_bytes"`
}

// Device is the one emulator ARCANE manages. Every method acts only on that
// emulator: never on a phone or another emulator connected to the machine.
type Device interface {
	Setup() SetupStatus
	// StartSetup downloads what is missing in the background. acceptLicenses must
	// be true when a missing component carries a license.
	StartSetup(acceptLicenses bool) error
	CancelSetup()

	Status() Status
	Boot(ctx context.Context) error // returns when the device is usable
	Stop(ctx context.Context) error

	Install(ctx context.Context, apks ...string) error // one APK, or a split set
	Uninstall(ctx context.Context, pkg string) error
	Launch(ctx context.Context, pkg string) error
	ForceStop(ctx context.Context, pkg string) error
	ClearData(ctx context.Context, pkg string) error

	Shell(ctx context.Context, cmd string) (ShellResult, error) // root shell on the device
	ListFiles(ctx context.Context, path string) ([]AppFile, error)
	ReadFile(ctx context.Context, path string, max int64) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte) error

	Screenshot(ctx context.Context) (png []byte, err error)
	UITree(ctx context.Context) ([]UINode, error)
	Input(ctx context.Context, who Actor, in Input) error
	Logcat(ctx context.Context, o LogcatOptions) ([]LogLine, error)

	SetRecording(ctx context.Context, on bool) error
	RunFrida(ctx context.Context, o FridaOptions) (output string, err error)

	SaveSnapshot(ctx context.Context, name string) error
	LoadSnapshot(ctx context.Context, name string) error
	Snapshots(ctx context.Context) ([]SnapshotInfo, error)

	// SetControl hands the device to who. RequestOperator marks that an agent
	// waits for the operator and blocks until the operator gives control back,
	// ctx ends, or wait passes; done reports whether the operator finished.
	SetControl(who Actor, reason string)
	RequestOperator(ctx context.Context, reason string, wait time.Duration) (done bool, err error)

	Close() error // app shutdown: stops the emulator
}

// ---- Static analysis ----

// Issue is one static-analysis result. It is a lead until dynamic testing proves it.
type Issue struct {
	ID         string   `json:"id"` // stable rule id, e.g. "webview-js-interface"
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`   // critical | high | medium | low | info
	Confidence string   `json:"confidence"` // high | medium | low
	MASVS      string   `json:"masvs"`      // e.g. "MASVS-STORAGE-1"
	CWE        string   `json:"cwe"`        // e.g. "CWE-312"
	Detail     string   `json:"detail"`
	Evidence   []string `json:"evidence"` // "com.app.Foo.bar(): const-string …", manifest lines, file paths
	Fix        string   `json:"fix"`
	Verify     string   `json:"verify"` // how to prove it on the device
}

type EntryPoint struct {
	Kind       string   `json:"kind"` // activity | service | receiver | provider | deeplink
	Name       string   `json:"name"`
	Permission string   `json:"permission,omitempty"`
	Detail     []string `json:"detail,omitempty"` // actions, schemes, hosts, paths, authorities, extras read
	Command    string   `json:"command"`          // the am / content command that reaches it
}

type StaticReport struct {
	Package     string       `json:"package"`
	Label       string       `json:"label"`
	VersionName string       `json:"version_name"`
	VersionCode string       `json:"version_code"`
	MinSDK      int          `json:"min_sdk"`
	TargetSDK   int          `json:"target_sdk"`
	SHA256      string       `json:"sha256"`
	SizeBytes   int64        `json:"size_bytes"`
	Permissions []string     `json:"permissions"`
	Frameworks  []string     `json:"frameworks"` // Flutter, React Native, Cordova, Unity, Kotlin …
	ABIs        []string     `json:"abis"`
	Protections []string     `json:"protections"` // pinning, root detection, emulator detection, anti-debug, packer, obfuscation
	Signing     []string     `json:"signing"`     // schemes, certificate subject, algorithm, debug certificate
	Hosts       []string     `json:"hosts"`       // backend hosts the app may contact
	Endpoints   []string     `json:"endpoints"`   // full URLs and API paths
	EntryPoints []EntryPoint `json:"entry_points"`
	Issues      []Issue      `json:"issues"`
	Score       int          `json:"score"`      // 0..100, higher is safer
	Decompiled  bool         `json:"decompiled"` // Java sources are ready to read
	DurationMS  int64        `json:"duration_ms"`
}

type CodeHit struct {
	Class  string `json:"class"`
	Method string `json:"method,omitempty"`
	Line   int    `json:"line,omitempty"`
	Text   string `json:"text"`
}

// Analyzer reads APK files without running them.
type Analyzer interface {
	Analyze(ctx context.Context, apk string) (*StaticReport, error)
	// Decompile writes Java sources in the background-friendly way (it blocks);
	// it needs the managed JRE and jadx. Without them the smali view still works.
	Decompile(ctx context.Context, apk string) error
	Classes(ctx context.Context, apk, filter string, max int) ([]string, error)
	// Source returns Java when decompiled, otherwise smali-like disassembly.
	Source(ctx context.Context, apk, class string) (code, lang string, err error)
	Search(ctx context.Context, apk, regex string, max int) ([]CodeHit, error)
	// Callers lists the methods that call the given one ("Lcom/a/B;->c" or "com.a.B.c").
	Callers(ctx context.Context, apk, method string, max int) ([]CodeHit, error)
	Icon(ctx context.Context, apk string) (png []byte, err error)
}
