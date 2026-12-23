package mobile

import (
	"context"
	"time"
)

// This file adds what bug-bounty style dynamic testing needs on top of Device.
// The managed device implements Forwarder and Recorder too; callers type-assert.

// Forwarder opens a loopback TCP port to a socket on the device, e.g.
// "localabstract:webview_devtools_remote_1234" for an in-app WebView.
type Forwarder interface {
	Forward(ctx context.Context, remote string) (local string, closeFn func(), err error)
	// WebViewSockets lists the devtools sockets that are open right now.
	WebViewSockets(ctx context.Context) ([]string, error)
}

// Recorder captures the screen as evidence.
type Recorder interface {
	// RecordScreen returns an MP4 of the next d (at most 60 s).
	RecordScreen(ctx context.Context, d time.Duration) ([]byte, error)
	// RecentClip returns a GIF of the last few seconds before now.
	RecentClip(ctx context.Context, d time.Duration) ([]byte, error)
	// Secure reports whether the front window blocks screenshots (FLAG_SECURE).
	Secure(ctx context.Context) (bool, error)
}

// AttackerPackage is the id of the test app that plays the malicious app on the device.
const AttackerPackage = "dev.arcane.attacker"

type IntentFilter struct {
	Actions    []string `json:"actions,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Schemes    []string `json:"schemes,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	Paths      []string `json:"paths,omitempty"` // path prefixes
	MimeTypes  []string `json:"mime_types,omitempty"`
	Priority   int      `json:"priority,omitempty"`
}

// AttackSpec describes one malicious-app scenario. Permissions decide how
// privileged the attacker is, so the same steps can be run as a permission matrix.
type AttackSpec struct {
	Name            string         `json:"name"`
	Permissions     []string       `json:"permissions"`
	TargetSDK       int            `json:"target_sdk"`
	Queries         []string       `json:"queries"`                    // packages it must see (Android 11 visibility)
	ActivityFilters []IntentFilter `json:"activity_filters,omitempty"` // claims these links or actions (hijacking)
	ReceiverFilters []IntentFilter `json:"receiver_filters,omitempty"`
	TaskAffinity    string         `json:"task_affinity,omitempty"` // task hijacking
	Steps           []AttackStep   `json:"steps"`
}

type AttackStep struct {
	// start_activity | start_activity_for_result | start_service | bind_service | send_broadcast |
	// provider_query | provider_insert | provider_call | provider_open_file | media_store_query |
	// read_file | open_url (in the device's browser) | overlay | wait_intent | sleep
	Kind     string            `json:"kind"`
	Package  string            `json:"package,omitempty"`
	Class    string            `json:"class,omitempty"`
	Action   string            `json:"action,omitempty"`
	Data     string            `json:"data,omitempty"`
	MimeType string            `json:"mime_type,omitempty"`
	Flags    []string          `json:"flags,omitempty"`
	Extras   []AttackExtra     `json:"extras,omitempty"`
	Args     map[string]string `json:"args,omitempty"` // projection, selection, method, path, text …
	MS       int               `json:"ms,omitempty"`
}

// AttackExtra is an intent extra. An "intent" extra carries a nested Intent (intent redirection).
type AttackExtra struct {
	Name  string      `json:"name"`
	Type  string      `json:"type"` // string | int | long | bool | uri | string_array | intent
	Value string      `json:"value,omitempty"`
	Inner *AttackStep `json:"inner,omitempty"`
}

type AttackStepResult struct {
	Index  int    `json:"index"`
	Kind   string `json:"kind"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"` // exception class and message, e.g. SecurityException
	Output string `json:"output,omitempty"`
}

// Attacker builds, runs and removes the malicious test app.
type Attacker interface {
	// Build returns a signed APK for the scenario. Pure Go: nothing on the host is needed.
	Build(spec AttackSpec) ([]byte, error)
	// Run installs it on dev, runs the steps as an ordinary app, returns the
	// results in order, and uninstalls it again unless keep is set.
	Run(ctx context.Context, dev Device, spec AttackSpec, keep bool) ([]AttackStepResult, error)
	// Source returns the scenario as a readable Java proof of concept for a report.
	Source(spec AttackSpec) string
}
