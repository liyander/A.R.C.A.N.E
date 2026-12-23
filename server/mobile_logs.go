package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// The device log: crashes, refusals and what the app gives away in it.

type mobCrash struct {
	Kind  string // Java exception or native signal
	What  string // first line of the exception
	Stack []string
	At    time.Time
}

func (x mobCrash) String() string {
	s := x.What
	for i, l := range x.Stack {
		if i == 6 {
			break
		}
		s += "\n    " + l
	}
	return s
}

// mobCrashes finds the crashes of one app in log lines.
func mobCrashes(lines []mobile.LogLine, pkg string) []mobCrash {
	var out []mobCrash
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		switch {
		case strings.Contains(l.Message, "FATAL EXCEPTION"):
			x := mobCrash{Kind: "exception", At: l.Time}
			ours := pkg == ""
			for _, part := range strings.Split(l.Message, "\n")[1:] {
				ours = mobCrashLine(&x, part, pkg) || ours
			}
			j := i + 1
			for ; j < len(lines) && lines[j].PID == l.PID && lines[j].Tag == l.Tag && !strings.Contains(lines[j].Message, "FATAL EXCEPTION"); j++ {
				for _, part := range strings.Split(lines[j].Message, "\n") {
					ours = mobCrashLine(&x, part, pkg) || ours
				}
			}
			i = j - 1
			if ours && x.What != "" {
				out = append(out, x)
			}
		case pkg != "" && (l.Tag == "libc" && strings.Contains(l.Message, "Fatal signal") && strings.Contains(l.Message, mobLast15(pkg)) ||
			l.Tag == "DEBUG" && strings.Contains(l.Message, ">>> "+pkg+" <<<")):
			if n := len(out); n == 0 || out[n-1].Kind != "signal" || l.Time.Sub(out[n-1].At) > 5*time.Second {
				out = append(out, mobCrash{Kind: "signal", What: clip(mobOneLine(l.Message), 300), At: l.Time})
			}
		}
	}
	return out
}

func mobLast15(pkg string) string { // Android cuts process names in native crash lines
	if len(pkg) > 15 {
		return pkg[len(pkg)-15:]
	}
	return pkg
}

// mobCrashLine adds one line of a crash and reports whether it names the app.
func mobCrashLine(x *mobCrash, line, pkg string) bool {
	line = strings.TrimSpace(line)
	switch {
	case line == "":
	case strings.HasPrefix(line, "Process: "):
		p := strings.TrimPrefix(line, "Process: ")
		p, _, _ = strings.Cut(p, ",")
		return p == pkg || strings.HasPrefix(p, pkg+":")
	case strings.HasPrefix(line, "PID:"):
	case x.What == "":
		x.What = clip(line, 300)
	case strings.HasPrefix(line, "at ") || strings.HasPrefix(line, "Caused by"):
		if len(x.Stack) < 12 {
			x.Stack = append(x.Stack, clip(line, 200))
		}
	}
	return false
}

// crashes returns the app's crashes since a time. The app's process is gone
// after a crash, so the whole error log is read and filtered here.
func (h *mobHub) crashes(ctx context.Context, d mobile.Device, pkg string, since time.Time) []mobCrash {
	lines, err := d.Logcat(ctx, mobile.LogcatOptions{Since: since, Level: "E", Max: 1500})
	if err != nil {
		return nil
	}
	return mobCrashes(lines, pkg)
}

func (c *mobCall) crashNote(ctx context.Context, d mobile.Device, since time.Time) string {
	cr := c.h.crashes(ctx, d, c.pkg(), since)
	if len(cr) == 0 {
		return ""
	}
	return "\nTHE APP CRASHED: " + mobMaskAll(cr[len(cr)-1].String())
}

func (c *mobCall) securityNote(ctx context.Context, d mobile.Device, since time.Time) string {
	lines, err := d.Logcat(ctx, mobile.LogcatOptions{Since: since, Level: "W", Max: 800})
	if err != nil {
		return ""
	}
	for _, l := range lines {
		if strings.Contains(l.Message, "Permission Denial") && strings.Contains(l.Message, c.pkg()) {
			return "Log: " + clip(mobOneLine(l.Message), 400)
		}
	}
	return ""
}

func (h *mobHub) toolLogs() actool.CoreTool {
	return h.tool(true, "mobile_logs",
		"What the app wrote to the device log since your last call: crashes first, then lines that may leak secrets, then the latest lines. "+
			"Do something in the app, then call this. Any app with log access, and every crash report, can read these lines.",
		map[string]any{
			"filter":  strParam("Only lines that contain this"),
			"level":   mobEnum("Lowest level to show, default I", "V", "D", "I", "W", "E"),
			"minutes": intParam("Look back this far instead of since your last call"),
			"max":     intParam("Lines to show, default 40"),
		}, nil,
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Filter, Level string
				Minutes, Max  json.RawMessage
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			d, err := h.ready(ctx, c)
			if err != nil {
				return "", err
			}
			c.se.mu.Lock()
			since := c.se.lastLogs
			c.se.lastLogs = time.Now()
			c.se.mu.Unlock()
			if m := parseProfileID(a.Minutes); m > 0 {
				since = time.Now().Add(-time.Duration(min(m, 600)) * time.Minute)
			} else if since.IsZero() {
				since = time.Now().Add(-10 * time.Minute)
			}
			max := int(parseProfileID(a.Max))
			if max <= 0 || max > 200 {
				max = 40
			}
			lines, err := d.Logcat(ctx, mobile.LogcatOptions{Package: c.pkg(), Since: since, Level: "V", Max: 3000})
			if err != nil {
				return "", err
			}
			var b strings.Builder
			lines, hidden := h.dropQuiet(lines)
			if hidden > 0 {
				fmt.Fprintf(&b, "%d lines written while the operator signed in are hidden, because they may show the password.\n", hidden)
			}
			for i, x := range h.crashes(ctx, d, c.pkg(), since) {
				if i == 0 {
					b.WriteString("CRASHES\n")
				}
				if i < 5 {
					b.WriteString("- " + mobMaskAll(x.String()) + "\n")
				}
			}
			leaks := mobLogLeaks(lines, c.secrets)
			for i, x := range leaks {
				if i == 0 {
					b.WriteString("MAY LEAK SECRETS\n")
				}
				if i < 12 {
					b.WriteString("- " + x + "\n")
				}
			}
			show := lines[:0:0]
			for _, l := range lines {
				if a.Filter != "" && !strings.Contains(strings.ToLower(l.Tag+" "+l.Message), strings.ToLower(a.Filter)) {
					continue
				}
				if mobLevel(l.Level) >= mobLevel(nz(a.Level, "I")) {
					show = append(show, l)
				}
			}
			fmt.Fprintf(&b, "LOG since %s: %d lines\n", since.Format("15:04:05"), len(show))
			if len(show) > max {
				fmt.Fprintf(&b, "(the last %d)\n", max)
				show = show[len(show)-max:]
			}
			for _, l := range show {
				fmt.Fprintf(&b, "%s %s %s: %s\n", l.Time.Format("15:04:05"), l.Level, l.Tag, clip(mobMaskAll(mobOneLine(l.Message)), 300))
			}
			return b.String(), nil
		})
}

// dropQuiet removes what was logged while the operator signed in.
func (h *mobHub) dropQuiet(lines []mobile.LogLine) ([]mobile.LogLine, int) {
	h.mu.Lock()
	from, to := h.quietFrom, h.quietTo
	h.mu.Unlock()
	if from.IsZero() {
		return lines, 0
	}
	out := lines[:0:0]
	for _, l := range lines {
		if l.Time.After(from) && (to.Before(from) || l.Time.Before(to)) {
			continue
		}
		out = append(out, l)
	}
	return out, len(lines) - len(out)
}

func mobLevel(l string) int { return strings.Index("VDIWEF", nz(strings.ToUpper(l), "I")) }

// mobLogLeaks lists log lines that carry something secret, once each.
func mobLogLeaks(lines []mobile.LogLine, secrets []mobSecret) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lines {
		for _, x := range mobScanText("log", l.Message, secrets) {
			x.Where = "tag " + l.Tag
			if s := x.String(); !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}
