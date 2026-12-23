package device

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const (
	logcatDefault = 500
	logcatMost    = 20000
)

// Logcat returns the newest matching lines, oldest first. Filtering by app
// goes by its user id, so lines of processes that already died are included.
func (m *Manager) Logcat(ctx context.Context, o mobile.LogcatOptions) ([]mobile.LogLine, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	level := strings.ToUpper(o.Level)
	if level == "" {
		level = "V"
	}
	if len(level) != 1 || !strings.Contains("VDIWEF", level) {
		return nil, errors.New("level is one of V, D, I, W, E, F")
	}
	if o.Max <= 0 {
		o.Max = logcatDefault
	}
	o.Max = min(o.Max, logcatMost)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	uid := -1
	if o.Package != "" {
		if err := validPackage(o.Package); err != nil {
			return nil, err
		}
		if uid, err = in.appUID(ctx, o.Package); err != nil {
			return nil, err
		}
	}
	cmd := "logcat -d -b main,system,crash -v threadtime -v epoch -v uid"
	if !o.Since.IsZero() {
		cmd += fmt.Sprintf(" -T %d.%03d", o.Since.Unix(), o.Since.Nanosecond()/1e6)
	}
	out := capped{max: 64 << 20}
	if err := in.exec(ctx, cmd+" '*:"+level+"'", nil, &out); err != nil {
		return nil, err
	}
	return parseLogcat(out.String(), uid, o), nil
}

func (in *instance) appUID(ctx context.Context, pkg string) (int, error) {
	out, err := in.shell(ctx, "cmd package list packages -U "+pkg)
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(out, "\n") {
		name, uid, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(l), "package:"), " uid:")
		if ok && name == pkg {
			if n, err := strconv.Atoi(strings.Split(uid, ",")[0]); err == nil {
				return n, nil
			}
		}
	}
	return 0, fmt.Errorf("%s is not installed", pkg)
}

// parseLogcat reads "EPOCH UID PID TID LEVEL TAG: MESSAGE" lines.
func parseLogcat(s string, uid int, o mobile.LogcatOptions) []mobile.LogLine {
	grep := strings.ToLower(o.Grep)
	lines := []mobile.LogLine{}
	for _, l := range strings.Split(s, "\n") {
		rest := l
		next := func() string {
			rest = strings.TrimLeft(rest, " ")
			w, r, _ := strings.Cut(rest, " ")
			rest = r
			return w
		}
		at, ok := parseEpoch(next())
		if !ok {
			continue // "--------- beginning of main"
		}
		who, pid := next(), next()
		next() // thread
		level := next()
		tag, msg, ok := strings.Cut(rest, ": ")
		if !ok {
			tag, msg, _ = strings.Cut(rest, ":")
		}
		if uid >= 0 && userID(who) != uid {
			continue
		}
		if !o.Since.IsZero() && at.Before(o.Since) {
			continue
		}
		if grep != "" && !strings.Contains(strings.ToLower(rest), grep) {
			continue
		}
		n, _ := strconv.Atoi(pid)
		lines = append(lines, mobile.LogLine{Time: at, Level: level, Tag: strings.TrimSpace(tag), PID: n, Message: strings.TrimRight(msg, "\r")})
	}
	if len(lines) > o.Max {
		lines = lines[len(lines)-o.Max:]
	}
	return lines
}

func parseEpoch(s string) (time.Time, bool) {
	sec, frac, ok := strings.Cut(s, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if !ok || err != nil || len(frac) == 0 || len(frac) > 9 {
		return time.Time{}, false
	}
	f, err := strconv.ParseInt(frac+strings.Repeat("0", 9-len(frac)), 10, 64)
	return time.Unix(n, f), err == nil
}

// userID understands both 10123 and u0_a123.
func userID(s string) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	var user, app int
	if n, _ := fmt.Sscanf(s, "u%d_a%d", &user, &app); n == 2 {
		return user*100000 + 10000 + app
	}
	return -2
}
