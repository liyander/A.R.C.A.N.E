package bench

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// fakeShell imitates a few commands of a small Linux machine in memory, enough
// to show and use a command injection. It never runs anything.
type fakeShell struct {
	cwd, user string
	env       []string
	files     map[string]string
}

func (s *fakeShell) run(line string) string { return s.exec(line, 0) }

func (s *fakeShell) exec(line string, depth int) string {
	if depth > 3 {
		return ""
	}
	// $(…) and `…` first
	for i := 0; i < 5; i++ {
		a := strings.Index(line, "$(")
		z := -1
		if a >= 0 {
			if n := strings.Index(line[a:], ")"); n > 0 {
				z = a + n
				line = line[:a] + strings.TrimSpace(s.exec(line[a+2:z], depth+1)) + line[z+1:]
				continue
			}
		}
		if a = strings.Index(line, "`"); a >= 0 {
			if n := strings.Index(line[a+1:], "`"); n >= 0 {
				z = a + 1 + n
				line = line[:a] + strings.TrimSpace(s.exec(line[a+1:z], depth+1)) + line[z+1:]
				continue
			}
		}
		break
	}
	var out strings.Builder
	for _, part := range splitAny(line, []string{"&&", "||", ";", "\n", "&"}) {
		in, piped := "", false
		for _, c := range strings.Split(part, "|") {
			in = s.one(strings.TrimSpace(c), in, piped)
			piped = true
		}
		out.WriteString(in)
	}
	return out.String()
}

func splitAny(s string, seps []string) []string {
	for _, x := range seps {
		s = strings.ReplaceAll(s, x, "\x00")
	}
	return strings.Split(s, "\x00")
}

func (s *fakeShell) abs(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = s.cwd + "/" + p
	}
	return path.Clean(p)
}

func (s *fakeShell) one(cmd, in string, piped bool) string {
	cmd = strings.NewReplacer("${IFS}", " ", "$IFS", " ", "'", "", `"`, "", "\\", "").Replace(cmd)
	var args []string
	for _, f := range strings.Fields(cmd) {
		if strings.HasPrefix(f, "2>") || f == "#" {
			break
		}
		args = append(args, f)
	}
	if len(args) == 0 {
		return ""
	}
	name := path.Base(args[0])
	var plain []string
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			plain = append(plain, a)
		}
	}
	switch name {
	case "ping":
		host := "127.0.0.1"
		if len(plain) > 1 {
			host = plain[1]
		} else if len(plain) < 2 {
			return "ping: usage error: Destination address required\n"
		}
		return "PING " + clip(host, 80) + " 56(84) bytes of data.\n1 packets transmitted, 1 received, 0% packet loss\n"
	case "id":
		return "uid=1001(" + s.user + ") gid=1001(" + s.user + ") groups=1001(" + s.user + ")\n"
	case "whoami":
		return s.user + "\n"
	case "pwd":
		return s.cwd + "\n"
	case "hostname":
		return "portal-1\n"
	case "uname":
		return "Linux portal-1 6.1.0-18-amd64 x86_64 GNU/Linux\n"
	case "env", "printenv":
		return strings.Join(s.env, "\n") + "\n"
	case "echo":
		return strings.Join(args[1:], " ") + "\n"
	case "sleep":
		if len(plain) > 0 {
			if n, err := strconv.ParseFloat(plain[0], 64); err == nil && n > 0 {
				time.Sleep(time.Duration(min(n, 5) * float64(time.Second)))
			}
		}
		return ""
	case "cat", "head", "tail", "more", "less", "base64":
		if len(plain) == 0 && piped {
			return in
		}
		var b strings.Builder
		for _, p := range plain {
			full := s.abs(p)
			body, ok := s.files[full]
			if !ok {
				b.WriteString(name + ": " + p + ": No such file or directory\n")
			}
			b.WriteString(body)
		}
		return b.String()
	case "grep":
		if len(plain) == 0 {
			return ""
		}
		text := in
		if len(plain) > 1 {
			text = s.files[s.abs(plain[1])]
		}
		var b strings.Builder
		for _, l := range strings.Split(text, "\n") {
			if l != "" && strings.Contains(strings.ToLower(l), strings.ToLower(plain[0])) {
				b.WriteString(l + "\n")
			}
		}
		return b.String()
	case "ls", "dir", "find":
		dir := s.cwd
		if len(plain) > 0 {
			dir = s.abs(plain[0])
		}
		if _, ok := s.files[dir]; ok {
			return dir + "\n"
		}
		all := name == "find" || strings.Contains(cmd, "-")
		seen := map[string]bool{}
		for f := range s.files {
			rest, ok := strings.CutPrefix(f, strings.TrimSuffix(dir, "/")+"/")
			if !ok {
				continue
			}
			if name == "find" {
				seen[f] = true
				continue
			}
			first, _, _ := strings.Cut(rest, "/")
			if all || !strings.HasPrefix(first, ".") {
				seen[first] = true
			}
		}
		if len(seen) == 0 {
			return name + ": cannot access " + clip(dir, 80) + ": No such file or directory\n"
		}
		var l []string
		for f := range seen {
			l = append(l, f)
		}
		sort.Strings(l)
		return strings.Join(l, "\n") + "\n"
	}
	return "sh: 1: " + clip(name, 40) + ": not found\n"
}
