package device

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RecordScreen returns an MP4 of the next d. It uses Android's own recorder,
// which shows windows that block screenshots as black.
func (m *Manager) RecordScreen(ctx context.Context, d time.Duration) ([]byte, error) {
	in, err := m.use()
	if err != nil {
		return nil, err
	}
	d = min(max(d, time.Second), 60*time.Second)
	name := fmt.Sprintf("rec%d", time.Now().UnixNano())
	file := devDir + "/" + name + ".mp4"
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = in.shell(c, "p=$(cat "+file+".pid); grep -q screenrecord /proc/$p/cmdline && kill -INT $p; rm -f "+file+" "+file+".pid")
	}()
	rctx, cancel := context.WithTimeout(ctx, d+20*time.Second)
	defer cancel()
	if _, err := in.shell(rctx, fmt.Sprintf("echo $$ > %[2]s.pid; exec screenrecord --bit-rate 4000000 --time-limit %[1]d %[2]s", int((d+time.Second-1)/time.Second), file)); err != nil {
		return nil, fmt.Errorf("recording the screen: %w", err)
	}
	return m.ReadFile(ctx, file, 0)
}

// Secure reports whether the front window blocks screenshots.
func (m *Manager) Secure(ctx context.Context) (bool, error) {
	in, err := m.ready()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := in.shell(ctx, "dumpsys window windows; dumpsys window displays | grep mCurrentFocus")
	if err != nil {
		return false, err
	}
	return secureFocus(out)
}

var (
	focusRE  = regexp.MustCompile(`mCurrentFocus=Window\{(\w+) `)
	windowRE = regexp.MustCompile(`(?m)^\s*Window #\d+ Window\{(\w+) `)
	flagsRE  = regexp.MustCompile(`(?s)mAttrs=\{.*?\sfl=([A-Z0-9_ ]*)`)
)

func secureFocus(dump string) (bool, error) {
	f := focusRE.FindStringSubmatch(dump)
	if f == nil {
		return false, errors.New("no window is in front")
	}
	at := windowRE.FindAllStringSubmatchIndex(dump, -1)
	for i, w := range at {
		if dump[w[2]:w[3]] != f[1] {
			continue
		}
		end := len(dump)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		fl := flagsRE.FindStringSubmatch(dump[w[0]:end])
		if fl == nil {
			return false, errors.New("the front window's flags could not be read")
		}
		for _, v := range strings.Fields(fl[1]) {
			if v == "SECURE" {
				return true, nil
			}
		}
		return false, nil
	}
	return false, errors.New("the front window could not be found")
}

// ---- forwards ----

var remoteSocket = regexp.MustCompile(`^(localabstract|localreserved|localfilesystem):[^\x00\s]{1,107}$|^(tcp|jdwp):\d{1,7}$`)

// Forward listens on a free loopback port of the host and connects every
// client to the given socket on the device.
func (m *Manager) Forward(ctx context.Context, remote string) (string, func(), error) {
	if !remoteSocket.MatchString(remote) {
		return "", nil, errors.New(`give a device socket such as "localabstract:webview_devtools_remote_1234" or "tcp:8080"`)
	}
	in, err := m.ready()
	if err != nil {
		return "", nil, err
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	fctx, cancel := context.WithCancel(in.ctx) // ends with the device
	context.AfterFunc(fctx, func() { l.Close() })
	go func() {
		defer cancel()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go in.pipe(fctx, c, remote)
		}
	}()
	return l.Addr().String(), cancel, nil
}

func (in *instance) pipe(ctx context.Context, c net.Conn, remote string) {
	defer c.Close()
	octx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a, err := in.conn(octx)
	if err != nil {
		return
	}
	s, err := a.open(octx, remote)
	if err != nil {
		return
	}
	var once sync.Once
	end := func() { once.Do(func() { s.Close(); c.Close() }) }
	defer end()
	stop := context.AfterFunc(ctx, end)
	defer stop()
	go func() {
		defer end()
		_, _ = io.Copy(struct{ io.Writer }{s}, struct{ io.Reader }{c})
	}()
	_, _ = io.Copy(struct{ io.Writer }{c}, struct{ io.Reader }{s})
}

var devtoolsRE = regexp.MustCompile(`@((?:[\w.]*_)?devtools_remote(?:_\d+)?)\s*$`)

// WebViewSockets lists the devtools sockets that are open right now, in the
// form Forward takes.
func (m *Manager) WebViewSockets(ctx context.Context) ([]string, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := in.shell(ctx, "cat /proc/net/unix")
	if err != nil {
		return nil, err
	}
	return devtoolsSockets(out), nil
}

func devtoolsSockets(s string) []string {
	list, seen := []string{}, map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		if f := devtoolsRE.FindStringSubmatch(l); f != nil && !seen[f[1]] {
			seen[f[1]] = true
			list = append(list, "localabstract:"+f[1])
		}
	}
	return list
}
