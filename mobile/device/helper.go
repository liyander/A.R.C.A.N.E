package device

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// helperDex is built from helper/src by helper/build.sh.
//
//go:embed helper.dex
var helperDex []byte

const (
	devDir    = "/data/local/tmp/.arcane" // ARCANE's own files on the device, root only
	helperJar = devDir + "/helper.dex"
)

// helper is the small program on the device that reads the screen's elements
// and types text; see helper/src. It starts on first use and is restarted when
// it dies.
type helper struct {
	mu   sync.Mutex
	proc *shellProc
	r    *bufio.Reader
}

func (h *helper) stop() {
	h.mu.Lock()
	h.stopLocked()
	h.mu.Unlock()
}

func (h *helper) stopLocked() {
	if h.proc != nil {
		_ = h.proc.s.Close()
		h.proc, h.r = nil, nil
	}
}

func (h *helper) startLocked(ctx context.Context, in *instance) error {
	c, err := in.conn(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", errHelperStart, err)
	}
	// One left over from a restored snapshot. The brackets keep the pattern from
	// matching the shell that runs it.
	_, _ = c.run(ctx, "pkill -f 'arcane[.]Helper'", nil, io.Discard, io.Discard)
	p, err := c.startShell(ctx, "CLASSPATH="+helperJar+" exec app_process / arcane.Helper")
	if err != nil {
		return fmt.Errorf("%w: %w", errHelperStart, err)
	}
	pr, pw := io.Pipe()
	go func() {
		_, err := p.wait(pw, io.Discard)
		if err == nil {
			err = io.EOF
		}
		pw.CloseWithError(err)
	}()
	h.proc, h.r = p, bufio.NewReaderSize(pr, 64<<10)
	if _, err := h.readLocked(ctx); err != nil {
		h.stopLocked()
		return fmt.Errorf("%w: %w", errHelperStart, err)
	}
	return nil
}

func (h *helper) readLocked(ctx context.Context) (string, error) {
	p := h.proc
	stop := context.AfterFunc(ctx, func() { _ = p.s.Close() })
	defer stop()
	head, err := h.r.ReadString('\n')
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return "", err
	}
	kind, size, _ := strings.Cut(strings.TrimSpace(head), " ")
	n, err := strconv.Atoi(size)
	if err != nil || n < 0 || n > 32<<20 || (kind != "ok" && kind != "err") {
		return "", errHelperGarbled
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(h.r, b); err != nil {
		return "", err
	}
	if kind == "err" {
		return "", helperError(b)
	}
	return string(b), nil
}

var (
	errHelperGarbled = errors.New("unexpected answer from the screen helper")
	errHelperStart   = errors.New("the screen helper did not start")
)

// helperError is a failure the helper reported; it is still running.
type helperError string

func (e helperError) Error() string { return "device: " + string(e) }

func (h *helper) call(ctx context.Context, in *instance, req string, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proc == nil {
		if err := h.startLocked(ctx, in); err != nil {
			return "", err
		}
	}
	_, err := io.WriteString(h.proc, req+"\n")
	var out string
	if err == nil {
		out, err = h.readLocked(ctx)
	}
	var he helperError
	if err != nil && !errors.As(err, &he) {
		h.stopLocked() // the request is not repeated: typed text must not appear twice
	}
	return out, err
}

func (h *helper) typeText(ctx context.Context, in *instance, s string) error {
	_, err := h.call(ctx, in, "text "+base64.StdEncoding.EncodeToString([]byte(s)), 60*time.Second)
	return err
}
