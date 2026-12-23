package device

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const (
	markerFile    = ".arcane.json" // written into a part's folder once it is complete
	downloadTries = 12             // in a row without any progress
	stallTimeout  = 60 * time.Second
)

var ErrLicense = errors.New("accept the Android SDK license to download the emulator")

type marker struct {
	Sum string `json:"sum"`
}

// installed reports whether exactly this pinned version is unpacked.
func installed(dir string, p pin) bool {
	dest := filepath.Join(dir, filepath.FromSlash(p.Dest))
	b, err := os.ReadFile(filepath.Join(dest, markerFile))
	if err != nil {
		return false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil || m.Sum != p.Sum {
		return false
	}
	_, err = os.Stat(filepath.Join(dest, filepath.FromSlash(p.Check)))
	return err == nil
}

type progress struct {
	state string
	done  int64
	err   string
}

type setup struct {
	dir  string
	host string
	logf func(string, ...any)
	hc   *http.Client
	// rewrite lets tests serve the pinned files from a local copy. The checksum
	// still decides.
	rewrite func(string) string

	mu      sync.Mutex
	parts   map[string]*progress
	cancel  context.CancelFunc
	running chan struct{} // closed when the current run ends; nil when idle
	err     string
}

func newSetup(dir, host string, logf func(string, ...any)) *setup {
	tr := http.DefaultTransport.(*http.Transport).Clone() // the operator's HTTP(S)_PROXY applies to these downloads
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &setup{dir: dir, host: host, logf: logf, hc: &http.Client{Transport: tr}, parts: map[string]*progress{}}
}

func existingParent(dir string) string {
	for {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			return dir
		}
		dir = up
	}
}

func (s *setup) archivePath(p pin) string {
	return filepath.Join(s.dir, "downloads", filepath.Base(filepath.FromSlash(p.URL)))
}

func supported(host string) bool {
	for _, c := range components {
		if _, ok := c.Pins[host]; !ok {
			return false
		}
	}
	return true
}

// ready reports whether everything needed to run the emulator is in place.
func (s *setup) ready() bool {
	for _, c := range components {
		if p, ok := c.Pins[s.host]; c.Required && (!ok || !installed(s.dir, p)) {
			return false
		}
	}
	return true
}

func (s *setup) status() mobile.SetupStatus {
	out := mobile.SetupStatus{State: "ready", Accel: detectAccel(), FreeBytes: int64(freeDisk(s.dir)), LicenseURL: LicenseURL, Components: []mobile.SetupComponent{}}
	if !supported(s.host) {
		out.State = "unsupported"
		out.Error = "The Android emulator does not run on " + s.host + ". It needs Windows, Linux or macOS on a 64-bit Intel/AMD processor, or a Mac with Apple silicon."
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var biggest int64
	missingRequired, failed := false, false
	for _, c := range components {
		p := c.Pins[s.host]
		sc := mobile.SetupComponent{ID: c.ID, Name: c.Name, Version: c.Version, SizeBytes: p.Size, License: c.License, Required: c.Required, State: "missing"}
		pr := s.parts[c.ID]
		switch {
		case installed(s.dir, p):
			sc.State, sc.DoneBytes = "ready", p.Size
		case pr != nil && pr.state != "":
			sc.State, sc.DoneBytes, sc.Error = pr.state, pr.done, pr.err
		default:
			if st, err := os.Stat(s.archivePath(p) + ".part"); err == nil {
				sc.DoneBytes = st.Size() // a cancelled download carries on from here
			}
		}
		if sc.State != "ready" {
			out.NeedBytes += p.Unpacked
			biggest = max(biggest, p.Size)
			missingRequired = missingRequired || c.Required
			failed = failed || (sc.State == "error" && c.Required)
		}
		out.Components = append(out.Components, sc)
	}
	out.NeedBytes += biggest // the archive sits next to what is unpacked from it
	switch {
	case s.running != nil:
		out.State = "installing"
	case failed:
		out.State, out.Error = "error", s.err
	case missingRequired:
		out.State = "missing"
	}
	if out.State == "ready" {
		out.Error = s.err // an optional part failed; the emulator still works
	}
	return out
}

func (s *setup) start(parent context.Context, accept bool) error {
	st := s.status()
	switch st.State {
	case "unsupported":
		return errors.New(st.Error)
	case "installing":
		return nil
	}
	var todo []component
	for i, c := range st.Components {
		if c.State == "ready" {
			continue
		}
		if c.License != "" && !accept {
			return ErrLicense
		}
		todo = append(todo, components[i])
	}
	if len(todo) == 0 {
		return nil
	}
	if st.FreeBytes < st.NeedBytes {
		return fmt.Errorf("not enough disk space: %s needed, %s free in %s", human(st.NeedBytes), human(st.FreeBytes), s.dir)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, "downloads"), 0o755); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	s.cancel, s.running, s.err = cancel, done, ""
	s.parts = map[string]*progress{}
	go func() {
		defer cancel()
		first := ""
		for _, c := range todo {
			err := s.install(ctx, c)
			if err == nil {
				continue
			}
			if ctx.Err() != nil {
				s.set(c.ID, "", 0, "")
				break
			}
			s.logf("[mobile] setup: %s: %v", c.Name, err)
			s.set(c.ID, "error", 0, err.Error())
			if first == "" {
				first = c.Name + ": " + err.Error()
			}
		}
		s.mu.Lock()
		s.err, s.running, s.cancel = first, nil, nil
		s.mu.Unlock()
		close(done)
	}()
	return nil
}

func (s *setup) stop() {
	s.mu.Lock()
	cancel, running := s.cancel, s.running
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-running
	}
}

func (s *setup) set(id, state string, done int64, msg string) {
	s.mu.Lock()
	s.parts[id] = &progress{state: state, done: done, err: msg}
	s.mu.Unlock()
}

func (s *setup) install(ctx context.Context, c component) error {
	p := c.Pins[s.host]
	arc := s.archivePath(p)
	s.set(c.ID, "downloading", 0, "")
	if err := s.download(ctx, c.ID, p, arc); err != nil {
		return err
	}
	s.set(c.ID, "extracting", p.Size, "")
	dest := filepath.Join(s.dir, filepath.FromSlash(p.Dest))
	tmp := dest + ".new"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := unpack(ctx, arc, tmp, p); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(tmp, filepath.FromSlash(p.Check))); err != nil {
		return fmt.Errorf("the download lacks %s", p.Check)
	}
	m, _ := json.Marshal(marker{Sum: p.Sum})
	if err := os.WriteFile(filepath.Join(tmp, markerFile), m, 0o644); err != nil {
		return err
	}
	if err := swapDir(ctx, tmp, dest); err != nil {
		return err
	}
	_ = os.Remove(arc)
	s.set(c.ID, "", 0, "")
	s.logf("[mobile] setup: %s %s is ready", c.Name, c.Version)
	return nil
}

// swapDir puts the finished folder in place. Virus scanners on Windows hold
// fresh files open for a moment, so the rename is retried.
func swapDir(ctx context.Context, tmp, dest string) error {
	old := dest + ".old"
	var err error
	for i := 0; i < 40; i++ {
		if err = os.RemoveAll(old); err == nil {
			if _, e := os.Stat(dest); e == nil {
				err = os.Rename(dest, old)
			}
			if err == nil {
				if err = os.Rename(tmp, dest); err == nil {
					_ = os.RemoveAll(old)
					return nil
				}
				_ = os.Rename(old, dest)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return err
}

func hashOf(sum string) (hash.Hash, string, error) {
	algo, want, _ := strings.Cut(sum, ":")
	switch algo {
	case "sha1":
		return sha1.New(), want, nil
	case "sha256":
		return sha256.New(), want, nil
	}
	return nil, "", errors.New("unknown checksum type " + algo)
}

func verify(ctx context.Context, file string, p pin) error {
	h, want, err := hashOf(p.Sum)
	if err != nil {
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.CopyBuffer(h, ctxReader{ctx, f}, make([]byte, 1<<20))
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); n != p.Size || got != want {
		return errBadSum
	}
	return nil
}

var errBadSum = errors.New("the downloaded file does not match its pinned checksum")

// download fetches p into file, carrying on from an earlier partial download.
func (s *setup) download(ctx context.Context, id string, p pin, file string) error {
	if verify(ctx, file, p) == nil {
		return nil
	}
	part := file + ".part"
	fresh := false
	for {
		if err := s.fetchAll(ctx, id, p, part); err != nil {
			return err
		}
		s.set(id, "extracting", p.Size, "") // checking the sum belongs to the second half
		err := verify(ctx, part, p)
		if err == nil {
			return os.Rename(part, file)
		}
		_ = os.Remove(part)
		if fresh || !errors.Is(err, errBadSum) {
			return err
		}
		fresh = true // the partial file may have been damaged: once more from the start
		s.set(id, "downloading", 0, "")
	}
}

func (s *setup) fetchAll(ctx context.Context, id string, p pin, part string) error {
	idle := 0
	for {
		n, err := s.fetch(ctx, id, p, part)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var he httpStatusError
		if errors.As(err, &he) && he >= 400 && he < 500 && he != 408 && he != 429 {
			return err
		}
		if n > 0 {
			idle = 0
		}
		if idle++; idle > downloadTries {
			return fmt.Errorf("download failed: %w", err)
		}
		wait := min(time.Duration(idle)*2*time.Second, 20*time.Second)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

type httpStatusError int

func (e httpStatusError) Error() string { return fmt.Sprintf("the server answered HTTP %d", int(e)) }

// fetch runs one request and returns how many bytes it added.
func (s *setup) fetch(ctx context.Context, id string, p pin, part string) (int64, error) {
	f, err := os.OpenFile(part, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	have, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	if have > p.Size {
		have = 0
	}
	if have == p.Size {
		return 0, nil
	}
	url := p.URL
	if s.rewrite != nil {
		url = s.rewrite(url)
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		have = 0
	case http.StatusPartialContent:
		var from int64
		if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-", &from); err != nil || from != have {
			return 0, errors.New("the server sent the wrong part of the file")
		}
	default:
		return 0, httpStatusError(resp.StatusCode)
	}
	if err := f.Truncate(have); err != nil {
		return 0, err
	}
	if _, err := f.Seek(have, io.SeekStart); err != nil {
		return 0, err
	}
	stall := time.AfterFunc(stallTimeout, cancel)
	defer stall.Stop()
	buf := make([]byte, 256<<10)
	var added int64
	s.set(id, "downloading", have, "")
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(stallTimeout)
			if have+added+int64(n) > p.Size {
				return added, errors.New("the server sent more than expected")
			}
			if _, e := f.Write(buf[:n]); e != nil {
				return added, e
			}
			added += int64(n)
			s.set(id, "downloading", have+added, "")
		}
		if err == io.EOF {
			if have+added < p.Size {
				return added, io.ErrUnexpectedEOF
			}
			return added, nil
		}
		if err != nil {
			if ctx.Err() == nil && rctx.Err() != nil {
				err = &net.OpError{Op: "read", Err: errors.New("the download stalled")}
			}
			return added, err
		}
	}
}

func human(n int64) string {
	if n >= 1<<30 {
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	}
	return fmt.Sprintf("%d MB", n>>20)
}
