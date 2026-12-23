package device

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ARCANE talks to the emulator's adbd directly over the emulator's own
// loopback port instead of through an adb server. A server would look for USB
// phones, network devices and other emulators; this connection can only ever
// reach the one process ARCANE started.

const (
	adbCNXN = 0x4e584e43
	adbAUTH = 0x48545541
	adbOPEN = 0x4e45504f
	adbOKAY = 0x59414b4f
	adbCLSE = 0x45534c43
	adbWRTE = 0x45545257

	adbVersion    = 0x01000001 // from here on payload checksums are not needed
	adbMaxPayload = 1 << 20
	adbFeatures   = "shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir"

	adbAuthToken  = 1
	adbAuthSign   = 2
	adbAuthPubkey = 3
)

var errADBClosed = errors.New("the connection to the emulator closed")

type adbConn struct {
	c       net.Conn
	banner  string
	maxData int
	sums    bool // peer wants payload checksums

	wmu sync.Mutex // one packet at a time on the wire

	mu      sync.Mutex
	streams map[uint32]*adbStream
	next    uint32
	err     error
	heard   time.Time // when the last packet came in
	done    chan struct{}
}

type adbStream struct {
	c      *adbConn
	id     uint32
	remote uint32
	opened chan struct{} // closed on the first OKAY or on failure
	ack    chan struct{} // one token per OKAY after a write
	more   chan struct{} // signals that queue has grown
	queue  [][]byte      // received and not read yet; guarded by adbConn.mu
	closed chan struct{}
	once   sync.Once
	ok     bool
	rest   []byte
}

func dialADB(ctx context.Context, addr string, key *rsa.PrivateKey) (*adbConn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return nil, fmt.Errorf("refusing to use a device at %q", addr)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := &adbConn{c: nc, maxData: 4096, sums: true, streams: map[uint32]*adbStream{}, done: make(chan struct{})}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	err = c.handshake(key)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	go c.loop()
	return c, nil
}

func (c *adbConn) handshake(key *rsa.PrivateKey) error {
	_ = c.c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := c.send(adbCNXN, adbVersion, adbMaxPayload, []byte("host::features="+adbFeatures)); err != nil {
		return err
	}
	signed := false
	for {
		cmd, a0, a1, data, err := c.recv()
		if err != nil {
			return err
		}
		switch cmd {
		case adbCNXN:
			c.sums = a0 < adbVersion
			c.maxData = min(int(a1), adbMaxPayload)
			c.banner = strings.TrimRight(string(data), "\x00")
			return nil
		case adbAUTH:
			if a0 != adbAuthToken || key == nil {
				return errors.New("the emulator asked for an unknown kind of authentication")
			}
			if signed {
				// The image does not know the key yet; offer it (userdebug images accept it).
				if err := c.send(adbAUTH, adbAuthPubkey, 0, append(adbPublicKey(&key.PublicKey), 0)); err != nil {
					return err
				}
				continue
			}
			signed = true
			sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, data)
			if err != nil {
				return err
			}
			if err := c.send(adbAUTH, adbAuthSign, 0, sig); err != nil {
				return err
			}
		default:
			return errors.New("unexpected answer from the emulator")
		}
	}
}

func (c *adbConn) send(cmd, a0, a1 uint32, data []byte) error {
	var sum uint32
	if c.sums {
		for _, b := range data {
			sum += uint32(b)
		}
	}
	pkt := make([]byte, 24, 24+len(data))
	for i, v := range []uint32{cmd, a0, a1, uint32(len(data)), sum, cmd ^ 0xffffffff} {
		binary.LittleEndian.PutUint32(pkt[i*4:], v)
	}
	pkt = append(pkt, data...)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.c.Write(pkt)
	return err
}

func (c *adbConn) recv() (cmd, a0, a1 uint32, data []byte, err error) {
	var h [24]byte
	if _, err = io.ReadFull(c.c, h[:]); err != nil {
		return
	}
	f := func(i int) uint32 { return binary.LittleEndian.Uint32(h[i*4:]) }
	cmd, a0, a1 = f(0), f(1), f(2)
	n := f(3)
	if f(5) != cmd^0xffffffff || n > adbMaxPayload+1024 {
		err = errors.New("malformed packet from the emulator")
		return
	}
	if n > 0 {
		data = make([]byte, n)
		_, err = io.ReadFull(c.c, data)
	}
	return
}

func (c *adbConn) loop() {
	var err error
	for {
		var cmd, a0, a1 uint32
		var data []byte
		cmd, a0, a1, data, err = c.recv()
		if err != nil {
			break
		}
		c.mu.Lock()
		c.heard = time.Now()
		s := c.streams[a1]
		if s != nil && cmd == adbWRTE {
			// Never wait for the reader here: that would stop every other stream.
			// The peer waits for our OKAY, so the queue stays short.
			s.queue = append(s.queue, data)
		}
		c.mu.Unlock()
		if s == nil {
			if cmd == adbWRTE { // for a stream we already closed
				_ = c.send(adbCLSE, a1, a0, nil)
			}
			continue
		}
		switch cmd {
		case adbOKAY:
			if !s.ok {
				s.remote, s.ok = a0, true
				close(s.opened)
				continue
			}
			select {
			case s.ack <- struct{}{}:
			default:
			}
		case adbWRTE:
			select {
			case s.more <- struct{}{}:
			default:
			}
		case adbCLSE:
			s.finish()
		}
	}
	c.fail(err)
}

func (c *adbConn) fail(err error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		err = errADBClosed
	}
	c.err = err
	streams := c.streams
	c.streams = map[uint32]*adbStream{}
	c.mu.Unlock()
	c.c.Close()
	for _, s := range streams {
		s.once.Do(func() { close(s.closed) })
	}
	close(c.done)
}

func (c *adbConn) close() { c.fail(errADBClosed) }

func (c *adbConn) alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// open starts a device service, such as "shell,v2,raw:id" or "localabstract:x".
func (c *adbConn) open(ctx context.Context, service string) (*adbStream, error) {
	if len(service)+1 > c.maxData {
		return nil, errors.New("the command is too long")
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil, c.err
	}
	c.next++
	s := &adbStream{c: c, id: c.next, opened: make(chan struct{}), ack: make(chan struct{}, 1), more: make(chan struct{}, 1), closed: make(chan struct{})}
	c.streams[s.id] = s
	c.mu.Unlock()
	began := time.Now()
	if err := c.send(adbOPEN, s.id, 0, append([]byte(service), 0)); err != nil {
		c.fail(err)
		return nil, err
	}
	select {
	case <-s.opened:
		return s, nil
	case <-s.closed:
		if !c.alive() {
			return nil, errADBClosed
		}
		name, _, _ := strings.Cut(service, ":")
		return nil, fmt.Errorf("the device refused %s", name)
	case <-ctx.Done():
		s.Close()
		c.mu.Lock()
		silent := c.heard.Before(began)
		c.mu.Unlock()
		if silent && time.Since(began) > adbSilence {
			c.fail(errADBClosed) // nothing came in at all: the next command connects anew
		}
		return nil, ctx.Err()
	}
}

const adbSilence = 5 * time.Second

// finish marks the stream closed by the peer; queued data can still be read.
func (s *adbStream) finish() {
	s.c.mu.Lock()
	delete(s.c.streams, s.id)
	s.c.mu.Unlock()
	s.once.Do(func() { close(s.closed) })
}

func (s *adbStream) Close() error {
	s.c.mu.Lock()
	_, live := s.c.streams[s.id]
	s.c.mu.Unlock()
	s.finish()
	if live {
		return s.c.send(adbCLSE, s.id, s.remote, nil)
	}
	return nil
}

func (s *adbStream) Read(p []byte) (int, error) {
	for len(s.rest) == 0 {
		ended := false
		select {
		case <-s.closed: // looked at first: nothing is queued after it
			ended = true
		default:
		}
		if !s.take() {
			if ended {
				if !s.c.alive() {
					return 0, errADBClosed
				}
				return 0, io.EOF
			}
			select {
			case <-s.more:
			case <-s.closed:
			}
			continue
		}
		select {
		case <-s.closed:
		default:
			if err := s.c.send(adbOKAY, s.id, s.remote, nil); err != nil {
				return 0, err
			}
		}
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

// take moves the oldest received chunk to rest.
func (s *adbStream) take() bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if len(s.queue) == 0 {
		return false
	}
	s.rest, s.queue = s.queue[0], s.queue[1:]
	return true
}

func (s *adbStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), s.c.maxData)
		if err := s.c.send(adbWRTE, s.id, s.remote, p[:n]); err != nil {
			return total, err
		}
		select {
		case <-s.ack:
		case <-s.closed:
			return total, io.ErrClosedPipe
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// ---- shell protocol v2 ----

const (
	shellStdin   = 0
	shellStdout  = 1
	shellStderr  = 2
	shellExit    = 3
	shellCloseIn = 4
)

type shellProc struct {
	s   *adbStream
	wmu sync.Mutex
}

func (c *adbConn) startShell(ctx context.Context, cmd string) (*shellProc, error) {
	s, err := c.open(ctx, "shell,v2,raw:"+cmd)
	if err != nil {
		return nil, err
	}
	return &shellProc{s: s}, nil
}

func (p *shellProc) packet(id byte, data []byte) error {
	b := make([]byte, 5, 5+len(data))
	b[0] = id
	binary.LittleEndian.PutUint32(b[1:], uint32(len(data)))
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err := p.s.Write(append(b, data...))
	return err
}

func (p *shellProc) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n := min(len(b), 64<<10)
		if err := p.packet(shellStdin, b[:n]); err != nil {
			return total, err
		}
		total += n
		b = b[n:]
	}
	return total, nil
}

func (p *shellProc) closeStdin() error { return p.packet(shellCloseIn, nil) }

// wait copies output until the command exits.
func (p *shellProc) wait(stdout, stderr io.Writer) (int, error) {
	var h [5]byte
	for {
		if _, err := io.ReadFull(p.s, h[:]); err != nil {
			if err == io.EOF {
				err = errors.New("the command ended without an exit code")
			}
			return -1, err
		}
		n := int64(binary.LittleEndian.Uint32(h[1:]))
		switch h[0] {
		case shellStdout, shellStderr:
			w := stdout
			if h[0] == shellStderr {
				w = stderr
			}
			if _, err := io.CopyN(w, p.s, n); err != nil {
				return -1, err
			}
		case shellExit:
			var b [1]byte
			if _, err := io.ReadFull(p.s, b[:]); err != nil {
				return -1, err
			}
			return int(b[0]), nil
		default:
			if _, err := io.CopyN(io.Discard, p.s, n); err != nil {
				return -1, err
			}
		}
	}
}

// capped keeps the first max bytes and drops the rest.
type capped struct {
	bytes.Buffer
	max     int
	dropped bool
}

func (b *capped) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room < len(p) {
		b.dropped = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// run executes one shell command to its end. stdin may be nil.
func (c *adbConn) run(ctx context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	p, err := c.startShell(ctx, cmd)
	if err != nil {
		return -1, err
	}
	defer p.s.Close()
	stop := context.AfterFunc(ctx, func() { p.s.Close() })
	defer stop()
	inErr := make(chan error, 1)
	if stdin != nil {
		go func() {
			_, err := io.Copy(p, stdin)
			if e := p.closeStdin(); err == nil {
				err = e
			}
			inErr <- err
		}()
	} else {
		_ = p.closeStdin()
	}
	code, err := p.wait(stdout, stderr)
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	return code, err
}

// ---- keys ----

// adbKey loads or creates ARCANE's own adb key pair in dir. The operator's
// ~/.android keys are never touched.
func adbKey(dir string) (*rsa.PrivateKey, error) {
	path := filepath.Join(dir, "adbkey")
	if b, err := os.ReadFile(path); err == nil {
		if p, _ := pem.Decode(b); p != nil {
			if k, err := x509.ParsePKCS8PrivateKey(p.Bytes); err == nil {
				if rk, ok := k.(*rsa.PrivateKey); ok && rk.Size() == 256 {
					return rk, nil
				}
			}
		}
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path+".pub", adbPublicKey(&k.PublicKey), 0o644)
}

// adbPublicKey encodes a 2048-bit key the way adbd expects it.
func adbPublicKey(k *rsa.PublicKey) []byte {
	const words = 64
	le := func(n *big.Int) []byte {
		b := n.FillBytes(make([]byte, words*4))
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return b
	}
	r32 := new(big.Int).Lsh(big.NewInt(1), 32)
	n0 := new(big.Int).ModInverse(new(big.Int).Mod(k.N, r32), r32)
	n0inv := uint32(new(big.Int).Sub(r32, n0).Uint64())
	rr := new(big.Int).Lsh(big.NewInt(1), words*32*2)
	rr.Mod(rr, k.N)
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, words)
	b = binary.LittleEndian.AppendUint32(b, n0inv)
	b = append(b, le(k.N)...)
	b = append(b, le(rr)...)
	b = binary.LittleEndian.AppendUint32(b, uint32(k.E))
	return []byte(base64.StdEncoding.EncodeToString(b) + " arcane@arcane")
}
