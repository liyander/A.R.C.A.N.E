package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// rpcClient speaks gRPC to the emulator's own control endpoint: HTTP/2 without
// TLS on loopback, with the bearer token the emulator generated for this run.
type rpcClient struct {
	base  string
	token string
	hc    *http.Client
	tr    *http.Transport
}

const maxRPCMessage = 64 << 20

func newRPCClient(addr, token string) *rpcClient {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols: p,
		Proxy:     nil, // never through a system proxy
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     8 << 20,
			MaxReceiveBufferPerConnection: 16 << 20,
		},
	}
	return &rpcClient{base: "http://" + addr, token: token, tr: tr, hc: &http.Client{Transport: tr}}
}

func (c *rpcClient) close() { c.tr.CloseIdleConnections() }

type rpcError struct {
	Method, Message string
	Code            int
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("emulator %s failed (%d): %s", e.Method, e.Code, e.Message)
}

func (c *rpcClient) start(ctx context.Context, method string, req []byte) (*http.Response, error) {
	body := make([]byte, 5, 5+len(req))
	binary.BigEndian.PutUint32(body[1:], uint32(len(req)))
	body = append(body, req...)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+method, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("Te", "trailers")
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, &rpcError{Method: method, Code: resp.StatusCode, Message: "HTTP " + resp.Status}
	}
	if err := grpcStatus(method, resp.Header); err != nil { // trailers-only answer
		resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

func grpcStatus(method string, h http.Header) error {
	s := h.Get("Grpc-Status")
	if s == "" || s == "0" {
		return nil
	}
	code, _ := strconv.Atoi(s)
	msg := h.Get("Grpc-Message")
	if u, err := url.PathUnescape(msg); err == nil {
		msg = u
	}
	return &rpcError{Method: method, Code: code, Message: msg}
}

// readMessage reads one length-prefixed message into buf when it fits.
func readMessage(r io.Reader, buf []byte) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(h[1:]))
	if h[0] != 0 || n > maxRPCMessage {
		return nil, errProto
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	_, err := io.ReadFull(r, buf)
	return buf, err
}

// call makes a unary request, bounded in time.
func (c *rpcClient) call(ctx context.Context, method string, req []byte, limit time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	resp, err := c.start(ctx, method, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	msg, err := readMessage(resp.Body, nil)
	if err != nil && err != io.EOF {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, resp.Body) // trailers arrive after the body
	if err := grpcStatus(method, resp.Trailer); err != nil {
		return nil, err
	}
	return msg, nil
}

// stream calls each for every message until the stream or ctx ends. The slice
// passed to each is reused.
func (c *rpcClient) stream(ctx context.Context, method string, req []byte, each func([]byte) error) error {
	resp, err := c.start(ctx, method, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var buf []byte
	for {
		buf, err = readMessage(resp.Body, buf)
		if err == io.EOF {
			return grpcStatus(method, resp.Trailer)
		}
		if err != nil {
			return err
		}
		if err := each(buf); err != nil {
			return err
		}
	}
}
