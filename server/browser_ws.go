package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
)

// The AI browser's live view runs over one WebSocket per tab: JPEG frames go
// down as binary messages the moment Chrome paints them, and the operator's
// clicks, keys and scrolls come up as JSON. One socket instead of a stream
// plus a POST per input keeps it off the browser's six-connections-per-host
// limit, which made input queue behind the console's own polling.

var browserWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 256 << 10,
	// Same host only (port may differ for the dev server): a page on another
	// site must not drive the operator's browser with the operator's cookie.
	CheckOrigin: func(r *http.Request) bool {
		o := r.Header.Get("Origin")
		if o == "" {
			return true
		}
		u, err := url.Parse(o)
		return err == nil && u.Hostname() == hostOnly(r.Host)
	},
}

func hostOnly(h string) string {
	if u, err := url.Parse("//" + h); err == nil {
		return u.Hostname()
	}
	return h
}

func (s *Server) browserWSAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupBrowserTab(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no such browser tab")
		return
	}
	conn, err := browserWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already answered
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	t.addViewer()
	defer t.removeViewer()

	// Inputs run one at a time, in arrival order, without holding up frames.
	inputs := make(chan browserInput, 64)
	go func() {
		defer cancel()
		conn.SetReadLimit(1 << 20)
		for {
			var in browserInput
			if err := conn.ReadJSON(&in); err != nil {
				return
			}
			if in.Type == "move" && len(inputs) > 8 {
				continue // drop hover moves when behind
			}
			select {
			case inputs <- in:
			case <-ctx.Done():
				return
			}
		}
	}()
	errs := make(chan string, 8)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case in := <-inputs:
				if err := s.applyBrowserInput(ctx, t, in); err != nil && ctx.Err() == nil {
					select {
					case errs <- browserErr(err):
					default:
					}
				}
			}
		}
	}()

	send := func(img []byte) error {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(websocket.BinaryMessage, img)
	}
	if img := t.grab(ctx); img != nil {
		if send(img) != nil {
			return
		}
	}
	var lastSent time.Time
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		t.mu.Lock()
		wake := t.frameWake
		t.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case msg := <-errs:
			b, _ := json.Marshal(map[string]string{"error": msg})
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if conn.WriteMessage(websocket.TextMessage, b) != nil {
				return
			}
			continue
		case <-ping.C:
			if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
				return
			}
			continue
		case <-wake:
		}
		t.mu.Lock()
		img, at := t.frame, t.frameAt
		t.mu.Unlock()
		if img == nil || !at.After(lastSent) {
			continue
		}
		if send(img) != nil { // a slow client blocks here; frames meanwhile collapse into the newest
			return
		}
		lastSent = at
	}
}
