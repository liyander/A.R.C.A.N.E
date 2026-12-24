package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Live view: the operator watches an agent's tab as an MJPEG stream (an <img>
// can show it, no player needed) and can take over with clicks and typing.
// The browser sends a frame only when the page changes, and only while
// someone is watching; the stream caps at 20 frames a second.

const (
	liveFrameGap   = 50 * time.Millisecond
	liveKeepalive  = 15 * time.Second
	liveJPEGQ      = int64(60)
	liveFrameStale = 2 * time.Second
)

func (t *browserTab) addViewer() {
	t.mu.Lock()
	t.viewers++
	t.casting = true
	t.mu.Unlock()
	t.setCast(castLive)
}

func (t *browserTab) removeViewer() {
	t.mu.Lock()
	t.viewers--
	stop := t.viewers <= 0 && t.casting
	if t.viewers < 0 {
		t.viewers = 0
	}
	if stop {
		t.casting = false
	}
	t.mu.Unlock()
	if stop && t.ctx.Err() == nil {
		t.setCast(castBackground) // back to the light screencast that feeds proof clips
	}
}

// grab returns a recent frame, capturing one when the screencast has not sent
// anything lately (a page that does not change sends no frames).
func (t *browserTab) grab(ctx context.Context) []byte {
	t.mu.Lock()
	f, at := t.frame, t.frameAt
	t.mu.Unlock()
	if f != nil && time.Since(at) < liveFrameStale {
		return f
	}
	q := liveJPEGQ
	var img []byte
	_ = t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		r, err := cdp.Call(ctx, tg, page.CaptureScreenshot, page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatJpeg, Quality: &q})
		img = r.Data
		return err
	})
	if img == nil {
		return f
	}
	t.mu.Lock()
	if t.frameAt.Before(time.Now().Add(-liveFrameStale)) {
		t.frame, t.frameAt = img, time.Now()
	}
	t.mu.Unlock()
	return img
}

func (s *Server) browserTabsAPI(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	writeJSON(w, 200, map[string]any{"tabs": browserTabs(taskID), "available": findBrowser() != ""})
}

func (s *Server) browserFrameAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupBrowserTab(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no such browser tab")
		return
	}
	img := t.grab(r.Context())
	if img == nil {
		writeErr(w, 503, "no frame yet")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(img)
}

func (s *Server) browserStreamAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupBrowserTab(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no such browser tab")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=arcaneframe")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	send := func(img []byte) error {
		if img == nil {
			return nil
		}
		if _, err := fmt.Fprintf(w, "--arcaneframe\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(img)); err != nil {
			return err
		}
		if _, err := w.Write(img); err != nil {
			return err
		}
		if _, err := w.Write([]byte("\r\n")); err != nil {
			return err
		}
		return rc.Flush()
	}
	t.addViewer()
	defer t.removeViewer()
	if send(t.grab(r.Context())) != nil {
		return
	}
	last := time.Now()
	for {
		t.mu.Lock()
		wake := t.frameWake
		t.mu.Unlock()
		select {
		case <-r.Context().Done():
			return
		case <-t.ctx.Done():
			return
		case <-wake:
		case <-time.After(liveKeepalive):
		}
		if gap := liveFrameGap - time.Since(last); gap > 0 {
			time.Sleep(gap) // frames that arrive meanwhile collapse into the newest
		}
		t.mu.Lock()
		img := t.frame
		t.mu.Unlock()
		if send(img) != nil {
			return
		}
		last = time.Now()
	}
}

// browserInput is one operator action on a live tab. x and y are fractions of
// the frame (0..1), so the client does not need to know the page size.
type browserInput struct {
	Type  string  `json:"type"` // click, dblclick, move, type, key, scroll, navigate, back, reload
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Text  string  `json:"text"`
	Key   string  `json:"key"`
	URL   string  `json:"url"`
	DX    float64 `json:"dx"`
	DY    float64 `json:"dy"`
	Count int     `json:"count"` // click: the click count of this press (2 = second click of a double-click)
}

// applyBrowserInput performs one operator action. Navigation is started, not
// waited for: the live view shows the page loading.
func (s *Server) applyBrowserInput(ctx context.Context, t *browserTab, in browserInput) error {
	t.mu.Lock()
	vw, vh := t.frameW, t.frameH
	t.mu.Unlock()
	if vw <= 0 || vh <= 0 {
		vw, vh = browserViewW, browserViewH
	}
	x, y := clampUnit(in.X)*vw, clampUnit(in.Y)*vh
	mouse := func(ctx context.Context, tg *chromedp.Target, kind string, buttons, count int) error {
		p := map[string]any{"type": kind, "x": x, "y": y}
		if kind != "mouseMoved" {
			p["button"], p["clickCount"] = "left", count
		}
		if buttons != 0 {
			p["buttons"] = buttons
		}
		return tg.Call(ctx, "Input.dispatchMouseEvent", p, nil)
	}
	t.recordStep(ctx, in) // before the action: a click is recorded by what it lands on
	var err error
	note := ""
	switch in.Type {
	case "move":
		return t.run(ctx, 3*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			return mouse(ctx, tg, "mouseMoved", 0, 0)
		})
	case "click", "dblclick":
		count := 1
		if in.Type == "dblclick" {
			count = 2
		}
		err = t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			if err := mouse(ctx, tg, "mouseMoved", 0, 0); err != nil {
				return err
			}
			if in.Type == "click" && in.Count > 1 {
				// the second press of a double-click the client already sent the first of
				c := min(in.Count, 3)
				if err := mouse(ctx, tg, "mousePressed", 1, c); err != nil {
					return err
				}
				return mouse(ctx, tg, "mouseReleased", 0, c)
			}
			for c := 1; c <= count; c++ {
				if err := mouse(ctx, tg, "mousePressed", 1, c); err != nil {
					return err
				}
				if err := mouse(ctx, tg, "mouseReleased", 0, c); err != nil {
					return err
				}
			}
			return nil
		})
		note = fmt.Sprintf("clicked at %.0f,%.0f", x, y)
	case "type":
		err = t.run(ctx, 20*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			return tg.Call(ctx, "Input.insertText", map[string]any{"text": in.Text}, nil)
		})
		note = fmt.Sprintf("typed %d characters", len([]rune(in.Text)))
	case "key":
		err = t.pressKey(ctx, in.Key)
		note = "pressed " + in.Key
	case "scroll":
		// Raw call: the typed params drop a zero deltaX, and Chrome then
		// rejects the wheel event ("'deltaX' and 'deltaY' are expected").
		return t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			return tg.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
				"type": "mouseWheel", "x": x, "y": y,
				"deltaX": clampDelta(in.DX), "deltaY": clampDelta(in.DY)}, nil)
		})
	case "navigate":
		if err = s.browserURLAllowed(in.URL); err == nil {
			err = t.run(ctx, 10*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
				return tg.Call(ctx, "Page.navigate", map[string]any{"url": in.URL}, nil)
			})
		}
		note = "opened " + in.URL
	case "back":
		err = t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			_, err := evalJS[bool](ctx, tg, `(history.back(), true)`)
			return err
		})
		note = "went back"
	case "reload":
		err = t.run(ctx, 5*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
			return tg.Call(ctx, "Page.reload", map[string]any{}, nil)
		})
		note = "reloaded"
	default:
		return errBadInput
	}
	if err != nil {
		return err
	}
	if note != "" {
		t.addEvent("operator", "the operator "+note) // the agent sees it in its next step
	}
	t.touch()
	return nil
}

var errBadInput = errors.New("type must be click, dblclick, move, type, key, scroll, navigate, back or reload")

func (s *Server) browserInputAPI(w http.ResponseWriter, r *http.Request) {
	t := lookupBrowserTab(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no such browser tab")
		return
	}
	var in browserInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.applyBrowserInput(r.Context(), t, in); err != nil {
		if errors.Is(err, errBadInput) {
			writeErr(w, 400, err.Error())
		} else {
			writeErr(w, 502, browserErr(err))
		}
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) browserCloseAPI(w http.ResponseWriter, r *http.Request) {
	if !closeBrowserTab(r.PathValue("id")) {
		writeErr(w, 404, "no such browser tab")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func clampUnit(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// clampDelta bounds one wheel step so a runaway client cannot jump pages.
func clampDelta(d float64) float64 {
	return math.Max(-3000, math.Min(3000, d))
}
