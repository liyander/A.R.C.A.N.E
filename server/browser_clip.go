package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Proof clips: every tab keeps its last few seconds of screencast frames, so
// when an exploit fires the moments before and after it can be saved as a
// short animated GIF beside the proof screenshot. Nobody has to have been
// watching: without viewers the screencast runs lighter (smaller, every other
// paint), and a page that does not change sends no frames at all.

const (
	castOff        = 0
	castBackground = 1
	castLive       = 2

	clipBefore    = 5 * time.Second
	clipAfter     = 1500 * time.Millisecond
	clipKeep      = 8 * time.Second
	clipMaxFrames = 40
	clipWidth     = 640
)

type ringFrame struct {
	at   time.Time
	data []byte
}

// setCast (re)starts the tab's screencast for the given mode.
func (t *browserTab) setCast(mode int) {
	t.mu.Lock()
	if t.castMode == mode {
		t.mu.Unlock()
		return
	}
	was := t.castMode
	t.castMode = mode
	t.mu.Unlock()
	if t.ctx.Err() != nil {
		return
	}
	_ = chromedp.Do(t.ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
		if was != castOff {
			if _, err := cdp.Call(ctx, tg, page.StopScreencast, cdp.Empty{}); err != nil {
				return err
			}
		}
		if mode == castOff {
			return nil
		}
		q, w, h, nth := liveJPEGQ, int64(browserViewW), int64(browserViewH), int64(1)
		if mode == castBackground {
			q, w, h, nth = 45, 960, 600, 2
		}
		_, err := cdp.Call(ctx, tg, page.StartScreencast, page.StartScreencastParams{
			Format: page.StartScreencastFormatJpeg, Quality: &q, MaxWidth: w, MaxHeight: h, EveryNthFrame: nth})
		return err
	}))
}

// recordFrame keeps a frame in the ring. Called with t.mu held.
func (t *browserTab) recordFrameLocked(data []byte, at time.Time) {
	t.ring = append(t.ring, ringFrame{at: at, data: data})
	cut := 0
	for cut < len(t.ring) && at.Sub(t.ring[cut].at) > clipKeep {
		cut++
	}
	if len(t.ring)-cut > 150 {
		cut = len(t.ring) - 150
	}
	if cut > 0 {
		t.ring = append(t.ring[:0:0], t.ring[cut:]...)
	}
}

// proofClip saves the frames around `at` as a GIF under evidence/clips and
// returns its URL, or "" when there is too little to show.
func (t *browserTab) proofClip(evidenceDir string, at time.Time) string {
	time.Sleep(time.Until(at.Add(clipAfter)))
	t.mu.Lock()
	var frames []ringFrame
	for _, f := range t.ring {
		if !f.at.Before(at.Add(-clipBefore)) && !f.at.After(at.Add(clipAfter)) {
			frames = append(frames, f)
		}
	}
	t.mu.Unlock()
	if len(frames) < 3 {
		return ""
	}
	if len(frames) > clipMaxFrames { // keep an even spread, always the last
		picked := make([]ringFrame, 0, clipMaxFrames)
		for i := 0; i < clipMaxFrames; i++ {
			picked = append(picked, frames[i*(len(frames)-1)/(clipMaxFrames-1)])
		}
		frames = picked
	}
	data, err := encodeClip(frames)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	name := hex.EncodeToString(sum[:]) + ".gif"
	dir := filepath.Join(evidenceDir, "clips")
	if os.MkdirAll(dir, 0o755) != nil || os.WriteFile(filepath.Join(dir, name), data, 0o644) != nil {
		return ""
	}
	return "/api/evidence/clips/" + name
}

func encodeClip(frames []ringFrame) ([]byte, error) {
	out := &gif.GIF{LoopCount: 0}
	for i, f := range frames {
		src, err := jpeg.Decode(bytes.NewReader(f.data))
		if err != nil {
			continue
		}
		b := src.Bounds()
		w, h := b.Dx(), b.Dy()
		if w > clipWidth {
			h = h * clipWidth / w
			w = clipWidth
		}
		dst := image.NewPaletted(image.Rect(0, 0, w, h), palette.Plan9)
		lut := clipLUT()
		ycc, _ := src.(*image.YCbCr)
		for y := 0; y < h; y++ { // nearest-neighbour scale straight into the palette
			sy := b.Min.Y + y*b.Dy()/h
			row := dst.Pix[y*dst.Stride:]
			for x := 0; x < w; x++ {
				sx := b.Min.X + x*b.Dx()/w
				var r, g, bl uint8
				if ycc != nil {
					yi, ci := ycc.YOffset(sx, sy), ycc.COffset(sx, sy)
					r, g, bl = color.YCbCrToRGB(ycc.Y[yi], ycc.Cb[ci], ycc.Cr[ci])
				} else {
					r32, g32, b32, _ := src.At(sx, sy).RGBA()
					r, g, bl = uint8(r32>>8), uint8(g32>>8), uint8(b32>>8)
				}
				row[x] = lut[int(r>>4)<<8|int(g>>4)<<4|int(bl>>4)]
			}
		}
		delay := 10 // hundredths of a second
		if i+1 < len(frames) {
			delay = int(frames[i+1].at.Sub(f.at) / (10 * time.Millisecond))
		} else {
			delay = 150 // hold the result
		}
		delay = max(4, min(delay, 200))
		out.Image = append(out.Image, dst)
		out.Delay = append(out.Delay, delay)
	}
	if len(out.Image) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var (
	clipLUTOnce sync.Once
	clipLUTVal  [4096]uint8
)

// clipLUT maps a colour (4 bits a channel) to its nearest Plan 9 palette
// index, so encoding a frame is a table lookup per pixel, not a search.
func clipLUT() *[4096]uint8 {
	clipLUTOnce.Do(func() {
		pal := color.Palette(palette.Plan9)
		for i := range clipLUTVal {
			r, g, b := uint8(i>>8)<<4|8, uint8(i>>4&15)<<4|8, uint8(i&15)<<4|8
			clipLUTVal[i] = uint8(pal.Index(color.RGBA{r, g, b, 255}))
		}
	})
	return &clipLUTVal
}

var clipNameRe = regexp.MustCompile(`^[0-9a-f]{64}\.gif$`)

func (s *Server) evidenceClipAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !clipNameRe.MatchString(name) {
		writeErr(w, 404, "not found")
		return
	}
	f, err := os.Open(filepath.Join(s.m.dir, "evidence", "clips", name))
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = io.Copy(w, f)
}
