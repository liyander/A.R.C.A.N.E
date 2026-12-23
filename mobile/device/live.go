package device

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"sync"
	"time"
)

// The live view reads the emulator's framebuffer over its own control channel:
// it sends a frame only when the screen changes, already scaled. Frames are
// encoded only while someone watches, or, at a low rate, while the agent is
// working, so that a clip of the last seconds can be saved as evidence.

const (
	liveW        = 480
	liveQuality  = 70
	clipW        = 360
	clipQuality  = 60
	clipGap      = 200 * time.Millisecond
	clipKeep     = 20 * time.Second
	clipWarm     = 30 * time.Second // background capture after the last agent action
	maxClip      = 15 * time.Second
	retryStream  = 3 * time.Second
	pollFallback = 250 * time.Millisecond
)

// Frame is one JPEG of the screen, upright.
type Frame struct {
	JPEG []byte
	Seq  uint64
	At   time.Time // when the emulator drew it
	Sent time.Time // when it was ready to send
}

type live struct {
	mu      sync.Mutex
	viewers int
	warm    time.Time // background capture until then
	running bool
	cur     *Frame
	wake    chan struct{}
	ring    []Frame // reduced copies for clips
	times   []time.Time
	encode  time.Duration
}

func (l *live) init() { l.wake = make(chan struct{}) }

func (l *live) watched() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.viewers > 0
}

func (l *live) reset() {
	l.mu.Lock()
	l.cur, l.ring, l.times = nil, nil, nil
	l.mu.Unlock()
}

// LiveStats describes the running stream.
type LiveStats struct {
	FPS     float64       // over the last two seconds
	Encode  time.Duration // last frame
	Latency time.Duration // from drawn to ready to send, last frame
}

func (m *Manager) LiveStats() LiveStats {
	l := &m.live
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LiveStats{Encode: l.encode}
	n := 0
	for _, t := range l.times {
		if time.Since(t) < 2*time.Second {
			n++
		}
	}
	st.FPS = float64(n) / 2
	if l.cur != nil {
		st.Latency = l.cur.Sent.Sub(l.cur.At)
	}
	return st
}

// Watch turns the live view on until release is called.
func (m *Manager) Watch() (release func()) {
	l := &m.live
	l.mu.Lock()
	l.viewers++
	l.mu.Unlock()
	m.touch()
	m.ensureCapture()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.viewers--
			l.mu.Unlock()
			m.touch()
		})
	}
}

// Frame returns the newest frame, or nil, and a channel that closes with the next.
func (m *Manager) Frame() (*Frame, <-chan struct{}) {
	m.ensureCapture()
	l := &m.live
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cur, l.wake
}

// keepWarm records frames for clips for a while.
func (m *Manager) keepWarm() {
	l := &m.live
	l.mu.Lock()
	l.warm = time.Now().Add(clipWarm)
	l.mu.Unlock()
	m.ensureCapture()
}

type liveMode int

const (
	modeOff liveMode = iota
	modeWarm
	modeLive
)

func (l *live) mode() liveMode {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.modeLocked()
}

func (l *live) modeLocked() liveMode {
	switch {
	case l.viewers > 0:
		return modeLive
	case time.Now().Before(l.warm):
		return modeWarm
	}
	return modeOff
}

func (m *Manager) ensureCapture() {
	in, err := m.running()
	if err != nil {
		return
	}
	l := &m.live
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running || l.modeLocked() == modeOff {
		return
	}
	l.running = true
	go m.capture(in)
}

// running is ready without counting as use.
func (m *Manager) running() (*instance, error) {
	m.mu.Lock()
	in, used := m.in, m.lastUse
	m.mu.Unlock()
	if _, err := m.ready(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.lastUse = used
	m.mu.Unlock()
	return in, nil
}

func (m *Manager) capture(in *instance) {
	l := &m.live
	defer func() {
		l.mu.Lock()
		l.running = false
		l.mu.Unlock()
	}()
	for in.ctx.Err() == nil {
		switch l.mode() {
		case modeOff:
			return
		case modeWarm:
			if img, at, err := in.grab(in.ctx, clipW); err == nil {
				m.keepClipFrame(img, at)
			}
			sleep(in.ctx, clipGap)
		case modeLive:
			err := m.streamLive(in)
			if in.ctx.Err() != nil || err == nil {
				continue
			}
			// The control channel failed: use the slower route for a while.
			for until := time.Now().Add(retryStream); time.Now().Before(until) && l.mode() == modeLive && in.ctx.Err() == nil; {
				if img, err := in.screencap(in.ctx); err == nil {
					m.publish(scaleTo(img, liveW), time.Now())
				}
				sleep(in.ctx, pollFallback)
			}
		}
	}
}

var errNobodyWatches = errors.New("nobody is watching")

func (m *Manager) streamLive(in *instance) error {
	ctx, cancel := context.WithCancel(in.ctx)
	defer cancel()
	// The stream says nothing while the screen is still, so check separately
	// whether anyone is left.
	go func() {
		for sleep(ctx, 500*time.Millisecond) {
			if m.live.mode() != modeLive {
				cancel()
			}
		}
	}()
	var prev []byte
	prevRot := -1
	err := in.rpc.stream(ctx, rpcStreamScreenshot, imageFormat(imgRGBA, liveW), func(msg []byte) error {
		f, err := parseImage(msg)
		if err != nil {
			return err
		}
		rot := m.rotation()
		if rot == prevRot && bytes.Equal(prev, f.pix) {
			return nil
		}
		prev, prevRot = append(prev[:0], f.pix...), rot
		img, err := f.rgba()
		if err != nil {
			return err
		}
		m.publish(rotate(img, rot), f.at)
		return nil
	})
	if m.live.mode() != modeLive {
		return nil
	}
	if err == nil {
		err = errNobodyWatches
	}
	return err
}

func (m *Manager) rotation() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info.rotation
}

func (m *Manager) publish(img *image.RGBA, at time.Time) {
	began := time.Now()
	data := encodeJPEG(img, liveQuality)
	now := time.Now()
	l := &m.live
	l.mu.Lock()
	seq := uint64(1)
	if l.cur != nil {
		seq = l.cur.Seq + 1
	}
	l.cur = &Frame{JPEG: data, Seq: seq, At: at, Sent: now}
	l.encode = now.Sub(began)
	l.times = append(l.times, now)
	if len(l.times) > 240 {
		l.times = append(l.times[:0], l.times[120:]...)
	}
	close(l.wake)
	l.wake = make(chan struct{})
	due := len(l.ring) == 0 || at.Sub(l.ring[len(l.ring)-1].At) >= clipGap
	if due {
		l.keepLocked(Frame{JPEG: data, At: at})
	}
	l.mu.Unlock()
}

func (m *Manager) keepClipFrame(img *image.RGBA, at time.Time) {
	img = rotate(img, m.rotation())
	data := encodeJPEG(img, clipQuality)
	l := &m.live
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.ring); n > 0 && bytes.Equal(l.ring[n-1].JPEG, data) {
		return
	}
	l.keepLocked(Frame{JPEG: data, At: at})
}

func (l *live) keepLocked(f Frame) {
	l.ring = append(l.ring, f)
	cut := 0
	// The newest frame older than the window stays: it shows how the window began.
	for cut+1 < len(l.ring) && f.At.Sub(l.ring[cut+1].At) > clipKeep {
		cut++
	}
	if cut > 0 {
		l.ring = append([]Frame(nil), l.ring[cut:]...)
	}
}

// Screenshot returns the screen as PNG, in full size and upright. It reads the
// framebuffer, so it also shows windows that block screenshots on the device.
func (m *Manager) Screenshot(ctx context.Context) ([]byte, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	img, _, err := in.grab(ctx, 0)
	if err != nil {
		if img, err = in.screencap(ctx); err != nil {
			return nil, err
		}
	} else {
		img = rotate(img, m.rotation())
	}
	var b bytes.Buffer
	err = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&b, img)
	return b.Bytes(), err
}

// RecentClip returns a GIF of the last d before now.
func (m *Manager) RecentClip(ctx context.Context, d time.Duration) ([]byte, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	d = min(max(d, time.Second), maxClip)
	if img, at, err := in.grab(ctx, clipW); err == nil {
		m.keepClipFrame(img, at) // always ends with how it looks now
	}
	now := time.Now()
	l := &m.live
	l.mu.Lock()
	frames := framesSince(l.ring, now.Add(-d))
	l.mu.Unlock()
	if len(frames) == 0 {
		return nil, errors.New("no recent frames of the screen")
	}
	return encodeGIF(frames, now.Add(-d), now)
}

// framesSince keeps the frames after from, and the one that was showing then.
func framesSince(ring []Frame, from time.Time) []Frame {
	start := 0
	for start+1 < len(ring) && !ring[start+1].At.After(from) {
		start++
	}
	return append([]Frame(nil), ring[start:]...)
}

func encodeJPEG(img image.Image, q int) []byte {
	var b bytes.Buffer
	b.Grow(64 << 10)
	_ = jpeg.Encode(&b, img, &jpeg.Options{Quality: q}) // into memory: cannot fail
	return b.Bytes()
}

// rotate turns the panel's image the way the operator sees it, for a display
// rotation of r quarter turns.
func rotate(src *image.RGBA, r int) *image.RGBA {
	r &= 3
	if r == 0 {
		return src
	}
	w, h := src.Rect.Dx(), src.Rect.Dy()
	dw, dh := w, h
	if r%2 == 1 {
		dw, dh = h, w
	}
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < dh; y++ {
		for x := 0; x < dw; x++ {
			nx, ny := panelPoint(x, y, w-1, h-1, r)
			copy(dst.Pix[y*dst.Stride+x*4:][:4], src.Pix[ny*src.Stride+nx*4:][:4])
		}
	}
	return dst
}

// panelPoint maps a point of the upright view to the panel's own coordinates;
// w and h are the panel's largest coordinates.
func panelPoint(x, y, w, h, r int) (int, int) {
	switch r & 3 {
	case 1:
		return w - y, x
	case 2:
		return w - x, h - y
	case 3:
		return y, h - x
	}
	return x, y
}

// scaleTo shrinks img to the given width by averaging.
func scaleTo(img *image.RGBA, width int) *image.RGBA {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if w <= width || width <= 0 {
		return img
	}
	height := h * width / w
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		y0, y1 := y*h/height, max((y+1)*h/height, y*h/height+1)
		for x := 0; x < width; x++ {
			x0, x1 := x*w/width, max((x+1)*w/width, x*w/width+1)
			var r, g, b, n int
			for sy := y0; sy < y1; sy++ {
				row := img.Pix[sy*img.Stride:]
				for sx := x0; sx < x1; sx++ {
					r, g, b, n = r+int(row[sx*4]), g+int(row[sx*4+1]), b+int(row[sx*4+2]), n+1
				}
			}
			i := y*dst.Stride + x*4
			dst.Pix[i], dst.Pix[i+1], dst.Pix[i+2], dst.Pix[i+3] = uint8(r/n), uint8(g/n), uint8(b/n), 255
		}
	}
	return dst
}

// encodeGIF uses one palette of the most common colours for all frames. App
// screens have few flat colours, so this stays sharp without dithering.
func encodeGIF(frames []Frame, from, to time.Time) ([]byte, error) {
	var imgs []*image.RGBA
	var at []time.Time
	var size image.Point
	for _, f := range frames {
		src, err := jpeg.Decode(bytes.NewReader(f.JPEG))
		if err != nil {
			continue
		}
		img := scaleTo(toRGBA(src), clipW)
		size.X, size.Y = max(size.X, img.Rect.Dx()), max(size.Y, img.Rect.Dy())
		imgs, at = append(imgs, img), append(at, f.At)
	}
	if len(imgs) == 0 {
		return nil, errors.New("no usable frames")
	}
	pal, lut := buildPalette(imgs)
	out := &gif.GIF{Config: image.Config{ColorModel: pal, Width: size.X, Height: size.Y}}
	for i, img := range imgs {
		p := image.NewPaletted(img.Rect, pal)
		for y := 0; y < img.Rect.Dy(); y++ {
			for x := 0; x < img.Rect.Dx(); x++ {
				s := img.Pix[y*img.Stride+x*4:]
				p.Pix[y*p.Stride+x] = lut[colorKey(s[0], s[1], s[2])]
			}
		}
		begin, end := at[i], to
		if begin.Before(from) {
			begin = from
		}
		if i+1 < len(at) {
			end = at[i+1]
		}
		out.Image = append(out.Image, p)
		out.Delay = append(out.Delay, max(int(end.Sub(begin)/(10*time.Millisecond)), 2))
	}
	if n := len(out.Delay); n > 1 && out.Delay[n-1] < 100 {
		out.Delay[n-1] = 100 // rest on the last frame before looping
	}
	var b bytes.Buffer
	err := gif.EncodeAll(&b, out)
	return b.Bytes(), err
}

func colorKey(r, g, b uint8) int { return int(r>>3)<<10 | int(g>>3)<<5 | int(b>>3) }

func buildPalette(imgs []*image.RGBA) (color.Palette, []uint8) {
	type bin struct{ n, r, g, b int }
	bins := make([]bin, 1<<15)
	for _, img := range imgs {
		for i := 0; i+3 < len(img.Pix); i += 4 {
			c := &bins[colorKey(img.Pix[i], img.Pix[i+1], img.Pix[i+2])]
			c.n, c.r, c.g, c.b = c.n+1, c.r+int(img.Pix[i]), c.g+int(img.Pix[i+1]), c.b+int(img.Pix[i+2])
		}
	}
	// Repeatedly take the most common colour and play down its neighbours, so
	// that small but distinct accents get an entry too.
	weight := make([]float64, len(bins))
	for i, b := range bins {
		weight[i] = float64(b.n)
	}
	var pal color.Palette
	var chosen [][3]int
	for len(pal) < 256 {
		best := 0
		for i, w := range weight {
			if w > weight[best] {
				best = i
			}
		}
		if weight[best] <= 0 {
			break
		}
		b := bins[best]
		c := [3]int{b.r / b.n, b.g / b.n, b.b / b.n}
		chosen = append(chosen, c)
		pal = append(pal, color.RGBA{uint8(c[0]), uint8(c[1]), uint8(c[2]), 255})
		for i := range weight {
			if weight[i] > 0 {
				o := bins[i]
				if d := dist(c, [3]int{o.r / o.n, o.g / o.n, o.b / o.n}); d < 1600 {
					weight[i] *= float64(d) / 1600
				}
			}
		}
		weight[best] = 0
	}
	lut := make([]uint8, len(bins))
	for i, b := range bins {
		if b.n == 0 {
			continue
		}
		c, best := [3]int{b.r / b.n, b.g / b.n, b.b / b.n}, 1<<30
		for j, p := range chosen {
			if d := dist(c, p); d < best {
				best, lut[i] = d, uint8(j)
			}
		}
	}
	return pal, lut
}

func dist(a, b [3]int) int {
	d := 0
	for i := range a {
		d += (a[i] - b[i]) * (a[i] - b[i])
	}
	return d
}

func toRGBA(src image.Image) *image.RGBA {
	if r, ok := src.(*image.RGBA); ok && r.Rect.Min == (image.Point{}) {
		return r
	}
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	if yc, ok := src.(*image.YCbCr); ok {
		for y := 0; y < b.Dy(); y++ {
			for x := 0; x < b.Dx(); x++ {
				yi, ci := yc.YOffset(b.Min.X+x, b.Min.Y+y), yc.COffset(b.Min.X+x, b.Min.Y+y)
				r, g, bl := color.YCbCrToRGB(yc.Y[yi], yc.Cb[ci], yc.Cr[ci])
				i := y*dst.Stride + x*4
				dst.Pix[i], dst.Pix[i+1], dst.Pix[i+2], dst.Pix[i+3] = r, g, bl, 255
			}
		}
		return dst
	}
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			dst.Set(x, y, src.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return dst
}

// sleep waits for d; it returns false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
