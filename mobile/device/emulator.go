package device

import (
	"bytes"
	"context"

	"errors"
	"fmt"
	"image"
	"image/png"
	"time"
)

// The parts of the emulator's control service (emulator_controller.proto and
// snapshot_service.proto in the emulator's lib folder) that ARCANE uses.

const (
	rpcController       = "/android.emulation.control.EmulatorController/"
	rpcSnapshots        = "/android.emulation.control.SnapshotService/"
	rpcStreamScreenshot = rpcController + "streamScreenshot"

	imgRGBA = 1

	// Failure answers can take a while when the guest is paused by a snapshot.
	rpcLimit = 10 * time.Second
)

func imageFormat(format, width int) []byte {
	var b pbuf
	b.int(1, format)
	b.int(3, width)
	return b
}

type rawImage struct {
	w, h int
	pix  []byte
	at   time.Time
}

func parseImage(msg []byte) (rawImage, error) {
	var out rawImage
	err := pbEach(msg, func(field int, n uint64, data []byte) {
		switch field {
		case 1:
			_ = pbEach(data, func(field int, n uint64, _ []byte) {
				switch field {
				case 3:
					out.w = int(n)
				case 4:
					out.h = int(n)
				}
			})
		case 4:
			out.pix = data
		case 6:
			out.at = time.UnixMicro(int64(n))
		}
	})
	if out.at.IsZero() || time.Since(out.at) < 0 || time.Since(out.at) > time.Hour {
		out.at = time.Now()
	}
	return out, err
}

// rgba copies the pixels: the message buffer is reused.
func (f rawImage) rgba() (*image.RGBA, error) {
	if f.w <= 0 || f.h <= 0 || len(f.pix) != f.w*f.h*4 {
		return nil, fmt.Errorf("unexpected image from the emulator: %dx%d, %d bytes", f.w, f.h, len(f.pix))
	}
	img := &image.RGBA{Pix: append([]byte(nil), f.pix...), Stride: f.w * 4, Rect: image.Rect(0, 0, f.w, f.h)}
	return img, nil
}

// grab reads the framebuffer once; width 0 means full size. The picture is in
// the panel's own orientation.
func (in *instance) grab(ctx context.Context, width int) (*image.RGBA, time.Time, error) {
	msg, err := in.rpc.call(ctx, rpcController+"getScreenshot", imageFormat(imgRGBA, width), rpcLimit)
	if err != nil {
		return nil, time.Time{}, err
	}
	f, err := parseImage(msg)
	if err != nil {
		return nil, time.Time{}, err
	}
	img, err := f.rgba()
	return img, f.at, err
}

// screencap is the slower route through Android itself. It is upright already.
func (in *instance) screencap(ctx context.Context) (*image.RGBA, error) {
	var out capped
	out.max = 64 << 20
	if err := in.exec(ctx, "screencap -p", nil, &out); err != nil {
		return nil, err
	}
	img, err := png.Decode(bytes.NewReader(out.Bytes()))
	if err != nil {
		return nil, err
	}
	return toRGBA(img), nil
}

// touch reports finger 0 at panel pixels x, y; up lifts it.
func (in *instance) touch(ctx context.Context, x, y int, down bool) error {
	var t pbuf
	t.int(1, x)
	t.int(2, y)
	if down {
		t.int(4, 512)
		t.int(5, 8)
	}
	t.int(7, 1) // never lifted by a timer
	var ev pbuf
	ev.bytes(1, t)
	_, err := in.rpc.call(ctx, rpcController+"sendTouch", ev, rpcLimit)
	return err
}

// keyText types printable ASCII through the emulated keyboard: the route used
// when the helper cannot run.
func (in *instance) keyText(ctx context.Context, s string) error {
	for _, r := range s {
		if (r < 0x20 || r > 0x7e) && r != '\n' && r != '\t' {
			return errors.New("only plain ASCII text can be typed right now")
		}
	}
	for len(s) > 0 {
		n := min(len(s), 256)
		var ev pbuf
		ev.str(5, s[:n])
		if _, err := in.rpc.call(ctx, rpcController+"sendKey", ev, rpcLimit); err != nil {
			return err
		}
		s = s[n:]
	}
	return nil
}

// ---- running and paused ----

const vmPaused = 3

func (in *instance) setVM(ctx context.Context, state int) error {
	var b pbuf
	b.int(1, state)
	_, err := in.rpc.call(ctx, rpcController+"setVmState", b, rpcLimit)
	return err
}

// vmState is what the virtual machine is doing; 0 when unknown.
func (in *instance) vmState(ctx context.Context) int {
	state := 0
	if msg, err := in.rpc.call(ctx, rpcController+"getVmState", nil, rpcLimit); err == nil {
		_ = pbEach(msg, func(field int, n uint64, _ []byte) {
			if field == 1 {
				state = int(n)
			}
		})
	}
	return state
}

// ---- snapshots ----

// snapshotCall saves or deletes a snapshot inside the emulator.
func (in *instance) snapshotCall(ctx context.Context, method, name string, limit time.Duration) error {
	var b pbuf
	b.str(1, name)
	msg, err := in.rpc.call(ctx, rpcSnapshots+method, b, limit)
	if err != nil {
		return err
	}
	ok, detail := false, ""
	if err := pbEach(msg, func(field int, n uint64, data []byte) {
		switch field {
		case 3:
			ok = n != 0
		case 4:
			detail = string(data)
		}
	}); err != nil {
		return err
	}
	if !ok {
		if detail = oneLine(detail); detail == "" {
			detail = "the emulator gave no reason"
		}
		return errors.New(detail)
	}
	return nil
}
