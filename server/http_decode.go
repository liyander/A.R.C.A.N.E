package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"regexp"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// decodedBodyMax bounds what a decoded proof body may grow to: compressed
// responses are small on the wire but a zip bomb is not.
const decodedBodyMax = 4 << 20

var contentEncodingRe = regexp.MustCompile(`(?im)^content-encoding:[ \t]*([^\r\n]*[^\s])[ \t]*\r?$`)

// decodeHTTPBody undoes the Content-Encoding of a captured body (gzip,
// deflate, br, zstd), so proof shown in reports, rendered to screenshots and
// searched for indicators is the text the server sent and not compressed
// bytes. The header line is kept and marked as decoded. A body that does not
// decode is returned unchanged; a truncated capture keeps what decoded.
func decodeHTTPBody(head, body string) (string, string) {
	m := contentEncodingRe.FindStringSubmatchIndex(head)
	if m == nil || body == "" {
		return head, body
	}
	value := strings.TrimSpace(head[m[2]:m[3]])
	if strings.Contains(strings.ToLower(value), "decoded") {
		return head, body
	}
	encs := strings.Split(strings.ToLower(value), ",")
	data := []byte(body)
	// Encodings are listed in the order they were applied: undo them backwards.
	for i := len(encs) - 1; i >= 0; i-- {
		out, ok := decodeOne(strings.TrimSpace(encs[i]), data)
		if !ok {
			return head, body
		}
		data = out
	}
	head = head[:m[3]] + " (decoded by ARCANE)" + head[m[3]:]
	return head, string(data)
}

func decodeOne(enc string, data []byte) ([]byte, bool) {
	var r io.Reader
	switch enc {
	case "", "identity":
		return data, true
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		r = zr
	case "deflate":
		// "deflate" is zlib-wrapped by the spec, raw DEFLATE in practice too.
		if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
			defer zr.Close()
			r = zr
		} else {
			fr := flate.NewReader(bytes.NewReader(data))
			defer fr.Close()
			r = fr
		}
	case "br":
		r = brotli.NewReader(bytes.NewReader(data))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderMaxMemory(decodedBodyMax*2))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		r = zr
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, decodedBodyMax))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

// decodeHTTPMessage is decodeHTTPBody for a raw head+body message.
func decodeHTTPMessage(raw string) string {
	head, body := splitRaw(raw)
	if body == "" {
		return raw
	}
	h, b := decodeHTTPBody(head, body)
	if h == head {
		return raw
	}
	return h + "\n\n" + b
}
