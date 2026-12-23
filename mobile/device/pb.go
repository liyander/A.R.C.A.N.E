package device

import (
	"encoding/binary"
	"errors"
	"math"
)

// The emulator's gRPC messages used here are few and small, so they are
// written and read by hand instead of pulling in generated code.

type pbuf []byte

func (b *pbuf) tag(field, wire int) { *b = binary.AppendUvarint(*b, uint64(field)<<3|uint64(wire)) }

func (b *pbuf) uint(field int, v uint64) {
	if v == 0 {
		return // proto3 default
	}
	b.tag(field, 0)
	*b = binary.AppendUvarint(*b, v)
}

func (b *pbuf) int(field int, v int) { b.uint(field, uint64(int64(v))) }

func (b *pbuf) bytes(field int, v []byte) {
	b.tag(field, 2)
	*b = binary.AppendUvarint(*b, uint64(len(v)))
	*b = append(*b, v...)
}

func (b *pbuf) str(field int, v string) {
	if v != "" {
		b.bytes(field, []byte(v))
	}
}

func (b *pbuf) floats(field int, v ...float32) {
	var p []byte
	for _, f := range v {
		p = binary.LittleEndian.AppendUint32(p, math.Float32bits(f))
	}
	b.bytes(field, p)
}

var errProto = errors.New("malformed message from the emulator")

// pbEach calls f for every field: n holds varints and fixed values, data the
// length-delimited ones.
func pbEach(b []byte, f func(field int, n uint64, data []byte)) error {
	for len(b) > 0 {
		key, k := binary.Uvarint(b)
		if k <= 0 {
			return errProto
		}
		b = b[k:]
		field := int(key >> 3)
		switch key & 7 {
		case 0:
			v, k := binary.Uvarint(b)
			if k <= 0 {
				return errProto
			}
			b = b[k:]
			f(field, v, nil)
		case 1:
			if len(b) < 8 {
				return errProto
			}
			f(field, binary.LittleEndian.Uint64(b), nil)
			b = b[8:]
		case 2:
			l, k := binary.Uvarint(b)
			if k <= 0 || l > uint64(len(b)-k) {
				return errProto
			}
			f(field, 0, b[k:k+int(l)])
			b = b[k+int(l):]
		case 5:
			if len(b) < 4 {
				return errProto
			}
			f(field, uint64(binary.LittleEndian.Uint32(b)), nil)
			b = b[4:]
		default:
			return errProto
		}
	}
	return nil
}
