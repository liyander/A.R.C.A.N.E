package attacker

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

type zipEntry struct {
	name string
	data []byte
}

// writeZip stores the entries uncompressed, each starting at a multiple of 4 bytes as zipalign does.
func writeZip(entries []zipEntry) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		if err := w.Flush(); err != nil {
			return nil, err
		}
		h := &zip.FileHeader{
			Name: e.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(e.data),
			CompressedSize64: uint64(len(e.data)), UncompressedSize64: uint64(len(e.data)),
			ModifiedDate: 1<<5 | 1, // 1980-01-01, so equal input gives equal bytes
		}
		// Android's alignment field: id, size, the alignment, padding.
		pad := (4 - (buf.Len()+30+len(e.name)+6)%4) % 4
		h.Extra = binary.LittleEndian.AppendUint16(h.Extra, 0xd935)
		h.Extra = binary.LittleEndian.AppendUint16(h.Extra, uint16(2+pad))
		h.Extra = binary.LittleEndian.AppendUint16(h.Extra, 4)
		h.Extra = append(h.Extra, make([]byte, pad)...)
		f, err := w.CreateRaw(h)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// signer holds the key every APK of this installation is signed with.
type signer struct {
	key  *ecdsa.PrivateKey
	cert []byte // DER
}

// loadSigner reads the key from dir, or makes one there the first time.
func loadSigner(dir string) (*signer, error) {
	file := filepath.Join(dir, "attacker-key.pem")
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return newSigner(file)
	}
	if err != nil {
		return nil, err
	}
	s := &signer{}
	for {
		var b *pem.Block
		if b, raw = pem.Decode(raw); b == nil {
			break
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			s.key, _ = k.(*ecdsa.PrivateKey)
		case "CERTIFICATE":
			s.cert = b.Bytes
		}
	}
	c, err := x509.ParseCertificate(s.cert)
	if err != nil || s.key == nil || !s.key.PublicKey.Equal(c.PublicKey) {
		return nil, fmt.Errorf("%s is damaged; delete it and a new key is made", file)
	}
	return s, nil
}

func newSigner(file string) (*signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: label},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().AddDate(30, 0, 0),
	}
	cert, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(file+".tmp", out, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(file+".tmp", file); err != nil {
		return nil, err
	}
	return &signer{key: key, cert: cert}, nil
}

// sign adds an APK Signature Scheme v2 block, which every Android from 7.0 on checks:
// https://source.android.com/docs/security/features/apksigning/v2
func (s *signer) sign(apk []byte) ([]byte, error) {
	const eocdSize = 22 // no archive comment
	if len(apk) < eocdSize || !bytes.HasPrefix(apk[len(apk)-eocdSize:], []byte("PK\x05\x06")) {
		return nil, errors.New("sign: no end of central directory")
	}
	eocd := apk[len(apk)-eocdSize:]
	cd := int(binary.LittleEndian.Uint32(eocd[16:]))
	if cd > len(apk)-eocdSize {
		return nil, errors.New("sign: bad central directory offset")
	}
	contents, dir := apk[:cd], apk[cd:len(apk)-eocdSize]

	// The digest covers 1 MB chunks of the three sections. The central directory offset counts as if the
	// block were not there, which is what it still says at this point.
	var chunks []byte
	count := uint32(0)
	for _, sec := range [][]byte{contents, dir, eocd} {
		for len(sec) > 0 {
			n := min(len(sec), 1<<20)
			h := sha256.New()
			h.Write(binary.LittleEndian.AppendUint32([]byte{0xa5}, uint32(n)))
			h.Write(sec[:n])
			chunks = h.Sum(chunks)
			sec = sec[n:]
			count++
		}
	}
	digest := sha256.Sum256(append(binary.LittleEndian.AppendUint32([]byte{0x5a}, count), chunks...))

	const ecdsaSHA256 = 0x0201
	alg := binary.LittleEndian.AppendUint32(nil, ecdsaSHA256)
	signed := bytes.Join([][]byte{
		lp(lp(append(bytes.Clone(alg), lp(digest[:])...))), // digests
		lp(lp(s.cert)), // certificates
		lp(nil),        // additional attributes
	}, nil)
	h := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, h[:])
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	if err != nil {
		return nil, err
	}
	value := lp(lp(bytes.Join([][]byte{lp(signed), lp(lp(append(bytes.Clone(alg), lp(sig)...))), lp(pub)}, nil)))

	pair := binary.LittleEndian.AppendUint64(nil, uint64(4+len(value)))
	pair = binary.LittleEndian.AppendUint32(pair, 0x7109871a)
	pair = append(pair, value...)
	size := uint64(len(pair) + 8 + 16)
	block := binary.LittleEndian.AppendUint64(nil, size)
	block = append(block, pair...)
	block = binary.LittleEndian.AppendUint64(block, size)
	block = append(block, "APK Sig Block 42"...)

	end := bytes.Clone(eocd)
	binary.LittleEndian.PutUint32(end[16:], uint32(cd+len(block)))
	return bytes.Join([][]byte{contents, block, dir, end}, nil), nil
}

// lp prefixes b with its length.
func lp(b []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b))), b...)
}
