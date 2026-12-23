package device

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

// Unpacking writes through os.Root, so even an entry that got past the name
// check, or a link inside the archive, cannot reach a file outside dest.

// entryPath cleans an archive name, drops strip leading elements, and reports
// skip for entries that vanish that way. Names that point outside are an error.
func entryPath(name string, strip int) (p string, skip bool, err error) {
	if strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return "", false, fmt.Errorf("unsafe path in archive: %q", name)
	}
	for _, e := range strings.Split(name, "/") {
		if e == ".." {
			return "", false, fmt.Errorf("unsafe path in archive: %q", name)
		}
	}
	parts := strings.Split(path.Clean(name), "/")
	if len(parts) <= strip || parts[0] == "." {
		return "", true, nil
	}
	p = strings.Join(parts[strip:], "/")
	if !filepath.IsLocal(filepath.FromSlash(p)) {
		return "", false, fmt.Errorf("unsafe path in archive: %q", name)
	}
	return p, false, nil
}

// linkOK allows a link only when it stays inside the unpacked folder.
func linkOK(name, target string) bool {
	return target != "" && !path.IsAbs(target) && !strings.ContainsAny(target, "\\:") && filepath.IsLocal(filepath.FromSlash(path.Join(path.Dir(name), target)))
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func writeEntry(ctx context.Context, root *os.Root, name string, r io.Reader, size int64, mode fs.FileMode) error {
	if err := root.MkdirAll(filepath.FromSlash(path.Dir(name)), 0o755); err != nil {
		return err
	}
	perm := fs.FileMode(0o644)
	if mode&0o111 != 0 {
		perm = 0o755
	}
	f, err := root.OpenFile(filepath.FromSlash(name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	n, err := io.CopyBuffer(struct{ io.Writer }{f}, ctxReader{ctx, r}, make([]byte, 1<<20))
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil && size >= 0 && n != size {
		err = fmt.Errorf("%s: unpacked %d of %d bytes", name, n, size)
	}
	return err
}

func writeLink(root *os.Root, name, target string) error {
	if !linkOK(name, target) {
		return fmt.Errorf("unsafe link in archive: %q", name)
	}
	if err := root.MkdirAll(filepath.FromSlash(path.Dir(name)), 0o755); err != nil {
		return err
	}
	return root.Symlink(filepath.FromSlash(target), filepath.FromSlash(name))
}

// unpack extracts the archive at src into dest, which must be a new folder.
func unpack(ctx context.Context, src, dest string, p pin) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	switch p.Kind {
	case kindZip:
		return unzip(ctx, src, root, p.Strip)
	case kindTarGz:
		return untar(ctx, src, root, p.Strip)
	case kindXZ:
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		zr, err := xz.NewReader(bufio.NewReaderSize(f, 1<<20))
		if err != nil {
			return err
		}
		return writeEntry(ctx, root, p.Check, zr, -1, 0o755)
	}
	return errors.New("unknown archive type " + p.Kind)
}

func unzip(ctx context.Context, src string, root *os.Root, strip int) error {
	z, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, f := range z.File {
		name, skip, err := entryPath(f.Name, strip)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		mode := f.Mode()
		if mode.IsDir() {
			if err := root.MkdirAll(filepath.FromSlash(name), 0o755); err != nil {
				return err
			}
			continue
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		switch {
		case mode.IsRegular():
			err = writeEntry(ctx, root, name, r, int64(f.UncompressedSize64), mode)
		case mode&fs.ModeSymlink != 0:
			var target []byte
			if target, err = io.ReadAll(io.LimitReader(r, 4096)); err == nil {
				err = writeLink(root, name, string(target))
			}
		default:
			err = fmt.Errorf("unexpected entry in archive: %q", f.Name)
		}
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func untar(ctx context.Context, src string, root *os.Root, strip int) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, skip, err := entryPath(h.Name, strip)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = root.MkdirAll(filepath.FromSlash(name), 0o755)
		case tar.TypeReg:
			err = writeEntry(ctx, root, name, tr, h.Size, h.FileInfo().Mode())
		case tar.TypeSymlink:
			err = writeLink(root, name, h.Linkname)
		default:
			err = fmt.Errorf("unexpected entry in archive: %q", h.Name)
		}
		if err != nil {
			return err
		}
	}
}
