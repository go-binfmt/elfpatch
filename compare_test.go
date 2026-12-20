package elfpatch

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// bigImage is an image whose tail spans several comparison chunks, so that a
// byte can be corrupted in a chunk other than the first, and in the last one,
// which is not a whole chunk.
func bigImage() []byte {
	return elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
		Rpath: "/xxxxxxxx", Notes: true, Tail: 3*cmpChunk + 4099,
	})
}

func writeFile(t *testing.T, dir, name string, b []byte) *os.File {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	fh, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fh.Close() })
	return fh
}

// writeInPlace is what writeVerified does, with a seam after the write: the
// temp file is the input copied, the declared ranges written, then corrupt
// called on what is on disk, as a fault of the kernel's copy would.
func writeInPlace(t *testing.T, orig []byte, f *File, corrupt func(tmp *os.File)) error {
	t.Helper()
	dir := t.TempDir()
	src := writeFile(t, dir, "in", orig)
	fill := func(tmp *os.File) error {
		if _, err := tmp.ReadFrom(src); err != nil {
			return err
		}
		for _, r := range f.merged() {
			if _, err := tmp.WriteAt(f.data[r.off:r.end], int64(r.off)); err != nil {
				return err
			}
		}
		if corrupt != nil {
			corrupt(tmp)
		}
		return nil
	}
	return writeTemp(filepath.Join(dir, "out"), 0o644, false, len(orig), fill, inPlaceCheck(src, orig, len(orig), f))
}

// Every byte outside the declared ranges is read back and compared with the
// input, in every chunk and at both ends of the file: one flipped byte there is
// refused, and the whole-file comparison (verify, kept as the oracle) refuses
// the same image.
func TestStrayByteOutsideRangesIsRefused(t *testing.T) {
	orig := bigImage()
	f := mustParse(t, slices.Clone(orig))
	if _, err := f.SetRpath("/qqqqqqqq", false); err != nil || f.Grown() {
		t.Fatalf("fixture edit: %v grown=%v", err, f.Grown())
	}
	rs := f.merged()
	first, last := rs[0], rs[len(rs)-1]
	if err := writeInPlace(t, orig, f, nil); err != nil {
		t.Fatalf("untouched copy refused: %v", err)
	}
	at := map[string]int64{
		"ident padding":          9,
		"before the first range": int64(first.off) - 1,
		"after the last range":   int64(last.end),
		"second chunk":           cmpChunk + 7,
		"chunk boundary":         2 * cmpChunk,
		"last byte of a chunk":   2*cmpChunk - 1,
		"inside the last chunk":  int64(len(orig)) - 100,
		"last byte of the file":  int64(len(orig)) - 1,
	}
	for name, pos := range at {
		t.Run(name, func(t *testing.T) {
			var in bool
			for _, r := range rs {
				in = in || (uint64(pos) >= r.off && uint64(pos) < r.end)
			}
			if in {
				t.Skip("fixture position falls in a declared range")
			}
			err := writeInPlace(t, orig, f, func(tmp *os.File) {
				b := []byte{0}
				if _, err := tmp.ReadAt(b, pos); err != nil {
					t.Fatal(err)
				}
				b[0] ^= 0x40
				if _, err := tmp.WriteAt(b, pos); err != nil {
					t.Fatal(err)
				}
			})
			wantMsg(t, err, ErrVerify, "outside the targeted field")
			out := slices.Clone(f.data)
			out[pos] = orig[pos] ^ 0x40
			if oerr := verify(orig, out, f); !errors.Is(oerr, ErrVerify) {
				t.Fatalf("oracle accepts the same corruption: %v", oerr)
			}
		})
	}
}

// A temp file that is longer than the image is not the image, even when the
// bytes that are read back all agree.
func TestTempFileLengthIsChecked(t *testing.T) {
	orig := bigImage()
	f := mustParse(t, slices.Clone(orig))
	if _, err := f.SetRpath("/qqqqqqqq", false); err != nil {
		t.Fatal(err)
	}
	err := writeInPlace(t, orig, f, func(tmp *os.File) {
		if _, err := tmp.WriteAt([]byte{1}, int64(len(orig))); err != nil {
			t.Fatal(err)
		}
	})
	wantMsg(t, err, ErrVerify, "bytes, not")
}

// The grown image is compared with the file in chunks too: one flipped byte in
// any of them, or an extra one at the end, is refused.
func TestGrownWriteReadsBackEveryChunk(t *testing.T) {
	orig := bigImage()
	f := mustParse(t, slices.Clone(orig))
	if _, err := f.SetRpath(strings.Repeat("/aaaaaaaaa", 30), false); err != nil || !f.Grown() {
		t.Fatalf("fixture edit: %v grown=%v", err, f.Grown())
	}
	run := func(corrupt func(tmp *os.File)) error {
		dir := t.TempDir()
		fill := func(tmp *os.File) error {
			if _, err := tmp.Write(f.data); err != nil {
				return err
			}
			if corrupt != nil {
				corrupt(tmp)
			}
			return nil
		}
		return writeTemp(filepath.Join(dir, "out"), 0o644, false, len(f.data), fill, grownCheck(orig, f))
	}
	if err := run(nil); err != nil {
		t.Fatalf("intact image refused: %v", err)
	}
	for _, pos := range []int{0, cmpChunk, 2*cmpChunk + 1, len(f.data) - 1} {
		err := run(func(tmp *os.File) {
			if _, err := tmp.WriteAt([]byte{f.data[pos] ^ 1}, int64(pos)); err != nil {
				t.Fatal(err)
			}
		})
		wantMsg(t, err, ErrVerify, "differ from the editor's image")
	}
	err := run(func(tmp *os.File) { tmp.WriteAt([]byte{1}, int64(len(f.data))) })
	wantMsg(t, err, ErrVerify, "bytes, not")
}

type brokenReader struct {
	data []byte
	fail error
	at   int64
}

func (r brokenReader) ReadAt(p []byte, off int64) (int, error) {
	if r.fail != nil && off+int64(len(p)) > r.at {
		return 0, r.fail
	}
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// A read that fails, or a file that ends early, is an error, never a verdict
// that the bytes agree (or differ).
func TestComparisonReadFailureIsAnError(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 2*cmpChunk+10)
	good := brokenReader{data: data}
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		a, b io.ReaderAt
	}{
		"input fails":  {brokenReader{data: data, fail: boom, at: cmpChunk}, good},
		"output fails": {good, brokenReader{data: data, fail: boom, at: cmpChunk}},
		"output ends":  {good, brokenReader{data: data[:cmpChunk+3]}},
		"input ends":   {brokenReader{data: data[:5]}, good},
	} {
		t.Run(name, func(t *testing.T) {
			ok, err := filesSame(c.a, c.b, len(data))(0, uint64(len(data)))
			if err == nil || ok {
				t.Fatalf("got %v, %v", ok, err)
			}
		})
	}
	if _, err := fileEqualsBytes(brokenReader{data: data[:cmpChunk+3]}, data); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short file: %v", err)
	}
	if ok, err := fileEqualsBytes(good, data); !ok || err != nil {
		t.Fatalf("equal: %v %v", ok, err)
	}
	if ok, err := fileEqualsBytes(good, nil); !ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
}
