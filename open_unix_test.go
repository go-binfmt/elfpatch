//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package elfpatch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func TestOpenReportsAFailedFstat(t *testing.T) {
	p := write(t, elfgen.Build(spec(variants[0])))
	real := fstat
	t.Cleanup(func() { fstat = real })
	fstat = func(int, *syscall.Stat_t) error { return syscall.EIO }
	if f, err := Open(p); !errors.Is(err, syscall.EIO) || f != nil {
		t.Fatalf("got %v, %v", f, err)
	}
}

// A FIFO must be refused, not waited on: no writer will ever come.
func TestOpenRefusesAFifoWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	if f, err := Open(p); err == nil || f != nil {
		t.Fatalf("got %v, %v", f, err)
	}
}

// --output naming an existing FIFO is written through, as patchelf's
// open(O_TRUNC) does, not replaced by a regular file through the rename (which
// as root would swap /dev/null for a file). The bytes that arrive are the ones
// a regular --output receives.
func TestOutputToAFifoWritesThrough(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in")
	if err := os.WriteFile(src, elfgen.Build(spec(variants[0])), 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "want")
	if _, err := SetRpath(src, "/e", false, Options{Output: want}); err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	got := make(chan []byte, 1)
	go func() {
		b, _ := os.ReadFile(fifo)
		got <- b
	}()
	done := make(chan error, 1)
	go func() {
		_, err := SetRpath(src, "/e", false, Options{Output: fifo})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("writing to a FIFO output hangs")
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, wantBytes) {
			t.Fatalf("the FIFO received %d bytes, want the %d of a regular output", len(b), len(wantBytes))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing came through the FIFO")
	}
	if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("the FIFO was replaced: %v, %v", st, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 3 { // in, want, fifo: no temp file left
		t.Fatal(ents)
	}
}

// A write-through that fails leaves the node as it was and no temp file, and
// reports the failure instead of a success.
func TestOutputToAFifoFailures(t *testing.T) {
	img := elfgen.BuildLayout(elfgen.LSpec{Exec: true, Interp: "/lib/ld.so.1", Needed: []string{"libc.so.6"}, Rpath: "/a", Notes: true})
	setup := func(t *testing.T) (src, fifo, dir string) {
		dir = t.TempDir()
		src = filepath.Join(dir, "in")
		if err := os.WriteFile(src, img, 0o755); err != nil {
			t.Fatal(err)
		}
		fifo = filepath.Join(dir, "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skip(err)
		}
		return
	}
	intact := func(t *testing.T, fifo, dir string) {
		t.Helper()
		if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("the FIFO was replaced: %v, %v", st, err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 2 {
			t.Fatal("a temp file was left:", ents)
		}
	}
	edit := func(f *File) ([]Change, error) { return f.SetRpath(long(200000), false) }

	t.Run("open refused", func(t *testing.T) {
		src, fifo, dir := setup(t)
		real := openOutput
		t.Cleanup(func() { openOutput = real })
		openOutput = func(string) (*os.File, error) { return nil, syscall.EACCES }
		if _, err := Patch(src, Options{Output: fifo}, edit); !errors.Is(err, syscall.EACCES) {
			t.Fatal("an unwritable output:", err)
		}
		intact(t, fifo, dir)
	})
	t.Run("node becomes a regular file", func(t *testing.T) {
		src, fifo, dir := setup(t)
		real := openOutput
		t.Cleanup(func() { openOutput = real })
		plain := filepath.Join(dir, "plain")
		openOutput = func(string) (*os.File, error) { return os.OpenFile(plain, os.O_WRONLY|os.O_CREATE, 0o600) }
		if _, err := Patch(src, Options{Output: fifo}, edit); err == nil {
			t.Fatal("a regular file was written through")
		}
		if st, err := os.Stat(plain); err != nil || st.Size() != 0 {
			t.Fatalf("the regular file was written: %v, %v", st, err)
		}
		os.Remove(plain)
		intact(t, fifo, dir)
	})
	t.Run("reader leaves", func(t *testing.T) {
		src, fifo, dir := setup(t)
		go func() {
			fh, err := os.Open(fifo)
			if err != nil {
				return
			}
			fh.Read(make([]byte, 1))
			fh.Close()
		}()
		done := make(chan error, 1)
		go func() { _, err := Patch(src, Options{Output: fifo}, edit); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, syscall.EPIPE) {
				t.Fatal("a broken pipe was not reported as one:", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("hangs")
		}
		intact(t, fifo, dir)
	})
	t.Run("close fails", func(t *testing.T) {
		src, fifo, dir := setup(t)
		real := closeOutput
		t.Cleanup(func() { closeOutput = real })
		closeOutput = func(fh *os.File) error { fh.Close(); return syscall.EIO }
		go func() { os.ReadFile(fifo) }()
		done := make(chan error, 1)
		go func() { _, err := Patch(src, Options{Output: fifo}, edit); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, syscall.EIO) {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("hangs")
		}
		intact(t, fifo, dir)
	})
}

// The image of a write-through lives in a temp file that is never the output:
// it keeps the mode CreateTemp gave it (0600) and does not take the input's,
// which could expose a setuid or world-readable copy of the image.
func TestWriteThroughTempFileKeepsItsPrivateMode(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in")
	if err := os.WriteFile(src, elfgen.Build(spec(variants[0])), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpdir := t.TempDir()
	t.Setenv("TMPDIR", tmpdir)
	var seen []os.FileMode
	real := openOutput
	t.Cleanup(func() { openOutput = real })
	openOutput = func(dest string) (*os.File, error) {
		ms, _ := filepath.Glob(filepath.Join(tmpdir, ".elfpatch-*"))
		for _, m := range ms {
			if st, err := os.Stat(m); err == nil {
				seen = append(seen, st.Mode().Perm())
			}
		}
		return real(dest)
	}
	if _, err := SetRpath(src, "/e", false, Options{Output: os.DevNull}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != 0o600 {
		t.Fatalf("temp file modes during the write-through: %v, want [-rw-------]", seen)
	}
}

// A temp file that cannot be given the input's mode fails the write, leaves
// the output as it was and no temp file behind.
func TestWriteFailsWhenTheTempFileCannotTakeTheMode(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in")
	if err := os.WriteFile(src, elfgen.Build(spec(variants[0])), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	real := chmodTemp
	t.Cleanup(func() { chmodTemp = real })
	boom := errors.New("chmod refused")
	chmodTemp = func(*os.File, os.FileMode) error { return boom }
	if _, err := SetRpath(src, "/e", false, Options{Output: out}); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the chmod failure", err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 { // in only: no output, no temp file
		t.Fatal(ents)
	}
}
