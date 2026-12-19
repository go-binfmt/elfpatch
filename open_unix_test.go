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
	if b := <-got; !bytes.Equal(b, wantBytes) {
		t.Fatalf("the FIFO received %d bytes, want the %d of a regular output", len(b), len(wantBytes))
	}
	if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("the FIFO was replaced: %v, %v", st, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 3 { // in, want, fifo: no temp file left
		t.Fatal(ents)
	}
}
