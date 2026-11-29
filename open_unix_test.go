//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package elfpatch

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"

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
