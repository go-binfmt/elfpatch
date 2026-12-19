//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO with no writer given as @FILE is refused as not a regular file; opening
// it first would block forever, so the call runs under its own time limit and a
// regression fails instead of hanging the suite.
func TestArgFromFifoDoesNotHang(t *testing.T) {
	d := t.TempDir()
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	p := fixture(t)
	done := make(chan error, 1)
	go func() {
		_, _, err := do(t, "--set-rpath", "@"+fifo, p)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("%v, want a refusal as not a regular file", err)
		}
	case <-time.After(10 * time.Second):
		// release the blocked open so the goroutine ends
		if w, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
			w.Close()
		}
		t.Fatal("an @FILE naming a FIFO with no writer hangs")
	}
}
