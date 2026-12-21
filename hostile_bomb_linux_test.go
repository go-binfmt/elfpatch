//go:build linux

package elfpatch

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const bombChildEnv = "ELFPATCH_BOMB_CHILD"

// vmSize is the address space the process holds now, in bytes.
func vmSize(t *testing.T) uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmSize:"); ok {
			kb, err := strconv.ParseUint(strings.Fields(v)[0], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return kb << 10
		}
	}
	t.Skip("no VmSize in /proc/self/status")
	return 0
}

// TestHostileBombsAreRefusedUnderLimits runs the hostile documents in a child
// that holds a Go memory limit (GOMEMLIMIT, set by this parent) and an address
// space limit (RLIMIT_AS, set by the child, which is what `ulimit -v` sets):
// the refusal must come from the budget, before the memory is spent. With
// v0.8.2 the 256 KiB case allocated 1.06 GB and the child died on the limit.
func TestHostileBombsAreRefusedUnderLimits(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHostileBombChild$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), bombChildEnv+"=1", "GOMEMLIMIT=192MiB")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child did not survive its limits: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestHostileBombChild")) {
		t.Fatalf("the child did not run the bombs:\n%s", out)
	}
}

func TestHostileBombChild(t *testing.T) {
	if os.Getenv(bombChildEnv) == "" {
		t.Skip("run by TestHostileBombsAreRefusedUnderLimits")
	}
	// The race detector maps its shadow memory on demand, a multiple of what
	// the program touches: under it the address space limit would measure the
	// detector, not the verifier. GOMEMLIMIT and the allocation bound below
	// still hold.
	if !raceEnabled {
		lim := vmSize(t) + 384<<20
		if err := syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: lim, Max: lim}); err != nil {
			t.Skipf("cannot set RLIMIT_AS: %v", err)
		}
	}
	for _, c := range hostileCases {
		img := hostileELF(c.kind, c.n, c.k)
		p := filepath.Join(t.TempDir(), "x.so")
		if err := os.WriteFile(p, img, 0o755); err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{})
		runtime.ReadMemStats(&after)
		wantMsg(t, err, ErrVerify, "verification budget")
		// The refusal allocates a bounded amount (about 70 MB for the 1 MiB
		// case, measured), not the 1.06 GB of references of v0.8.2.
		if got, max := after.TotalAlloc-before.TotalAlloc, uint64(96<<20); got > max {
			t.Fatalf("%s: %d bytes allocated for a %d-byte file, want at most %d", c.name, got, len(img), max)
		}
	}
}
