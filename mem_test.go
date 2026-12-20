package elfpatch

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func memImage(tail int) []byte {
	return elfgen.BuildLayout(elfgen.LSpec{Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6"}, Soname: "libx.so.1", Rpath: "/a", Tail: tail})
}

// An edit that grows the file builds the new image once; it takes no second
// copy of the old one to be able to refuse (a refused edit is undone by the
// transaction of File.begin and by layout.own instead).
func TestGrowAllocatesOneImage(t *testing.T) {
	const tail = 16 << 20
	img := memImage(tail)
	f, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	if _, err := f.AddNeeded("libadded.so.1"); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	got := m1.TotalAlloc - m0.TotalAlloc
	if limit := uint64(len(img)) * 5 / 4; got > limit {
		t.Fatalf("a growing edit allocated %d bytes for a %d-byte image (limit %d): a second copy of the file", got, len(img), limit)
	}
}

// A refused edit costs at most the one image the layout was building when it
// refused, never a second one kept for the undo.
func TestRefusedEditAllocatesAtMostOneImage(t *testing.T) {
	const tail = 16 << 20
	// An executable of this layout cannot have its program header table grown.
	img := elfgen.BuildLayout(elfgen.LSpec{Exec: true, Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6"}, Tail: tail})
	g, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, err = g.SetExecStack(true)
	runtime.ReadMemStats(&m1)
	if err == nil {
		t.Fatal("the edit was not refused: nothing to measure")
	}
	if got := m1.TotalAlloc - m0.TotalAlloc; got > uint64(len(img))*5/4 {
		t.Fatalf("a refused edit allocated %d bytes", got)
	}
}

func memBig(b testing.TB) string {
	p := filepath.Join(b.TempDir(), "big")
	if err := os.WriteFile(p, memImage(200<<20), 0o755); err != nil {
		b.Fatal(err)
	}
	runtime.GC()
	return p
}

func memGrow(b testing.TB, p string) {
	if _, err := Patch(p, Options{Output: p + ".out"}, func(f *File) ([]Change, error) {
		return f.AddNeeded("libadded.so.1")
	}); err != nil {
		b.Fatal(err)
	}
}

// BenchmarkGrow200M is one AddNeeded on a 200 MiB file: B/op is the cost of
// the edit (one new image, plus what Patch reads and writes).
func BenchmarkGrow200M(b *testing.B) {
	p := memBig(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		memGrow(b, p)
	}
}

func BenchmarkGrowSmall(b *testing.B) {
	img := memImage(0)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		f, err := Parse(append([]byte(nil), img...))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := f.AddNeeded("libadded.so.1"); err != nil {
			b.Fatal(err)
		}
	}
}

// TestGrowPeak reports the peak resident memory of one edit on a 200 MiB file
// (Linux; ELFPATCH_PEAK=1, since it writes a 200 MiB file).
func TestGrowPeak(t *testing.T) {
	if os.Getenv("ELFPATCH_PEAK") == "" {
		t.Skip("set ELFPATCH_PEAK=1 to measure the peak memory of a 200 MiB edit")
	}
	p := memBig(t)
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
		t.Skip(err)
	}
	show := func(w string) {
		s, _ := os.ReadFile("/proc/self/status")
		for _, l := range strings.Split(string(s), "\n") {
			if strings.HasPrefix(l, "VmHWM") || strings.HasPrefix(l, "RssAnon") {
				t.Log(w, l)
			}
		}
	}
	runtime.GC()
	show("before")
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	memGrow(t, p)
	runtime.ReadMemStats(&m1)
	show("after")
	t.Logf("allocated %d MiB", (m1.TotalAlloc-m0.TotalAlloc)>>20)
}
