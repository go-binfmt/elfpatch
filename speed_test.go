package elfpatch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// BenchmarkPatchOutput times one edit that writes --output, on a file whose
// size is dominated by a non-allocated tail (the shape of a binary with a large
// .data or debug payload): the in-place write (set-rpath), and the grown
// writes (a long rpath, a new needed library, a long interpreter).
func BenchmarkPatchOutput(b *testing.B) {
	long := strings.Repeat("/aaaaaaaaa", 30)
	interp := strings.Repeat("/bbbbbbbbb", 28) + "/ld.so"
	for _, kb := range []int{16, 4096, 32768} {
		img := elfgen.BuildLayout(elfgen.LSpec{
			Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
			Rpath: "/x", Notes: true, Tail: kb * 1024,
		})
		dir := b.TempDir()
		in := filepath.Join(dir, "in")
		if err := os.WriteFile(in, img, 0o755); err != nil {
			b.Fatal(err)
		}
		out := filepath.Join(dir, "out")
		cases := []struct {
			name string
			fn   func(*File) ([]Change, error)
		}{
			{"rpath", func(f *File) ([]Change, error) { return f.SetRpath("/y", false) }},
			{"grow", func(f *File) ([]Change, error) { return f.SetRpath(long, false) }},
			{"needed", func(f *File) ([]Change, error) { return f.AddNeeded("libextra.so.1") }},
			{"interp", func(f *File) ([]Change, error) { return f.SetInterpreter(interp) }},
		}
		for _, c := range cases {
			b.Run(fmt.Sprintf("%dKB/%s", kb, c.name), func(b *testing.B) {
				b.SetBytes(int64(len(img)))
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					if _, err := Patch(in, Options{Output: out}, c.fn); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
