package elfpatch_test

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The differential lane for a file that carries BOTH DT_RPATH and DT_RUNPATH
// (patchelf.cc:1809-1970). gcc links an executable with --enable-new-dtags and
// a DT_RUNPATH; the DT_DEBUG entry is then turned into a DT_RPATH pointing at
// the same string, which is what a linker emitting both tags produces. Every
// rpath operation is applied with patchelf and with elfpatch, with and without
// --force-rpath, and compared: the dynamic tags readelf reports (in order),
// every --print-* output, a readelf with no complaint, and, where the path
// still finds libfoo, that the program runs.

// dualTags rewrites the DT_DEBUG entry of the ELF file at path into DT_RPATH
// with the value of its DT_RUNPATH entry.
// With skip > 0 the DT_RUNPATH is then pointed skip bytes into that string, so
// that it is a tail of the DT_RPATH string, as a linker merges them.
func dualTags(t *testing.T, path string, skip uint64) {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sec := f.Section(".dynamic")
	if sec == nil {
		t.Fatal("no .dynamic")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	word := 8
	if f.Class == elf.ELFCLASS32 {
		word = 4
	}
	get := func(b []byte) uint64 {
		if word == 4 {
			return uint64(f.ByteOrder.Uint32(b))
		}
		return f.ByteOrder.Uint64(b)
	}
	put := func(b []byte, v uint64) {
		if word == 4 {
			f.ByteOrder.PutUint32(b, uint32(v))
		} else {
			f.ByteOrder.PutUint64(b, v)
		}
	}
	var runVal uint64
	runAt, debugAt := -1, -1
	for at := int(sec.Offset); at+2*word <= int(sec.Offset+sec.Size); at += 2 * word {
		switch elf.DynTag(get(data[at:])) {
		case elf.DT_RUNPATH:
			runVal = get(data[at+word:])
			runAt = at
		case elf.DT_DEBUG:
			debugAt = at
		case elf.DT_NULL:
			at = int(sec.Offset + sec.Size)
		}
	}
	if runVal == 0 || debugAt < 0 {
		t.Fatalf("fixture has no DT_RUNPATH (%d) or no DT_DEBUG (%d)", runVal, debugAt)
	}
	put(data[debugAt:], uint64(elf.DT_RPATH))
	put(data[debugAt+word:], runVal)
	put(data[runAt+word:], runVal+skip)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDifferentialBothTags(t *testing.T) {
	tools := need(t, "gcc", "readelf", "patchelf")
	ref := tools["patchelf"]
	if p := os.Getenv("ELFPATCH_PATCHELF"); p != "" {
		ref = p
	}
	dir := t.TempDir()
	cli := os.Getenv("ELFPATCH_BIN")
	if cli == "" {
		cli = filepath.Join(dir, "elfpatch")
		sh(t, ".", "go", "build", "-o", cli, "./cmd/elfpatch")
	}
	os.WriteFile(filepath.Join(dir, "foo.c"), []byte(libC), 0o644)
	os.WriteFile(filepath.Join(dir, "main.c"), []byte(mainC), 0o644)
	lib := filepath.Join(dir, "lib")
	os.Mkdir(lib, 0o755)
	sh(t, dir, "gcc", "-shared", "-fPIC", "-Wl,-soname,libfoo.so.1", "-o", filepath.Join(lib, "libfoo.so.1"), "foo.c")

	build := func(out, rpath string, skip uint64) string {
		p := filepath.Join(dir, out)
		sh(t, dir, "gcc", "-o", p, "main.c", "-L"+lib, "-l:libfoo.so.1", "-lm",
			"-Wl,--enable-new-dtags", "-Wl,-rpath,"+rpath)
		dualTags(t, p, skip)
		return p
	}
	// "/x" is absolute and provides nothing (shrink empties it); the second one
	// is non-absolute, so shrink keeps it, and it finds libfoo as it stands.
	fixtures := map[string]string{
		"short":  build("both-short", "/x", 0),
		"origin": build("both-origin", "$ORIGIN/lib", 0),
		// DT_RPATH "/aa/bb/cc", DT_RUNPATH "/cc" inside the same string.
		"tail": build("both-tail", "/aa/bb/cc", 6),
	}
	longRpath := "$ORIGIN/lib:" + strings.Repeat("/nonexistent/directory/with/a/long/name", 8)

	type bcase struct {
		name, fixture string
		args          []string
		run           bool // the edited program still finds libfoo
	}
	var cases []bcase
	for _, force := range [][]string{nil, {"--force-rpath"}} {
		tag := "runpath-first"
		if force != nil {
			tag = "force-rpath"
		}
		with := func(a ...string) []string { return append(slices.Clone(force), a...) }
		// Under --force-rpath the DT_RUNPATH becomes a second DT_RPATH (as in
		// patchelf) behind the fixture's own "/x", which the loader reads first
		// and which provides nothing: the "short" fixture then cannot run. The
		// equality with patchelf, above, is what the test asserts there.
		shortRuns := force == nil
		cases = append(cases,
			bcase{tag + "/set-rpath short value", "short", with("--set-rpath", "$ORIGIN/lib"), shortRuns},
			bcase{tag + "/set-rpath long value", "short", with("--set-rpath", longRpath), shortRuns},
			bcase{tag + "/set-rpath same value", "short", with("--set-rpath", "/x"), false},
			bcase{tag + "/set-rpath empty", "short", with("--set-rpath", ""), false},
			bcase{tag + "/set-rpath shorter than the old", "origin", with("--set-rpath", "$ORIGIN/l"), false},
			bcase{tag + "/add-rpath", "short", with("--add-rpath", "$ORIGIN/lib"), shortRuns},
			bcase{tag + "/add-rpath long", "origin", with("--add-rpath", strings.Repeat("/nonexistent/long", 20)), true},
			bcase{tag + "/shrink-rpath empties", "short", with("--shrink-rpath"), false},
			bcase{tag + "/shrink-rpath keeps $ORIGIN", "origin", with("--shrink-rpath"), true},
			bcase{tag + "/shrink-rpath with prefixes", "origin", with("--shrink-rpath", "--allowed-rpath-prefixes", "/usr"), true},
		)
	}
	// A set that fits, on a string another entry ends in: patchelf grows .dynstr
	// (1913-1920) and leaves the DT_RPATH string whole, even under --force-rpath.
	cases = append(cases,
		bcase{"tail/set-rpath fits", "tail", []string{"--set-rpath", "/q"}, false},
		bcase{"tail/set-rpath fits force", "tail", []string{"--force-rpath", "--set-rpath", "/q"}, false},
		bcase{"tail/set-rpath same length", "tail", []string{"--set-rpath", "/zz"}, false},
		bcase{"tail/shrink-rpath", "tail", []string{"--shrink-rpath"}, false},
		bcase{"tail/print-rpath only", "tail", []string{"--print-rpath"}, false},
	)
	cases = append(cases,
		bcase{"remove-rpath", "short", []string{"--remove-rpath"}, false},
		bcase{"remove-rpath force", "origin", []string{"--force-rpath", "--remove-rpath"}, false},
		bcase{"print-rpath only", "origin", []string{"--print-rpath"}, true},
	)

	for _, c := range cases {
		t.Run(c.name+"/"+c.fixture, func(t *testing.T) {
			a, b := filepath.Join(dir, "ref-"+c.fixture), filepath.Join(dir, "got-"+c.fixture)
			for _, p := range []string{a, b} {
				data, _ := os.ReadFile(fixtures[c.fixture])
				os.WriteFile(p, data, 0o755)
			}
			ro, err := try(dir, ref, append(slices.Clone(c.args), a)...)
			if err != nil {
				t.Fatalf("patchelf refused: %v\n%s", err, ro)
			}
			eo, err := try(dir, cli, append(slices.Clone(c.args), b)...)
			if err != nil {
				t.Fatalf("elfpatch refused: %v\n%s", err, eo)
			}
			if ro != eo {
				t.Fatalf("stdout differs: patchelf %q elfpatch %q", ro, eo)
			}
			if w, h := dynamic(t, tools["readelf"], a), dynamic(t, tools["readelf"], b); !slices.Equal(w, h) {
				t.Fatalf("readelf differs\npatchelf: %q\nelfpatch: %q", w, h)
			}
			for _, p := range []string{"--print-rpath", "--print-needed"} {
				w, werr := try(dir, ref, p, a)
				h, herr := try(dir, cli, p, b)
				if (werr == nil) != (herr == nil) || w != h {
					t.Fatalf("%s differs: patchelf %q (%v) elfpatch %q (%v)", p, w, werr, h, herr)
				}
			}
			if out, err := try(dir, tools["readelf"], "-W", "-a", b); err != nil || strings.Contains(out, "Warning") || strings.Contains(out, "Error:") {
				t.Fatalf("readelf complains: %v\n%s", err, firstLines(out, 12))
			}
			if c.run {
				run := exec.Command(b)
				run.Dir = t.TempDir()
				if out, err := run.CombinedOutput(); err != nil {
					t.Fatalf("the edited program does not run: %v\n%s", err, out)
				}
			}
		})
	}
}
