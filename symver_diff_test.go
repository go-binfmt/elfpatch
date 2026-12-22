package elfpatch_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch"
)

// The differential tests of --clear-symbol-version and of dropping the
// resolution cache. patchelf is used as a black-box oracle (its binary from the
// distribution; its source is not read). They need Linux, gcc, readelf,
// objcopy and patchelf, like TestDifferentialAgainstPatchelf.

// symverLib defines foo twice (foo@V1 and the default foo@@V2) and bar.
const symverLib = `int foo_v1(int x) { return x + 1; }
int foo_v2(int x) { return x + 41; }
int bar(int x) { return x * 2; }
__asm__(".symver foo_v1,foo@V1");
__asm__(".symver foo_v2,foo@@V2");
`

const symverScript = "V1 { global: foo; bar; local: *; };\nV2 { global: foo; } V1;\n"

const symverMain = `#include <stdio.h>
int foo(int);
int bar(int);
int main(void) { printf("%d %d\n", foo(1), bar(1)); return 0; }
`

// symverFixtures builds libv.so.1 and a main linked to it (rpath $ORIGIN), and
// returns the directory.
func symverFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("lib.c", symverLib)
	write("lib.map", symverScript)
	write("main.c", symverMain)
	write("note.bin", "cache-bytes-0123456789")
	sh(t, dir, "gcc", "-shared", "-fPIC", "-Wl,-soname,libv.so.1", "-Wl,--version-script=lib.map", "-o", "libv.so.1", "lib.c")
	sh(t, dir, "ln", "-s", "libv.so.1", "libv.so")
	sh(t, dir, "gcc", "-o", "main", "main.c", "-L.", "-lv", "-Wl,-rpath,$ORIGIN")
	write("empty.c", "")
	sh(t, dir, "gcc", "-shared", "-nostdlib", "-fPIC", "-o", "plain.so", "empty.c")
	return dir
}

// growRpath does not fit the old RUNPATH, and still finds libv.so.1.
var growRpath = strings.Repeat("/long/rpath:", 60) + "$ORIGIN"

func versions(t *testing.T, dir, file string) string {
	t.Helper()
	return sh(t, dir, "readelf", "-V", file)
}

func run(t *testing.T, dir, file string) string {
	t.Helper()
	out, err := try(dir, file)
	if err != nil {
		t.Fatalf("%s did not run: %v\n%s", file, err, out)
	}
	return out
}

func copyTo(t *testing.T, dir, from, to string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, from))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, to), b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func clearWith(t *testing.T, path string, grow bool, names ...string) error {
	t.Helper()
	_, err := elfpatch.Patch(path, elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) {
		cs, err := f.ClearSymbolVersion(names...)
		if err != nil || !grow {
			return cs, err
		}
		more, err := f.SetRpath(growRpath, false)
		return append(cs, more...), err
	})
	return err
}

func TestClearSymbolVersionAgainstPatchelf(t *testing.T) {
	need(t, "gcc", "readelf", "patchelf", "objcopy")
	t.Log(sh(t, ".", "patchelf", "--version"))
	dir := symverFixtures(t)

	for _, c := range []struct {
		file  string
		names []string
	}{
		{"main", []string{"foo"}},
		{"main", []string{"foo", "bar"}},
		{"main", []string{"printf"}},   // a libc symbol, bound to GLIBC_2.x
		{"libv.so.1", []string{"foo"}}, // two definitions of one name
		{"libv.so.1", []string{"bar", "foo"}},
	} {
		t.Run(c.file+"/"+strings.Join(c.names, ","), func(t *testing.T) {
			copyTo(t, dir, c.file, "ours")
			copyTo(t, dir, c.file, "theirs")
			if err := clearWith(t, filepath.Join(dir, "ours"), false, c.names...); err != nil {
				t.Fatal(err)
			}
			args := []string{}
			for _, n := range c.names {
				args = append(args, "--clear-symbol-version", n)
			}
			sh(t, dir, "patchelf", append(args, "theirs")...)
			a, _ := os.ReadFile(filepath.Join(dir, "ours"))
			b, _ := os.ReadFile(filepath.Join(dir, "theirs"))
			if !bytes.Equal(a, b) {
				t.Fatalf("output differs from patchelf's\nours:\n%s\ntheirs:\n%s", versions(t, dir, "ours"), versions(t, dir, "theirs"))
			}
			if c.file == "main" {
				// Binding foo to the default version changes what main calls: the
				// result is whatever patchelf's file prints.
				if got, ref := run(t, dir, "./ours"), run(t, dir, "./theirs"); got != ref {
					t.Fatalf("patched main prints %q, patchelf's prints %q", got, ref)
				}
			}
		})
	}

	// The same clear followed, in one run, by an edit that grows the file: the
	// verifier must accept the cleared entries and nothing else.
	t.Run("then growth", func(t *testing.T) {
		copyTo(t, dir, "main", "ours")
		if err := clearWith(t, filepath.Join(dir, "ours"), true, "foo", "bar"); err != nil {
			t.Fatal(err)
		}
		copyTo(t, dir, "main", "theirs")
		sh(t, dir, "patchelf", "--clear-symbol-version", "foo", "--clear-symbol-version", "bar",
			"--set-rpath", growRpath, "theirs")
		if a, b := versions(t, dir, "ours"), versions(t, dir, "theirs"); a != b {
			t.Fatalf("readelf -V differs after growth\nours:\n%s\ntheirs:\n%s", a, b)
		}
		if got, ref := run(t, dir, "./ours"), run(t, dir, "./theirs"); got != ref {
			t.Fatalf("grown main prints %q, patchelf's prints %q", got, ref)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		for _, c := range []struct {
			file  string
			names []string
			want  error
		}{
			{"main", []string{"no_such_symbol"}, elfpatch.ErrNoSymbol},
			{"main", []string{"foo", "no_such_symbol"}, elfpatch.ErrNoSymbol}, // atomic: foo is not cleared either
			{"main", []string{""}, elfpatch.ErrUnsupported},
			{"plain.so", []string{"foo"}, elfpatch.ErrNoVersym},
		} {
			copyTo(t, dir, c.file, "x")
			x, _ := os.ReadFile(filepath.Join(dir, "x"))
			if err := clearWith(t, filepath.Join(dir, "x"), false, c.names...); !errors.Is(err, c.want) {
				t.Fatalf("%s %q: got %v, want %v", c.file, c.names, err, c.want)
			}
			if y, _ := os.ReadFile(filepath.Join(dir, "x")); !bytes.Equal(x, y) {
				t.Fatalf("%s %q: the file changed although the edit was refused", c.file, c.names)
			}
		}
		// patchelf refuses a file without .gnu.version too (and accepts, silently,
		// an unknown name: the one deliberate divergence).
		if out, err := try(dir, "patchelf", "--clear-symbol-version", "foo", "plain.so"); err == nil {
			t.Fatalf("patchelf accepted a file without .gnu.version: %s", out)
		}
	})
}

// An ALLOCATED .note.nixos.ldcache is mapped, and the linker puts it in the
// PT_NOTE next to the build-id: growth refuses it with the cache's own message
// (not a PT_NOTE normalisation error), -pie and -no-pie, nothing written.
func TestAllocatedResolutionCacheRefusedOnGrowth(t *testing.T) {
	need(t, "gcc", "readelf")
	dir := symverFixtures(t)
	if err := os.WriteFile(filepath.Join(dir, "note.s"), []byte(".section .note.nixos.ldcache,\"a\",@note\n.balign 4\n.long 4, 4, 1\n.asciz \"ldc\"\n.long 7\n.section .note.GNU-stack,\"\",@progbits\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, pie := range []string{"-pie", "-no-pie"} {
		t.Run(pie, func(t *testing.T) {
			sh(t, dir, "gcc", pie, "-o", "ac", "main.c", "note.s", "-L.", "-lv", "-Wl,-rpath,$ORIGIN")
			if !strings.Contains(sh(t, dir, "readelf", "-S", "-W", "ac"), ".note.nixos.ldcache") {
				t.Fatal("setup: the note is missing")
			}
			orig, _ := os.ReadFile(filepath.Join(dir, "ac"))
			_, err := elfpatch.Patch(filepath.Join(dir, "ac"), elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) {
				return f.SetRpath(growRpath, false)
			})
			if err == nil || !strings.Contains(err.Error(), "growing it is not supported") {
				t.Fatalf("got %v, want the resolution-cache refusal", err)
			}
			if now, _ := os.ReadFile(filepath.Join(dir, "ac")); !bytes.Equal(orig, now) {
				t.Fatal("the file changed although the edit was refused")
			}
		})
	}
}

func TestResolutionCacheDroppedOnGrowth(t *testing.T) {
	need(t, "gcc", "readelf", "objcopy")
	dir := symverFixtures(t)
	sh(t, dir, "objcopy", "--add-section", ".note.nixos.ldcache=note.bin", "main", "mc")
	has := func(file string) bool {
		return strings.Contains(sh(t, dir, "readelf", "-S", "-W", file), ".note.nixos.ldcache")
	}
	if !has("mc") {
		t.Fatal("setup: the note is missing")
	}
	want := run(t, dir, "./mc")

	// In place, the note stays (patchelf 0.18.0 keeps it too).
	copyTo(t, dir, "mc", "inplace")
	if _, err := elfpatch.Patch(filepath.Join(dir, "inplace"), elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) {
		return f.SetRpath("$ORIGIN", false)
	}); err != nil {
		t.Fatal(err)
	}
	if !has("inplace") {
		t.Fatal("an edit in place dropped the note")
	}

	// A growing edit drops it, and the file still runs.
	copyTo(t, dir, "mc", "grown")
	if _, err := elfpatch.Patch(filepath.Join(dir, "grown"), elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) {
		return f.SetRpath(strings.Repeat("/long/rpath:", 60)+"$ORIGIN", false)
	}); err != nil {
		t.Fatal(err)
	}
	if has("grown") {
		t.Fatal("a growing edit kept the note")
	}
	if got := run(t, dir, "./grown"); got != want {
		t.Fatalf("grown file prints %q, want %q", got, want)
	}
	// readelf must find a consistent file.
	if out, err := exec.Command("readelf", "-a", filepath.Join(dir, "grown")).CombinedOutput(); err != nil || bytes.Contains(out, []byte("Warning")) {
		t.Fatalf("readelf -a: %v\n%s", err, out)
	}
}
