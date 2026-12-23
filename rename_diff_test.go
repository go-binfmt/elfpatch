package elfpatch_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch"
)

// The differential test of --rename-dynamic-symbols. patchelf is a black-box
// oracle (the distribution binary; its source is not read): both tools rename
// the symbols of a library and of the executable linked to it, and the result
// must list the same symbols (names with their version suffixes), have a
// working .hash and .gnu.hash (the dynamic loader finds them: the program
// runs), and print what the original printed.

const renameLib = `int alpha(int x) { return x + 1; }
int beta(int x) { return x + 2; }
int gamma_(int x) { return x + 3; }
int delta(int x) { return x + 4; }
int epsilon(int x) { return x + 5; }
int zeta(int x) { return x + 6; }
`

const renameMain = `#include <stdio.h>
int alpha(int); int beta(int); int gamma_(int); int delta(int); int epsilon(int); int zeta(int);
int main(void) { printf("%d %d %d %d %d %d\n", alpha(1), beta(1), gamma_(1), delta(1), epsilon(1), zeta(1)); return 0; }
`

// A renamed name longer than the old one grows .dynstr; a shorter one still
// appends (elfpatch never reuses a string).
const renameMap = "alpha renamed_alpha_with_a_long_name\nbeta b\nepsilon zz_epsilon\nzeta aa_zeta\n"

func renameFixtures(t *testing.T, hashStyle string) string {
	t.Helper()
	dir := t.TempDir()
	for name, s := range map[string]string{"lib.c": renameLib, "main.c": renameMain, "ren.map": renameMap} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sh(t, dir, "gcc", "-shared", "-fPIC", "-Wl,--hash-style="+hashStyle, "-Wl,-soname,libr.so.1", "-o", "libr.so.1", "lib.c")
	sh(t, dir, "ln", "-s", "libr.so.1", "libr.so")
	sh(t, dir, "gcc", "-o", "main", "main.c", "-L.", "-lr", "-Wl,-rpath,$ORIGIN", "-Wl,--hash-style="+hashStyle)
	return dir
}

// dynNames lists the Name column of readelf --dyn-syms, sorted.
func dynNames(t *testing.T, dir, file string) []string {
	t.Helper()
	var names []string
	for _, l := range strings.Split(sh(t, dir, "readelf", "--dyn-syms", "--wide", file), "\n") {
		f := strings.Fields(l)
		if len(f) >= 8 && strings.HasSuffix(f[0], ":") && f[0] != "Num:" {
			if f[7] != "" {
				names = append(names, f[7])
			}
		}
	}
	slices.Sort(names)
	return names
}

func TestRenameDynamicSymbolsAgainstPatchelf(t *testing.T) {
	need(t, "gcc", "readelf", "patchelf")
	t.Log(sh(t, ".", "patchelf", "--version"))
	m, err := elfpatch.ParseRenameMap([]byte(renameMap))
	if err != nil {
		t.Fatal(err)
	}
	for _, style := range []string{"both", "gnu", "sysv"} {
		t.Run(style, func(t *testing.T) {
			dir := renameFixtures(t, style)
			want := run(t, dir, "./main")
			copyTo(t, dir, "main", "main.orig")
			for _, file := range []string{"libr.so.1", "main"} {
				copyTo(t, dir, file, file+".ours")
				copyTo(t, dir, file, file+".theirs")
				// main only refers to the symbols: its map names are undefined
				// symbols, which patchelf renames too.
				_, err := elfpatch.Patch(filepath.Join(dir, file+".ours"), elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) {
					return f.RenameDynamicSymbols(m)
				})
				if err != nil {
					t.Fatalf("%s: %v", file, err)
				}
				sh(t, dir, "patchelf", "--rename-dynamic-symbols", "ren.map", file+".theirs")
				ours, theirs := dynNames(t, dir, file+".ours"), dynNames(t, dir, file+".theirs")
				if !slices.Equal(ours, theirs) {
					t.Errorf("%s: symbols differ\nours   %v\ntheirs %v", file, ours, theirs)
				}
				a, _ := os.ReadFile(filepath.Join(dir, file+".ours"))
				b, _ := os.ReadFile(filepath.Join(dir, file+".theirs"))
				t.Logf("%s (%s): byte-identical to patchelf: %v", file, style, string(a) == string(b))
			}
			// The renamed pair runs, and so does the one patchelf made.
			for _, who := range []string{"ours", "theirs"} {
				copyTo(t, dir, "libr.so.1."+who, "libr.so.1")
				copyTo(t, dir, "main."+who, "main")
				if got := run(t, dir, "./main"); got != want {
					t.Errorf("%s: the renamed program printed %q, the original %q", who, got, want)
				}
			}
			// A library renamed alone no longer satisfies the original program.
			copyTo(t, dir, "libr.so.1.ours", "libr.so.1")
			copyTo(t, dir, "main.orig", "main")
			if out, err := try(dir, "./main"); err == nil {
				t.Errorf("the original program ran against the renamed library: %s", out)
			}
		})
	}
}
