package elfpatch_test

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch"
)

// A real Linux PIE that carries no PT_GNU_STACK (ld -z nognustack) and has no
// spare PT_NULL: --set-execstack and --clear-execstack must grow the program
// header table, and the result must still run. patchelf is run on a copy for
// comparison: the program headers it leaves must be the same kinds as ours.
func TestDifferentialExecStackGrowsRealBinary(t *testing.T) {
	tools := need(t, "gcc", "readelf")
	// the reference is optional here: without it the binary is still grown
	// and run, only the comparison is skipped
	ref := os.Getenv("ELFPATCH_PATCHELF")
	if ref == "" {
		ref, _ = exec.LookPath("patchelf")
	}
	dir := t.TempDir()
	for name, src := range map[string]string{"foo.c": libC, "main.c": mainC} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := filepath.Join(dir, "base")
	if out, err := try(dir, "gcc", "-o", base, "main.c", "foo.c", "-lm"); err != nil {
		t.Skipf("no usable C toolchain: %v\n%s", err, out)
	}
	// Modern linkers always write a PT_GNU_STACK, so retype it to a type
	// nothing interprets (the kernel ignores unknown program header types):
	// the file then has no PT_GNU_STACK and no PT_NULL, as old toolchains made.
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if ef.Class != elf.ELFCLASS64 || ef.Data != elf.ELFDATA2LSB {
		t.Skipf("the retyping below handles 64-bit little-endian only, got %v %v", ef.Class, ef.Data)
	}
	phoff := binary.LittleEndian.Uint64(raw[32:])
	for i, p := range ef.Progs {
		if p.Type == elf.PT_GNU_STACK {
			binary.LittleEndian.PutUint32(raw[phoff+uint64(i)*56:], 0x6474e5ff)
		}
	}
	if err := os.WriteFile(base, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	stacks := func(p string) []string {
		var out []string
		for _, l := range strings.Split(sh(t, "", tools["readelf"], "-W", "-l", p), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == "GNU_STACK" {
				out = append(out, strings.Join(f[len(f)-2:], " "))
			}
		}
		return out
	}
	if got := stacks(base); len(got) != 0 {
		t.Skipf("the linker still wrote a PT_GNU_STACK: %v", got)
	}
	if out, err := try(dir, base); err != nil {
		t.Fatalf("the unpatched binary does not run: %v\n%s", err, out)
	}
	for _, set := range []bool{false, true} {
		flag, want := "--clear-execstack", "RW"
		if set {
			flag, want = "--set-execstack", "RWE"
		}
		ours, theirs := filepath.Join(dir, "ours"), filepath.Join(dir, "theirs")
		for _, p := range []string{ours, theirs} {
			b, err := os.ReadFile(base)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := elfpatch.Patch(ours, elfpatch.Options{}, func(f *elfpatch.File) ([]elfpatch.Change, error) { return f.SetExecStack(set) }); err != nil {
			t.Fatalf("%s: %v", flag, err)
		}
		checked := []string{ours}
		if ref != "" {
			sh(t, dir, ref, flag, theirs)
			checked = append(checked, theirs)
		}
		for _, p := range checked {
			if got := stacks(p); len(got) != 1 || !strings.Contains(got[0], want) {
				t.Errorf("%s: %s has PT_GNU_STACK %v, want one %s", flag, filepath.Base(p), got, want)
			}
			if out, err := try(dir, p); err != nil {
				t.Errorf("%s: %s does not run: %v\n%s", flag, filepath.Base(p), err, out)
			}
		}
		if ref == "" {
			continue
		}
		if a, b := dynamic(t, tools["readelf"], ours), dynamic(t, tools["readelf"], theirs); !slices.Equal(a, b) {
			t.Errorf("%s: headers and tags differ:\nours   %v\ntheirs %v", flag, a, b)
		}
	}
}
