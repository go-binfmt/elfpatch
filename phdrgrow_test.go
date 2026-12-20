package elfpatch

import (
	"bytes"
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// With no PT_GNU_STACK and no spare PT_NULL, --set-execstack and
// --clear-execstack add the header by growing the program header table, as
// patchelf does (modifyExecstack ends in rewriteSections(true)).
func TestExecStackGrowsTheProgramHeaders(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		defer failOnCrash(t)
		for _, exec := range []bool{false, true} {
			for _, set := range []bool{false, true} {
				s := abiSpec(class, be)
				s.Exec = exec
				img := elfgen.BuildLayout(s)
				before, err := elf.NewFile(bytes.NewReader(img))
				if err != nil {
					t.Fatal(err)
				}
				if exec {
					// patchelf 0.19.3 asserts in rewriteSectionsExecutable
					// (lastReplaced != 0) when nothing else is replaced; here
					// the refusal is clean and the file is left alone.
					p := filepath.Join(t.TempDir(), "x")
					if err := os.WriteFile(p, img, 0o755); err != nil {
						t.Fatal(err)
					}
					_, err := Patch(p, Options{}, func(f *File) ([]Change, error) { return f.SetExecStack(set) })
					var ns *NoSpaceError
					if !errors.As(err, &ns) || ns.Field != "execstack" || ns.Missing == "" {
						t.Errorf("executable, set %v: %v, want a NoSpaceError on execstack", set, err)
					}
					if got, _ := os.ReadFile(p); !bytes.Equal(got, img) {
						t.Errorf("executable, set %v: the refused file changed", set)
					}
					continue
				}
				out, cs := gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.SetExecStack(set) })
				want := map[bool]string{false: "-", true: "X"}[set]
				if len(cs) != 1 || cs[0].Field != "execstack" || cs[0].Old != "?" || cs[0].New != want {
					t.Errorf("exec %v set %v: changes %v", exec, set, cs)
				}
				if got := parseT(t, out).ExecStack(); got != want {
					t.Errorf("exec %v set %v: %q, want %q", exec, set, got, want)
				}
				after, err := elf.NewFile(bytes.NewReader(out))
				if err != nil {
					t.Fatalf("exec %v set %v: debug/elf: %v", exec, set, err)
				}
				// one header more besides the PT_LOAD that may carry the new table
				nonLoad := func(f *elf.File) (n int) {
					for _, p := range f.Progs {
						if p.Type != elf.PT_LOAD {
							n++
						}
					}
					return n
				}
				if nonLoad(after) != nonLoad(before)+1 {
					t.Errorf("exec %v set %v: %d other program headers, want %d", exec, set, nonLoad(after), nonLoad(before)+1)
				}
				stacks := 0
				for _, p := range after.Progs {
					if p.Type == elf.PT_GNU_STACK {
						stacks++
						if p.Align != 1 || p.Filesz != 0 || p.Memsz != 0 {
							t.Errorf("PT_GNU_STACK %+v: want align 1 and no size", p.ProgHeader)
						}
					}
				}
				if stacks != 1 {
					t.Errorf("exec %v set %v: %d PT_GNU_STACK", exec, set, stacks)
				}
				// nothing else changed: the dynamic tables read back the same
				v0, v1 := parseT(t, img), parseT(t, out)
				i0, _, _ := v0.Interpreter()
				i1, _, _ := v1.Interpreter()
				r0, _, _ := v0.Runpath()
				r1, _, _ := v1.Runpath()
				n0, _ := v0.Needed()
				n1, _ := v1.Needed()
				if i0 != i1 || r0 != r1 || !slices.Equal(n0, n1) {
					t.Errorf("exec %v set %v: interpreter %q/%q, runpath %q/%q, needed %v/%v", exec, set, i0, i1, r0, r1, n0, n1)
				}
			}
		}
	})
}

// A refused SetExecStack leaves the File exactly as it was: the layout works on
// a copy of the image, so the e_phnum it writes before the refusal never
// reaches the File. A later edit in the same Patch callback still works, and a
// second SetExecStack is refused the same way.
func TestRefusedExecStackLeavesTheFileUntouched(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		defer failOnCrash(t)
		priors := map[string]func(f *File) error{
			"alone":  func(f *File) error { return nil },
			"needed": func(f *File) error { _, err := f.AddNeeded("libprior.so.1"); return err },
			"rpath":  func(f *File) error { _, err := f.SetRpath("/a/rather/longer/runpath/than/before", true); return err },
			"interp": func(f *File) error { _, err := f.SetInterpreter("/lib/a-much-longer-loader.so.1"); return err },
		}
		for name, prior := range priors {
			s := abiSpec(class, be)
			s.Exec = true
			f, err := Parse(slices.Clone(elfgen.BuildLayout(s)))
			if err != nil {
				t.Fatal(err)
			}
			if err := prior(f); err != nil {
				t.Fatalf("%s: prior edit: %v", name, err)
			}
			snap, nprogs := slices.Clone(f.Bytes()), len(f.progs)
			for round := 0; round < 2; round++ {
				_, err := f.SetExecStack(round == 0)
				var ns *NoSpaceError
				if !errors.As(err, &ns) || !strings.Contains(err.Error(), "needs a program header") || strings.Contains(err.Error(), "slot holds") {
					t.Fatalf("%s round %d: %v, want a NoSpaceError naming the missing program header", name, round, err)
				}
				if !bytes.Equal(f.Bytes(), snap) || len(f.progs) != nprogs {
					t.Fatalf("%s round %d: the refused edit altered the File", name, round)
				}
				if round == 0 {
					if _, err := f.AddNeeded("libafter.so.1"); err != nil {
						t.Fatalf("%s: AddNeeded after a refusal: %v", name, err)
					}
					snap, nprogs = slices.Clone(f.Bytes()), len(f.progs)
				}
			}
			if _, err := elf.NewFile(bytes.NewReader(f.Bytes())); err != nil {
				t.Errorf("%s: debug/elf: %v", name, err)
			}
		}
	})
}
