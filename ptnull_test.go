package elfpatch

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// nullProgs returns the PT_NULL entries of an image, as Progs reports them.
func nullProgs(t *testing.T, img []byte) []Prog {
	t.Helper()
	var out []Prog
	for _, p := range mustParse(t, slices.Clone(img)).Progs() {
		if p.Type == 0 {
			out = append(out, p)
		}
	}
	return out
}

// elf(5): a PT_NULL entry is unused and its other members are undefined, so an
// offset and size far outside the file are no reason to refuse it.
func TestParseIgnoresNullSegmentRange(t *testing.T) {
	for _, class := range []int{32, 64} {
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			img := mkProgs(class, o, 40, 0, []Prog{
				{Type: 0, Off: 0xfffffff0, Filesz: 0xfffffff0, Memsz: 0xfffffff0},
				{Type: 1, Off: 0x100, Filesz: 4, Memsz: 4},
			}, 0x200)
			f, err := Parse(img)
			if err != nil {
				t.Fatalf("class %d: %v", class, err)
			}
			if got := f.Progs(); len(got) != 2 || got[0].Type != 0 || got[0].Filesz != 0xfffffff0 {
				t.Errorf("class %d: Progs %+v", class, got)
			}
		}
	}
}

// The very same range is still refused for every other kind of segment.
func TestParseRefusesTheSameRangeOnOtherSegments(t *testing.T) {
	for _, typ := range []uint32{1, 2, 3, 4, 5, 6, 7, 0x6474e551, 0x70000000} {
		for _, class := range []int{32, 64} {
			img := mkProgs(class, binary.LittleEndian, 40, 0, []Prog{
				{Type: typ, Off: 0xfffffff0, Filesz: 0xfffffff0, Memsz: 0xfffffff0},
			}, 0x200)
			_, err := Parse(img)
			if !errors.Is(err, ErrCorrupt) || !errors.Is(err, ErrSegmentRange) {
				t.Errorf("type %#x class %d: err %v, want ErrCorrupt and ErrSegmentRange", typ, class, err)
			}
		}
	}
}

// An ignored entry is never read as a range later: editing a file that carries
// one, including every growing edit, works, the verifier accepts the result,
// and the entry is left exactly as it was.
func TestGrowingEditsLeaveNullSegmentAlone(t *testing.T) {
	edits := map[string]func(*File) error{
		"add-needed": func(f *File) error { _, err := f.AddNeeded("libwithaverylongname.so.12"); return err },
		"soname":     func(f *File) error { _, err := f.SetSoname("lib" + strings.Repeat("long", 60) + ".so.12"); return err },
		"rpath":      func(f *File) error { _, err := f.AddRpath("/a/rather/long/run/path/to/libs", false); return err },
		"interp": func(f *File) error {
			_, err := f.SetInterpreter("/a/much/longer/interpreter/ld-linux-x86-64.so.2")
			return err
		},
	}
	for _, class := range []int{32, 64} {
		for _, be := range []bool{false, true} {
			for _, exec := range []bool{false, true} {
				for name, edit := range edits {
					spec := elfgen.LSpec{Class: class, BigEndian: be, Exec: exec, Interp: "/lib/ld.so.1",
						Needed: []string{"libm.so.6"}, Soname: "libx.so.1", Rpath: "/a", Notes: true, NullPhdr: true}
					img := elfgen.BuildLayout(spec)
					want := nullProgs(t, img)
					if len(want) != 1 {
						t.Fatalf("fixture has %d PT_NULL entries", len(want))
					}
					f := mustParse(t, slices.Clone(img))
					if err := edit(f); err != nil {
						if strings.Contains(err.Error(), "verification") {
							t.Errorf("%s class %d be %v exec %v: %v", name, class, be, exec, err)
						}
						continue
					}
					if !f.grown && name != "soname" { // an executable's soname may be rewritten in place
						t.Errorf("%s class %d be %v exec %v: the edit did not grow the file", name, class, be, exec)
					}
					if got := nullProgs(t, f.data); !slices.Equal(got, want) {
						t.Errorf("%s class %d be %v exec %v: PT_NULL %+v, was %+v", name, class, be, exec, got, want)
					}
				}
			}
		}
	}
}
