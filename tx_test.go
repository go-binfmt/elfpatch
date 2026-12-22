package elfpatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// txEdits is every public editing method, with arguments that provoke its
// refusals (a value too long for its slot, a growth that is not possible, a
// name that is not there). A method added to File without a row here is caught
// by TestEveryEditingMethodIsInTheTable.
func txEdits() map[string]func(f *File) ([]Change, error) {
	long := "/this/is/a/very/long/value/that/does/not/fit/anywhere/in/the/old/slot"
	return map[string]func(f *File) ([]Change, error){
		"AddNeeded":          func(f *File) ([]Change, error) { return f.AddNeeded("libz.so.1") },
		"AddNeededTwo":       func(f *File) ([]Change, error) { return f.AddNeeded("libz.so.1", long) },
		"SetSoname":          func(f *File) ([]Change, error) { return f.SetSoname(long) },
		"SetRpath":           func(f *File) ([]Change, error) { return f.SetRpath(long, false) },
		"SetRpathForce":      func(f *File) ([]Change, error) { return f.SetRpath(long, true) },
		"AddRpath":           func(f *File) ([]Change, error) { return f.AddRpath(long, false) },
		"AddRpathForce":      func(f *File) ([]Change, error) { return f.AddRpath(long, true) },
		"RemoveRpath":        func(f *File) ([]Change, error) { return f.RemoveRpath() },
		"SetInterpreter":     func(f *File) ([]Change, error) { return f.SetInterpreter(long) },
		"NoDefaultLib":       func(f *File) ([]Change, error) { return f.NoDefaultLib() },
		"AddDebugTag":        func(f *File) ([]Change, error) { return f.AddDebugTag() },
		"ReplaceNeeded":      func(f *File) ([]Change, error) { return f.ReplaceNeeded("liba.so.1", long) },
		"ReplaceNeededSh":    func(f *File) ([]Change, error) { return f.ReplaceNeeded("liba.so.1", "libq.so") },
		"RemoveNeeded":       func(f *File) ([]Change, error) { return f.RemoveNeeded("liba.so.1") },
		"RemoveNeededNone":   func(f *File) ([]Change, error) { return f.RemoveNeeded("libnone.so") },
		"ShrinkRpath":        func(f *File) ([]Change, error) { return f.ShrinkRpath([]string{"/nowhere"}) },
		"ShrinkRpathForce":   func(f *File) ([]Change, error) { return f.ShrinkRpathForce([]string{"/a"}, true) },
		"SetExecStackOn":     func(f *File) ([]Change, error) { return f.SetExecStack(true) },
		"SetExecStackOff":    func(f *File) ([]Change, error) { return f.SetExecStack(false) },
		"SetOSABIBad":        func(f *File) ([]Change, error) { return f.SetOSABI("nonesuch") },
		"SetOSABI":           func(f *File) ([]Change, error) { return f.SetOSABI("freebsd") },
		"ClearSymbolVersion": func(f *File) ([]Change, error) { return f.ClearSymbolVersion("foo") },
		"SetInterpreterNil":  func(f *File) ([]Change, error) { return f.SetInterpreter("") },
		"RenameDynamicSymbols": func(f *File) ([]Change, error) {
			return f.RenameDynamicSymbols(map[string]string{"foo": long})
		},
		"RenameDynamicSymbolsNone": func(f *File) ([]Change, error) {
			return f.RenameDynamicSymbols(map[string]string{"nonesuch": "x"})
		},
	}
}

func txImages() map[string][]byte {
	imgs := map[string][]byte{}
	for _, c := range []int{32, 64} {
		imgs[fmt.Sprintf("build%d", c)] = elfgen.Build(elfgen.Spec{Class: c, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b"})
		// liba.so.1 twice: once on its own, once as the tail of the rpath, so a
		// rename finds its first entry in place and refuses at the second.
		imgs[fmt.Sprintf("twice%d", c)] = elfgen.Build(elfgen.Spec{Class: c, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b/liba.so.1", TailNeeded: 9})
		for _, e := range []bool{false, true} {
			spec := elfgen.LSpec{Class: c, Exec: e, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b"}
			imgs[fmt.Sprintf("layout%d-exec%v", c, e)] = elfgen.BuildLayout(spec)
			// Dynamic symbols bound to a version, for ClearSymbolVersion.
			vspec := spec
			vspec.Symbols, vspec.Versym = []string{"foo", "bar"}, true
			imgs[fmt.Sprintf("versym%d-exec%v", c, e)] = elfgen.BuildLayout(vspec)
			// Hashed symbols, relocations naming them, for RenameDynamicSymbols.
			gspec := vspec
			gspec.GNUHash, gspec.Rela, gspec.VersymSpread = 2, true, true
			imgs[fmt.Sprintf("gnuhash%d-exec%v", c, e)] = elfgen.BuildLayout(gspec)
			// The section header table lies: e_shstrndx is out of range.
			d := elfgen.BuildLayout(spec)
			at := 62
			if c == 32 {
				at = 50
			}
			binary.LittleEndian.PutUint16(d[at:], 0x7fff)
			imgs[fmt.Sprintf("badshstr%d-exec%v", c, e)] = d
			// A PT_NULL header with junk members, further ones, a PT_GNU_STACK, and both.
			for name, s := range map[string]elfgen.LSpec{
				"null":  {NullPhdr: true},
				"nulls": {NullPhdr: true, MoreNull: 2},
				"stack": {Stack: 6},
				"both":  {NullPhdr: true, Stack: 7},
			} {
				s.Class, s.Exec = c, e
				s.Interp, s.Needed, s.Soname, s.Rpath = spec.Interp, spec.Needed, spec.Soname, spec.Rpath
				imgs[fmt.Sprintf("%s%d-exec%v", name, c, e)] = elfgen.BuildLayout(s)
			}
		}
	}
	return imgs
}

// Every exported File method that returns ([]Change, error) edits the file, and
// has a row in txEdits.
func TestEveryEditingMethodIsInTheTable(t *testing.T) {
	rows := txEdits()
	ft := reflect.TypeOf(&File{})
	changes := reflect.TypeOf([]Change(nil))
	seen := 0
	for i := 0; i < ft.NumMethod(); i++ {
		m := ft.Method(i)
		if m.Type.NumOut() != 2 || m.Type.Out(0) != changes {
			continue
		}
		seen++
		found := false
		for name := range rows {
			if len(name) >= len(m.Name) && name[:len(m.Name)] == m.Name {
				found = true
			}
		}
		if !found {
			t.Errorf("File.%s edits the file and has no row in txEdits", m.Name)
		}
	}
	if seen < 14 {
		t.Fatalf("only %d editing methods found", seen)
	}
}

// A refused edit leaves the whole File as Parse made it: the bytes, the parsed
// headers and entries, and every piece of bookkeeping (File is compared field
// by field, unexported ones included).
func TestRefusedEditLeavesTheWholeFile(t *testing.T) {
	refused, total := 0, 0
	for in, img := range txImages() {
		for en, ed := range txEdits() {
			total++
			f, err := Parse(bytes.Clone(img))
			if err != nil {
				t.Fatalf("%s: %v", in, err)
			}
			if _, err := ed(f); err == nil {
				continue
			}
			refused++
			want, err := Parse(bytes.Clone(img))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f, want) {
				t.Errorf("%s/%s was refused and altered the File (bytes equal %v)", in, en, bytes.Equal(f.data, want.data))
			}
		}
	}
	if refused < 100 {
		t.Fatalf("only %d of %d edits were refused: the table no longer provokes the refusals it exists for", refused, total)
	}
	t.Logf("refusals examined: %d of %d edits", refused, total)
}

// After a refusal the File is usable: a later edit gives what it gives on a
// File that never saw the refused one.
func TestEditAfterARefusalIsTheSameAsWithout(t *testing.T) {
	img := elfgen.Build(elfgen.Spec{Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/long/old/rpath"})
	long := "/a/much/longer/rpath/than/the/old/one"
	later := map[string]func(f *File) ([]Change, error){
		"SetRpath":     func(f *File) ([]Change, error) { return f.SetRpath("/short", false) },
		"RemoveNeeded": func(f *File) ([]Change, error) { return f.RemoveNeeded("liba.so.1") },
		"RemoveRpath":  func(f *File) ([]Change, error) { return f.RemoveRpath() },
		"AddNeeded":    func(f *File) ([]Change, error) { return f.AddNeeded("libz.so.1") },
	}
	for name, ed := range later {
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.ReplaceNeeded("liba.so.1", long); err == nil {
			t.Fatalf("%s: the refused edit was not refused", name)
		}
		g, _ := Parse(bytes.Clone(img))
		cf, errf := ed(f)
		cg, errg := ed(g)
		if fmt.Sprint(errf) != fmt.Sprint(errg) || !reflect.DeepEqual(cf, cg) || !reflect.DeepEqual(f, g) {
			t.Errorf("%s after a refusal: %v %v / %v %v", name, cf, errf, cg, errg)
		}
	}
}

// A successful edit is kept, and the transaction does not outlive it.
func TestSuccessfulEditIsKept(t *testing.T) {
	img := elfgen.Build(elfgen.Spec{Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b"})
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.SetRpath("/c", false); err != nil {
		t.Fatal(err)
	}
	if f.tx != nil {
		t.Fatal("the transaction is still open")
	}
	if got, _, _ := f.SearchPath(); got != "/c" {
		t.Fatalf("search path %q", got)
	}
	if bytes.Equal(f.Bytes(), img) {
		t.Fatal("the edit was undone")
	}
}
