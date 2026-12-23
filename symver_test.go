package elfpatch

import (
	"bytes"
	"errors"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func versymImage() []byte {
	return elfgen.BuildLayout(elfgen.LSpec{Class: 64, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b", Symbols: []string{"foo", "bar"}, Versym: true})
}

func TestClearSymbolVersionRefusals(t *testing.T) {
	img := versymImage()
	for _, c := range []struct {
		name  string
		names []string
		want  error
	}{
		{"unknown", []string{"nope"}, ErrNoSymbol},
		{"one unknown among known", []string{"foo", "nope"}, ErrNoSymbol},
		{"empty", []string{""}, ErrUnsupported},
		{"NUL inside", []string{"foo\x00"}, ErrUnsupported},
	} {
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.ClearSymbolVersion(c.names...); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if !bytes.Equal(f.data, img) {
			t.Errorf("%s: the image changed although the edit was refused", c.name)
		}
	}
}

// With no name there is nothing to do, whatever the file holds: no section is
// looked for, so a file without .gnu.version is not refused.
func TestClearSymbolVersionNoNames(t *testing.T) {
	plain := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b", Symbols: []string{"foo"}})
	f, err := Parse(bytes.Clone(plain))
	if err != nil {
		t.Fatal(err)
	}
	if cs, err := f.ClearSymbolVersion(); err != nil || len(cs) != 0 {
		t.Fatalf("no names: %v, %v", cs, err)
	}
	if _, err := f.ClearSymbolVersion("foo"); !errors.Is(err, ErrNoVersym) {
		t.Fatalf("no .gnu.version: got %v, want ErrNoVersym", err)
	}
}

// A file whose section headers cannot be read is refused, with the loader's
// error and nothing written.
func TestClearSymbolVersionRefusesAnUnreadableLayout(t *testing.T) {
	img := elfgen.Build(elfgen.Spec{Class: 64, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b", Symbols: []string{"foo"}})
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	var cs []Change
	func() {
		// Without the refusal the edit would go on with no layout; say so as an
		// assertion, not as a crash.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panicked on an image without section headers: %v", r)
			}
		}()
		cs, err = f.ClearSymbolVersion("foo")
	}()
	if err == nil || len(cs) != 0 {
		t.Fatalf("got %v, %v: an image without section headers must be refused", cs, err)
	}
	if !bytes.Equal(f.data, img) {
		t.Fatal("the image changed although the edit was refused")
	}
}

func TestClearSymbolVersionClearsEntries(t *testing.T) {
	f, err := Parse(versymImage())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := f.ClearSymbolVersion("foo")
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].Field != "symbol-version" || cs[0].Old != "foo@2" || cs[0].New != "foo@1" {
		t.Fatalf("changes %+v", cs)
	}
	// Already at 1: a second clear changes nothing.
	if cs, err := f.ClearSymbolVersion("foo"); err != nil || len(cs) != 0 {
		t.Fatalf("second clear: %v, %v", cs, err)
	}
}
