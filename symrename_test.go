package elfpatch

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func TestParseRenameMap(t *testing.T) {
	m, err := ParseRenameMap([]byte("foo bar\n\n  baz\tqux  \r\nx y"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || m["foo"] != "bar" || m["baz"] != "qux" || m["x"] != "y" {
		t.Fatalf("got %v", m)
	}
	if m, err := ParseRenameMap(nil); err != nil || len(m) != 0 {
		t.Fatalf("empty map: %v, %v", m, err)
	}
}

// judged runs f and returns its error; a crash of f is a plain failure of the
// test, not a panic, so that a guard whose removal only crashes the code behind
// it is still seen to be asserted.
// A call that does not return within judgedLimit is a failure too (a loop that a
// guard was there to cut); its goroutine is left behind, which only happens when
// the test has already failed.
func judged(t *testing.T, name string, f func() error) error {
	t.Helper()
	const judgedLimit = 20 * time.Second
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s: the code crashed instead of refusing: %v", name, r)
				done <- errors.New("crashed")
			}
		}()
		done <- f()
	}()
	timer := time.NewTimer(judgedLimit)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		t.Errorf("%s: no answer within %v", name, judgedLimit)
		return errors.New("no answer")
	}
}

func TestParseRenameMapRefusals(t *testing.T) {
	var many strings.Builder
	for i := 0; i <= maxMapEntries; i++ {
		fmt.Fprintf(&many, "o%d n%d\n", i, i)
	}
	for _, c := range []struct{ name, in string }{
		{"one name", "foo\n"},
		{"three names", "a b c\n"},
		{"duplicate old", "a b\na c\n"},
		{"duplicate old, same new", "a b\na b\n"},
		{"version tag in old", "a@V b\n"},
		{"version tag in new", "a b@@V\n"},
		{"NUL", "a b\x00\n"},
		{"NUL in a line of its own", "\x00\n"},
		{"too long a name", "a " + strings.Repeat("n", maxSymName+1) + "\n"},
		{"too large", strings.Repeat("\n", maxMapBytes+1)},
		{"too many entries", many.String()},
	} {
		var m map[string]string
		err := judged(t, c.name, func() (err error) { m, err = ParseRenameMap([]byte(c.in)); return })
		if !errors.Is(err, ErrBadMap) || m != nil {
			t.Errorf("%s: got %v, %v, want ErrBadMap", c.name, m, err)
		}
	}
	// A NUL is refused for itself, before any line is read.
	// (the map's own refusal, not the one of a name: "a b c" would otherwise be
	// refused by its count).
	for _, in := range []string{"a b\x00\n", "a b c\x00\n", "x y\nfoo\n\x00"} {
		err := judged(t, "NUL", func() error { _, err := ParseRenameMap([]byte(in)); return err })
		if err == nil || !strings.Contains(err.Error(), "the map holds a NUL") {
			t.Errorf("%q: got %v, want the NUL refusal of the map", in, err)
		}
	}
	// A line of one name and a line of three are refused by their count.
	for _, in := range []string{"foo\n", "a b c\n"} {
		err := judged(t, in, func() error { _, err := ParseRenameMap([]byte(in)); return err })
		if err == nil || !strings.Contains(err.Error(), "want OLD NEW") {
			t.Errorf("%q: got %v, want the field-count refusal", in, err)
		}
	}
	// The bounds themselves are accepted.
	if _, err := ParseRenameMap([]byte("a " + strings.Repeat("n", maxSymName) + "\n")); err != nil {
		t.Errorf("a name of exactly %d bytes: %v", maxSymName, err)
	}
	var ok strings.Builder
	for i := 0; i < maxMapEntries; i++ {
		fmt.Fprintf(&ok, "o%d n%d\n", i, i)
	}
	if m, err := ParseRenameMap([]byte(ok.String())); err != nil || len(m) != maxMapEntries {
		t.Errorf("exactly %d entries: %d, %v", maxMapEntries, len(m), err)
	}
}

// dynView is a .dynsym read with the standard library, not with this package.
type dynView struct {
	names []string // symbol i+1
	shndx []int
	vers  []uint16 // by symbol index, entry 0 included
	rela  [][2]uint64
	gnu   []byte
	sysv  []byte
	order binary.ByteOrder
	ws    int
	str   []byte
}

func readDyn(t *testing.T, img []byte) dynView {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	d := dynView{order: ef.ByteOrder, ws: 8}
	if ef.Class == elf.ELFCLASS32 {
		d.ws = 4
	}
	syms, err := ef.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		d.names = append(d.names, s.Name)
		d.shndx = append(d.shndx, int(s.Section))
	}
	data := func(name string) []byte {
		s := ef.Section(name)
		if s == nil {
			return nil
		}
		b, err := s.Data()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for b := data(".gnu.version"); len(b) >= 2; b = b[2:] {
		d.vers = append(d.vers, d.order.Uint16(b))
	}
	d.gnu, d.sysv, d.str = data(".gnu.hash"), data(".hash"), data(".dynstr")
	ent := 3 * d.ws
	rb := data(".rela.dyn")
	for at := 0; at+ent <= len(rb); at += ent {
		var info uint64
		var add uint64
		if d.ws == 8 {
			info, add = d.order.Uint64(rb[at+8:]), d.order.Uint64(rb[at+16:])
			info >>= 32
		} else {
			info, add = uint64(d.order.Uint32(rb[at+4:])), uint64(d.order.Uint32(rb[at+8:]))
			info >>= 8
		}
		d.rela = append(d.rela, [2]uint64{info, add})
	}
	return d
}

// lookupGNU finds name as a dynamic loader does: Bloom filter, bucket, chain.
func (d dynView) lookupGNU(name string) (int, bool) {
	if d.gnu == nil {
		return 0, false
	}
	nb, symndx := d.order.Uint32(d.gnu), d.order.Uint32(d.gnu[4:])
	mask, sh := d.order.Uint32(d.gnu[8:]), d.order.Uint32(d.gnu[12:])
	h := uint32(5381)
	for _, c := range []byte(name) {
		h = h*33 + uint32(c)
	}
	bloom := d.gnu[16:]
	bits := uint32(d.ws * 8)
	w := (h / bits) & (mask - 1)
	var word uint64
	if d.ws == 8 {
		word = d.order.Uint64(bloom[w*8:])
	} else {
		word = uint64(d.order.Uint32(bloom[w*4:]))
	}
	if word>>(h%bits)&1 == 0 || word>>((h>>sh)%bits)&1 == 0 {
		return 0, false
	}
	buckets := d.gnu[16+int(mask)*d.ws:]
	chain := buckets[4*nb:]
	i := d.order.Uint32(buckets[4*(h%nb):])
	if i < symndx {
		return 0, false
	}
	for ; ; i++ {
		c := d.order.Uint32(chain[4*(i-symndx):])
		if c|1 == h|1 && d.names[i-1] == name {
			return int(i), true
		}
		if c&1 != 0 {
			return 0, false
		}
	}
}

// lookupSysV finds name through .hash.
func (d dynView) lookupSysV(name string) (int, bool) {
	nb, nchain := d.order.Uint32(d.sysv), d.order.Uint32(d.sysv[4:])
	var h uint32
	for _, c := range []byte(name) {
		h = h<<4 + uint32(c)
		if g := h & 0xf0000000; g != 0 {
			h ^= g >> 24
			h &^= g
		}
	}
	buckets := d.sysv[8:]
	chain := buckets[4*nb:]
	i := d.order.Uint32(buckets[4*(h%nb):])
	for n := uint32(0); i != 0 && n <= nchain; n++ {
		if d.names[i-1] == name {
			return int(i), true
		}
		i = d.order.Uint32(chain[4*i:])
	}
	return 0, false
}

func renameSpec(class int, big bool, buckets int) elfgen.LSpec {
	syms := []string{"imp1"}
	for i := 1; i <= 9; i++ {
		syms = append(syms, fmt.Sprintf("a%d", i))
	}
	return elfgen.LSpec{
		Class: class, BigEndian: big, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b",
		Symbols: syms, Imports: 1, GNUHash: buckets, Rela: true, Versym: true, VersymSpread: true,
	}
}

func TestRenameDynamicSymbols(t *testing.T) {
	m := map[string]string{
		"a2":   "zz_renamed_long_name_2",
		"a5":   "q5",
		"imp1": "imp1_renamed",
		"a7":   "a7", // a no-op
		"a9":   "a1_",
	}
	for _, class := range []int{32, 64} {
		for _, big := range []bool{false, true} {
			for _, buckets := range []int{0, 1, 3, 7} {
				name := fmt.Sprintf("class%d-big%v-buckets%d", class, big, buckets)
				img := elfgen.BuildLayout(renameSpec(class, big, buckets))
				before := readDyn(t, img)
				f, err := Parse(bytes.Clone(img))
				if err != nil {
					t.Fatal(name, err)
				}
				cs, err := f.RenameDynamicSymbols(m)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if len(cs) != 4 {
					t.Errorf("%s: %d changes, want 4 (the no-op is not one): %+v", name, len(cs), cs)
				}
				for _, c := range cs {
					if c.Field != "dynamic-symbol" || m[c.Old] != c.New {
						t.Errorf("%s: change %+v", name, c)
					}
				}
				after := readDyn(t, f.Bytes())
				if len(after.names) != len(before.names) {
					t.Fatalf("%s: %d symbols became %d", name, len(before.names), len(after.names))
				}
				want := func(n string) string {
					if r, ok := m[n]; ok {
						return r
					}
					return n
				}
				// Every original symbol: renamed, same version, found by both hashes.
				verOf := map[string]uint16{}
				for i, n := range before.names {
					verOf[want(n)] = before.vers[i+1]
				}
				for i, n := range after.names {
					if v, ok := verOf[n]; !ok || after.vers[i+1] != v {
						t.Errorf("%s: symbol %q has version %d, want %d", name, n, after.vers[i+1], v)
					}
					if buckets > 0 {
						if j, ok := after.lookupGNU(n); n != "imp1_renamed" && (!ok || after.names[j-1] != n) {
							t.Errorf("%s: .gnu.hash does not find %q", name, n)
						}
					}
					if j, ok := after.lookupSysV(n); !ok || after.names[j-1] != n {
						t.Errorf("%s: .hash does not find %q", name, n)
					}
				}
				for _, old := range []string{"a2", "a5", "imp1", "a9"} {
					if _, ok := after.lookupSysV(old); ok {
						t.Errorf("%s: .hash still finds the old name %q", name, old)
					}
					if _, ok := after.lookupGNU(old); ok {
						t.Errorf("%s: .gnu.hash still finds the old name %q", name, old)
					}
				}
				// The imports stay below symndx, so the first symbol is still the import.
				if after.shndx[0] != 0 {
					t.Errorf("%s: symbol 1 is no longer undefined", name)
				}
				// Each relocation still names the symbol it named (the addend is the
				// original symbol index).
				if len(after.rela) != len(before.rela) {
					t.Fatalf("%s: relocations %d -> %d", name, len(before.rela), len(after.rela))
				}
				for k, r := range after.rela {
					orig := before.names[before.rela[k][0]-1]
					if got := after.names[r[0]-1]; got != want(orig) {
						t.Errorf("%s: relocation %d names %q, want %q", name, k, got, want(orig))
					}
					if r[1] != before.rela[k][1] {
						t.Errorf("%s: relocation %d: addend %d -> %d", name, k, before.rela[k][1], r[1])
					}
				}
				if buckets > 1 && slices.Equal(before.names, renamed(before.names, want)) {
					t.Errorf("%s: nothing changed", name)
				}
				// The result is a file this package reads, and the edit is repeatable
				// on a fresh parse of it.
				g, err := Parse(bytes.Clone(f.Bytes()))
				if err != nil {
					t.Fatalf("%s: the result does not parse: %v", name, err)
				}
				if _, err := g.RenameDynamicSymbols(map[string]string{"q5": "q5b"}); err != nil {
					t.Errorf("%s: a rename on a renamed file: %v", name, err)
				}
			}
		}
	}
}

func renamed(names []string, f func(string) string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = f(n)
	}
	return out
}

// A rename that must reorder does, in the order of hash modulo bucket count; one
// that need not leaves the symbol table as it was.
func TestRenameReordersOnlyWhenTheHashRequiresIt(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	before := readDyn(t, img)
	f, _ := Parse(bytes.Clone(img))
	// a name with the same hash bucket as the old one would keep the order; find
	// the identity case by renaming a symbol to a name of the same bucket.
	old := "a3"
	var nn string
	for i := 0; ; i++ {
		c := fmt.Sprintf("same%d", i)
		if gnuHashOf(c)%3 == gnuHashOf(old)%3 {
			nn = c
			break
		}
	}
	if _, err := f.RenameDynamicSymbols(map[string]string{old: nn}); err != nil {
		t.Fatal(err)
	}
	after := readDyn(t, f.Bytes())
	for i, n := range before.names {
		if n == old {
			n = nn
		}
		if after.names[i] != n {
			t.Errorf("symbol %d is %q, want %q (same bucket: no move)", i+1, after.names[i], n)
		}
	}
}

func TestRenameRefusals(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	mips := renameSpec(64, false, 3)
	mips.Machine = 8
	cases := []struct {
		name string
		img  []byte
		m    map[string]string
		want error
	}{
		{"unknown", img, map[string]string{"nope": "x"}, ErrNoSymbol},
		{"one unknown among known", img, map[string]string{"a1": "x", "nope": "y"}, ErrNoSymbol},
		{"empty old", img, map[string]string{"": "x"}, ErrBadMap},
		{"empty new", img, map[string]string{"a1": ""}, ErrBadMap},
		{"NUL", img, map[string]string{"a1": "x\x00y"}, ErrBadMap},
		{"version tag", img, map[string]string{"a1@V": "x"}, ErrBadMap},
		{"too long", img, map[string]string{"a1": strings.Repeat("n", maxSymName+1)}, ErrBadMap},
		{"MIPS", elfgen.BuildLayout(mips), map[string]string{"a1": "x"}, ErrUnsupported},
		{"no section headers", elfgen.Build(elfgen.Spec{Class: 64, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b", Symbols: []string{"foo"}}), map[string]string{"foo": "x"}, nil},
	}
	for _, c := range cases {
		f, err := Parse(bytes.Clone(c.img))
		if err != nil {
			t.Fatal(c.name, err)
		}
		cs, err := f.RenameDynamicSymbols(c.m)
		if err == nil || len(cs) != 0 || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: got %v, %v, want %v", c.name, cs, err, c.want)
		}
		if !bytes.Equal(f.Bytes(), c.img) {
			t.Errorf("%s: the image changed although the edit was refused", c.name)
		}
	}
	// A map over the entry bound, handed to the method without the parser.
	big := map[string]string{}
	for i := 0; i <= maxMapEntries; i++ {
		big[fmt.Sprintf("o%d", i)] = "n"
	}
	f, _ := Parse(bytes.Clone(img))
	if _, err := f.RenameDynamicSymbols(big); !errors.Is(err, ErrBadMap) {
		t.Errorf("an oversized map: %v", err)
	}
	// No entries, nothing to do, nothing refused.
	if cs, err := f.RenameDynamicSymbols(nil); err != nil || len(cs) != 0 {
		t.Errorf("empty map: %v, %v", cs, err)
	}
}

func TestRenameAndClearSymbolVersionExcludeEachOther(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	f, _ := Parse(bytes.Clone(img))
	if _, err := f.RenameDynamicSymbols(map[string]string{"a1": "x1"}); err != nil {
		t.Fatal(err)
	}
	done := bytes.Clone(f.Bytes())
	if _, err := f.RenameDynamicSymbols(map[string]string{"a2": "x2"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("a second rename: %v", err)
	}
	if _, err := f.ClearSymbolVersion("a2"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("clear after rename: %v", err)
	}
	if !bytes.Equal(f.Bytes(), done) {
		t.Error("a refused edit changed the image")
	}
	g, _ := Parse(bytes.Clone(img))
	if _, err := g.ClearSymbolVersion("a2"); err != nil {
		t.Fatal(err)
	}
	cleared := bytes.Clone(g.Bytes())
	if _, err := g.RenameDynamicSymbols(map[string]string{"a1": "x1"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("rename after clear: %v", err)
	}
	if !bytes.Equal(g.Bytes(), cleared) {
		t.Error("a refused edit changed the image")
	}
}

// Two symbols may take the same name (the linker allows it, for versions).
func TestRenameToAnExistingName(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(32, true, 3))
	f, _ := Parse(bytes.Clone(img))
	if _, err := f.RenameDynamicSymbols(map[string]string{"a3": "a4"}); err != nil {
		t.Fatal(err)
	}
	d := readDyn(t, f.Bytes())
	n := 0
	for _, s := range d.names {
		if s == "a4" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d symbols named a4, want 2", n)
	}
}

// A file whose GNU hash header lies is refused, not followed.
func TestRenameRefusesAMalformedGNUHash(t *testing.T) {
	for _, c := range []struct {
		name string
		at   int // offset in .gnu.hash
		val  uint32
	}{
		{"zero buckets", 0, 0},
		{"symndx beyond the table", 4, 1000},
		{"symndx zero", 4, 0},
		{"Bloom size not a power of two", 8, 3},
		{"Bloom size zero", 8, 0},
	} {
		img := elfgen.BuildLayout(renameSpec(64, false, 3))
		at := sectionOffset(t, img, ".gnu.hash") + c.at
		binary.LittleEndian.PutUint32(img[at:], c.val)
		orig := bytes.Clone(img)
		f, err := Parse(img)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if _, err := f.RenameDynamicSymbols(map[string]string{"a1": "x1"}); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
		if !bytes.Equal(f.Bytes(), orig) {
			t.Errorf("%s: the image changed although the edit was refused", c.name)
		}
	}
}

// setSectionType rewrites sh_type of the named section of a 64-bit
// little-endian generated image.
func setSectionType(t *testing.T, img []byte, name string, typ uint32) {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range ef.Sections {
		if s.Name == name {
			at := int(binary.LittleEndian.Uint64(img[0x28:])) + i*64 + 4
			binary.LittleEndian.PutUint32(img[at:], typ)
			return
		}
	}
	t.Fatalf("no %s", name)
}

// Something that holds .dynsym indices and that the reorder cannot follow is
// refused, whatever its type: an allow-list, not a list of the known culprits.
func TestRenameRefusesWhatMayHoldSymbolIndices(t *testing.T) {
	const soname, rela, relasz = 14, 7, 8
	for _, c := range []struct {
		name string
		edit func(t *testing.T, img []byte)
	}{
		{"Android packed relocations", func(t *testing.T, img []byte) {
			setSectionType(t, img, ".rela.dyn", 0x60000002)
			setDynTag(t, img, rela, 0x60000011)
			setDynTag(t, img, relasz, 0x60000012)
		}},
		{"an unknown section type tied to .dynsym", func(t *testing.T, img []byte) {
			setSectionType(t, img, ".rela.dyn", 0x6fff0001)
		}},
		{"an unknown section type tied to .dynsym that nothing points at", func(t *testing.T, img []byte) {
			ef, err := elf.NewFile(bytes.NewReader(img))
			if err != nil {
				t.Fatal(err)
			}
			var dynsym, interp int
			for i, s := range ef.Sections {
				switch s.Name {
				case ".dynsym":
					dynsym = i
				case ".interp":
					interp = i
				}
			}
			binary.LittleEndian.PutUint32(img[int(binary.LittleEndian.Uint64(img[0x28:]))+interp*64+40:], uint32(dynsym))
			setSectionType(t, img, ".interp", 0x6fff0001)
		}},
		{"SHT_SUNW_syminfo", func(t *testing.T, img []byte) { setSectionType(t, img, ".shstrtab", 0x6ffffffc) }},
		{"SHT_CREL", func(t *testing.T, img []byte) { setSectionType(t, img, ".shstrtab", 0x40000014) }},
		{"DT_SYMINFO", func(t *testing.T, img []byte) { setDynTag(t, img, soname, 0x6ffffeff) }},
		{"DT_ANDROID_RELA", func(t *testing.T, img []byte) { setDynTag(t, img, soname, 0x60000011) }},
		{"DT_CREL", func(t *testing.T, img []byte) { setDynTag(t, img, soname, 0x40000026) }},
		{"a tag at the bottom of the OS range", func(t *testing.T, img []byte) { setDynTag(t, img, soname, 0x60000003) }},
		{"an unknown OS tag", func(t *testing.T, img []byte) { setDynTag(t, img, soname, 0x6ffff000) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			img := elfgen.BuildLayout(renameSpec(64, false, 3))
			c.edit(t, img)
			orig := bytes.Clone(img)
			f, err := Parse(img)
			if err != nil {
				t.Fatal(err)
			}
			cs, err := f.RenameDynamicSymbols(map[string]string{"a2": "zz_renamed_long_name_2", "a5": "q5", "imp1": "imp1_renamed", "a9": "a1_"})
			if err == nil || len(cs) != 0 {
				t.Fatalf("accepted: %v, %v", cs, err)
			}
			if !bytes.Equal(f.Bytes(), orig) {
				t.Error("the image changed although the edit was refused")
			}
		})
	}
}

// The tags every current toolchain writes are not refused.
func TestDynTagKeepsSymbolIndices(t *testing.T) {
	for _, tag := range []int64{0, 1, 14, 0x6ffffef5, 0x6ffffff0, 0x6ffffff9, 0x6ffffffb, 0x6ffffffe, 0x6fffffff, 0x70000001, 0x7000000d} {
		if !dynTagKeepsSymbolIndices(tag) {
			t.Errorf("tag %#x refused", tag)
		}
	}
	for _, tag := range []int64{0x40000026, 0x60000000, 0x60000005, 0x6000000c, 0x6000000d, 0x6000000f, 0x60000012, 0x6ffffeff, 0x6ffffdfe, 0x6ffffefa} {
		if dynTagKeepsSymbolIndices(tag) {
			t.Errorf("tag %#x accepted", tag)
		}
	}
}

// A second shift of 32 or more is a shift by the count mod 32 in C and by the
// whole width in Go: the two disagree, so it is refused.
func TestRenameRefusesAGNUHashShiftOfThirtyTwo(t *testing.T) {
	for _, shift := range []uint32{32, 33, 1 << 31} {
		img := elfgen.BuildLayout(renameSpec(64, false, 3))
		binary.LittleEndian.PutUint32(img[sectionOffset(t, img, ".gnu.hash")+12:], shift)
		orig := bytes.Clone(img)
		f, err := Parse(img)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.RenameDynamicSymbols(map[string]string{"a1": "x1"}); err == nil {
			t.Errorf("shift %d accepted", shift)
		}
		if !bytes.Equal(f.Bytes(), orig) {
			t.Errorf("shift %d: the image changed although the edit was refused", shift)
		}
	}
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	binary.LittleEndian.PutUint32(img[sectionOffset(t, img, ".gnu.hash")+12:], 31)
	f, _ := Parse(img)
	if _, err := f.RenameDynamicSymbols(map[string]string{"a1": "x1"}); err != nil {
		t.Errorf("shift 31 refused: %v", err)
	}
}

// A file without .gnu.version is renamed and reordered all the same.
func TestRenameWithoutAVersionTable(t *testing.T) {
	spec := renameSpec(64, false, 3)
	spec.Versym, spec.VersymSpread = false, false
	img := elfgen.BuildLayout(spec)
	before := readDyn(t, img)
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"a2": "zz_renamed_long_name_2", "a5": "q5", "imp1": "imp1_renamed", "a9": "a1_"}
	var cs []Change
	err = judged(t, "no version table", func() (err error) { cs, err = f.RenameDynamicSymbols(m); return })
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != len(m) {
		t.Errorf("%d changes, want %d", len(cs), len(m))
	}
	after := readDyn(t, f.Bytes())
	got := slices.Clone(after.names)
	want := renamed(before.names, func(s string) string {
		if n, ok := m[s]; ok {
			return n
		}
		return s
	})
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("symbols %v, want %v", got, want)
	}
	for _, n := range after.names {
		if n == "imp1_renamed" {
			continue // an import: .gnu.hash does not cover it
		}
		if _, ok := after.lookupGNU(n); !ok {
			t.Errorf("%q is not found by the .gnu.hash lookup", n)
		}
	}
}

// An empty map is nothing to do, whatever was done to the file before; a map
// that renames every symbol to itself changes nothing.
func TestRenameWithNothingToRename(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.RenameDynamicSymbols(map[string]string{"a2": "zz_renamed_long_name_2"}); err != nil {
		t.Fatal(err)
	}
	if cs, err := f.RenameDynamicSymbols(map[string]string{}); err != nil || len(cs) != 0 {
		t.Errorf("an empty map after a rename: %v, %v", cs, err)
	}
	g, _ := Parse(bytes.Clone(img))
	var cs []Change
	err = judged(t, "no-op map", func() (err error) {
		cs, err = g.RenameDynamicSymbols(map[string]string{"a7": "a7", "a3": "a3"})
		return
	})
	if err != nil || len(cs) != 0 {
		t.Fatalf("a no-op map: %v, %v", cs, err)
	}
	if !bytes.Equal(g.Bytes(), img) {
		t.Errorf("a no-op map changed the image (%d bytes, was %d)", len(g.Bytes()), len(img))
	}
}

// A symbol version table under another name would be left misbound by the
// reorder, so it is refused rather than missed.
func TestRenameRefusesAVersymSectionUnderAnotherName(t *testing.T) {
	img := elfgen.BuildLayout(renameSpec(64, false, 3))
	i := bytes.Index(img, []byte(".gnu.version\x00"))
	if i < 0 {
		t.Skip("the image has no .gnu.version section")
	}
	img[i+len(".gnu.version")-1] = 'N'
	orig := bytes.Clone(img)
	f, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"a2": "zz_renamed_long_name_2", "a5": "q5", "imp1": "imp1_renamed", "a9": "a1_"}
	if _, err := f.RenameDynamicSymbols(m); err == nil {
		t.Error("accepted")
	}
	if !bytes.Equal(f.Bytes(), orig) {
		t.Error("the image changed although the edit was refused")
	}
}

func sectionOffset(t *testing.T, img []byte, name string) int {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	s := ef.Section(name)
	if s == nil {
		t.Fatalf("no %s", name)
	}
	return int(s.Offset)
}

// --- the hash builders and their judges

func randHashes(r *rand.Rand, n int) []uint32 {
	h := make([]uint32, n)
	for i := range h {
		h[i] = r.Uint32()
	}
	return h
}

func newGNU(o binary.ByteOrder, p gnuParams, count int) []byte {
	b := make([]byte, 16+int(p.maskwords)*int(p.ws)+4*int(p.nb)+4*(count-int(p.symndx)))
	o.PutUint32(b, p.nb)
	o.PutUint32(b[4:], p.symndx)
	o.PutUint32(b[8:], p.maskwords)
	o.PutUint32(b[12:], p.shift2)
	return b
}

func sortedTail(h []uint32, symndx, nb uint32) []uint32 {
	out := slices.Clone(h)
	slices.SortStableFunc(out[symndx:], func(a, b uint32) int {
		switch x, y := a%nb, b%nb; {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	})
	return out
}

func TestGNUHashBuilderIsJudgedValid(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for iter := 0; iter < 300; iter++ {
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			ws := uint64(4 << r.Intn(2))
			count := 1 + r.Intn(40)
			p := gnuParams{nb: uint32(1 + r.Intn(9)), symndx: uint32(1 + r.Intn(count)), maskwords: 1 << r.Intn(3), shift2: uint32(r.Intn(31)), ws: ws}
			h := sortedTail(randHashes(r, count), p.symndx, p.nb)
			b := newGNU(o, p, count)
			fillGNU(o, b, p, h)
			if err := checkGNUHash(o, b, p, h); err != nil {
				t.Fatalf("iteration %d: %v", iter, err)
			}
		}
	}
}

func TestGNUHashJudgeRefuses(t *testing.T) {
	o := binary.LittleEndian
	p := gnuParams{nb: 3, symndx: 2, maskwords: 2, shift2: 6, ws: 8}
	h := sortedTail([]uint32{0, 11, 100, 200, 301, 402, 503, 604}, p.symndx, p.nb)
	good := newGNU(o, p, len(h))
	fillGNU(o, good, p, h)
	if err := checkGNUHash(o, good, p, h); err != nil {
		t.Fatal(err)
	}
	bloomEnd := 16 + int(p.maskwords)*int(p.ws)
	bucketsEnd := bloomEnd + 4*int(p.nb)
	for _, c := range []struct {
		name string
		edit func(b []byte) []byte
	}{
		{"truncated", func(b []byte) []byte { return b[:len(b)-4] }},
		{"too short for a header", func(b []byte) []byte { return b[:8] }},
		{"another header", func(b []byte) []byte { o.PutUint32(b[12:], 7); return b }},
		{"a bucket pointing elsewhere", func(b []byte) []byte { o.PutUint32(b[bloomEnd:], o.Uint32(b[bloomEnd:])+1); return b }},
		{"a lost end bit", func(b []byte) []byte { b[len(b)-4] &^= 1; return b }},
		{"an early end bit", func(b []byte) []byte { b[bucketsEnd+4] |= 1; return b }}, // 100 is first of a run of three
		{"a chain with another hash", func(b []byte) []byte { b[bucketsEnd+1] ^= 0x10; return b }},
		{"a cleared Bloom filter", func(b []byte) []byte { clear(b[16:bloomEnd]); b[16] = 1; return b }},
	} {
		b := c.edit(bytes.Clone(good))
		if err := judged(t, c.name, func() error { return checkGNUHash(o, b, p, h) }); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// A header other than the one asked for is refused even where the Bloom
	// filter would let every symbol through (all bits set).
	ones := bytes.Clone(good)
	for i := 16; i < bloomEnd; i++ {
		ones[i] = 0xff
	}
	if err := checkGNUHash(o, ones, p, h); err != nil {
		t.Fatal(err)
	}
	o.PutUint32(ones[12:], 7)
	if err := checkGNUHash(o, ones, p, h); err == nil || !strings.Contains(err.Error(), "header is") {
		t.Errorf("another shift2 under an all-ones filter: %v", err)
	}
	// A header that is its own wish but not a valid one is refused.
	for _, c := range []struct {
		name string
		p    gnuParams
	}{
		{"no buckets", gnuParams{nb: 0, symndx: 2, maskwords: 2, shift2: 6, ws: 8}},
		{"no Bloom words", gnuParams{nb: 3, symndx: 2, maskwords: 0, shift2: 6, ws: 8}},
		{"Bloom words not a power of two", gnuParams{nb: 3, symndx: 2, maskwords: 3, shift2: 6, ws: 8}},
		{"symndx zero", gnuParams{nb: 3, symndx: 0, maskwords: 2, shift2: 6, ws: 8}},
		{"symndx beyond the table", gnuParams{nb: 3, symndx: uint32(len(h)) + 1, maskwords: 2, shift2: 6, ws: 8}},
	} {
		sz := 16 + int(c.p.maskwords)*int(c.p.ws) + 4*int(c.p.nb) + 4*(len(h)-int(c.p.symndx))
		b := make([]byte, sz)
		o.PutUint32(b, c.p.nb)
		o.PutUint32(b[4:], c.p.symndx)
		o.PutUint32(b[8:], c.p.maskwords)
		o.PutUint32(b[12:], c.p.shift2)
		for i := 16; i < 16+int(c.p.maskwords)*int(c.p.ws); i++ {
			b[i] = 0xff
		}
		err := judged(t, c.name, func() error { return checkGNUHash(o, b, c.p, h) })
		if err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Errorf("%s: got %v, want the invalid-header refusal", c.name, err)
		}
	}
	// The symbols out of order are refused, however the table was written.
	unsorted := slices.Clone(h)
	slices.Reverse(unsorted[p.symndx:])
	if slices.Equal(unsorted, h) {
		t.Fatal("test data is its own reverse")
	}
	bad := newGNU(o, p, len(h))
	fillGNU(o, bad, p, unsorted)
	if err := checkGNUHash(o, bad, p, unsorted); err == nil {
		t.Error("symbols out of bucket order accepted")
	}
	// No filter (every bit set) is left as it was and accepted.
	nf := bytes.Clone(good)
	for i := 16; i < bloomEnd; i++ {
		nf[i] = 0xff
	}
	fillGNU(o, nf, p, h)
	for i := 16; i < bloomEnd; i++ {
		if nf[i] != 0xff {
			t.Fatal("a filter of all ones was rewritten")
		}
	}
	if err := checkGNUHash(o, nf, p, h); err != nil {
		t.Error(err)
	}
}

func TestSysVHashBuilderIsJudgedValid(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for iter := 0; iter < 300; iter++ {
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			count := 1 + r.Intn(60)
			nb := uint32(1 + r.Intn(9))
			h := randHashes(r, count)
			b := make([]byte, 8+4*(int(nb)+count))
			o.PutUint32(b, nb)
			o.PutUint32(b[4:], uint32(count))
			fillSysV(o, b, h)
			if err := checkSysVHash(o, b, h); err != nil {
				t.Fatalf("iteration %d: %v", iter, err)
			}
		}
	}
}

func TestSysVHashJudgeRefuses(t *testing.T) {
	o := binary.LittleEndian
	h := []uint32{0, 10, 21, 32, 43, 54}
	b := make([]byte, 8+4*(3+len(h)))
	o.PutUint32(b, 3)
	o.PutUint32(b[4:], uint32(len(h)))
	fillSysV(o, b, h)
	if err := checkSysVHash(o, b, h); err != nil {
		t.Fatal(err)
	}
	chain := 8 + 4*3
	for _, c := range []struct {
		name string
		edit func(b []byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:6] }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-4] }},
		{"zero buckets", func(b []byte) []byte { o.PutUint32(b, 0); return b }},
		{"another chain count", func(b []byte) []byte { o.PutUint32(b[4:], 99); return b }},
		{"a symbol on no chain", func(b []byte) []byte { clear(b[8 : 8+12]); return b }},
		{"a loop", func(b []byte) []byte { o.PutUint32(b[chain+4:], 1); return b }},
		{"a chain out of range", func(b []byte) []byte { o.PutUint32(b[8:], 99); return b }},
	} {
		bb := c.edit(bytes.Clone(b))
		if err := judged(t, c.name, func() error { return checkSysVHash(o, bb, h) }); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// A chain that runs into itself is cut by the check, which says so.
	lp := bytes.Clone(b)
	o.PutUint32(lp[chain+4:], 1)
	if err := judged(t, "a loop", func() error { return checkSysVHash(o, lp, h) }); err == nil || !strings.Contains(err.Error(), "reached twice") {
		t.Errorf("a loop: got %v, want the reached-twice refusal", err)
	}
	// A symbol in the wrong bucket: its chain is walked from another bucket.
	w := bytes.Clone(b)
	other := []uint32{0, 11, 21, 32, 43, 54}
	if err := checkSysVHash(o, w, other); err == nil {
		t.Error("a symbol in another bucket than its hash says accepted")
	}
}

// With one bucket, as Go binaries have, the check stays linear: every symbol is
// on the one chain.
func TestSysVHashJudgeOneBucketIsLinear(t *testing.T) {
	o := binary.LittleEndian
	h := make([]uint32, 20000)
	b := make([]byte, 8+4*(1+len(h)))
	o.PutUint32(b, 1)
	o.PutUint32(b[4:], uint32(len(h)))
	fillSysV(o, b, h)
	if err := checkSysVHash(o, b, h); err != nil {
		t.Fatal(err)
	}
}

func FuzzParseRenameMap(f *testing.F) {
	for _, s := range []string{"a b\n", "a b\nc d", "", "a\tb\r\n\n", "a b\na c", "a@x b", "a b\x00", "a  b  c"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseRenameMap(data)
		if err != nil {
			if m != nil || !errors.Is(err, ErrBadMap) {
				t.Fatalf("error %v with map %v", err, m)
			}
			return
		}
		if len(m) > maxMapEntries {
			t.Fatalf("%d entries", len(m))
		}
		var out bytes.Buffer
		for o, n := range m {
			if checkSymName(o) != nil || checkSymName(n) != nil {
				t.Fatalf("accepted %q -> %q", o, n)
			}
			fmt.Fprintf(&out, "%s %s\n", o, n)
		}
		again, err := ParseRenameMap(out.Bytes())
		if err != nil || len(again) != len(m) {
			t.Fatalf("a printed map does not parse back: %v", err)
		}
		for o, n := range m {
			if again[o] != n {
				t.Fatalf("%q: %q became %q", o, n, again[o])
			}
		}
	})
}

// FuzzRenameHash builds both tables for symbols whose hashes are the fuzz input
// and requires the independent judges to accept them.
func FuzzRenameHash(f *testing.F) {
	f.Add([]byte{3, 1, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Add([]byte{1, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0})
	f.Add([]byte{255, 7, 7, 31})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 {
			return
		}
		nb := uint32(data[0])%16 + 1
		ws := uint64(4 << (data[1] & 1))
		mask := uint32(1) << (data[2] % 4)
		shift2 := uint32(data[3] % 32)
		var h []uint32
		for rest := data[4:]; len(rest) >= 4 && len(h) < 512; rest = rest[4:] {
			h = append(h, binary.LittleEndian.Uint32(rest))
		}
		if len(h) == 0 {
			return
		}
		symndx := uint32(1)
		if len(h) > 2 {
			symndx = uint32(data[0]>>4)%uint32(len(h)) + 1
		}
		for _, o := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			p := gnuParams{nb: nb, symndx: symndx, maskwords: mask, shift2: shift2, ws: ws}
			hs := sortedTail(h, symndx, nb)
			g := newGNU(o, p, len(hs))
			fillGNU(o, g, p, hs)
			if err := checkGNUHash(o, g, p, hs); err != nil {
				t.Fatal(err)
			}
			s := make([]byte, 8+4*(int(nb)+len(h)))
			o.PutUint32(s, nb)
			o.PutUint32(s[4:], uint32(len(h)))
			fillSysV(o, s, h)
			if err := checkSysVHash(o, s, h); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// FuzzRenameImage renames symbols in whatever the fuzzer makes of a valid
// library: never a panic, and a refused edit leaves the file as it was. An
// accepted one has been through the verifier of Patch's transaction, which the
// method itself runs.
func FuzzRenameImage(f *testing.F) {
	for _, buckets := range []int{0, 1, 3} {
		f.Add(elfgen.BuildLayout(renameSpec(64, false, buckets)), "a2", "zz_long_name_for_a2")
		f.Add(elfgen.BuildLayout(renameSpec(32, true, buckets)), "a5", "q")
	}
	f.Fuzz(func(t *testing.T, img []byte, old, nw string) {
		if len(img) > 1<<16 {
			return
		}
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			return
		}
		before := bytes.Clone(f.Bytes())
		_, err = f.RenameDynamicSymbols(map[string]string{old: nw})
		if err != nil && !bytes.Equal(f.Bytes(), before) {
			t.Fatalf("a refused rename (%v) changed the image", err)
		}
	})
}
