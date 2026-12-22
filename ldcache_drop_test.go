package elfpatch

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// growImage grows the RPATH of b and returns the file, or the refusal.
func growImage(b []byte) (*File, error) {
	f, err := Parse(b)
	if err != nil {
		return nil, err
	}
	_, err = f.SetRpath(strings.Repeat("/long/rpath:", 40), false)
	return f, err
}

// groupMembers reads the member indexes of the one SHT_GROUP section of b.
func groupMembers(t *testing.T, b []byte) []uint32 {
	t.Helper()
	l, err := loadLayoutKeep(b, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range l.sh[1:] {
		if s.typ != shtGroup {
			continue
		}
		var m []uint32
		for o := s.off + 4; o+4 <= s.off+s.size; o += 4 {
			m = append(m, l.order.Uint32(b[o:]))
		}
		return m
	}
	t.Fatal("no SHT_GROUP section")
	return nil
}

// A dropped .note.nixos.ldcache must not leave a section group pointing at
// the wrong sections: the members above it move down by one.
func TestDropRenumbersSectionGroup(t *testing.T) {
	spec := elfgen.LSpec{Interp: "/lib/ld.so.1", Rpath: "/a", Tail: 16, TailName: ldCacheSection, Group: true}
	b := elfgen.BuildLayout(spec)
	before := groupMembers(t, b)
	f, err := growImage(b)
	if err != nil {
		t.Fatal(err)
	}
	out := f.Bytes()
	l, err := loadLayoutKeep(out, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if l.find(ldCacheSection) >= 0 {
		t.Fatal("the note was kept")
	}
	got := groupMembers(t, out)
	if len(got) != 2 || int(got[0]) >= len(l.sh) || int(got[1]) >= len(l.sh) {
		t.Fatalf("members %v after the drop, from %v: out of the %d sections", got, before, len(l.sh))
	}
	// The growth reorders the sections as well as dropping one: the members
	// must still name what they named (.shstrtab and .data).
	if int(got[0]) != l.shstrndx() || l.secName(int(got[1])) != ".data" {
		t.Fatalf("members %v name %q and %q, want .shstrtab and .data", got, l.secName(int(got[0])), l.secName(int(got[1])))
	}
}

// A group that holds the dropped section refuses the edit, nothing written.
func TestDropRefusesGroupMember(t *testing.T) {
	b := elfgen.BuildLayout(elfgen.LSpec{Interp: "/lib/ld.so.1", Rpath: "/a", Tail: 16, TailName: ldCacheSection, Group: true})
	l, err := loadLayoutKeep(b, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range l.sh[1:] {
		if s.typ == shtGroup {
			binary.LittleEndian.PutUint32(b[s.off+8:], uint32(l.find(ldCacheSection)))
		}
	}
	orig := append([]byte(nil), b...)
	if _, err := growImage(b); err == nil || !strings.Contains(err.Error(), "section group") {
		t.Fatalf("a group member that is the dropped note: %v", err)
	}
	if string(b) != string(orig) {
		t.Fatal("the image changed although the edit was refused")
	}
}

// An allocated note, or one that lies inside a PT_NOTE segment, is mapped:
// dropping its header alone would leave the loader's view unchanged and the
// segment out of step, so growth keeps main's refusal.
func TestAllocatedResolutionCacheRefused(t *testing.T) {
	// elfgen puts a PT_NOTE over the Notes section; NoteName renames it.
	for name, spec := range map[string]elfgen.LSpec{
		"allocated outside PT_NOTE": {Interp: "/lib/ld.so.1", Rpath: "/a", Tail: 16, TailName: ldCacheSection, TailFlags: shfAlloc},
		"inside PT_NOTE":            {Interp: "/lib/ld.so.1", Rpath: "/a", Notes: true, NoteName: ldCacheSection},
	} {
		t.Run(name, func(t *testing.T) {
			b := elfgen.BuildLayout(spec)
			orig := append([]byte(nil), b...)
			_, err := growImage(b)
			if err == nil || !strings.Contains(err.Error(), "growing it is not supported") {
				t.Fatalf("got %v, want the resolution-cache refusal", err)
			}
			if string(b) != string(orig) {
				t.Fatal("the image changed although the edit was refused")
			}
		})
	}
}

// A non-allocated note outside every PT_NOTE is still dropped.
func TestNonAllocatedResolutionCacheDropped(t *testing.T) {
	b := elfgen.BuildLayout(elfgen.LSpec{Interp: "/lib/ld.so.1", Rpath: "/a", Tail: 16, TailName: ldCacheSection, Notes: true})
	f, err := growImage(b)
	if err != nil {
		t.Fatal(err)
	}
	l, err := loadLayoutKeep(f.Bytes(), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if l.find(ldCacheSection) >= 0 {
		t.Fatal("the note was kept")
	}
}

// coveredByNote is true for a section that starts inside a PT_NOTE segment
// and for one that a PT_NOTE segment starts inside, and for nothing else.
func TestCoveredByNoteBoundaries(t *testing.T) {
	l := &layout{ph: []phdr{{typ: 1, off: 0, filesz: 1 << 20}, {typ: ptNote, off: 100, filesz: 20}}}
	for _, c := range []struct {
		name      string
		off, size uint64
		want      bool
	}{
		{"before, ends at the segment start", 90, 10, false},
		{"before, one byte into the segment", 90, 11, true},
		{"empty, at the segment start", 100, 0, true},
		{"empty, just before the segment", 99, 0, false},
		{"first byte", 100, 4, true},
		{"last byte", 119, 1, true},
		{"just past the end", 120, 4, false},
		{"far after", 500, 4, false},
		{"spans the segment", 50, 200, true},
	} {
		if got := l.coveredByNote(shdr{off: c.off, size: c.size}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if l.coveredByNote(shdr{off: ^uint64(0) - 2, size: 8}) {
		t.Error("a section at the end of the address space is covered")
	}
	if l.coveredByNote(shdr{off: 0, size: 0}) {
		t.Error("an empty section at 0 is covered")
	}
	if (&layout{ph: []phdr{{typ: 1, off: 0, filesz: 1 << 20}}}).coveredByNote(shdr{off: 100, size: 4}) {
		t.Error("covered without a PT_NOTE")
	}
}

// Two headers over the same group table renumber it once, not twice.
func TestRemapGroupOncePerTable(t *testing.T) {
	b := elfgen.BuildLayout(elfgen.LSpec{Interp: "/lib/ld.so.1", Rpath: "/a", Tail: 16, Group: true})
	l, err := loadLayoutKeep(b, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	l.basis = make([]int, len(l.sh))
	cur := map[int]int{}
	for i := range l.basis {
		l.basis[i] = i
		cur[i] = i + 1
	}
	var g shdr
	for _, s := range l.sh[1:] {
		if s.typ == shtGroup {
			g = s
		}
	}
	want := groupMembers(t, b)
	seen := map[[2]uint64]bool{}
	l.remapGroup(g, cur, seen)
	l.remapGroup(g, cur, seen)
	got := groupMembers(t, l.data)
	for i := range want {
		if got[i] != want[i]+1 {
			t.Fatalf("members %v from %v: renumbered more or less than once", got, want)
		}
	}
}
