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
