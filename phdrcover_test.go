package elfpatch

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// tableEnd returns the end of the program header table of img and whether some
// PT_LOAD maps the whole table from the file.
func tableCovered(t *testing.T, img []byte) (end uint64, covered bool) {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if ef.Data == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	var phoff, ent uint64
	if ef.Class == elf.ELFCLASS64 {
		phoff, ent = bo.Uint64(img[0x20:]), uint64(bo.Uint16(img[0x36:]))
	} else {
		phoff, ent = uint64(bo.Uint32(img[0x1c:])), uint64(bo.Uint16(img[0x2a:]))
	}
	end = phoff + uint64(len(ef.Progs))*ent
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD && p.Off <= phoff && end <= p.Off+p.Filesz {
			covered = true
		}
	}
	return end, covered
}

// musl finds the program headers of a loaded library through the PT_LOAD that
// maps them (ldso/dynlink.c, map_library) and reports none when no PT_LOAD
// does, which makes dl_iterate_phdr return phnum 0 and an unwinder abort. The
// grown table must stay inside the PT_LOAD that mapped the old one, with or
// without PT_PHDR, for every edit that grows it.
func TestGrownProgramHeadersStayMapped(t *testing.T) {
	edits := map[string]func(f *File) ([]Change, error){
		"execstack": func(f *File) ([]Change, error) { return f.SetExecStack(false) },
		"needed":    func(f *File) ([]Change, error) { return f.AddNeeded("libm.so.6") },
	}
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		defer failOnCrash(t)
		for _, noPhdr := range []bool{false, true} {
			for name, edit := range edits {
				s := abiSpec(class, be)
				s.NoPhdr = noPhdr
				s.HdrLoad = true
				in := elfgen.BuildLayout(s)
				if _, ok := tableCovered(t, in); !ok {
					t.Fatalf("%s: the input does not map its table", name)
				}
				before, _ := elf.NewFile(bytes.NewReader(in))
				out, _ := gpatch(t, in, Options{}, edit)
				after, err := elf.NewFile(bytes.NewReader(out))
				if err != nil {
					t.Fatal(err)
				}
				if len(after.Progs) == len(before.Progs) {
					continue // the edit did not grow the table here
				}
				if end, ok := tableCovered(t, out); !ok {
					t.Errorf("%s noPhdr %v: the table ending at %#x is in no PT_LOAD", name, noPhdr, end)
				}
			}
		}
	})
}

// verifyGrown refuses a grown file that no longer maps its table when the input
// did, and accepts one that never did.
func TestVerifyGrownChecksTableCoverage(t *testing.T) {
	s := abiSpec(64, false)
	s.NoPhdr = true
	s.HdrLoad = true
	in := elfgen.BuildLayout(s)
	f := mustParse(t, slices.Clone(in))
	if _, err := f.SetExecStack(false); err != nil {
		t.Fatal(err)
	}
	if err := verifyGrown(in, f.data, f); err != nil {
		t.Fatalf("a correct growth is refused: %v", err)
	}
	// put the first PT_LOAD back to its input size: the table is out of it
	bad := slices.Clone(f.data)
	ef, _ := elf.NewFile(bytes.NewReader(in))
	var first *elf.Prog
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD {
			first = p
			break
		}
	}
	phoff := binary.LittleEndian.Uint64(bad[0x20:])
	ent := uint64(binary.LittleEndian.Uint16(bad[0x36:]))
	bad2 := slices.Clone(bad)
	for i := uint64(0); i < uint64(binary.LittleEndian.Uint16(bad[0x38:])); i++ {
		h := bad2[phoff+i*ent:]
		if binary.LittleEndian.Uint32(h) == uint32(elf.PT_LOAD) && binary.LittleEndian.Uint64(h[8:]) == 0 {
			binary.LittleEndian.PutUint64(h[32:], first.Filesz)
			binary.LittleEndian.PutUint64(h[40:], first.Filesz)
			break
		}
	}
	f.data = bad2
	err := verifyGrown(in, bad2, f)
	if err == nil || !strings.Contains(err.Error(), "no longer inside a PT_LOAD") {
		t.Errorf("want a refusal naming the table, got %v", err)
	}
}

// coverPhdr extends the PT_LOAD that holds the table, and only when nothing is
// in the way: a next PT_LOAD that would overlap, or a memory-only tail, leaves
// the segment as it was.
func TestCoverPhdrExtendsOnlyWhenFree(t *testing.T) {
	load := func(off, vaddr, filesz, memsz uint64) phdr {
		return phdr{typ: ptLoad, off: off, vaddr: vaddr, filesz: filesz, memsz: memsz}
	}
	for _, c := range []struct {
		name string
		ph   []phdr
		want uint64 // filesz of the first PT_LOAD afterwards
	}{
		{"free", []phdr{load(0, 0, 0x190, 0x190), load(0x1000, 0x1000, 0x40, 0x40)}, 0x1c8},
		{"already covered", []phdr{load(0, 0, 0x300, 0x300)}, 0x300},
		{"next segment in the way", []phdr{load(0, 0, 0x190, 0x190), load(0x1a0, 0x1a0, 0x40, 0x40)}, 0x190},
		{"memory-only tail", []phdr{load(0, 0, 0x190, 0x400)}, 0x190},
	} {
		l := &layout{ph: slices.Clone(c.ph)}
		l.coverPhdr(0x40, 0x1c8-0x40)
		if l.ph[0].filesz != c.want {
			t.Errorf("%s: filesz %#x, want %#x", c.name, l.ph[0].filesz, c.want)
		}
	}
}
