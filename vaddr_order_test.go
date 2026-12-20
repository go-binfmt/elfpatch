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

// descendingPaddr rewrites p_paddr of every PT_LOAD of img so that the load
// addresses descend while p_vaddr ascends (a flat-image or firmware link does
// this: the load address is not the run address). It returns the p_vaddr of the
// PT_LOADs in table order.
func descendingPaddr(t *testing.T, img []byte) []uint64 {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if ef.Data == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	is64 := ef.Class == elf.ELFCLASS64
	var phoff, phentsize int
	if is64 {
		phoff, phentsize = int(bo.Uint64(img[0x20:])), int(bo.Uint16(img[0x36:]))
	} else {
		phoff, phentsize = int(bo.Uint32(img[0x1c:])), int(bo.Uint16(img[0x2a:]))
	}
	var vaddrs []uint64
	k := 0
	for i, p := range ef.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		h := img[phoff+i*phentsize:]
		paddr := uint64(0x40000000 - 0x1000*k)
		if is64 {
			bo.PutUint64(h[24:], paddr)
		} else {
			bo.PutUint32(h[12:], uint32(paddr))
		}
		vaddrs = append(vaddrs, p.Vaddr)
		k++
	}
	return vaddrs
}

// loadVaddrs lists p_vaddr of the PT_LOADs of img in table order.
func loadVaddrs(t *testing.T, img []byte) []uint64 {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	var out []uint64
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD {
			out = append(out, p.Vaddr)
		}
	}
	return out
}

// verifyGrown refuses a grown file whose PT_LOAD entries are not in ascending
// p_vaddr, whatever put them out of order: two of them are swapped in the table
// of an otherwise correct growth.
func TestVerifyGrownRefusesPTLoadOutOfVaddrOrder(t *testing.T) {
	for _, class := range []int{32, 64} {
		for _, be := range []bool{false, true} {
			img := elfgen.BuildLayout(elfgen.LSpec{Class: class, BigEndian: be, Interp: "/lib/ld.so.1",
				Needed: []string{"libm.so.6"}, Soname: "libx.so.1"})
			f := mustParse(t, slices.Clone(img))
			if _, err := f.AddNeeded("libwithaverylongname.so.12"); err != nil {
				t.Fatal(err)
			}
			if err := verifyGrown(img, f.data, f); err != nil {
				t.Fatalf("class %d be %v: the untouched growth is refused: %v", class, be, err)
			}
			ef, err := elf.NewFile(bytes.NewReader(f.data))
			if err != nil {
				t.Fatal(err)
			}
			var bo binary.ByteOrder = binary.LittleEndian
			if be {
				bo = binary.BigEndian
			}
			var phoff, ent int
			if class == 64 {
				phoff, ent = int(bo.Uint64(f.data[0x20:])), int(bo.Uint16(f.data[0x36:]))
			} else {
				phoff, ent = int(bo.Uint32(f.data[0x1c:])), int(bo.Uint16(f.data[0x2a:]))
			}
			var at []int
			for i, p := range ef.Progs {
				if p.Type == elf.PT_LOAD {
					at = append(at, i)
				}
			}
			if len(at) < 2 {
				t.Fatalf("only %d PT_LOAD", len(at))
			}
			bad := slices.Clone(f.data)
			x, y := phoff+at[0]*ent, phoff+at[1]*ent
			tmp := slices.Clone(bad[x : x+ent])
			copy(bad[x:x+ent], bad[y:y+ent])
			copy(bad[y:y+ent], tmp)
			f.data = bad // the verifier compares the file with the editor's image
			err = verifyGrown(img, bad, f)
			if err == nil || !strings.Contains(err.Error(), "ascending p_vaddr") {
				t.Errorf("class %d be %v: want a refusal naming the p_vaddr order, got %v", class, be, err)
			}
		}
	}
}

// The ELF gABI requires PT_LOAD entries in ascending p_vaddr, and Linux maps
// them in table order. A file whose load addresses (p_paddr) descend while its
// p_vaddr ascends must not come out of a growth with the PT_LOADs reordered by
// p_paddr: the result is in ascending p_vaddr, or refused.
func TestGrowthKeepsPTLoadInAscendingVaddr(t *testing.T) {
	for _, class := range []int{32, 64} {
		for _, be := range []bool{false, true} {
			img := elfgen.BuildLayout(elfgen.LSpec{Class: class, BigEndian: be, Interp: "/lib/ld.so.1",
				Needed: []string{"libm.so.6"}, Soname: "libx.so.1"})
			want := descendingPaddr(t, img)
			if len(want) < 2 || !slices.IsSorted(want) {
				t.Fatalf("class %d be %v: the input has PT_LOAD vaddrs %#x", class, be, want)
			}
			f := mustParse(t, slices.Clone(img))
			_, err := f.AddNeeded("libwithaverylongname.so.12")
			if err != nil {
				continue // refused with an error: acceptable
			}
			if got := loadVaddrs(t, f.data); !slices.IsSorted(got) {
				t.Errorf("class %d be %v: PT_LOAD p_vaddr %#x after AddNeeded are not ascending", class, be, got)
			}
			if err := verifyGrown(img, f.data, f); err == nil && !slices.IsSorted(loadVaddrs(t, f.data)) {
				t.Errorf("class %d be %v: verifyGrown accepts PT_LOADs out of p_vaddr order", class, be)
			}
		}
	}
}
