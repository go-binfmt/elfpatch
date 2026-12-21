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
			for _, exec := range []bool{false, true} {
				for _, twice := range []bool{false, true} {
					img := elfgen.BuildLayout(elfgen.LSpec{Class: class, BigEndian: be, Exec: exec, Interp: "/lib/ld.so.1",
						Needed: []string{"libm.so.6"}, Soname: "libx.so.1"})
					want := descendingPaddr(t, img)
					if len(want) < 2 || !slices.IsSorted(want) {
						t.Fatalf("class %d be %v: the input has PT_LOAD vaddrs %#x", class, be, want)
					}
					f := mustParse(t, slices.Clone(img))
					names := []string{"libwithaverylongname.so.12"}
					if twice {
						names = append(names, "libanotherverylongname.so.34")
					}
					for _, n := range names {
						// a refusal is a failure here: the test must not pass by skipping
						if _, err := f.AddNeeded(n); err != nil {
							t.Fatalf("class %d be %v exec %v: AddNeeded(%q): %v", class, be, exec, n, err)
						}
						if got := loadVaddrs(t, f.data); !slices.IsSorted(got) {
							t.Errorf("class %d be %v exec %v: PT_LOAD p_vaddr %#x after AddNeeded(%q) are not ascending", class, be, exec, got, n)
						}
					}
					if err := verifyGrown(img, f.data, f); err != nil {
						t.Errorf("class %d be %v exec %v twice %v: %v", class, be, exec, twice, err)
					}
				}
			}
		}
	}
}

// An input whose PT_LOAD entries are already out of p_vaddr order (two swapped
// in the table) is not made worse by a growth: it is grown and ascending, or
// refused with an error.
func TestGrowthOfPTLoadOutOfOrderInput(t *testing.T) {
	img := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Interp: "/lib/ld.so.1",
		Needed: []string{"libm.so.6"}, Soname: "libx.so.1"})
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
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
	phoff, ent := int(binary.LittleEndian.Uint64(img[0x20:])), int(binary.LittleEndian.Uint16(img[0x36:]))
	x, y := phoff+at[0]*ent, phoff+at[1]*ent
	tmp := slices.Clone(img[x : x+ent])
	copy(img[x:x+ent], img[y:y+ent])
	copy(img[y:y+ent], tmp)
	if slices.IsSorted(loadVaddrs(t, img)) {
		t.Fatal("the input is still in order")
	}
	f, err := Parse(slices.Clone(img))
	if err != nil {
		return // refused at parse: acceptable
	}
	if _, err := f.AddNeeded("libwithaverylongname.so.12"); err != nil {
		return // refused: acceptable
	}
	if got := loadVaddrs(t, f.data); !slices.IsSorted(got) {
		t.Errorf("PT_LOAD p_vaddr %#x after the growth are not ascending", got)
	}
}
