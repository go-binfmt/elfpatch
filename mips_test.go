package elfpatch

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// MIPS links carry DT_MIPS_RLD_MAP_REL, relative to the address of its own
// .dynamic slot, and DT_MIPS_XHASH naming .MIPS.xhash. patchelf 0.19.3 keeps
// the first correct after an in-place removal (compactDynamic) and recomputes
// both on growth (rewriteHeaders).

func mipsSpec(class int, be bool) elfgen.LSpec { return mipsSpecExec(class, be, true) }

func mipsSpecExec(class int, be, exec bool) elfgen.LSpec {
	return elfgen.LSpec{Class: class, BigEndian: be, Machine: 8, Mips: true, Exec: exec,
		Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6", "libc.so.6"}, Soname: "libx.so.1",
		Rpath: "/a", Symbols: []string{"alpha", "beta"}}
}

// rldHolds reports whether DT_MIPS_RLD_MAP_REL, added to its own slot's
// address, is the address of .rld_map: the loader's own sum, read with
// debug/elf, an independent reader.
func rldHolds(t *testing.T, img []byte) {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	rld := f.Section(".rld_map")
	dyn := f.Section(".dynamic")
	if rld == nil || dyn == nil {
		t.Fatal("no .rld_map or .dynamic")
	}
	d, err := dyn.Data()
	if err != nil {
		t.Fatal(err)
	}
	ent := 16
	if f.Class == elf.ELFCLASS32 {
		ent = 8
	}
	for at := 0; at+ent <= len(d); at += ent {
		var tag, val uint64
		if ent == 16 {
			tag, val = f.ByteOrder.Uint64(d[at:]), f.ByteOrder.Uint64(d[at+8:])
		} else {
			tag, val = uint64(f.ByteOrder.Uint32(d[at:])), uint64(f.ByteOrder.Uint32(d[at+4:]))
		}
		if tag != 0x70000035 {
			continue
		}
		got := dyn.Addr + uint64(at) + val
		if ent == 8 {
			got = uint64(uint32(got))
		}
		if got != rld.Addr {
			t.Fatalf("DT_MIPS_RLD_MAP_REL slot %#x + %#x = %#x, .rld_map is at %#x", dyn.Addr+uint64(at), val, got, rld.Addr)
		}
		return
	}
	t.Fatal("no DT_MIPS_RLD_MAP_REL")
}

func TestMipsRemoveKeepsRldMapRel(t *testing.T) {
	for _, class := range []int{32, 64} {
		for _, be := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d-be%v", class, be), func(t *testing.T) {
				img := elfgen.BuildLayout(mipsSpec(class, be))
				rldHolds(t, img)
				for name, fn := range map[string]func(*File) ([]Change, error){
					"remove-needed": func(f *File) ([]Change, error) { return f.RemoveNeeded("libm.so.6") },
					"remove-rpath":  func(f *File) ([]Change, error) { return f.RemoveRpath() },
				} {
					out, cs := gpatch(t, img, Options{}, fn)
					if len(cs) == 0 {
						t.Fatalf("%s: nothing changed", name)
					}
					rldHolds(t, out)
				}
			})
		}
	}
}

// The verifier refuses an in-place edit that leaves the entry pointing off.
func TestMipsVerifierRefusesStaleRldMapRel(t *testing.T) {
	img := elfgen.BuildLayout(mipsSpec(64, false))
	f := mustParse(t, append([]byte(nil), img...))
	i, _ := f.firstDyn(dtNeeded)
	// what removeDyn did before the fix: shift without adjusting
	n := len(f.dyn)
	start, end := f.dyn[i].off, f.dynProg.off+uint64(n)*f.entSize
	shifted := make([]byte, end-start)
	copy(shifted, f.data[start+f.entSize:end])
	f.write(start, shifted)
	f.touched |= tNeeded
	err := verify(img, f.data, f)
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("want ErrVerify, got %v", err)
	}
}

// Every growth edit used to be refused on MIPS: DT_MIPS_XHASH moved with its
// section and the verifier did not know the tag.
func TestMipsGrowth(t *testing.T) {
	long := long(70000) // past the 64 KiB page MIPS uses, so .dynstr and everything before it must move
	moved := 0
	for _, class := range []int{32, 64} {
		for _, be := range []bool{true, false} {
			for _, exec := range []bool{true, false} {
				t.Run(fmt.Sprintf("%d-be%v-exec%v", class, be, exec), func(t *testing.T) {
					img := elfgen.BuildLayout(mipsSpecExec(class, be, exec))
					before := xhashAddr(t, img)
					for _, fn := range []func(*File) ([]Change, error){
						func(f *File) ([]Change, error) { return f.SetRpath(long, false) },
						func(f *File) ([]Change, error) { return f.SetInterpreter(long) },
						func(f *File) ([]Change, error) { return f.AddNeeded("libnew.so.1") },
					} {
						out, _ := gpatch(t, img, Options{}, fn)
						rldHolds(t, out)
						reginfoHolds(t, out)
						if xhashAddr(t, out) != before {
							moved++
						}
					}
				})
			}
		}
	}
	if moved == 0 {
		t.Fatal("no growth moved .MIPS.xhash: the fixtures do not exercise DT_MIPS_XHASH")
	}
}

// reginfoHolds checks that PT_MIPS_REGINFO still describes .reginfo (o32 only):
// the loader and tools read the section through this segment. The first
// growth that moved .reginfo left the segment on its old place.
func reginfoHolds(t *testing.T, img []byte) {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Section(".reginfo")
	if s == nil {
		return
	}
	for _, p := range f.Progs {
		if p.Type != elf.ProgType(0x70000000) {
			continue
		}
		if p.Off != s.Offset || p.Vaddr != s.Addr || p.Filesz != s.Size {
			t.Fatalf("PT_MIPS_REGINFO (off %#x addr %#x size %#x) no longer describes .reginfo (off %#x addr %#x size %#x)",
				p.Off, p.Vaddr, p.Filesz, s.Offset, s.Addr, s.Size)
		}
		return
	}
	t.Fatal("PT_MIPS_REGINFO lost")
}

func xhashAddr(t *testing.T, img []byte) uint64 {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Section(".MIPS.xhash")
	if s == nil {
		t.Fatal(".MIPS.xhash lost")
	}
	return s.Addr
}
