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
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		s := abiSpec(class, be)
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
		ef, _ := elf.NewFile(bytes.NewReader(in))
		var first *elf.Prog
		for _, p := range ef.Progs {
			if p.Type == elf.PT_LOAD {
				first = p
				break
			}
		}
		bad := slices.Clone(f.data)
		setLoadSizes(t, bad, 0, first.Filesz, first.Filesz)
		f.data = bad
		err := verifyGrown(in, bad, f)
		if err == nil || !strings.Contains(err.Error(), "no longer inside a PT_LOAD") {
			t.Errorf("want a refusal naming the table, got %v", err)
		}
	})
}

// setLoadSizes sets p_filesz and p_memsz of the first PT_LOAD of img whose
// p_offset is off.
func setLoadSizes(t *testing.T, img []byte, off, filesz, memsz uint64) {
	t.Helper()
	var bo binary.ByteOrder = binary.LittleEndian
	if img[5] == byte(elf.ELFDATA2MSB) {
		bo = binary.BigEndian
	}
	is64 := img[4] == byte(elf.ELFCLASS64)
	var phoff, ent, num uint64
	if is64 {
		phoff, ent, num = bo.Uint64(img[0x20:]), uint64(bo.Uint16(img[0x36:])), uint64(bo.Uint16(img[0x38:]))
	} else {
		phoff, ent, num = uint64(bo.Uint32(img[0x1c:])), uint64(bo.Uint16(img[0x2a:])), uint64(bo.Uint16(img[0x2c:]))
	}
	for i := uint64(0); i < num; i++ {
		h := img[phoff+i*ent:]
		if bo.Uint32(h) != uint32(elf.PT_LOAD) {
			continue
		}
		if is64 && bo.Uint64(h[8:]) == off {
			bo.PutUint64(h[32:], filesz)
			bo.PutUint64(h[40:], memsz)
			return
		}
		if !is64 && uint64(bo.Uint32(h[4:])) == off {
			bo.PutUint32(h[16:], uint32(filesz))
			bo.PutUint32(h[20:], uint32(memsz))
			return
		}
	}
	t.Fatal("no PT_LOAD at that offset")
}

// A hostile PT_LOAD that ends at 2^64 must be refused by the verification and
// by coverPhdr, not accepted with a segment that wraps the address space.
func TestPhdrCoverRefusesAddressWrap(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		s := abiSpec(class, be)
		s.HdrLoad = true
		in := elfgen.BuildLayout(s)
		f := mustParse(t, slices.Clone(in))
		if _, err := f.SetExecStack(false); err != nil {
			t.Fatal(err)
		}
		if class == 64 {
			bad := slices.Clone(f.data)
			ef, _ := elf.NewFile(bytes.NewReader(bad))
			var last *elf.Prog
			for _, p := range ef.Progs {
				if p.Type == elf.PT_LOAD {
					last = p
				}
			}
			// ends at 2^64 + 0x10: the sum wraps to 0x10
			setLoadSizes(t, bad, last.Off, last.Filesz, -last.Vaddr+0x10)
			f.data = bad
			err := verifyGrown(in, bad, f)
			if err == nil || !strings.Contains(err.Error(), "past the address space") {
				t.Errorf("verifyGrown: want a wrap refusal, got %v", err)
			}
		}
	})

	l := &layout{ph: []phdr{{typ: ptLoad, filesz: 0x190, memsz: 0x190, vaddr: ^uint64(0) - 0x100}}}
	defer func() {
		le, ok := recover().(layoutError)
		if !ok || !strings.Contains(le.err.Error(), "past the address space") {
			t.Errorf("coverPhdr: want a wrap refusal, got %v", le)
		}
	}()
	l.coverPhdr(0x40, 0x1c8-0x40)
}

// verifyGrown accepts a PT_LOAD with p_memsz 0 at a page-aligned address inside
// another PT_LOAD (the loaders map nothing for it) and refuses one at an
// unaligned address (glibc and musl map the page that holds it).
func TestVerifyGrownZeroSizeLoad(t *testing.T) {
	for _, c := range []struct {
		name  string
		delta uint64 // added to the page-aligned start of the last PT_LOAD
		want  string // "" = accepted
	}{{"aligned", 0, ""}, {"unaligned", 1, "overlap"}} {
		t.Run(c.name, func(t *testing.T) { zeroSizeLoad(t, c.delta, c.want) })
	}
}

func zeroSizeLoad(t *testing.T, delta uint64, want string) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		s := abiSpec(class, be)
		s.HdrLoad = true
		s.Stack = 6
		// the PT_GNU_STACK of the input becomes a PT_LOAD of size 0, so that the
		// input and the output both carry it and only the edit's own changes differ
		in := elfgen.BuildLayout(s)
		out := in
		ef, _ := elf.NewFile(bytes.NewReader(out))
		var last *elf.Prog
		stack := -1
		for i, p := range ef.Progs {
			switch p.Type {
			case elf.PT_LOAD:
				last = p
			case elf.PT_GNU_STACK:
				stack = i
			}
		}
		if stack < 0 || last == nil {
			t.Fatal("no PT_GNU_STACK or PT_LOAD")
		}
		var bo binary.ByteOrder = binary.LittleEndian
		if be {
			bo = binary.BigEndian
		}
		var h []byte
		if class == 64 {
			h = out[bo.Uint64(out[0x20:])+uint64(stack)*uint64(bo.Uint16(out[0x36:])):]
			bo.PutUint32(h, uint32(elf.PT_LOAD))
			bo.PutUint32(h[4:], 0)
			bo.PutUint64(h[8:], 0)
			bo.PutUint64(h[16:], last.Vaddr+delta)
			bo.PutUint64(h[24:], last.Vaddr+delta)
			bo.PutUint64(h[32:], 0)
			bo.PutUint64(h[40:], 0)
			bo.PutUint64(h[48:], 0)
		} else {
			h = out[uint64(bo.Uint32(out[0x1c:]))+uint64(stack)*uint64(bo.Uint16(out[0x2a:])):]
			bo.PutUint32(h, uint32(elf.PT_LOAD))
			bo.PutUint32(h[4:], 0)
			bo.PutUint32(h[8:], uint32(last.Vaddr+delta))
			bo.PutUint32(h[12:], uint32(last.Vaddr+delta))
			bo.PutUint32(h[16:], 0)
			bo.PutUint32(h[20:], 0)
			bo.PutUint32(h[24:], 0)
			bo.PutUint32(h[28:], 0)
		}
		f := mustParse(t, slices.Clone(in))
		if _, err := f.SetExecStack(false); err != nil {
			t.Fatal(err)
		}
		err := verifyGrown(in, f.data, f)
		switch {
		case want == "" && err != nil:
			t.Errorf("a zero-size PT_LOAD at an aligned address is refused: %v", err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("want a refusal naming %q, got %v", want, err)
		}
	})
}

// A PT_LOAD with p_memsz 0 at a page-aligned address maps nothing, so the
// segment that holds the table is extended over it; at an unaligned address
// the loaders map its page, which is then in the way.
func TestCoverPhdrZeroSizeLoad(t *testing.T) {
	load := func(off, vaddr, filesz, memsz uint64) phdr {
		return phdr{typ: ptLoad, off: off, vaddr: vaddr, filesz: filesz, memsz: memsz}
	}
	for _, c := range []struct {
		name  string
		vaddr uint64
		want  uint64
	}{{"aligned", 0x1000, 0x1c8}, {"unaligned", 0x1a0, 0x190}} {
		l := &layout{ph: []phdr{load(0, 0, 0x190, 0x190), load(0x1a0, c.vaddr, 0, 0)}}
		l.coverPhdr(0x40, 0x1c8-0x40)
		if l.ph[0].filesz != c.want {
			t.Errorf("%s: filesz %#x, want %#x", c.name, l.ph[0].filesz, c.want)
		}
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
