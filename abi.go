package elfpatch

import (
	"fmt"
	"strings"
)

// The operations in this file follow patchelf 0.19.3: modifyOsAbi
// (patchelf.cc:1567-1627), modifyExecstack (2836-2913), noDefaultLib
// (2213-2249) and addDebugTag (2251-2279). The constants come from the texts
// that were opened: elf(5) (man7.org/linux/man-pages/man5/elf.5.html) for the
// eighth e_ident byte, "the operating system and ABI to which the object is
// targeted", the ELFOSABI_* values, and PT_GNU_STACK, "a GNU extension which is
// used by the Linux kernel to control the state of the stack via the flags set
// in the p_flags member"; and the Oracle Linker and Libraries Guide, Table 7-34
// (docs.oracle.com/cd/E19120-01/open.solaris/819-0690/chapter6-42444), for
// DF_1_NODEFLIB = 0x800 in DT_FLAGS_1, "ignore the default library search path".
// What a missing PT_GNU_STACK means to a loader was not found in either text.
// The gABI chapter itself (refspecs.linuxfoundation.org) answered with an
// access-denied page, so it is not cited.
const (
	eiOSABI = 7

	ptNull     = 0
	ptGnuStack = 0x6474e551

	dtDebug     = 21
	dtFlags1    = 0x6ffffffb
	df1NoDefLib = 0x800
)

// osabiNames are the names --print-os-abi prints, as in patchelf.
var osabiNames = map[byte]string{
	0: "System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux", 4: "GNU Hurd",
	6: "Solaris", 7: "AIX", 8: "IRIX", 9: "FreeBSD", 10: "Tru64",
	12: "OpenBSD", 13: "OpenVMS",
}

// osabiArgs are the spellings --set-os-abi accepts, after trimming and
// lower-casing the argument.
var osabiArgs = map[string]byte{
	"system v": 0, "system-v": 0, "sysv": 0, "hp-ux": 1, "netbsd": 2,
	"linux": 3, "gnu": 3, "gnu hurd": 4, "gnu-hurd": 4, "hurd": 4,
	"solaris": 6, "aix": 7, "irix": 8, "freebsd": 9, "tru64": 10,
	"openbsd": 12, "openvms": 13,
}

// OSABI returns e_ident[EI_OSABI] as patchelf --print-os-abi prints it: a name,
// or 0xNN when the value has none.
func (f *File) OSABI() string {
	b := f.data[eiOSABI]
	if n, ok := osabiNames[b]; ok {
		return n
	}
	return fmt.Sprintf("0x%02X", b)
}

// SetOSABI sets e_ident[EI_OSABI] from a name patchelf accepts. The same value
// is not a change.
func (f *File) SetOSABI(name string) (_ []Change, err error) {
	defer f.begin()(&err)
	v, ok := osabiArgs[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("elfpatch: unrecognized OS ABI %q", name)
	}
	old := f.OSABI()
	if f.data[eiOSABI] == v {
		return nil, nil
	}
	f.write(eiOSABI, []byte{v})
	f.osabi = v
	f.touched |= tOSABI
	return []Change{{"os-abi", old, f.OSABI()}}, nil
}

// phFlagsOff is where p_flags of a program header sits.
func (f *File) phFlagsOff(p *prog) uint64 {
	if f.Class == 32 {
		return p.hdrOff + 24
	}
	return p.hdrOff + 4
}

// phdrAt decodes the program header that sits at off, in the form the layout
// and the verifier use.
func (f *File) phdrAt(off uint64) phdr {
	b := f.data[off:]
	o := f.Order
	if f.Class == 32 {
		return phdr{typ: o.Uint32(b), off: uint64(o.Uint32(b[4:])), vaddr: uint64(o.Uint32(b[8:])),
			paddr: uint64(o.Uint32(b[12:])), filesz: uint64(o.Uint32(b[16:])), memsz: uint64(o.Uint32(b[20:])),
			flags: o.Uint32(b[24:]), align: uint64(o.Uint32(b[28:]))}
	}
	return phdr{typ: o.Uint32(b), flags: o.Uint32(b[4:]), off: o.Uint64(b[8:]), vaddr: o.Uint64(b[16:]),
		paddr: o.Uint64(b[24:]), filesz: o.Uint64(b[32:]), memsz: o.Uint64(b[40:]), align: o.Uint64(b[48:])}
}

func (f *File) gnuStack() *prog {
	for i := range f.progs {
		if f.progs[i].typ == ptGnuStack {
			return &f.progs[i]
		}
	}
	return nil
}

// ExecStack reports PT_GNU_STACK as patchelf --print-execstack does: "X" when
// the stack is executable, "-" when it is not, "?" when there is no such header.
func (f *File) ExecStack() string {
	p := f.gnuStack()
	if p == nil {
		return "?"
	}
	if f.Order.Uint32(f.data[f.phFlagsOff(p):])&pfX != 0 {
		return "X"
	}
	return "-"
}

// SetExecStack makes the stack executable or not. With no PT_GNU_STACK, a spare
// PT_NULL header is reused (patchelf always adds one); with none, the program
// header table is grown, as patchelf does. That growth moves the table, so it
// needs the file to be growable: an executable (ET_EXEC) is refused with a
// NoSpaceError whenever the table must grow, whatever else is edited (each edit
// is its own layout rewrite), where patchelf 0.19.3 asserts. A refused edit
// leaves the File unchanged.
func (f *File) SetExecStack(exec bool) (_ []Change, err error) {
	defer f.begin()(&err)
	old := f.ExecStack()
	flags := uint32(pfR | pfW)
	if exec {
		flags |= pfX
	}
	// Two scans of the program headers (the PT_GNU_STACK, then a spare PT_NULL),
	// whose count the file chooses, are charged to the budget of the call before
	// they are made; the growth that follows is metered by the layout's own.
	if err := f.charge(2 * uint64(len(f.progs))); err != nil {
		return nil, err
	}
	p := f.gnuStack()
	if p == nil {
		for i := range f.progs {
			if f.progs[i].typ == ptNull {
				p = &f.progs[i]
				break
			}
		}
		if p == nil {
			return f.addStack(old, flags)
		}
		// As it was, by value: a growth reorders the table, and the verifier
		// looks for this entry among the input's.
		f.stackTaken = f.phdrAt(p.hdrOff)
		// The whole entry is initialised, as patchelf's `header = {}` does: a
		// spare PT_NULL may hold junk in the fields no one reads.
		if f.Class == 32 {
			w := make([]byte, 32)
			f.Order.PutUint32(w[0:], ptGnuStack)
			f.Order.PutUint32(w[24:], uint32(flags))
			f.Order.PutUint32(w[28:], 1)
			f.write(p.hdrOff, w)
		} else {
			w := make([]byte, 56)
			f.Order.PutUint32(w[0:], ptGnuStack)
			f.Order.PutUint32(w[4:], flags)
			f.Order.PutUint64(w[48:], 1)
			f.write(p.hdrOff, w)
		}
		p.typ = ptGnuStack
		f.stackFromNull = true
	} else {
		cur := f.Order.Uint32(f.data[f.phFlagsOff(p):])
		flags = cur &^ pfX
		if exec {
			flags |= pfX
		}
		if flags == cur {
			return nil, nil
		}
	}
	w := make([]byte, 4)
	f.Order.PutUint32(w, flags)
	f.write(f.phFlagsOff(p), w)
	// Declared for the verifier of a grown file: the one flags value this
	// header may end with, and (stackFromNull) that it was a PT_NULL before.
	f.stackFlags = flags
	f.touched |= tStack
	return []Change{{"execstack", old, f.ExecStack()}}, nil
}

// NoDefaultLib sets DF_1_NODEFLIB in DT_FLAGS_1, like patchelf --no-default-lib:
// in place when the entry exists, else a DT_FLAGS_1 entry is put at the top of
// .dynamic and the file grows.
func (f *File) NoDefaultLib() (_ []Change, err error) {
	defer f.begin()(&err)
	if err := f.needsDyn(); err != nil {
		return nil, err
	}
	for _, e := range f.dyn {
		if e.tag != dtFlags1 {
			continue
		}
		if e.val&df1NoDefLib != 0 {
			return nil, nil
		}
		f.setDynVal(e, e.val|df1NoDefLib)
		f.touched |= tFlags1
		return []Change{{"flags1", fmt.Sprintf("%#x", e.val), fmt.Sprintf("%#x", e.val|df1NoDefLib)}}, nil
	}
	if err := f.relayout([]string{".dynamic"}, func(l *layout) {
		l.prependDynamic([]dynNew{{dtFlags1, df1NoDefLib}})
	}); err != nil {
		return nil, fmt.Errorf("elfpatch: adding DT_FLAGS_1: %w", err)
	}
	f.touched |= tFlags1
	return []Change{{"flags1", "", fmt.Sprintf("%#x", df1NoDefLib)}}, nil
}

// AddDebugTag adds a DT_DEBUG entry (value 0) at the top of .dynamic, like
// patchelf --add-debug-tag. A file that has one is left alone.
func (f *File) AddDebugTag() (_ []Change, err error) {
	defer f.begin()(&err)
	if err := f.needsDyn(); err != nil {
		return nil, err
	}
	for _, e := range f.dyn {
		if e.tag == dtDebug {
			return nil, nil
		}
	}
	if err := f.relayout([]string{".dynamic"}, func(l *layout) {
		l.prependDynamic([]dynNew{{dtDebug, 0}})
	}); err != nil {
		return nil, fmt.Errorf("elfpatch: adding DT_DEBUG: %w", err)
	}
	f.touched |= tDebug
	return []Change{{"tag", "", "DT_DEBUG"}}, nil
}

// setDynVal rewrites d_val of an existing entry in place.
func (f *File) setDynVal(e dynEnt, v uint64) {
	if f.Class == 32 {
		b := make([]byte, 4)
		f.Order.PutUint32(b, uint32(v))
		f.write(e.off+4, b)
		return
	}
	b := make([]byte, 8)
	f.Order.PutUint64(b, v)
	f.write(e.off+8, b)
}
