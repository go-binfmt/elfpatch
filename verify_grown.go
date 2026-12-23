package elfpatch

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"math/bits"
	"slices"
)

// verifyGrown judges a grown image. verify cannot: when the layout changes,
// "bytes outside the declared ranges are identical" is false by construction.
// What must hold instead is that the output is the input with the targeted
// fields changed and the layout changes the edit implies, and nothing else:
//
//   - the bytes written are the editor's image, which re-parses;
//   - the ELF header is unchanged but for the table offsets and counts;
//   - every section is still there with the same type, flags, links and
//     contents, at the same address unless it is one that may move (anything
//     but PROGBITS, plus .interp); only .interp, .dynstr and .dynamic, the
//     ones an edit replaces, may change size or contents, and those only as
//     the edit says (strings appended, entries added or removed, addresses
//     following their section);
//   - every string reference (symbol names, version names) still reads the same
//     string, with the renamed DT_NEEDED the one allowed difference;
//   - every untouched field of the snapshot reads back unchanged;
//   - the program headers describe the new file: every allocated section sits
//     in a PT_LOAD at the offset its address implies, with the permissions its
//     flags need; PT_INTERP, PT_DYNAMIC and PT_PHDR match their section or
//     table; the other segments keep their addresses and sizes; the PT_LOADs
//     do not overlap and are congruent with their file offsets.
func verifyGrown(orig, out []byte, f *File) error {
	if !bytes.Equal(out, f.data) {
		return fmt.Errorf("%w: written bytes differ from the editor's image", ErrVerify)
	}
	o, err := Parse(orig)
	if err != nil {
		return err
	}
	g, err := Parse(out)
	if err != nil {
		return fmt.Errorf("%w: output does not parse: %v", ErrVerify, err)
	}
	if err := compareSnaps(o, g, f.touched); err != nil {
		return err
	}
	lo, err := loadLayout(orig, 0)
	if err != nil {
		return err
	}
	lg, err := loadLayout(out, 0)
	if err != nil {
		return fmt.Errorf("%w: output layout: %v", ErrVerify, err)
	}
	err = lg.run(func() { checkGrown(lo, lg, f) })
	if err != nil && !errors.Is(err, ErrVerify) {
		err = fmt.Errorf("%w: %v", ErrVerify, err)
	}
	return err
}

// vfail panics with a verification error; checkGrown is run under l.run.
func (l *layout) vfail(format string, a ...any) {
	panic(layoutError{fmt.Errorf("%w: %s", ErrVerify, fmt.Sprintf(format, a...))})
}

type dent struct {
	tag int64
	val uint64
}

// dynList reads the dynamic entries of section s up to DT_NULL.
func (l *layout) dynList(s shdr) []dent {
	b := l.secBytes(s)
	ent, w := l.dynEntSize(), l.word()
	var out []dent
	for at := uint64(0); at+ent <= uint64(len(b)); at += ent {
		var tag int64
		if l.is32() {
			tag = int64(int32(l.order.Uint32(b[at:])))
		} else {
			tag = int64(l.order.Uint64(b[at:]))
		}
		if tag == dtNull {
			return out
		}
		out = append(out, dent{tag, l.rw(b[at+w:])})
	}
	l.vfail(".dynamic has no DT_NULL")
	return nil
}

// groups indexes sections 1.. by name, each group in file-offset order.
func (l *layout) groups() map[string][]int {
	m := map[string][]int{}
	for i := 1; i < len(l.sh); i++ {
		n := l.secName(i)
		m[n] = append(m[n], i)
	}
	for _, g := range m {
		slices.SortStableFunc(g, func(a, b int) int { return cmp.Compare(l.sh[a].off, l.sh[b].off) })
	}
	return m
}

// cstrAt locates the NUL-terminated string at offset o of section sec without
// copying it: the bytes are l.data[at : at+n].
func (l *layout) cstrAt(sec shdr, o uint64) (at, n uint64, ok bool) {
	if sec.typ == shtNobits || o >= sec.size || !inRange(sec.off, sec.size, uint64(len(l.data))) {
		return 0, 0, false
	}
	b := l.data[sec.off+o : sec.off+sec.size]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return 0, 0, false
	}
	return sec.off + o, uint64(i), true
}

// refCost is what one reference, or one version record, costs the budget before
// the bytes of its string: about the size of a strRef, so that the memory the
// references hold is bounded by the budget too.
const refCost = 16

// refBudgetFactor is how many units of work a document may cost per byte of the
// file. The worst real file measured costs 1.52 of the 8 (see TestRealELFBudgetRatio).
const refBudgetFactor = 8

// refBudgetFloor is the least a document may spend, whatever its size: a small
// file may legitimately cost more than its size times the factor (one 4000-byte
// section name shared by 64 version records is 22 KB and 600 KB of string
// reads), and v0.8.2 accepts it. The floor is a constant, so a hostile
// document costs at most this many units more than the proportional budget: a
// millisecond or two, and less than 2 MiB of references.
const refBudgetFloor = 1 << 20

// refBudget bounds the work one operation does on one document, in units. The
// scope is the OPERATION, not the file's lifetime: every verification, every
// layout the editor loads and every File opened gets its own budget, because
// growing a file hands the grown bytes to a new File (adopt). A caller that
// chains n edits may therefore do n times the work of one, which is linear in
// n and in the size of what each edit was given; the budget bounds what a
// single hostile input can make a single call do. Units: one per
// byte of a section it compares, of a section name it reads and of a string it
// reads, and refCost per reference it holds. Tables may overlap, and nothing in
// the format stops k references from naming one string of n bytes, or k section
// headers from naming one table: k*n bytes read from a file of k+n bytes. A
// document whose tables and references are disjoint costs about its own size,
// so the budget is refBudgetFactor times the file, or the floor if more: the
// work is at most that many units, linear in the file plus a constant, and a
// hostile document is refused after that much work, not after all of it. What
// the budget does not meter is bounded by other means: the loops over the
// section headers (one step per header), and over the program headers.
type refBudget struct{ left, max uint64 }

func newRefBudget(size int) *refBudget {
	n := max(uint64(size)*refBudgetFactor, refBudgetFloor)
	return &refBudget{left: n, max: n}
}

// charge spends n units and refuses the spending that overruns the budget.
func (b *refBudget) charge(n uint64) error {
	if n > b.left {
		return corrupt("verification budget of %d units exhausted: the sections, names, references and strings read exceed %d times the file, tables overlap", b.max, refBudgetFactor)
	}
	b.left -= n
	return nil
}

const (
	shfAlloc = 2
	shfExec  = 4
	shfTLS   = 0x400
)

func checkGrown(a, b *layout, f *File) {
	a.metered, b.metered = true, true
	// ELF header: everything but the table offsets and counts.
	ha, hb := slices.Clone(a.data[:a.ehsize()]), slices.Clone(b.data[:b.ehsize()])
	for _, l := range []struct {
		h []byte
		l *layout
	}{{ha, a}, {hb, b}} {
		clear(l.h[l.l.atPhoff() : l.l.atPhoff()+int(l.l.word())])
		clear(l.h[l.l.atShoff() : l.l.atShoff()+int(l.l.word())])
		clear(l.h[l.l.atPhnum() : l.l.atPhnum()+2])
		clear(l.h[l.l.atShnum() : l.l.atShnum()+2])
		clear(l.h[l.l.atShstrndx() : l.l.atShstrndx()+2])
	}
	// --set-os-abi declared one byte; the header must read exactly that.
	if f.touched&tOSABI != 0 {
		ha[eiOSABI] = f.osabi
	}
	if !bytes.Equal(ha, hb) {
		b.vfail("ELF header changed")
	}

	ga, gb := a.groups(), b.groups()
	if len(ga) != len(gb) {
		b.vfail("the set of sections changed")
	}
	pair := map[int]int{0: 0}
	for name, ia := range ga {
		ib := gb[name]
		if len(ia) != len(ib) {
			b.vfail("section %s: %d before, %d after", name, len(ia), len(ib))
		}
		for k := range ia {
			pair[ia[k]] = ib[k]
		}
	}
	if ka, kb := a.shstrndx(), b.shstrndx(); pair[ka] != kb {
		b.vfail("the section name table moved to another section")
	}

	replaced := func(name string) bool { return slices.Contains(f.sections, name) }
	for ia := 1; ia < len(a.sh); ia++ {
		ib := pair[ia]
		sa, sb := a.sh[ia], b.sh[ib]
		name := a.secName(ia)
		if sa.typ != sb.typ || sa.flags != sb.flags || sa.entsize != sb.entsize {
			b.vfail("section %s: type, flags or entry size changed", name)
		}
		if a.secName(int(sa.link)) != b.secName(int(sb.link)) {
			b.vfail("section %s: sh_link changed", name)
		}
		if sa.typ == shtRel || sa.typ == shtRela {
			if a.secName(int(sa.info)) != b.secName(int(sb.info)) {
				b.vfail("section %s: sh_info changed", name)
			}
		} else if sa.info != sb.info {
			b.vfail("section %s: sh_info changed", name)
		}
		moved := sa.addr != sb.addr
		if moved && sa.typ == shtProgbits && name != ".interp" {
			b.vfail("section %s (PROGBITS) moved from %#x to %#x", name, sa.addr, sb.addr)
		}
		if !replaced(name) && sa.size != sb.size {
			b.vfail("section %s changed size %d -> %d", name, sa.size, sb.size)
		}
		// A relocated section is aligned to the word size (patchelf); nothing else
		// may change its alignment.
		if sa.addralign != sb.addralign && sb.addralign != b.word() {
			b.vfail("section %s: alignment %d became %d", name, sa.addralign, sb.addralign)
		}
		if sa.typ == shtNobits {
			continue
		}
		if f.symRenamed != nil && renameOwned(a, sa) {
			continue // judged by checkRename
		}
		ca, cb := a.secBytes(sa), b.secBytes(sb)
		// Section headers may overlap: each byte any comparison below reads or
		// copies is paid for before it is.
		a.spend(uint64(len(ca)))
		b.spend(uint64(len(cb)))
		switch {
		case name == ".interp":
			// judged through the snapshot and PT_INTERP
		case name == ".dynstr":
			if len(cb) < len(ca) || len(ca) == 0 || cb[0] != ca[0] || cb[len(cb)-1] != 0 {
				b.vfail(".dynstr is not the old table plus appended strings")
			}
		case name == ".dynamic":
			checkDynamic(a, b, sa, sb, f)
		case sa.typ == shtSymtab || sa.typ == shtDynsym:
			checkSymbols(a, b, sa, sb, pair, name)
		case sa.typ == shtGNUVersym:
			if len(ca) != len(cb) {
				b.vfail("section %s changed size", name)
			}
			// Only the entries ClearSymbolVersion declared may differ, and only to
			// VER_NDX_GLOBAL.
			for at := 0; at+2 <= len(ca); at += 2 {
				if ca[at] == cb[at] && ca[at+1] == cb[at+1] {
					continue
				}
				b.spend(uint64(len(f.versymCleared)) + 1)
				if !slices.Contains(f.versymCleared, uint32(at/2)) || b.order.Uint16(cb[at:]) != verNdxGlobal {
					b.vfail("section %s: entry %d changed", name, at/2)
				}
			}
		case sa.typ == shtVerneedType:
			if !bytes.Equal(stripVnFile(a, ca), stripVnFile(b, cb)) {
				b.vfail("section %s changed beyond the file names", name)
			}
		default:
			if !bytes.Equal(ca, cb) {
				b.vfail("section %s: contents changed", name)
			}
		}
	}

	if f.symRenamed != nil {
		checkRename(a, b, f, pair)
		// The names of the symbols were judged by checkRename, in the order the
		// reorder left them.
		a.noSymRefs, b.noSymRefs = true, true
	}
	checkStrings(a, b, f)
	checkSegments(a, b, f)
}

const shtVerneedType = 0x6ffffffe

// stripVnFile returns a copy of a .gnu.version_r with every vn_file zeroed.
func stripVnFile(l *layout, b []byte) []byte {
	c := slices.Clone(b)
	off := uint64(0)
	for steps := 0; steps < len(b); steps++ {
		if !inRange(off, 16, uint64(len(c))) {
			break
		}
		clear(c[off+4 : off+8])
		next := uint64(l.order.Uint32(c[off+12:]))
		if next == 0 {
			break
		}
		off += next
	}
	return c
}

var dynPointerSections = map[int64][]string{
	dtStrtab:       {".dynstr"},
	dtSymtab:       {".dynsym"},
	dtHash:         {".hash"},
	dtGnuHash:      {".gnu.hash"},
	dtJmprel:       {".rel.plt", ".rela.plt", ".rela.IA_64.pltoff"},
	dtRel:          {".rel.dyn", ".rel.got"},
	dtRela:         {".rela.dyn"},
	dtVerneed:      {".gnu.version_r"},
	dtVerdef:       {".gnu.version_d"},
	dtVersym:       {".gnu.version"},
	dtInitArray:    {".init_array"},
	dtFiniArray:    {".fini_array"},
	dtPreinitArray: {".preinit_array"},
	dtMipsXhash:    {".MIPS.xhash"},
}

func checkDynamic(a, b *layout, sa, sb shdr, f *File) {
	drop := func(es []dent) []dent {
		return slices.DeleteFunc(slices.Clone(es), func(e dent) bool {
			return e.tag == dtNeeded || e.tag == dtSoname || e.tag == dtRpath || e.tag == dtRunpath
		})
	}
	da, db := a.dynList(sa), b.dynList(sb)
	// --no-default-lib and --add-debug-tag put one entry at the top of
	// .dynamic: it must be the only change to its tag, and carry the value
	// the edit meant.
	for _, c := range []struct {
		bit  touched
		tag  int64
		want func(old uint64, had bool) uint64
	}{
		{tFlags1, dtFlags1, func(old uint64, _ bool) uint64 { return old | df1NoDefLib }},
		{tDebug, dtDebug, func(old uint64, _ bool) uint64 { return 0 }},
	} {
		if f.touched&c.bit == 0 {
			continue
		}
		var old, got uint64
		var had bool
		var nb int
		da = slices.DeleteFunc(da, func(e dent) bool {
			if e.tag == c.tag {
				old, had = e.val, true
			}
			return e.tag == c.tag
		})
		db = slices.DeleteFunc(db, func(e dent) bool {
			if e.tag == c.tag {
				got = e.val
				nb++
			}
			return e.tag == c.tag
		})
		if nb != 1 || got != c.want(old, had) {
			b.vfail(".dynamic: tag %#x appears %d times with value %#x, want one with %#x", c.tag, nb, got, c.want(old, had))
		}
	}
	da, db = drop(da), drop(db)
	if len(da) != len(db) {
		b.vfail(".dynamic: %d other entries before, %d after", len(da), len(db))
	}
	// A section lookup scans the section headers: it is made once per tag, not
	// once per entry, and the entries are as many as the table has room for.
	type found struct {
		aa, ba uint64
		aok    bool
	}
	lookups := map[int64]found{}
	var strSizes [2]uint64
	haveSizes := false
	for i := range da {
		x, y := da[i], db[i]
		if x.tag != y.tag {
			b.vfail(".dynamic entry %d: tag %d became %d", i, x.tag, y.tag)
		}
		want := x.val
		if names, ok := dynPointerSections[x.tag]; ok {
			r, seen := lookups[x.tag]
			if !seen {
				r.aa, r.aok = a.addrOf(names...)
				r.ba, _ = b.addrOf(names...)
				lookups[x.tag] = r
			}
			if r.aok && r.aa == x.val {
				want = r.ba
			}
		} else if x.tag == dtStrsz {
			if !haveSizes {
				strSizes = [2]uint64{a.sh[a.must(".dynstr")].size, b.sh[b.must(".dynstr")].size}
				haveSizes = true
			}
			if x.val == strSizes[0] {
				want = strSizes[1]
			}
		} else if x.tag == dtMipsRldMapRel {
			continue
		}
		if y.val != want {
			b.vfail(".dynamic entry %d (tag %#x): value %#x, want %#x", i, x.tag, y.val, want)
		}
	}
}

func checkSymbols(a, b *layout, sa, sb shdr, pair map[int]int, name string) {
	ent := uint64(24)
	shndxAt, infoAt, valueAt, sizeAt := 6, 4, 8, 16
	if a.is32() {
		ent = 16
		shndxAt, infoAt, valueAt, sizeAt = 14, 12, 4, 8
	}
	ca, cb := a.secBytes(sa), b.secBytes(sb)
	if len(ca) != len(cb) {
		b.vfail("%s changed size", name)
	}
	for at := uint64(0); at+ent <= uint64(len(ca)); at += ent {
		x, y := ca[at:at+ent], cb[at:at+ent]
		same := bytes.Equal(x[:4], y[:4]) && x[infoAt] == y[infoAt] && x[infoAt+1] == y[infoAt+1] &&
			bytes.Equal(x[sizeAt:sizeAt+int(a.word())], y[sizeAt:sizeAt+int(a.word())])
		if !same {
			b.vfail("%s symbol %d changed", name, at/ent)
		}
		xi, yi := int(a.order.Uint16(x[shndxAt:])), int(b.order.Uint16(y[shndxAt:]))
		switch {
		case xi == 0 || xi >= 0xff00:
			if xi != yi {
				b.vfail("%s symbol %d: section index %d became %d", name, at/ent, xi, yi)
			}
		case xi >= len(a.sh) || pair[xi] != yi:
			b.vfail("%s symbol %d: section index %d became %d", name, at/ent, xi, yi)
		}
		xv, yv := a.rw(x[valueAt:]), b.rw(y[valueAt:])
		if x[infoAt]&0xf == 3 && yi < len(b.sh) { // STT_SECTION follows its section
			xv = b.sh[yi].addr
		}
		if xv != yv {
			b.vfail("%s symbol %d: value %#x became %#x", name, at/ent, xv, yv)
		}
	}
}

// The kinds of reference collectStrings reports.
const (
	refSym uint8 = iota
	refNeedFile
	refNeedAux
	refDef
	refDynD // DT_AUXILIARY (0x7ffffffd)
	refDynF // DT_FILTER (0x7fffffff)
)

var refKindName = [...]string{"sym", "need-file", "need-aux", "def", "dyn0x7ffffffd", "dyn0x7fffffff"}

// strRef is one reference to a string: the section it comes from, its kind, and
// where the string lies in the image. It holds no copy of the string: a table
// may send any number of references to one long string, and copying it for each
// would cost memory in proportion to their product, not to the file.
type strRef struct {
	sec     int32
	rank    int32 // the rank of the name of its section among the names of the layout
	kind    uint8
	at, len uint64
}

// strRefs is what collectStrings reads from one layout.
type strRefs struct {
	l     *layout
	refs  []strRef
	spent uint64 // budget units spent on the document so far
	// names are the distinct names of the sections the references come from,
	// in order: rank r is names[r]. Two layouts are compared by rank through
	// toOther, filled by matchNames, so that no name is compared once per
	// reference.
	names   []string
	toOther []int32
}

// matchNames fills toOther: the rank in o of each name of s, or -1.
func (s *strRefs) matchNames(o *strRefs) {
	at := make(map[string]int32, len(o.names))
	for r, n := range o.names {
		at[n] = int32(r)
	}
	s.toOther = make([]int32, len(s.names))
	for r, n := range s.names {
		if k, ok := at[n]; ok {
			s.toOther[r] = k
		} else {
			s.toOther[r] = -1
		}
	}
}

func (s *strRefs) text(r strRef) []byte { return s.l.data[r.at : r.at+r.len] }

// name of the string, after the renaming of the edit when there is one.
func (s *strRefs) describe(r strRef, renamed map[string]string) string {
	t := string(s.text(r))
	if rn, ok := renamed[t]; ok && r.kind == refNeedFile {
		t = rn
	}
	return s.l.secName(int(r.sec)) + "|" + refKindName[r.kind] + ":" + t
}

// same tells whether reference i of a and j of b are the same reference to the
// same text, a's vn_file names being mapped through renamed. a.matchNames(b)
// must have run: sections are compared by name rank, in constant time.
func (a *strRefs) same(i int, b *strRefs, j int, renamed map[string]string) bool {
	x, y := a.refs[i], b.refs[j]
	if x.kind != y.kind || a.toOther[x.rank] != y.rank {
		return false
	}
	t := a.text(x)
	if x.kind == refNeedFile {
		if rn, ok := renamed[string(t)]; ok {
			return string(b.text(y)) == rn
		}
	}
	return bytes.Equal(t, b.text(y))
}

// strings reads every string a section other than .dynamic refers to.
func collectStrings(l *layout) *strRefs {
	out := &strRefs{l: l}
	// One budget per document, shared by every section and every kind of
	// reference, and by the comparison of the sections: sections may overlap.
	budget := l.budget()
	charge := l.spend
	add := func(sec int, kind uint8, tab shdr, o uint64, what string) {
		at, n, ok := l.cstrAt(tab, o)
		if !ok {
			l.vfail("%s: string offset %d outside its table", what, o)
		}
		charge(refCost + n + 1)
		out.refs = append(out.refs, strRef{sec: int32(sec), kind: kind, at: at, len: n})
	}
	for i := 1; i < len(l.sh); i++ {
		s := l.sh[i]
		if s.typ == shtNobits {
			continue
		}
		switch s.typ {
		case shtDynsym:
			if l.noSymRefs {
				continue
			}
			tab := l.sh[s.link]
			b := l.secBytes(s)
			ent := uint64(24)
			if l.is32() {
				ent = 16
			}
			for at := uint64(0); at+ent <= uint64(len(b)); at += ent {
				add(i, refSym, tab, uint64(l.order.Uint32(b[at:])), "dynsym")
			}
		case shtVerneedType:
			tab := l.sh[s.link]
			b := l.secBytes(s)
			off := uint64(0)
			for steps := 0; steps < len(b); steps++ {
				if !inRange(off, 16, uint64(len(b))) {
					l.vfail("Verneed outside its section")
				}
				charge(refCost)
				add(i, refNeedFile, tab, uint64(l.order.Uint32(b[off+4:])), "vn_file")
				cnt := uint64(l.order.Uint16(b[off+2:]))
				ao := off + uint64(l.order.Uint32(b[off+8:]))
				for j := uint64(0); j < cnt; j++ {
					if !inRange(ao, 16, uint64(len(b))) {
						l.vfail("Vernaux outside its section")
					}
					add(i, refNeedAux, tab, uint64(l.order.Uint32(b[ao+8:])), "vna_name")
					an := uint64(l.order.Uint32(b[ao+12:]))
					if an == 0 {
						break
					}
					ao += an
				}
				next := uint64(l.order.Uint32(b[off+12:]))
				if next == 0 {
					break
				}
				off += next
			}
		case 0x6ffffffd: // SHT_GNU_verdef
			tab := l.sh[s.link]
			b := l.secBytes(s)
			off := uint64(0)
			for steps := 0; steps < len(b); steps++ {
				if !inRange(off, 20, uint64(len(b))) {
					l.vfail("Verdef outside its section")
				}
				charge(refCost)
				cnt := uint64(l.order.Uint16(b[off+6:]))
				ao := off + uint64(l.order.Uint32(b[off+12:]))
				for j := uint64(0); j < cnt; j++ {
					if !inRange(ao, 8, uint64(len(b))) {
						l.vfail("Verdaux outside its section")
					}
					add(i, refDef, tab, uint64(l.order.Uint32(b[ao:])), "vda_name")
					an := uint64(l.order.Uint32(b[ao+4:]))
					if an == 0 {
						break
					}
					ao += an
				}
				next := uint64(l.order.Uint32(b[off+16:]))
				if next == 0 {
					break
				}
				off += next
			}
		}
	}
	if di := l.find(".dynamic"); di >= 0 {
		ds := l.sh[di]
		tab := l.sh[l.must(".dynstr")]
		for _, e := range l.dynList(ds) {
			switch e.tag {
			case 0x7ffffffd:
				add(di, refDynD, tab, e.val, "dynamic")
			case 0x7fffffff:
				add(di, refDynF, tab, e.val, "dynamic")
			}
		}
	}
	// section order is not preserved by a rewrite; order within a section is
	// The names are ranked once, and the references sorted by rank: comparing two
	// references costs one integer comparison, not a read of two names.
	var secs []int32
	seen := map[int32]bool{}
	for _, r := range out.refs {
		if !seen[r.sec] {
			seen[r.sec] = true
			secs = append(secs, r.sec)
		}
	}
	// Sorting reads each name about log(n) times.
	passes := uint64(bits.Len(uint(len(secs))))
	nameOf := make(map[int32]string, len(secs))
	for _, s := range secs {
		nameOf[s] = l.secName(int(s))
		charge(uint64(len(nameOf[s])) * passes)
	}
	slices.SortFunc(secs, func(x, y int32) int { return cmp.Compare(nameOf[x], nameOf[y]) })
	rank := make(map[int32]int32, len(secs))
	for _, s := range secs {
		if k := len(out.names); k > 0 && out.names[k-1] == nameOf[s] {
			rank[s] = int32(k - 1)
			continue
		}
		rank[s] = int32(len(out.names))
		out.names = append(out.names, nameOf[s])
	}
	for i := range out.refs {
		out.refs[i].rank = rank[out.refs[i].sec]
	}
	slices.SortStableFunc(out.refs, func(x, y strRef) int { return cmp.Compare(x.rank, y.rank) })
	out.spent = budget.max - budget.left
	return out
}

func checkStrings(a, b *layout, f *File) {
	sa, sb := collectStrings(a), collectStrings(b)
	if len(sa.refs) != len(sb.refs) {
		b.vfail("%d symbol and version name references became %d", len(sa.refs), len(sb.refs))
	}
	sa.matchNames(sb)
	for i := range sa.refs {
		if !sa.same(i, sb, i, f.renamed) {
			b.vfail("a string reference changed: %q became %q", sa.describe(sa.refs[i], f.renamed), sb.describe(sb.refs[i], nil))
		}
	}
}

func checkSegments(a, b *layout, f *File) {
	n := uint64(len(b.data))
	var loads []phdr
	for _, p := range b.ph {
		if p.typ == ptLoad {
			loads = append(loads, p)
		}
	}
	if len(loads) == 0 {
		b.vfail("no PT_LOAD")
	}
	wx := func(l *layout) (c int) {
		for _, p := range l.ph {
			if p.typ == ptLoad && p.flags&pfW != 0 && p.flags&pfX != 0 {
				c++
			}
		}
		return
	}
	if wx(b) > wx(a) {
		b.vfail("a PT_LOAD became writable and executable")
	}
	for _, p := range loads {
		if !inRange(p.off, p.filesz, n) || p.memsz < p.filesz {
			b.vfail("PT_LOAD [%#x,+%#x) is outside the file or smaller than its file part", p.off, p.filesz)
		}
		if p.align > 1 && (p.vaddr-p.off)%p.align != 0 {
			b.vfail("PT_LOAD at %#x is not congruent with offset %#x modulo %#x", p.vaddr, p.off, p.align)
		}
	}
	// The gABI requires the PT_LOAD entries in ascending p_vaddr, and Linux maps
	// them in table order. (A growth sorts the other entries by p_paddr; the
	// PT_LOAD entries are the exception: they take their slots by p_vaddr.)
	for i := 1; i < len(loads); i++ {
		if loads[i].vaddr < loads[i-1].vaddr {
			b.vfail("PT_LOAD entries are not in ascending p_vaddr order (%#x after %#x)", loads[i].vaddr, loads[i-1].vaddr)
		}
	}
	sorted := slices.Clone(loads)
	slices.SortFunc(sorted, func(x, y phdr) int { return cmp.Compare(x.vaddr, y.vaddr) })
	// Each PT_LOAD occupies what the loaders map (see loadSpan: a zero-size one
	// at an address that is not page-aligned owns its page), and no end may wrap
	// the address space.
	var prevEnd uint64
	for _, p := range sorted {
		start, end, mapped, wrapped := loadSpan(p, b.page())
		if wrapped {
			b.vfail("PT_LOAD at %#x ends past the address space", p.vaddr)
		}
		if !mapped {
			continue
		}
		if prevEnd > start {
			b.vfail("PT_LOADs overlap in memory at %#x", p.vaddr)
		}
		prevEnd = end
	}
	// within returns the LOAD that holds [addr, addr+size) in its file part
	// (or its memory image when mem is set).
	within := func(addr, size uint64, mem bool) (phdr, bool) {
		b.spend(uint64(len(loads))) // one step per segment, for each of the sections and segments
		for _, p := range loads {
			lim := p.filesz
			if mem {
				lim = p.memsz
			}
			if addr >= p.vaddr && addr-p.vaddr <= lim && size <= lim-(addr-p.vaddr) {
				return p, true
			}
		}
		return phdr{}, false
	}
	// A table that a PT_LOAD mapped must stay mapped: musl reports no program
	// headers for a library whose table is outside every PT_LOAD.
	if a.phdrMapped() && !b.phdrMapped() {
		b.vfail("the program header table [%#x,+%#x) is no longer inside a PT_LOAD", b.phoff(), uint64(len(b.ph))*b.phentsize())
	}
	for i := 1; i < len(b.sh); i++ {
		s := b.sh[i]
		if s.flags&shfAlloc == 0 || s.size == 0 {
			continue
		}
		name := b.secName(i)
		if s.typ == shtNobits {
			if s.flags&shfTLS != 0 {
				continue
			}
			if _, ok := within(s.addr, s.size, true); !ok {
				b.vfail("section %s [%#x,+%#x) is not in any PT_LOAD", name, s.addr, s.size)
			}
			continue
		}
		p, ok := within(s.addr, s.size, false)
		if !ok || p.off+(s.addr-p.vaddr) != s.off {
			b.vfail("section %s at %#x does not sit at file offset %#x in a PT_LOAD", name, s.addr, s.off)
		}
		if s.flags&shfWrite != 0 && p.flags&pfW == 0 {
			b.vfail("writable section %s is in a read-only PT_LOAD", name)
		}
		if s.flags&shfExec != 0 && p.flags&pfX == 0 {
			b.vfail("executable section %s is in a non-executable PT_LOAD", name)
		}
	}
	for _, p := range b.ph {
		if p.typ == ptLoad || p.typ == ptNull || p.filesz == 0 {
			continue
		}
		l, ok := within(p.vaddr, p.filesz, false)
		if !ok || l.off+(p.vaddr-l.vaddr) != p.off {
			b.vfail("segment type %#x at %#x is not mapped at its file offset %#x", p.typ, p.vaddr, p.off)
		}
	}
	// One scan of the section headers for each name, however many segments
	// ask for it.
	lazy := func(name string) func() shdr {
		var s *shdr
		return func() shdr {
			if s == nil {
				v := b.sh[b.must(name)]
				s = &v
			}
			return *s
		}
	}
	interp, dynamic := lazy(".interp"), lazy(".dynamic")
	for _, p := range b.ph {
		switch p.typ {
		case ptInterp:
			s := interp()
			if p.off != s.off || p.filesz != s.size {
				b.vfail("PT_INTERP does not match .interp")
			}
		case ptDynamic:
			s := dynamic()
			if p.off != s.off || p.filesz != s.size || p.vaddr != s.addr {
				b.vfail("PT_DYNAMIC does not match .dynamic")
			}
		case ptPhdr:
			if p.off != b.phoff() || p.filesz != uint64(len(b.ph))*b.phentsize() {
				b.vfail("PT_PHDR does not match the program header table")
			}
		}
	}
	// The other segments keep their kind, permissions, alignment and (where
	// they do not follow a moved section) address and size.
	moves := map[uint32]bool{ptPhdr: true, ptInterp: true, ptDynamic: true, ptMipsAbiflags: true, ptMipsReginfo: true, ptGnuProperty: true}
	kinds := func(l *layout) map[uint32][]phdr {
		m := map[uint32][]phdr{}
		for _, p := range l.ph {
			if p.typ != ptLoad && p.typ != ptNote {
				m[p.typ] = append(m[p.typ], p)
			}
		}
		return m
	}
	ka, kb := kinds(a), kinds(b)
	// --set/--clear-execstack declared its result: the flags PT_GNU_STACK ends
	// with and, when there was none, the one spare PT_NULL that became it (an
	// entry that is zero but for its type, flags and an alignment of 1).
	if f.touched&tStack != 0 {
		if f.stackNew {
			// the table grew by one entry: zero but for its type, flags and an
			// alignment of 1
			ka[ptGnuStack] = []phdr{{typ: ptGnuStack, flags: f.stackFlags, align: 1}}
		} else if f.stackFromNull {
			// SetExecStack declares this only after taking a PT_NULL of the input
			// (by value: a growth before it reordered the table by p_paddr, so
			// the entry taken is not the first one of the input)
			t := f.stackTaken
			same := func(x phdr) bool {
				return x.flags == t.flags && x.align == t.align && x.vaddr == t.vaddr && x.memsz == t.memsz && x.filesz == t.filesz
			}
			if i := slices.IndexFunc(ka[ptNull], same); i >= 0 {
				ka[ptNull] = slices.Delete(slices.Clone(ka[ptNull]), i, i+1)
			}
			if len(ka[ptNull]) == 0 {
				delete(ka, ptNull)
			}
			ka[ptGnuStack] = []phdr{{typ: ptGnuStack, flags: f.stackFlags, align: 1}}
			// below, flags, alignment, p_vaddr, p_memsz and p_filesz are compared
			// (p_offset and p_paddr are not): a stale address or size fails there
		} else if xs := ka[ptGnuStack]; len(xs) > 0 {
			xs = slices.Clone(xs)
			xs[0].flags = f.stackFlags
			ka[ptGnuStack] = xs
		}
	}
	// Entries of one type are compared as a multiset, not by position:
	// sortPhdrs reorders the table by p_paddr, so entries of a repeated type
	// (PT_NULL, an unknown type) with distinct content change places, yet a
	// lost or altered one must still be seen. Sorting both sides by the
	// compared fields makes the loop below that comparison, in n log n.
	for _, m := range []map[uint32][]phdr{ka, kb} {
		for typ, xs := range m {
			if len(xs) < 2 {
				continue
			}
			xs = slices.Clone(xs)
			slices.SortFunc(xs, func(x, y phdr) int {
				// flags first: for the types that may move (address, size,
				// alignment) the loop below compares nothing else
				return cmp.Or(cmp.Compare(x.flags, y.flags), cmp.Compare(x.align, y.align),
					cmp.Compare(x.vaddr, y.vaddr), cmp.Compare(x.memsz, y.memsz), cmp.Compare(x.filesz, y.filesz))
			})
			m[typ] = xs
		}
	}
	if len(ka) != len(kb) {
		b.vfail("the set of segment types changed")
	}
	for typ, xs := range ka {
		ys := kb[typ]
		if len(xs) != len(ys) {
			b.vfail("segment type %#x: %d before, %d after", typ, len(xs), len(ys))
		}
		for i, x := range xs {
			y := ys[i]
			if x.flags != y.flags || x.align != y.align && !moves[typ] {
				b.vfail("segment type %#x: flags changed, or alignment changed in a type whose alignment may not move", typ)
			}
			if !moves[typ] && (x.vaddr != y.vaddr || x.memsz != y.memsz || x.filesz != y.filesz) {
				b.vfail("segment type %#x: address or size changed", typ)
			}
		}
	}
}
