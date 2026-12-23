package elfpatch

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Renaming dynamic symbols (patchelf --rename-dynamic-symbols).
//
// The new names are appended to .dynstr (the file grows as for a longer
// DT_NEEDED); the old strings stay where they are, unreferenced. A symbol's name
// is hashed into .hash and .gnu.hash, so those are rebuilt, and .gnu.hash
// requires the symbols it covers to sit in order of hash modulo the bucket
// count: a renamed symbol moves, and with it its .gnu.version entry and the
// symbol index of every relocation that names it. Everything but .dynstr is
// rewritten in place, in the size it had.
//
// References: the layout of .hash and .gnu.hash, the hash function and the
// ordering rule are those of the GNU hash proposal,
// https://sourceware.org/legacy-ml/binutils/2006-10/msg00377.html. The ELF
// gABI (SysV hash, Elf_Hash) and the LSB (symbol versioning) were NOT opened:
// the SysV function is the one every dynamic loader implements, and the tables
// are judged by an independent validator (checkSysVHash, checkGNUHash) and by
// patchelf as a black box (symrename_diff_test.go).

var (
	// ErrBadMap: a rename map (ParseRenameMap, or the map given to
	// RenameDynamicSymbols) is malformed or over a bound.
	ErrBadMap = errors.New("elfpatch: bad symbol rename map")
)

const (
	// maxMapBytes, maxMapEntries and maxSymName bound the untrusted map file.
	maxMapBytes   = 1 << 20
	maxMapEntries = 1 << 16
	maxSymName    = 4096

	maxDynsyms = 1 << 24

	shtHash        = 5
	shtGNUHash     = 0x6ffffff6
	shtSymtabShndx = 18

	// Section types and dynamic tags that hold .dynsym indices and that a
	// reorder cannot follow (see checkMovable).
	shtAndroidRel  = 0x60000001
	shtAndroidRela = 0x60000002
	shtSUNWSyminfo = 0x6ffffffc
	shtCrel        = 0x40000014 // LLVM ELF.h SHT_CREL
	dtCrel         = 0x40000026 // LLVM DynamicTags.def DT_CREL
	emMipsRS3LE    = 10

	dtPltrelsz = 2
	dtRelasz   = 8
	dtRelsz    = 18
)

// checkSymName refuses a name that cannot be renamed from or to.
func checkSymName(n string) error {
	switch {
	case n == "":
		return fmt.Errorf("%w: an empty symbol name", ErrBadMap)
	case len(n) > maxSymName:
		return fmt.Errorf("%w: a symbol name of %d bytes, over the %d-byte limit", ErrBadMap, len(n), maxSymName)
	case hasNUL(n):
		return fmt.Errorf("%w: a symbol name holds a NUL byte", ErrBadMap)
	case strings.Contains(n, "@"):
		return fmt.Errorf("%w: %q carries a version tag (@): the version of a symbol is not renamed", ErrBadMap, n)
	}
	return nil
}

func isMapSpace(r rune) bool { return r == ' ' || r == '\t' || r == '\r' }

// ParseRenameMap reads a rename map: one "OLD NEW" pair per line, separated by
// blanks; empty lines are ignored. The map is untrusted: its size is bounded
// (maxMapBytes), as are its entries (maxMapEntries) and the length of a name
// (maxSymName); a duplicate OLD, a name with a version tag (@) or a NUL, and a
// line that is not exactly two names are refused, with the line number.
func ParseRenameMap(data []byte) (map[string]string, error) {
	if len(data) > maxMapBytes {
		return nil, fmt.Errorf("%w: %d bytes, over the %d-byte limit", ErrBadMap, len(data), maxMapBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("%w: the map holds a NUL byte", ErrBadMap)
	}
	m := map[string]string{}
	for line := 1; len(data) > 0; line++ {
		var ln []byte
		ln, data, _ = bytes.Cut(data, []byte{'\n'})
		fs := strings.FieldsFunc(string(ln), isMapSpace)
		if len(fs) == 0 {
			continue
		}
		if len(fs) != 2 {
			return nil, fmt.Errorf("%w: line %d has %d names, want OLD NEW", ErrBadMap, line, len(fs))
		}
		for _, n := range fs {
			if err := checkSymName(n); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
		}
		if _, dup := m[fs[0]]; dup {
			return nil, fmt.Errorf("%w: line %d renames %q a second time", ErrBadMap, line, fs[0])
		}
		if len(m) >= maxMapEntries {
			return nil, fmt.Errorf("%w: more than %d entries", ErrBadMap, maxMapEntries)
		}
		m[fs[0]] = fs[1]
	}
	return m, nil
}

// gnuHashOf is the GNU hash of a symbol name (dl_new_hash).
func gnuHashOf[S ~string | ~[]byte](s S) uint32 {
	h := uint32(5381)
	for i := 0; i < len(s); i++ {
		h = h*33 + uint32(s[i])
	}
	return h
}

// sysvHashOf is the SysV ELF hash of a symbol name (the function of the .hash
// section).
func sysvHashOf[S ~string | ~[]byte](s S) uint32 {
	var h uint32
	for i := 0; i < len(s); i++ {
		h = h<<4 + uint32(s[i])
		if g := h & 0xf0000000; g != 0 {
			h ^= g >> 24
			h &^= g
		}
	}
	return h
}

// RenameDynamicSymbols renames dynamic symbols: every .dynsym entry whose name
// is a key of m takes the value as its name. The rename is not chained (a->b and
// b->c turn a symbol "a" into "b", and one "b" into "c"). The new names are
// appended to .dynstr, .hash and .gnu.hash are rebuilt, and the symbols a
// .gnu.hash covers are reordered as it requires, with .gnu.version and the
// relocations following. The edit is atomic.
//
// It is refused (nothing is written) for a key that names no dynamic symbol
// (ErrNoSymbol; patchelf ignores it), a name that is empty, over maxSymName,
// holds a NUL or an @ (ErrBadMap), a map over maxMapEntries, a MIPS file, a
// table the rebuild does not understand, a symbol table whose indices are held
// by something else than the relocations and .gnu.version
// (SHT_SYMTAB_SHNDX, a relocation range that is no section linked to .dynsym),
// a second call on the same File and a call after ClearSymbolVersion (ErrUnsupported).
// One Change per renamed entry: Field "dynamic-symbol", Old and New the names.
func (f *File) RenameDynamicSymbols(m map[string]string) (_ []Change, err error) {
	defer f.begin()(&err)
	if len(m) == 0 {
		return nil, nil
	}
	if len(m) > maxMapEntries {
		return nil, fmt.Errorf("%w: %d entries, over the %d limit", ErrBadMap, len(m), maxMapEntries)
	}
	for o, n := range m {
		if err := checkSymName(o); err != nil {
			return nil, err
		}
		if err := checkSymName(n); err != nil {
			return nil, err
		}
	}
	if f.symRenamed != nil {
		return nil, fmt.Errorf("%w: dynamic symbols were already renamed on this file", ErrUnsupported)
	}
	if len(f.versymCleared) > 0 {
		return nil, fmt.Errorf("%w: symbol versions were cleared on this file; rename first or in another run", ErrUnsupported)
	}
	f.symRenamed = maps.Clone(m)
	var cs []Change
	err = f.relayout([]string{".dynstr"}, func(l *layout) { cs = f.planRename(l, m) })
	if err != nil {
		return nil, err
	}
	return cs, nil
}

type symRename struct {
	idx      int
	old, new string
}

// planRename does the whole edit on l: the new strings, the symbol table, the
// version table, the relocations and the hash tables. It runs under l.run.
func (f *File) planRename(l *layout, m map[string]string) []Change {
	if l.machine == emMips || l.machine == emMipsRS3LE {
		l.fail("renaming dynamic symbols of a MIPS file is not supported (.MIPS.xhash, GOT symbol order)")
	}
	n := uint64(len(l.data))
	di := l.find(".dynsym")
	if di < 0 {
		panic(layoutError{fmt.Errorf("%w: the file has no .dynsym", ErrNoSymbol)})
	}
	ds := l.sh[di]
	symSize := uint64(24)
	if l.is32() {
		symSize = 16
	}
	if ds.typ != shtDynsym || ds.entsize != symSize || !inRange(ds.off, ds.size, n) {
		l.bad(".dynsym is malformed (type %#x, entry size %d)", ds.typ, ds.entsize)
	}
	if int(ds.link) != l.must(".dynstr") {
		l.fail("the dynamic symbol names live in %s, not .dynstr", l.secName(int(ds.link)))
	}
	ss := l.sh[ds.link]
	if ss.typ != shtStrtab || !inRange(ss.off, ss.size, n) {
		l.bad(".dynstr is malformed")
	}
	count := ds.size / symSize
	if count > maxDynsyms {
		l.bad(".dynsym has %d entries", count)
	}
	strtab := l.secBytes(ss)

	// Names, hashes and the entries to rename.
	l.spend(count * 8)
	gnuH, sysvH := make([]uint32, count), make([]uint32, count)
	var ren []symRename
	used := make(map[string]struct{}, len(m))
	dsb := l.secBytes(ds)
	for i := uint64(0); i < count; i++ {
		st := uint64(l.order.Uint32(dsb[i*symSize:]))
		if st >= uint64(len(strtab)) {
			l.bad("symbol %d: name offset %d outside the string table", i, st)
		}
		s := strtab[st:]
		e := bytes.IndexByte(s, 0)
		if e < 0 {
			l.bad("symbol %d: unterminated name", i)
		}
		l.spend(uint64(e) + 1)
		name := s[:e]
		if i > 0 {
			if nn, ok := m[string(name)]; ok && nn != string(name) {
				used[string(name)] = struct{}{}
				ren = append(ren, symRename{idx: int(i), old: string(name), new: nn})
				name = []byte(nn)
			} else if ok {
				used[string(name)] = struct{}{}
			}
		}
		gnuH[i], sysvH[i] = gnuHashOf(name), sysvHashOf(name)
	}
	for _, o := range slices.Sorted(maps.Keys(m)) {
		if _, ok := used[o]; !ok {
			panic(layoutError{fmt.Errorf("%w: %q", ErrNoSymbol, o)})
		}
	}
	if len(ren) == 0 {
		return nil
	}

	// The hash tables.
	gi, hi := -1, -1
	for i := 1; i < len(l.sh); i++ {
		s := l.sh[i]
		if s.typ != shtGNUHash && s.typ != shtHash {
			continue
		}
		if int(s.link) != di {
			l.fail("%s is linked to %s, not to .dynsym", l.secName(i), l.secName(int(s.link)))
		}
		if !inRange(s.off, s.size, n) {
			l.bad("%s lies outside the file", l.secName(i))
		}
		p := &hi
		if s.typ == shtGNUHash {
			p = &gi
		}
		if *p >= 0 {
			l.fail("two %s sections", l.secName(i))
		}
		*p = i
	}
	var gp gnuParams
	perm := make([]int, count)
	for i := range perm {
		perm[i] = i
	}
	if gi >= 0 {
		gp = l.gnuParams(l.sh[gi], count)
		tail := perm[gp.symndx:]
		slices.SortStableFunc(tail, func(a, b int) int { return cmp.Compare(gnuH[a]%gp.nb, gnuH[b]%gp.nb) })
	}
	moved := false
	for j, p := range perm {
		if j != p {
			moved = true
			break
		}
	}
	inv := make([]int, count)
	for j, p := range perm {
		inv[p] = j
	}
	var relocs []int
	if moved {
		relocs = f.checkMovable(l, ds, di, gp.symndx)
	}

	// The new strings.
	uniq := map[string]struct{}{}
	for _, r := range ren {
		uniq[r.new] = struct{}{}
	}
	names := slices.Sorted(maps.Keys(uniq))
	offs := l.appendStrings(".dynstr", names)
	at := make(map[string]uint64, len(names))
	for k, nm := range names {
		at[nm] = offs[k]
	}
	if offs[len(offs)-1] > 1<<32-1 {
		l.fail("the new strings lie beyond 4 GiB of .dynstr")
	}

	// .dynsym: the permutation, then the new names.
	db := l.secBytesW(ds)
	if moved {
		l.spend(uint64(len(db)))
		orig := slices.Clone(db)
		for j, p := range perm {
			copy(db[uint64(j)*symSize:uint64(j+1)*symSize], orig[uint64(p)*symSize:uint64(p+1)*symSize])
		}
	}
	for _, r := range ren {
		l.order.PutUint32(db[uint64(inv[r.idx])*symSize:], uint32(at[r.new]))
	}

	if moved {
		l.permuteVersym(di, count, perm)
		for _, ri := range relocs {
			l.permuteRelocs(l.sh[ri], inv, count)
		}
	}

	// The hash tables, over the symbols in their new order.
	gn, sv := make([]uint32, count), make([]uint32, count)
	for j, p := range perm {
		gn[j], sv[j] = gnuH[p], sysvH[p]
	}
	if hi >= 0 {
		l.buildSysV(l.sh[hi], sv)
	}
	if gi >= 0 {
		l.buildGNU(l.sh[gi], gp, gn)
	}

	cs := make([]Change, 0, len(ren))
	for _, r := range ren {
		cs = append(cs, Change{Field: "dynamic-symbol", Old: r.old, New: r.new})
	}
	return cs
}

// gnuParams are the header words of a .gnu.hash and the width of its Bloom words.
type gnuParams struct {
	nb, symndx, maskwords, shift2 uint32
	ws                            uint64
}

// gnuParams reads and checks the header of the .gnu.hash section s, over a
// symbol table of count entries: it must have exactly the size its header says.
func (l *layout) gnuParams(s shdr, count uint64) gnuParams {
	b := l.secBytes(s)
	if len(b) < 16 {
		l.bad(".gnu.hash is %d bytes", len(b))
	}
	p := gnuParams{ws: l.word()}
	p.nb, p.symndx = l.order.Uint32(b), l.order.Uint32(b[4:])
	p.maskwords, p.shift2 = l.order.Uint32(b[8:]), l.order.Uint32(b[12:])
	if p.shift2 >= 32 {
		// C masks the shift count, Go's >> gives 0: the two would disagree.
		l.fail(".gnu.hash has a second shift of %d, at most 31 is supported", p.shift2)
	}
	if p.nb == 0 || p.maskwords == 0 || p.maskwords&(p.maskwords-1) != 0 {
		l.fail(".gnu.hash has %d buckets and %d Bloom words, neither may be zero and the Bloom size is a power of 2", p.nb, p.maskwords)
	}
	if p.symndx == 0 || uint64(p.symndx) > count {
		l.bad(".gnu.hash covers symbols from %d, of %d", p.symndx, count)
	}
	want := 16 + uint64(p.maskwords)*p.ws + uint64(p.nb)*4 + (count-uint64(p.symndx))*4
	if uint64(len(b)) != want {
		l.fail(".gnu.hash is %d bytes, its header and the symbol count say %d", len(b), want)
	}
	return p
}

// checkMovable refuses a reorder of the symbol table when something that holds
// symbol indices cannot be followed, and returns the relocation sections.
func (f *File) checkMovable(l *layout, ds shdr, di int, symndx uint32) (relocs []int) {
	if uint64(ds.info) > uint64(symndx) {
		l.fail(".dynsym holds local symbols (%d) beyond the first hashed symbol (%d)", ds.info, symndx)
	}
	n := uint64(len(l.data))
	w := l.word()
	for i := 1; i < len(l.sh); i++ {
		s := l.sh[i]
		switch s.typ {
		case shtAndroidRel, shtAndroidRela, shtCrel, shtSUNWSyminfo:
			// Whatever its link says, these hold .dynsym indices too.
			l.fail("%s (type %#x) holds symbol indices; reordering .dynsym is not supported", l.secName(i), s.typ)
		}
		if int(s.link) != di {
			continue
		}
		switch s.typ {
		case shtHash, shtGNUHash, shtGNUVersym:
			// rebuilt or permuted by planRename itself
		case shtSymtabShndx:
			l.fail("%s indexes .dynsym; reordering it is not supported", l.secName(i))
		case shtRel, shtRela:
			ent := 2 * w
			if s.typ == shtRela {
				ent = 3 * w
			}
			if s.entsize != ent || s.size%ent != 0 || !inRange(s.off, s.size, n) {
				l.bad("%s is malformed (entry size %d, size %d)", l.secName(i), s.entsize, s.size)
			}
			relocs = append(relocs, i)
		default:
			// An allow-list: a section tied to .dynsym whose type is unknown
			// here may hold symbol indices that would be left naming the
			// wrong symbols.
			l.fail("%s (type %#x) is tied to .dynsym and may hold symbol indices; reordering it is not supported", l.secName(i), s.typ)
		}
	}
	// A relocation table the dynamic section points at must be one of those, or
	// its symbol indices would be left naming the wrong symbols.
	if dyn := l.find(".dynamic"); dyn >= 0 {
		var addr = map[int64]uint64{}
		for _, e := range l.dynList(l.sh[dyn]) {
			addr[e.tag] = e.val
			if !dynTagKeepsSymbolIndices(e.tag) {
				l.fail("the dynamic tag %#x may reference .dynsym indices; reordering it is not supported", e.tag)
			}
		}
		for _, t := range [][2]int64{{dtRela, dtRelasz}, {dtRel, dtRelsz}, {dtJmprel, dtPltrelsz}} {
			a, sz := addr[t[0]], addr[t[1]]
			if a == 0 && sz == 0 {
				continue
			}
			ok := false
			for _, ri := range relocs {
				s := l.sh[ri]
				if s.addr <= a && a-s.addr <= s.size && sz <= s.size-(a-s.addr) {
					ok = true
					break
				}
			}
			if !ok {
				l.fail("the relocations at %#x (%d bytes) are not a section linked to .dynsym; reordering it is not supported", a, sz)
			}
		}
	}
	return relocs
}

// dynTagKeepsSymbolIndices reports whether a dynamic entry of this tag is
// known NOT to reference .dynsym indices, so that reordering the table leaves
// it valid. Generic tags below the OS range and the processor range are
// addresses, sizes and flags; the relocation tables are checked apart. In the
// OS range only the tags every current toolchain writes are accepted: Android
// packed relocations, DT_SYMINFO, DT_GNU_CONFLICT (relocations with symbol
// indices) and an unknown tag are refused. The generic DT_CREL is refused.
// The OS range is taken from 0x60000000 (LLVM's DT_LOOS; the gABI and FreeBSD
// start it at 0x6000000d, and the Solaris tags 0x6000000d.. are refused as
// unknown), so no tag in 0x60000000..0x6fffffff passes unless listed.
func dynTagKeepsSymbolIndices(tag int64) bool {
	switch {
	case tag == dtCrel:
		return false
	case tag >= 0x60000000 && tag <= 0x6fffffff:
		switch tag {
		case 0x6ffffef5, // DT_GNU_HASH
			0x6ffffef6, 0x6ffffef7, // DT_TLSDESC_PLT, DT_TLSDESC_GOT
			0x6ffffff0,             // DT_VERSYM
			0x6ffffff9, 0x6ffffffa, // DT_RELACOUNT, DT_RELCOUNT
			0x6ffffffb,             // DT_FLAGS_1
			0x6ffffffc, 0x6ffffffd, // DT_VERDEF, DT_VERDEFNUM
			0x6ffffffe, 0x6fffffff: // DT_VERNEED, DT_VERNEEDNUM
			return true
		}
		return false
	}
	return true
}

// permuteVersym moves the entries of .gnu.version with their symbols.
func (l *layout) permuteVersym(di int, count uint64, perm []int) {
	vi := l.find(versymName)
	// Only the section named .gnu.version is moved and verified: a symbol
	// version table under another name would be left misbound.
	for i := range l.sh {
		if i != vi && l.sh[i].typ == shtGNUVersym {
			l.fail("section %d is SHT_GNU_versym but is not named %s", i, versymName)
		}
	}
	if vi < 0 {
		return
	}
	vs := l.sh[vi]
	if vs.typ != shtGNUVersym || int(vs.link) != di || vs.entsize != 2 || vs.size/2 < count {
		l.bad("%s does not match the dynamic symbol table", versymName)
	}
	vb := l.secBytesW(vs)
	l.spend(count * 2)
	orig := slices.Clone(vb[:count*2])
	for j, p := range perm {
		copy(vb[j*2:j*2+2], orig[p*2:p*2+2])
	}
}

// permuteRelocs renames the symbol index of every entry of the REL or RELA
// section s: new index inv[old].
func (l *layout) permuteRelocs(s shdr, inv []int, count uint64) {
	b := l.secBytesW(s)
	l.spend(uint64(len(b)))
	w := l.word()
	ent := s.entsize
	for at := uint64(0); at+ent <= uint64(len(b)); at += ent {
		info := l.rw(b[at+w:])
		var sym, rest uint64
		if l.is32() {
			sym, rest = info>>8, info&0xff
		} else {
			sym, rest = info>>32, info&0xffffffff
		}
		if sym == 0 {
			continue
		}
		if sym >= count {
			l.bad("relocation at %d names symbol %d of %d", at, sym, count)
		}
		ns := uint64(inv[sym])
		if l.is32() {
			l.ww(b[at+w:], ns<<8|rest)
		} else {
			l.ww(b[at+w:], ns<<32|rest)
		}
	}
}

// buildSysV rewrites the SysV hash table s in place for symbols whose hashes are
// h (indexed by symbol): the bucket count stays, each symbol is pushed on the
// chain of its bucket.
func (l *layout) buildSysV(s shdr, h []uint32) {
	if s.entsize != 4 {
		l.fail("the SysV hash table has %d-byte entries, not 4", s.entsize)
	}
	b := l.secBytesW(s)
	if len(b) < 8 {
		l.bad(".hash is %d bytes", len(b))
	}
	nb, nchain := l.order.Uint32(b), l.order.Uint32(b[4:])
	if nb == 0 || uint64(nchain) != uint64(len(h)) || uint64(len(b)) != 8+4*(uint64(nb)+uint64(nchain)) {
		l.fail(".hash has %d buckets and %d chain entries over %d symbols in %d bytes", nb, nchain, len(h), len(b))
	}
	l.spend(uint64(len(b)))
	fillSysV(l.order, b, h)
}

// fillSysV writes the buckets and chains of the SysV table b (header already
// holding the counts) for symbols with hashes h.
func fillSysV(o binary.ByteOrder, b []byte, h []uint32) {
	nb := o.Uint32(b)
	buckets, chain := b[8:8+4*uint64(nb)], b[8+4*uint64(nb):]
	clear(buckets)
	clear(chain)
	for i := 1; i < len(h); i++ {
		k := uint64(h[i]%nb) * 4
		o.PutUint32(chain[4*i:], o.Uint32(buckets[k:]))
		o.PutUint32(buckets[k:], uint32(i))
	}
}

// buildGNU rewrites the .gnu.hash section s in place: the symbols from p.symndx
// are already in order of hash modulo the bucket count, h the hash of each.
func (l *layout) buildGNU(s shdr, p gnuParams, h []uint32) {
	b := l.secBytesW(s)
	l.spend(uint64(len(b)))
	fillGNU(l.order, b, p, h)
}

// fillGNU writes the Bloom filter, buckets and chains of the .gnu.hash b. A
// filter with every bit set (no filter) is left alone.
func fillGNU(o binary.ByteOrder, b []byte, p gnuParams, h []uint32) {
	bloom := b[16 : 16+uint64(p.maskwords)*p.ws]
	buckets := b[16+uint64(p.maskwords)*p.ws:][:4*uint64(p.nb)]
	chain := b[16+uint64(p.maskwords)*p.ws+4*uint64(p.nb):]
	allOnes := true
	for _, x := range bloom {
		if x != 0xff {
			allOnes = false
			break
		}
	}
	if !allOnes {
		clear(bloom)
		bits := uint32(p.ws * 8)
		for j := p.symndx; j < uint32(len(h)); j++ {
			for _, bit := range [2]uint32{h[j] % bits, (h[j] >> p.shift2) % bits} {
				at := uint64((h[j]/bits)&(p.maskwords-1)) * p.ws
				if p.ws == 4 {
					o.PutUint32(bloom[at:], o.Uint32(bloom[at:])|1<<bit)
				} else {
					o.PutUint64(bloom[at:], o.Uint64(bloom[at:])|1<<uint64(bit))
				}
			}
		}
	}
	clear(buckets)
	clear(chain)
	for j := p.symndx; j < uint32(len(h)); j++ {
		bk := h[j] % p.nb
		if o.Uint32(buckets[4*bk:]) == 0 {
			o.PutUint32(buckets[4*bk:], j)
		}
		c := h[j] &^ 1
		if j+1 == uint32(len(h)) || h[j+1]%p.nb != bk {
			c |= 1
		}
		o.PutUint32(chain[4*(j-p.symndx):], c)
	}
}

// checkSysVHash judges a SysV hash table b over symbols with hashes h (indexed
// by symbol, entry 0 the null symbol), without reference to how it was built:
// the counts, every chain read once from its bucket in O(n), every symbol but
// the null one on exactly the chain of its own bucket.
func checkSysVHash(o binary.ByteOrder, b []byte, h []uint32) error {
	if len(b) < 8 {
		return fmt.Errorf(".hash is %d bytes", len(b))
	}
	nb, nchain := o.Uint32(b), o.Uint32(b[4:])
	if nb == 0 || uint64(nchain) != uint64(len(h)) || uint64(len(b)) != 8+4*(uint64(nb)+uint64(nchain)) {
		return fmt.Errorf(".hash has %d buckets and %d chain entries over %d symbols in %d bytes", nb, nchain, len(h), len(b))
	}
	buckets, chain := b[8:8+4*uint64(nb)], b[8+4*uint64(nb):]
	seen := make([]bool, nchain)
	for k := uint32(0); k < nb; k++ {
		for j := o.Uint32(buckets[4*k:]); j != 0; j = o.Uint32(chain[4*j:]) {
			if j >= nchain {
				return fmt.Errorf(".hash: bucket %d reaches symbol %d of %d", k, j, nchain)
			}
			if seen[j] {
				return fmt.Errorf(".hash: symbol %d is reached twice (a loop, or two buckets)", j)
			}
			seen[j] = true
			if h[j]%nb != k {
				return fmt.Errorf(".hash: symbol %d is in bucket %d, its hash says %d", j, k, h[j]%nb)
			}
		}
	}
	for j := uint32(1); j < nchain; j++ {
		if !seen[j] {
			return fmt.Errorf(".hash: symbol %d is on no chain", j)
		}
	}
	return nil
}

// checkGNUHash judges a .gnu.hash b over symbols with hashes h (indexed by
// symbol): the header against want (counts and symbol index as the original
// had them), the size, the order of the symbols, a Bloom filter that holds every
// hash, the buckets and the chains with their end bits.
func checkGNUHash(o binary.ByteOrder, b []byte, want gnuParams, h []uint32) error {
	if len(b) < 16 {
		return fmt.Errorf(".gnu.hash is %d bytes", len(b))
	}
	p := gnuParams{ws: want.ws}
	p.nb, p.symndx, p.maskwords, p.shift2 = o.Uint32(b), o.Uint32(b[4:]), o.Uint32(b[8:]), o.Uint32(b[12:])
	if p != want {
		return fmt.Errorf(".gnu.hash header is %+v, was %+v", p, want)
	}
	if p.nb == 0 || p.maskwords == 0 || p.maskwords&(p.maskwords-1) != 0 || p.symndx == 0 || uint64(p.symndx) > uint64(len(h)) {
		return fmt.Errorf(".gnu.hash header %+v is not valid over %d symbols", p, len(h))
	}
	if sz := 16 + uint64(p.maskwords)*p.ws + uint64(p.nb)*4 + (uint64(len(h))-uint64(p.symndx))*4; uint64(len(b)) != sz {
		return fmt.Errorf(".gnu.hash is %d bytes, want %d", len(b), sz)
	}
	bloom := b[16 : 16+uint64(p.maskwords)*p.ws]
	buckets := b[16+uint64(p.maskwords)*p.ws:][:4*uint64(p.nb)]
	chain := b[16+uint64(p.maskwords)*p.ws+4*uint64(p.nb):]
	bits := uint32(p.ws * 8)
	allOnes := !slices.ContainsFunc(bloom, func(x byte) bool { return x != 0xff })
	bit := func(w, k uint32) bool {
		at := uint64(w) * p.ws
		if p.ws == 4 {
			return o.Uint32(bloom[at:])>>k&1 == 1
		}
		return o.Uint64(bloom[at:])>>uint64(k)&1 == 1
	}
	first := make([]uint32, p.nb)
	prev := uint32(0)
	for j := p.symndx; j < uint32(len(h)); j++ {
		bk := h[j] % p.nb
		if j > p.symndx && bk < prev {
			return fmt.Errorf(".gnu.hash: symbol %d (bucket %d) follows bucket %d: not in bucket order", j, bk, prev)
		}
		prev = bk
		if first[bk] == 0 {
			first[bk] = j
		}
		end := j+1 == uint32(len(h)) || h[j+1]%p.nb != bk
		c := o.Uint32(chain[4*(j-p.symndx):])
		if c != h[j]&^1|b2u(end) {
			return fmt.Errorf(".gnu.hash: chain of symbol %d is %#x, want %#x", j, c, h[j]&^1|b2u(end))
		}
		if !allOnes {
			w := (h[j] / bits) & (p.maskwords - 1)
			if !bit(w, h[j]%bits) || !bit(w, (h[j]>>p.shift2)%bits) {
				return fmt.Errorf(".gnu.hash: the Bloom filter lacks symbol %d", j)
			}
		}
	}
	for k := uint32(0); k < p.nb; k++ {
		if got := o.Uint32(buckets[4*k:]); got != first[k] {
			return fmt.Errorf(".gnu.hash: bucket %d is %d, want %d", k, got, first[k])
		}
	}
	return nil
}

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}
