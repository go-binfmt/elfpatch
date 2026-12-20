package elfpatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"slices"
	"strings"
)

// Change describes one edit, for --dry-run and for callers' logs.
type Change struct {
	Field string // "interpreter", "rpath", "runpath", "needed", "tag"
	Old   string
	New   string
}

func (c Change) String() string {
	return fmt.Sprintf("%s: %q -> %q", c.Field, c.Old, c.New)
}

// write is the only way an edit changes the image: it declares the range and
// writes it, so the verifier knows exactly what was meant to change.
func (f *File) write(off uint64, b []byte) {
	f.allowed = append(f.allowed, rng{off, off + uint64(len(b))})
	if inRange(off, uint64(len(b)), uint64(len(f.data))) {
		f.journal(off, len(b))
		copy(f.data[off:], b)
	}
	if afterWrite != nil {
		afterWrite()
	}
}

// afterWrite is a test seam: it runs after every write of the image, so a test
// can make an edit fail in the middle, after it has changed something.
var afterWrite func()

func hasNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

// SetInterpreter overwrites PT_INTERP in place, zero-padding the slot, when the
// value fits p_filesz. A longer value grows the file the way patchelf does
// (.interp moves to new space); a file that cannot be grown (no section
// headers) gets a *NoSpaceError (ErrNoSpace) and is left alone.
func (f *File) SetInterpreter(value string) (_ []Change, err error) {
	defer f.begin()(&err)
	p := f.interp
	if p == nil {
		return nil, ErrNoInterp
	}
	if value == "" || hasNUL(value) {
		return nil, fmt.Errorf("elfpatch: invalid interpreter %q", value)
	}
	old, _, err := f.Interpreter()
	if err != nil {
		return nil, err
	}
	if old == value {
		return nil, nil
	}
	if need := uint64(len(value)) + 1; need > p.filesz {
		if err := f.growInterpreter(value); err != nil {
			return nil, &NoSpaceError{Field: "interpreter", Have: p.filesz, Need: need, Cause: err}
		}
	} else {
		buf := make([]byte, p.filesz)
		copy(buf, value)
		f.write(p.off, buf)
	}
	f.touched |= tInterp
	if got, _, err := f.Interpreter(); err != nil || got != value {
		return nil, fmt.Errorf("%w: interpreter reads back %q", ErrVerify, got)
	}
	return []Change{{"interpreter", old, value}}, nil
}

// refsInto reports whether any dynstr reference other than the dynamic
// entries in skip points into [start, start+n) of .dynstr. Linkers merge
// string tails, so zero-padding a slot that another name points into would
// corrupt that name. Checked: dynamic string tags, .dynsym names (count from
// DT_HASH or DT_GNU_HASH), version needs and definitions.
func (f *File) refsInto(start, n uint64, skip map[int]bool) (bool, error) {
	if refPasses != nil {
		refPasses()
	}
	// patchelf.cc:1913-1917 counts every reference whose string ends at the same
	// NUL as this range: also a reference to a longer string that contains it
	// (a merged "/opt//x" holding "/x"), not only one starting inside it. Such a
	// string begins at `first`, after the last NUL before start, and the range
	// must hold no NUL; both are found once, so the cost stays linear however
	// many references there are.
	first, enclosed := f.enclosure(start, n)
	hit := func(r uint64) bool {
		if r >= start && r-start < n {
			return true
		}
		return enclosed && r < start && r >= first
	}
	for i, e := range f.dyn {
		switch e.tag {
		case dtNeeded, dtSoname, dtRpath, dtRunpath, 0x7ffffffd, 0x7fffffff:
			if !skip[i] && hit(e.val) {
				return true, nil
			}
		}
	}
	var found bool
	err := f.eachForeignName(func(r uint64) { found = found || hit(r) })
	return found, err
}

// enclosure returns where the references that hit [start, start+n) begin:
// start itself, or, when the range holds no NUL and so is the tail of a longer
// string, the start of that string (enclosed true).
func (f *File) enclosure(start, n uint64) (first uint64, enclosed bool) {
	end := start + n
	first = start
	if f.hasStr && start <= f.strLen && end < f.strLen {
		if refsScanned != nil {
			refsScanned(int(n))
		}
		if bytes.IndexByte(f.data[f.strOff+start:f.strOff+end], 0) < 0 {
			first = uint64(bytes.LastIndexByte(f.data[f.strOff:f.strOff+start], 0) + 1)
			enclosed = true
			if refsScanned != nil {
				refsScanned(int(start - first + 1))
			}
		}
	}
	return first, enclosed
}

// refIndex is every dynstr reference of the file, sorted, collected in one
// walk: what refsInto finds one range at a time. err is the foreign-name walk's
// error; the references it delivered before failing are kept, as refsInto keeps
// them.
//
// Memory is linear in the file whatever its chains look like: k Verneed records
// may share one chain of k Vernaux, so the walk can visit k*k references. The
// dynamic entries are kept with their multiplicity (sharedNeeded subtracts the
// k that are the renamed ones); the foreign references are only a set, held as
// a bitmap over .dynstr and listed once, sorted. A foreign reference at or
// beyond .dynstr's end is dropped: a range judged here ends before it, since
// strAt found its NUL inside .dynstr.
//
// read marks the file bytes the foreign walk read (.dynsym, Verneed, Vernaux,
// Verdef, Verdaux), one bit per byte. The index is built before any write, so
// it describes the file as it was; a write into a byte it read would make it
// stale. overlapsRead lets the caller refuse that, as the per-match walk did.
type refIndex struct {
	dyn     []uint64 // dynamic-entry references, sorted, with repeats
	foreign []uint64 // foreign references inside .dynstr, sorted, unique
	read    []uint64 // bitmap over the file's bytes
	err     error
}

func (f *File) buildRefIndex() refIndex {
	if refPasses != nil {
		refPasses()
	}
	var ix refIndex
	for _, e := range f.dyn {
		switch e.tag {
		case dtNeeded, dtSoname, dtRpath, dtRunpath, 0x7ffffffd, 0x7fffffff:
			ix.dyn = append(ix.dyn, e.val)
		}
	}
	slices.Sort(ix.dyn)
	seen := make([]uint64, f.strLen/64+1)
	ix.read = make([]uint64, uint64(len(f.data))/64+1)
	f.readSpan = func(off, n uint64) {
		for b := off; b < off+n && b < uint64(len(f.data)); b++ {
			ix.read[b/64] |= 1 << (b % 64)
		}
	}
	// The dynamic entries themselves: the values above were read from them.
	entSize := uint64(16)
	if f.Class == 32 {
		entSize = 8
	}
	for _, e := range f.dyn {
		f.readSpan(e.off, entSize)
	}
	ix.err = f.eachForeignName(func(r uint64) {
		if r < f.strLen {
			seen[r/64] |= 1 << (r % 64)
		}
	})
	f.readSpan = nil
	for w, word := range seen {
		for ; word != 0; word &= word - 1 {
			ix.foreign = append(ix.foreign, uint64(w)*64+uint64(bits.TrailingZeros64(word)))
		}
	}
	return ix
}

// overlapsRead reports whether file bytes [off, off+n) include one the foreign
// walk read.
func (ix refIndex) overlapsRead(off, n uint64) bool {
	for b := off; b < off+n; b++ {
		if b/64 < uint64(len(ix.read)) && ix.read[b/64]>>(b%64)&1 != 0 {
			return true
		}
	}
	return false
}

// sharedNeeded reports what refsInto(start, n, skip) reports when skip is the k
// DT_NEEDED entries whose value is start: whether a reference other than those
// k hits the range. They all lie at start, inside the hit interval when n > 0.
func (f *File) sharedNeeded(ix refIndex, start, n uint64, k int) bool {
	lo, _ := f.enclosure(start, n)
	hi := start + n
	a, _ := slices.BinarySearch(ix.dyn, lo)
	b, _ := slices.BinarySearch(ix.dyn, hi)
	got := b - a
	if n == 0 {
		// An empty range holds no reference of its own; only an enclosing
		// string's tail can be hit, and the entries at start are not in it.
		k = 0
	}
	if got-k > 0 {
		return true
	}
	c, _ := slices.BinarySearch(ix.foreign, lo)
	return c < len(ix.foreign) && ix.foreign[c] < hi
}

// refsScanned is a test seam: refsInto reports the bytes of .dynstr it scans,
// so a test can bound the work without a clock.
var refsScanned func(n int)

// refPasses is a test seam called once per full walk of the file's references.
var refPasses func()

func (f *File) u32(off uint64) (uint32, bool) {
	if !inRange(off, 4, uint64(len(f.data))) {
		return 0, false
	}
	return f.Order.Uint32(f.data[off:]), true
}

func (f *File) dynVal(tag int64) (uint64, bool) {
	if i, ok := f.firstDyn(tag); ok {
		return f.dyn[i].val, true
	}
	return 0, false
}

// eachForeignName calls fn with every dynstr offset referenced by .dynsym,
// version needs and version definitions.
func (f *File) eachForeignName(fn func(uint64)) error {
	if sym, ok := f.dynVal(dtSymtab); ok {
		so, ok := f.vaddrToOff(sym)
		if !ok {
			return corrupt("DT_SYMTAB %#x outside any PT_LOAD", sym)
		}
		ent := uint64(24)
		if f.Class == 32 {
			ent = 16
		}
		count, err := f.symCount(sym)
		if err != nil {
			return err
		}
		if !inRange(so, count*ent, uint64(len(f.data))) {
			return corrupt(".dynsym of %d entries outside file", count)
		}
		if f.readSpan != nil {
			f.readSpan(so, count*ent)
		}
		for i := uint64(0); i < count; i++ {
			fn(uint64(f.Order.Uint32(f.data[so+i*ent:])))
		}
	}
	if v, ok := f.dynVal(dtVerneed); ok {
		num, _ := f.dynVal(dtVerneedN)
		if err := f.walkVer(v, num, fn); err != nil {
			return err
		}
	}
	if v, ok := f.dynVal(dtVerdef); ok {
		num, _ := f.dynVal(dtVerdefN)
		if err := f.walkDef(v, num, fn); err != nil {
			return err
		}
	}
	return nil
}

// auxBudget bounds the auxiliary entries (Vernaux, Verdaux) one walk of a
// version table may visit. Each record lists vn_cnt (vd_cnt) entries from
// vn_aux (vd_aux), and nothing in the format stops several records from
// pointing at one long chain: k records over a chain of k entries cost k*k
// visits from a file of O(k) bytes. A table whose chains are disjoint holds an
// entry per 16 (Vernaux) or 8 (Verdaux) bytes, so it needs at most one visit
// per 8 bytes of the file; the budget is one per byte, 8 times that, so a
// legitimate file, even one that shares a few chains, never reaches it, and a
// hostile one is refused after at most len(file) visits. Visiting each entry
// once would not do: vn_cnt may differ between records sharing a chain.
type auxBudget struct {
	what      string
	left, max uint64
}

func newAuxBudget(what string, size int) *auxBudget {
	return &auxBudget{what: what, left: uint64(size), max: uint64(size)}
}

// visit counts one entry and refuses the one past the budget.
func (b *auxBudget) visit() error {
	if b.left == 0 {
		return corrupt("more than %d %s entries visited in a file of that many bytes: chains overlap", b.max, b.what)
	}
	b.left--
	return nil
}

// walkVer walks DT_VERNEED: Elf_Verneed {vn_version u16, vn_cnt u16,
// vn_file u32, vn_aux u32, vn_next u32} then Elf_Vernaux {vna_hash u32,
// vna_flags u16, vna_other u16, vna_name u32, vna_next u32}.
func (f *File) walkVer(vaddr, num uint64, fn func(uint64)) error {
	const fileAt, auxAt, nextAt, nameAt, vnaNext = 4, 8, 12, 8, 12
	off, ok := f.vaddrToOff(vaddr)
	if !ok {
		return corrupt("DT_VERNEED %#x outside any PT_LOAD", vaddr)
	}
	budget := newAuxBudget("Vernaux", len(f.data))
	steps := uint64(0)
	for i := uint64(0); i < num; i++ {
		if steps++; steps > uint64(len(f.data)) {
			return corrupt("version-needed chain loops")
		}
		if !inRange(off, 16, uint64(len(f.data))) {
			return corrupt("Verneed outside file")
		}
		if f.readSpan != nil {
			f.readSpan(off, 16)
		}
		cnt := uint64(f.Order.Uint16(f.data[off+2:]))
		file, _ := f.u32(off + fileAt)
		fn(uint64(file))
		aux, _ := f.u32(off + auxAt)
		next, _ := f.u32(off + nextAt)
		ao := off + uint64(aux)
		for j := uint64(0); j < cnt; j++ {
			if !inRange(ao, 16, uint64(len(f.data))) {
				return corrupt("Vernaux outside file")
			}
			if err := budget.visit(); err != nil {
				return err
			}
			if f.readSpan != nil {
				f.readSpan(ao, 16)
			}
			name, _ := f.u32(ao + nameAt)
			fn(uint64(name))
			an, _ := f.u32(ao + vnaNext)
			if an == 0 {
				break
			}
			ao += uint64(an)
		}
		if next == 0 {
			break
		}
		off += uint64(next)
	}
	return nil
}

// walkDef walks DT_VERDEF: Elf_Verdef {vd_version u16, vd_flags u16,
// vd_ndx u16, vd_cnt u16, vd_hash u32, vd_aux u32, vd_next u32} then
// Elf_Verdaux {vda_name u32, vda_next u32}.
func (f *File) walkDef(vaddr, num uint64, fn func(uint64)) error {
	off, ok := f.vaddrToOff(vaddr)
	if !ok {
		return corrupt("DT_VERDEF %#x outside any PT_LOAD", vaddr)
	}
	budget := newAuxBudget("Verdaux", len(f.data))
	for i := uint64(0); i < num; i++ {
		if !inRange(off, 20, uint64(len(f.data))) {
			return corrupt("Verdef outside file")
		}
		if f.readSpan != nil {
			f.readSpan(off, 20)
		}
		cnt := uint64(f.Order.Uint16(f.data[off+6:]))
		aux, _ := f.u32(off + 12)
		next, _ := f.u32(off + 16)
		ao := off + uint64(aux)
		for j := uint64(0); j < cnt; j++ {
			if !inRange(ao, 8, uint64(len(f.data))) {
				return corrupt("Verdaux outside file")
			}
			if err := budget.visit(); err != nil {
				return err
			}
			if f.readSpan != nil {
				f.readSpan(ao, 8)
			}
			name, _ := f.u32(ao)
			fn(uint64(name))
			an, _ := f.u32(ao + 4)
			if an == 0 {
				break
			}
			ao += uint64(an)
		}
		if next == 0 {
			break
		}
		off += uint64(next)
	}
	return nil
}

// markRead tells buildRefIndex that the bytes [off, off+n) were read, when it
// is listening.
func (f *File) markRead(off, n uint64) {
	if f.readSpan != nil {
		f.readSpan(off, n)
	}
}

// symCount sizes .dynsym: DT_HASH's nchain, else DT_GNU_HASH's highest chain,
// else the gap up to .dynstr when that follows the table.
func (f *File) symCount(symVaddr uint64) (uint64, error) {
	if h, ok := f.dynVal(dtHash); ok {
		off, ok := f.vaddrToOff(h)
		if !ok {
			return 0, corrupt("DT_HASH outside any PT_LOAD")
		}
		n, ok := f.u32(off + 4)
		if !ok {
			return 0, corrupt("DT_HASH outside file")
		}
		f.markRead(off+4, 4)
		return uint64(n), nil
	}
	if h, ok := f.dynVal(dtGnuHash); ok {
		off, ok := f.vaddrToOff(h)
		if !ok {
			return 0, corrupt("DT_GNU_HASH outside any PT_LOAD")
		}
		nb, ok1 := f.u32(off)
		symoff, ok2 := f.u32(off + 4)
		bloom, ok3 := f.u32(off + 8)
		if !ok1 || !ok2 || !ok3 {
			return 0, corrupt("DT_GNU_HASH outside file")
		}
		w := uint64(f.Class / 8)
		buckets := off + 16 + uint64(bloom)*w
		chains := buckets + uint64(nb)*4
		f.markRead(off, 12)
		var maxSym uint32
		for i := uint64(0); i < uint64(nb); i++ {
			b, ok := f.u32(buckets + i*4)
			if !ok {
				return 0, corrupt("DT_GNU_HASH buckets outside file")
			}
			f.markRead(buckets+i*4, 4)
			maxSym = max(maxSym, b)
		}
		if maxSym < symoff {
			return uint64(symoff), nil
		}
		idx := uint64(maxSym)
		for {
			c, ok := f.u32(chains + (idx-uint64(symoff))*4)
			if !ok {
				return 0, corrupt("DT_GNU_HASH chain outside file")
			}
			f.markRead(chains+(idx-uint64(symoff))*4, 4)
			idx++
			if c&1 == 1 {
				return idx, nil
			}
		}
	}
	if st, ok := f.dynVal(dtStrtab); ok && st > symVaddr {
		ent := uint64(24)
		if f.Class == 32 {
			ent = 16
		}
		return (st - symVaddr) / ent, nil
	}
	return 0, fmt.Errorf("%w: cannot size .dynsym to prove no name shares the string", ErrAmbiguous)
}

// writeSlot overwrites the dynstr string at rel offset o (currently oldLen
// bytes) with value, zero-padding to the old length. skip names the dynamic
// entries that legitimately point at it. value must fit: callers that may be
// handed a longer one grow instead.
func (f *File) writeSlot(field string, o uint64, oldLen int, value string, skip map[int]bool) error {
	shared, err := f.refsInto(o, uint64(oldLen), skip)
	if err != nil {
		return err
	}
	if shared {
		return fmt.Errorf("%w: another name points into the %s string", ErrAmbiguous, field)
	}
	buf := make([]byte, oldLen)
	copy(buf, value)
	f.write(f.strOff+o, buf)
	return nil
}

func (f *File) setTag(i int, tag int64) {
	e := f.dyn[i]
	var b [8]byte
	if f.Class == 32 {
		f.Order.PutUint32(b[:], uint32(tag))
		f.write(e.off, b[:4])
	} else {
		f.Order.PutUint64(b[:], uint64(tag))
		f.write(e.off, b[:8])
	}
	f.dyn[i].tag = tag
}

// removeDyns deletes the dynamic entries at the indices drop (ascending, no
// repeat) in one pass: the entries that stay move down over the removed ones,
// in order, and the freed tail slots are zero-filled (DT_NULL), as patchelf
// does one entry at a time. The result is the one that removing the entries one
// by one gives, for the cost of one compaction and one reload of the table,
// linear in the entries however many are removed; a loop that removed one entry
// per call would move every later entry once per match.
func (f *File) removeDyns(drop []int) error {
	if len(drop) == 0 {
		return nil
	}
	n := len(f.dyn)
	start := f.dyn[drop[0]].off
	end := f.dynProg.off + uint64(n)*f.entSize
	// The one compaction moves every entry from the first removed one on, and
	// the reload that follows reads the table again: both are charged.
	if err := f.charge(2 * (end - start)); err != nil {
		return err
	}
	out := make([]byte, end-start) // the entries that stay, down; the tail slots zero
	w := uint64(0)
	d := 0 // the next index of drop
	for j := drop[0]; j < n; j++ {
		if d < len(drop) && drop[d] == j {
			d++
			continue
		}
		src := f.data[f.dyn[j].off : f.dyn[j].off+f.entSize]
		dst := out[w : w+f.entSize]
		copy(dst, src)
		// DT_MIPS_RLD_MAP_REL is relative to the address of its own slot, so a
		// slot that moves down by d entries needs its value raised by d entries,
		// as patchelf's compactDynamic does; the .rld_map it names stays where it is.
		if f.dyn[j].tag == dtMipsRldMapRel {
			v := dst[f.entSize/2:]
			if f.Class == 32 {
				f.Order.PutUint32(v, f.Order.Uint32(v)+uint32(f.entSize)*uint32(d))
			} else {
				f.Order.PutUint64(v, f.Order.Uint64(v)+f.entSize*uint64(d))
			}
		}
		w += f.entSize
	}
	f.write(start, out)
	return f.loadDynamic()
}

// dynDecoded is a test seam: loadDynamic reports the entries it decodes, so a
// test can count the work of an edit without a clock.
var dynDecoded func(n int)

// SetRpath sets the search path like patchelf's modifyRPath (patchelf.cc:1809-1970).
// It writes DT_RUNPATH (converting a DT_RPATH tag), or DT_RPATH when force is
// true (converting a DT_RUNPATH tag, 1888-1898). A file carrying both tags has
// its search path read from DT_RUNPATH (1839-1851); the string is overwritten
// in place when it fits and nothing else, DT_RPATH included, points at it, and
// otherwise a new string is appended to .dynstr and BOTH entries are pointed at
// it (1945-1949). Under force, the DT_RUNPATH entry becomes a DT_RPATH and is
// the only one updated: the former DT_RPATH entry keeps its old value, as in
// patchelf. An empty value leaves an empty entry, as patchelf --set-rpath ""
// does (use RemoveRpath to delete it). With no entry to edit one is added
// (growth), or ErrNoRpath.
func (f *File) SetRpath(value string, force bool) (_ []Change, err error) {
	defer f.begin()(&err)
	if f.dynProg == nil {
		return nil, ErrNoDynamic
	}
	if hasNUL(value) {
		return nil, fmt.Errorf("elfpatch: invalid rpath %q", value)
	}
	rp, run, idx := f.rpathEntries()
	want := int64(dtRunpath)
	if force {
		want = dtRpath
	}
	if idx < 0 {
		if value == "" {
			return nil, nil // patchelf: nothing to set, nothing to empty
		}
		if err := f.addStringTag(want, value); err != nil {
			return nil, fmt.Errorf("%w: adding one needs growth: %v", ErrNoRpath, err)
		}
		f.touched |= tRpath | tRunpath
		if afterRpathAdd != nil {
			afterRpathAdd(f)
		}
		got, _, err := f.SearchPath()
		if err != nil {
			return nil, err // a refusal (the budget) is reported as it is, not as a mismatch
		}
		if got != value {
			return nil, fmt.Errorf("%w: search path reads back %q", ErrVerify, got)
		}
		return []Change{{strings.ToLower(strings.TrimPrefix(tagName(want), "DT_")), "", value}}, nil
	}
	field := "runpath"
	if f.dyn[idx].tag == dtRpath {
		field = "rpath"
	}
	old, err := f.strAt(f.dyn[idx].val)
	if err != nil {
		return nil, err
	}
	// patchelf.cc:1888-1898: the entry whose tag changes is the only one it then
	// updates; with no conversion, DT_RUNPATH and DT_RPATH are both updated.
	conv := -1
	switch {
	case !force && rp >= 0 && run < 0:
		conv = rp
	case force && run >= 0:
		conv = run
	}
	var extra []int // entries pointed at a new string besides idx
	if conv < 0 {
		for _, j := range []int{run, rp} {
			if j >= 0 && j != idx {
				extra = append(extra, j)
			}
		}
	}
	if old == value && conv < 0 {
		return nil, nil
	}
	skip := map[int]bool{idx: true}
	shared, serr := f.refsInto(f.dyn[idx].val, uint64(len(old)), skip)
	fits := len(value) <= len(old)
	// A fit that cannot be judged shared (serr) goes the in-place way, whose
	// own check then refuses it, as in phase 1.
	if fits && !shared {
		if err := f.writeSlot(field, f.dyn[idx].val, len(old), value, skip); err != nil {
			return nil, err
		}
	} else if old != value {
		// Too long, or the string is shared (a DT_RPATH and a DT_RUNPATH on one
		// string are two references): like patchelf, append the new value to
		// .dynstr and point the entries at it (the old string is wiped only when
		// nothing else refers to it).
		if err := f.setStringTag(idx, value, !shared && serr == nil, len(old), extra...); err != nil {
			return nil, growErr(field, uint64(len(old))+1, uint64(len(value))+1, shared, err)
		}
	}
	var cs []Change
	if conv >= 0 {
		from := f.dyn[conv].tag
		f.setTag(conv, want)
		cs = append(cs, Change{"tag", tagName(from), tagName(want)})
	}
	f.touched |= tRpath | tRunpath
	if afterRpathWrite != nil {
		afterRpathWrite(f, idx)
	}
	s, err := f.strAt(f.dyn[idx].val)
	if err != nil {
		return nil, err
	}
	if s != value {
		return nil, fmt.Errorf("%w: search path reads back %q", ErrVerify, s)
	}
	// The edited entry carries the wanted tag whatever the other entries are.
	if f.dyn[idx].tag != want {
		return nil, fmt.Errorf("%w: the edited entry is %s, not %s", ErrVerify, tagName(f.dyn[idx].tag), tagName(want))
	}
	field = strings.ToLower(strings.TrimPrefix(tagName(f.dyn[idx].tag), "DT_"))
	// Under force with both tags there are two DT_RPATH afterwards, which is
	// patchelf's own result, so the first one is not necessarily the edited one.
	if !(force && conv >= 0 && rp >= 0) {
		got, _, err := f.SearchPath()
		if err != nil {
			return nil, err
		}
		if got != value {
			return nil, fmt.Errorf("%w: search path reads back %q", ErrVerify, got)
		}
	}
	if old != value {
		cs = append(cs, Change{field, old, value})
	}
	return cs, nil
}

// afterRpathWrite is a test seam: it runs on the edited image just before the
// read-back checks of SetRpath, so a test can damage the result and see them
// refuse it.
var afterRpathWrite func(f *File, idx int)

// afterRpathAdd is a test seam: it runs on the image of a SetRpath that added
// the entry, just before the search path is read back.
var afterRpathAdd func(f *File)

// RemoveRpath deletes the DT_RPATH/DT_RUNPATH entry (patchelf --remove-rpath)
// by shifting the later dynamic entries down. No entry is not an error.
func (f *File) RemoveRpath() (_ []Change, err error) {
	defer f.begin()(&err)
	// One pass finds every entry, one compaction removes them: the table is not
	// searched again from the top for each match.
	var cs []Change
	var drop []int
	for i, e := range f.dyn {
		if e.tag != dtRunpath && e.tag != dtRpath {
			continue
		}
		old, err := f.strAt(e.val)
		if err != nil {
			return nil, err
		}
		field := "runpath"
		if e.tag == dtRpath {
			field = "rpath"
		}
		drop = append(drop, i)
		cs = append(cs, Change{field, old, ""})
	}
	if err := f.removeDyns(drop); err != nil {
		return nil, err
	}
	if len(drop) > 0 {
		f.touched |= tRpath | tRunpath
	}
	return cs, nil
}

func tagName(t int64) string {
	switch t {
	case dtRpath:
		return "DT_RPATH"
	case dtRunpath:
		return "DT_RUNPATH"
	}
	return fmt.Sprint(t)
}

// RemoveNeeded deletes every DT_NEEDED entry named name. No match is not an
// error (patchelf agrees): the result is empty.
func (f *File) RemoveNeeded(name string) (_ []Change, err error) {
	defer f.begin()(&err)
	// One pass over the table finds the matches, one compaction removes them.
	var cs []Change
	var drop []int
	for i, e := range f.dyn {
		if e.tag != dtNeeded {
			continue
		}
		s, err := f.strAt(e.val)
		if err != nil {
			return nil, err
		}
		if s == name {
			drop = append(drop, i)
			cs = append(cs, Change{"needed", name, ""})
		}
	}
	if err := f.removeDyns(drop); err != nil {
		return nil, err
	}
	if len(drop) > 0 {
		f.touched |= tNeeded
	}
	return cs, nil
}

// ReplaceNeeded renames every DT_NEEDED entry old to new. A name that fits the
// old string, with nothing else pointing at it, is written in place; otherwise
// it is appended to .dynstr as patchelf does (a replacement that is a suffix of
// the old name just points into it), and the version-needed file names that
// carry the old name follow.
func (f *File) ReplaceNeeded(old, new string) (_ []Change, err error) {
	defer f.begin()(&err)
	if new == "" || hasNUL(new) {
		return nil, fmt.Errorf("elfpatch: invalid library name %q", new)
	}
	if old == new {
		return nil, nil
	}
	done := map[uint64]bool{}
	var cs []Change
	var growIdx []int
	// The references and the DT_NEEDED entries by offset are collected once, and
	// each distinct offset is written once (done), so the writes and the journal
	// are one record per distinct string, whatever order the file stores them in.
	var neededAt map[uint64][]int
	var ix refIndex
	for _, e := range f.dyn {
		if e.tag != dtNeeded || done[e.val] {
			continue
		}
		s, err := f.strAt(e.val)
		if err != nil {
			return nil, err
		}
		if s != old {
			continue
		}
		if neededAt == nil {
			neededAt = map[uint64][]int{}
			for j, e2 := range f.dyn {
				if e2.tag == dtNeeded {
					neededAt[e2.val] = append(neededAt[e2.val], j)
				}
			}
			ix = f.buildRefIndex()
		}
		idx := neededAt[e.val]
		done[e.val] = true
		shared := f.sharedNeeded(ix, e.val, uint64(len(s)), len(idx))
		if len(new) <= len(s) && !shared {
			if ix.err != nil { // an unjudgeable fit is refused, as writeSlot refuses it
				return nil, ix.err
			}
			if ix.overlapsRead(f.strOff+e.val, uint64(len(s))) {
				return nil, fmt.Errorf("%w: a symbol, version or hash table, or the dynamic section, overlaps the needed string", ErrAmbiguous)
			}
			buf := make([]byte, len(s))
			copy(buf, new)
			f.write(f.strOff+e.val, buf)
			f.touched |= tNeeded
			cs = append(cs, Change{"needed", old, new})
			continue
		}
		growIdx = append(growIdx, idx...)
	}
	if len(growIdx) > 0 {
		slices.Sort(growIdx)
		if err := f.growReplace(old, new, growIdx); err != nil {
			return nil, growErr("needed", uint64(len(old))+1, uint64(len(new))+1, len(new) <= len(old), err)
		}
		f.touched |= tNeeded
		for range growIdx {
			cs = append(cs, Change{"needed", old, new})
		}
	}
	if len(cs) > 0 {
		if f.renamed == nil {
			f.renamed = map[string]string{}
		}
		f.renamed[old] = new
	}
	return cs, nil
}

// ShrinkRpath removes search-path directories that provide none of the
// DT_NEEDED libraries, by patchelf 0.19.3's rules (shrinkRPath,
// src/patchelf.cc 1722-1770). Entries that are not absolute ($ORIGIN/..., a
// relative path) are kept verbatim without being looked into. An absolute entry
// is dropped when allowedPrefixes is non-empty and it starts with none of them,
// and otherwise kept only when it holds, under the name of a library not yet
// found, an ELF of this file's machine; that library is then found. An empty
// entry counts as absolute ("/"+lib), so it is dropped when it provides nothing:
// kept, it would make the loader search the current directory. Nothing is
// deduplicated beyond "its libraries were already found".
func (f *File) ShrinkRpath(allowedPrefixes []string) ([]Change, error) {
	return f.ShrinkRpathForce(allowedPrefixes, false)
}

// ShrinkRpathForce is ShrinkRpath under --force-rpath: the result is written as
// SetRpath(value, force) writes it (patchelf.cc:1888-1898 applies after rpShrink).
func (f *File) ShrinkRpathForce(allowedPrefixes []string, force bool) ([]Change, error) {
	// With no search path cur is "" and SetRpath("") has nothing to do. The read
	// only refusal comes before the transaction: nothing was written yet, and
	// the transaction's own allocations are not spent on it. Each query below
	// spends a budget of its own.
	cur, _, err := f.SearchPath()
	if err != nil {
		return nil, err
	}
	needed, err := f.Needed()
	if err != nil {
		return nil, err
	}
	return f.atomic(func() ([]Change, error) {
		return f.shrinkRpath(cur, needed, allowedPrefixes, force)
	})
}

func (f *File) shrinkRpath(cur string, needed, allowedPrefixes []string, force bool) ([]Change, error) {
	// The names still to be found, each once: a name listed twice is found by the
	// same file, so it needs one probe, not two. When none is left no directory
	// is probed, and a directory seen before provides nothing it did not provide
	// the first time (the names it held are already found), so it is skipped.
	var missing []string
	{
		seenName := make(map[string]bool, len(needed))
		for _, lib := range needed {
			if !seenName[lib] {
				seenName[lib] = true
				missing = append(missing, lib)
			}
		}
	}
	seenDir := map[string]bool{}
	pb := newProbeBudget(len(f.data))
	var keep strings.Builder
	appendDir := func(d string) {
		if keep.Len() > 0 {
			keep.WriteByte(':')
		}
		keep.WriteString(d)
	}
	for _, d := range SplitColon(cur) {
		if d != "" && d[0] != '/' {
			appendDir(d)
			continue
		}
		if len(allowedPrefixes) > 0 && !slices.ContainsFunc(allowedPrefixes, func(p string) bool { return strings.HasPrefix(d, p) }) {
			continue
		}
		provided := false
		if !seenDir[d] {
			seenDir[d] = true
			// Each probe opens a file, and directories times missing names cannot be
			// made smaller than that: it is charged before it is made. The names
			// found are dropped from the list, so the loop shrinks as they are found.
			still := missing[:0]
			for _, lib := range missing {
				// The path is built and handed to the system: its length is part of the cost.
				if err := pb.charge(probeCost + uint64(len(d)) + uint64(len(lib))); err != nil {
					return nil, err
				}
				if probed != nil {
					probed(d + "/" + lib)
				}
				if f.providesLib(d + "/" + lib) {
					provided = true
					continue
				}
				still = append(still, lib)
			}
			missing = still
		}
		if provided {
			appendDir(d)
		}
	}
	return f.SetRpath(keep.String(), force)
}

// SplitColon splits a colon-delimited list as patchelf does: empty entries in
// the middle or at the start are kept, one empty entry after a final colon is
// not, and the empty string is an empty list.
func SplitColon(s string) []string {
	parts := strings.Split(s, ":") // "" gives [""], whose one empty entry is dropped below
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// probeCost is what one providesLib probe is charged: it opens and reads a file
// header, which costs more than the bytes it looks at.
const probeCost = 64

// probeBudgetFloor and probeBudgetFactor size the budget of the probes of one
// ShrinkRpath, in units of probeCost plus the bytes of the path. The probes
// are system calls, so their number is not bounded by the size of the file:
// directories times names, and a real Spack-like binary of 22 KB holds 120
// directories and 60 names (7200 probes, about 1.4 million units), which the
// editor budget of the file (1 MiB) refused though v0.9 accepts it in 10 ms.
// Measured on fractal (a failing open of a 127-byte path, 1.35 us, about 190
// units): the floor of 2^26 units is about 350000 such probes, about 0.5 s
// at most; a file larger than 1 MiB gets 64 units per byte. An operation past it
// is not malformed, it is too much: ErrTooMuchWork, not ErrCorrupt.
const (
	probeBudgetFloor  = 1 << 26
	probeBudgetFactor = 64
)

// newProbeBudget makes the budget of the probes of one ShrinkRpath; a test
// replaces it to hand the operation a smaller one.
var newProbeBudget = func(size int) *probeBudget {
	n := max(uint64(size)*probeBudgetFactor, probeBudgetFloor)
	return &probeBudget{left: n, max: n}
}

type probeBudget struct{ left, max uint64 }

func (b *probeBudget) charge(n uint64) error {
	if n > b.left {
		return fmt.Errorf("%w: more than %d units of probes (each directory against each name still missing)", ErrTooMuchWork, b.max)
	}
	b.left -= n
	return nil
}

// probed is a test seam: ShrinkRpath reports each path it is about to probe, so
// a test can count the probes without a clock.
var probed func(path string)

// providesLib reports whether path is an ELF of this file's machine, which is
// all patchelf compares (each side in its own byte order).
func (f *File) providesLib(path string) bool {
	fh, err := os.Open(path)
	if err != nil {
		return false
	}
	defer fh.Close()
	var h [20]byte
	if _, err := fh.ReadAt(h[:], 0); err != nil || string(h[:4]) != "\x7fELF" {
		return false
	}
	var o binary.ByteOrder = binary.LittleEndian
	if h[5] == 2 {
		o = binary.BigEndian
	}
	return o.Uint16(h[18:]) == f.Machine
}
