package elfpatch

import (
	"testing"
)

// Finding 3 of the review of #35: the budget has a floor, so that a small valid
// file naming a long string a few dozen times is not refused. Units, not time:
// 64 and 128 references to a 4000-byte string cost about 257k and 514k units,
// over eight times the 22 KB and 35 KB files, under the floor.
func TestBudgetFloorAdmitsSmallValidFiles(t *testing.T) {
	if got := newRefBudget(100).max; got != refBudgetFloor {
		t.Fatalf("a 100-byte file has %d units, want the floor %d", got, refBudgetFloor)
	}
	if got := newRefBudget(1 << 20).max; got != 8<<20 {
		t.Fatalf("a 1 MiB file has %d units, want %d", got, 8<<20)
	}
	for _, versions := range []int{64, 128} {
		l := budgetLayoutStr(false, 1, versions, versions, 1, 4001)
		prop := uint64(len(l.data)) * refBudgetFactor
		l.bud = nil // the budget of the verifier: proportional, with its floor
		if err := l.run(func() { collectStrings(l) }); err != nil {
			t.Fatalf("%d versions of a 4000-byte name in %d bytes: %v", versions, len(l.data), err)
		}
		p := budgetLayoutStr(false, 1, versions, versions, 1, 4001)
		if err := p.run(func() { collectStrings(p) }); err == nil {
			t.Fatalf("%d versions fit the proportional budget %d: the test no longer needs the floor", versions, prop)
		}
	}
}

// The floor is the most a hostile file can cost beyond its proportional share:
// the work it allows is refused at one floor's worth of units, whatever the file.
func TestBudgetFloorIsTheCeilingOfASmallFile(t *testing.T) {
	l := budgetLayoutStr(false, 40, 40, 1600, 1, 4001)
	l.bud = nil
	err := l.run(func() { collectStrings(l) })
	wantMsg(t, err, ErrVerify, "verification budget")
	if b := l.bud; b.max != refBudgetFloor || b.left > refCost+4001 {
		t.Fatalf("refused with %d of %d units left, want the floor %d spent", b.left, b.max, refBudgetFloor)
	}
}

// Finding 2 of the review of #35: overlapping symbol headers were compared
// before any budget was spent. 8192 SHT_SYMTAB headers over one table now spend
// the table's size per header, in both layouts, and are refused after a few.
func TestOverlappingSymbolHeadersAreCharged(t *testing.T) {
	img := hostileELF("symtab", 1<<20, 8192)
	a, err := loadLayout(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadLayout(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = b.run(func() { checkGrown(a, b, &File{}) })
	wantMsg(t, err, ErrVerify, "verification budget")
	// refused because the units ran out: what is left is less than one table
	if sa, sb := a.bud.max-a.bud.left, b.bud.max-b.bud.left; sa < a.bud.max/2 && sb < b.bud.max/2 {
		t.Fatalf("refused having spent only %d and %d of %d units", sa, sb, a.bud.max)
	}
	// the same table seen through two headers is within the budget
	img = hostileELF("symtab", 1<<20, 2)
	a, _ = loadLayout(img, 0)
	b, _ = loadLayout(img, 0)
	if err := b.run(func() { checkGrown(a, b, &File{}) }); err != nil {
		t.Fatalf("two headers over one table: %v", err)
	}
}

// Finding 1 of the review of #35: a long section name shared by many headers
// was scanned once per reference by the sort. The names are now ranked once:
// one distinct name has one rank however many references or headers use it,
// and distinct long names are charged at load.
func TestSectionNamesAreRankedOnce(t *testing.T) {
	l, err := loadLayout(hostileELF("dynsymname", 256<<10, 3), 0)
	if err != nil {
		t.Fatal(err)
	}
	// this counts ranks, not reads: the per-read charge of the metered layout
	// (which refuses this very file, see hostileCases) is left out
	l.metered = false
	var refs *strRefs
	if err := l.run(func() { refs = collectStrings(l) }); err != nil {
		t.Fatal(err)
	}
	// the three headers share one name; the file's own .dynsym has another
	if len(refs.names) > 2 {
		t.Fatalf("%d distinct names ranked, want at most 2", len(refs.names))
	}
	if len(refs.refs) < 3*4096 {
		t.Fatalf("only %d references collected", len(refs.refs))
	}
	_, err = loadLayout(hostileELF("distinctnames", 1<<20, 8192), 0)
	wantMsg(t, err, ErrVerify, "verification budget")
}

// A symbol table seen through two headers is remapped once. A second pass reads
// the new section index as an old one (here it would put the symbol back where
// it was), and the work of the editor grew with headers x table, which a 4 MiB
// file of 32000 headers turned into seconds before the verifier ran.
func TestRemapSymbolsOncePerTable(t *testing.T) {
	data := make([]byte, 24)
	hle.PutUint16(data[6:], 1) // st_shndx: the section that was at index 1
	l := &layout{
		class: 64, order: hle, data: data,
		sh: []shdr{
			{id: 0},
			{id: 2, typ: shtSymtab, off: 0, size: 24}, // was at index 2
			{id: 1, typ: shtSymtab, off: 0, size: 24}, // was at index 1, now 2
		},
		basis: []int{0, 1, 2},
	}
	l.remapSymbols()
	if got := hle.Uint16(data[6:]); got != 2 {
		t.Fatalf("st_shndx = %d, want 2: the table was remapped %s", got, map[bool]string{true: "twice", false: "once"}[got == 1])
	}
}
