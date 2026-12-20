package elfpatch

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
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
	// the layout writes into its own copy of the image (copy on write)
	if got := hle.Uint16(l.data[6:]); got != 2 {
		t.Fatalf("st_shndx = %d, want 2: the table was remapped %s", got, map[bool]string{true: "twice", false: "once"}[got == 1])
	}
}

// syncSeg scans every program header, once per section that names a segment: k
// headers named .dynamic over p program headers are k*p steps from a file of
// k+p entries (2.6 s at 60000 x 60000 before this was charged). The steps are
// counted, not timed: they stop at the budget, and the operation is refused.
func TestSyncSegScansAreChargedToTheBudget(t *testing.T) {
	l, err := loadLayout(hostileELF("control", 64<<10, 1), 0)
	if err != nil {
		t.Fatal(err)
	}
	const p = 5000
	l.ph = make([]phdr, p)
	var steps uint64
	phSteps = func(n int) { steps += uint64(n) }
	t.Cleanup(func() { phSteps = nil })
	calls := 0
	err = l.run(func() {
		for ; calls < 1<<20; calls++ {
			l.syncSeg(ptDynamic, shdr{})
		}
	})
	wantMsg(t, err, nil, "budget")
	if limit := l.bud.max + p; steps > limit {
		t.Fatalf("%d program-header steps over a budget of %d", steps, l.bud.max)
	}
	if calls == 1<<20 {
		t.Fatal("a million scans of 5000 headers were never refused")
	}
}

// ShrinkRpath probes a directory for the names not yet found, and a name found
// is not probed again, nor is a directory seen before: with every name found in
// the first directory, the probes number the names, however many directories
// follow (it was names x directories uncharged, 18 s at 40000 x 10^6).
func TestShrinkRpathProbesEachNameOnceWhenFoundEarly(t *testing.T) {
	const names, dirs = 300, 4000
	var needed []string
	for i := 0; i < names; i++ {
		needed = append(needed, fmt.Sprintf("libn%d.so", i))
	}
	needed = append(needed, needed[:50]...) // listed twice: found by the same file
	first := t.TempDir()
	lib := elfgen.BuildLayout(elfgen.LSpec{Interp: "/lib64/ld-linux-x86-64.so.2"})
	for _, n := range needed {
		if err := os.WriteFile(filepath.Join(first, n), lib, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rpath := first
	for i := 0; i < dirs; i++ {
		rpath += fmt.Sprintf(":/nonexistent/d%d", i%1000) // 1000 distinct, repeated
	}
	img := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: needed, Rpath: rpath,
	})
	probes := 0
	probed = func(string) { probes++ }
	t.Cleanup(func() { probed = nil })
	if _, err := ShrinkRpath(writeImage(t, img), nil, Options{}); err != nil {
		t.Fatal(err)
	}
	if probes != names {
		t.Fatalf("%d probes for %d distinct names found in the first directory", probes, names)
	}
}
