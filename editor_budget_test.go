package elfpatch

import (
	"bytes"
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// The editor is held to a budget of its own per CALL (each public edit starts one,
// each query has one, nothing is kept between calls), sized like the verifier's:
// a loop whose count comes from the file and whose body reads file-controlled
// data is charged. The probes of ShrinkRpath have their own budget (see probeBudgetFloor).
// The documents below hit one loop each, with entries that are not identical.

// fillDynamic overwrites the spare entries of .dynamic (all but the last, which
// stays a DT_NULL) with tag and, as value, the value of the first entry that
// has valueOf as its tag.
func fillDynamic(t *testing.T, img []byte, tag, valueOf uint64) []byte {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	s := ef.Section(".dynamic")
	if s == nil {
		t.Fatal("no .dynamic")
	}
	out := bytes.Clone(img)
	n := int(s.Size / 16)
	val, first := uint64(0), -1
	for i := 0; i < n; i++ {
		e := out[int(s.Offset)+16*i:]
		tg := hle.Uint64(e)
		if tg == 0 && first < 0 {
			first = i
		}
		if tg == valueOf && tg != 0 && val == 0 {
			val = hle.Uint64(e[8:])
		}
	}
	if first < 0 || first >= n-1 {
		t.Fatalf("no spare dynamic entry (first %d of %d)", first, n)
	}
	for i := first; i < n-1; i++ {
		e := out[int(s.Offset)+16*i:]
		hle.PutUint64(e, tag)
		hle.PutUint64(e[8:], val)
	}
	return out
}

func writeImage(t *testing.T, img []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.so")
	if err := os.WriteFile(p, img, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A .dynamic that repeats DT_GNU_HASH 20000 times, over 32000 section headers
// of a type nobody reads, which the verifier accepts: fixDynamic looks the tag
// up once, not once per entry (20000 x 32000 visits otherwise), so the edit
// finishes in a few headers' time.
func TestFixDynamicRepeatedTagIsOneScan(t *testing.T) {
	img := hostileELFWith(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
		Rpath: "/x", Notes: true, FreeDyn: 20000,
	}, "tiny", 4<<20, 32000)
	img = fillDynamic(t, img, 0x6ffffef5, 0)
	p := writeImage(t, img)
	start := time.Now()
	_, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{})
	d := time.Since(start)
	t.Logf("SetRpath over 20000 repeated tags and 32000 headers: %v, err %v", d, err)
	if err != nil {
		t.Fatalf("the repeated tag was refused: %v", err)
	}
	if d > 5*time.Second {
		t.Fatalf("took %v: the lookup is made per entry", d)
	}
}

// 8000 DT_NEEDED entries naming one 100 KB string: each reads it, so the reads
// are charged and the work is refused at the budget, not made in full.
func TestDynstrReadsOfOneLongStringAreBudgeted(t *testing.T) {
	long := strings.Repeat("n", 100_000)
	img := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{long},
		Rpath: "/x", FreeDyn: 8000,
	})
	img = fillDynamic(t, img, 1, 1)
	p := writeImage(t, img)
	f, err := Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	start := time.Now()
	_, err = f.Needed()
	t.Logf("Needed over 8000 entries naming 100 KB: %v, err %v", time.Since(start), err)
	wantMsg(t, err, ErrCorrupt, "budget")
}

// dynamicWithMatches builds a .dynamic of m unrelated entries (DT_DEBUG) followed
// by k entries naming libc.so.6 (DT_NEEDED): the reviewer's M x K shape.
func dynamicWithMatches(t *testing.T, m, k int) []byte {
	t.Helper()
	img := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
		Rpath: "/x", FreeDyn: m + k,
	})
	img = fillDynamic(t, img, 1, 1)
	ef, err := elf.NewFile(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	s := ef.Section(".dynamic")
	n := int(s.Size / 16)
	// Retag the spare entries: the first m unrelated, the rest left as NEEDED.
	spare := 0
	for i := n - 2; i >= 0; i-- {
		if hle.Uint64(img[int(s.Offset)+16*i:]) != 1 {
			break
		}
		spare++
	}
	for j := 0; j < m && j < spare; j++ {
		e := img[int(s.Offset)+16*(n-1-spare+j):]
		hle.PutUint64(e, 21)
	}
	return img
}

// RemoveNeeded and RemoveRpath are single passes: the entries decoded across the
// whole operation stay linear in the table, whatever the order of the entries.
// (The one-at-a-time version rescanned the unrelated prefix per removal, 78 s at
// 1M entries.)
func TestRemoveNeededDecodesTheTableLinearly(t *testing.T) {
	const m, k = 20000, 3000
	img := dynamicWithMatches(t, m, k)
	var decoded int
	dynDecoded = func(n int) { decoded += n }
	t.Cleanup(func() { dynDecoded = nil })
	p := writeImage(t, img)
	if _, err := RemoveNeeded(p, "libc.so.6", Options{}); err != nil {
		t.Fatalf("RemoveNeeded: %v", err)
	}
	if decoded < m+k {
		t.Fatalf("decoded only %d entries of a table of %d: the table was not built as meant", decoded, m+k)
	}
	if limit := 6 * (m + k); decoded > limit {
		t.Fatalf("decoded %d dynamic entries for a table of %d, limit %d", decoded, m+k, limit)
	}
}

// Each charge of the File budget refuses when the units are gone, and does not
// when they are there: the strings read (terminated or not), the removal of an
// entry, and the probes of ShrinkRpath.
func TestFileChargesRefuseWhenTheBudgetIsSpent(t *testing.T) {
	open := func(t *testing.T) *File {
		t.Helper()
		img := elfgen.BuildLayout(elfgen.LSpec{
			Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"}, Rpath: "/x",
		})
		f, err := Open(writeImage(t, img))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	spent := func() *refBudget { return &refBudget{left: 3, max: 3} }

	t.Run("terminated string", func(t *testing.T) {
		f := open(t)
		f.bud = spent()
		_, err := f.Needed()
		wantMsg(t, err, ErrCorrupt, "budget")
	})
	t.Run("unterminated string", func(t *testing.T) {
		img := elfgen.BuildLayout(elfgen.LSpec{
			Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"}, Rpath: "/x",
		})
		ef, err := elf.NewFile(bytes.NewReader(img))
		if err != nil {
			t.Fatal(err)
		}
		ds := ef.Section(".dynstr")
		copy(img[ds.Offset:ds.Offset+ds.Size], bytes.Repeat([]byte{'a'}, int(ds.Size)))
		f, err := Open(writeImage(t, img))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.bud = spent()
		_, err = f.strAt(0)
		wantMsg(t, err, ErrCorrupt, "budget")
		f.bud = nil
		_, err = f.strAt(0)
		wantMsg(t, err, ErrCorrupt, "unterminated")
	})
	t.Run("removal of an entry", func(t *testing.T) {
		f := open(t)
		f.bud = spent()
		wantMsg(t, f.removeDyns([]int{0}), ErrCorrupt, "budget")
	})
	t.Run("removal of nothing costs nothing", func(t *testing.T) {
		f := open(t)
		f.bud = &refBudget{left: 0, max: 0}
		// Without its guard the empty removal indexes drop[0]: say so as an
		// assertion, not as a crash.
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("removeDyns(nil) panicked: %v", r)
				}
			}()
			if err := f.removeDyns(nil); err != nil {
				t.Errorf("removeDyns(nil) on a spent budget: %v", err)
			}
		}()
		// no match: the names are read (11 units) and nothing is removed, so the
		// removal's own charge is never asked for.
		f.bud = &refBudget{left: 20, max: 20}
		cs, err := f.RemoveNeeded("libnone.so")
		if err != nil || len(cs) != 0 || f.touched&tNeeded != 0 {
			t.Fatalf("RemoveNeeded of a missing name: %v, %v, touched %v", cs, err, f.touched)
		}
	})
	t.Run("RemoveRpath refuses when the compaction is not paid", func(t *testing.T) {
		f := open(t)
		// the path is read (3 units); one compaction costs at least two entries.
		f.bud = &refBudget{left: 20, max: 20}
		_, err := f.RemoveRpath()
		wantMsg(t, err, ErrCorrupt, "budget")
		if f.touched != 0 {
			t.Fatalf("a refused removal marked the file touched: %v", f.touched)
		}
	})
	t.Run("RemoveNeeded refuses when the compaction is not paid", func(t *testing.T) {
		f := open(t)
		f.bud = &refBudget{left: 20, max: 20}
		_, err := f.RemoveNeeded("libc.so.6")
		wantMsg(t, err, ErrCorrupt, "budget")
		if f.touched != 0 {
			t.Fatalf("a refused removal marked the file touched: %v", f.touched)
		}
	})
	t.Run("rpath probes", func(t *testing.T) {
		f := open(t)
		// less than one probe (probeCost): only the probe's own charge can refuse,
		// and the file is not malformed, so the error is not ErrCorrupt.
		prev := newProbeBudget
		newProbeBudget = func(int) *probeBudget { return &probeBudget{left: probeCost - 1, max: probeCost - 1} }
		t.Cleanup(func() { newProbeBudget = prev })
		_, err := f.ShrinkRpath(nil)
		if !errors.Is(err, ErrTooMuchWork) || errors.Is(err, ErrCorrupt) {
			t.Fatalf("ShrinkRpath over a spent probe budget: %v, want ErrTooMuchWork and not ErrCorrupt", err)
		}
	})
}

// Ordinary overlap stays cheap and accepted: a file whose section headers share
// one symbol table, a few of them, is edited as before.
func TestOrdinaryOverlapIsStillAccepted(t *testing.T) {
	img := hostileELF("shiftsymtab", 256<<10, 4)
	p := writeImage(t, img)
	if _, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{}); err != nil {
		t.Fatalf("a few overlapping headers were refused: %v", err)
	}
}
