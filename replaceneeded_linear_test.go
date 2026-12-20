package elfpatch

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"
)

// oldReplaceNeeded is ReplaceNeeded as it was before the reference index: one
// full reference walk per matching offset. It is the oracle the linear version
// is compared with, and the baseline of the counts. It shares no judging code
// with the new version: oracleShared has its own enclosure and its own walk of
// .dynsym, version needs and definitions (only symCount, which sizes .dynsym,
// and vaddrToOff are borrowed).
func oldReplaceNeeded(f *File, old, new string) ([]Change, error) {
	if new == "" || hasNUL(new) {
		return nil, fmt.Errorf("elfpatch: invalid library name %q", new)
	}
	if old == new {
		return nil, nil
	}
	done := map[uint64]bool{}
	var cs []Change
	var growIdx []int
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
		skip := map[int]bool{}
		for j, e2 := range f.dyn {
			if e2.tag == dtNeeded && e2.val == e.val {
				skip[j] = true
			}
		}
		done[e.val] = true
		shared, rerr := oracleShared(f, e.val, uint64(len(s)), skip)
		if len(new) <= len(s) && !shared {
			if rerr != nil {
				return nil, rerr
			}
			buf := make([]byte, len(s))
			copy(buf, new)
			f.write(f.strOff+e.val, buf)
			f.touched |= tNeeded
			cs = append(cs, Change{"needed", old, new})
			continue
		}
		for j := range skip {
			growIdx = append(growIdx, j)
		}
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

// neededFile is a .dynstr of m copies of name, each followed by a NUL, and one
// DT_NEEDED per copy (distinct offsets), plus extra dynamic entries.
func neededFile(m int, name string, extra ...dynEnt) *File {
	var str []byte
	str = append(str, 0)
	var dyn []dynEnt
	for i := 0; i < m; i++ {
		dyn = append(dyn, dynEnt{tag: dtNeeded, val: uint64(len(str))})
		str = append(str, name...)
		str = append(str, 0)
	}
	dyn = append(dyn, extra...)
	return detach(&File{data: str, hasStr: true, strOff: 0, strLen: uint64(len(str)), dyn: dyn, allowed: nil})
}

// detach places the dynamic entries of a literal File past the end of its data:
// ReplaceNeeded refuses an in-place write over bytes it read, and a literal's
// entries, which have no real position, would otherwise all sit at offset 0.
func detach(f *File) *File {
	for i := range f.dyn {
		f.dyn[i].off = uint64(len(f.data)) + 16*uint64(i)
	}
	return f
}

func cloneFile(f *File) *File {
	g := *f
	g.data = bytes.Clone(f.data)
	g.dyn = slices.Clone(f.dyn)
	return &g
}

// Many distinct DT_NEEDED offsets carrying the old name used to cost two full
// walks of every reference each: quadratic in what an untrusted file holds. The
// walks are counted by the refPasses seam, so no clock is involved.
func TestReplaceNeededWalksReferencesOnce(t *testing.T) {
	const m = 3000
	f := neededFile(m, "libold.so")
	var passes int
	t.Cleanup(func() { refPasses = nil })
	refPasses = func() { passes++ }
	cs, err := f.ReplaceNeeded("libold.so", "libnew.so")
	if err != nil || len(cs) != m {
		t.Fatalf("%d changes, err %v", len(cs), err)
	}
	if passes != 1 {
		t.Fatalf("%d reference walks for %d matching offsets: want 1", passes, m)
	}
	g := neededFile(m, "libold.so")
	passes = 0
	if _, err := oldReplaceNeeded(g, "libold.so", "libnew.so"); err != nil {
		t.Fatal(err)
	}
	if passes != m {
		t.Fatalf("baseline made %d walks, want %d", passes, m)
	}
	if !bytes.Equal(f.data, g.data) {
		t.Fatal("linear and per-match versions wrote different bytes")
	}
	t.Logf("reference walks for %d offsets: before %d, after %d", m, passes, 1)
}

func TestReplaceNeededMatchesPerMatchVersion(t *testing.T) {
	// The long string "xlibold.so" at offset 1 ends where "libold.so" at 2 does:
	// a merged tail.
	merged := func() *File {
		str := []byte("\x00xlibold.so\x00other\x00")
		return &File{data: str, hasStr: true, strLen: uint64(len(str)), dyn: []dynEnt{
			{tag: dtNeeded, val: 2}, {tag: dtSoname, val: 1}, {tag: dtNeeded, val: 14},
		}}
	}
	cases := map[string]struct {
		f        *File
		old, new string
	}{
		"plain":      {neededFile(5, "libold.so"), "libold.so", "libnew.so"},
		"shorter":    {neededFile(5, "libold.so"), "libold.so", "a.so"},
		"absent":     {neededFile(5, "libold.so"), "libzzz.so", "a.so"},
		"merged":     {merged(), "libold.so", "a.so"},
		"merged-own": {merged(), "other", "x"},
		"inner-ref": {neededFile(3, "libold.so",
			dynEnt{tag: dtRpath, val: 3}, dynEnt{tag: dtRunpath, val: 100}), "libold.so", "a.so"},
		"same-offset-twice": {neededFile(2, "libold.so", dynEnt{tag: dtNeeded, val: 1}), "libold.so", "a.so"},
		"empty-old": {func() *File {
			str := []byte("\x00ab\x00")
			return &File{data: str, hasStr: true, strLen: uint64(len(str)), dyn: []dynEnt{
				{tag: dtNeeded, val: 0}, {tag: dtNeeded, val: 2}, {tag: dtSoname, val: 1}}}
		}(), "", "x"},
		// An unreadable .dynsym: the fit cannot be judged, and is refused.
		"unjudgeable": {neededFile(3, "libold.so", dynEnt{tag: dtSymtab, val: 0x7fff0000}), "libold.so", "a.so"},
		"unjudgeable-shared": {neededFile(3, "libold.so",
			dynEnt{tag: dtSymtab, val: 0x7fff0000}, dynEnt{tag: dtSoname, val: 2}), "libold.so", "a.so"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			detach(c.f)
			g := cloneFile(c.f)
			orig := bytes.Clone(c.f.data)
			wantCs, wantErr := oldReplaceNeeded(g, c.old, c.new)
			gotCs, gotErr := c.f.ReplaceNeeded(c.old, c.new)
			if errKind(gotErr) != errKind(wantErr) {
				t.Fatalf("err %v, per-match version %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(gotCs, wantCs) {
				t.Fatalf("changes %v, per-match version %v", gotCs, wantCs)
			}
			if wantErr != nil {
				// The per-match version stops half applied; an edit is
				// all-or-nothing now, so a refusal leaves the bytes untouched.
				if !bytes.Equal(c.f.data, orig) {
					t.Fatalf("refused edit changed data: %q, was %q", c.f.data, orig)
				}
				return
			}
			if !bytes.Equal(c.f.data, g.data) {
				t.Fatalf("data %q, per-match version %q", c.f.data, g.data)
			}
		})
	}
}

func BenchmarkReplaceNeeded(b *testing.B) {
	for _, m := range []int{500, 1000, 2000, 4000} {
		b.Run(fmt.Sprint(m), func(b *testing.B) {
			base := neededFile(m, "libold.so")
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				f := cloneFile(base)
				if _, err := f.ReplaceNeeded("libold.so", "libnew.so"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The enclosure guard of refsInto: a range outside the string table, or
// touching its end, or reached through a wrapped end, must not be read as an
// enclosed tail. Each case would answer differently, or panic, without it.
func TestEnclosureGuard(t *testing.T) {
	data := []byte("abcdefghijklmnop") // no NUL anywhere
	cases := []struct {
		name     string
		hasStr   bool
		strLen   uint64
		start, n uint64
		refAt    uint64
	}{
		{"no string table", false, 16, 3, 2, 1},
		{"range before the end", true, 8, 3, 2, 1}, // control: enclosed, hit expected below
		{"range reaches the end", true, 8, 6, 2, 1},
		{"range past the end", true, 4, 10, 2, 5},
		{"wrapped end", true, 8, math.MaxUint64 - 1, 3, 2},
	}
	want := map[string]bool{"range before the end": true}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &File{data: data, hasStr: c.hasStr, strLen: c.strLen,
				dyn: []dynEnt{{tag: dtSoname, val: c.refAt}}}
			got, err := f.refsInto(c.start, c.n, nil)
			if err != nil || got != want[c.name] {
				t.Fatalf("shared %v, err %v; want %v", got, err, want[c.name])
			}
		})
	}
}
