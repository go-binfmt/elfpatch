package elfpatch

import (
	"runtime"
	"strings"
	"testing"
)

// allocated returns the bytes the allocator handed out while fn ran.
func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// The verifier must cost memory in proportion to the file, not to the product of
// its references and the length of the strings they name. A table may send every
// one of its visits to one long string; copying the string for each visit
// allocated 274 MB from a 16 KiB image, where the references need 24 bytes
// each. The document is the largest the budget lets through: as many visits as
// fit, each costing refCost plus the string and its NUL, the records costing
// refCost (and a vn_file reference for Verneed).
func TestVerifierMemoryIsLinear(t *testing.T) {
	const k, m = 10, 100
	for _, def := range []bool{false, true} {
		for _, pre := range []int{64, 128} {
			n := uint64(len(budgetLayoutStr(def, k, m, 0, 1, pre).data))
			perRecord := uint64(refCost)
			if !def {
				perRecord += refCost + uint64(pre)
			}
			count := int((refBudgetFactor*n - k*perRecord) / (refCost + uint64(pre)))
			l := budgetLayoutStr(def, k, m, count, 1, pre)
			total := len(l.data)
			var got *strRefs
			bytes := allocated(func() {
				if err := l.run(func() { got = collectStrings(l) }); err != nil {
					t.Fatal(err)
				}
			})
			if len(got.refs) < count {
				t.Fatalf("def=%v pre=%d: %d references, want at least %d", def, pre, len(got.refs), count)
			}
			t.Logf("def=%v image=%d string=%d: %d bytes allocated", def, total, pre, bytes)
			// the references (24 bytes each) and the copies append makes while
			// growing them; copying the string per visit costs pre*total instead
			if limit := uint64(128*total + 4096); bytes > limit {
				t.Fatalf("def=%v pre=%d: %d bytes allocated for a %d-byte image, limit %d", def, pre, bytes, total, limit)
			}
		}
	}
}

// What the references stand for is still compared by content, and a renamed
// vn_file is judged by its new name.
func TestCheckStringsComparesContent(t *testing.T) {
	mk := func(name string) *layout {
		l := budgetLayoutStr(false, 2, 2, 4, 1, 16)
		copy(l.data, name+"\x00")
		return l
	}
	check := func(a, b *layout, renamed map[string]string) error {
		return b.run(func() { checkStrings(a, b, &File{renamed: renamed}) })
	}
	if err := check(mk("libold.so"), mk("libold.so"), nil); err != nil {
		t.Fatal(err)
	}
	wantMsg(t, check(mk("libold.so"), mk("libnew.so"), nil), ErrVerify, "changed")
	wantMsg(t, check(mk("libold.so"), mk("libold.s"), nil), ErrVerify, "changed")
	// every reference names the one string: the rename covers vn_file, and the
	// Vernaux names (not renamed) still differ.
	err := check(mk("libold.so"), mk("libnew.so"), map[string]string{"libold.so": "libnew.so"})
	wantMsg(t, err, ErrVerify, "need-aux")
}

// A name table without a terminating NUL names nothing, and does not panic.
func TestSecNameUnterminated(t *testing.T) {
	l := &layout{names: []byte("ab\x00cd"), sh: []shdr{{name: 0}, {name: 3}, {name: 1}}}
	if got := l.secName(0); got != "ab" {
		t.Fatalf("section 0: %q", got)
	}
	if got := l.secName(1); got != "" {
		t.Fatalf("unterminated name: %q, want none", got)
	}
	if got := l.secName(2); got != "b" {
		t.Fatalf("section 2: %q", got)
	}
}

// Every read of a section name is charged its length once the verification
// has begun, and a name is looked for once however many sections share it: the
// scan of a long name per reference is what the review of #35 measured at 41 s.
func TestSecNameIsChargedAndMemoized(t *testing.T) {
	long := strings.Repeat("n", 1000)
	l := &layout{data: make([]byte, 100), names: []byte(long + "\x00"), sh: []shdr{{}, {}, {}}}
	l.bud = &refBudget{left: 1 << 20, max: 1 << 20}
	if l.secName(0) != long || l.bud.max-l.bud.left != 1000 {
		t.Fatalf("first read charged %d, want 1000", l.bud.max-l.bud.left)
	}
	l.secName(1)
	l.secName(2)
	if l.bud.max-l.bud.left != 1000 {
		t.Fatalf("three reads of one name charged %d, want 1000", l.bud.max-l.bud.left)
	}
	l.metered = true
	l.secName(0)
	l.secName(2)
	// a metered read costs its length and one for the visit, so that a scan of
	// headers with empty names is charged too
	if l.bud.max-l.bud.left != 3002 {
		t.Fatalf("two metered reads charged %d in all, want 3002", l.bud.max-l.bud.left)
	}
}

// Two references are the same only when kind, section name and text all agree,
// and a description shows the renamed text for vn_file only.
func TestStringRefsSameAndDescribe(t *testing.T) {
	mk := func(names string, name uint32) *layout {
		l := &layout{names: []byte(names), data: []byte("libold.so\x00"), sh: []shdr{{}, {name: name}}}
		return l
	}
	ref := func(kind uint8) strRef { return strRef{sec: 1, kind: kind, at: 0, len: 9} }
	set := func(l *layout, kind uint8) *strRefs {
		return &strRefs{l: l, refs: []strRef{ref(kind)}, names: []string{l.secName(1)}}
	}
	// same matches the names, as checkStrings does, then compares reference 0
	same := func(a, b *strRefs, ren map[string]string) bool {
		a.matchNames(b)
		return a.same(0, b, 0, ren)
	}
	l := mk(".a\x00.b\x00", 0)
	if !same(set(l, refSym), set(l, refSym), nil) {
		t.Fatal("identical references differ")
	}
	if same(set(l, refSym), set(l, refDef), nil) {
		t.Fatal("different kinds are the same")
	}
	if same(set(l, refSym), set(mk(".a\x00.b\x00", 3), refSym), nil) {
		t.Fatal("different section names are the same")
	}
	ren := map[string]string{"libold.so": "libold.so"}
	// the rename maps to the text itself here: only vn_file takes the rename path
	if !same(set(l, refNeedFile), set(l, refNeedFile), ren) {
		t.Fatal("renamed vn_file to itself differs")
	}
	ren = map[string]string{"libold.so": "other"}
	if same(set(l, refNeedFile), set(l, refNeedFile), ren) {
		t.Fatal("vn_file compared to the unrenamed text despite the rename")
	}
	if !same(set(l, refNeedAux), set(l, refNeedAux), ren) {
		t.Fatal("a rename must not apply to a Vernaux name")
	}
	if got := set(l, refNeedFile).describe(ref(refNeedFile), ren); got != ".a|"+refKindName[refNeedFile]+":other" {
		t.Fatalf("vn_file description %q", got)
	}
	if got := set(l, refNeedAux).describe(ref(refNeedAux), ren); got != ".a|"+refKindName[refNeedAux]+":libold.so" {
		t.Fatalf("vna_name description %q", got)
	}
}

// A different number of references is reported as such, whichever side has more.
func TestCheckStringsCountsReferences(t *testing.T) {
	mk := func(total int) *layout { return budgetLayoutStr(false, 2, 2, total, 1, 16) }
	check := func(a, b *layout) error {
		return b.run(func() { checkStrings(a, b, &File{}) })
	}
	wantMsg(t, check(mk(2), mk(4)), ErrVerify, "became")
	wantMsg(t, check(mk(4), mk(2)), ErrVerify, "became")
}

// cstrAt reports where a string is, and refuses one that is not terminated
// inside its section.
func TestCstrAt(t *testing.T) {
	l := &layout{data: []byte("xxabc\x00dd")}
	sec := shdr{typ: 3, off: 2, size: 4}
	if at, n, ok := l.cstrAt(sec, 0); !ok || at != 2 || n != 3 {
		t.Fatalf("cstrAt(0) = %d %d %v", at, n, ok)
	}
	if _, _, ok := l.cstrAt(shdr{typ: 3, off: 2, size: 3}, 0); ok {
		t.Fatal("an unterminated string was accepted")
	}
	if _, _, ok := l.cstrAt(sec, 4); ok {
		t.Fatal("an offset past the section was accepted")
	}
}
