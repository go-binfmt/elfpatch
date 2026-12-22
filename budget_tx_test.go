package elfpatch

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// The work budget is part of the transaction: begin starts it for the
// outermost call and a rollback puts the File back as it was at begin, budget
// included. These tests hold the two together.

// A budget refusal, wherever in the edit the budget runs out (a string read,
// the compaction of .dynamic, a relayout and its verification, a string
// written after a slot was zeroed), leaves the whole File as Parse made it.
// The budget is swept one unit at a time over every edit of the table, so each
// charge point the edits reach is the one that refuses for some size.
func TestBudgetRefusalLeavesTheWholeFile(t *testing.T) {
	prev := newBudget
	t.Cleanup(func() { newBudget = prev })
	refusedBy := map[string]int{}
	for in, img := range txImages() {
		for en, ed := range txEdits() {
			for left := uint64(0); left < 400; left++ {
				if left > 40 {
					left += 6 // the small budgets are the dense ones
				}
				newBudget = func(int) *refBudget { return &refBudget{left: left, max: left} }
				f, err := Parse(bytes.Clone(img))
				if err != nil {
					t.Fatalf("%s: %v", in, err)
				}
				err = judged(t, in+"/"+en, func() (err error) { _, err = ed(f); return })
				if err == nil || !errors.Is(err, ErrCorrupt) {
					continue
				}
				refusedBy[en]++
				newBudget = prev
				want, perr := Parse(bytes.Clone(img))
				if perr != nil {
					t.Fatal(perr)
				}
				if !reflect.DeepEqual(f, want) {
					t.Fatalf("%s/%s with %d units: refused (%v) and altered the File (bytes equal %v)", in, en, left, err, bytes.Equal(f.data, want.data))
				}
			}
		}
	}
	// The edits whose budget refusals reach the places the review named: strAt
	// (RemoveNeeded, ReplaceNeeded), removeDyns, relayout (AddNeeded, growth of
	// SetRpath and SetExecStack), the string written after its slot was zeroed
	// (SetRpath, SetSoname).
	for _, en := range []string{"RemoveNeeded", "ReplaceNeeded", "AddNeeded", "SetRpath", "SetSoname", "SetExecStackOn"} {
		if refusedBy[en] == 0 {
			t.Errorf("%s was never refused by the budget: the sweep no longer reaches it", en)
		}
	}
	t.Logf("budget refusals by edit: %v", refusedBy)
}

// The probes have a budget of their own: its refusal leaves the File as it was.
func TestProbeBudgetRefusalLeavesTheWholeFile(t *testing.T) {
	prev := newProbeBudget
	t.Cleanup(func() { newProbeBudget = prev })
	newProbeBudget = func(int) *probeBudget {
		return &probeBudget{left: 3 * (probeCost + 40), max: 3 * (probeCost + 40)}
	}
	dirs := make([]string, 20)
	for i := range dirs {
		dirs[i] = fmt.Sprintf("/zz-absent/%016d", i)
	}
	spec := elfgen.LSpec{Needed: bcNames(4, 20), Rpath: strings.Join(dirs, ":")}
	f := bcOpen(t, spec)
	if _, err := f.ShrinkRpath(nil); !errors.Is(err, ErrTooMuchWork) {
		t.Fatalf("got %v, want ErrTooMuchWork", err)
	}
	if !reflect.DeepEqual(f, bcOpen(t, spec)) {
		t.Fatal("a refused probe budget altered the File")
	}
}

// What a rollback does to the budget: the File gets back the one it had at
// begin. A call that owned its budget leaves none; a budget a caller put there
// (the tests do) is still the one it was, so a refused edit does not swap it.
func TestRollbackRestoresTheBudgetAsAtBegin(t *testing.T) {
	long := "/this/is/a/very/long/value/that/does/not/fit/anywhere/in/the/old/slot"
	img := elfgen.Build(elfgen.Spec{Class: 64, Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1"}, Soname: "libx.so.1", Rpath: "/a/b"})

	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.SetInterpreter(long); err == nil {
		t.Fatal("SetInterpreter of a long value was not refused")
	}
	if f.bud != nil || f.tx != nil {
		t.Fatalf("a refused edit left a budget (%v) or a transaction (%v)", f.bud != nil, f.tx != nil)
	}

	b := &refBudget{left: 1 << 20, max: 1 << 20}
	f.bud = b
	if _, err := f.SetInterpreter(long); err == nil {
		t.Fatal("SetInterpreter of a long value was not refused")
	}
	if f.bud != b {
		t.Fatal("a refused edit replaced the budget the File had at begin")
	}
	if _, err := f.SetOSABI("freebsd"); err != nil {
		t.Fatal(err)
	}
	if f.bud != b {
		t.Fatal("an edit that found a budget ended it: only the call that started one ends it")
	}

	// A refusal by the budget, then a call that succeeds: the next call starts afresh.
	g, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	prev := newBudget
	newBudget = func(int) *refBudget { return &refBudget{} }
	_, err = g.RemoveNeeded("liba.so.1")
	newBudget = prev
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("an empty budget: %v", err)
	}
	if g.bud != nil {
		t.Fatal("a budget refusal left the empty budget on the File")
	}
	if _, err := g.RemoveNeeded("liba.so.1"); err != nil {
		t.Fatalf("the call after a budget refusal: %v", err)
	}
}

// ShrinkRpath, RemoveRpath and RemoveNeeded roll back on a refusal that comes
// in the middle of the edit, after the first write.
func TestRemovalsRollBackOnAMidEditBudgetRefusal(t *testing.T) {
	prev := newBudget
	t.Cleanup(func() { newBudget = prev })
	names := bcNames(40, 30)
	spec := elfgen.LSpec{Needed: names, Rpath: "/opt/a:/opt/b"}
	edits := map[string]func(f *File) error{
		"RemoveNeeded": func(f *File) error { _, err := f.RemoveNeeded(names[0]); return err },
		"RemoveRpath":  func(f *File) error { _, err := f.RemoveRpath(); return err },
		"ShrinkRpath":  func(f *File) error { _, err := f.ShrinkRpath(nil); return err },
	}
	for en, ed := range edits {
		refused := 0
		for left := uint64(0); left < 3000; left += 5 {
			newBudget = func(int) *refBudget { return &refBudget{left: left, max: left} }
			f := bcOpen(t, spec)
			if err := ed(f); err == nil {
				continue
			}
			refused++
			newBudget = prev
			if !reflect.DeepEqual(f, bcOpen(t, spec)) {
				t.Fatalf("%s with %d units: refused and altered the File", en, left)
			}
		}
		if refused == 0 {
			t.Errorf("%s was never refused by the budget", en)
		}
	}
}

// SetExecStack that grows the program header table spends the budget of the
// running edit, like every other growth: an empty one refuses it, untouched.
func TestSetExecStackGrowthIsMetered(t *testing.T) {
	prev := newBudget
	t.Cleanup(func() { newBudget = prev })
	img := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"liba.so.1"}})
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.SetExecStack(true); err != nil || !f.Grown() {
		t.Fatalf("SetExecStack on a table with no room: %v, grown %v: the image does not exercise the growth", err, f.Grown())
	}
	newBudget = func(int) *refBudget { return &refBudget{} }
	g, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.SetExecStack(true)
	newBudget = prev
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("an empty budget: %v", err)
	}
	if !reflect.DeepEqual(g, freshParse(t, img)) {
		t.Fatal("a refused SetExecStack altered the File")
	}
}

func freshParse(t *testing.T, img []byte) *File {
	t.Helper()
	f, err := Parse(bytes.Clone(img))
	if err != nil {
		t.Fatal(err)
	}
	return f
}
