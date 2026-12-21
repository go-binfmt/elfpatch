package elfpatch

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// The budget belongs to a CALL: a public edit starts one, a query has its own, and
// nothing is kept on the File between calls. A healthy file is therefore never
// refused for how many times it was asked.

func bcNames(n, l int) []string {
	out := make([]string, n)
	for i := range out {
		s := fmt.Sprintf("lib%04d", i)
		out[i] = s + strings.Repeat("a", l-len(s)-3) + ".so"
	}
	return out
}

func bcOpen(t *testing.T, spec elfgen.LSpec) *File {
	t.Helper()
	spec.Interp = "/lib64/ld-linux-x86-64.so.2"
	f, err := Parse(bytes.Clone(elfgen.BuildLayout(spec)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// countBudgets counts the budgets made through newBudget while the test runs.
func countBudgets(t *testing.T) *int {
	t.Helper()
	n := new(int)
	prev := newBudget
	newBudget = func(size int) *refBudget { *n++; return prev(size) }
	t.Cleanup(func() { newBudget = prev })
	return n
}

func TestManyCallsOnOneFileAreNotRefused(t *testing.T) {
	names := bcNames(300, 40) // 26 KB of names: the reviewer's 51st RemoveNeeded
	f := bcOpen(t, elfgen.LSpec{Needed: names, Rpath: "/opt/lib"})
	for i := 0; i < 300; i++ {
		if _, err := f.RemoveNeeded(names[i]); err != nil {
			t.Fatalf("RemoveNeeded call %d: %v", i+1, err)
		}
	}
	if got, err := f.Needed(); err != nil || len(got) != 0 {
		t.Fatalf("Needed after removing all: %v, %v", got, err)
	}
	if f.bud != nil {
		t.Fatal("an edit left its budget on the File")
	}

	g := bcOpen(t, elfgen.LSpec{Needed: names, Rpath: "/" + strings.Repeat("r", 3999)})
	for i := 0; i < 10000; i++ {
		if _, err := g.Needed(); err != nil {
			t.Fatalf("Needed query %d: %v", i+1, err)
		}
		if _, _, err := g.SearchPath(); err != nil {
			t.Fatalf("SearchPath query %d: %v", i+1, err)
		}
	}
	for i := 0; i < 1000; i++ {
		v := "/" + strings.Repeat(string(rune('a'+i%26)), 3999)
		if _, err := g.SetRpath(v, false); err != nil {
			t.Fatalf("SetRpath call %d: %v", i+1, err)
		}
	}
}

// A hostile document is still refused: the cap is per call, not gone.
func TestOneCallStillRefusesAHostileShape(t *testing.T) {
	long := strings.Repeat("n", 100_000)
	img := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{long}, Rpath: "/x", FreeDyn: 8000,
	})
	img = fillDynamic(t, img, 1, 1)
	f, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Needed(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Needed over 8000 entries naming 100 KB: %v", err)
	}
	if _, err := f.RemoveNeeded("x"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("RemoveNeeded over 8000 entries naming 100 KB: %v", err)
	}
}

// Readers share a File and write nothing to it (go test -race).
func TestConcurrentReadersShareNoBudget(t *testing.T) {
	f := bcOpen(t, elfgen.LSpec{Needed: bcNames(5, 20), Rpath: "/opt/lib"})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				f.Needed()
				f.SearchPath()
				f.Rpath()
			}
		}()
	}
	wg.Wait()
}

// An edit nested in an edit (ShrinkRpath calls SetRpath), and growth (adopt),
// spend the one budget of the outer call; a query makes its own and keeps none.
func TestBudgetsAreStartedOncePerCall(t *testing.T) {
	n := countBudgets(t)
	f := bcOpen(t, elfgen.LSpec{Needed: bcNames(3, 20), Rpath: "/zz-absent/a:/zz-absent/b"})
	if _, err := f.ShrinkRpath(nil); err != nil {
		t.Fatal(err)
	}
	// Its two queries come before the transaction (a refusal there costs no
	// transaction) and have a budget each; SetRpath runs inside the one of the edit.
	if *n != 3 {
		t.Fatalf("ShrinkRpath made %d budgets, want 3 (SearchPath, Needed, then the transaction's, which SetRpath shares)", *n)
	}
	*n = 0
	if _, err := f.Needed(); err != nil || *n != 1 || f.bud != nil {
		t.Fatalf("Needed: err %v, %d budgets, kept %v", err, *n, f.bud != nil)
	}
	*n = 0
	cs, err := f.AddNeeded("libgrowth-" + strings.Repeat("g", 2000) + ".so")
	if err != nil || len(cs) == 0 || !f.Grown() {
		t.Fatalf("AddNeeded of a long name: %v, %v, grown %v", cs, err, f.Grown())
	}
	if *n != 1 {
		t.Fatalf("a growth made %d budgets, want 1: adopt must carry the budget, not refill it", *n)
	}
	if f.bud != nil {
		t.Fatal("the edit left its budget on the grown File")
	}
}

// A refusal inside SetRpath comes out as the refusal, whatever the step where the
// budget ran out, never as a post-write verification failure.
func TestSetRpathReportsTheBudgetRefusal(t *testing.T) {
	prev := newBudget
	t.Cleanup(func() { newBudget = prev })
	for _, spec := range []elfgen.LSpec{
		{Needed: []string{"libc.so.6"}, Rpath: "/opt/lib/x"},
		{Needed: []string{"libc.so.6"}}, // no entry: SetRpath adds one (growth)
	} {
		accepted := false
		for left := uint64(0); left < 120 && !accepted; left++ {
			newBudget = func(int) *refBudget { return &refBudget{left: left, max: left} }
			f := bcOpen(t, spec)
			_, err := f.SetRpath("/opt/lib/y", false)
			switch {
			case err == nil:
				accepted = true
			case errors.Is(err, ErrVerify):
				t.Fatalf("budget %d: the refusal came out as %v", left, err)
			}
		}
		if !accepted {
			t.Fatalf("SetRpath was never accepted, even with 120 units")
		}
	}
}

// A real binary with a Spack-like search path (120 directories that do not exist,
// 60 names, 22 KB) is edited, as v0.9 does in a few milliseconds.
func TestShrinkRpathAcceptsManyAbsentDirectories(t *testing.T) {
	for _, c := range [][2]int{{120, 60}, {200, 60}, {500, 300}} {
		dirs := make([]string, c[0])
		for i := range dirs {
			dirs[i] = fmt.Sprintf("/zz-absent/spack/opt/linux-rhel9-x86_64/gcc-13.2.0/package%04d-1.2.3-%s/lib", i, strings.Repeat("h", 32))
		}
		f := bcOpen(t, elfgen.LSpec{Needed: bcNames(c[1], 20), Rpath: strings.Join(dirs, ":")})
		if _, err := f.ShrinkRpath(nil); err != nil {
			t.Fatalf("%d dirs x %d names: %v", c[0], c[1], err)
		}
		if got, _, err := f.SearchPath(); err != nil || got != "" {
			t.Fatalf("%d dirs x %d names left %q, %v", c[0], c[1], got, err)
		}
	}
}

// Past the probe budget the answer is ErrTooMuchWork, with no probe made beyond it.
func TestShrinkRpathStopsAtTheProbeBudget(t *testing.T) {
	prev := newProbeBudget
	t.Cleanup(func() { newProbeBudget = prev })
	newProbeBudget = func(int) *probeBudget {
		return &probeBudget{left: 10 * (probeCost + 20 + 20), max: 10 * (probeCost + 20 + 20)}
	}
	var probes int
	probed = func(string) { probes++ }
	t.Cleanup(func() { probed = nil })
	dirs := make([]string, 50)
	for i := range dirs {
		dirs[i] = fmt.Sprintf("/zz-absent/%016d", i)
	}
	f := bcOpen(t, elfgen.LSpec{Needed: bcNames(4, 20), Rpath: strings.Join(dirs, ":")})
	_, err := f.ShrinkRpath(nil)
	if !errors.Is(err, ErrTooMuchWork) || errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrTooMuchWork and not ErrCorrupt", err)
	}
	if probes == 0 || probes > 10 {
		t.Fatalf("%d probes made under a budget for 10", probes)
	}
}
