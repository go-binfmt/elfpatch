package elfpatch

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// A file with both DT_RPATH and DT_RUNPATH (GNU ld --enable-new-dtags used to
// emit that), edited as patchelf's modifyRPath edits it (patchelf.cc:1809-1970).
// The fixture is a synthetic image whose last DT_NEEDED entry is turned into a
// DT_RPATH; the differential lane (TestDifferentialBothTags) compares the same
// edits against the patchelf binary on gcc-linked executables.

const bothRunpath = "/opt/runpath/aaaaaaaaaaaaaaaa"

// bothImage builds an image of the given shape carrying DT_RUNPATH bothRunpath
// and a DT_RPATH that points at the same string (rpathOther false) or at the
// name of the first DT_NEEDED (rpathOther true: a string of its own, unshared
// with the DT_RUNPATH).
func bothImage(t *testing.T, class int, be, exec, rpathOther bool) []byte {
	t.Helper()
	b := elfgen.BuildLayout(elfgen.LSpec{Class: class, BigEndian: be, Exec: exec,
		Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6", "libc.so.6"}, Soname: "libx.so.1",
		Rpath: bothRunpath, RpathTag: dtRunpath, Symbols: []string{"alpha", "beta"}})
	f := mustParse(t, b)
	run, ok := f.firstDyn(dtRunpath)
	if !ok {
		t.Fatal("no DT_RUNPATH in the fixture")
	}
	val := f.dyn[run].val
	var last int
	for i, e := range f.dyn {
		if e.tag == dtNeeded {
			last = i
		}
	}
	if rpathOther {
		first, _ := f.firstDyn(dtNeeded)
		val = f.dyn[first].val
	}
	f.setTag(last, dtRpath)
	w := f.entSize / 2
	if class == 32 {
		f.Order.PutUint32(f.data[f.dyn[last].off+w:], uint32(val))
	} else {
		f.Order.PutUint64(f.data[f.dyn[last].off+w:], val)
	}
	return f.Bytes()
}

// pathTags lists the strings of the DT_RPATH and of the DT_RUNPATH entries, in
// order, read from the bytes.
func pathTags(t *testing.T, b []byte) (rpath, runpath []string) {
	t.Helper()
	f := mustParse(t, b)
	for _, e := range f.dyn {
		if e.tag != dtRpath && e.tag != dtRunpath {
			continue
		}
		s, err := f.strAt(e.val)
		if err != nil {
			t.Fatal(err)
		}
		if e.tag == dtRpath {
			rpath = append(rpath, s)
		} else {
			runpath = append(runpath, s)
		}
	}
	return rpath, runpath
}

func eachBoth(t *testing.T, fn func(t *testing.T, class int, be, exec bool)) {
	for _, class := range []int{64, 32} {
		for _, be := range []bool{false, true} {
			for _, exec := range []bool{true, false} {
				t.Run(fmt.Sprintf("%d-be%v-exec%v", class, be, exec), func(t *testing.T) { fn(t, class, be, exec) })
			}
		}
	}
}

func TestBothTagsPrint(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, true))
		got, ok, err := f.SearchPath()
		if err != nil || !ok || got != bothRunpath { // DT_RUNPATH takes precedence (patchelf.cc:1841-1851, 2405-2410)
			t.Fatalf("SearchPath = %q %v %v, want the DT_RUNPATH string", got, ok, err)
		}
	})
}

// With neither tag there is no search path, and no error.
func TestNoTagsPrint(t *testing.T) {
	f := mustParse(t, bothImage(t, 64, false, true, false))
	if _, err := f.RemoveRpath(); err != nil {
		t.Fatal(err)
	}
	got, ok, err := f.SearchPath()
	if err != nil || ok || got != "" {
		t.Fatalf("SearchPath = %q %v %v, want none", got, ok, err)
	}
}

// A DT_RPATH and a DT_RUNPATH on one string are two references to it, so
// patchelf (patchelf.cc:1913-1920) treats the string as shared and always
// appends: the new value goes to .dynstr and both entries point at it.
func TestBothTagsSetSharedString(t *testing.T) {
	for _, value := range []string{"/n", strings.Repeat("/long", 40)} {
		eachBoth(t, func(t *testing.T, class int, be, exec bool) {
			f := mustParse(t, bothImage(t, class, be, exec, false))
			cs, err := f.SetRpath(value, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(cs) != 1 || cs[0].Field != "runpath" {
				t.Fatalf("changes %v", cs)
			}
			rp, run := pathTags(t, f.Bytes())
			if !slices.Equal(rp, []string{value}) || !slices.Equal(run, []string{value}) {
				t.Fatalf("rpath %q runpath %q, want %q on both", rp, run, value)
			}
			if got, _, _ := f.SearchPath(); got != value {
				t.Fatalf("SearchPath %q", got)
			}
		})
	}
}

// With a DT_RPATH on a string of its own the DT_RUNPATH string is not shared:
// a value that fits is written in place into the DT_RUNPATH string only
// (patchelf.cc:1933-1936); the DT_RPATH entry is left alone.
func TestBothTagsSetInPlaceUpdatesRunpathOnly(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		b := bothImage(t, class, be, exec, true)
		size := len(b)
		f := mustParse(t, b)
		if _, err := f.SetRpath("/short", false); err != nil {
			t.Fatal(err)
		}
		if len(f.Bytes()) != size {
			t.Fatalf("the file grew from %d to %d for a value that fits", size, len(f.Bytes()))
		}
		rp, run := pathTags(t, f.Bytes())
		if !slices.Equal(rp, []string{"libm.so.6"}) || !slices.Equal(run, []string{"/short"}) {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

func TestBothTagsSetLongUpdatesBothEvenOnSeparateStrings(t *testing.T) {
	long := strings.Repeat("/long", 30)
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, true))
		if _, err := f.SetRpath(long, false); err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		if !slices.Equal(rp, []string{long}) || !slices.Equal(run, []string{long}) {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

// --force-rpath with both tags (patchelf.cc:1893-1897): the DT_RUNPATH entry
// becomes a DT_RPATH and is the one that is updated; the old DT_RPATH entry is
// not touched, so two DT_RPATH remain.
func TestBothTagsForceRpath(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, false))
		if _, err := f.SetRpath("/forced", true); err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		slices.Sort(rp)
		if len(run) != 0 || !slices.Equal(rp, []string{"/forced", bothRunpath}) {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

func TestBothTagsAdd(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, false))
		if _, err := f.AddRpath("$ORIGIN/lib", false); err != nil {
			t.Fatal(err)
		}
		want := bothRunpath + ":$ORIGIN/lib"
		rp, run := pathTags(t, f.Bytes())
		if !slices.Equal(rp, []string{want}) || !slices.Equal(run, []string{want}) {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

func TestBothTagsRemove(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, false))
		if _, err := f.RemoveRpath(); err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		if len(rp)+len(run) != 0 {
			t.Fatalf("rpath %q runpath %q remain", rp, run)
		}
	})
}

func TestBothTagsShrink(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		f := mustParse(t, bothImage(t, class, be, exec, false))
		// nothing under /opt/runpath provides a library: the path is emptied
		if _, err := f.ShrinkRpath(nil); err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		if !slices.Equal(rp, []string{""}) || !slices.Equal(run, []string{""}) {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
		// under --force-rpath the DT_RUNPATH becomes DT_RPATH
		g := mustParse(t, bothImage(t, class, be, exec, false))
		if _, err := g.ShrinkRpathForce(nil, true); err != nil {
			t.Fatal(err)
		}
		rp, run = pathTags(t, g.Bytes())
		if len(run) != 0 || len(rp) != 2 {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

// Shrinking a file with no search path changes nothing and is no error.
func TestShrinkWithoutTags(t *testing.T) {
	f := mustParse(t, bothImage(t, 64, false, true, false))
	if _, err := f.RemoveRpath(); err != nil {
		t.Fatal(err)
	}
	before := string(f.Bytes())
	cs, err := f.ShrinkRpath(nil)
	if err != nil || len(cs) != 0 || string(f.Bytes()) != before {
		t.Fatalf("changes %v err %v", cs, err)
	}
}

// A search path that cannot be read stops the shrink with SearchPath's own
// error, before anything else is read, and writes nothing.
func TestShrinkUnreadableSearchPath(t *testing.T) {
	f := mustParse(t, bothImage(t, 64, false, true, false))
	run, _ := f.firstDyn(dtRunpath)
	f.dyn[run].val = 1 << 40
	_, _, want := f.SearchPath()
	if want == nil {
		t.Fatal("the damaged search path reads fine")
	}
	var seen int
	t.Cleanup(func() { afterRpathWrite = nil })
	afterRpathWrite = func(*File, int) { seen++ }
	_, err := f.ShrinkRpath(nil)
	if err == nil || err.Error() != want.Error() || seen != 0 {
		t.Fatalf("err %v, want %v; writes %d", err, want, seen)
	}
	// Counted against SearchPath alone, since the count moves with the build
	// flags (race, coverage): the refusal costs no more than reading the path.
	base := testing.AllocsPerRun(20, func() { _, _, _ = f.SearchPath() })
	// Exact without -race (5 against 5 in thousands of rounds). Under -race the
	// count of one call varies by a few (sync.Pool drops items at random), so the
	// count is not asserted there; the error and the zero writes above still are.
	if !raceEnabled {
		if n := testing.AllocsPerRun(20, func() { _, _ = f.ShrinkRpath(nil) }); n > base {
			t.Fatalf("%v allocations against %v for SearchPath: the refusal should come before Needed is read", n, base)
		}
	}
}

// The read-back checks of SetRpath refuse a damaged result: the edited entry
// pointing at another string, and the search path read by tag no longer being
// the value.
func TestSetRpathRefusesADamagedResult(t *testing.T) {
	t.Cleanup(func() { afterRpathWrite = nil })
	damages := map[string]func(f *File, idx int){
		"entry reads another string": func(f *File, idx int) {
			first, _ := f.firstDyn(dtNeeded)
			f.dyn[idx].val = f.dyn[first].val
		},
		"entry loses its tag": func(f *File, idx int) { f.setTag(idx, dtNeeded) },
	}
	for name, damage := range damages {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-force%v", name, force), func(t *testing.T) {
				afterRpathWrite = damage
				f := mustParse(t, bothImage(t, 64, false, true, true))
				_, err := f.SetRpath("/n", force)
				if !errors.Is(err, ErrVerify) {
					t.Fatalf("want ErrVerify, got %v", err)
				}
			})
		}
	}
}

// A SetRpath that adds the entry reads the search path back too: when the new
// entry reads another string, the edit is refused and the file is unchanged.
func TestSetRpathRefusesADamagedAddedEntry(t *testing.T) {
	t.Cleanup(func() { afterRpathAdd = nil })
	afterRpathAdd = func(f *File) {
		i, ok := f.firstDyn(dtRunpath)
		if !ok {
			t.Error("no DT_RUNPATH was added")
			return
		}
		f.dyn[i].val++ // reads "n" instead of "/n"
	}
	img := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Interp: "/lib/ld.so.1",
		Needed: []string{"libm.so.6"}, Soname: "libx.so.1"})
	f := mustParse(t, slices.Clone(img))
	_, err := f.SetRpath("/n", false)
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("want ErrVerify, got %v", err)
	}
	if !bytes.Equal(f.data, img) {
		t.Error("the refused edit changed the file")
	}
}

// The search path read by tag is checked on its own: the edited entry is right
// (string and tag) but a later DT_RUNPATH, which wins, reads another string.
func TestSetRpathRefusesAShadowingRunpath(t *testing.T) {
	t.Cleanup(func() { afterRpathWrite = nil })
	afterRpathWrite = func(f *File, idx int) {
		for i := len(f.dyn) - 1; i > idx; i-- {
			if f.dyn[i].tag != 0 {
				f.dyn[i].val = f.dyn[idx].val + 1
				f.setTag(i, dtRunpath)
				return
			}
		}
		t.Error("no entry after the edited one to shadow it")
	}
	f := mustParse(t, bothImage(t, 64, false, true, true))
	_, err := f.SetRpath("/n", false)
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("want ErrVerify, got %v", err)
	}
}

// tailImage is bothImage with the DT_RUNPATH pointing at a tail of the DT_RPATH
// string, as a linker merges "/opt/runpath/aaa" and "/aaa": two references that
// end at the same NUL (patchelf.cc:1913-1917 counts both).
func tailImage(t *testing.T, class int, be, exec bool) (b []byte, tail string) {
	t.Helper()
	f := mustParse(t, bothImage(t, class, be, exec, false))
	run, _ := f.firstDyn(dtRunpath)
	const skip = 12 // len("/opt/runpath")
	w := f.entSize / 2
	if class == 32 {
		f.Order.PutUint32(f.data[f.dyn[run].off+w:], uint32(f.dyn[run].val+skip))
	} else {
		f.Order.PutUint64(f.data[f.dyn[run].off+w:], f.dyn[run].val+skip)
	}
	return f.Bytes(), bothRunpath[skip:]
}

// A set that fits must not overwrite a string another entry ends in: the
// DT_RPATH "/opt/runpath/aaa..." would read "/opt/runpath/x" or worse.
func TestBothTagsTailSharedSet(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		b, tail := tailImage(t, class, be, exec)
		if rp, run := pathTags(t, b); len(rp) != 1 || rp[0] != bothRunpath || len(run) != 1 || run[0] != tail {
			t.Fatalf("fixture: rpath %q runpath %q", rp, run)
		}
		f := mustParse(t, b)
		if _, err := f.SetRpath("/x", false); err != nil {
			t.Fatal(err)
		}
		// patchelf points both entries at the new "/x"; the old string is kept.
		if rp, run := pathTags(t, f.Bytes()); len(rp) != 1 || rp[0] != "/x" || len(run) != 1 || run[0] != "/x" {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}

// Under --force-rpath only the converted DT_RUNPATH entry changes; the former
// DT_RPATH keeps its string, which a set in place would have damaged.
func TestBothTagsTailSharedForce(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		b, _ := tailImage(t, class, be, exec)
		f := mustParse(t, b)
		cs, err := f.SetRpath("/x", true)
		if err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		if len(run) != 0 || len(rp) != 2 || !slices.Contains(rp, bothRunpath) || !slices.Contains(rp, "/x") {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
		if !slices.ContainsFunc(cs, func(c Change) bool { return c.Field == "rpath" && c.New == "/x" }) {
			t.Fatalf("changes %v: the edited entry is a DT_RPATH now", cs)
		}
	})
}

// The value already there: nothing is written, but --force-rpath still converts
// the tag (patchelf.cc:1893-1900 returns only after converting).
func TestBothTagsSameValue(t *testing.T) {
	eachBoth(t, func(t *testing.T, class int, be, exec bool) {
		b := bothImage(t, class, be, exec, false)
		f := mustParse(t, b)
		before := string(b)
		cs, err := f.SetRpath(bothRunpath, false)
		if err != nil || len(cs) != 0 || string(f.Bytes()) != before {
			t.Fatalf("a same-value set changed something: %v %v", cs, err)
		}
		if _, err := f.SetRpath(bothRunpath, true); err != nil {
			t.Fatal(err)
		}
		rp, run := pathTags(t, f.Bytes())
		if len(run) != 0 || len(rp) != 2 {
			t.Fatalf("rpath %q runpath %q", rp, run)
		}
	})
}
