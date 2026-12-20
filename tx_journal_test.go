package elfpatch

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// journaled runs edit on f and returns the bytes the undo journal copied.
func journaled(f *File, edit func(*File) error) (int, error) {
	total := 0
	journalBytes = func(n int) { total += n }
	defer func() { journalBytes = nil }()
	err := edit(f)
	return total, err
}

func manyNeeded(n int) []byte {
	names := make([]string, n)
	for i := range names {
		names[i] = "liba.so.1"
	}
	return elfgen.Build(elfgen.Spec{Interp: "/lib/ld.so.1", Needed: names, Soname: "libx.so.1", Rpath: "/a/b"})
}

// The bytes an edit journals are bounded by the bytes it touches, not by the
// number of writes: removing n equal entries used to copy the shrinking tail of
// .dynamic once per entry (552 MiB retained for n = 8000, 3 MiB on main).
func TestJournalOfManyRemovalsIsLinear(t *testing.T) {
	got := map[int]int{}
	for _, n := range []int{1000, 2000, 4000, 8000} {
		img := manyNeeded(n)
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		b, err := journaled(f, func(f *File) error { _, err := f.RemoveNeeded("liba.so.1"); return err })
		if err != nil {
			t.Fatal(err)
		}
		if b > len(img) {
			t.Errorf("n=%d: %d bytes journaled for a %d-byte file", n, b, len(img))
		}
		got[n] = b
		g, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		b, err = journaled(g, func(g *File) error { _, err := g.RemoveRpath(); return err })
		if err != nil || b > len(img) {
			t.Errorf("RemoveRpath n=%d: %d bytes, %v", n, b, err)
		}
	}
	// Linear: doubling the entries at most doubles (and a little) the bytes.
	for _, n := range []int{1000, 2000, 4000} {
		if got[2*n] > 2*got[n]+4096 {
			t.Errorf("journal grew from %d bytes (n=%d) to %d (n=%d): not linear", got[n], n, got[2*n], 2*n)
		}
	}
	t.Logf("journaled bytes by entries: %v", got)
}

// RemoveNeeded with several matches gives what removing them one by one gives.
func TestRemoveNeededManyMatchesEqualsOneByOne(t *testing.T) {
	names := []string{"liba.so.1", "libb.so.1", "liba.so.1", "liba.so.1", "libc.so.1", "liba.so.1"}
	for _, class := range []int{32, 64} {
		img := elfgen.Build(elfgen.Spec{Class: class, Interp: "/lib/ld.so.1", Needed: names, Soname: "libx.so.1", Rpath: "/a/b"})
		f, _ := Parse(bytes.Clone(img))
		cs, err := f.RemoveNeeded("liba.so.1")
		if err != nil || len(cs) != 4 {
			t.Fatalf("class %d: %v %v", class, cs, err)
		}
		g, _ := Parse(bytes.Clone(img))
		for range 4 {
			// One removal at a time through a fresh single-match view of the table.
			idx := -1
			for i, e := range g.dyn {
				if s, _ := g.strAt(e.val); e.tag == dtNeeded && s == "liba.so.1" {
					idx = i
					break
				}
			}
			if err := g.removeDyns([]int{idx}); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(f.data, g.data) {
			t.Errorf("class %d: one pass and one by one differ", class)
		}
	}
}

// The journal keeps the first value of every byte, however the writes overlap,
// and restores it: random overlapping writes, then a rollback.
func TestJournalRandomOverlapsRestoreAndAreBounded(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 200; round++ {
		size := 64 + rng.Intn(200)
		img := make([]byte, size)
		rng.Read(img)
		f := &File{data: bytes.Clone(img)}
		touched := make([]bool, size)
		total := 0
		journalBytes = func(n int) { total += n }
		end := f.begin()
		for i := 0; i < 1+rng.Intn(60); i++ {
			off := rng.Intn(size)
			n := 1 + rng.Intn(size-off)
			for j := off; j < off+n; j++ {
				touched[j] = true
			}
			f.journal(uint64(off), n)
			for j := off; j < off+n; j++ {
				f.data[j] = byte(rng.Intn(256))
			}
		}
		journalBytes = nil
		want := 0
		for _, b := range touched {
			if b {
				want++
			}
		}
		if total != want {
			t.Fatalf("round %d: %d bytes journaled for %d distinct bytes touched", round, total, want)
		}
		err := fmt.Errorf("refused")
		end(&err)
		if !bytes.Equal(f.data, img) {
			t.Fatalf("round %d: rollback did not restore the image", round)
		}
	}
}

// The one pass reads every candidate before it removes any: a name the string
// table cannot give is refused, and nothing changes. Without a match nothing is
// written at all.
func TestRemoveManyRefusesAnUnreadableNameAndWritesNothingWithoutMatch(t *testing.T) {
	img := elfgen.Build(elfgen.Spec{Interp: "/lib/ld.so.1", Needed: []string{"liba.so.1", "libb.so.1"}, Soname: "libx.so.1", Rpath: "/a/b"})
	for _, tag := range []int64{dtNeeded, dtRunpath} {
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		hit := -1
		for i, e := range f.dyn {
			if e.tag == tag || (tag == dtRunpath && e.tag == dtRpath) {
				hit = i
			}
		}
		if hit < 0 {
			t.Fatalf("no entry with tag %d in the image", tag)
		}
		f.dyn[hit].val = 1 << 40
		before := bytes.Clone(f.data)
		var cs []Change
		if tag == dtNeeded {
			cs, err = f.RemoveNeeded("liba.so.1")
		} else {
			cs, err = f.RemoveRpath()
		}
		if err == nil || cs != nil || !bytes.Equal(f.data, before) {
			t.Errorf("tag %d: an unreadable name gave %v, %v (bytes kept %v)", tag, cs, err, bytes.Equal(f.data, before))
		}
	}
	// A table that cannot be read back after the compaction (the string table's
	// size broken in the bytes after the parse) is refused and rolled back.
	for _, tag := range []int64{dtNeeded, dtRunpath} {
		f, err := Parse(bytes.Clone(img))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range f.dyn {
			if e.tag == dtStrsz {
				v := f.data[e.off+f.entSize/2 : e.off+f.entSize]
				if f.Class == 32 {
					f.Order.PutUint32(v, 0xffffffff)
				} else {
					f.Order.PutUint64(v, 1<<62)
				}
			}
		}
		before := bytes.Clone(f.data)
		var cs []Change
		if tag == dtNeeded {
			cs, err = f.RemoveNeeded("liba.so.1")
		} else {
			cs, err = f.RemoveRpath()
		}
		if err == nil || cs != nil || !bytes.Equal(f.data, before) {
			t.Errorf("tag %d: an unreadable table after the removal gave %v, %v (bytes kept %v)", tag, cs, err, bytes.Equal(f.data, before))
		}
	}
	f, _ := Parse(bytes.Clone(img))
	writes := 0
	afterWrite = func() { writes++ }
	defer func() { afterWrite = nil }()
	cs, err := f.RemoveNeeded("libnone.so")
	if err != nil || len(cs) != 0 || writes != 0 || f.touched&tNeeded != 0 || !bytes.Equal(f.data, img) {
		t.Errorf("no match: %v %v, %d writes, touched %v", cs, err, writes, f.touched)
	}
}

// With no transaction open the journal keeps nothing, and does not fail.
func TestJournalOutsideATransactionKeepsNothing(t *testing.T) {
	f := &File{data: make([]byte, 32)}
	total := 0
	journalBytes = func(n int) { total += n }
	defer func() { journalBytes = nil }()
	f.journal(4, 8)
	if f.tx != nil || total != 0 {
		t.Fatalf("no transaction open, yet tx %v and %d bytes journaled", f.tx, total)
	}
}

// An empty or negative range is nothing to keep: no copy, no span.
func TestJournalOfNothingKeepsNothing(t *testing.T) {
	f := &File{data: make([]byte, 32)}
	end := f.begin()
	defer end(new(error))
	total := 0
	journalBytes = func(n int) { total += n }
	defer func() { journalBytes = nil }()
	f.journal(5, 0)
	f.journal(5, -3)
	if total != 0 || len(f.tx.covered) != 0 || len(f.tx.undo) != 0 {
		t.Fatalf("journaled %d bytes, %d spans, %d records for empty ranges", total, len(f.tx.covered), len(f.tx.undo))
	}
}

// An edit that panics after it has written something is rolled back, and the
// panic goes on. Every editing method must show it on at least one image: this
// is the test that fails when a method loses its transaction opener, whether or
// not a refusal can follow one of its writes.
func TestPanicInTheMiddleOfAnEditIsRolledBack(t *testing.T) {
	type boom struct{}
	covered := map[string]int{}
	methods := editingMethods(t)
	for in, img := range txImages() {
		for en, ed := range txEdits() {
			f, err := Parse(bytes.Clone(img))
			if err != nil {
				t.Fatal(err)
			}
			writes := 0
			afterWrite = func() {
				if writes++; writes == 1 {
					panic(boom{})
				}
			}
			var rec any
			func() {
				defer func() { rec = recover() }()
				ed(f)
			}()
			afterWrite = nil
			if rec == nil {
				continue // the edit wrote nothing, or was refused first
			}
			if _, ok := rec.(boom); !ok {
				t.Fatalf("%s/%s: another panic: %v", in, en, rec)
			}
			covered[methodOf(methods, en)]++
			want, _ := Parse(bytes.Clone(img))
			if f.tx != nil || !reflect.DeepEqual(f, want) {
				t.Errorf("%s/%s: a panic after a write left the half edit (transaction open %v, bytes equal %v)", in, en, f.tx != nil, bytes.Equal(f.data, want.data))
			}
		}
	}
	for _, m := range methods {
		if covered[m] == 0 {
			t.Errorf("File.%s never wrote before the injected panic on any image: its opener is untested", m)
		}
	}
}

func editingMethods(t *testing.T) []string {
	t.Helper()
	ft := reflect.TypeOf(&File{})
	changes := reflect.TypeOf([]Change(nil))
	var ms []string
	for i := 0; i < ft.NumMethod(); i++ {
		if m := ft.Method(i); m.Type.NumOut() == 2 && m.Type.Out(0) == changes {
			ms = append(ms, m.Name)
		}
	}
	return ms
}

// methodOf is the method a txEdits row exercises: the longest method name that
// the row name starts with.
func methodOf(methods []string, row string) string {
	best := ""
	for _, m := range methods {
		if strings.HasPrefix(row, m) && len(m) > len(best) {
			best = m
		}
	}
	return best
}

// Complement, at the source: every exported File method that edits opens a
// transaction itself (defer f.begin()(&err), or f.atomic around its body).
func TestEveryEditingMethodOpensATransaction(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]bool{}
	for _, m := range editingMethods(t) {
		methods[m] = false
	}
	fset := token.NewFileSet()
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || fd.Body == nil {
				continue
			}
			if _, edits := methods[fd.Name.Name]; !edits {
				continue
			}
			opens := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.DeferStmt:
					// defer f.begin()(&err)
					if call, ok := x.Call.Fun.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "begin" {
							opens = true
						}
					}
				case *ast.CallExpr:
					// f.atomic(...), or the delegation to another editing method
					// (ShrinkRpath is ShrinkRpathForce with force off).
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
						if _, edits := methods[sel.Sel.Name]; (edits && sel.Sel.Name != fd.Name.Name) || sel.Sel.Name == "atomic" {
							opens = true
						}
					}
				}
				return true
			})
			methods[fd.Name.Name] = opens
			if !opens {
				t.Errorf("%s: File.%s edits and opens no transaction", e.Name(), fd.Name.Name)
			}
		}
	}
	if len(methods) < 14 {
		t.Fatalf("only %d editing methods found", len(methods))
	}
}
