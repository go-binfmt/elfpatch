package elfpatch

import (
	"maps"
	"slices"
)

// All-or-nothing edits. Every public editing method opens a transaction with
//
//	defer f.begin()(&err)
//
// and when it returns an error the File is put back as it was: the bytes of the
// image, the parsed headers and dynamic entries, and the bookkeeping the
// verifier reads. A refusal deep inside an edit (a growth that does not fit,
// a second rename that finds no room) therefore cannot leave the first half of
// the edit behind. The mechanism is here, in one place, so that a new edit
// cannot forget it: the one writer of the image (File.write) keeps the undo
// record, and the one method that replaces the image (File.adopt) keeps the
// transaction.
//
// Cost: the undo record holds the bytes an edit overwrote in place (a few
// strings and entries), a copy of the program-header and dynamic-entry
// slices, and a copy of the File struct; never a copy of the image. A growth
// builds its new image once, in the layout, and swaps it in on success. A byte
// is recorded the first time an edit writes it and never again (journal), so
// the record is bounded by the distinct bytes touched, not by the number of
// writes: every write of the image goes through File.write, so no path can
// grow it past that.
//
// A panic that unwinds through an edit rolls the File back too, then goes on.

// txState is the undo record of one running edit.
type txState struct {
	saved   File     // the struct as it was, tx nil
	progs   []prog   // the contents of saved.progs, which edits may change in place
	dyn     []dynEnt // likewise for saved.dyn
	renamed map[string]string
	undo    []undoRec // bytes overwritten in place, oldest first, none twice
	base    *byte     // &data[0] of the image the spans below belong to
	covered []span    // the ranges of that image already in undo, sorted, disjoint
}

// undoRec is the old content of a byte range of an image. data is the image
// that was written, which is not f.data any more once a growth replaced it.
type undoRec struct {
	data []byte
	off  uint64
	old  []byte
}

// begin opens a transaction and returns the function that closes it: given the
// error of the edit, it rolls the File back when there is one. A transaction
// that is already open (an edit that calls another) is left to its owner.
func (f *File) begin() func(*error) {
	if f.tx != nil {
		return func(*error) {}
	}
	t := &txState{
		saved:   *f,
		progs:   slices.Clone(f.progs),
		dyn:     slices.Clone(f.dyn),
		renamed: maps.Clone(f.renamed),
	}
	f.tx = t
	return func(errp *error) {
		f.tx = nil
		if r := recover(); r != nil {
			// A panic the caller may recover must not leave the half edit.
			f.rollback(t)
			panic(r)
		}
		if *errp == nil {
			return
		}
		f.rollback(t)
	}
}

// atomic runs edit as one transaction. It is for an edit that refuses some
// requests before it writes: those return without paying for the transaction.
func (f *File) atomic(edit func() ([]Change, error)) (cs []Change, err error) {
	defer f.begin()(&err)
	return edit()
}

// rollback undoes the transaction t.
func (f *File) rollback(t *txState) {
	for i := len(t.undo) - 1; i >= 0; i-- {
		r := t.undo[i]
		copy(r.data[r.off:], r.old)
	}
	*f = t.saved
	// f.interp and f.dynProg point into the program headers, so these are
	// restored in place, in the arrays the saved slices still share.
	copy(f.progs, t.progs)
	copy(f.dyn, t.dyn)
	f.renamed = t.renamed
}

// journal records the bytes about to be overwritten at [off, off+n) of f.data,
// except the ones an earlier write of this edit already recorded: the first
// record of a byte holds the value it had when the edit began, which is the one
// to restore, so a later write of the same byte needs none. The journal of an
// edit therefore never holds more than the distinct bytes it touched (at most
// the size of the image), however many times it rewrites them; an edit that
// shifts a table down once per match is no longer quadratic in memory.
func (f *File) journal(off uint64, n int) {
	if f.tx == nil {
		return
	}
	if n <= 0 {
		return
	}
	t := f.tx
	if len(f.data) == 0 || t.base != &f.data[0] {
		// The image is another one (a growth swapped it in): its spans are its own.
		t.base = nil
		if len(f.data) > 0 {
			t.base = &f.data[0]
		}
		t.covered = t.covered[:0]
	}
	lo, hi := off, off+uint64(n)
	// The first span that ends after lo; the spans are sorted and disjoint.
	i, _ := slices.BinarySearchFunc(t.covered, lo, func(s span, x uint64) int {
		if s.hi <= x {
			return -1
		}
		return 1
	})
	// Record the gaps of [lo, hi) between the spans, then merge them all in one.
	cur := lo
	j := i
	for ; j < len(t.covered) && t.covered[j].lo < hi; j++ {
		if s := t.covered[j]; s.lo > cur {
			t.record(f.data, cur, s.lo)
		}
		cur = max(cur, t.covered[j].hi)
	}
	if cur < hi {
		t.record(f.data, cur, hi)
	}
	newLo, newHi := lo, hi
	if i < j {
		newLo = min(newLo, t.covered[i].lo)
		newHi = max(newHi, t.covered[j-1].hi)
	}
	t.covered = slices.Replace(t.covered, i, j, span{newLo, newHi})
}

// record keeps a copy of the bytes [lo, hi) of data.
func (t *txState) record(data []byte, lo, hi uint64) {
	t.undo = append(t.undo, undoRec{data: data, off: lo, old: slices.Clone(data[lo:hi])})
	if journalBytes != nil {
		journalBytes(int(hi - lo))
	}
}

// journalBytes is a test seam: it is told the size of every range the journal
// copies, so a test can bound the bytes an edit journals without a clock.
var journalBytes func(n int)

// span is a range of bytes of the image the journal already holds.
type span struct{ lo, hi uint64 }
