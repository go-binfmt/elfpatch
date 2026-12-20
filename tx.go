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
// builds its new image once, in the layout, and swaps it in on success.

// txState is the undo record of one running edit.
type txState struct {
	saved   File     // the struct as it was, tx nil
	progs   []prog   // the contents of saved.progs, which edits may change in place
	dyn     []dynEnt // likewise for saved.dyn
	renamed map[string]string
	undo    []undoRec // bytes overwritten in place, oldest first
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

// journal records the bytes about to be overwritten at [off, off+n) of f.data.
func (f *File) journal(off uint64, n int) {
	if f.tx == nil {
		return
	}
	f.tx.undo = append(f.tx.undo, undoRec{data: f.data, off: off, old: slices.Clone(f.data[off : off+uint64(n)])})
}
