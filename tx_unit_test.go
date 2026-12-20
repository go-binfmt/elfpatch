package elfpatch

import (
	"bytes"
	"errors"
	"testing"
)

func txUnitFile() *File {
	return &File{data: []byte("0123456789"), dyn: []dynEnt{{tag: dtNeeded, val: 1}}}
}

// A transaction opened inside another is left to its owner: its failure does
// not roll back, and it does not replace the outer undo record.
func TestNestedTransactionIsLeftToItsOwner(t *testing.T) {
	f := txUnitFile()
	outer := f.begin()
	open := f.tx
	f.dyn[0].val = 7
	inner := f.begin()
	if f.tx != open {
		t.Fatal("the inner begin replaced the transaction")
	}
	boom := errors.New("boom")
	inner(&boom)
	if f.tx != open || f.dyn[0].val != 7 {
		t.Fatalf("the inner failure rolled back: tx %v, val %d", f.tx != nil, f.dyn[0].val)
	}
	outer(&boom)
	if f.tx != nil || f.dyn[0].val != 1 {
		t.Fatalf("the outer failure did not roll back: tx %v, val %d", f.tx != nil, f.dyn[0].val)
	}
}

// A transaction that ends without an error keeps the edit and closes.
func TestSuccessfulTransactionKeepsTheEdit(t *testing.T) {
	f := txUnitFile()
	end := f.begin()
	f.dyn[0].val = 7
	f.write(2, []byte("ab"))
	var nilErr error
	end(&nilErr)
	if f.tx != nil || f.dyn[0].val != 7 || !bytes.Equal(f.data, []byte("01ab456789")) {
		t.Fatalf("the edit was undone: tx %v, val %d, data %q", f.tx != nil, f.dyn[0].val, f.data)
	}
}

// A failed transaction restores the bytes it wrote, and journal records
// nothing outside a transaction.
func TestJournalRecordsOnlyInATransaction(t *testing.T) {
	f := txUnitFile()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("journal outside a transaction panicked: %v", r)
			}
		}()
		f.journal(0, 2) // no transaction: nothing to record
	}()
	f.write(0, []byte("zz"))
	if !bytes.Equal(f.data, []byte("zz23456789")) {
		t.Fatalf("data %q", f.data)
	}
	end := f.begin()
	f.write(4, []byte("QQ"))
	if n := len(f.tx.undo); n != 1 {
		t.Fatalf("%d undo records, want 1", n)
	}
	boom := errors.New("boom")
	end(&boom)
	if !bytes.Equal(f.data, []byte("zz23456789")) {
		t.Fatalf("data after rollback %q", f.data)
	}
}
