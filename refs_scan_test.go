package elfpatch

import (
	"bytes"
	"testing"
)

// refsInto looks for a reference to a string that contains the range, and must
// do so in one scan of .dynstr, not one per reference: many references to a
// long string that ends before the range (an untrusted file can carry
// thousands) used to cost references x string length. The work is counted by
// the refsScanned seam, so no clock is involved.
func TestRefsIntoScansOnce(t *testing.T) {
	const long, refs = 1 << 16, 2000
	// "\0" + long NUL-free string + "\0" + "/y\0": the range is "/y".
	str := append([]byte{0}, bytes.Repeat([]byte{'a'}, long)...)
	str = append(str, 0, '/', 'y', 0, 0)
	f := &File{data: str, hasStr: true, strOff: 0, strLen: uint64(len(str))}
	for i := 0; i < refs; i++ {
		f.dyn = append(f.dyn, dynEnt{tag: dtNeeded, val: 1})
	}
	start, n := uint64(long+2), uint64(2)

	var scanned int
	t.Cleanup(func() { refsScanned = nil })
	refsScanned = func(k int) { scanned += k }
	shared, err := f.refsInto(start, n, nil)
	if err != nil || shared {
		t.Fatalf("shared %v, err %v: the references end at another NUL", shared, err)
	}
	if scanned == 0 {
		t.Fatal("nothing scanned: the scan no longer goes through the refsScanned seam")
	}
	if scanned > 2*len(str) {
		t.Fatalf("%d bytes scanned for %d references to a %d-byte string: more than one pass over %d bytes", scanned, refs, long, len(str))
	}

	// A reference into the enclosing string is still found, with the same bound.
	f.dyn = append(f.dyn, dynEnt{tag: dtNeeded, val: 1})
	f.data = append([]byte(nil), str...)
	f.data[long+1] = 'b' // no NUL between the string and the range any more
	scanned = 0
	shared, err = f.refsInto(start, n, nil)
	if err != nil || !shared {
		t.Fatalf("shared %v, err %v: the string reaching the range holds a reference", shared, err)
	}
	if scanned == 0 {
		t.Fatal("nothing scanned: the scan no longer goes through the refsScanned seam")
	}
	if scanned > 2*len(str) {
		t.Fatalf("%d bytes scanned, more than one pass over %d bytes", scanned, len(str))
	}
}
