package elfpatch

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The index marks every byte it read, and a rewrite touching one of them is
// refused. These pin how wide each mark is, from both sides: a table whose last
// read byte is the first byte of the string is refused, one that ends just
// before it is edited. A mark one byte too short misses the first; one too wide
// refuses the second. The string "libold.so\0" starts at 40.
func TestReplaceNeededMarkWidths(t *testing.T) {
	build := func(class int) *File {
		data := make([]byte, 4096)
		copy(data[40:], "libold.so")
		return &File{Class: class, Order: binary.BigEndian, data: data, hasStr: true, strLen: 4096,
			progs: []prog{{typ: ptLoad, filesz: 4096}}}
	}
	// dyn is the layout of one case: how to place a table whose last byte is at
	// the string's first (tail) or the byte before it (clear).
	for _, tc := range []struct {
		name  string
		class int
		set   func(f *File, last uint64) // places the table so that it ends at last
	}{
		{"dynamic entry 64-bit, 16 bytes", 64, func(f *File, last uint64) {
			f.dyn = []dynEnt{{tag: dtNeeded, val: 40, off: last + 1 - 16}}
		}},
		{"dynamic entry 32-bit, 8 bytes", 32, func(f *File, last uint64) {
			f.dyn = []dynEnt{{tag: dtNeeded, val: 40, off: last + 1 - 8}}
		}},
		{"DT_GNU_HASH header, 12 bytes", 64, func(f *File, last uint64) {
			h := last + 1 - 12
			f.data[h+7] = 1 // symoffset 1, no bucket: the table ends at the header
			f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 1000}, {tag: dtGnuHash, val: h}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := build(tc.class)
			tc.set(f, 40)
			before := bytes.Clone(f.data)
			_, err := f.ReplaceNeeded("libold.so", "a.so")
			wantMsg(t, err, ErrAmbiguous, "hash table, or the dynamic section, overlaps")
			if !bytes.Equal(f.data, before) {
				t.Fatal("a refused edit changed the file")
			}
			g := build(tc.class)
			tc.set(g, 39)
			cs, err := g.ReplaceNeeded("libold.so", "a.so")
			if err != nil || len(cs) == 0 {
				t.Fatalf("a table ending just before the string: %d changes, err %v", len(cs), err)
			}
		})
	}
}
