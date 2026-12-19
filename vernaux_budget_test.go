package elfpatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// sharedDefChain is sharedChain for DT_VERDEF: k Verdef records (20 bytes), each
// claiming the same k Verdaux (8 bytes).
func sharedDefChain(k int) *File {
	const base = 16
	data := make([]byte, base+28*k)
	auxAt := base + 20*k
	for i := 0; i < k; i++ {
		vd := base + 20*i
		binary.LittleEndian.PutUint16(data[vd+6:], uint16(k))         // vd_cnt
		binary.LittleEndian.PutUint32(data[vd+12:], uint32(auxAt-vd)) // vd_aux: the one chain
		if i < k-1 {
			binary.LittleEndian.PutUint32(data[vd+16:], 20) // vd_next
		}
		if i < k-1 {
			binary.LittleEndian.PutUint32(data[auxAt+8*i+4:], 8) // vda_next
		}
	}
	return &File{
		Class: 64, Order: binary.LittleEndian, data: data, hasStr: true, strLen: 1,
		progs: []prog{{typ: ptLoad, off: 0, vaddr: 0, filesz: uint64(len(data))}},
		dyn:   []dynEnt{{tag: dtVerdef, val: base}, {tag: dtVerdefN, val: uint64(k)}},
	}
}

// Total visits of the auxiliary entries are bounded by the size of the file,
// counted, not timed: k records over one chain of k entries is k*k visits from a
// file of about 32k bytes. Visiting each entry once would be wrong (vn_cnt may
// differ between records sharing a chain), so the walk is cut at the bound.
func TestVersionChainVisitsAreBounded(t *testing.T) {
	type walker struct {
		name  string
		build func(k int) *File
		walk  func(f *File, k int, fn func(uint64)) error
		entry int // bytes of one auxiliary entry
	}
	for _, w := range []walker{
		{"Verneed", sharedChain, func(f *File, k int, fn func(uint64)) error { return f.walkVer(16, uint64(k), fn) }, 16},
		{"Verdef", sharedDefChain, func(f *File, k int, fn func(uint64)) error { return f.walkDef(16, uint64(k), fn) }, 8},
	} {
		t.Run(w.name, func(t *testing.T) {
			for _, k := range []int{100, 1000, 5000} {
				f := w.build(k)
				calls := 0
				err := w.walk(f, k, func(uint64) { calls++ })
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("k=%d: err %v, want ErrCorrupt", k, err)
				}
				// every record delivers one name (Verneed only) and every
				// visited entry one: the entries are cut at the file size.
				if limit := len(f.data) + k; calls > limit {
					t.Fatalf("k=%d: %d names delivered from a %d-byte file, limit %d", k, calls, len(f.data), limit)
				}
				if calls < len(f.data) {
					t.Fatalf("k=%d: only %d names delivered before the refusal; the bound is %d", k, calls, len(f.data))
				}
			}
			// A small shared chain is accepted, every visit delivered.
			f := w.build(4)
			calls := 0
			if err := w.walk(f, 4, func(uint64) { calls++ }); err != nil {
				t.Fatal(err)
			}
			want := 16
			if w.name == "Verneed" {
				want += 4
			}
			if calls != want {
				t.Fatalf("%d names delivered, want %d", calls, want)
			}
		})
	}
}

// The bound sits at one visit per byte of the file: sharedChain(32) makes 1024
// visits from a 1040-byte file and is accepted, sharedChain(33) makes 1089 from
// 1072 and is refused (sharedDefChain: 28 accepted, 29 refused). A legitimate table needs one visit per 8 bytes at most.
func TestVernauxBoundIsOneVisitPerByte(t *testing.T) {
	for _, tc := range []struct {
		k  int
		ok bool
	}{{32, true}, {33, false}} {
		f := sharedChain(tc.k)
		err := f.walkVer(16, uint64(tc.k), func(uint64) {})
		if (err == nil) != tc.ok {
			t.Fatalf("k=%d, %d bytes: err %v, accepted %v", tc.k, len(f.data), err, tc.ok)
		}
	}
	for _, tc := range []struct {
		k  int
		ok bool
	}{{28, true}, {29, false}} {
		f := sharedDefChain(tc.k)
		err := f.walkDef(16, uint64(tc.k), func(uint64) {})
		if (err == nil) != tc.ok {
			t.Fatalf("Verdef k=%d, %d bytes: err %v, accepted %v", tc.k, len(f.data), err, tc.ok)
		}
	}
}

// Whatever the entry points at, a walk delivers at most one name per record plus
// one per byte of the file, and never panics.
func FuzzVersionChains(f *testing.F) {
	f.Add(sharedChain(3).data, uint16(3))
	f.Add(sharedChain(40).data, uint16(40))
	f.Add(sharedDefChain(3).data, uint16(3))
	f.Add(bytes.Repeat([]byte{1}, 64), uint16(5))
	f.Fuzz(func(t *testing.T, data []byte, num uint16) {
		for _, class := range []int{32, 64} {
			h := &File{Class: class, Order: binary.LittleEndian, data: data,
				progs: []prog{{typ: ptLoad, filesz: uint64(len(data))}}}
			for i, walk := range []func(func(uint64)) error{
				func(fn func(uint64)) error { return h.walkVer(0, uint64(num), fn) },
				func(fn func(uint64)) error { return h.walkDef(0, uint64(num), fn) },
			} {
				calls := 0
				_ = walk(func(uint64) { calls++ })
				if limit := len(data) + int(num); calls > limit {
					t.Fatalf("walker %d: %d names from %d bytes and %d records", i, calls, len(data), num)
				}
			}
		}
	})
}
