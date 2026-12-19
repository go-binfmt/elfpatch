package elfpatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// oracleShared is what the per-match version asked of the file: does a
// reference other than the dynamic entries in skip point into [start, start+n),
// or into a longer string that ends at the same NUL. It is written from the
// patchelf rule, apart from the code under test: its own enclosure and its own
// walk of .dynsym, Verneed and Verdef.
func oracleShared(f *File, start, n uint64, skip map[int]bool) (bool, error) {
	if refPasses != nil {
		refPasses()
	}
	lo := start
	if f.hasStr && start <= f.strLen && start+n < f.strLen {
		inner := f.data[f.strOff+start : f.strOff+start+n]
		if bytes.IndexByte(inner, 0) < 0 {
			for lo > 0 && f.data[f.strOff+lo-1] != 0 {
				lo--
			}
		}
	}
	hit := func(r uint64) bool { return r >= lo && r < start+n }
	for i, e := range f.dyn {
		switch e.tag {
		case dtNeeded, dtSoname, dtRpath, dtRunpath, 0x7ffffffd, 0x7fffffff:
			if !skip[i] && hit(e.val) {
				return true, nil
			}
		}
	}
	found := false
	u32 := func(o uint64) uint64 { return uint64(f.Order.Uint32(f.data[o:])) }
	ok := func(o, n uint64) bool { return o+n >= o && o+n <= uint64(len(f.data)) }
	if sym, has := f.dynVal(dtSymtab); has {
		so, mapped := f.vaddrToOff(sym)
		if !mapped {
			return found, errors.New("oracle: DT_SYMTAB unmapped")
		}
		count, err := f.symCount(sym)
		if err != nil {
			return found, err
		}
		ent := uint64(24)
		if f.Class == 32 {
			ent = 16
		}
		if !ok(so, count*ent) {
			return found, errors.New("oracle: .dynsym outside file")
		}
		for i := uint64(0); i < count; i++ {
			found = found || hit(u32(so+i*ent))
		}
	}
	if v, has := f.dynVal(dtVerneed); has {
		num, _ := f.dynVal(dtVerneedN)
		off, mapped := f.vaddrToOff(v)
		if !mapped {
			return found, errors.New("oracle: DT_VERNEED unmapped")
		}
		for i := uint64(0); i < num; i++ {
			if !ok(off, 16) {
				return found, errors.New("oracle: Verneed outside file")
			}
			found = found || hit(u32(off+4))
			cnt, aux, next := uint64(f.Order.Uint16(f.data[off+2:])), u32(off+8), u32(off+12)
			for ao, j := off+aux, uint64(0); j < cnt; j++ {
				if !ok(ao, 16) {
					return found, errors.New("oracle: Vernaux outside file")
				}
				found = found || hit(u32(ao+8))
				if an := u32(ao + 12); an == 0 {
					break
				} else {
					ao += an
				}
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
	if v, has := f.dynVal(dtVerdef); has {
		num, _ := f.dynVal(dtVerdefN)
		off, mapped := f.vaddrToOff(v)
		if !mapped {
			return found, errors.New("oracle: DT_VERDEF unmapped")
		}
		for i := uint64(0); i < num; i++ {
			if !ok(off, 20) {
				return found, errors.New("oracle: Verdef outside file")
			}
			cnt, aux, next := uint64(f.Order.Uint16(f.data[off+6:])), u32(off+12), u32(off+16)
			for ao, j := off+aux, uint64(0); j < cnt; j++ {
				if !ok(ao, 8) {
					return found, errors.New("oracle: Verdaux outside file")
				}
				found = found || hit(u32(ao))
				if an := u32(ao + 4); an == 0 {
					break
				} else {
					ao += an
				}
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
	return found, nil
}

// errKind names an error by what a caller can tell: the oracle words its
// "unreadable table" errors its own way, and both are corruption.
func errKind(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, ErrCorrupt), strings.HasPrefix(err.Error(), "oracle:"):
		return "corrupt"
	case errors.Is(err, ErrAmbiguous):
		return "ambiguous"
	case errors.Is(err, ErrNoSpace):
		return "nospace"
	}
	return "other: " + err.Error()
}

// Files built by elfgen, whose growth succeeds and whose .dynsym and
// .gnu.version_r hold real references (the Verneed names share the DT_NEEDED
// strings, as a linker's do): the linear version must do what the per-match one
// does, byte for byte.
func TestReplaceNeededMatchesOracleOnRealLayouts(t *testing.T) {
	long := "libreplacement-with-a-long-name.so.1"
	for _, class := range []int{64, 32} {
		for _, be := range []bool{false, true} {
			for _, c := range []struct {
				name     string
				spec     elfgen.LSpec
				old, new string
			}{
				{"shared-with-verneed-grows", elfgen.LSpec{Exec: true, Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6", "libc.so.6"}, Verneed: []string{"libm.so.6", "libc.so.6"}, Symbols: []string{"main"}, Notes: true}, "libm.so.6", long},
				{"shared-with-verneed-shorter", elfgen.LSpec{Exec: true, Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6", "libc.so.6"}, Verneed: []string{"libm.so.6", "libc.so.6"}, Symbols: []string{"main"}}, "libm.so.6", "m.so"},
				{"unshared-fits", elfgen.LSpec{Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6", "libc.so.6"}, Symbols: []string{"alpha", "beta"}, Soname: "libx.so"}, "libc.so.6", "c.so"},
				{"unshared-grows", elfgen.LSpec{Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6"}, Symbols: []string{"alpha"}, Rpath: "/a"}, "libm.so.6", long},
				{"absent", elfgen.LSpec{Exec: true, Interp: "/lib/ld.so.1", Needed: []string{"libm.so.6"}, Verneed: []string{"libm.so.6"}}, "libzzz.so", "a.so"},
			} {
				t.Run(fmt.Sprintf("%d-%v-%s", class, be, c.name), func(t *testing.T) {
					c.spec.Class, c.spec.BigEndian = class, be
					img := elfgen.BuildLayout(c.spec)
					// Parse keeps the slice it is given, so each gets its own copy.
					want, got := mustParse(t, bytes.Clone(img)), mustParse(t, bytes.Clone(img))
					wantCs, wantErr := oldReplaceNeeded(want, c.old, c.new)
					gotCs, gotErr := got.ReplaceNeeded(c.old, c.new)
					if errKind(gotErr) != errKind(wantErr) {
						t.Fatalf("err %v, per-match version %v", gotErr, wantErr)
					}
					if !reflect.DeepEqual(gotCs, wantCs) {
						t.Fatalf("changes %v, per-match version %v", gotCs, wantCs)
					}
					if !bytes.Equal(got.data, want.data) {
						t.Fatal("bytes differ from the per-match version")
					}
				})
			}
		}
	}
}

// sharedChain is a file whose version-needed table is k Verneed records, each
// claiming the same k Vernaux (one chain they all reach), so a walk visits k*k
// references however small the file is. .dynstr is "\0libold.so\0" with one
// DT_NEEDED at 1; every Vernaux names offset 0, so nothing shares the string
// and the replacement is written in place.
func sharedChain(k int) *File {
	const base = 16
	data := make([]byte, base+32*k)
	copy(data[1:], "libold.so")
	auxAt := base + 16*k
	for i := 0; i < k; i++ {
		vn := base + 16*i
		binary.LittleEndian.PutUint16(data[vn+2:], uint16(k))        // vn_cnt
		binary.LittleEndian.PutUint32(data[vn+8:], uint32(auxAt-vn)) // vn_aux: the one chain
		if i < k-1 {
			binary.LittleEndian.PutUint32(data[vn+12:], 16) // vn_next
		}
		va := auxAt + 16*i
		if i < k-1 {
			binary.LittleEndian.PutUint32(data[va+12:], 16) // vna_next
		}
	}
	return &File{
		Class: 64, Order: binary.LittleEndian, data: data, hasStr: true, strLen: 11,
		progs: []prog{{typ: ptLoad, off: 0, vaddr: 0, filesz: uint64(len(data))}},
		dyn: []dynEnt{{tag: dtNeeded, val: 1}, {tag: dtVerneed, val: base},
			{tag: dtVerneedN, val: uint64(k)}},
	}
}

// The index must cost memory linear in the file: the k*k references a shared
// chain delivers are a set, not a list. Before the set, a 32 KiB file allocated
// 41.7 MB and a 64 KiB one 160.7 MB (quadruple for double). Such a file is now
// refused (the visits are bounded, see vernaux_budget_test.go); the allocation
// of the refusal is still measured.
func TestReplaceNeededMemoryIsLinear(t *testing.T) {
	for _, k := range []int{500, 1000} {
		f := sharedChain(k)
		size := len(f.data)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		cs, err := f.ReplaceNeeded("libold.so", "libnew.so")
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrCorrupt) || len(cs) != 0 {
			t.Fatalf("k=%d: %d changes, err %v, want ErrCorrupt", k, len(cs), err)
		}
		got := after.TotalAlloc - before.TotalAlloc
		t.Logf("k=%d: %d-byte file, %d references visited, %d bytes allocated", k, size, k*k, got)
		if limit := uint64(8*size + 4096); got > limit {
			t.Fatalf("k=%d: %d bytes allocated for a %d-byte file (limit %d)", k, got, size, limit)
		}
	}
}

// A write into a byte the index read would leave it stale: a .dynsym or a
// version table that overlaps the string being rewritten is refused, as the
// per-match walk (which read the table again after each write) refused it.
func TestReplaceNeededRefusesTablesOverlappingTheString(t *testing.T) {
	build := func() *File {
		data := make([]byte, 128)
		copy(data[40:], "libold.so")
		return &File{Class: 64, Order: binary.LittleEndian, data: data, hasStr: true, strLen: 128,
			progs: []prog{{typ: ptLoad, filesz: 128}}}
	}
	t.Run("dynsym", func(t *testing.T) {
		f := build()
		f.data[104] = 1 // DT_HASH at 100: nchain = 1, so .dynsym is one entry at 36
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 36}, {tag: dtHash, val: 100}}
		before := bytes.Clone(f.data)
		if _, err := f.ReplaceNeeded("libold.so", "a.so"); !errors.Is(err, ErrAmbiguous) {
			t.Fatalf("err %v, want ErrAmbiguous", err)
		}
		if !bytes.Equal(f.data, before) {
			t.Fatal("a refused edit changed the file")
		}
	})
	t.Run("verneed", func(t *testing.T) {
		f := build()
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtVerneed, val: 36}, {tag: dtVerneedN, val: 1}}
		f.data[38], f.data[39] = 0, 0 // vn_cnt = 0: the record is read, no Vernaux follows
		before := bytes.Clone(f.data)
		if _, err := f.ReplaceNeeded("libold.so", "a.so"); !errors.Is(err, ErrAmbiguous) {
			t.Fatalf("err %v, want ErrAmbiguous", err)
		}
		if !bytes.Equal(f.data, before) {
			t.Fatal("a refused edit changed the file")
		}
	})
	// The hash tables that size .dynsym and the dynamic entries themselves are
	// read as well: one lying inside the string is refused too. Big-endian, so
	// that the byte of the string that lands in the read word is its low one.
	bigFile := func() *File {
		data := make([]byte, 4096)
		copy(data[40:], "libold.so")
		return &File{Class: 64, Order: binary.BigEndian, data: data, hasStr: true, strLen: 4096,
			progs: []prog{{typ: ptLoad, filesz: 4096}}}
	}
	refused := func(t *testing.T, f *File) {
		t.Helper()
		before := bytes.Clone(f.data)
		if _, err := f.ReplaceNeeded("libold.so", "a.so"); !errors.Is(err, ErrAmbiguous) {
			t.Fatalf("err %v, want ErrAmbiguous", err)
		}
		if !bytes.Equal(f.data, before) {
			t.Fatal("a refused edit changed the file")
		}
	}
	t.Run("dt_hash", func(t *testing.T) {
		f := bigFile()
		// nchain is read at 37..40, the last byte is the string's first one.
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 1000}, {tag: dtHash, val: 33}}
		refused(t, f)
	})
	t.Run("dt_gnu_hash", func(t *testing.T) {
		f := bigFile()
		// symoffset is read at 37..40; with no bucket it sizes .dynsym.
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 1000}, {tag: dtGnuHash, val: 33}}
		refused(t, f)
	})
	// DT_GNU_HASH at 21: one bucket (read at 37..40), no bloom word, symoffset 0.
	// The bucket's last byte is the string's first, 'l' = 108, the highest
	// symbol, so the chain is read at 41+4*108 = 473 and an odd word ends it:
	// 109 symbols.
	gnu := func() *File {
		f := bigFile()
		f.data[24] = 1
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 1000}, {tag: dtGnuHash, val: 21}}
		return f
	}
	t.Run("gnu_hash_bucket", func(t *testing.T) {
		f := gnu()
		f.data[476] = 1
		refused(t, f)
	})
	t.Run("gnu_hash_chain", func(t *testing.T) {
		f := gnu()
		copy(f.data[473:], "libold.so") // the chain word "libo" is odd: it ends the chain
		f.dyn[0].val = 473
		refused(t, f)
	})
	t.Run("dynamic", func(t *testing.T) {
		f := bigFile()
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40, off: 44}}
		refused(t, f)
	})
	t.Run("apart", func(t *testing.T) {
		// Control: the same table, away from the string, is edited.
		f := build()
		f.data[104] = 1
		f.dyn = []dynEnt{{tag: dtNeeded, val: 40}, {tag: dtSymtab, val: 60}, {tag: dtHash, val: 100}}
		f.data = f.data[:128]
		if _, err := f.ReplaceNeeded("libold.so", "a.so"); err != nil {
			t.Fatal(err)
		}
	})
}
