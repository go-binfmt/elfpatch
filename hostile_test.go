package elfpatch

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

var hle = binary.LittleEndian

type hsh struct {
	typ, link, name uint32
	off, size       uint64
}

// hostileELF appends to a valid shared object (64-bit little-endian) one
// string of 'a's with no end but its last byte, one table, and the k section
// headers that point the table at the string: n bytes in all. kind picks the
// table: "control" (an unrelated section type), "dynsym" (a symbol table of
// zeros, every name offset 0), "verneed" (k records sharing one chain), "both"
// (a Verneed and a Verdef). Every reference of every table names the whole
// string, so a verifier that reads the string once per reference spends time
// in proportion to references x string length, from a file of that many bytes.
func hostileELF(kind string, n, k int) []byte {
	return hostileELFWith(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
		Rpath: "/x", Notes: true,
	}, kind, n, k)
}

// hostileELFWith is hostileELF over a file built from spec. The kind
// "shiftsymtab" is "symtab" with each header 24 bytes (one symbol) after the
// one before it, so that no two headers are identical but all overlap.
func hostileELFWith(spec elfgen.LSpec, kind string, n, k int) []byte {
	out := elfgen.BuildLayout(spec)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	shoff := hle.Uint64(out[40:])
	num := int(hle.Uint16(out[60:]))
	old := bytes.Clone(out[shoff : shoff+uint64(num)*64])
	tab := uint32(num) // index of the string table
	room := n - len(out) - 64*(num+1+k)
	chain := func(def bool, m int) []byte {
		rec, aux := 16, 16
		if def {
			rec, aux = 20, 8
		}
		b := make([]byte, rec*m+aux*m)
		for i := 0; i < m; i++ {
			r, next := rec*i, uint32(rec)
			if i == m-1 {
				next = 0
			}
			if def {
				hle.PutUint16(b[r+6:], uint16(m))
				hle.PutUint32(b[r+12:], uint32(rec*m-r))
				hle.PutUint32(b[r+16:], next)
			} else {
				hle.PutUint16(b[r+2:], uint16(m))
				hle.PutUint32(b[r+8:], uint32(rec*m-r))
				hle.PutUint32(b[r+12:], next)
			}
		}
		for j := 0; j < m; j++ {
			next := uint32(aux)
			if j == m-1 {
				next = 0
			}
			hle.PutUint32(b[rec*m+aux*j+aux-4:], next)
		}
		return b
	}
	m := int(math.Sqrt(float64(n))) - 1
	var typs []uint32
	var tables [][]byte
	// The kinds that name sections with a long string: the section name table
	// gets one more name of 'a's, which the k headers name from its start
	// ("dynsymname", "longname") or from k offsets into it ("distinctnames").
	names := kind == "dynsymname" || kind == "longname" || kind == "distinctnames"
	switch kind {
	case "control", "dynsym", "symtab", "shiftsymtab":
		typs = []uint32{shtDynsym}
		switch kind {
		case "control":
			typs[0] = 1
		case "symtab", "shiftsymtab":
			typs[0] = shtSymtab
		}
		tables = [][]byte{make([]byte, room/2/24*24)}
	case "dynsymname":
		typs, tables = []uint32{shtDynsym}, [][]byte{make([]byte, 4096*24)}
	case "longname":
		typs, tables = []uint32{shtDynsym}, [][]byte{make([]byte, room/3/24*24)}
	case "distinctnames", "tiny":
		typs, tables = []uint32{1}, [][]byte{make([]byte, 24)}
	case "verneed":
		typs, tables = []uint32{shtVerneedType}, [][]byte{chain(false, m)}
	case "both":
		typs, tables = []uint32{shtVerneedType, 0x6ffffffd}, [][]byte{chain(false, m), chain(true, m)}
	default:
		panic("hostileELF: unknown kind " + kind)
	}
	used := 0
	for _, t := range tables {
		used += len(t)
	}
	slen := (room - used - 64) / 8 * 8
	longName := 0
	if names {
		longName, slen = slen-8, 8
	}
	body := append(bytes.Repeat([]byte{'a'}, slen-1), 0)
	extra := []hsh{{typ: 3, off: uint64(len(out)), size: uint64(slen)}}
	out = append(out, body...)
	nameBase := uint32(0)
	if names {
		// a copy of the section name table with the long name appended, which
		// the header of the table now describes
		e := old[int(hle.Uint16(out[62:]))*64:]
		o, sz := hle.Uint64(e[24:]), hle.Uint64(e[32:])
		nt := append(bytes.Clone(out[o:o+sz]), bytes.Repeat([]byte{'a'}, longName-1)...)
		nt = append(nt, 0)
		for len(nt)%8 != 0 {
			nt = append(nt, 0)
		}
		hle.PutUint64(e[24:], uint64(len(out)))
		hle.PutUint64(e[32:], uint64(len(nt)))
		nameBase = uint32(sz)
		out = append(out, nt...)
	}
	for i, t := range tables {
		off := uint64(len(out))
		out = append(out, t...)
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
		reps := 1
		if i == 0 {
			reps = k
		}
		for r := 0; r < reps; r++ {
			nm := uint32(0)
			switch kind {
			case "dynsymname", "longname":
				nm = nameBase
			case "distinctnames":
				nm = nameBase + uint32(r)
			}
			h := hsh{typ: typs[i], link: tab, name: nm, off: off, size: uint64(len(t))}
			if kind == "shiftsymtab" {
				// header r starts r symbols in and ends where the table ends
				h.off += 24 * uint64(r)
				h.size -= 24 * uint64(r)
			}
			extra = append(extra, h)
		}
	}
	hle.PutUint64(out[40:], uint64(len(out)))
	hle.PutUint16(out[60:], uint16(num+len(extra)))
	out = append(out, old...)
	for _, e := range extra {
		h := make([]byte, 64)
		hle.PutUint32(h[0:], e.name)
		hle.PutUint32(h[4:], e.typ)
		hle.PutUint64(h[24:], e.off)
		hle.PutUint64(h[32:], e.size)
		hle.PutUint32(h[40:], e.link)
		hle.PutUint64(h[48:], 1)
		out = append(out, h...)
	}
	return out
}

// hostileCases are the documents of the reviews of #31 and #35: 1 MiB of
// version chains over one long string; 256 KiB of symbol tables seen through
// 1024 overlapping section headers; 1 MiB of 110 dynsym headers over one
// 4096-symbol table, all named by one long section name (the sort compared
// that name once per reference); 8192 and 32000 overlapping SHT_SYMTAB headers
// (compared before any budget existed); and 8192 headers with distinct long
// names (refused at load).
var hostileCases = []struct {
	name string
	kind string
	n, k int
}{
	{"verneed 1MiB", "verneed", 1 << 20, 1024},
	{"both 1MiB", "both", 1 << 20, 1024},
	{"dynsym 256KiB x1024", "dynsym", 256 << 10, 1024},
	{"dynsym long section name 1MiB 110x4096", "dynsymname", 1 << 20, 110},
	{"symtab 1MiB x8192", "symtab", 1 << 20, 8192},
	{"symtab 4MiB x32000", "symtab", 4 << 20, 32000},
	{"dynsym 16MiB x1024", "dynsym", 16 << 20, 1024},
	{"distinct long names 1MiB x8192", "distinctnames", 1 << 20, 8192},
	{"shifted symtab 1MiB x8192", "shiftsymtab", 1 << 20, 8192},
	{"shifted symtab 4MiB x32000", "shiftsymtab", 4 << 20, 32000},
}

// A valid file with one long section name (about 10 KB) and a symbol table,
// which the verifier reads through one header, is accepted: the floor and the
// name charge refuse a hostile ratio, not a long name.
func TestLongSectionNameIsAccepted(t *testing.T) {
	img := hostileELF("longname", 32<<10, 1)
	p := filepath.Join(t.TempDir(), "x.so")
	if err := os.WriteFile(p, img, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{}); err != nil {
		t.Fatalf("a valid long-named file was refused: %v", err)
	}
}

// A hostile document is refused by SetRpath, through the public API, and the
// file is left as it was. (The cost is bounded by the budget, not by a timer:
// the budget refuses before the work is done.)
func TestHostileDocumentIsRefusedBySetRpath(t *testing.T) {
	for _, c := range hostileCases {
		t.Run(c.name, func(t *testing.T) {
			img := hostileELF(c.kind, c.n, c.k)
			p := filepath.Join(t.TempDir(), "x.so")
			if err := os.WriteFile(p, img, 0o755); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{})
			t.Logf("refused after %v", time.Since(start))
			wantMsg(t, err, ErrVerify, "budget")
			after, rerr := os.ReadFile(p)
			if rerr != nil || !bytes.Equal(after, img) {
				t.Fatalf("the refused file changed (read error %v)", rerr)
			}
		})
	}
}
