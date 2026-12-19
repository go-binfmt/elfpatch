package elfpatch

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

var hle = binary.LittleEndian

type hsh struct {
	typ, link uint32
	off, size uint64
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
	out := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6"},
		Rpath: "/x", Notes: true,
	})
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
	switch kind {
	case "control", "dynsym":
		typs = []uint32{shtDynsym}
		if kind == "control" {
			typs[0] = 1
		}
		tables = [][]byte{make([]byte, room/2/24*24)}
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
	body := append(bytes.Repeat([]byte{'a'}, slen-1), 0)
	extra := []hsh{{3, 0, uint64(len(out)), uint64(slen)}}
	out = append(out, body...)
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
			extra = append(extra, hsh{typs[i], tab, off, uint64(len(t))})
		}
	}
	hle.PutUint64(out[40:], uint64(len(out)))
	hle.PutUint16(out[60:], uint16(num+len(extra)))
	out = append(out, old...)
	for _, e := range extra {
		h := make([]byte, 64)
		hle.PutUint32(h[4:], e.typ)
		hle.PutUint64(h[24:], e.off)
		hle.PutUint64(h[32:], e.size)
		hle.PutUint32(h[40:], e.link)
		hle.PutUint64(h[48:], 1)
		out = append(out, h...)
	}
	return out
}

// hostileCases are the two documents of the review of #31: 1 MiB of version
// chains over one long string, and 256 KiB of symbol tables seen through 1024
// overlapping section headers.
var hostileCases = []struct {
	name string
	kind string
	n, k int
}{
	{"verneed 1MiB", "verneed", 1 << 20, 1024},
	{"both 1MiB", "both", 1 << 20, 1024},
	{"dynsym 256KiB x1024", "dynsym", 256 << 10, 1024},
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
			_, err := SetRpath(p, "/"+strings.Repeat("z", 300), false, Options{})
			wantMsg(t, err, ErrVerify, "budget")
			after, rerr := os.ReadFile(p)
			if rerr != nil || !bytes.Equal(after, img) {
				t.Fatalf("the refused file changed (read error %v)", rerr)
			}
		})
	}
}
