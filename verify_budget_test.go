package elfpatch

import (
	"encoding/binary"
	"strings"
	"testing"
)

// budgetLayout builds a layout whose version section has k records sharing one
// chain of m auxiliary entries; the records' counts add up to total, so the
// verifier visits exactly total auxiliary entries. sections is how many section
// headers point at that same section (they overlap). The budget of the verifier
// is len(data), which the layout returns.
func budgetLayout(def bool, k, m, total, sections int) *layout {
	return budgetLayoutStr(def, k, m, total, sections, 4)
}

// budgetLayoutStr is budgetLayout with a string table of pre bytes: the first
// pre-1 are 'a', then a NUL, so that every name offset 0 names one long string.
func budgetLayoutStr(def bool, k, m, total, sections, pre int) *layout {
	rec, aux := 16, 16
	if def {
		rec, aux = 20, 8
	}
	o := binary.LittleEndian
	data := make([]byte, pre+rec*k+aux*m) // data[0:pre] is the string table
	for i := 0; i < pre-1; i++ {
		data[i] = 'a'
	}
	sec := data[pre:]
	chain := rec * k
	left := total
	for i := 0; i < k; i++ {
		r := sec[rec*i:]
		cnt := min(m, left)
		left -= cnt
		next := uint32(rec)
		if i == k-1 {
			next = 0
		}
		if def {
			o.PutUint16(r[6:], uint16(cnt))
			o.PutUint32(r[12:], uint32(chain-rec*i))
			o.PutUint32(r[16:], next)
		} else {
			o.PutUint16(r[2:], uint16(cnt))
			o.PutUint32(r[8:], uint32(chain-rec*i))
			o.PutUint32(r[12:], next)
		}
	}
	for j := 0; j < m; j++ {
		a := sec[chain+aux*j:]
		next := uint32(aux)
		if j == m-1 {
			next = 0
		}
		if def {
			o.PutUint32(a[4:], next)
		} else {
			o.PutUint32(a[12:], next)
		}
	}
	typ := uint32(shtVerneedType)
	if def {
		typ = 0x6ffffffd
	}
	l := &layout{class: 64, order: o, data: data, names: []byte{0}}
	l.sh = []shdr{{}, {typ: 3, off: 0, size: uint64(pre)}}
	for s := 0; s < sections; s++ {
		l.sh = append(l.sh, shdr{typ: typ, link: 1, off: uint64(pre), size: uint64(len(sec))})
	}
	return l
}

// TestVerifierVersionBudgets pins the budget of collectStrings: one visit per
// byte of the image, so exactly len(data) visits pass and one more is refused,
// for Verneed and for Verdef, and the budget is one per document, not per
// section.
func TestVerifierVersionBudgets(t *testing.T) {
	for _, def := range []bool{false, true} {
		name, what := "Verneed", "Vernaux"
		if def {
			name, what = "Verdef", "Verdaux"
		}
		const k, m = 40, 40
		n := len(budgetLayout(def, k, m, 0, 1).data)
		t.Run(name, func(t *testing.T) {
			if n > k*m {
				t.Fatalf("test setup: %d bytes need more than %d visits", n, k*m)
			}
			at := budgetLayout(def, k, m, n, 1)
			if err := at.run(func() { collectStrings(at) }); err != nil {
				t.Fatalf("%d visits in %d bytes: %v", n, n, err)
			}
			over := budgetLayout(def, k, m, n+1, 1)
			wantMsg(t, over.run(func() { collectStrings(over) }), ErrVerify, "more than")
			if err := over.run(func() { collectStrings(over) }); err == nil || !strings.Contains(err.Error(), what) {
				t.Fatalf("the refusal does not name %s: %v", what, err)
			}
			// two overlapping sections each within the budget, together over it
			half := budgetLayout(def, k, m, n/2+1, 1)
			if err := half.run(func() { collectStrings(half) }); err != nil {
				t.Fatalf("one section of %d visits: %v", n/2+1, err)
			}
			two := budgetLayout(def, k, m, n/2+1, 2)
			wantMsg(t, two.run(func() { collectStrings(two) }), ErrVerify, "more than")
		})
	}
}
