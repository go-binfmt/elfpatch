package elfpatch

import (
	"encoding/binary"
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
	return proportional(l)
}

// proportional gives l the budget of its size alone, refBudgetFactor per byte
// and no floor, so that a test can pin the budget to the unit with a small
// image: a floor of a million units would make every such image pass.
func proportional(l *layout) *layout {
	n := uint64(len(l.data)) * refBudgetFactor
	l.bud = &refBudget{left: n, max: n}
	return l
}

// TestVerifierVersionBudgets pins the budget of collectStrings to the unit:
// refBudgetFactor per byte of the image, a reference costing refCost plus its
// string and its NUL, a version record costing refCost. The layouts name a
// 3-byte string, so a reference costs refCost+4. The last visit count that fits
// passes and the next is refused, for Verneed (whose records also name a file)
// and for Verdef, and the budget is one per document, not per section.
func TestVerifierVersionBudgets(t *testing.T) {
	const k, m = 40, 40
	for _, def := range []bool{false, true} {
		name, perRecord := "Verneed", uint64(2*refCost+4) // vn_file + the record
		if def {
			name, perRecord = "Verdef", refCost
		}
		t.Run(name, func(t *testing.T) {
			n := uint64(len(budgetLayout(def, k, m, 0, 1).data))
			budget := refBudgetFactor * n
			max := int((budget - k*perRecord) / (refCost + 4)) // the last count that fits
			if max+1 > k*m {
				t.Fatalf("test setup: %d visits need more than %d", max+1, k*m)
			}
			at := budgetLayout(def, k, m, max, 1)
			if err := at.run(func() { collectStrings(at) }); err != nil {
				t.Fatalf("%d visits in %d bytes: %v", max, n, err)
			}
			over := budgetLayout(def, k, m, max+1, 1)
			err := over.run(func() { collectStrings(over) })
			wantMsg(t, err, ErrVerify, "verification budget")
			// two overlapping sections each within the budget, together over it
			half := budgetLayout(def, k, m, max/2+1, 1)
			if err := half.run(func() { collectStrings(half) }); err != nil {
				t.Fatalf("one section of %d visits: %v", max/2+1, err)
			}
			two := budgetLayout(def, k, m, max/2+1, 2)
			wantMsg(t, two.run(func() { collectStrings(two) }), ErrVerify, "verification budget")
		})
	}
}

// Every kind of reference is charged: a symbol table of zeros names string 0
// once per entry, so k entries over a long string cost k*(refCost+len+1), and
// the references held stay in proportion to the file.
func TestVerifierChargesSymbolReferences(t *testing.T) {
	const pre, ent = 100, 24
	run := func(entries, sections int) error {
		data := make([]byte, pre+entries*ent)
		for i := 0; i < pre-1; i++ {
			data[i] = 'a'
		}
		l := proportional(&layout{class: 64, order: binary.LittleEndian, data: data, names: []byte{0}})
		l.sh = []shdr{{}, {typ: 3, off: 0, size: pre}}
		for s := 0; s < sections; s++ {
			l.sh = append(l.sh, shdr{typ: shtDynsym, link: 1, off: pre, size: uint64(entries * ent)})
		}
		return l.run(func() { collectStrings(l) })
	}
	// 100 entries over a 100-byte string: a file of 2500 bytes, a budget of
	// 20000, 116 per reference, so 100 references fit once and not twice.
	const entries = 100
	if err := run(entries, 1); err != nil {
		t.Fatalf("one section: %v", err)
	}
	wantMsg(t, run(entries, 2), ErrVerify, "verification budget")
}
