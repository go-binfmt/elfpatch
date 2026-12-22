package elfpatch

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
)

// renameOwned reports whether, after RenameDynamicSymbols, section s of l is
// judged by checkRename and not by the generic comparison: the symbol table,
// .gnu.version, both hash tables and the relocations that name symbols.
func renameOwned(l *layout, s shdr) bool {
	switch s.typ {
	case shtDynsym, shtGNUVersym, shtHash, shtGNUHash:
		return true
	case shtRel, shtRela:
		return int(s.link) < len(l.sh) && l.sh[s.link].typ == shtDynsym
	}
	return false
}

// dynsymKeys describes every .dynsym entry of l by a string that holds all the
// fields that must survive a rename (name after the rename, info, other,
// section index mapped through pair, value, size, version), the names of
// layout a through the rename map m. A non-nil pair maps a section index of l
// to the one of other, and an STT_SECTION symbol takes the address of its
// section in other.
func dynsymKeys(l, other *layout, di int, pair map[int]int, m map[string]string) []string {
	ds := l.sh[di]
	ent := uint64(24)
	shndxAt, infoAt, valueAt, sizeAt := 6, 4, 8, 16
	if l.is32() {
		ent = 16
		shndxAt, infoAt, valueAt, sizeAt = 14, 12, 4, 8
	}
	if int(ds.link) >= len(l.sh) {
		l.vfail(".dynsym links to section %d of %d", ds.link, len(l.sh))
	}
	tab := l.sh[ds.link]
	var vs []byte
	if vi := l.find(versymName); vi >= 0 && l.sh[vi].typ == shtGNUVersym {
		vs = l.secBytes(l.sh[vi])
	}
	b := l.secBytes(ds)
	n := uint64(len(b)) / ent
	l.spend(n * 16) // the string headers of keys, before they are allocated
	keys := make([]string, n)
	for i := uint64(0); i < n; i++ {
		x := b[i*ent : (i+1)*ent]
		at, ln, ok := l.cstrAt(tab, uint64(l.order.Uint32(x)))
		if !ok {
			l.vfail("dynsym %d: name outside the string table", i)
		}
		name := string(l.data[at : at+ln])
		if m != nil && i > 0 {
			if nn, ok := m[name]; ok {
				name = nn
			}
		}
		xi := int(l.order.Uint16(x[shndxAt:]))
		if pair != nil && xi != 0 && xi < 0xff00 {
			if xi >= len(l.sh) {
				l.vfail("dynsym %d: section index %d", i, xi)
			}
			xi = pair[xi]
		}
		val := l.rw(x[valueAt:])
		if pair != nil && x[infoAt]&0xf == 3 && xi < len(other.sh) { // STT_SECTION follows its section
			val = other.sh[xi].addr
		}
		var ver string
		if (i+1)*2 <= uint64(len(vs)) {
			ver = string(vs[i*2 : i*2+2])
		}
		var sb strings.Builder
		sb.WriteString(name)
		sb.WriteByte(0)
		sb.Write(x[infoAt : infoAt+2])
		sb.Write(binary.LittleEndian.AppendUint64(nil, uint64(xi)))
		sb.Write(binary.LittleEndian.AppendUint64(nil, val))
		sb.Write(x[sizeAt : sizeAt+int(l.word())])
		sb.WriteString(ver)
		l.spend(uint64(sb.Len()))
		keys[i] = sb.String()
	}
	return keys
}

// gnuHeader reads the header of the .gnu.hash section s.
func gnuHeader(l *layout, s shdr) gnuParams {
	b := l.secBytes(s)
	if len(b) < 16 {
		l.vfail(".gnu.hash is %d bytes", len(b))
	}
	return gnuParams{
		nb: l.order.Uint32(b), symndx: l.order.Uint32(b[4:]),
		maskwords: l.order.Uint32(b[8:]), shift2: l.order.Uint32(b[12:]), ws: l.word(),
	}
}

// checkRename judges a file RenameDynamicSymbols wrote, without trusting the
// code that wrote it: the symbol table holds the same symbols, the first
// symndx in place and the hashed ones in any order, each with the name the map
// gives; .gnu.version followed them; every relocation names the same symbol as
// before; the hash tables are valid for the new names; .dynstr only grew.
func checkRename(a, b *layout, f *File, pair map[int]int) {
	da, db := a.find(".dynsym"), b.find(".dynsym")
	if da < 0 || db < 0 {
		b.vfail("a renamed file has no .dynsym")
	}
	ka := dynsymKeys(a, b, da, pair, f.symRenamed)
	kb := dynsymKeys(b, a, db, nil, nil)
	if len(ka) != len(kb) {
		b.vfail("the dynamic symbol count changed %d -> %d", len(ka), len(kb))
	}
	count := uint64(len(ka))

	var gp gnuParams
	gi := b.find(".gnu.hash")
	symndx := count
	if gi >= 0 {
		ga := a.find(".gnu.hash")
		if ga < 0 || gnuHeader(a, a.sh[ga]) != gnuHeader(b, b.sh[gi]) {
			b.vfail(".gnu.hash header changed")
		}
		gp = gnuHeader(b, b.sh[gi])
		if uint64(gp.symndx) > count {
			b.vfail(".gnu.hash covers symbols from %d of %d", gp.symndx, count)
		}
		symndx = uint64(gp.symndx)
	}
	for i := uint64(0); i < symndx; i++ {
		if ka[i] != kb[i] {
			b.vfail("dynamic symbol %d changed beyond its name", i)
		}
	}
	sa, sb := slices.Clone(ka[symndx:]), slices.Clone(kb[symndx:])
	b.spend(count * 8)
	slices.Sort(sa)
	slices.Sort(sb)
	if !slices.Equal(sa, sb) {
		b.vfail("the hashed dynamic symbols are not the original ones, renamed")
	}

	// Relocations: a symbol is identified by its key (symbols with equal keys
	// are interchangeable); those below symndx never move.
	for ia := 1; ia < len(a.sh); ia++ {
		s := a.sh[ia]
		if (s.typ != shtRel && s.typ != shtRela) || !renameOwned(a, s) {
			continue
		}
		t := b.sh[pair[ia]]
		ca, cb := a.secBytes(s), b.secBytes(t)
		ent, w := s.entsize, a.word()
		if len(ca) != len(cb) || ent < 2*w || ent > 3*w || ent == 0 {
			b.vfail("%s: relocation table changed shape", a.secName(ia))
		}
		a.spend(uint64(len(ca)))
		for at := uint64(0); at+ent <= uint64(len(ca)); at += ent {
			b.spend(1)
			if a.rw(ca[at:]) != b.rw(cb[at:]) || !bytes.Equal(ca[at+2*w:at+ent], cb[at+2*w:at+ent]) {
				b.vfail("%s: relocation at %d changed beyond its symbol", a.secName(ia), at)
			}
			xa, xb := a.rw(ca[at+w:]), b.rw(cb[at+w:])
			var syma, symb, tya, tyb uint64
			if a.is32() {
				syma, symb, tya, tyb = xa>>8, xb>>8, xa&0xff, xb&0xff
			} else {
				syma, symb, tya, tyb = xa>>32, xb>>32, xa&0xffffffff, xb&0xffffffff
			}
			if tya != tyb || syma >= count || symb >= count || ka[syma] != kb[symb] || syma < symndx && syma != symb {
				b.vfail("%s: the relocation at %d names another symbol", a.secName(ia), at)
			}
		}
	}

	// .gnu.version: the entries moved with their symbols (carried in the keys);
	// what lies beyond the symbols is untouched.
	if va, vb := a.find(versymName), b.find(versymName); va >= 0 && vb >= 0 {
		xa, xb := a.secBytes(a.sh[va]), b.secBytes(b.sh[vb])
		if uint64(len(xa)) > count*2 && !bytes.Equal(xa[count*2:], xb[count*2:]) {
			b.vfail("%s changed beyond the symbols", versymName)
		}
	}

	// Hash tables over the new names.
	nameOf := func(i uint64) string {
		k := kb[i]
		return k[:strings.IndexByte(k, 0)]
	}
	gn, sv := make([]uint32, count), make([]uint32, count)
	for i := uint64(0); i < count; i++ {
		n := nameOf(i)
		b.spend(uint64(len(n)) + 1)
		gn[i], sv[i] = gnuHashOf(n), sysvHashOf(n)
	}
	for ib := 1; ib < len(b.sh); ib++ {
		s := b.sh[ib]
		var err error
		switch s.typ {
		case shtHash:
			err = checkSysVHash(b.order, b.secBytes(s), sv)
		case shtGNUHash:
			err = checkGNUHash(b.order, b.secBytes(s), gp, gn)
		default:
			continue
		}
		if err != nil {
			b.vfail("%v", err)
		}
	}

	// .dynstr only grew.
	sa2, sb2 := a.find(".dynstr"), b.find(".dynstr")
	if sa2 < 0 || sb2 < 0 || !bytes.HasPrefix(b.secBytes(b.sh[sb2]), a.secBytes(a.sh[sa2])) {
		b.vfail(".dynstr is not the old table plus appended strings")
	}
}
