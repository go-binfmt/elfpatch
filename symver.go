package elfpatch

import (
	"bytes"
	"errors"
	"fmt"
)

var (
	// ErrNoVersym: the file has no .gnu.version section, so there is no version
	// to clear (patchelf stops there too).
	ErrNoVersym = errors.New("elfpatch: no .gnu.version section")
	// ErrNoSymbol: a name given to ClearSymbolVersion is not a dynamic symbol of
	// the file. patchelf accepts it silently; here the edit is refused, so a
	// misspelt name is not mistaken for a done edit.
	ErrNoSymbol = errors.New("elfpatch: no such dynamic symbol")
)

const (
	shtStrtab    = 3
	shtGNUVersym = 0x6fffffff
	verNdxGlobal = 1 // VER_NDX_GLOBAL: the symbol is bound to no version
	maxVersyms   = 1 << 24
)

const versymName = ".gnu.version"

// ClearSymbolVersion binds each dynamic symbol called by one of names to
// VER_NDX_GLOBAL (index 1) in .gnu.version, in place: the version, and with it
// the hidden bit (0x8000), are replaced by the plain "global" index. Every
// symbol of that name is changed (a library may define foo@V1 and foo@@V2).
//
// The edit is atomic: an empty name, a name that is no dynamic symbol
// (ErrNoSymbol), a file without .gnu.version (ErrNoVersym) or a malformed
// table (ErrCorrupt) leave the image untouched. The file never grows. One
// Change is returned per symbol entry changed, Field "symbol-version", Old the
// index as "name@index" and New "name@1"; entries already at index 1 are not
// reported.
func (f *File) ClearSymbolVersion(names ...string) (_ []Change, err error) {
	defer f.begin()(&err)
	if len(names) == 0 {
		return nil, nil
	}
	for _, n := range names {
		if n == "" {
			return nil, fmt.Errorf("%w: an empty symbol name", ErrUnsupported)
		}
		if hasNUL(n) {
			return nil, fmt.Errorf("%w: a symbol name holds a NUL byte", ErrUnsupported)
		}
	}
	if f.symRenamed != nil {
		return nil, fmt.Errorf("%w: dynamic symbols were renamed on this file, which moved them; clear the versions first or in another run", ErrUnsupported)
	}
	l, err := loadLayoutKeep(f.data, f.forcedPage, true)
	if err != nil {
		return nil, err
	}
	var cs []Change
	var writes []versymWrite
	err = l.run(func() { writes, cs = f.planClearVersions(l, names) })
	if err != nil {
		return nil, err
	}
	var b [2]byte
	for _, w := range writes {
		f.Order.PutUint16(b[:], verNdxGlobal)
		f.write(w.off, b[:])
		f.versymCleared = append(f.versymCleared, w.idx)
	}
	return cs, nil
}

type versymWrite struct {
	off uint64
	idx uint32
}

// planClearVersions finds every entry to change and checks every name was met,
// writing nothing. It runs under l.run: a malformed table panics with
// ErrCorrupt there.
func (f *File) planClearVersions(l *layout, names []string) ([]versymWrite, []Change) {
	n := uint64(len(f.data))
	vi := l.find(versymName)
	if vi < 0 {
		panic(layoutError{fmt.Errorf("%w", ErrNoVersym)})
	}
	vs := l.sh[vi]
	if vs.typ != shtGNUVersym {
		l.bad("%s has type %#x, not SHT_GNU_versym", versymName, vs.typ)
	}
	if vs.entsize != 2 || vs.size%2 != 0 || !inRange(vs.off, vs.size, n) {
		l.bad("%s is malformed (entry size %d, size %d)", versymName, vs.entsize, vs.size)
	}
	if int(vs.link) <= 0 || int(vs.link) >= len(l.sh) {
		l.bad("%s links to no symbol table", versymName)
	}
	ds := l.sh[vs.link]
	symSize := uint64(24)
	if l.is32() {
		symSize = 16
	}
	if ds.typ != shtDynsym || ds.entsize != symSize || !inRange(ds.off, ds.size, n) {
		l.bad("%s links to a section that is not a dynamic symbol table", versymName)
	}
	if int(ds.link) <= 0 || int(ds.link) >= len(l.sh) {
		l.bad("the dynamic symbol table links to no string table")
	}
	ss := l.sh[ds.link]
	if ss.typ != shtStrtab || !inRange(ss.off, ss.size, n) {
		l.bad("the dynamic symbol table links to a section that is not a string table")
	}
	count := ds.size / symSize
	if count > maxVersyms || vs.size/2 < count {
		l.bad("%s has %d entries for %d symbols", versymName, vs.size/2, count)
	}
	strtab := f.data[ss.off : ss.off+ss.size]
	want := map[string]bool{}
	for _, nm := range names {
		want[nm] = false
	}
	var writes []versymWrite
	var cs []Change
	for i := uint64(1); i < count; i++ {
		st := f.Order.Uint32(f.data[ds.off+i*symSize:])
		if uint64(st) >= uint64(len(strtab)) {
			l.bad("symbol %d: name offset %d outside the string table", i, st)
		}
		s := strtab[st:]
		e := bytes.IndexByte(s, 0)
		if e < 0 {
			l.bad("symbol %d: unterminated name", i)
		}
		l.spend(uint64(e) + 1)
		name := string(s[:e])
		if _, ok := want[name]; !ok {
			continue
		}
		want[name] = true
		at := vs.off + i*2
		old := f.Order.Uint16(f.data[at:])
		if old == verNdxGlobal {
			continue
		}
		writes = append(writes, versymWrite{off: at, idx: uint32(i)})
		cs = append(cs, Change{Field: "symbol-version", Old: fmt.Sprintf("%s@%d", name, old), New: name + "@1"})
	}
	for _, nm := range names {
		if !want[nm] {
			panic(layoutError{fmt.Errorf("%w: %q", ErrNoSymbol, nm)})
		}
	}
	return writes, cs
}
