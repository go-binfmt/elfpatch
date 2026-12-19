package elfpatch

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func abiSpec(class int, be bool) elfgen.LSpec {
	return elfgen.LSpec{Class: class, BigEndian: be, Interp: "/lib/ld.so.1", Needed: []string{"libc.so.6"},
		Soname: "libx.so.1", Rpath: "/a", Symbols: []string{"alpha", "beta"}}
}

func eachClassOrder(t *testing.T, fn func(t *testing.T, class int, be bool)) {
	for _, class := range []int{64, 32} {
		for _, be := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-be%v", class, be), func(t *testing.T) { fn(t, class, be) })
		}
	}
}

func parseT(t *testing.T, img []byte) *File {
	t.Helper()
	f, err := Parse(img)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOSABI(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		for _, c := range []struct {
			abi  uint8
			name string
		}{{0, "System V"}, {3, "Linux"}, {9, "FreeBSD"}, {13, "OpenVMS"}, {5, "0x05"}, {0xfe, "0xFE"}} {
			s := abiSpec(class, be)
			s.OSABI = c.abi
			if got := parseT(t, elfgen.BuildLayout(s)).OSABI(); got != c.name {
				t.Errorf("abi %d: %q, want %q", c.abi, got, c.name)
			}
		}
		s := abiSpec(class, be)
		s.OSABI = 9
		img := elfgen.BuildLayout(s)
		for _, in := range []string{"Linux", " GNU ", "gnu-hurd", "SYSV", "system v", "Hurd", "openbsd"} {
			out, cs := gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.SetOSABI(in) })
			if len(cs) != 1 {
				t.Fatalf("%q: changes %v", in, cs)
			}
			if string(out[:7]) != string(img[:7]) || string(out[8:]) != string(img[8:]) {
				t.Errorf("%q: bytes other than EI_OSABI changed", in)
			}
			if _, err := elf.NewFile(bytes.NewReader(out)); err != nil {
				t.Errorf("%q: debug/elf: %v", in, err)
			}
		}
		// The same value is no change; an unknown name is refused.
		_, cs := gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.SetOSABI("FreeBSD") })
		if len(cs) != 0 {
			t.Errorf("same value changed: %v", cs)
		}
		for _, bad := range []string{"", "linux2", "none", "gnu/linux"} {
			if _, err := parseT(t, img).SetOSABI(bad); err == nil {
				t.Errorf("%q accepted", bad)
			}
		}
	})
}

func TestExecStack(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		for _, c := range []struct {
			stack uint32
			want  string
		}{{6, "-"}, {7, "X"}, {4, "-"}, {5, "X"}, {0, "?"}} {
			s := abiSpec(class, be)
			s.Stack = c.stack
			if got := parseT(t, elfgen.BuildLayout(s)).ExecStack(); got != c.want {
				t.Errorf("flags %d: %q, want %q", c.stack, got, c.want)
			}
		}
		for _, c := range []struct {
			stack uint32
			set   bool
			want  string
			noop  bool
		}{{7, false, "-", false}, {6, true, "X", false}, {6, false, "-", true}, {7, true, "X", true}} {
			s := abiSpec(class, be)
			s.Stack = c.stack
			img := elfgen.BuildLayout(s)
			out, cs := gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.SetExecStack(c.set) })
			if (len(cs) == 0) != c.noop {
				t.Errorf("flags %d set %v: changes %v", c.stack, c.set, cs)
			}
			if got := parseT(t, out).ExecStack(); got != c.want {
				t.Errorf("flags %d set %v: %q, want %q", c.stack, c.set, got, c.want)
			}
		}
		// No PT_GNU_STACK: a spare PT_NULL is used, else the edit is refused.
		for _, exec := range []bool{false, true} {
			s := abiSpec(class, be)
			s.SparePhdr = true
			out, _ := gpatch(t, elfgen.BuildLayout(s), Options{}, func(f *File) ([]Change, error) { return f.SetExecStack(exec) })
			want := map[bool]string{false: "-", true: "X"}[exec]
			if got := parseT(t, out).ExecStack(); got != want {
				t.Errorf("spare, set %v: %q, want %q", exec, got, want)
			}
			if _, err := elf.NewFile(bytes.NewReader(out)); err != nil {
				t.Errorf("debug/elf: %v", err)
			}
		}
		_, err := parseT(t, elfgen.BuildLayout(abiSpec(class, be))).SetExecStack(true)
		if !errors.Is(err, ErrNoSpace) {
			t.Errorf("no header, no spare: %v, want ErrNoSpace", err)
		}
	})
}

func TestNoDefaultLibAndDebugTag(t *testing.T) {
	eachClassOrder(t, func(t *testing.T, class int, be bool) {
		dynTags := func(img []byte) map[elf.DynTag]uint64 {
			t.Helper()
			ef, err := elf.NewFile(bytes.NewReader(img))
			if err != nil {
				t.Fatal(err)
			}
			sec := ef.Section(".dynamic")
			d, err := sec.Data()
			if err != nil {
				t.Fatal(err)
			}
			m := map[elf.DynTag]uint64{}
			n := 8
			if class == 32 {
				n = 4
			}
			for i := 0; i+2*n <= len(d); i += 2 * n {
				var tag, val uint64
				if class == 32 {
					tag, val = uint64(ef.ByteOrder.Uint32(d[i:])), uint64(ef.ByteOrder.Uint32(d[i+n:]))
				} else {
					tag, val = ef.ByteOrder.Uint64(d[i:]), ef.ByteOrder.Uint64(d[i+n:])
				}
				if tag == 0 {
					break
				}
				m[elf.DynTag(tag)] = val
			}
			return m
		}
		const flags1, nodeflib = elf.DynTag(0x6ffffffb), 0x800

		// No DT_FLAGS_1: the entry is added and the file grows.
		img := elfgen.BuildLayout(abiSpec(class, be))
		out, cs := gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.NoDefaultLib() })
		if len(cs) != 1 || len(out) <= len(img) {
			t.Errorf("add: changes %v, size %d -> %d", cs, len(img), len(out))
		}
		if v, ok := dynTags(out)[flags1]; !ok || v != nodeflib {
			t.Errorf("DT_FLAGS_1 = %#x (%v)", v, ok)
		}
		// Again: nothing to do.
		out2, cs := gpatch(t, out, Options{}, func(f *File) ([]Change, error) { return f.NoDefaultLib() })
		if len(cs) != 0 || string(out2) != string(out) {
			t.Errorf("second run changed something: %v", cs)
		}
		// An existing DT_FLAGS_1 is or-ed in place, the size unchanged.
		s := abiSpec(class, be)
		s.FlagsOne = 0x1
		img = elfgen.BuildLayout(s)
		out, cs = gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.NoDefaultLib() })
		if len(cs) != 1 || len(out) != len(img) {
			t.Errorf("or: changes %v, size %d -> %d", cs, len(img), len(out))
		}
		if v := dynTags(out)[flags1]; v != 0x801 {
			t.Errorf("DT_FLAGS_1 = %#x, want 0x801", v)
		}
		s.FlagsOne = 0x800
		_, cs = gpatch(t, elfgen.BuildLayout(s), Options{}, func(f *File) ([]Change, error) { return f.NoDefaultLib() })
		if len(cs) != 0 {
			t.Errorf("already set: %v", cs)
		}

		// DT_DEBUG.
		img = elfgen.BuildLayout(abiSpec(class, be))
		out, cs = gpatch(t, img, Options{}, func(f *File) ([]Change, error) { return f.AddDebugTag() })
		if len(cs) != 1 || len(out) <= len(img) {
			t.Errorf("debug: changes %v, size %d -> %d", cs, len(img), len(out))
		}
		if v, ok := dynTags(out)[elf.DT_DEBUG]; !ok || v != 0 {
			t.Errorf("DT_DEBUG = %#x (%v)", v, ok)
		}
		if got := dynTags(out)[elf.DT_NEEDED]; got == 0 && len(dynTags(out)) < 3 {
			t.Errorf("old entries lost: %v", dynTags(out))
		}
		_, cs = gpatch(t, out, Options{}, func(f *File) ([]Change, error) { return f.AddDebugTag() })
		if len(cs) != 0 {
			t.Errorf("second run: %v", cs)
		}
		s = abiSpec(class, be)
		s.Debug = true
		_, cs = gpatch(t, elfgen.BuildLayout(s), Options{}, func(f *File) ([]Change, error) { return f.AddDebugTag() })
		if len(cs) != 0 {
			t.Errorf("already has one: %v", cs)
		}
	})
}
