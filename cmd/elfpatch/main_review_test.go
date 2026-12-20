package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An empty --set-interpreter (or empty @FILE) changes nothing but still opens
// and parses each FILE, as patchelf does: a missing or non-ELF file is an error.
func TestEmptyValueStillOpensTheFile(t *testing.T) {
	d := t.TempDir()
	empty := "@" + writeFile(t, d, "empty", "")
	notELF := writeFile(t, d, "text", "this is not an ELF file\n")
	missing := filepath.Join(d, "missing")
	for name, args := range map[string][]string{
		"interpreter":      {"--set-interpreter", ""},
		"interpreter file": {"--set-interpreter", empty},
		"output":           {"--output", ""},
		"output file":      {"--output", empty},
	} {
		for what, f := range map[string]string{"missing": missing, "non-ELF": notELF} {
			if _, _, err := do(t, append(append([]string{}, args...), f)...); err == nil {
				t.Errorf("%s on a %s file: exit 0, want an error", name, what)
			}
		}
		// on a real file it is a success that leaves the file alone
		p := fixture(t)
		before, _ := os.ReadFile(p)
		mustDo(t, append(append([]string{}, args...), p)...)
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Errorf("%s changed the file", name)
		}
	}
}

// An empty --output on a file is not "nothing to do": patchelf exits 0.
func TestEmptyOutputAlone(t *testing.T) {
	mustDo(t, "--output", "", fixture(t))
}

// An @FILE that cannot be opened (unreadable) is refused with the OS error.
func TestArgFileUnreadable(t *testing.T) {
	d := t.TempDir()
	f := writeFile(t, d, "secret", "/x")
	if err := os.Chmod(f, 0); err != nil {
		t.Skip(err)
	}
	if fh, err := os.Open(f); err == nil {
		fh.Close()
		t.Skip("permissions are not enforced (running as root)")
	}
	_, _, err := do(t, "--set-rpath", "@"+f, fixture(t))
	if err == nil || !strings.Contains(err.Error(), "reading argument file") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("%v: want the OS error wrapped", err)
	}
}

// When the target of a dangling link cannot be created (its directory is
// missing, or the links loop), patchelf's open(O_CREAT) fails and it exits 1
// (patchelf.cc writeFile:472, main:3306); elfpatch replaces the link by a
// regular file and exits 0.
func TestOutputThroughUncreatableLink(t *testing.T) {
	for name, target := range map[string]string{"missing directory": "nodir/target", "loop": "loop"} {
		p := fixture(t)
		d := t.TempDir()
		link := filepath.Join(d, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skip(err)
		}
		mustDo(t, "--set-rpath", "/a", "--output", link, p)
		if st, err := os.Lstat(link); err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s: the link was not replaced by the output: %v %v", name, st, err)
		}
	}
}

// patchelf writes --output through a symlink: the link survives, its target is
// replaced (atomically, as for the in-place edit). A dangling link has no
// target and is replaced by the file.
func TestOutputThroughSymlink(t *testing.T) {
	for name, args := range map[string][]string{
		"unchanged": {},
		"changed":   {"--set-rpath", "/a"},
	} {
		p := fixture(t)
		d := t.TempDir()
		target := writeFile(t, d, "target", "old")
		link := filepath.Join(d, "link")
		if err := os.Symlink("target", link); err != nil {
			t.Skip(err)
		}
		mustDo(t, append(append([]string{}, args...), "--output", link, p)...)
		if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s: the link was replaced: %v %v", name, st, err)
		}
		if b, _ := os.ReadFile(target); !bytes.HasPrefix(b, []byte("\x7fELF")) {
			t.Errorf("%s: the link's target was not written", name)
		}
	}
	p := fixture(t)
	d := t.TempDir()
	dangling := filepath.Join(d, "dangling")
	if err := os.Symlink("nowhere", dangling); err != nil {
		t.Skip(err)
	}
	mustDo(t, "--output", dangling, p)
	if st, err := os.Lstat(dangling); err != nil || !st.Mode().IsRegular() {
		t.Errorf("a dangling link was not replaced by the output: %v %v", st, err)
	}
}
