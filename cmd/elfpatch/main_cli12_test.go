package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustDo(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, err := do(t, args...)
	if err != nil {
		t.Fatalf("%v: %v (%s)", args, err, errOut)
	}
	return out
}

// Item 1: an argument starting with '@' is read from a file, as patchelf does.
func TestArgFromFile(t *testing.T) {
	p := fixture(t)
	d := t.TempDir()
	mustDo(t, "--set-rpath", "@"+writeFile(t, d, "r", "/from/file"), p)
	if got := mustDo(t, "--print-rpath", p); got != "/from/file\n" {
		t.Fatalf("rpath %q", got)
	}
	// the file's bytes are the value: a trailing newline is part of it
	mustDo(t, "--set-rpath", "@"+writeFile(t, d, "n", "/nl\n"), p)
	if got := mustDo(t, "--print-rpath", p); got != "/nl\n\n" {
		t.Fatalf("newline not kept: %q", got)
	}
	mustDo(t, "--set-interpreter", "@"+writeFile(t, d, "i", "/ld.so"), p)
	if got := mustDo(t, "--print-interpreter", p); got != "/ld.so\n" {
		t.Fatalf("interp %q", got)
	}
	mustDo(t, "--remove-needed", "@"+writeFile(t, d, "x", "libm.so.6"), p)
	if got := mustDo(t, "--print-needed", p); got != "libfoo.so.1\n" {
		t.Fatalf("needed %q", got)
	}
	mustDo(t, "--set-soname", "@"+writeFile(t, d, "s", "libq.so"), p)
	if got := mustDo(t, "--print-soname", p); got != "libq.so\n" {
		t.Fatalf("soname %q", got)
	}
}

func TestArgFromFileErrors(t *testing.T) {
	p := fixture(t)
	d := t.TempDir()
	huge := writeFile(t, d, "huge", strings.Repeat("a", maxArgFile+1))
	for name, c := range map[string]struct{ arg, msg string }{
		"missing":   {"@" + filepath.Join(d, "nope"), "reading argument file"},
		"directory": {"@" + d, "not a regular file"},
		"nul":       {"@" + writeFile(t, d, "nul", "a\x00b"), "NUL byte"},
		"oversize":  {"@" + huge, "larger than"},
	} {
		before, _ := os.ReadFile(p)
		if _, _, err := do(t, "--set-rpath", c.arg, p); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, want %q", name, err, c.msg)
		}
		// every option that reads a file refuses the same way
		for _, flag := range []string{"--remove-needed", "--add-needed", "--set-soname", "--add-rpath", "--set-interpreter", "--output"} {
			if _, _, err := do(t, flag, c.arg, p); err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Errorf("%s %s: %v, want %q", flag, name, err, c.msg)
			}
		}
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Errorf("%s: the file changed", name)
		}
	}
	if _, _, err := do(t, "--set-rpath", "@"+filepath.Join(d, "nope"), p); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("the error does not name the file: %v", err)
	}
}

// patchelf resolves @FILE only for some options; the others take the text.
func TestArgFromFileIsNotAppliedEverywhere(t *testing.T) {
	p := fixture(t)
	d := t.TempDir()
	f := writeFile(t, d, "lib", "libm.so.6")
	mustDo(t, "--replace-needed", "@"+f, "libq.so", p)
	if got := mustDo(t, "--print-needed", p); got != "libfoo.so.1\nlibm.so.6\n" {
		t.Fatalf("--replace-needed read the file: %q", got)
	}
	if _, _, err := do(t, "--shrink-rpath", "--allowed-rpath-prefixes", "@"+filepath.Join(d, "nope"), p); err != nil {
		t.Fatalf("--allowed-rpath-prefixes read the file: %v", err)
	}
}

// Item 2: --output writes the file even when nothing changed.
func TestOutputWithoutChange(t *testing.T) {
	p := fixture(t)
	out := filepath.Join(t.TempDir(), "out")
	mustDo(t, "--set-rpath", "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa", "--output", out, p)
	a, _ := os.ReadFile(p)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no output file: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the unchanged copy differs from the input")
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode())
	}
}

// A copy that cannot be written is an error, not a silent success.
func TestOutputWithoutChangeCannotWrite(t *testing.T) {
	p := fixture(t)
	out := filepath.Join(t.TempDir(), "no-such-dir", "out")
	_, _, err := do(t, "--set-rpath", "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa", "--output", out, p)
	if err == nil {
		t.Fatal("an unwritable --output was reported as a success")
	}
	if _, _, err := do(t, "--output", out, p); err == nil {
		t.Fatal("an unwritable --output alone was reported as a success")
	}
}

func TestOutputAlone(t *testing.T) {
	p := fixture(t)
	out := filepath.Join(t.TempDir(), "out")
	mustDo(t, "--output", out, p)
	a, _ := os.ReadFile(p)
	if b, err := os.ReadFile(out); err != nil || !bytes.Equal(a, b) {
		t.Fatalf("--output alone did not copy: %v", err)
	}
	out2 := filepath.Join(t.TempDir(), "out2")
	if got := mustDo(t, "--print-needed", "--output", out2, p); got != "libfoo.so.1\nlibm.so.6\n" {
		t.Fatalf("print with --output: %q", got)
	}
	if _, err := os.Stat(out2); err != nil {
		t.Fatal("print with --output wrote nothing")
	}
}

func TestOutputDryRunWritesNothing(t *testing.T) {
	p := fixture(t)
	out := filepath.Join(t.TempDir(), "out")
	mustDo(t, "--dry-run", "--output", out, p)
	if _, err := os.Stat(out); err == nil {
		t.Fatal("--dry-run wrote the output")
	}
}

// Item 3: printing a dynamic property of a file without .dynamic fails.
func TestPrintWithoutDynamicFails(t *testing.T) {
	b := elfgen.Build(elfgen.Spec{})
	b[56], b[57] = 0, 0 // e_phnum = 0: no PT_DYNAMIC
	p := writeFile(t, t.TempDir(), "static", string(b))
	for _, f := range []string{"--print-rpath", "--print-needed", "--print-soname"} {
		_, _, err := do(t, f, p)
		if err == nil || !strings.Contains(err.Error(), "no .dynamic") {
			t.Errorf("%s: %v", f, err)
		}
	}
	// a file that has .dynamic and no rpath still prints an empty line
	q := fixture(t)
	mustDo(t, "--remove-rpath", q)
	if got := mustDo(t, "--print-rpath", q); got != "\n" {
		t.Errorf("print-rpath with no rpath: %q", got)
	}
}

// Item 4: flags.
func TestInterpreterAlias(t *testing.T) {
	p := fixture(t)
	mustDo(t, "--interpreter", "/ld.so", p)
	if got := mustDo(t, "--print-interpreter", p); got != "/ld.so\n" {
		t.Fatalf("%q", got)
	}
}

func TestEmptyInterpreterIsNoOp(t *testing.T) {
	p := fixture(t)
	before, _ := os.ReadFile(p)
	mustDo(t, "--set-interpreter", "", p)
	mustDo(t, "--set-interpreter", "@"+writeFile(t, t.TempDir(), "e", ""), p)
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("an empty interpreter changed the file")
	}
}

func TestDebugAccepted(t *testing.T) {
	p := fixture(t)
	if got := mustDo(t, "--debug", "--print-rpath", p); got != "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa\n" {
		t.Fatalf("%q", got)
	}
	t.Setenv("PATCHELF_DEBUG", "1")
	mustDo(t, "--print-rpath", p)
}

func TestNoSortAndNoClobber(t *testing.T) {
	for _, flag := range []string{"--no-sort", "--no-clobber-old-sections"} {
		p := fixture(t)
		mustDo(t, flag, "--set-rpath", "/d", p)
		if got := mustDo(t, "--print-rpath", p); got != "/d\n" {
			t.Fatalf("%s in place: %q", flag, got)
		}
		g := layoutFixture(t, false)
		before, _ := os.ReadFile(g)
		_, _, err := do(t, flag, "--set-rpath", "/"+strings.Repeat("z", 300), g)
		if err == nil || !strings.Contains(err.Error(), flag) {
			t.Fatalf("%s while growing: %v", flag, err)
		}
		if after, _ := os.ReadFile(g); !bytes.Equal(before, after) {
			t.Fatalf("%s: the file changed", flag)
		}
	}
}
