package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

func fixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prog")
	img := elfgen.Build(elfgen.Spec{
		Interp: "/lib64/ld-linux-x86-64.so.2", InterpSlot: 40,
		Needed: []string{"libfoo.so.1", "libm.so.6"}, Soname: "libp.so",
		Rpath: "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa", Symbols: []string{"main"},
	})
	if err := os.WriteFile(p, img, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func do(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := RootCmd()
	var o, e bytes.Buffer
	cmd.SetOut(&o)
	cmd.SetErr(&e)
	cmd.SetArgs(args)
	defer func() {
		// A crash is a failed assertion, not a dead test binary: a guard
		// whose removal only crashes would otherwise be held by luck.
		if r := recover(); r != nil {
			t.Errorf("%v: the command crashed instead of refusing: %v", args, r)
			err = fmt.Errorf("crashed: %v", r)
		}
	}()
	err = cmd.Execute()
	return o.String(), e.String(), err
}

func TestPrints(t *testing.T) {
	p := fixture(t)
	for _, tc := range []struct{ flag, want string }{
		{"--print-interpreter", "/lib64/ld-linux-x86-64.so.2\n"},
		{"--print-rpath", "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa\n"},
		{"--print-needed", "libfoo.so.1\nlibm.so.6\n"},
		{"--print-soname", "libp.so\n"},
	} {
		out, _, err := do(t, tc.flag, p)
		if err != nil || out != tc.want {
			t.Fatalf("%s: %q %v", tc.flag, out, err)
		}
	}
	// file before flag works too
	if out, _, err := do(t, p, "--print-soname"); err != nil || out != "libp.so\n" {
		t.Fatal(out, err)
	}
}

func TestEdits(t *testing.T) {
	p := fixture(t)
	if _, _, err := do(t, "--set-rpath", "$ORIGIN/lib", "--set-interpreter", "/ld.so", "--remove-needed", "libm.so.6", p); err != nil {
		t.Fatal(err)
	}
	out, _, _ := do(t, "--print-rpath", "--print-interpreter", "--print-needed", p)
	if out != "/ld.so\n$ORIGIN/lib\nlibfoo.so.1\n" {
		t.Fatalf("%q", out)
	}
	if _, _, err := do(t, "--replace-needed", "libfoo.so.1", "libbar.so.1", p); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := do(t, "--print-needed", p); out != "libbar.so.1\n" {
		t.Fatalf("%q", out)
	}
	if _, _, err := do(t, "--remove-rpath", p); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := do(t, "--print-rpath", p); out != "\n" {
		t.Fatalf("%q", out)
	}
}

func TestForceAndShrink(t *testing.T) {
	p := fixture(t)
	if _, _, err := do(t, "--force-rpath", "--set-rpath", "/x:/nonexistent", p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := do(t, "--shrink-rpath", p); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := do(t, "--print-rpath", p); out != "\n" {
		t.Fatalf("%q", out)
	}
}

func TestShrinkKeepsNonAbsoluteAndTakesPrefixes(t *testing.T) {
	p := fixture(t)
	if _, _, err := do(t, "--force-rpath", "--set-rpath", "/x::$ORIGIN/y:/zzz/w", p); err != nil {
		t.Fatal(err)
	}
	// patchelf keeps $ORIGIN/y, drops the empty entry and both absolute ones
	if _, _, err := do(t, "--shrink-rpath", "--allowed-rpath-prefixes", "/zzz", p); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := do(t, "--print-rpath", p); out != "$ORIGIN/y\n" {
		t.Fatalf("%q", out)
	}
}

func TestDryRun(t *testing.T) {
	p := fixture(t)
	before, _ := os.ReadFile(p)
	out, _, err := do(t, "--dry-run", "--set-rpath", "/new", p)
	if err != nil || !strings.Contains(out, `runpath: "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa" -> "/new"`) {
		t.Fatal(out, err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("dry run wrote")
	}
}

func TestOutput(t *testing.T) {
	p := fixture(t)
	o := p + ".out"
	if _, _, err := do(t, "--set-rpath", "/o", "--output", o, p); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := do(t, "--print-rpath", o); out != "/o\n" {
		t.Fatal(out)
	}
	if out, _, _ := do(t, "--print-rpath", p); out == "/o\n" {
		t.Fatal("input modified")
	}
	if _, _, err := do(t, "--set-rpath", "/o", "--output", o, p, p); err == nil {
		t.Fatal("--output with two files accepted")
	}
}

func TestRefusals(t *testing.T) {
	p := fixture(t)
	before, _ := os.ReadFile(p)
	long := "/" + strings.Repeat("z", 200)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--set-rpath", long, p}, "cannot be grown"},
		{[]string{"--set-interpreter", long, p}, "cannot be grown"},
		{[]string{"--add-needed", "libx.so", p}, "no section headers"},
		{[]string{"--set-soname", long, p}, "no section headers"},
		{[]string{"--replace-needed", "libm.so.6", "libmuchlonger.so.6", p}, "cannot be grown"},
		{[]string{"--replace-needed", "a"}, "two arguments"},
		{[]string{"--bogus", p}, "unknown flag"},
		{[]string{"--set-rpath", "/x"}, "no FILE"},
		{[]string{"--build-resolution-cache", "x", p}, "not supported"},
		{[]string{"--rename-dynamic-symbols", filepath.Join(t.TempDir(), "missing"), p}, "no such file"},
		{[]string{"--clear-symbol-version", "sym", p}, "no section headers"},
		{[]string{"--set-os-abi", "Plan9", p}, "unrecognized OS ABI"},
		{[]string{"--set-rpath", "/a", "--add-rpath", "/b", p}, "not allowed with --add-rpath"},
		{[]string{p}, "nothing to do"},
		{[]string{"--print-needed", filepath.Join(t.TempDir(), "missing")}, "no such file"},
	} {
		_, _, err := do(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("a refusal wrote")
	}
	// prints on a file lacking the field
	bare := filepath.Join(t.TempDir(), "bare")
	os.WriteFile(bare, elfgen.Build(elfgen.Spec{}), 0o755)
	for _, f := range []string{"--print-interpreter"} {
		if _, _, err := do(t, f, bare); err == nil {
			t.Fatal(f, "succeeded on a file without it")
		}
	}
	if _, _, err := do(t, "--set-rpath", "/x", bare); err == nil || !strings.Contains(err.Error(), "adding one needs growth") {
		t.Fatal(err)
	}
	// not an ELF
	txt := filepath.Join(t.TempDir(), "t")
	os.WriteFile(txt, []byte("not elf at all, sorry"), 0o644)
	if _, _, err := do(t, "--print-rpath", txt); err == nil {
		t.Fatal("text accepted")
	}
}

func TestRenameDynamicSymbols(t *testing.T) {
	dir := t.TempDir()
	lib := filepath.Join(dir, "libx.so")
	img := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Soname: "libx.so.1", Symbols: []string{"alpha", "beta", "gamma"}, GNUHash: 2})
	if err := os.WriteFile(lib, img, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.map", "alpha a_much_longer_replacement_name\n")
	out := filepath.Join(dir, "out.so")
	stdout, _, err := do(t, "--dry-run", "--rename-dynamic-symbols", good, lib)
	if err != nil || !strings.Contains(stdout, "alpha") {
		t.Fatalf("dry-run: %q, %v", stdout, err)
	}
	if after, _ := os.ReadFile(lib); !bytes.Equal(after, img) {
		t.Fatal("--dry-run wrote")
	}
	if _, _, err := do(t, "--rename-dynamic-symbols", good, "--output", out, lib); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(lib); !bytes.Equal(after, img) {
		t.Fatal("--output changed the input")
	}
	res, _ := os.ReadFile(out)
	if !bytes.Contains(res, []byte("a_much_longer_replacement_name\x00")) {
		t.Fatal("the new name is not in the output")
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown symbol", []string{"--rename-dynamic-symbols", write("u.map", "nope x\n"), lib}, "no such dynamic symbol"},
		{"duplicate", []string{"--rename-dynamic-symbols", write("d.map", "alpha x\nalpha y\n"), lib}, "a second time"},
		{"version tag", []string{"--rename-dynamic-symbols", write("v.map", "alpha@V x\n"), lib}, "@"},
		{"one field", []string{"--rename-dynamic-symbols", write("o.map", "alpha\n"), lib}, "map"},
		{"directory", []string{"--rename-dynamic-symbols", dir, lib}, "not a regular file"},
		{"empty name of file", []string{"--rename-dynamic-symbols", "", lib}, "needs a MAPFILE"},
		{"with clear", []string{"--rename-dynamic-symbols", good, "--clear-symbol-version", "beta", lib}, "cannot be used in one run"},
	} {
		_, _, err := do(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if after, _ := os.ReadFile(lib); !bytes.Equal(after, img) {
			t.Fatalf("%s: a refusal wrote", tc.name)
		}
	}
}

// TestAbiRefusals: the new edits refuse with the file left as it was.
func TestAbiRefusals(t *testing.T) {
	dir := t.TempDir()
	noSlot := filepath.Join(dir, "noslot")
	img := elfgen.BuildLayout(elfgen.LSpec{Class: 64, Exec: true, Interp: "/lib/ld.so", Needed: []string{"libc.so.6"}, Rpath: "/opt/x"})
	if err := os.WriteFile(noSlot, img, 0o755); err != nil {
		t.Fatal(err)
	}
	p := fixture(t) // no section headers
	for _, tc := range []struct {
		args []string
		file string
		want string
	}{
		// an executable with no PT_GNU_STACK, no spare slot and nothing else to
		// replace: the table cannot be grown (patchelf asserts here)
		{[]string{"--set-execstack"}, noSlot, "execstack needs"},
		{[]string{"--clear-execstack"}, noSlot, "execstack needs"},
		{[]string{"--no-default-lib"}, p, "no section headers"},
		{[]string{"--add-debug-tag"}, p, "no section headers"},
	} {
		before, _ := os.ReadFile(tc.file)
		_, _, err := do(t, append(tc.args, tc.file)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: %v, want %q", tc.args, err, tc.want)
		}
		after, _ := os.ReadFile(tc.file)
		if !bytes.Equal(before, after) {
			t.Fatalf("%v: a refusal wrote", tc.args)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	out, _, err := do(t, "--version")
	if err != nil || out != "elfpatch dev\n" {
		t.Fatal(out, err)
	}
	out, _, err = do(t, "--help")
	if err != nil || !strings.Contains(out, "--set-rpath") || !strings.Contains(out, "--add-needed") || !strings.Contains(out, "--set-os-abi") || !strings.Contains(out, "--clear-symbol-version") || !strings.Contains(out, "--rename-dynamic-symbols") || strings.Contains(out, "--build-resolution-cache") {
		t.Fatal(out, err)
	}
}

func TestVersionOverride(t *testing.T) {
	defer func(f func() (*debug.BuildInfo, bool)) { readBuildInfo = f; Version = "dev" }(readBuildInfo)
	stamped := func(v string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{Main: debug.Module{Version: v}}, true }
	}
	for _, tc := range []struct{ ldflag, stamp, want string }{
		{"v9.9.9", "v1.2.3", "v9.9.9"}, // -ldflags wins over the stamp
		{"dev", "v1.2.3", "v1.2.3"},    // else the module version Go stamped
		{"dev", "(devel)", "dev"},      // an unstamped build
		{"dev", "", "dev"},             // no version at all
	} {
		Version, readBuildInfo = tc.ldflag, stamped(tc.stamp)
		if out, _, _ := do(t, "--version"); out != "elfpatch "+tc.want+"\n" {
			t.Fatalf("%+v: %q", tc, out)
		}
	}
	Version, readBuildInfo = "dev", func() (*debug.BuildInfo, bool) { return nil, false }
	if out, _, _ := do(t, "--version"); out != "elfpatch dev\n" {
		t.Fatal(out)
	}
}

func TestMainExit(t *testing.T) {
	var code int
	osExit = func(c int) { code = c }
	defer func() { osExit = os.Exit }()
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"elfpatch", "--bogus"}
	main()
	if code != 1 {
		t.Fatal("exit", code)
	}
	code = 0
	os.Args = []string{"elfpatch", "--version"}
	main()
	if code != 0 {
		t.Fatal("exit", code)
	}
}
