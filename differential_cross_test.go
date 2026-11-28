package elfpatch_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The MIPS lane: real big-endian MIPS executables built by
// mips-linux-gnu-gcc, edited by the elfpatch binary, then RUN under qemu-mips.
// A linker for MIPS writes DT_MIPS_RLD_MAP_REL (relative to its own .dynamic
// slot) and, by default, DT_MIPS_XHASH; the synthetic images cover the layout,
// this lane covers what a loader does with the result. CI installs the cross
// toolchain (job "mips"); everywhere else the lane is a stated skip, unless
// ELFPATCH_REQUIRE_MIPS is set.
func TestDifferentialMips(t *testing.T) {
	missing := func(format string, a ...any) {
		t.Helper()
		if os.Getenv("ELFPATCH_REQUIRE_MIPS") != "" {
			t.Fatalf("the MIPS lane is REQUIRED here but "+format, a...)
		}
		t.Skipf("the MIPS lane needs "+format, a...)
	}
	if runtime.GOOS != "linux" {
		missing("Linux, this is %s", runtime.GOOS)
	}
	look := func(names ...string) string {
		for _, n := range names {
			if p, err := exec.LookPath(n); err == nil {
				return p
			}
		}
		missing("%s on PATH", names[0])
		return ""
	}
	gcc := look("mips-linux-gnu-gcc")
	readelf := look("mips-linux-gnu-readelf", "readelf")
	qemu := look("qemu-mips", "qemu-mips-static")
	sysroot := os.Getenv("ELFPATCH_MIPS_SYSROOT")
	if sysroot == "" {
		sysroot = "/usr/mips-linux-gnu"
	}

	dir := t.TempDir()
	cli := os.Getenv("ELFPATCH_BIN")
	if cli == "" {
		cli = filepath.Join(dir, "elfpatch")
		sh(t, ".", "go", "build", "-buildvcs=false", "-o", cli, "./cmd/elfpatch")
	}
	os.WriteFile(filepath.Join(dir, "foo.c"), []byte(libC), 0o644)
	os.WriteFile(filepath.Join(dir, "main.c"), []byte("int foo(int);\nint main(void) { return foo(1) == 42 ? 0 : 1; }\n"), 0o644)
	lib := filepath.Join(dir, "lib")
	os.Mkdir(lib, 0o755)
	sh(t, dir, gcc, "-shared", "-fPIC", "-Wl,-soname,libfoo.so.1", "-o", filepath.Join(lib, "libfoo.so.1"), "foo.c")

	run := func(t *testing.T, prog string) {
		t.Helper()
		c := exec.Command(qemu, "-L", sysroot, prog)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("the patched program does not run under qemu: %v\n%s", err, out)
		}
	}
	longDirs := strings.Repeat("/nonexistent-"+strings.Repeat("d", 40), 12)
	cases := []struct {
		name string
		args []string
		want string // --print-rpath after, "" = not checked
	}{
		{"set-rpath grows", []string{"--set-rpath", lib + ":" + longDirs}, lib + ":" + longDirs},
		{"add-rpath grows", []string{"--add-rpath", longDirs}, ""},
		{"force-rpath grows", []string{"--force-rpath", "--set-rpath", lib + ":" + longDirs}, lib + ":" + longDirs},
		{"remove-needed libm, in place", []string{"--remove-needed", "libm.so.6"}, ""},
		{"shrink-rpath keeps $ORIGIN, drops empty", []string{"--shrink-rpath"}, "$ORIGIN/nowhere:" + lib},
		{"shrink-rpath with allowed prefixes", []string{"--shrink-rpath", "--allowed-rpath-prefixes", lib}, "$ORIGIN/nowhere:" + lib},
	}
	ran := 0
	for _, pie := range []bool{true, false} {
		pflag := "-no-pie"
		if pie {
			pflag = "-pie"
		}
		base := filepath.Join(dir, "prog"+pflag)
		rp := "$ORIGIN/nowhere:/nonexistent/one::" + lib + ":" + lib
		sh(t, dir, gcc, pflag, "-o", base, "main.c", "-L"+lib, "-l:libfoo.so.1", "-Wl,--no-as-needed", "-lm",
			"-Wl,--enable-new-dtags", "-Wl,-rpath,"+strings.ReplaceAll(rp, "$ORIGIN", `\$ORIGIN`))
		for _, c := range cases {
			t.Run(strings.TrimPrefix(pflag, "-")+" "+c.name, func(t *testing.T) {
				got := filepath.Join(dir, "got")
				data, err := os.ReadFile(base)
				if err != nil {
					t.Fatal(err)
				}
				os.WriteFile(got, data, 0o755)
				if out, err := try(dir, cli, append(slices.Clone(c.args), got)...); err != nil {
					t.Fatalf("elfpatch refused: %v\n%s", err, out)
				}
				if c.want != "" {
					if out, _ := try(dir, cli, "--print-rpath", got); strings.TrimSpace(out) != c.want {
						t.Fatalf("rpath %q, want %q", strings.TrimSpace(out), c.want)
					}
				}
				// the file must still be a dynamic MIPS executable the loader accepts
				if out, err := try(dir, readelf, "-d", got); err != nil || !strings.Contains(out, "RLD_MAP_REL") {
					t.Fatalf("readelf -d: %v\n%s", err, out)
				}
				run(t, got)
				ran++
			})
		}
	}
	t.Logf("MIPS lane: %d cases edited and run under %s", ran, filepath.Base(qemu))
}
