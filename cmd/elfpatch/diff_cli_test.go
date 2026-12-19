package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// The command-line differential lane: the same argument vector is given to
// patchelf 0.19.3 and to elfpatch (RootCmd, in process), each on its own copy
// of the same files, and what a build system can see is compared: whether the
// command succeeded, what it printed on stdout, which files exist afterwards,
// and what patchelf itself reads back from every ELF file left behind
// (interpreter, RPATH, NEEDED, SONAME). Unlike the layout lane this needs no
// compiler: the fixtures are synthetic images, and a case is an argument vector,
// not an ELF feature.
//
// It runs only against patchelf 0.19.3, the release the flags were read from.
// The layout-oracle CI job builds that release and sets
// ELFPATCH_REQUIRE_DIFF_0193, which turns a missing or different patchelf into
// a failure; the `test` job's apt patchelf is another release, and there the
// lane is a stated skip.

const refVersion = "patchelf 0.19.3"

func refPatchelf(t *testing.T) string {
	t.Helper()
	if why := os.Getenv("ELFPATCH_SKIP_DIFF"); why != "" {
		t.Skip("differential lane skipped: " + why)
	}
	give := func(format string, a ...any) string {
		t.Helper()
		if os.Getenv("ELFPATCH_REQUIRE_DIFF_0193") != "" {
			t.Fatalf("the CLI differential lane is REQUIRED here but "+format, a...)
		}
		t.Skipf("the CLI differential lane needs "+format, a...)
		return ""
	}
	p := os.Getenv("ELFPATCH_PATCHELF")
	if p == "" {
		var err error
		if p, err = exec.LookPath("patchelf"); err != nil {
			return give("patchelf on PATH or ELFPATCH_PATCHELF")
		}
	}
	out, err := exec.Command(p, "--version").Output()
	if err != nil {
		return give("%s --version: %v", p, err)
	}
	got := strings.TrimSpace(string(out))
	// The CI job builds the reference with cmake from a pinned commit, and that
	// build prints "patchelf" with no version: only there, where the pin is
	// declared, is that accepted. Any other binary must say it is 0.19.3, so a
	// neighbouring release cannot pass.
	if got == "patchelf" && os.Getenv("ELFPATCH_PATCHELF_PINNED") == "2b4b49d36b62690860414dd127f567be4f1f3208" {
		return p
	}
	if got != refVersion {
		return give("%s, this is %q", refVersion, got)
	}
	return p
}

type cliCase struct {
	name    string
	fixture string            // "dyn", "bare" (no .dynamic), "so" (growable shared object), "exe"
	files   map[string]string // extra files, by name in the case directory
	env     []string
	args    []string // {f} is the fixture, {d} the directory
	// sameBytes lists files that must be byte-identical between the two tools.
	sameBytes []string
}

// bare is a statically linked executable's shape: no program headers, so no
// PT_DYNAMIC, and no sections, so no .dynamic.
func bare() []byte {
	b := elfgen.Build(elfgen.Spec{})
	b[56], b[57] = 0, 0 // e_phnum
	return b
}

// noDynamic keeps the section headers of a dynamic image but takes away what
// both tools look for: the section is renamed (patchelf finds .dynamic by name)
// and every PT_DYNAMIC becomes PT_NULL (elfpatch tests the segment), so the
// section header table, which patchelf requires, is a real one.
func noDynamic(img []byte) []byte {
	b := slices.Clone(img)
	if i := bytes.Index(b, []byte(".dynamic\x00")); i >= 0 {
		b[i+7] = 'x'
	}
	phoff := int(binary.LittleEndian.Uint64(b[32:]))
	phentsize := int(binary.LittleEndian.Uint16(b[54:]))
	for i := 0; i < int(binary.LittleEndian.Uint16(b[56:])); i++ {
		p := phoff + i*phentsize
		if binary.LittleEndian.Uint32(b[p:]) == 2 { // PT_DYNAMIC
			binary.LittleEndian.PutUint32(b[p:], 0)
		}
	}
	return b
}

func cliFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	// Images with section headers: patchelf finds .dynamic by section name.
	dyn := elfgen.BuildLayout(elfgen.LSpec{
		Interp: "/lib/ld.so.1", Needed: []string{"libfoo.so.1", "libm.so.6"}, Soname: "libp.so",
		Rpath: "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa", Symbols: []string{"main"}, Notes: true,
	})
	return map[string][]byte{
		"dyn":  dyn,
		"so":   dyn,
		"bare": bare(),
		// with section headers, so patchelf's own view of .dynamic is exercised
		"nodyn": noDynamic(dyn),
	}
}

// prepare writes the fixture and the case's files into a fresh directory.
func (c cliCase) prepare(t *testing.T, fx map[string][]byte) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "f"), fx[c.fixture], 0o755); err != nil {
		t.Fatal(err)
	}
	for n, v := range c.files {
		if v == "<dir>" {
			if err := os.Mkdir(filepath.Join(d, n), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(filepath.Join(d, n), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (c cliCase) argv(d string) []string {
	var out []string
	for _, a := range c.args {
		a = strings.ReplaceAll(a, "{f}", filepath.Join(d, "f"))
		out = append(out, strings.ReplaceAll(a, "{d}", d))
	}
	return out
}

// outcome is what a build system could observe of one run.
type outcome struct {
	ok     bool
	stdout string
	files  []string          // names in the directory, sorted
	reads  map[string]string // per ELF file: what patchelf reads back from it
	bytes  map[string][]byte // the files named by sameBytes
}

func observe(t *testing.T, ref, d string, ok bool, stdout string, same []string) outcome {
	t.Helper()
	o := outcome{ok: ok, stdout: stdout, reads: map[string]string{}, bytes: map[string][]byte{}}
	ents, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		o.files = append(o.files, e.Name())
		p := filepath.Join(d, e.Name())
		if e.IsDir() {
			continue
		}
		b, _ := os.ReadFile(p)
		if !bytes.HasPrefix(b, []byte("\x7fELF")) {
			continue
		}
		var sb strings.Builder
		for _, q := range []string{"--print-interpreter", "--print-rpath", "--print-needed", "--print-soname"} {
			c := exec.Command(ref, q, p)
			var so, se bytes.Buffer
			c.Stdout, c.Stderr = &so, &se
			err := c.Run()
			sb.WriteString(q + " ok=" + map[bool]string{true: "y", false: "n"}[err == nil] + " " + so.String() + "|")
		}
		o.reads[e.Name()] = sb.String()
	}
	for _, n := range same {
		o.bytes[n], _ = os.ReadFile(filepath.Join(d, n))
	}
	return o
}

func TestDifferentialCLI(t *testing.T) {
	ref := refPatchelf(t)
	fx := cliFixtures(t)
	cur := "/opt/placeholder/aaaaaaaaaaaaaaaaaaaa"
	long := "/" + strings.Repeat("z", 300)
	cases := []cliCase{
		// 1. @FILE
		{name: "set-rpath @FILE", fixture: "dyn", files: map[string]string{"a": "/from/file"}, args: []string{"--set-rpath", "@{d}/a", "{f}"}},
		{name: "set-rpath @FILE keeps the trailing newline", fixture: "dyn", files: map[string]string{"a": "/from/file\n"}, args: []string{"--set-rpath", "@{d}/a", "{f}"}},
		{name: "set-rpath @FILE empty", fixture: "dyn", files: map[string]string{"a": ""}, args: []string{"--set-rpath", "@{d}/a", "{f}"}},
		{name: "set-rpath @FILE longer than the slot (grows)", fixture: "so", files: map[string]string{"a": long}, args: []string{"--set-rpath", "@{d}/a", "{f}"}},
		{name: "add-rpath @FILE", fixture: "so", files: map[string]string{"a": "/added"}, args: []string{"--add-rpath", "@{d}/a", "{f}"}},
		{name: "set-soname @FILE", fixture: "so", files: map[string]string{"a": "libnew.so"}, args: []string{"--set-soname", "@{d}/a", "{f}"}},
		{name: "set-interpreter @FILE", fixture: "dyn", files: map[string]string{"a": "/ld.so"}, args: []string{"--set-interpreter", "@{d}/a", "{f}"}},
		{name: "set-interpreter @FILE empty is a no-op", fixture: "dyn", files: map[string]string{"a": ""}, args: []string{"--set-interpreter", "@{d}/a", "{f}"}},
		{name: "set-interpreter empty is a no-op", fixture: "dyn", args: []string{"--set-interpreter", "", "{f}"}},
		{name: "remove-needed @FILE", fixture: "dyn", files: map[string]string{"a": "libm.so.6"}, args: []string{"--remove-needed", "@{d}/a", "{f}"}},
		{name: "remove-needed @FILE with a newline removes nothing", fixture: "dyn", files: map[string]string{"a": "libm.so.6\n"}, args: []string{"--remove-needed", "@{d}/a", "{f}"}},
		{name: "add-needed @FILE", fixture: "so", files: map[string]string{"a": "libextra.so.1"}, args: []string{"--add-needed", "@{d}/a", "{f}"}},
		{name: "output @FILE", fixture: "dyn", files: map[string]string{"a": "{d}/out"}, args: []string{"--set-rpath", "/x", "--output", "@{d}/a", "{f}"}},
		{name: "@FILE missing", fixture: "dyn", args: []string{"--set-rpath", "@{d}/missing", "{f}"}, sameBytes: []string{"f"}},
		{name: "@FILE is a directory", fixture: "dyn", files: map[string]string{"a": "<dir>"}, args: []string{"--set-rpath", "@{d}/a", "{f}"}, sameBytes: []string{"f"}},
		// patchelf takes these literally: an '@' is part of the value.
		{name: "replace-needed is literal", fixture: "dyn", files: map[string]string{"a": "libm.so.6"}, args: []string{"--replace-needed", "@{d}/a", "libq.so", "{f}"}},
		{name: "allowed-rpath-prefixes is literal", fixture: "so", files: map[string]string{"a": "/a"}, args: []string{"--shrink-rpath", "--allowed-rpath-prefixes", "@{d}/a", "{f}"}},
		{name: "a file name starting with @ is a file name", fixture: "dyn", args: []string{"--print-rpath", "@{d}/a"}},

		// 2. --output writes even when nothing changed
		{name: "output, set-rpath to the current value", fixture: "dyn", args: []string{"--set-rpath", cur, "--output", "{d}/out", "{f}"}, sameBytes: []string{"out", "f"}},
		{name: "output, no edit at all", fixture: "dyn", args: []string{"--output", "{d}/out", "{f}"}, sameBytes: []string{"out", "f"}},
		{name: "output with a print", fixture: "dyn", args: []string{"--print-needed", "--output", "{d}/out", "{f}"}, sameBytes: []string{"out", "f"}},
		{name: "output, remove-needed of a library not needed", fixture: "dyn", args: []string{"--remove-needed", "libnone.so", "--output", "{d}/out", "{f}"}, sameBytes: []string{"out", "f"}},
		{name: "output, an edit that changes something", fixture: "dyn", args: []string{"--set-rpath", "/y", "--output", "{d}/out", "{f}"}},

		// 3. a file without .dynamic
		{name: "print-rpath, no .dynamic", fixture: "bare", args: []string{"--print-rpath", "{f}"}},
		{name: "print-needed, no .dynamic", fixture: "bare", args: []string{"--print-needed", "{f}"}},
		{name: "print-soname, no .dynamic", fixture: "bare", args: []string{"--print-soname", "{f}"}},
		{name: "print-interpreter, no .dynamic", fixture: "bare", args: []string{"--print-interpreter", "{f}"}},
		{name: "print-rpath, sections but no .dynamic", fixture: "nodyn", args: []string{"--print-rpath", "{f}"}},
		{name: "print-needed, sections but no .dynamic", fixture: "nodyn", args: []string{"--print-needed", "{f}"}},
		{name: "print-soname, sections but no .dynamic", fixture: "nodyn", args: []string{"--print-soname", "{f}"}},
		{name: "print-interpreter, sections but no .dynamic", fixture: "nodyn", args: []string{"--print-interpreter", "{f}"}},
		// an empty value changes nothing but the file is still opened
		{name: "set-interpreter empty", fixture: "dyn", args: []string{"--set-interpreter", "", "{f}"}, sameBytes: []string{"f"}},
		{name: "set-interpreter empty, missing file", fixture: "dyn", args: []string{"--set-interpreter", "", "{d}/missing"}},
		{name: "set-interpreter empty, not ELF", fixture: "dyn", files: map[string]string{"t": "not an ELF file\n"}, args: []string{"--set-interpreter", "", "{d}/t"}},
		{name: "set-interpreter empty @FILE, missing file", fixture: "dyn", files: map[string]string{"e": ""}, args: []string{"--set-interpreter", "@{d}/e", "{d}/missing"}},
		{name: "output empty", fixture: "dyn", args: []string{"--output", "", "{f}"}, sameBytes: []string{"f"}},
		{name: "output empty, missing file", fixture: "dyn", args: []string{"--output", "", "{d}/missing"}},
		{name: "print-rpath, dynamic", fixture: "dyn", args: []string{"--print-rpath", "{f}"}},
		{name: "print-needed, dynamic", fixture: "dyn", args: []string{"--print-needed", "{f}"}},

		// 4. flags
		{name: "interpreter", fixture: "dyn", args: []string{"--interpreter", "/ld.so", "{f}"}},
		{name: "interpreter @FILE", fixture: "dyn", files: map[string]string{"a": "/ld.so"}, args: []string{"--interpreter", "@{d}/a", "{f}"}},
		{name: "debug on a print", fixture: "dyn", args: []string{"--debug", "--print-rpath", "{f}"}},
		{name: "debug on an edit", fixture: "dyn", args: []string{"--debug", "--set-rpath", "/d", "{f}"}},
		{name: "PATCHELF_DEBUG", fixture: "dyn", env: []string{"PATCHELF_DEBUG=0"}, args: []string{"--set-rpath", "/d", "{f}"}},
		{name: "no-sort, in place", fixture: "dyn", args: []string{"--no-sort", "--set-rpath", "/d", "{f}"}},
		{name: "no-clobber-old-sections, in place", fixture: "dyn", args: []string{"--no-clobber-old-sections", "--set-rpath", "/d", "{f}"}},
	}
	ran := 0
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got [2]outcome
			for i, tool := range []string{"patchelf", "elfpatch"} {
				d := c.prepare(t, fx)
				// the case's files may name the directory
				for n, v := range c.files {
					if strings.Contains(v, "{d}") {
						os.WriteFile(filepath.Join(d, n), []byte(strings.ReplaceAll(v, "{d}", d)), 0o644)
					}
				}
				args := c.argv(d)
				var stdout string
				var ok bool
				if tool == "patchelf" {
					cmd := exec.Command(ref, args...)
					cmd.Env = append(os.Environ(), c.env...)
					var so, se bytes.Buffer
					cmd.Stdout, cmd.Stderr = &so, &se
					ok = cmd.Run() == nil
					stdout = so.String()
				} else {
					for _, e := range c.env {
						k, v, _ := strings.Cut(e, "=")
						t.Setenv(k, v)
					}
					var err error
					stdout, _, err = do(t, args...)
					ok = err == nil
				}
				got[i] = observe(t, ref, d, ok, stdout, c.sameBytes)
			}
			p, e := got[0], got[1]
			if p.ok != e.ok {
				t.Errorf("patchelf ok=%v, elfpatch ok=%v", p.ok, e.ok)
			}
			if p.stdout != e.stdout {
				t.Errorf("stdout: patchelf %q, elfpatch %q", p.stdout, e.stdout)
			}
			if !slices.Equal(p.files, e.files) {
				t.Errorf("files left: patchelf %v, elfpatch %v", p.files, e.files)
			}
			for n, v := range p.reads {
				if e.reads[n] != v {
					t.Errorf("%s as patchelf reads it back: after patchelf %q, after elfpatch %q", n, v, e.reads[n])
				}
			}
			for n, v := range p.bytes {
				if !bytes.Equal(v, e.bytes[n]) {
					t.Errorf("%s differs byte for byte", n)
				}
			}
		})
		ran++
	}
	t.Logf("CLI differential lane: %d argument vectors compared against %s", ran, refVersion)
}
