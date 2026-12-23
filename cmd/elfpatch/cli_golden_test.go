package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// updateGolden rewrites testdata/cli-golden.txt from the CURRENT build. The
// committed file was produced by v0.9.0 (spf13 cobra), before the command
// moved to hamadryad's cobra: it is the equality oracle for every user-visible
// byte of the command line (--help, usage, error texts, exit codes, output
// files) and must not be regenerated to make a failing run pass.
var updateGolden = flag.Bool("update-cli-golden", false, "rewrite testdata/cli-golden.txt")

const (
	goldenFixture = "../../testdata/runpath-64le.elf"
	goldenStatic  = "../../testdata/tail-32be.elf"
	goldenPath    = "testdata/cli-golden.txt"
)

// runCLI is main() with the process-level pieces replaced: the same Execute,
// the same "elfpatch: " error line, the same exit status 1.
func runCLI(args []string) (stdout, stderr string, code int) {
	var so, se bytes.Buffer
	cmd := RootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(&so)
	cmd.SetErr(&se)
	defer func() {
		// A crash becomes a golden mismatch (an assertion), not a dead test
		// binary that no assertion explains.
		if r := recover(); r != nil {
			stdout, stderr, code = so.String(), fmt.Sprintf("%sCRASHED: %v\n", se.String(), r), 2
		}
	}()
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "elfpatch:", err)
		code = 1
	}
	return so.String(), se.String(), code
}

func goldenCases() [][]string {
	f, s := goldenFixture, goldenStatic
	return [][]string{
		{"--help"}, {"-h"}, {"--help", "--print-rpath"}, {"--print-rpath", "--help", f}, {"-h", f},
		{}, {"--version"}, {"--version", f}, {"--version", "--help"},
		{"--print-rpath", f}, {"--print-interpreter", f}, {"--print-needed", f}, {"--print-soname", f},
		{"--print-os-abi", f}, {"--print-execstack", f},
		{"--print-rpath", "--print-needed", "--print-os-abi", f},
		{"--print-rpath", s}, {"--print-needed", s}, {"--print-interpreter", s}, {"--print-soname", s},
		{"--print-rpath", f, f}, {"--print-rpath", "/nonexistent/file"}, {"--print-rpath"},
		{f}, {"--debug", f}, {"--no-sort", f}, {"--no-clobber-old-sections", f}, {"--force-rpath", f},
		{"--set-rpath", "/y", "--output", "$TMP/o1", f},
		{"--set-rpath", "/y", "--force-rpath", "--output", "$TMP/o2", f},
		{"--set-rpath", "/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa", "--output", "$TMP/o3", f},
		{"--add-rpath", "/z", "--output", "$TMP/o4", f},
		{"--set-rpath", "/y", "--add-rpath", "/z", f},
		{"--remove-rpath", "--output", "$TMP/o5", f},
		{"--shrink-rpath", "--output", "$TMP/o6", f},
		{"--shrink-rpath", "--allowed-rpath-prefixes", "/opt", "--output", "$TMP/o7", f},
		{"--set-interpreter", "/lib/ld.so", "--output", "$TMP/o8", f},
		{"--interpreter", "/lib/ld.so", "--output", "$TMP/o9", f},
		{"--set-interpreter", "", f},
		{"--set-soname", "libx.so", "--output", "$TMP/o10", f},
		{"--add-needed", "libextra.so.1", "--output", "$TMP/o11", f},
		{"--add-needed", "liba.so", "--add-needed", "libb.so", "--output", "$TMP/o12", f},
		{"--remove-needed", "libc.so.6", "--output", "$TMP/o13", f},
		{"--replace-needed", "libc.so.6", "libd.so", "--output", "$TMP/o14", f},
		{"--replace-needed", "libc.so.6", f},
		{"--replace-needed", f},
		{"--replace-needed=a", f},
		{"--set-os-abi", "Linux", "--output", "$TMP/o15", f},
		{"--set-os-abi", "nope", f},
		{"--clear-execstack", "--output", "$TMP/o16", f},
		{"--set-execstack", "--output", "$TMP/o17", f},
		{"--no-default-lib", "--output", "$TMP/o18", f},
		{"--add-debug-tag", "--output", "$TMP/o19", f},
		{"--dry-run", "--set-rpath", "/y", f},
		{"--dry-run", "--add-needed", "libextra.so.1", f},
		{"--output", "$TMP/o20", f},
		{"--output", "", f},
		{"--output", "$TMP/o21", "--set-rpath", "/y", f, f},
		{"--page-size", "4096", "--set-rpath", "/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa/aaaaaaaaa", "--output", "$TMP/o22", f},
		{"--page-size", "abc", f},
		{"--page-size", "-1", f},
		{"--page-size"},
		{"--set-rpath"},
		{"--set-rpath", "@/nonexistent/arg", f},
		{"--set-rpath", "@../../testdata", f},
		{"--set-rpath", "@$TMP/arg", "--output", "$TMP/o23", f},
		{"--clear-symbol-version", "x", f},
		{"--rename-dynamic-symbols", "x", f},
		{"--build-resolution-cache", f},
		{"--nope", f}, {"-x", f}, {"--", f}, {"--print-rpath", "--", f},
		{"--print-rpath=true", f}, {"--print-rpath=false", f}, {"--print-rpath=maybe", f},
		{"--set-rpa", "/y", f},
		{"--set-no-sort", f},
		{"help"}, {"help", "--print-rpath"}, {"completion"}, {"completion", "bash"},
		{"__complete", "--print"}, {"__complete", ""}, {"__complete", "--set-os-abi", ""},
		{"__completeNoDesc", "--print"},
	}
}

func TestCLIGolden(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the golden file records unix error texts and paths")
	}
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "arg"), []byte("/from/file"), 0o644); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, a := range goldenCases() {
		args := make([]string, len(a))
		for i, s := range a {
			args[i] = strings.ReplaceAll(s, "$TMP", tmp)
		}
		so, se, code := runCLI(args)
		if len(a) > 0 && a[0] == "completion" {
			// The flags of cobra's own "completion" commands are bool flags of
			// hamadryad's pflag, which prints "--help[=true|false]" (spf13/pflag
			// v1.1.0 wording); v0.9.0 printed "--help". Only these generated pages
			// differ and only by that suffix, so it is dropped for them alone.
			so = strings.ReplaceAll(so, "[=true|false]", "")
			se = strings.ReplaceAll(se, "[=true|false]", "")
		}
		fmt.Fprintf(&b, "=== %q\nexit %d\n--- stdout\n%s--- stderr\n%s", a, code, scrub(so, tmp), scrub(se, tmp))
		for i, s := range a {
			if strings.HasPrefix(s, "$TMP/o") && i > 0 && a[i-1] == "--output" {
				data, err := os.ReadFile(args[i])
				if err != nil {
					fmt.Fprintf(&b, "--- output file: %v\n", scrub(err.Error(), tmp))
					continue
				}
				fmt.Fprintf(&b, "--- output file %s sha256 %x\n", s, sha256.Sum256(data))
			}
		}
	}
	got := b.String()
	if *updateGolden {
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(g) && i < len(w); i++ {
			if g[i] != w[i] {
				t.Fatalf("CLI output differs from v0.9.0 at line %d:\n got: %s\nwant: %s", i+1, g[i], w[i])
			}
		}
		t.Fatalf("CLI output differs from v0.9.0 in length: %d lines, want %d", len(g), len(w))
	}
}

func scrub(s, tmp string) string { return strings.ReplaceAll(s, tmp, "$TMP") }
