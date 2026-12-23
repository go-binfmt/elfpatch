package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readRenameMapJudged calls readRenameMap and reports a crash as a failure of
// the test, so that a refusal that is missing is seen as one.
func readRenameMapJudged(t *testing.T, name string) (m map[string]string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("readRenameMap(%q) crashed instead of refusing: %v", name, r)
			err = fmt.Errorf("crashed")
		}
	}()
	return readRenameMap(name)
}

func TestReadRenameMapRefusals(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if m, err := readRenameMapJudged(t, missing); err == nil || m != nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("a missing file: got %v, %v", m, err)
	}
	if m, err := readRenameMapJudged(t, dir); err == nil || m != nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: got %v, %v", m, err)
	}
	bad := filepath.Join(dir, "bad.map")
	if err := os.WriteFile(bad, []byte("a b c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := readRenameMapJudged(t, bad); err == nil || m != nil || !strings.Contains(err.Error(), "bad.map") || !strings.Contains(err.Error(), "want OLD NEW") {
		t.Errorf("a malformed map: got %v, %v", m, err)
	}
	good := filepath.Join(dir, "good.map")
	if err := os.WriteFile(good, []byte("a b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := readRenameMapJudged(t, good); err != nil || m["a"] != "b" || len(m) != 1 {
		t.Errorf("a good map: got %v, %v", m, err)
	}
}

// A regular file that cannot be opened is refused with the reason; the test is
// not run by a user for whom the mode makes no difference (root).
func TestReadRenameMapRefusesAnUnreadableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "locked.map")
	if err := os.WriteFile(p, []byte("a b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(p); err == nil {
		f.Close()
		t.Skip("this user reads a mode-0 file")
	}
	m, err := readRenameMapJudged(t, p)
	if err == nil || m != nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("an unreadable file: got %v, %v", m, err)
	}
}
