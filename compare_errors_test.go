package elfpatch

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A failing comparison is an error returned as is, not a verdict about the
// bytes: every call of the comparison, in turn, is made to fail.
func TestVerifyReturnsComparisonErrors(t *testing.T) {
	orig := bigImage()
	f := mustParse(t, slices.Clone(orig))
	if _, err := f.SetRpath("/qqqqqqqq", false); err != nil {
		t.Fatal(err)
	}
	out := slices.Clone(f.data)
	calls := 0
	if err := verifyWith(orig, out, f, func(lo, hi uint64) (bool, error) {
		calls++
		return true, nil
	}); err != nil {
		t.Fatalf("honest comparison refused: %v", err)
	}
	if calls < 2 {
		t.Fatalf("only %d comparisons made", calls)
	}
	boom := errors.New("boom")
	for n := 1; n <= calls; n++ {
		i := 0
		err := verifyWith(orig, out, f, func(lo, hi uint64) (bool, error) {
			i++
			if i == n {
				return false, boom
			}
			return true, nil
		})
		if !errors.Is(err, boom) || errors.Is(err, ErrVerify) {
			t.Errorf("comparison %d failing: got %v", n, err)
		}
	}
}

// A temp file that cannot be read back is an error, for both write paths.
func TestReadBackOfAClosedTempFileIsAnError(t *testing.T) {
	orig := bigImage()
	f := mustParse(t, slices.Clone(orig))
	if _, err := f.SetRpath("/qqqqqqqq", false); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := writeFile(t, dir, "in", orig)
	closed, err := os.Create(filepath.Join(dir, "closed"))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	// The read error itself, not a verdict that the bytes differ.
	if err := grownCheck(orig, f)(closed); !errors.Is(err, os.ErrClosed) || errors.Is(err, ErrVerify) {
		t.Errorf("grownCheck on a closed file: %v", err)
	}
	if err := inPlaceCheck(src, orig, len(orig), f)(closed); err == nil || errors.Is(err, ErrVerify) {
		t.Errorf("inPlaceCheck on a closed file: %v", err)
	}
}

// A temp file whose size cannot be read is an error, and leaves nothing behind.
func TestTempSizeFailureIsAnError(t *testing.T) {
	boom := errors.New("stat boom")
	old := statTemp
	statTemp = func(*os.File) (os.FileInfo, error) { return nil, boom }
	defer func() { statTemp = old }()
	dir := t.TempDir()
	err := writeTemp(filepath.Join(dir, "out"), 0o644, false, 0,
		func(*os.File) error { return nil }, func(*os.File) error { return nil })
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("left behind: %v", ents)
	}
}
