package elfpatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRealELFBudgetRatio measures what real files cost the string-reference
// budget, in units per byte of the file, and asserts they stay at a quarter of
// refBudgetFactor at most. It reads the ELF files under ELFPATCH_REAL_GLOBS
// (space-separated globs; the default is the system's libraries and programs)
// and is skipped when none is found. The highest ratio is logged: run with -v.
func TestRealELFBudgetRatio(t *testing.T) {
	globs := []string{"/usr/lib/x86_64-linux-gnu/*.so*", "/usr/lib/x86_64-linux-gnu/*/*.so*", "/usr/bin/*", "/usr/lib/*.so*", "/lib/*.so*"}
	if g := os.Getenv("ELFPATCH_REAL_GLOBS"); g != "" {
		globs = strings.Fields(g)
	}
	var files []string
	for _, g := range globs {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	var n int
	var worst float64
	var worstName, wholeName string
	var whole float64
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil || len(data) < 64 || string(data[:4]) != "\x7fELF" {
			continue
		}
		l, err := loadLayout(data, 0)
		if err != nil {
			continue
		}
		var refs *strRefs
		if err := l.run(func() { refs = collectStrings(l) }); err != nil {
			t.Errorf("%s: a real file is refused by the budget: %v", p, err)
			continue
		}
		n++
		if r := float64(refs.spent) / float64(len(data)); r > worst {
			worst, worstName = r, p
		}
		// the whole verification of an unedited file against itself: the sections,
		// names, references and strings read, on either side
		a, aerr := loadLayout(data, 0)
		b, berr := loadLayout(data, 0)
		if aerr != nil || berr != nil {
			continue
		}
		if err := b.run(func() { checkGrown(a, b, &File{}) }); err != nil {
			t.Errorf("%s: a real file is refused by the verification: %v", p, err)
			continue
		}
		for _, l := range []*layout{a, b} {
			if r := float64(l.bud.max-l.bud.left) / float64(len(data)); r > whole {
				whole, wholeName = r, p
			}
		}
	}
	if n == 0 {
		t.Skip("no ELF file to measure")
	}
	t.Logf("%d real ELF files; highest ratio %.3f units per byte (budget %d) for %s", n, worst, refBudgetFactor, worstName)
	t.Logf("whole verification of a file against itself: highest ratio %.3f units per byte for %s", whole, wholeName)
	if whole > refBudgetFactor/4 {
		t.Errorf("a real file costs %.3f units per byte to verify, over a quarter of the budget (%d): %s", whole, refBudgetFactor, wholeName)
	}
	if worst > refBudgetFactor/4 {
		t.Errorf("a real file costs %.3f units per byte, over a quarter of the budget (%d): %s", worst, refBudgetFactor, worstName)
	}
}
