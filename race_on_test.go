//go:build race

package elfpatch

// raceEnabled is true under -race, where sync.Pool drops items at random and
// allocation counts of the same call vary by a few.
const raceEnabled = true
