//go:build !race

package elfpatch

// raceEnabled is false: allocation counts are exact.
const raceEnabled = false
