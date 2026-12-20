# Changelog

## Unreleased (planned v0.10.0)

- Bounds the work a hostile ELF file can cause, in the post-write verification
  and in the editor, with one budget (`max(8 units x file size, 1 MiB)`) per
  CALL: each public edit starts a fresh one (nested edits and `adopt` growth
  spend the running edit's), each query has its own, and nothing is kept on
  the `File`, so any number of calls on one file succeeds and concurrent
  readers share no state. A refusal is `ErrCorrupt`; `SetRpath` returns it
  instead of a verification failure. `ShrinkRpath` probes have their own
  budget (`max(64 units x file size, 2^26)`, about 0.5 s of failing opens on
  fractal) and fail with `ErrTooMuchWork`, not `ErrCorrupt`. Refs #31.
- `RemoveNeeded` and `RemoveRpath` find every match in one pass and compact the
  dynamic table once (were: matches x entries; 78.6 s on a 16.8 MB file, now
  0.24 s). `ShrinkRpath` probes each distinct needed name once per directory,
  charged per probe (40000 names x 1000001 directories: 18.5 s, now 1.0 s).
  `syncSeg` charges its program-header scan.

## Unreleased (planned v0.9.2)

- The `elfpatch` command imports `github.com/go-hamadryad/hamadryad/cobra` with a
  generated prebuilt command table (`cmd/elfpatch/zz_hamadryad_prebuilt.go`;
  regenerate with `hamadryad gen cmd/elfpatch`). spf13/cobra leaves go.mod.
  Whole-process start-up of `--print-rpath` drops by about 0.05 ms (fractal, one
  core, 300 interleaved rounds). Refs #2.
- CLI output is unchanged except on the generated `completion` subcommand: its
  pages print `--help[=true|false]`, and an invalid boolean flag value says
  `must be true or false`.
- CI compiles and runs the `hamadryad`-tagged test, so a stale prebuilt table
  fails CI.
