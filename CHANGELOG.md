# Changelog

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
