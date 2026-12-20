# Changelog

## Unreleased

- A grown program header table stays inside the PT_LOAD that mapped the old one
  whether or not the file has a PT_PHDR (before, only a file with PT_PHDR was
  covered). On musl a table that no PT_LOAD maps is not recorded, so
  `dl_iterate_phdr` reports `phnum` 0 for the library and a C++ exception thrown
  through it aborts the process; glibc copies the table from the file and is
  unaffected. When the next PT_LOAD is in the way the segment is left as it is.
  The post-write verification refuses a file whose input mapped the table and
  whose output does not.
- A growth keeps the PT_LOAD entries in ascending p_vaddr order, as the ELF
  gABI requires. patchelf sorts the whole table by p_paddr, which gives the same
  order wherever p_paddr and p_vaddr agree; on a file where they disagree
  elfpatch now orders the PT_LOAD entries by p_vaddr. The post-write
  verification also refuses a table whose PT_LOAD entries are out of order.

## Unreleased (planned v0.10.0)

- `SetExecStack` and `--set-execstack` / `--clear-execstack` on a file with no
  PT_GNU_STACK and no spare PT_NULL no longer fail with ErrNoSpace: the program
  header table grows by one entry and a PT_GNU_STACK is appended, as patchelf
  does. An ET_EXEC whose table cannot grow is still refused.
- Every public editing method is all-or-nothing: an edit that returns an error
  leaves the File (bytes and parsed state) as it was. A growth no longer makes a
  second copy of the image (200 MiB, one `AddNeeded`: 421 MB allocated before
  this fix, 211 MB after). The undo journal is append-only (one record per
  write, undone in reverse), so its cost does not depend on the order of the
  offsets a file chooses; each edit writes each range a bounded number of times.
  A panic that unwinds through an edit rolls the File back and is then raised
  again to the caller.
- `RemoveNeeded` and `RemoveRpath` remove all their matches in one compaction of
  `.dynamic` (linear in the entries, not once per match); 8000 matches on a
  208 KB file journal 128 KB.

## v0.9.2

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
