# Changelog

## v0.12.0

- `--rename-dynamic-symbols MAPFILE` / `File.RenameDynamicSymbols` /
  `ParseRenameMap`: renames dynamic symbols (`OLD NEW` per line), appends the
  new names to `.dynstr` (the file may grow), rebuilds `.hash` and `.gnu.hash`
  and reorders `.dynsym` by the new `.gnu.hash` buckets, carrying `.gnu.version`
  and the relocation symbol indices along. Atomic. The map file is untrusted:
  at most 1 MiB, 65536 entries, names of at most 4096 bytes without NUL, `@`
  or empty; a duplicate OLD, an unknown OLD (`ErrNoSymbol`), a second rename,
  a rename together with `--clear-symbol-version`, and MIPS are refused.
  Against patchelf 0.18.0 the renamed symbol sets are equal and the renamed
  programs run; the bytes differ (layout), and patchelf ignores an unknown OLD.
  Fuzz targets: `FuzzParseRenameMap`, `FuzzRenameHash`, `FuzzRenameImage`.
- The reorder follows only what it knows holds `.dynsym` indices (`.hash`,
  `.gnu.hash`, `.gnu.version`, `SHT_REL`/`SHT_RELA`), so it refuses, with
  nothing written: any other section tied to `.dynsym` (an allow-list), Android
  packed relocations (`SHT_ANDROID_REL[A]`, `DT_ANDROID_*`), `SHT_CREL`/
  `DT_CREL`, `SHT_SUNW_syminfo`/`DT_SYMINFO`, any OS-range dynamic tag that is
  not on a short list of those toolchains write, and a `.gnu.hash` whose second
  shift is 32 or more (C masks the count, Go's `>>` gives 0). The OS range is
  0x60000000..0x6fffffff (LLVM's DT_LOOS), so no unlisted tag passes in it.
  `SHT_CREL` is 0x40000014 and `DT_CREL` 0x40000026 (LLVM `ELF.h` and
  `DynamicTags.def`, Apache-2.0); the Android tags, `SHT_SUNW_syminfo` and
  `DT_SYMINFO` were checked against those and FreeBSD `elf_common.h`.
- `--build-resolution-cache` stays unsupported. The rename is #43, part 2 of
  issue #16.
- `--clear-symbol-version SYM` / `File.ClearSymbolVersion`: binds the named
  dynamic symbols to `VER_NDX_GLOBAL` in `.gnu.version`, in place, atomically.
  Unlike patchelf 0.18.0, an unknown or empty name and a file without
  `.gnu.version` are refused (`ErrNoSymbol`, `ErrUnsupported`, `ErrNoVersym`).
  The post-write verifier accepts exactly the cleared entries as changes.
- A file with a non-allocated `.note.nixos.ldcache` section outside every
  `PT_NOTE` (what `patchelf --build-resolution-cache` writes) is no longer
  refused when an edit grows it: the section is dropped, the section table
  and the `SHT_GROUP` members renumbered. An allocated note, or one inside a
  `PT_NOTE`, keeps the refusal. An edit in place keeps the note, stale when it
  changed how libraries resolve. patchelf 0.18.0 keeps the note on growth, so this follows
  issue #16's report of 0.19.3 and is not pinned against the oracle. #42,
  part 1 of issue #16.
- Text only, no behaviour change (#41). The post-write verification's refusal
  for a segment's flags or alignment now states the condition it tests. The
  budget paragraph of v0.11.0 says what the code does (a budget for the `File`'s
  own work, one per layout, one per query). Correction to the v0.10.0 entry
  below, which is restored to its released wording: in the current code
  `SetExecStack` on a file with no PT_GNU_STACK and no spare PT_NULL rewrites
  the program header table (a new PT_GNU_STACK and usually a new PT_LOAD to map
  the moved table, as patchelf does; the PT_LOAD that holds the table is
  extended to cover it where it can be, with or without a PT_PHDR), and an
  ET_EXEC with neither header is still refused, because none can grow here.

## v0.11.0

- Bounds the work a hostile ELF file can cause, in the post-write verification
  and in the editor, with budgets of `max(8 units x file size, 1 MiB)`: each
  public edit starts a fresh one for the `File`'s own work (nested edits and
  `adopt` growth spend the running edit's); each layout an edit builds (the one
  it edits and the two the post-write verification loads) has its own, sized by
  its own image; each query has its own. Nothing is kept on
  the `File`, so any number of calls on one file succeeds and concurrent
  readers share no state. A refusal is `ErrCorrupt`; `SetRpath` returns it
  instead of a verification failure. `ShrinkRpath` probes have their own
  budget (`max(64 units x file size, 2^26)`, about 0.5 s of failing opens on
  fractal) and fail with `ErrTooMuchWork`, not `ErrCorrupt`. #35, Refs #31.
- `RemoveNeeded` and `RemoveRpath` charge their one compaction of `.dynamic`
  to the budget. `ShrinkRpath` probes each distinct needed name once per directory,
  charged per probe (40000 names x 1000001 directories: 18.5 s, now 1.0 s).
  `syncSeg` charges its program-header scan. The budget is taken at the start
  of the transaction of each public edit (`begin`); a rolled back edit leaves
  the `File` as it was, budget included.

## v0.10.2

- A grown program header table stays inside the PT_LOAD that mapped the old one
  whether or not the file has a PT_PHDR (before, only a file with PT_PHDR was
  covered). On musl a table that no PT_LOAD maps is not recorded, so
  `dl_iterate_phdr` reports `phnum` 0 for the library and a C++ exception thrown
  through it aborts the process; glibc copies the table from the file and is
  unaffected. When the segment cannot be extended (a memory-only tail, or the
  next PT_LOAD is in the way) it is left as it is, and the post-write
  verification then refuses the file, since its input mapped the table and its
  output does not: v0.10.1 wrote such files with `phnum` 0 on musl. A file whose
  input never mapped the table is still accepted. A PT_LOAD with `p_memsz` 0
  is in the way only as glibc and musl map it: at an address that is not
  page-aligned it owns the page that holds it, at an aligned one it owns
  nothing. A segment end that would wrap the
  address space (2^64) is refused, in the editor and in the
  verification.

## v0.10.1

- A growth keeps the PT_LOAD entries in ascending p_vaddr order, as the ELF
  gABI requires. patchelf sorts the whole table by p_paddr, which gives the same
  order wherever p_paddr and p_vaddr agree; on a file where they disagree (also
  where p_paddr is p_vaddr plus a constant positive offset) elfpatch now orders
  the PT_LOAD entries by p_vaddr. The post-write verification also refuses a
  table whose PT_LOAD entries are out of order.

## v0.10.0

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
