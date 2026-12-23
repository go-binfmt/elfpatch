<p align="center"><img src="https://raw.githubusercontent.com/go-binfmt/brand/main/social/go-binfmt-elfpatch.png" alt="go-binfmt/elfpatch" width="720"></p>

# go-binfmt/elfpatch

[![CI](https://github.com/go-binfmt/elfpatch/actions/workflows/ci.yml/badge.svg)](https://github.com/go-binfmt/elfpatch/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/go-binfmt/elfpatch.svg)](https://pkg.go.dev/github.com/go-binfmt/elfpatch)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-0A6E96)](LICENSE)

A pure-Go replacement for the subset of [NixOS patchelf](https://github.com/NixOS/patchelf)
that package builders use: read and edit the **interpreter**, **RPATH/RUNPATH**,
**DT_SONAME** and **DT_NEEDED** of ELF files, growing the file the way patchelf
does when a value does not fit. No cgo, no C toolchain, static binaries for
Linux, macOS, the BSDs and Windows.

```
go install github.com/go-binfmt/elfpatch/cmd/elfpatch@latest

elfpatch --print-rpath bin/tool
elfpatch --set-rpath '$ORIGIN/../lib' bin/tool
elfpatch --set-interpreter /lib/ld-musl-x86_64.so.1 bin/tool
elfpatch --remove-needed libm.so.6 --shrink-rpath bin/tool
elfpatch --dry-run --set-rpath '$ORIGIN/lib' bin/tool     # prints the change, writes nothing
```

The library is `github.com/go-binfmt/elfpatch` (`Open`, `Parse`, `Patch`, and the
`File` methods `Interpreter`, `Needed`, `Soname`, `Rpath`, `Runpath`,
`SetInterpreter`, `SetRpath`, `AddRpath`, `RemoveRpath`, `RemoveNeeded`,
`ReplaceNeeded`, `AddNeeded`, `SetSoname`, `ShrinkRpath(allowedPrefixes)`,
and `SplitColon`).

MIPS links are handled: removal in place keeps `DT_MIPS_RLD_MAP_REL` (relative
to its own `.dynamic` slot) pointing at `.rld_map`, the verifier refuses an edit
that does not, and growth moves `.MIPS.xhash` with `DT_MIPS_XHASH`.

## In place, verified (phase 1)

A value that fits is written **in place**: into the slot the linker reserved,
zero-padded. Phase 2 (below) grows the file when it does not fit; a file that
cannot be grown (no section headers) refuses with `ErrNoSpace`, exit 1, and
nothing is written; a value is never truncated.

| patchelf flag | elfpatch |
|---|---|
| `--print-interpreter`, `--print-rpath`, `--print-needed`, `--print-soname` | same output (`--print-soname` prints nothing, exit 0, when there is none or the file is not a shared object, as patchelf does) |
| `--remove-rpath` | removes the entry (later dynamic entries shift down, as patchelf does) |
| `--shrink-rpath` | as patchelf: keeps non-absolute entries (`$ORIGIN/...`), drops absolute or empty entries that provide no not-yet-found `DT_NEEDED` library |
| `--allowed-rpath-prefixes a:b` | with `--shrink-rpath`, also drops absolute entries under none of these prefixes |
| `--remove-needed` | removes the entries; no match is not an error |
| `--version`, `--output FILE`, `--dry-run` | yes (`--dry-run` is ours) |
| `--interpreter` | alias of `--set-interpreter`, as in patchelf; an empty value (or an empty `@FILE`) is a no-op, as in patchelf |
| `--debug`, `PATCHELF_DEBUG` | accepted, no effect (elfpatch prints nothing extra) |
| `--no-sort`, `--no-clobber-old-sections` | accepted for an edit in place, where patchelf ignores them too; **refused** (exit 1, nothing written) when the edit grows the file, because patchelf's unsorted layout is not implemented |

Command-line behaviours taken from patchelf 0.19.3, checked against it by the
`TestDifferentialCLI` lane:

* **`@FILE`.** `--set-interpreter`, `--interpreter`, `--set-soname`,
  `--set-rpath`, `--add-rpath`, `--add-needed`, `--remove-needed` and `--output`
  read their value from the file when it starts with `@`: the file's bytes, a
  trailing newline included. `--replace-needed`, `--allowed-rpath-prefixes`,
  `--page-size` and the FILE arguments are taken literally. Where patchelf reads
  anything, elfpatch bounds it: a missing or unreadable file, a directory or
  other non-regular file, a file over 4 MiB or one holding a NUL byte is an
  error, exit 1, nothing written; a FIFO is refused without being opened, so it
  cannot hang. A pipe or a process substitution (`@<(cmd)`, `@/dev/fd/3`,
  `@/dev/stdin` from a pipe) is refused too, though patchelf reads it: on macOS
  it gave patchelf the real value (on Linux patchelf sizes its read by
  `st_size`, patchelf.cc 187-215, so it should read empty; not run).
  `@/dev/stdin` redirected from a regular file works in both tools, and
  `@/dev/null` is an empty value for patchelf and a refusal in elfpatch. An empty `@FILE` is an empty value: for `--set-interpreter` it
  changes nothing (the FILE is still opened and parsed), and for `--add-needed`
  it is refused, as is an empty library name given directly.
* **`--output` always writes.** With nothing to change (`--set-rpath` to the
  current value, `--remove-needed` of a library not needed, `--print-*`, or
  `--output` alone) the input is still copied to the output, atomically, keeping
  its mode and verified like any other write. `--dry-run` writes nothing. A
  symlink at the output path is written through, as patchelf does: the link
  stays and the file it points to is replaced. **A dangling link differs from
  patchelf**: patchelf creates the link's target and keeps the link, elfpatch
  replaces the link by a regular file. When the target cannot be created
  (missing directory, link loop) patchelf exits 1 and elfpatch exits 0.
  An existing FIFO or device node (such as `/dev/null`) at the output path is
  written through, as patchelf does, and is never replaced by a regular file;
  nothing is created beside it (the image is verified in a temp file of the
  temp directory), so it works where the node's directory, such as `/dev`, is
  not writable. `/dev/stdout` is such a node when the descriptor is a pipe or a
  terminal. When it is a regular file the link is followed to that file's path,
  which is replaced like any regular output: the path holds the image and the
  caller's open descriptor keeps the old inode (patchelf writes into that inode).
  An empty `--output ""` writes nothing and exits 0, the FILE still being parsed.
* **No `.dynamic`.** `--print-rpath`, `--print-needed` and `--print-soname`
  (on a shared object) of a file with no dynamic section fail with exit 1 and
  "no .dynamic: the input file is most likely statically linked", as patchelf
  does. elfpatch tests for `PT_DYNAMIC`, patchelf for the `.dynamic` section;
  the two differ only on a file that has one without the other.

With several operations on one command line elfpatch applies them in patchelf's
order: soname, interpreter, one rpath operation (shrink, else remove, else set,
else add), remove-needed, replace-needed, add-needed.

Every in-place write goes through the same checks:

* **Parse by program headers** (`PT_INTERP`, `PT_DYNAMIC`, `PT_LOAD`), 32/64-bit,
  both byte orders; works on stripped files with no section headers. Every
  offset and size is checked against the file length without overflowing
  `uint64`, and the whole file is capped at 2 GiB so it is safe on 32-bit. A
  `PT_NULL` entry is unused (elf(5): its other members are undefined), so its
  offset and size are not checked and not shifted by a growth. The verifier
  does not read them as a range, but it compares the `PT_NULL` entries as a
  multiset (a growth reorders the table by `p_paddr`, except that the `PT_LOAD` entries
  take their slots in ascending `p_vaddr`), so a lost or altered
  entry still fails the post-write check; the same range on any other kind
  of segment is refused.
* **Shared strings are never overwritten.** Linkers merge string tails in
  `.dynstr`. Zero-padding a slot that another name points into (a `DT_NEEDED`, a
  `.dynsym` name, a version need/definition) would corrupt that name, so such
  an edit does not go in place: it grows (phase 2), or, on a file that cannot
  grow, is refused (`ErrAmbiguous`).
* **Atomic.** A temp file in the same directory is created from the original,
  only the edited byte ranges are written into it, the mode (including setuid)
  is applied, then it is renamed over the target. A symlink is followed, so the
  link survives. `--output` writes elsewhere instead.
* **Verified after the write.** The temp file is *re-parsed* before the rename
  and compared with the input: same length, byte-identical everywhere outside
  the ranges the edit declared, the declared ranges hold exactly the intended
  bytes, and every field the edit did not target (interpreter, needed, soname,
  rpath/runpath, class, machine) reads back unchanged. Otherwise `ErrVerify`
  and nothing is renamed.
* **Fuzzed.** `FuzzParse` feeds arbitrary bytes to the parser and to every edit
  plus the verifier; the corpus is committed under `testdata/fuzz/FuzzParse`.
  CI replays it and fuzzes 60 s per run.

## Phase 2: growth, the way patchelf does it

A value that does not fit is no longer refused: the file grows. The layout
engine (`layout.go`) is a port of the section-replacement half of **patchelf
0.19.3** (`src/patchelf.cc`: `replaceSection`, `writeReplacedSections`,
`rewriteSectionsLibrary`, `rewriteSectionsExecutable`, `shiftFile`,
`trimLoadSegments`, `normalizeNoteSegments`, `rewriteHeaders`):

* the new string is appended to `.dynstr` (or `.interp` is rewritten, or an
  entry is added at the top of `.dynamic`), and the section that grew is
  **replaced** by a larger copy, placed in new space;
* a **shared library** gets that space at the end of the file, in a new
  `PT_LOAD` after the last page, or by extending the last `PT_LOAD` when it is
  read-write and ends where the file does; the program headers stay at the
  front when they fit and move there when they do not;
* an **executable** cannot move its code, so the sections in front of it
  (`.interp`, notes, hash tables, `.dynsym`, `.dynstr`) are moved into the
  header page, the file after them is shifted by whole pages, and the header
  `PT_LOAD` is reused, or split into its own read-write one;
* the **page size** comes from `e_machine` (`patchelf.cc` 382-406: 64 KiB for
  aarch64, ppc, mips, ia64, alpha, tilegx, loongarch; 8 KiB for sparc; 4 KiB
  otherwise), or from `--page-size`;
* then the program and section headers are rewritten and sorted, the addresses
  in `.dynamic` follow their sections, and `st_shndx` follows the new section
  order in `.dynsym` and `.symtab`.

ELF32 and ELF64, both byte orders; every value written into an ELF32 field is
checked against 32 bits, and a result over 2 GiB is refused. Growth needs
section headers (patchelf refuses a file without them too): a stripped-of-
sections file that needs room gets the same `ErrNoSpace` refusal as in phase 1,
now carrying the reason.

| patchelf flag | elfpatch phase 2 |
|---|---|
| `--set-interpreter` | in place when it fits (patchelf always relocates), else `.interp` moves |
| `--set-rpath` (`--force-rpath`) | in place when it fits and nothing else shares the string; **else appended to `.dynstr`**; no entry yet: a `DT_RUNPATH` (`DT_RPATH`) is added |
| `--add-rpath DIRS` | `old:DIRS` set as above (a `DT_RUNPATH` wins over a `DT_RPATH` for `old`); adds a `DT_RUNPATH` when there is none |
| `--set-soname` | shared objects only (patchelf ignores it on `ET_EXEC`): in place when it fits, else appended; none yet: `DT_SONAME` added |
| `--add-needed LIB` | repeatable; names sorted and added at the **top** of `.dynamic`, so they are searched first (a name already needed is added again, as patchelf does) |
| `--replace-needed OLD NEW` | in place when it fits and is unshared; else appended (a suffix of the old name just points into it), and the **version-needed** file names follow |
| `--page-size N` | page size for the layout |
| `--print-os-abi`, `--set-os-abi ABI` | `EI_OSABI` by name (patchelf's names and spellings); set in place |
| `--print-execstack`, `--clear-execstack`, `--set-execstack` | `PF_X` of `PT_GNU_STACK`, in place; prints `execstack: X`, `-` or `?` (no header); `--print-execstack` wins over the other two. **Differs**: with no `PT_GNU_STACK` patchelf always adds a program header (growing or moving the file); elfpatch reuses a spare `PT_NULL` slot (the whole entry is initialised: type, flags, alignment 1, every other field zero), else grows the program header table like patchelf, to the same layout except that the first `PT_LOAD` is extended to cover the grown table (patchelf leaves it short). An executable (`ET_EXEC`) is refused (`ErrNoSpace`, nothing written) whenever the table must grow, alone or combined with another edit (`--add-needed`, `--set-rpath`, `--set-interpreter`: each edit is its own layout rewrite): patchelf 0.19.3 asserts there. patchelf fails on a spare slot holding junk; elfpatch does not |
| `--no-default-lib` | ORs `DF_1_NODEFLIB` (0x800, "ignore the default library search path") into `DT_FLAGS_1` in place; adds the entry (at the top of `.dynamic`, growing the file) when there is none. **Differs on big-endian images**: patchelf 0.19.3 omits the byte swap of the flag (patchelf.cc:2227, 2229, 2243), so it writes `0x8000000000000` (64-bit) or `0x80000` (32-bit) ORed into the entry; elfpatch writes `0x800`. The differential lane pins both values |
| `--add-debug-tag` | adds `DT_DEBUG` (growing the file); a no-op when present |
| `--clear-symbol-version SYM` | repeatable; writes `VER_NDX_GLOBAL` (1) into `.gnu.version` for every `.dynsym` entry named SYM, in place (file size unchanged); entries already at 1 are left alone. **Differs** from patchelf 0.18.0 (black-box oracle, Debian `0.18.0-1.4`): an unknown SYM, an empty SYM, and a file without `.gnu.version` are all refused with nothing written (patchelf silently succeeds on an unknown name, and an empty name matches symbol 0 and rewrites its entry; it refuses a file without the section too). The edit is atomic: one unknown name among several refuses all |
| `--rename-dynamic-symbols MAPFILE` | one `OLD NEW` per line (blank lines ignored); appends the new names to `.dynstr`, rebuilds `.hash` and `.gnu.hash`, and reorders `.dynsym` by the new `.gnu.hash` buckets (stable), moving `.gnu.version` and the relocation symbol indices with it; the file may grow. The map is untrusted input: at most 1 MiB, 65536 entries, names of at most 4096 bytes, no NUL, no `@` version tag, no empty name, no duplicate OLD. **Differs** from patchelf 0.18.0 (black-box oracle): an OLD that is not a dynamic symbol is refused with nothing written (patchelf ignores it); a second rename, a rename together with `--clear-symbol-version`, and MIPS are refused. The reorder follows only what it knows holds `.dynsym` indices (`.hash`, `.gnu.hash`, `.gnu.version`, `SHT_REL`/`SHT_RELA`), so it **refuses**, with nothing written, any other section tied to `.dynsym`, Android packed relocations (`SHT_ANDROID_REL[A]`, `DT_ANDROID_*`), `SHT_CREL`/`DT_CREL`, `SHT_SUNW_syminfo`/`DT_SYMINFO`, any dynamic tag in the OS range that is not on a short list of the tags toolchains write, and a `.gnu.hash` whose second shift is 32 or more. The output is not byte-identical to patchelf's (layout differs), but the renamed symbol sets are equal and the renamed programs run. The edit is atomic |

A file carrying a `.note.nixos.ldcache` note is edited in place with the note kept.
When an edit **grows** the file the note is dropped (section header removed; later section
indices, `sh_link`, `sh_info`, `e_shstrndx`, `st_shndx` and `SHT_GROUP` members renumbered),
because its contents describe the old layout; this follows what issue #16 reports of
patchelf 0.19.3. Only the form `patchelf --build-resolution-cache` writes, a section the
loader does not see (not `SHF_ALLOC`, outside every `PT_NOTE`), is handled: an allocated
note, or one inside a `PT_NOTE`, keeps the refusal (`... growing it is not supported`,
nothing written), as does a section group or a section that links to the note. An edit
that stays in place keeps the note even when it changes how libraries resolve
(`--replace-needed`, `--set-rpath`): the note is then stale, exactly as with patchelf
0.18.0; rebuild it with patchelf if the cache matters. **Not confirmed
against the oracle**: patchelf 0.18.0, the version available for the differential
tests, keeps the note on growth, so the tests pin elfpatch's behaviour only
(`TestResolutionCacheDroppedOnGrowth`).

Not done: `--build-resolution-cache`, and `.gnu.version_r`
names that live outside `.dynstr`. Each is refused with nothing written.

A file carrying both `DT_RPATH` and `DT_RUNPATH` is edited as patchelf does
(`modifyRPath`, patchelf.cc 1809-1970): `--print-rpath` shows the `DT_RUNPATH`;
`--set-rpath`, `--add-rpath` and `--shrink-rpath` edit the `DT_RUNPATH`. When the
new value does not fit, or the old string is shared, a new string is appended
and both entries point at it; otherwise the `DT_RUNPATH` string is overwritten
in place and a `DT_RPATH` with its own string keeps its old value.
`--force-rpath` converts the `DT_RUNPATH` into a `DT_RPATH`, which leaves two
`DT_RPATH` entries, as in patchelf; `--remove-rpath` removes both. With several
entries of one tag, the last one wins.

### What "verified" means for a grown file

The byte-range check of phase 1 cannot judge a file whose layout changed, so
`verifyGrown` judges it by structure, on the temp file as it was written and
before the rename:

* the written bytes are the editor's image and it re-parses; the ELF header is
  unchanged but for the table offsets and counts;
* every section is still there with the same type, flags, links and contents;
  only `.interp`, `.dynstr` and `.dynamic` may change size, and `.dynstr` only
  by appending; a section whose address changed must be one patchelf may move
  (anything but `PROGBITS`, and `.interp`); `.dynamic` differs only in the
  entries the edit named and in addresses that follow their section; symbols
  differ only in `st_shndx` following the sections;
* every symbol and version name still reads the same string (a renamed
  `DT_NEEDED` is the one allowed difference), and every field the edit did not
  target reads back unchanged;
* the program headers describe the new file: each allocated section sits in a
  `PT_LOAD` at the offset its address implies, with the permissions its flags
  need; `PT_INTERP`, `PT_DYNAMIC`, `PT_PHDR` match their section or table; the
  other segments keep their addresses and sizes; `PT_LOAD`s do not overlap and
  are congruent with their offsets; none became writable and executable.

Anything else is `ErrVerify` and nothing is renamed.

## Tested against patchelf

`differential_test.go` (edits in place) and `differential_growth_test.go`
(growth) build real ELF files with gcc (executables, PIE and not, linked with
`-Wl,-rpath` placeholders or none, and shared libraries), apply the same edit
with patchelf and with elfpatch, and compare:

* what `readelf -d -l -V` reports for `NEEDED`, `SONAME`, `RPATH`, `RUNPATH`,
  the program interpreter, the version-needed file names and the kinds of
  program header, line by line;
* every `--print-*` output, byte for byte, success and failure alike;
* that `readelf -a` has no warning or error about the result;
* that an edit in place did **not grow** the file;
* that the patched program still **runs** with no `LD_LIBRARY_PATH` (for a
  library: a program linked against the edited library, run), which is the only
  test that the loader accepts the new layout.

The growth cases: a long interpreter (a copy of the real loader under a long
path), a long rpath and one over 8 KiB, `--force-rpath`, an rpath where there is
none (`--set-rpath`, `--add-rpath`), `--add-needed` once and twice,
`--replace-needed` with a longer name and of `libm` (version needs),
`--set-soname` on a library with and without one, `--page-size`, and
combinations, on PIE and non-PIE executables and libraries.

It runs in CI on Ubuntu against the patchelf from apt (the version the job
prints; 0.18.0 on the current runner image), and is *required* there. A second
job, `layout-oracle`, runs the growth cases against **patchelf 0.19.3 built from
its tag** with `ELFPATCH_LAYOUT_STRICT=1`: the same `PT_LOAD` flags, the same
file size and the same `readelf -l -S` tables as the release the engine was
ported from. (Locally the lane also passed on linux/arm64, 64 KiB pages, and on
linux/amd64 under emulation.) On a machine without Linux, gcc, readelf or
patchelf it skips with the reason stated. Nothing binary is committed: the
fixtures are built from small C files at test time. Synthetic images
(`internal/elfgen`, all four class/endianness combinations, executables and
libraries with section headers, three page sizes, notes, version needs, merged
string tails) cover what gcc cannot build here.

`FuzzGrow` feeds arbitrary bytes to the layout engine, every growth edit (with
and without a forced page size, including one past the 2 GiB cap) and the
verifier; its corpus is under `testdata/fuzz/FuzzGrow` and CI fuzzes it for 60
seconds per run, next to `FuzzParse`.

## Benchmark

Single core, process wall time, interleaved rounds, medians, against patchelf
on the same files (`internal/bench`, run pinned with `taskset -c 0`). Fixtures
are gcc-built executables with a long `-rpath` placeholder so every edit fits.

Fixtures: gcc-built executables of three sizes, each linked twice: with a long
`-rpath` placeholder (every edit fits in place) and with a short one (`-rpath /x`),
for which the growth operations must grow the file.

Ubuntu x86-64 GitHub runner (the CI `bench` job, run 44774158929 on this
release's pull request, pinned to one core with taskset, load average 1.4), patchelf
0.18.0 from apt, 60 interleaved rounds, median wall time of the whole process:

| file | operation | patchelf | elfpatch | patchelf / elfpatch |
|---|---|---:|---:|---:|
| small (~16 KiB) | `--print-rpath` | 1.08ms | 1.77ms | 0.6x |
| small (~16 KiB) | `--print-needed` | 1.09ms | 1.77ms | 0.6x |
| small (~16 KiB) | `--set-rpath '$ORIGIN/lib'` | 1.33ms | 2.09ms | 0.6x |
| small (~16 KiB) | `--remove-needed libm.so.6` | 1.28ms | 2.10ms | 0.6x |
| 4 MiB | `--print-rpath` | 3.28ms | 2.04ms | 1.6x |
| 4 MiB | `--print-needed` | 3.24ms | 2.03ms | 1.6x |
| 4 MiB | `--set-rpath '$ORIGIN/lib'` | 20.31ms | 19.08ms | 1.1x |
| 4 MiB | `--remove-needed libm.so.6` | 18.43ms | 19.10ms | 1.0x |
| 32 MiB | `--print-rpath` | 16.92ms | 2.33ms | 7.3x |
| 32 MiB | `--print-needed` | 17.07ms | 2.35ms | 7.3x |
| 32 MiB | `--set-rpath '$ORIGIN/lib'` | 122.47ms | 102.36ms | 1.2x |
| 32 MiB | `--remove-needed libm.so.6` | 128.15ms | 102.17ms | 1.3x |

**Growth** (phase 2), same run, the same fixtures linked with a short rpath, so that
every operation moves sections and rewrites the headers:

| file | operation | patchelf | elfpatch | patchelf / elfpatch |
|---|---|---:|---:|---:|
| small (~16 KiB) | `--set-rpath` (300 bytes) | 1.40ms | 2.26ms | 0.6x |
| small (~16 KiB) | `--add-needed libextra.so.1` | 1.37ms | 2.19ms | 0.6x |
| small (~16 KiB) | `--set-interpreter` (300 bytes) | 1.46ms | 2.24ms | 0.6x |
| 4 MiB | `--set-rpath` (300 bytes) | 10.72ms | 12.98ms | 0.8x |
| 4 MiB | `--add-needed libextra.so.1` | 17.46ms | 19.41ms | 0.9x |
| 4 MiB | `--set-interpreter` (300 bytes) | 10.91ms | 18.51ms | 0.6x |
| 32 MiB | `--set-rpath` (300 bytes) | 134.79ms | 114.67ms | 1.2x |
| 32 MiB | `--add-needed libextra.so.1` | 132.10ms | 114.24ms | 1.2x |
| 32 MiB | `--set-interpreter` (300 bytes) | 132.12ms | 114.38ms | 1.2x |

Reading it. On 16 KiB files the gap is the fixed start-up cost of a Go process and
the cobra command tree (tracked in elfpatch#2, a separate issue; growth adds about
0.1 ms to it). The command now imports `github.com/go-hamadryad/hamadryad/cobra`
with its prebuilt command table, which removed about 0.05 ms of the 1.07 ms
`--print-rpath` start-up (measured on fractal, one core, 300 interleaved rounds, 648-byte
file: 1.07 ms before, 1.02 ms after; an empty Go program is 0.83 ms on the same host);
the table above predates that change. Output is byte-identical to v0.9.0 except that
the `completion` subcommand help prints `--help[=true|false]`, and an invalid value
for a `completion` flag (`completion bash --no-descriptions=maybe`) now says `must be
true or false` instead of quoting `strconv.ParseBool`. On 32 MiB files growth is 1.2x faster than patchelf: elfpatch maps
the file and writes the result once, where patchelf reads and writes it whole. **On
4 MiB files growth is slower than patchelf (0.6-0.9x), which is an open defect**
(go-binfmt/elfpatch#7): the file is copied into memory, written, mapped again and
verified, and at this size that costs more than patchelf's read-modify-write. The
4 MiB edit rows are also the noisiest on the shared runner: patchelf's own
`--set-rpath` took 10.6 ms in the previous run and 20.3 ms in this one, so read
them as a range, not a point. Not measured here: the effect of the page size
(`--page-size`), and any machine other than the CI runner (a developer machine was
under a load average of 15-23 while this was written, which is above the point where
the fleet's rule says not to measure).

## Development

```
go test ./...                                  # unit, CLI, fuzz-corpus replay; differential skips without Linux tools
go run ./internal/mkcorpus                     # regenerate testdata/ (fixtures and fuzz seeds)
go test -fuzz FuzzParse -fuzztime 60s .
go run ./internal/bench -patchelf $(which patchelf) -elfpatch ./elfpatch
```

Licence: BSD-3-Clause.
