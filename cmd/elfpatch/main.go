// Command elfpatch is a pure-Go, patchelf-compatible tool for the subset
// build systems use: --set-rpath, --print-rpath, --set-interpreter,
// --print-interpreter, --remove-needed, --replace-needed, --print-needed,
// --shrink-rpath, --print-soname, --print-os-abi, --set-os-abi,
// --print-execstack, --clear-execstack, --set-execstack, --no-default-lib,
// --add-debug-tag, --version. Phase 1 edits in place and
// refuses, naming phase 2, anything that would need the file to grow.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/go-binfmt/elfpatch"
	"github.com/go-hamadryad/hamadryad/cobra"
	"github.com/go-hamadryad/hamadryad/pflag"
)

// Version may be set with -ldflags "-X main.Version=..."; otherwise the module
// version Go stamped into the binary is used, and "dev" for an unstamped build.
var Version = "dev"

// readBuildInfo is replaceable in tests.
var readBuildInfo = debug.ReadBuildInfo

func version() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := readBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

// osExit is replaceable in tests.
var osExit = os.Exit

const sep = "\x1f"

// errNoDynamic is patchelf's message for a file with no .dynamic.
var errNoDynamic = errors.New("no .dynamic: the input file is most likely statically linked")

func main() {
	cmd := RootCmd()
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "elfpatch:", err)
		osExit(1)
	}
}

type opts struct {
	setInterp, setRpath                string
	setInterpSet, setRpathSet          bool
	printInterp, printRpath, printNeed bool
	printSoname                        bool
	force, removeRpath, shrink         bool
	removeNeeded, replaceNeeded        []string
	clearSymVer                        []string
	renameMapFile                      string
	renameMap                          map[string]string
	renameSet                          bool
	addNeeded                          []string
	setSoname, addRpath                string
	setSonameSet, addRpathSet          bool
	allowedPrefixes                    string
	pageSize                           uint64
	dryRun                             bool
	output                             string
	version                            bool
	unsupported                        map[string]*string
	// --debug is accepted and has no effect; --no-sort and
	// --no-clobber-old-sections only matter to a file that grows (see edit).
	debug, noSort, noClobber bool

	printOsAbi, printExec     bool
	setOsAbi                  string
	setOsAbiSet               bool
	clearExec, setExec        bool
	noDefaultLib, addDebugTag bool
}

// prints reports whether any --print-* option was given.
func (o *opts) prints() bool {
	return o.printInterp || o.printRpath || o.printNeed || o.printSoname || o.printOsAbi || o.printExec
}

// maxArgFile bounds an @FILE argument. The point of @FILE is a value too long
// for the command line (a few hundred KiB at most: ARG_MAX), and the value ends
// up in a section of the output, so 4 MiB is far above any real search path
// and keeps a hostile @/dev/zero-sized file from being read into memory.
const maxArgFile = 4 << 20

// resolveArg is patchelf's resolveArgument (patchelf.cc 3065-3072): an argument
// that starts with '@' is replaced by the raw bytes of the named file, with no
// trimming (a trailing newline is part of the value). Unlike patchelf it refuses
// what cannot be a sane value: a file that is not a regular one (a directory, a
// pipe or process substitution, /dev/null; patchelf sizes its read by st_size,
// patchelf.cc 187-215, so on Linux a pipe should read as empty, which was not
// run; on macOS it gave patchelf the real value; @/dev/null is an empty value
// for patchelf; a regular file redirected to @/dev/stdin works in both), one larger than maxArgFile, and one
// holding a NUL byte (patchelf would truncate the value at it).
func resolveArg(flag, v string) (string, error) {
	name, ok := strings.CutPrefix(v, "@")
	if !ok {
		return v, nil
	}
	// Judge the kind BEFORE opening, as openRegular does: opening a FIFO with
	// no writer blocks forever.
	st, err := os.Stat(name)
	if err != nil {
		return "", fmt.Errorf("--%s: reading argument file: %w", flag, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("--%s: argument file %s is not a regular file", flag, name)
	}
	data, err := readLimited(name)
	if err != nil {
		return "", fmt.Errorf("--%s: reading argument file: %w", flag, err)
	}
	if len(data) > maxArgFile {
		return "", fmt.Errorf("--%s: argument file %s is larger than %d bytes", flag, name, maxArgFile)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("--%s: argument file %s contains a NUL byte", flag, name)
	}
	return string(data), nil
}

// readLimited reads at most maxArgFile+1 bytes of name, so the caller can tell
// a file over the bound without reading the rest.
func readLimited(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxArgFile+1))
}

// resolveArgs applies resolveArg to every option patchelf applies it to:
// --set-interpreter, --set-soname, --set-rpath, --add-rpath, --add-needed,
// --remove-needed, --set-os-abi and --output. Not --clear-symbol-version
// (a symbol name is not a path), not --replace-needed, --allowed-rpath-prefixes,
// --page-size or a file name, which patchelf takes literally.
func resolveArgs(fl *pflag.FlagSet, o *opts) error {
	for _, s := range []struct {
		name    string
		changed bool
		p       *string
	}{
		// --interpreter stores into the same field: resolve it once.
		{"set-interpreter", fl.Changed("set-interpreter") || fl.Changed("interpreter"), &o.setInterp},
		{"set-soname", fl.Changed("set-soname"), &o.setSoname},
		{"set-rpath", fl.Changed("set-rpath"), &o.setRpath},
		{"add-rpath", fl.Changed("add-rpath"), &o.addRpath},
		{"output", fl.Changed("output"), &o.output},
		{"set-os-abi", fl.Changed("set-os-abi"), &o.setOsAbi},
	} {
		if !s.changed {
			continue
		}
		v, err := resolveArg(s.name, *s.p)
		if err != nil {
			return err
		}
		*s.p = v
	}
	for _, l := range []struct {
		name string
		p    *[]string
	}{{"add-needed", &o.addNeeded}, {"remove-needed", &o.removeNeeded}} {
		for i, v := range *l.p {
			r, err := resolveArg(l.name, v)
			if err != nil {
				return err
			}
			(*l.p)[i] = r
		}
	}
	return nil
}

// unsupportedFlags are patchelf operations elfpatch does not implement; they
// are accepted so the refusal can say so, instead of "unknown flag".
var unsupportedFlags = []string{"build-resolution-cache"}

// readRenameMap reads the --rename-dynamic-symbols map file. The file is
// untrusted: it must be a regular one, at most maxArgFile bytes are read, and
// ParseRenameMap applies its own, tighter, bounds and refusals.
func readRenameMap(name string) (map[string]string, error) {
	st, err := os.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("--rename-dynamic-symbols: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("--rename-dynamic-symbols: %s is not a regular file", name)
	}
	data, err := readLimited(name)
	if err != nil {
		return nil, fmt.Errorf("--rename-dynamic-symbols: %w", err)
	}
	m, err := elfpatch.ParseRenameMap(data)
	if err != nil {
		return nil, fmt.Errorf("--rename-dynamic-symbols: %s: %w", name, err)
	}
	return m, nil
}

// RootCmd builds the command.
func RootCmd() *cobra.Command {
	o := &opts{unsupported: map[string]*string{}}
	cmd := &cobra.Command{
		Use:   "elfpatch [options] FILE...",
		Short: "patchelf-compatible ELF editor",
		Long: "elfpatch reads and edits the interpreter, RPATH/RUNPATH, DT_SONAME and DT_NEEDED of ELF files.\n" +
			"A value that fits is written in place; one that does not grows the file the way patchelf\n" +
			"does (a new or extended PT_LOAD). Every result is re-parsed and verified before it is renamed\n" +
			"over the input; a file that cannot be grown or verified is refused (exit 1, nothing written).",
		SilenceUsage:       true,
		SilenceErrors:      true,
		DisableFlagParsing: true, // --replace-needed takes two arguments; see mergePairs
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cmd.Flags().Parse(mergePairs(args)); err != nil {
				return err
			}
			if h, _ := cmd.Flags().GetBool("help"); h {
				return cmd.Help()
			}
			return run(cmd, o, cmd.Flags().Args())
		},
	}
	fl := plainBools{cmd.Flags()}
	fl.StringVar(&o.setInterp, "set-interpreter", "", "set PT_INTERP (in place when it fits, else the file grows)")
	fl.StringVar(&o.setInterp, "interpreter", "", "alias of --set-interpreter, as in patchelf")
	fl.BoolVar(&o.printInterp, "print-interpreter", false, "print PT_INTERP")
	fl.StringVar(&o.setRpath, "set-rpath", "", "set DT_RUNPATH (DT_RPATH with --force-rpath); adds the entry when there is none")
	fl.StringVar(&o.addRpath, "add-rpath", "", "append DIRS to the search path (adds a DT_RUNPATH when there is none)")
	fl.StringVar(&o.setSoname, "set-soname", "", "set DT_SONAME of a shared library")
	fl.StringArrayVar(&o.addNeeded, "add-needed", nil, "add a DT_NEEDED entry for LIB at the top of .dynamic (repeatable)")
	fl.Uint64Var(&o.pageSize, "page-size", 0, "page size to use when the file grows (default: by machine, as patchelf)")
	fl.BoolVar(&o.printRpath, "print-rpath", false, "print DT_RUNPATH, else DT_RPATH")
	fl.BoolVar(&o.force, "force-rpath", false, "with --set-rpath, --add-rpath or --shrink-rpath, use DT_RPATH instead of DT_RUNPATH")
	fl.BoolVar(&o.removeRpath, "remove-rpath", false, "delete DT_RPATH/DT_RUNPATH")
	fl.BoolVar(&o.shrink, "shrink-rpath", false, "drop search-path directories that provide no DT_NEEDED library")
	fl.StringVar(&o.allowedPrefixes, "allowed-rpath-prefixes", "", "with --shrink-rpath, drop absolute directories that start with none of these colon-separated prefixes")
	fl.BoolVar(&o.printNeed, "print-needed", false, "print DT_NEEDED, one per line")
	fl.BoolVar(&o.printSoname, "print-soname", false, "print DT_SONAME")
	fl.StringArrayVar(&o.removeNeeded, "remove-needed", nil, "remove DT_NEEDED entries named LIB (repeatable)")
	fl.StringArrayVar(&o.clearSymVer, "clear-symbol-version", nil, "bind dynamic symbol SYM to VER_NDX_GLOBAL in .gnu.version, in place (repeatable; an unknown SYM is refused)")
	fl.StringVar(&o.renameMapFile, "rename-dynamic-symbols", "", "rename dynamic symbols as the lines \"OLD NEW\" of `MAPFILE` say (appends the names to .dynstr, rebuilds .hash and .gnu.hash, reorders .dynsym; may grow the file; an unknown OLD is refused)")
	fl.StringArrayVar(&o.replaceNeeded, "replace-needed", nil, "LIB NEW_LIB: rename DT_NEEDED LIB (two arguments; repeatable)")
	fl.BoolVar(&o.dryRun, "dry-run", false, "print the changes, verify them, write nothing")
	fl.StringVar(&o.output, "output", "", "write the result here instead of replacing FILE")
	fl.BoolVar(&o.printOsAbi, "print-os-abi", false, "print EI_OSABI of the ELF header")
	fl.StringVar(&o.setOsAbi, "set-os-abi", "", "set EI_OSABI to ABI (System V, Linux, GNU, FreeBSD, ...), in place")
	fl.BoolVar(&o.printExec, "print-execstack", false, "print whether PT_GNU_STACK asks for an executable stack (X, - or ?)")
	fl.BoolVar(&o.clearExec, "clear-execstack", false, "clear PF_X of PT_GNU_STACK, in place")
	fl.BoolVar(&o.setExec, "set-execstack", false, "set PF_X of PT_GNU_STACK, in place")
	fl.BoolVar(&o.noDefaultLib, "no-default-lib", false, "set DF_1_NODEFLIB in DT_FLAGS_1 (adds the entry, and grows the file, when there is none)")
	fl.BoolVar(&o.addDebugTag, "add-debug-tag", false, "add a DT_DEBUG entry (grows the file)")
	fl.BoolVar(&o.debug, "debug", false, "accepted for patchelf compatibility; no effect (elfpatch prints no debug messages; PATCHELF_DEBUG is ignored likewise)")
	fl.BoolVar(&o.noSort, "no-sort", false, "accepted for patchelf compatibility; no effect on an edit in place, refused for an edit that grows the file (patchelf's unsorted layout is not implemented)")
	fl.BoolVar(&o.noClobber, "no-clobber-old-sections", false, "accepted for patchelf compatibility; no effect on an edit in place, refused for an edit that grows the file (patchelf's old-section handling is not implemented)")
	fl.BoolVar(&o.version, "version", false, "print the version")
	fl.BoolP("help", "h", false, "help")
	for _, n := range unsupportedFlags {
		o.unsupported[n] = fl.String(n, "", "not implemented")
		_ = fl.MarkHidden(n)
	}
	return cmd
}

// plainBool is a bool flag value that is not a pflag "bool flag": hamadryad's
// pflag (ported from spf13/pflag v1.1.0) prints a bool flag as
// "--name[=true|false]" in usage, which spf13/pflag v1.0.9 (what v0.9.0 used)
// did not, and the usage text of elfpatch must not change. The type name stays
// "bool" and the bare form still means true.
type plainBool bool

func (b *plainBool) String() string { return strconv.FormatBool(bool(*b)) }

func (b *plainBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*b = plainBool(v)
	return nil
}

func (*plainBool) Type() string { return "bool" }

// plainUint64 is the --page-size value with spf13/pflag v1.0.9's error text
// (the strconv error as is); hamadryad's pflag words it differently.
type plainUint64 uint64

func (u *plainUint64) String() string { return strconv.FormatUint(uint64(*u), 10) }

func (u *plainUint64) Set(s string) error {
	v, err := strconv.ParseUint(s, 0, 64)
	if err != nil {
		return err
	}
	*u = plainUint64(v)
	return nil
}

func (*plainUint64) Type() string { return "uint64" }

// plainBools registers bool flags as plainBool; everything else is the
// embedded flag set's.
type plainBools struct{ *pflag.FlagSet }

func (s plainBools) BoolVar(p *bool, name string, value bool, usage string) {
	s.BoolVarP(p, name, "", value, usage)
}

func (s plainBools) BoolVarP(p *bool, name, shorthand string, value bool, usage string) {
	*p = value
	s.VarPF((*plainBool)(p), name, shorthand, usage).NoOptDefVal = "true"
}

func (s plainBools) Uint64Var(p *uint64, name string, value uint64, usage string) {
	*p = value
	s.VarP((*plainUint64)(p), name, "", usage)
}

func (s plainBools) BoolP(name, shorthand string, value bool, usage string) *bool {
	p := new(bool)
	s.BoolVarP(p, name, shorthand, value, usage)
	return p
}

// mergePairs folds "--replace-needed A B" into "--replace-needed=A<sep>B" so
// the flag parser sees one value, as patchelf's two-argument form needs.
func mergePairs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--replace-needed" && i+2 < len(args) {
			out = append(out, "--replace-needed="+args[i+1]+sep+args[i+2])
			i += 2
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func run(cmd *cobra.Command, o *opts, files []string) error {
	out := cmd.OutOrStdout()
	if o.version {
		fmt.Fprintf(out, "elfpatch %s\n", version())
		return nil
	}
	fl := cmd.Flags()
	o.setInterpSet, o.setRpathSet = fl.Changed("set-interpreter") || fl.Changed("interpreter"), fl.Changed("set-rpath")
	o.setSonameSet, o.addRpathSet = fl.Changed("set-soname"), fl.Changed("add-rpath")
	o.setOsAbiSet = fl.Changed("set-os-abi")
	for _, n := range unsupportedFlags {
		if fl.Changed(n) {
			return fmt.Errorf("--%s is not supported by elfpatch (see README)", n)
		}
	}
	if err := resolveArgs(fl, o); err != nil {
		return err
	}
	if o.renameSet = fl.Changed("rename-dynamic-symbols"); o.renameSet {
		if o.renameMapFile == "" {
			return errors.New("--rename-dynamic-symbols needs a MAPFILE")
		}
		if len(o.clearSymVer) > 0 {
			return errors.New("--rename-dynamic-symbols and --clear-symbol-version cannot be used in one run")
		}
		m, err := readRenameMap(o.renameMapFile)
		if err != nil {
			return err
		}
		o.renameMap = m
	}
	// patchelf only sets the interpreter when the value is not empty
	// (patchelf.cc 2999): `--set-interpreter ""`, or an empty @FILE, is a no-op.
	// Like an empty --output, it still opens and parses each FILE (a missing or
	// non-ELF one is an error), it just changes nothing.
	openOnly := (o.setInterpSet && o.setInterp == "") || (fl.Changed("output") && o.output == "")
	if o.setInterp == "" {
		o.setInterpSet = false
	}
	if o.setRpathSet && o.addRpathSet {
		return errors.New("--set-rpath option not allowed with --add-rpath") // patchelf's own message
	}
	for _, p := range o.replaceNeeded {
		if strings.Count(p, sep) != 1 {
			return errors.New("--replace-needed takes two arguments: LIB NEW_LIB")
		}
	}
	if len(files) == 0 {
		return errors.New("no FILE given (try --help)")
	}
	if o.output != "" && len(files) != 1 {
		return errors.New("--output needs exactly one FILE")
	}
	// --output is itself an operation: patchelf writes the file whatever the
	// edits changed (alwaysWrite), so it makes edit() run even with none.
	edits := o.setInterpSet || o.setRpathSet || o.addRpathSet || o.setSonameSet || o.removeRpath || o.shrink ||
		len(o.removeNeeded) > 0 || len(o.replaceNeeded) > 0 || len(o.addNeeded) > 0 || o.output != "" ||
		o.setOsAbiSet || o.clearExec || o.setExec || o.noDefaultLib || o.addDebugTag ||
		len(o.clearSymVer) > 0 || o.renameSet
	if !edits && !openOnly && !o.prints() {
		return errors.New("nothing to do (try --help)")
	}
	for _, file := range files {
		if err := one(cmd, o, file, edits, openOnly); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

func one(cmd *cobra.Command, o *opts, file string, edits, openOnly bool) error {
	out := cmd.OutOrStdout()
	if openOnly && !edits && !o.prints() {
		f, err := elfpatch.Open(file)
		if err != nil {
			return err
		}
		return f.Close()
	}
	if o.prints() {
		f, err := elfpatch.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		if o.printInterp {
			s, ok, err := f.Interpreter()
			if err != nil {
				return err
			}
			if !ok {
				return elfpatch.ErrNoInterp
			}
			fmt.Fprintln(out, s)
		}
		if o.printOsAbi {
			fmt.Fprintln(out, f.OSABI())
		}
		// patchelf exits 1 when asked for the search path, the needed
		// libraries or (of a shared object) the soname of a file with no
		// .dynamic: a script tells a static executable from a dynamic one by
		// that status (patchelf.cc, getSectionHeader(".dynamic")).
		if !f.HasDynamic() && (o.printRpath || o.printNeed || (o.printSoname && f.Type == 3)) {
			return errNoDynamic
		}
		if o.printSoname && f.Type == 3 { // patchelf: only shared objects (ET_DYN) have a soname to print
			s, ok, err := f.Soname()
			if err != nil {
				return err
			}
			if ok && s != "" { // patchelf prints nothing when there is none, and exits 0
				fmt.Fprintln(out, s)
			}
		}
		if o.printRpath {
			s, _, err := f.SearchPath()
			if err != nil {
				return err
			}
			fmt.Fprintln(out, s)
		}
		if o.printExec {
			fmt.Fprintf(out, "execstack: %s\n", f.ExecStack())
		}
		if o.printNeed {
			n, err := f.Needed()
			if err != nil {
				return err
			}
			for _, s := range n {
				fmt.Fprintln(out, s)
			}
		}
	}
	if edits {
		return edit(cmd, o, file)
	}
	return nil
}

func edit(cmd *cobra.Command, o *opts, file string) error {
	out := cmd.OutOrStdout()
	po := elfpatch.Options{DryRun: o.dryRun, Output: o.output, PageSize: o.pageSize}
	cs, err := elfpatch.Patch(file, po, func(f *elfpatch.File) ([]elfpatch.Change, error) {
		var all []elfpatch.Change
		add := func(cs []elfpatch.Change, err error) error { all = append(all, cs...); return err }
		// patchelf's order (patchElf2): soname, interpreter, one rpath
		// operation (shrink, else remove, else set, else add), then the
		// needed entries removed, replaced, added.
		if o.setOsAbiSet {
			if err := add(f.SetOSABI(o.setOsAbi)); err != nil {
				return nil, err
			}
		}
		if o.setSonameSet {
			if err := add(f.SetSoname(o.setSoname)); err != nil {
				return nil, err
			}
		}
		if o.setInterpSet {
			if err := add(f.SetInterpreter(o.setInterp)); err != nil {
				return nil, err
			}
		}
		// patchelf: print, else clear, else set (a print was served above, so
		// --print-execstack wins over the two).
		if !o.printExec && (o.clearExec || o.setExec) {
			if err := add(f.SetExecStack(!o.clearExec)); err != nil {
				return nil, err
			}
		}
		var err error
		switch {
		case o.shrink:
			err = add(f.ShrinkRpathForce(elfpatch.SplitColon(o.allowedPrefixes), o.force))
		case o.removeRpath:
			err = add(f.RemoveRpath())
		case o.setRpathSet:
			err = add(f.SetRpath(o.setRpath, o.force))
		case o.addRpathSet:
			err = add(f.AddRpath(o.addRpath, o.force))
		}
		if err != nil {
			return nil, err
		}
		for _, n := range o.removeNeeded {
			if err := add(f.RemoveNeeded(n)); err != nil {
				return nil, err
			}
		}
		for _, p := range o.replaceNeeded {
			a, b, _ := strings.Cut(p, sep)
			if err := add(f.ReplaceNeeded(a, b)); err != nil {
				return nil, err
			}
		}
		if len(o.addNeeded) > 0 {
			if err := add(f.AddNeeded(o.addNeeded...)); err != nil {
				return nil, err
			}
		}
		if o.noDefaultLib {
			if err := add(f.NoDefaultLib()); err != nil {
				return nil, err
			}
		}
		if o.addDebugTag {
			if err := add(f.AddDebugTag()); err != nil {
				return nil, err
			}
		}
		if len(o.clearSymVer) > 0 {
			if err := add(f.ClearSymbolVersion(o.clearSymVer...)); err != nil {
				return nil, err
			}
		}
		if o.renameSet {
			if err := add(f.RenameDynamicSymbols(o.renameMap)); err != nil {
				return nil, err
			}
		}
		if f.Grown() && (o.noSort || o.noClobber) {
			flag := "--no-sort"
			if !o.noSort {
				flag = "--no-clobber-old-sections"
			}
			return nil, fmt.Errorf("%s changes the layout patchelf gives a file that grows, elfpatch does not implement it, and this edit needs the file to grow (nothing written)", flag)
		}
		return all, nil
	})
	if err != nil {
		return err
	}
	if o.dryRun {
		for _, c := range cs {
			fmt.Fprintf(out, "%s: %s\n", file, c)
		}
	}
	return nil
}
