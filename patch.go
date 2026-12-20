package elfpatch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
)

// Options control Patch.
type Options struct {
	DryRun bool   // compute and verify the change, write nothing
	Output string // write here instead of replacing the input
	Sync   bool   // fsync the temp file before the rename (durability across a crash)
	// PageSize overrides the page size growth uses (patchelf --page-size);
	// 0 picks it from e_machine as patchelf does.
	PageSize uint64
}

type snapshot struct {
	interp                 string
	hasInterp              bool
	needed                 []string
	soname, rpath, runpath string
	hasSo, hasRp, hasRun   bool
}

func (f *File) snap() (s snapshot, err error) {
	if s.interp, s.hasInterp, err = f.Interpreter(); err != nil {
		return
	}
	if s.needed, err = f.Needed(); err != nil {
		return
	}
	if s.soname, s.hasSo, err = f.Soname(); err != nil {
		return
	}
	if s.rpath, s.hasRp, err = f.Rpath(); err != nil {
		return
	}
	s.runpath, s.hasRun, err = f.Runpath()
	return
}

// merged returns the declared ranges, sorted and coalesced.
func (f *File) merged() []rng {
	al := slices.Clone(f.allowed)
	slices.SortFunc(al, func(a, b rng) int {
		switch {
		case a.off < b.off:
			return -1
		case a.off > b.off:
			return 1
		}
		return 0
	})
	var out []rng
	for _, r := range al {
		if n := len(out); n > 0 && r.off <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, r.end)
		} else {
			out = append(out, r)
		}
	}
	return out
}

// verify judges an edit from three byte images: orig (the input), out (the
// output, re-parsed here) and f (the editor, which knows what it declared and
// what it meant to write). It requires that
//
//   - out parses, and has the length of orig;
//   - out equals orig everywhere outside the declared ranges;
//   - out equals the editor's bytes inside them;
//   - every field the edit did not claim to touch reads back unchanged.
//
// Anything else is ErrVerify and nothing is written.
func verify(orig, out []byte, f *File) error {
	return verifyWith(orig, out, f, func(lo, hi uint64) (bool, error) {
		return bytes.Equal(orig[lo:hi], out[lo:hi]), nil
	})
}

// verifyWith is verify with the comparison of the bytes between the declared
// ranges handed in: same reports whether the input and the output agree on
// [lo, hi). Everything else is read from the two images, which are mapped.
func verifyWith(orig, out []byte, f *File, same sameFunc) error {
	if len(orig) != len(out) {
		return fmt.Errorf("%w: length changed", ErrVerify)
	}
	o, err := Parse(orig)
	if err != nil {
		return err
	}
	g, err := Parse(out)
	if err != nil {
		return fmt.Errorf("%w: output does not parse: %v", ErrVerify, err)
	}
	pos := uint64(0)
	for _, r := range f.merged() {
		if r.end > uint64(len(orig)) || len(f.data) != len(orig) {
			return fmt.Errorf("%w: declared range outside file", ErrVerify)
		}
		if r.off > pos {
			ok, err := same(pos, r.off)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: bytes changed outside the targeted field near offset %d", ErrVerify, pos)
			}
		}
		if !bytes.Equal(out[r.off:r.end], f.data[r.off:r.end]) {
			return fmt.Errorf("%w: written bytes differ from the intended edit at offset %d", ErrVerify, r.off)
		}
		pos = r.end
	}
	ok, err := same(pos, uint64(len(orig)))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: bytes changed outside the targeted field after offset %d", ErrVerify, pos)
	}
	if err := compareSnaps(o, g, f.touched); err != nil {
		return err
	}
	return checkRldMapRel(o, g)
}

// rldTargets returns the address every DT_MIPS_RLD_MAP_REL entry points at: the
// address of its own .dynamic slot plus its value, the sum the loader takes.
func (f *File) rldTargets() []uint64 {
	var out []uint64
	for _, e := range f.dyn {
		if e.tag == dtMipsRldMapRel {
			t := f.dynProg.vaddr + (e.off - f.dynProg.off) + e.val
			if f.Class == 32 {
				t = uint64(uint32(t))
			}
			out = append(out, t)
		}
	}
	return out
}

// checkRldMapRel requires an in-place edit to leave every DT_MIPS_RLD_MAP_REL
// pointing at the same .rld_map: removing an entry moves the slots after it,
// and a value not raised with them points the loader at the wrong word.
func checkRldMapRel(o, g *File) error {
	if !slices.Equal(o.rldTargets(), g.rldTargets()) {
		return fmt.Errorf("%w: DT_MIPS_RLD_MAP_REL no longer points at the same address", ErrVerify)
	}
	return nil
}

// compareSnaps requires every field the edit did not claim to touch to read
// back unchanged, and the identity of the file (class, machine, type) to stay.
func compareSnaps(o, g *File, t touched) error {
	so, err := o.snap()
	if err != nil {
		return err
	}
	sg, err := g.snap()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVerify, err)
	}
	bad := func(field string) error { return fmt.Errorf("%w: untouched field %s changed", ErrVerify, field) }
	switch {
	case t&tInterp == 0 && (so.interp != sg.interp || so.hasInterp != sg.hasInterp):
		return bad("interpreter")
	case t&tNeeded == 0 && !slices.Equal(so.needed, sg.needed):
		return bad("needed")
	case t&tSoname == 0 && (so.soname != sg.soname || so.hasSo != sg.hasSo):
		return bad("soname")
	case t&(tRpath|tRunpath) == 0 && (so.rpath != sg.rpath || so.hasRp != sg.hasRp || so.runpath != sg.runpath || so.hasRun != sg.hasRun):
		return bad("rpath/runpath")
	}
	if o.Class != g.Class || o.Machine != g.Machine || o.Type != g.Type {
		return bad("header")
	}
	return nil
}

// guard turns the fault of a mapped file that was truncated under us into an
// error instead of a crash. Other panics are not ours to hide.
func guard(fn func() error) (err error) {
	old := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(old)
	defer func() {
		if r := recover(); r != nil {
			if re, ok := r.(runtime.Error); ok && strings.Contains(re.Error(), "fault") {
				err = fmt.Errorf("elfpatch: the file changed while it was mapped: %v", re)
				return
			}
			panic(r)
		}
	}()
	return fn()
}

// mapSrc is what mapFile maps: a bare descriptor (Open, no os.File) or an
// os.File (Patch, and platforms without mmap).
type mapSrc struct {
	fd int
	fh *os.File
}

func fileSrc(fh *os.File) mapSrc { return mapSrc{fd: int(fh.Fd()), fh: fh} }

func checkRegular(path string, regular bool, size int64) error {
	switch {
	case !regular:
		return fmt.Errorf("elfpatch: %s is not a regular file", path)
	case uint64(size) > maxFile:
		return fmt.Errorf("%w: %s is larger than the %d-byte limit", ErrUnsupported, path, maxFile)
	case size == 0:
		return fmt.Errorf("%w: %s is empty", ErrNotELF, path)
	}
	return nil
}

func openRegular(path string) (*os.File, int, os.FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, 0, nil, err
	}
	if err := checkRegular(path, st.Mode().IsRegular(), st.Size()); err != nil {
		return nil, 0, nil, err
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, 0, nil, err
	}
	return fh, int(st.Size()), st, nil
}

// mapFile is replaceable in tests, which cannot otherwise make a map fail.
var mapFile = sysMap

// Open maps path read-only and parses it. Only the pages the parser touches
// are read, so a print costs the same on a 32 MiB binary as on a 16 KiB one.
// Close the File when done; it must not be used afterwards.
func Open(path string) (f *File, err error) {
	err = guard(func() error {
		src, size, closeFd, err := openRaw(path)
		if err != nil {
			return err
		}
		defer closeFd()
		data, unmap, err := mapFile(src, size, false)
		if err != nil {
			return err
		}
		f, err = Parse(data)
		if err != nil {
			unmap()
			return err
		}
		f.closer = unmap
		return nil
	})
	if err != nil {
		f = nil
	}
	return f, err
}

// Close releases the mapping of a File from Open. It is a no-op for Parse.
func (f *File) Close() error {
	if f.closer == nil {
		return nil
	}
	c := f.closer
	f.closer, f.data = nil, nil
	return c()
}

// Patch maps path, runs fn on a copy-on-write view, and (unless DryRun)
// replaces the file atomically: a temp file in the same directory is created
// from the original (copy_file_range where the kernel has it), only the edited
// ranges are written into it, the original mode is applied, the temp file is
// RE-PARSED and verified against the input, and only then renamed over it.
// A symlink is followed so the target is replaced and the link survives. On
// any error nothing is written and no temp file is left behind.
func Patch(path string, opts Options, fn func(*File) ([]Change, error)) (cs []Change, err error) {
	err = guard(func() error {
		var err error
		cs, err = patch(path, opts, fn)
		return err
	})
	if err != nil {
		cs = nil
	}
	return cs, err
}

func patch(path string, opts Options, fn func(*File) ([]Change, error)) ([]Change, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	src, size, st, err := openRegular(real)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	orig, unmapO, err := mapFile(fileSrc(src), size, false)
	if err != nil {
		return nil, err
	}
	defer unmapO()
	work, unmapW, err := mapFile(fileSrc(src), size, true)
	if err != nil {
		return nil, err
	}
	defer unmapW()

	f, err := Parse(work)
	if err != nil {
		return nil, err
	}
	// A file whose untouched fields cannot even be read is not edited: the
	// verifier could not tell us the edit left them alone.
	if _, err := f.snap(); err != nil {
		return nil, err
	}
	f.forcedPage = opts.PageSize
	cs, err := fn(f)
	if err != nil {
		return nil, err
	}
	// The destination is the input's target, or --output with a symlink there
	// followed, as patchelf writes through one: the link survives and the file
	// it points to is replaced.
	dest := real
	if opts.Output != "" {
		dest = outputDest(opts.Output)
	}
	if len(cs) == 0 {
		// patchelf --output always writes (alwaysWrite, patchelf.cc 3042-3045):
		// an edit that changes nothing still leaves a copy of the input at the
		// destination, which the next step of a build reads.
		if opts.Output != "" && !opts.DryRun {
			if err := writeVerified(dest, src, size, st.Mode(), orig, f, opts.Sync); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	if f.grown {
		if opts.DryRun {
			return cs, verifyGrown(orig, f.data, f)
		}
		return cs, writeGrown(dest, st.Mode(), orig, f, opts.Sync)
	}
	if opts.DryRun {
		return cs, verify(orig, work, f)
	}
	return cs, writeVerified(dest, src, size, st.Mode(), orig, f, opts.Sync)
}

// outputDest follows a symlink at the --output path (a dangling one is left to
// be replaced, since there is no target to resolve).
func outputDest(out string) string {
	if r, err := filepath.EvalSymlinks(out); err == nil {
		return r
	}
	return out
}

// Grown reports whether the edits made so far need the file to grow (a new or
// extended PT_LOAD), as opposed to being written in place.
func (f *File) Grown() bool { return f.grown }

// writeGrown writes a grown image: the whole new content into a temp file in
// the destination's directory, then the same checks as writeVerified on the
// bytes as they landed (they must equal the editor's image, and that image must
// pass verifyGrown against the input), and only then the rename.
func writeGrown(dest string, mode os.FileMode, orig []byte, f *File, sync bool) error {
	fill := func(tmp *os.File) error {
		if n, err := tmp.Write(f.data); err != nil || n != len(f.data) {
			return fmt.Errorf("elfpatch: writing %s: %d of %d bytes: %v", tmp.Name(), n, len(f.data), err)
		}
		return nil
	}
	return writeTemp(dest, mode, sync, len(f.data), fill, grownCheck(orig, f))
}

// grownCheck judges a temp file holding a grown image: the file as it landed
// must be the editor's image, byte for byte (read in chunks, not mapped), and
// that image, which is then the file, must pass verifyGrown.
func grownCheck(orig []byte, f *File) func(*os.File) error {
	return func(tmp *os.File) error {
		ok, err := fileEqualsBytes(tmp, f.data)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: written bytes differ from the editor's image", ErrVerify)
		}
		return verifyGrown(orig, f.data, f)
	}
}

func writeVerified(dest string, src *os.File, size int, mode os.FileMode, orig []byte, f *File, sync bool) error {
	fill := func(tmp *os.File) error {
		if n, err := tmp.ReadFrom(src); err != nil || n != int64(size) {
			return fmt.Errorf("elfpatch: copying %s: %d of %d bytes: %v", src.Name(), n, size, err)
		}
		for _, r := range f.merged() {
			if _, err := tmp.WriteAt(f.data[r.off:r.end], int64(r.off)); err != nil {
				return err
			}
		}
		return nil
	}
	return writeTemp(dest, mode, sync, size, fill, inPlaceCheck(src, orig, size, f))
}

// inPlaceCheck judges a temp file written in place: the output is mapped for
// its structure (headers and tables, a few pages), and the bytes between the
// declared ranges are compared with the input in chunks read from the two
// files, so that every byte of the output outside the edits is read once.
func inPlaceCheck(src io.ReaderAt, orig []byte, size int, f *File) func(*os.File) error {
	return func(tmp *os.File) error {
		out, unmap, err := mapFile(fileSrc(tmp), size, false)
		if err != nil {
			return err
		}
		defer unmap()
		return verifyWith(orig, out, f, filesSame(src, tmp, size))
	}
}

// statTemp reads the temp file's size; a variable so that a test can make it fail.
var statTemp = (*os.File).Stat

// writeTemp is the one atomic write: a temp file next to dest is filled, given
// the original mode, judged by check (the file as written, not as intended:
// check reads it back), and only then renamed over dest. The file must have
// exactly size bytes. On any failure nothing is left behind.
func writeTemp(dest string, mode os.FileMode, sync bool, size int, fill func(*os.File) error, check func(tmp *os.File) error) (err error) {
	// A target that is not a regular file is written through and never replaced,
	// so its directory (/dev, a read-only directory) is not touched: the image
	// is built and verified in a temp file of the temp directory instead.
	dir := filepath.Dir(dest)
	through := nonRegular(dest)
	if through {
		dir = os.TempDir()
	}
	tmp, err := os.CreateTemp(dir, ".elfpatch-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := fill(tmp); err != nil {
		return err
	}
	// A write-through keeps the private mode of the temp file: it is removed at
	// the end, and the target's own mode is never changed.
	if !through {
		if err := chmodTemp(tmp, mode&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky)); err != nil {
			return err
		}
	}
	if sync {
		if err := tmp.Sync(); err != nil {
			return err
		}
	}
	if st, err := statTemp(tmp); err != nil {
		return err
	} else if st.Size() != int64(size) {
		return fmt.Errorf("%w: %s has %d bytes, not %d", ErrVerify, name, st.Size(), size)
	}
	err = check(tmp)
	// An existing target that is not a regular file (a FIFO, a character device
	// such as /dev/null) is written through, as patchelf's open(O_TRUNC) does,
	// and never replaced by a rename, which would swap the node for a file.
	if through && err == nil {
		err = writeThrough(dest, tmp, size)
	}
	if err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if through {
		return os.Remove(name)
	}
	return os.Rename(name, dest)
}

// nonRegular reports whether dest exists and is neither a regular file nor a
// directory (a directory is left to the rename, which refuses it).
func nonRegular(dest string) bool {
	st, err := os.Stat(dest)
	return err == nil && !st.Mode().IsRegular() && !st.IsDir()
}

// writeThrough writes the verified image into an existing non-regular target.
// The image is read back from tmp, which check has already judged, so no byte
// reaches the node unverified.
func writeThrough(dest string, tmp *os.File, size int) error {
	fh, err := openOutput(dest)
	if err != nil {
		return err
	}
	// The node may have been replaced by a regular file between the stat and
	// the open: refuse to truncate-write a file the rename was meant to replace.
	if st, err := fh.Stat(); err == nil && st.Mode().IsRegular() {
		fh.Close()
		return fmt.Errorf("elfpatch: %s: %w", dest, errors.New("is now a regular file"))
	}
	// Write returns a non-nil error whenever it writes fewer bytes than asked.
	n, err := io.Copy(fh, io.NewSectionReader(tmp, 0, int64(size)))
	if err == nil && n != int64(size) {
		err = io.ErrShortWrite
	}
	if err != nil {
		fh.Close()
		return fmt.Errorf("elfpatch: writing %s: %d of %d bytes: %w", dest, n, size, err)
	}
	return closeOutput(fh)
}

// chmodTemp gives the temp file the mode of the input; a variable so a test can
// make it fail, which a plain file never does.
var chmodTemp = func(f *os.File, m os.FileMode) error { return f.Chmod(m) }

// openOutput opens the target of a write-through; a variable so a test can make
// the open fail, which a permission mode does not when the suite runs as root.
var openOutput = func(dest string) (*os.File, error) { return os.OpenFile(dest, os.O_WRONLY, 0) }

// closeOutput closes the target of a write-through; a variable so a test can
// make the close fail, which no FIFO does.
var closeOutput = func(fh *os.File) error { return fh.Close() }

// Path-level conveniences.

func SetInterpreter(path, value string, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.SetInterpreter(value) })
}

func SetRpath(path, value string, force bool, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.SetRpath(value, force) })
}

func RemoveRpath(path string, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.RemoveRpath() })
}

func RemoveNeeded(path, name string, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.RemoveNeeded(name) })
}

func ReplaceNeeded(path, old, new string, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.ReplaceNeeded(old, new) })
}

// ShrinkRpath is File.ShrinkRpath through the verified workflow.
func ShrinkRpath(path string, allowedPrefixes []string, o Options) ([]Change, error) {
	return Patch(path, o, func(f *File) ([]Change, error) { return f.ShrinkRpath(allowedPrefixes) })
}

// OriginDir is the directory $ORIGIN expands to for the file at path: the
// directory of the file after following symlinks, as the dynamic loader does.
func OriginDir(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Dir(path)
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	return filepath.Dir(abs)
}
