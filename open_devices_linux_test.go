//go:build linux

package elfpatch

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/go-binfmt/elfpatch/internal/elfgen"
)

// The directory of a device node (/dev) is not writable by an ordinary user, so
// an --output naming a node must not create a temp file beside it. The test
// runs the child as nobody: the suite itself runs as root on some hosts, where
// /dev is writable and the defect cannot show.
const deviceChildEnv = "ELFPATCH_DEVICE_CHILD"

func TestDeviceChild(t *testing.T) {
	mode := os.Getenv(deviceChildEnv)
	if mode == "" {
		t.Skip("run by TestOutputToDevicesAsAnOrdinaryUser")
	}
	src, out := os.Getenv(deviceChildEnv+"_SRC"), os.Getenv(deviceChildEnv+"_OUT")
	if _, err := SetRpath(src, "/e", false, Options{Output: out}); err != nil {
		t.Fatal(err)
	}
}

func TestOutputToDevicesAsAnOrdinaryUser(t *testing.T) {
	if os.Getenv(deviceChildEnv) != "" {
		t.Skip("the child")
	}
	dir, err := os.MkdirTemp("", "elfpatch-dev-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "in")
	if err := os.WriteFile(src, elfgen.Build(spec(variants[0])), 0o644); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "want")
	if _, err := SetRpath(src, "/e", false, Options{Output: want}); err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(want, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "null")
	if err := os.Symlink("/dev/null", link); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "elfpatch.test")
	bs, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, bs, 0o755); err != nil {
		t.Fatal(err)
	}
	child := func(out string, stdout any) *exec.Cmd {
		cmd := exec.Command(bin, "-test.run=^TestDeviceChild$", "-test.v")
		cmd.Env = append(os.Environ(), deviceChildEnv+"=1", deviceChildEnv+"_SRC="+src, deviceChildEnv+"_OUT="+out)
		cmd.Dir = dir
		switch w := stdout.(type) {
		case *bytes.Buffer:
			cmd.Stdout = w
		case *os.File:
			cmd.Stdout = w
		}
		if os.Geteuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		return cmd
	}
	run := func(t *testing.T, cmd *exec.Cmd) error {
		t.Helper()
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err != nil {
			t.Logf("child: %v\n%s", err, stderr.String())
		}
		return err
	}
	leftovers := func(t *testing.T) {
		t.Helper()
		ents, _ := filepath.Glob("/dev/.elfpatch-*")
		if len(ents) != 0 {
			t.Fatal("a temp file in /dev:", ents)
		}
	}

	t.Run("/dev/null", func(t *testing.T) {
		var out bytes.Buffer
		cmd := child("/dev/null", &out)
		if err := run(t, cmd); err != nil || !bytes.Contains(out.Bytes(), []byte("PASS")) {
			t.Fatalf("%v\n%s", err, out.String())
		}
		if st, err := os.Lstat("/dev/null"); err != nil || st.Mode()&os.ModeCharDevice == 0 {
			t.Fatalf("/dev/null was replaced: %v, %v", st, err)
		}
		leftovers(t)
	})
	t.Run("symlink to /dev/null", func(t *testing.T) {
		var out bytes.Buffer
		if err := run(t, child(link, &out)); err != nil || !bytes.Contains(out.Bytes(), []byte("PASS")) {
			t.Fatalf("%v\n%s", err, out.String())
		}
		if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the link was replaced: %v, %v", st, err)
		}
		leftovers(t)
	})
	t.Run("/dev/stdout is a pipe", func(t *testing.T) {
		// The child reports to the same pipe, so the image itself is not
		// compared; the pipe must have received it and the run must pass.
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := child("/dev/stdout", w)
		err = run(t, cmd)
		w.Close()
		got, _ := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatalf("%v\n%q", err, got)
		}
		if !bytes.Contains(got, wantBytes) {
			t.Fatalf("the pipe received %d bytes, none of them the image of %d", len(got), len(wantBytes))
		}
		leftovers(t)
	})
	t.Run("/dev/stdout is a regular file", func(t *testing.T) {
		// /dev/stdout is a link to /proc/self/fd/1, followed to the file's own
		// path like any symlink given as --output, and that file is replaced by
		// a rename in its own directory: the path holds the image, the caller's
		// open descriptor keeps the old inode. This is documented, not hidden.
		path := filepath.Join(dir, "stdout")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Chmod(0o666); err != nil {
			t.Fatal(err)
		}
		if err := run(t, child("/dev/stdout", f)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, wantBytes) {
			t.Fatalf("the path holds %d bytes, want the image of %d: %v", len(got), len(wantBytes), err)
		}
		leftovers(t)
	})
}
