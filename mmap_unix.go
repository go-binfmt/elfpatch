//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package elfpatch

import (
	"os"
	"syscall"
)

// fstat is replaceable in tests, which cannot otherwise make it fail.
var fstat = syscall.Fstat

// openRaw opens path read-only on a bare descriptor, without an os.File.
// os.Open would, on Linux, switch the descriptor to non-blocking mode, create
// the runtime poller (epoll_create1, eventfd2, two epoll_ctl) only to be told
// EPERM for a regular file, switch it back, and Fd() would fcntl again; the
// open/fstat here is two syscalls. O_NONBLOCK lets a FIFO open without
// hanging, and the type is checked on the descriptor (one fstat, no stat).
func openRaw(path string) (mapSrc, int, func() error, error) {
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return mapSrc{}, 0, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var st syscall.Stat_t
	for {
		err = fstat(fd, &st)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		syscall.Close(fd)
		return mapSrc{}, 0, nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if err := checkRegular(path, st.Mode&syscall.S_IFMT == syscall.S_IFREG, int64(st.Size)); err != nil {
		syscall.Close(fd)
		return mapSrc{}, 0, nil, err
	}
	return mapSrc{fd: fd}, int(st.Size), func() error { return syscall.Close(fd) }, nil
}

// sysMap maps the descriptor. Read-only maps are shared; writable ones are
// PRIVATE (copy-on-write), so edits never reach the file and only the pages an
// edit touches are copied.
func sysMap(s mapSrc, size int, write bool) ([]byte, func() error, error) {
	prot, flags := syscall.PROT_READ, syscall.MAP_SHARED
	if write {
		prot, flags = syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE
	}
	b, err := syscall.Mmap(s.fd, 0, size, prot, flags)
	if err != nil {
		return nil, nil, err
	}
	return b, func() error { return syscall.Munmap(b) }, nil
}
