//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package elfpatch

import (
	"io"
)

// openRaw is openRegular here: there is no raw-descriptor path.
func openRaw(path string) (mapSrc, int, func() error, error) {
	fh, size, _, err := openRegular(path)
	if err != nil {
		return mapSrc{}, 0, nil, err
	}
	return fileSrc(fh), size, fh.Close, nil
}

// sysMap reads the whole file where there is no mmap; the "map" is a copy.
func sysMap(s mapSrc, size int, _ bool) ([]byte, func() error, error) {
	b := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(s.fh, 0, int64(size)), b); err != nil {
		return nil, nil, err
	}
	return b, func() error { return nil }, nil
}
