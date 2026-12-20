package elfpatch

import (
	"bytes"
	"fmt"
	"io"
)

// cmpChunk is the size of the read buffers of the whole-file comparisons. The
// output of a write is compared with the input by reading both in chunks, not
// through two maps: walking 64 MiB of mapped pages costs one page fault per
// page (or fault-around window) and measured 5 times slower than reading the
// same bytes with large reads, for the same bytes and the same files.
const cmpChunk = 1 << 20

// sameFunc reports whether the input and the output hold the same bytes on
// [lo, hi). The error is a failure to read, which is not a verdict.
type sameFunc func(lo, hi uint64) (bool, error)

// readChunk fills b from r at off, or says what stopped it. A file that ends
// early is an error: the output has the length of the input or it is refused.
func readChunk(r io.ReaderAt, b []byte, off uint64) error {
	n, err := r.ReadAt(b, int64(off))
	if n == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("elfpatch: reading back %d bytes at offset %d: %w", len(b), off, err)
}

// filesSame compares two files of the given size by reading them chunk by
// chunk into one pair of buffers (the only memory it holds, however large the
// files are).
func filesSame(a, b io.ReaderAt, size int) sameFunc {
	var ba, bb []byte
	return func(lo, hi uint64) (bool, error) {
		for lo < hi {
			n := min(hi-lo, cmpChunk)
			if ba == nil {
				c := min(size, cmpChunk)
				ba, bb = make([]byte, c), make([]byte, c)
			}
			if err := readChunk(a, ba[:n], lo); err != nil {
				return false, err
			}
			if err := readChunk(b, bb[:n], lo); err != nil {
				return false, err
			}
			if !bytes.Equal(ba[:n], bb[:n]) {
				return false, nil
			}
			lo += n
		}
		return true, nil
	}
}

// fileEqualsBytes reports whether the file holds exactly data, comparing in
// chunks through one buffer.
func fileEqualsBytes(r io.ReaderAt, data []byte) (bool, error) {
	buf := make([]byte, min(len(data), cmpChunk))
	for lo := 0; lo < len(data); lo += len(buf) {
		n := min(len(data)-lo, len(buf))
		if err := readChunk(r, buf[:n], uint64(lo)); err != nil {
			return false, err
		}
		if !bytes.Equal(buf[:n], data[lo:lo+n]) {
			return false, nil
		}
	}
	return true, nil
}
