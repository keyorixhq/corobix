package cost

import (
	"io/fs"
	"os"
	"path/filepath"
)

// DirUsage returns the number of regular files and their total size under dir.
func DirUsage(dir string) (files int, bytes int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			files++
			bytes += info.Size()
		}
		return nil
	})
	return files, bytes
}

// DiskLimits bound what one call may leave in the watched directory.
type DiskLimits struct {
	BaselineBytes int64 // allowed regardless of input size
	PerInputByte  int64 // extra bytes allowed per input byte
	MaxFiles      int   // new files allowed (0 means 16)
}

// AssertBoundedDisk runs fn and compares the directory before and after: a
// small input must not make the target write a lot or scatter many files.
func AssertBoundedDisk(fatalf func(format string, args ...any), label, dir string, inputSize int, lim DiskLimits, fn func()) {
	if lim.MaxFiles == 0 {
		lim.MaxFiles = 16
	}
	f0, b0 := DirUsage(dir)
	fn()
	f1, b1 := DirUsage(dir)
	wrote, files := b1-b0, f1-f0
	if limit := lim.BaselineBytes + lim.PerInputByte*int64(inputSize); wrote > limit {
		fatalf("DISK-AMPLIFICATION: %s: wrote %d B for a %d-byte input (limit %d)", label, wrote, inputSize, limit)
	}
	if files > lim.MaxFiles {
		fatalf("DISK-FILES: %s: created %d files (limit %d)", label, files, lim.MaxFiles)
	}
}

// TempDir returns a fresh directory and a cleanup func.
func TempDir() (string, func()) {
	d, err := os.MkdirTemp("", "costdisk-")
	if err != nil {
		panic(err)
	}
	return d, func() { _ = os.RemoveAll(d) }
}
