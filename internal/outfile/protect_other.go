//go:build !windows

package outfile

import "os"

// protect is a no-op off Windows: files and folders are created with Mode and
// DirMode, which the operating system enforces.
func protect(string, bool) error { return nil }

// Describe returns path's mode, for test failure messages.
func Describe(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return err.Error()
	}
	return fi.Mode().String()
}

// Private reports whether only the owner can read or enter path.
func Private(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return fi.Mode().Perm()&0o077 == 0, nil
}
