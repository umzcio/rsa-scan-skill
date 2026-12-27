//go:build !windows

package outfile

import "os"

// mkdirPrivate creates one folder with DirMode, which the operating system
// enforces from creation.
func mkdirPrivate(path string) error { return os.Mkdir(path, DirMode) }

// createPrivate creates a new file with Mode. O_EXCL never follows a symlink.
func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, Mode)
}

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
