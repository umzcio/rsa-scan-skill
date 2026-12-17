// Package outfile writes rsa-scan's output files: owner-only from the moment
// they exist, never through a symlink, and never into a folder that a
// symlink inside the working directory redirects elsewhere.
package outfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Mode and DirMode are the POSIX modes of what rsa-scan creates: inventories
// and reports list key locations, fingerprints, hosts and paths, so only the
// owner may read them until they have been reviewed for sharing. On Windows,
// where these bits are not enforced, an owner-only access list does the same.
const (
	Mode    = 0o600
	DirMode = 0o700
)

// ErrExist is returned by Write when the file exists and overwrite is false.
var ErrExist = errors.New("output exists")

// Dir creates dir and any missing parents as owner-only folders. It refuses
// when a folder on the way from the working directory down to dir is a
// symlink: a scanned repository could ship rsa-scan-output as a link that
// sends the outputs somewhere else.
//
// It reports whether dir already existed: a folder a scanned tree shipped
// (with planted symlinks at companion file names) must not be reused as the
// output folder, and mode bits alone cannot tell one apart from a folder an
// earlier run created. Callers decide what a pre-existing folder means.
func Dir(dir string) (existed bool, err error) {
	if err := checkNoSymlinks(dir); err != nil {
		return false, err
	}
	_, lerr := os.Lstat(dir)
	existed = lerr == nil
	if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
		return false, lerr
	}
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return existed, err
	}
	if !existed {
		return false, protect(dir, true)
	}
	return true, nil
}

// Write writes b to path, readable by the owner only from the start. With
// overwrite false it creates a new file and returns ErrExist if path exists;
// with overwrite true it atomically replaces a regular file. Either way, a
// symlink (even a dangling one) or other special file at path is refused,
// never followed.
func Write(path string, b []byte, overwrite bool) error {
	if err := checkNoSymlinks(filepath.Dir(path)); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to write %s: it is a symlink or special file, not a regular file", path)
		}
		if !overwrite {
			return ErrExist
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !overwrite {
		return create(path, b)
	}
	return replace(path, b)
}

// create makes a new file with O_EXCL, which never follows a symlink.
func create(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, Mode)
	if errors.Is(err, fs.ErrExist) {
		return ErrExist
	}
	if err != nil {
		return err
	}
	if err := protect(path, false); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// replace writes a private temporary file beside path and renames it over
// path. A rename replaces whatever is at path, a symlink planted after the
// check included, without touching what a link points to.
func replace(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rsa-scan-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := protect(name, false); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// checkNoSymlinks refuses a symlink among the existing folders between the
// working directory (exclusive) and dir (inclusive). Paths outside the
// working directory were chosen by the user and are not checked.
func checkNoSymlinks(dir string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(cwd, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	cur := cwd
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write under %s: it is a symlink; remove it or choose another output folder with -o", cur)
		}
	}
	return nil
}
