package local

import (
	"errors"
	"syscall"

	"rsascan/internal/finding"
)

// Windows error codes CertOpenStore can return, by value so the
// classification below builds and is tested on every OS.
const (
	winErrorFileNotFound syscall.Errno = 2          // ERROR_FILE_NOT_FOUND
	winErrorAccessDenied syscall.Errno = 5          // ERROR_ACCESS_DENIED
	winEAccessDenied     syscall.Errno = 0x80070005 // E_ACCESSDENIED
)

// winStoreFailure classifies an error from opening or reading a Windows
// certificate store. empty means the store does not exist: like a missing
// keychain or bundle elsewhere, that is an empty store, not a gap.
func winStoreFailure(err error) (reason finding.SkipReason, empty bool) {
	switch {
	case errors.Is(err, winErrorFileNotFound):
		return "", true
	case errors.Is(err, winErrorAccessDenied), errors.Is(err, winEAccessDenied):
		return "needs-elevation", false
	}
	return "unreadable", false
}
