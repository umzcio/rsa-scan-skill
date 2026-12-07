//go:build linux

package local

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"rsascan/internal/finding"
)

// trustBundles are the system CA bundles (Debian/Ubuntu, then RHEL/Fedora).
// Tests replace the list.
var trustBundles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"}

// maxBundleSize bounds a trust bundle read; real ones are well under 1 MB.
const maxBundleSize = 16 << 20

// scanStores reads the system CA bundles as the OS trust store (vendor).
// A bundle that does not exist is not a gap; on distributions where both
// names lead to one file it is read once.
func scanStores(Options) ([]finding.Finding, finding.Coverage) {
	s := &stores{}
	seen := map[string]bool{}
	for _, p := range trustBundles {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			if seen[r] {
				continue
			}
			seen[r] = true
		}
		st, err := os.Stat(p)
		if err == nil && st.Size() > maxBundleSize {
			s.fail(p, "too-large", "")
			continue
		}
		var data []byte
		if err == nil {
			data, err = os.ReadFile(p)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case errors.Is(err, fs.ErrPermission):
			s.fail(p, "needs-elevation", "permission denied; rerun elevated")
		case err != nil:
			s.fail(p, "unreadable", err.Error())
		default:
			s.certs(p, data, "vendor", "local.truststore")
		}
	}
	return s.findings, s.cov
}
