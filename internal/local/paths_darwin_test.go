//go:build darwin

package local

import (
	"slices"
	"testing"
)

func TestDarwinExcludesSystemBundle(t *testing.T) {
	ex := defaultExcludes()
	for _, p := range []string{"/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"} {
		if !slices.Contains(ex, p) {
			t.Errorf("darwin excludes lack %s: %v", p, ex)
		}
	}
}
