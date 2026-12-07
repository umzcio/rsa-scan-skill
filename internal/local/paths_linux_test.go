//go:build linux

package local

import (
	"slices"
	"testing"
)

// TestLinuxExcludesOnlyBundles: /etc/ssl/certs also holds certificates that
// administrators add, so only the distribution bundles are excluded.
func TestLinuxExcludesOnlyBundles(t *testing.T) {
	ex := defaultExcludes()
	if slices.Contains(ex, "/etc/ssl/certs") {
		t.Errorf("/etc/ssl/certs excluded wholesale: %v", ex)
	}
	for _, p := range trustBundles {
		if !slices.Contains(ex, p) {
			t.Errorf("bundle %s not excluded: %v", p, ex)
		}
	}
}
