//go:build !darwin && !windows && !linux

package local

import "rsascan/internal/finding"

// scanStores has no OS certificate stores to read on this platform.
func scanStores(Options) ([]finding.Finding, finding.Coverage) { return nil, finding.Coverage{} }
