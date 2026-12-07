//go:build windows

package local

import "testing"

func TestWindowsRootStoreNonEmpty(t *testing.T) {
	fs, cov := scanStores(Options{})
	roots := find(fs, "local.truststore")
	if len(roots) == 0 {
		t.Fatalf("no trust roots (skips %+v)", cov.Skipped)
	}
	for _, f := range roots {
		if f.Control != "vendor" || f.Path != `store:CurrentUser\Root` || f.Use != "certificate" {
			t.Errorf("bad root %+v", f)
		}
	}
	if cov.FilesRead == 0 {
		t.Errorf("coverage %+v", cov)
	}
}
