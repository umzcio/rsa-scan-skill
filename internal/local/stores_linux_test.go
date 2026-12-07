//go:build linux

package local

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxBundleParsed(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "ca-certificates.crt")
	write(t, bundle, caBundle(t, 12), 0o644)
	link := filepath.Join(dir, "ca-bundle.crt")
	if err := os.Symlink(bundle, link); err != nil {
		t.Fatal(err)
	}
	old := trustBundles
	t.Cleanup(func() { trustBundles = old })
	trustBundles = []string{bundle, link, filepath.Join(dir, "missing.crt")}

	fs, cov := scanStores(Options{})
	if len(fs) != 12 || cov.FilesRead != 1 || len(cov.Skipped) != 0 {
		t.Fatalf("findings %d coverage %+v", len(fs), cov)
	}
	for _, f := range fs {
		if f.Surface != "local" || f.Path != "store:"+bundle || f.Control != "vendor" || f.Detector != "local.truststore" ||
			f.Use != "certificate" || f.Attrs["isCA"] != "true" || f.Attrs["fingerprint"] == "" {
			t.Errorf("bad finding %+v", f)
		}
	}
}

func TestLinuxBundleUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	bundle := filepath.Join(t.TempDir(), "ca-certificates.crt")
	write(t, bundle, caBundle(t, 1), 0o000)
	old := trustBundles
	t.Cleanup(func() { trustBundles = old })
	trustBundles = []string{bundle}

	fs, cov := scanStores(Options{})
	if len(fs) != 0 || cov.FilesRead != 0 || len(cov.Skipped) != 1 || cov.Skipped[0].Path != "store:"+bundle || cov.Skipped[0].Reason != "needs-elevation" {
		t.Fatalf("findings %+v coverage %+v", fs, cov)
	}
}
