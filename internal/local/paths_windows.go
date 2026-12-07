//go:build windows

package local

import (
	"os"
	"path/filepath"
)

func defaultSystemRoots() []string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return []string{filepath.Join(pd, "ssh")}
	}
	return nil
}

// defaultExcludes lists paths under the default roots that other scanners own.
func defaultExcludes() []string { return nil }
