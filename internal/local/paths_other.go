//go:build !darwin && !linux && !windows

package local

func defaultSystemRoots() []string { return nil }

func defaultExcludes() []string { return nil }
