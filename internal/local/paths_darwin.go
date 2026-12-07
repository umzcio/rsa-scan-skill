//go:build darwin

package local

func defaultSystemRoots() []string {
	return []string{
		"/etc/ssh", "/private/etc/ssh", "/usr/local/etc/nginx", "/opt/homebrew/etc/nginx", "/etc/ssl",
	}
}

// defaultExcludes lists paths under the default roots that other scanners own (the system CA bundle).
func defaultExcludes() []string {
	return []string{"/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"}
}
