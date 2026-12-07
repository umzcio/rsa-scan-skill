//go:build linux

package local

func defaultSystemRoots() []string {
	return []string{
		"/etc/ssh", "/etc/ssl", "/etc/pki/tls/private", "/etc/pki/tls/certs", "/etc/letsencrypt/archive",
		"/etc/nginx", "/etc/httpd", "/etc/apache2", "/etc/haproxy",
	}
}

// defaultExcludes lists paths under the default roots that belong to the OS
// trust store (scanned by the store scanner, not here).
func defaultExcludes() []string {
	return []string{"/etc/ssl/certs", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/tls/certs/ca-bundle.trust.crt"}
}
