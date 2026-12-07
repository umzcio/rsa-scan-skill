//go:build linux

package local

func defaultSystemRoots() []string {
	return []string{
		"/etc/ssh", "/etc/ssl", "/etc/pki/tls/private", "/etc/pki/tls/certs", "/etc/letsencrypt/archive",
		"/etc/nginx", "/etc/httpd", "/etc/apache2", "/etc/haproxy",
	}
}

// defaultExcludes lists the OS trust-store bundles under the default roots
// (read by the store scanner, not here). The rest of /etc/ssl/certs is
// walked: administrators add their own certificates there, and the links to
// the distribution's certificates are recorded, not followed.
func defaultExcludes() []string {
	return []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/tls/certs/ca-bundle.trust.crt"}
}
