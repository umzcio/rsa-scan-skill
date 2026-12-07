package gateway

import "crypto/tls"

// ServerConfig prefers the hybrid post-quantum group and keeps P-256 for old clients.
func ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
	}
}
