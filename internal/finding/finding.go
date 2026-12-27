// Package finding is the shared data model for rsa-scan: findings, coverage
// and scan metadata, plus stable IDs and evidence redaction.
package finding

import "time"

// Surface is where a finding was observed.
type Surface string // "code" | "local" | "live"

// Use is what the cryptography is used for.
type Use string // "key-exchange" | "encryption" | "signature" | "certificate" | "protocol" | "config" | "dependency" | "key-material"

// Control says who can fix a finding.
type Control string // "you" | "vendor" | "ca"

// SkipReason is the closed set of reasons a file or target was not examined.
type SkipReason string

// Finding is one cryptographic asset or usage.
type Finding struct {
	ID        string            `json:"id"`
	Surface   Surface           `json:"surface"`
	Path      string            `json:"path"` // slash-separated, relative to scan root (code); absolute (local); "host:port" (live); "store:<name>" (OS stores)
	Line      int               `json:"line,omitempty"`
	Algorithm string            `json:"algorithm"` // canonical names: RSA ECDSA ECDH EdDSA X25519 DH DSA ML-KEM ML-DSA SLH-DSA X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 SNTRUP761X25519 MD5 SHA-1 3DES RC4 TLS1.0 TLS1.1
	KeySize   int               `json:"keySize,omitempty"`
	Curve     string            `json:"curve,omitempty"` // P-256 P-384 P-521 X25519 Ed25519 secp256k1
	Use       Use               `json:"use"`
	Control   Control           `json:"control"`
	Detector  string            `json:"detector"` // e.g. "code.python.rsa-generate"
	Evidence  string            `json:"evidence"` // already redacted, at most 200 runes
	Attrs     map[string]string `json:"attrs,omitempty"`
}

// Skip records something that was not examined, and why.
type Skip struct {
	Path   string     `json:"path"`
	Reason SkipReason `json:"reason"`
	Detail string     `json:"detail,omitempty"`
}

// Coverage describes what a scan did and did not look at.
type Coverage struct {
	FilesRead int      `json:"filesRead"`
	Skipped   []Skip   `json:"skipped"`
	TargetsOK []string `json:"targetsOK"`
}

// Scan is the complete result of one run.
type Scan struct {
	ScannerVersion string    `json:"scannerVersion"`
	RulesVersion   string    `json:"rulesVersion"`
	Profile        string    `json:"profile"`
	Host           string    `json:"host"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	StartedAt      time.Time `json:"startedAt"`
	FinishedAt     time.Time `json:"finishedAt"`
	Scope          []string  `json:"scope"` // "code:<abs path>", "local", "live:<host:port>"
	Findings       []Finding `json:"findings"`
	Coverage       Coverage  `json:"coverage"`
}

var validSkipReasons = map[SkipReason]bool{
	"excluded-dir": true, "type-not-claimed": true, "unreadable": true,
	"needs-elevation": true, "encrypted": true, "too-large": true,
	"binary": true, "symlink": true, "malformed": true, "unreachable": true,
	"refused": true, "timeout": true, "not-detectable-v1": true,
	"not-testable-this-build": true, "match-limit": true,
}

// ValidSkipReason reports whether r is in the closed set of skip reasons.
func ValidSkipReason(r SkipReason) bool { return validSkipReasons[r] }
