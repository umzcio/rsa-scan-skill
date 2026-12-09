// Package local scans the machine rsa-scan runs on: the user's ~/.ssh, system
// SSH and TLS directories and caller-named extra paths. Parsing is delegated
// to keyparse and the code package's detectors; findings carry labels, never
// key bytes.
package local

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"rsascan/internal/code"
	"rsascan/internal/finding"
	"rsascan/internal/keyparse"
)

// Options configures a local scan.
type Options struct {
	ExtraPaths []string // files or directories named by the user
	Home       string   // default os.UserHomeDir
	// SystemRoots defaults to the per-OS system directories; left nil, the
	// scan also reads the OS certificate stores and trust roots.
	SystemRoots []string
}

const (
	maxDepth    = 4
	maxFileSize = 4 << 20
	sniffSize   = 4 << 10
)

type origin int

const (
	originHome origin = iota
	originSystem
	originExtra
)

// Scan inventories keys, certificates and crypto configuration on this
// machine. It never writes anything.
func Scan(opt Options) ([]finding.Finding, finding.Coverage) {
	var exclude []string
	defaults := opt.SystemRoots == nil
	if defaults {
		opt.SystemRoots = defaultSystemRoots()
		exclude = defaultExcludes()
	}
	out, cov, hints := scanFiles(opt, exclude)
	if defaults {
		sf, sc := scanStores(opt)
		out = append(out, sf...)
		cov.FilesRead += sc.FilesRead
		cov.Skipped = append(cov.Skipped, sc.Skipped...)
		hf, hs := scanHost(defaultHostTools(), hints)
		out = append(out, hf...)
		cov.Skipped = append(cov.Skipped, hs...)
	}
	finding.AssignIDs(out)
	return out, cov
}

// stores collects what the per-OS scanStores reads from certificate stores.
// Each store read counts once in FilesRead; a store that cannot be read is
// one Skip at "store:<name>".
type stores struct {
	findings []finding.Finding
	cov      finding.Coverage
}

func (s *stores) fail(name string, reason finding.SkipReason, detail string) {
	s.cov.Skipped = append(s.cov.Skipped, finding.Skip{Path: "store:" + name, Reason: reason, Detail: detail})
}

// certs records the certificates in a PEM stream read from store name. Each
// block is parsed on its own, so one bad certificate costs only itself.
func (s *stores) certs(name string, data []byte, control finding.Control, detector string) {
	s.cov.FilesRead++
	fds, skips := storeCerts(name, data)
	for i := range fds {
		fds[i].Control, fds[i].Detector = control, detector
	}
	s.findings = append(s.findings, fds...)
	s.cov.Skipped = append(s.cov.Skipped, skips...)
}

// storeCerts parses the CERTIFICATE blocks of a PEM stream into local
// findings at Path "store:<name>". A store has no line numbers, so Evidence
// is the certificate subject (redacted and capped at 200 runes, like all
// evidence), which also keeps IDs stable across store order.
func storeCerts(name string, data []byte) ([]finding.Finding, []finding.Skip) {
	path := "store:" + name
	var out []finding.Finding
	var skips []finding.Skip
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		fds, sk := code.DetectKeys(code.File{Rel: path, Abs: path, Data: pem.EncodeToMemory(b), Kind: "keymaterial"})
		skips = append(skips, sk...)
		for _, fd := range fds {
			fd.Surface, fd.Path, fd.Line = "local", path, 0
			fd.Evidence = finding.Redact(fd.Attrs["subject"])
			if fd.Evidence == "" {
				fd.Evidence = "certificate"
			}
			out = append(out, fd)
		}
	}
	return out, skips
}

type walker struct {
	exclude  []string
	findings []finding.Finding
	skips    []finding.Skip
	files    int
	seen     map[string]bool
	hints    hostHints
}

var kexDirectiveRe = regexp.MustCompile(`(?im)^[ \t]*KexAlgorithms(?:[ \t]*=[ \t]*|[ \t]+)(\S+)`)

func scanFiles(opt Options, exclude []string) ([]finding.Finding, finding.Coverage, hostHints) {
	home := opt.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if abs, err := filepath.Abs(home); err == nil && home != "" {
		home = abs
	}
	w := &walker{exclude: exclude, seen: map[string]bool{}}
	if home != "" {
		w.root(filepath.Join(home, ".ssh"), originHome)
	}
	for _, r := range opt.SystemRoots {
		w.root(r, originSystem)
	}
	for _, r := range opt.ExtraPaths {
		w.root(r, originExtra)
	}
	for _, sk := range w.skips {
		// An sshd config, or a directory that may hold one, that could not be
		// read: its KexAlgorithms is unknown.
		if base := filepath.Base(sk.Path); w.nameRelevant(sk.Path) == classSSHD || base == "ssh" || base == "sshd_config.d" {
			w.hints.serverConfigGap = true
		}
	}
	return w.findings, finding.Coverage{FilesRead: w.files, Skipped: w.skips}, w.hints
}

func (w *walker) skip(path string, reason finding.SkipReason, detail string) {
	w.skips = append(w.skips, finding.Skip{Path: filepath.ToSlash(path), Reason: reason, Detail: detail})
}

// fail records a filesystem error: permission errors need elevation under a
// system root and are plain unreadable elsewhere.
func (w *walker) fail(path string, err error, o origin) {
	if errors.Is(err, fs.ErrPermission) {
		if o == originSystem {
			w.skip(path, "needs-elevation", "permission denied; rerun elevated")
		} else {
			w.skip(path, "unreadable", "permission denied")
		}
		return
	}
	w.skip(path, "unreadable", err.Error())
}

func (w *walker) excluded(path string, o origin) bool {
	return o != originExtra && slices.Contains(w.exclude, filepath.ToSlash(filepath.Clean(path)))
}

func (w *walker) root(path string, o origin) {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if w.seen[resolved] {
			return
		}
		w.seen[resolved] = true
	}
	st, err := os.Stat(path) // a root may itself be a symlink: the user named it
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if o == originExtra {
				w.skip(path, "unreadable", "not found")
			}
			return
		}
		w.fail(path, err, o)
		return
	}
	if st.IsDir() {
		w.dir(path, o, 0)
	} else {
		w.file(path, o, st.Size())
	}
}

func (w *walker) dir(path string, o origin, depth int) {
	if w.excluded(path, o) {
		return
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		w.fail(path, err, o)
		return
	}
	for _, e := range entries {
		p := filepath.Join(path, e.Name())
		if w.excluded(p, o) {
			continue
		}
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			if o == originExtra || w.nameRelevant(p) != "" {
				w.skip(p, "symlink", "symlinks are not followed")
			}
		case e.IsDir():
			if depth < maxDepth {
				w.dir(p, o, depth+1)
			} else {
				w.skip(p, "excluded-dir", "depth limit")
			}
		case e.Type().IsRegular():
			info, err := e.Info()
			if err != nil {
				w.fail(p, err, o)
				continue
			}
			w.file(p, o, info.Size())
		}
	}
}

// File classes decided from the name.
const (
	classKey     = "key"
	classAuth    = "authorized-keys"
	classHosts   = "known-hosts"
	classPub     = "public-key"
	classSSHD    = "config:sshd_config"
	classSSH     = "config:ssh_config"
	classWebConf = "config:webserver"
)

var keyExts = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true,
	".pub": true, ".p7b": true, ".p12": true, ".pfx": true,
}

// nameRelevant classifies a file by its path alone; "" means unclaimed.
func (w *walker) nameRelevant(path string) string {
	base := strings.ToLower(filepath.Base(path))
	dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
	ext := filepath.Ext(base)
	switch {
	case strings.HasPrefix(base, "authorized_keys"):
		return classAuth
	case strings.HasPrefix(base, "known_hosts") || base == "ssh_known_hosts":
		return classHosts
	case ext == ".pub":
		return classPub
	case base == "sshd_config" || (ext == ".conf" && dir == "sshd_config.d"):
		return classSSHD
	case base == "ssh_config" || (ext == ".conf" && dir == "ssh_config.d") || (base == "config" && dir == ".ssh"):
		return classSSH
	case keyExts[ext] || strings.HasPrefix(base, "id_") || strings.HasSuffix(base, "_key"):
		return classKey
	case ext == ".conf" || base == "haproxy.cfg":
		for _, c := range strings.Split(strings.ToLower(filepath.ToSlash(filepath.Dir(path))), "/") {
			if c == "nginx" || c == "httpd" || c == "apache2" || c == "haproxy" {
				return classWebConf
			}
		}
	}
	return ""
}

func (w *walker) file(path string, o origin, size int64) {
	class := w.nameRelevant(path)
	if class == "" {
		// Unclaimed: keys can hide under any name, so sniff for PEM armor.
		head, err := readHead(path)
		if err != nil {
			// It may be a key: an unreadable file is a gap wherever it is.
			w.fail(path, err, o)
			return
		}
		if !bytes.Contains(head, []byte("-----BEGIN ")) {
			if o == originExtra {
				w.skip(path, "type-not-claimed", "")
			}
			return
		}
		class = classKey
	}
	if size > maxFileSize {
		w.skip(path, "too-large", "")
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		w.fail(path, err, o)
		return
	}
	w.files++
	rel := filepath.ToSlash(path)
	switch class {
	case classAuth, classHosts, classPub:
		if !bytes.Contains(data, []byte("-----BEGIN ")) {
			w.sshKeys(rel, class, data)
			return
		}
		w.codeKeys(code.File{Rel: rel, Abs: path, Data: data, Kind: "keymaterial"})
	case classKey:
		w.codeKeys(code.File{Rel: rel, Abs: path, Data: data, Kind: "keymaterial"})
	default:
		if class == classSSHD {
			for _, m := range kexDirectiveRe.FindAllSubmatch(data, -1) {
				if v := string(m[1]); strings.ContainsAny(v[:1], "+-^") {
					if w.hints.serverKexMod == "" { // sshd keeps the first value it reads
						w.hints.serverKexMod = v
					}
				} else {
					w.hints.serverKex = true
				}
			}
		}
		kind := code.FileKind(class)
		if class == classWebConf {
			kind = code.FileKind("config:" + strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".conf"), ".cfg"))
		}
		f := code.File{Rel: rel, Abs: path, Data: data, Kind: kind}
		for _, fd := range code.DetectConfig(f) {
			w.add(fd, path)
		}
		w.codeKeys(f)
	}
}

func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, sniffSize)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// add rewrites a code finding into a local one. Keys found in an SSH
// directory are SSH keys (local.ssh.<kind>), like the .pub files beside them.
func (w *walker) add(fd finding.Finding, path string) {
	fd.Surface = "local"
	fd.Path = filepath.ToSlash(path)
	fd.Control = "you"
	if kind, ok := strings.CutPrefix(fd.Detector, "code.key."); ok && inSSHDir(path) {
		fd.Detector = "local.ssh." + kind
	} else {
		fd.Detector = "local." + strings.TrimPrefix(fd.Detector, "code.")
	}
	w.findings = append(w.findings, fd)
}

// inSSHDir reports whether path lies under an SSH directory: ~/.ssh, /etc/ssh
// or %ProgramData%\ssh.
func inSSHDir(path string) bool {
	for _, c := range strings.Split(strings.ToLower(filepath.ToSlash(filepath.Dir(path))), "/") {
		if c == ".ssh" || c == "ssh" {
			return true
		}
	}
	return false
}

func (w *walker) codeKeys(f code.File) {
	fds, skips := code.DetectKeys(f)
	bundle := isCABundle(fds)
	for _, fd := range fds {
		w.add(fd, f.Abs)
		if bundle {
			last := &w.findings[len(w.findings)-1]
			last.Control, last.Detector = "vendor", "local.truststore"
		}
	}
	w.skips = append(w.skips, skips...)
}

func (w *walker) sshKeys(rel, class string, data []byte) {
	infos := keyparse.ParseAuthorizedKeys(data)
	if len(infos) == 0 {
		for _, l := range bytes.Split(data, []byte("\n")) {
			if t := bytes.TrimSpace(l); len(t) > 0 && t[0] != '#' {
				w.skip(rel, "malformed", "no ssh public keys parsed")
				break
			}
		}
		return
	}
	for _, ki := range infos {
		fd := finding.Finding{
			Surface: "local", Path: rel, Line: ki.Line, Algorithm: ki.Algorithm, KeySize: ki.KeySize, Curve: ki.Curve,
			Use: "key-material", Control: "you", Detector: "local.ssh." + class,
			Evidence: "ssh public key", Attrs: map[string]string{},
		}
		if ki.Fingerprint != "" {
			fd.Attrs["fingerprint"] = ki.Fingerprint
		}
		w.findings = append(w.findings, fd)
	}
}

// bundleMin is how many CA certificates, with no other key material, make a
// file a trust-store bundle rather than someone's own certificates.
const bundleMin = 10

func isCABundle(fds []finding.Finding) bool {
	if len(fds) < bundleMin {
		return false
	}
	for _, fd := range fds {
		if fd.Use != "certificate" || fd.Attrs["isCA"] != "true" {
			return false
		}
	}
	return true
}
