package code

import (
	"bytes"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"rsascan/internal/finding"
	"rsascan/internal/keyparse"
)

var (
	pemBeginRe = regexp.MustCompile(`(-----BEGIN [A-Z0-9 ]+-----)`)
)

// marker is one PEM armor line: its label and the line it starts on.
type marker struct {
	label string
	line  int
}

// maxPEMBlock bounds an embedded block; larger spans are not PEM.
const maxPEMBlock = 64 << 10

// embeddedBlocks returns the well-formed PEM blocks in data: each BEGIN with
// the matching END label, no other BEGIN between them, within maxPEMBlock. A
// decoy BEGIN string never swallows a later real block.
func embeddedBlocks(data []byte) (blocks [][]byte, marks []marker) {
	for _, loc := range pemBeginRe.FindAllSubmatchIndex(data, -1) {
		start, label := loc[0], string(data[loc[2]:loc[3]])
		end := []byte("-----END " + strings.TrimSuffix(strings.TrimPrefix(label, "-----BEGIN "), "-----") + "-----")
		rest := data[loc[1]:min(len(data), loc[1]+maxPEMBlock)]
		i := bytes.Index(rest, end)
		if i < 0 || bytes.Contains(rest[:i], []byte("-----BEGIN ")) {
			continue
		}
		blocks = append(blocks, data[start:loc[1]+i+len(end)])
		marks = append(marks, marker{label, 1 + bytes.Count(data[:start], []byte{'\n'})})
	}
	return blocks, marks
}

// pemMarkers lists the armor lines of data, with line numbers taken from where
// each one sits in the original file.
func pemMarkers(data []byte) []marker {
	var marks []marker
	for _, loc := range pemBeginRe.FindAllSubmatchIndex(data, -1) {
		marks = append(marks, marker{string(data[loc[2]:loc[3]]), 1 + bytes.Count(data[:loc[0]], []byte{'\n'})})
	}
	return marks
}

// hasPEM reports whether the file contains a PEM armor line.
func hasPEM(f File) bool { return bytes.Contains(f.Data, []byte("-----BEGIN ")) }

// DetectKeys reports certificates and keys embedded in a file. It runs on
// key-material files and on any other file that contains a PEM block. The
// evidence is the PEM label only: key bytes never reach a finding. Problems
// with key-material files come back as coverage skips; other files that
// merely mention "-----BEGIN " are ignored when they hold nothing parseable.
// IDs are not assigned.
func DetectKeys(f File) ([]finding.Finding, []finding.Skip) {
	keyFile := f.Kind == "keymaterial"
	if !keyFile && !hasPEM(f) {
		return nil, nil
	}
	if ext := strings.ToLower(filepath.Ext(f.Rel)); keyFile && (ext == ".p12" || ext == ".pfx") {
		return nil, []finding.Skip{{Path: f.Rel, Reason: "encrypted", Detail: "PKCS#12 not parsed"}}
	}
	marks := pemMarkers(f.Data)
	data := f.Data
	if !keyFile {
		// Embedded blocks, possibly mid-line in a string literal: parse just
		// the blocks, not the surrounding code.
		var blocks [][]byte
		blocks, marks = embeddedBlocks(f.Data)
		data = bytes.Join(blocks, []byte("\n"))
	}
	// Parameter blocks (EC PARAMETERS) carry no key; they do not pair with infos.
	var keyMarks []marker
	for _, m := range marks {
		if !strings.Contains(m.label, "PARAMETERS") {
			keyMarks = append(keyMarks, m)
		}
	}
	marks = keyMarks
	infos, err := keyparse.ParseBytes(data)
	if err != nil {
		if !keyFile {
			return nil, nil
		}
		reason, detail := finding.SkipReason("malformed"), err.Error()
		if errors.Is(err, keyparse.ErrTooLarge) {
			reason = "too-large"
		}
		return nil, []finding.Skip{{Path: f.Rel, Reason: reason, Detail: detail}}
	}
	var out []finding.Finding
	var skips []finding.Skip
	for i, ki := range infos {
		fd := finding.Finding{
			Surface: "code", Path: f.Rel, Algorithm: ki.Algorithm, KeySize: ki.KeySize, Curve: ki.Curve,
			Use: "key-material", Control: "you", Detector: "code.key." + string(ki.Kind),
			Evidence: unarmoredLabel(ki.Kind),
			Attrs:    map[string]string{},
		}
		if len(marks) == len(infos) { // one armor line per parsed object
			fd.Evidence, fd.Line = marks[i].label, marks[i].line
		} else if ki.Line > 0 && keyFile { // an SSH public-key line
			fd.Line = ki.Line
		}
		if ki.Fingerprint != "" {
			fd.Attrs["fingerprint"] = ki.Fingerprint
		}
		if ki.Encrypted {
			fd.Attrs["encrypted"] = "true"
			if ki.Algorithm == "" {
				skips = append(skips, finding.Skip{Path: f.Rel, Reason: "encrypted", Detail: "encrypted private key; algorithm unknown"})
			}
		}
		if ki.Kind == keyparse.KindCertificate {
			fd.Use = "certificate"
			fd.Attrs["subject"] = finding.Redact(ki.Subject)
			fd.Attrs["issuer"] = finding.Redact(ki.Issuer)
			fd.Attrs["notAfter"] = ki.NotAfter.UTC().Format(time.RFC3339)
			fd.Attrs["isCA"] = map[bool]string{true: "true", false: "false"}[ki.IsCA]
			fd.Attrs["sigAlgorithm"] = ki.SigAlgorithm
		}
		out = append(out, fd)
	}
	return out, skips
}

// unarmoredLabel describes an object that had no PEM armor (DER, ssh line).
func unarmoredLabel(k keyparse.Kind) string {
	switch k {
	case keyparse.KindCertificate:
		return "certificate (DER)"
	case keyparse.KindSSHPublicKey:
		return "ssh public key"
	case keyparse.KindPrivateKey:
		return "private key"
	}
	return "public key"
}
