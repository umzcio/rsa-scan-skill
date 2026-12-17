// Package cbom reads and writes the CycloneDX 1.6 cryptographic bill of
// materials that rsa-scan keeps as its durable inventory. Marshal and
// Unmarshal round-trip a finding.Scan losslessly.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"rsascan/internal/finding"
)

const (
	propPrefix = "rsa-scan:"
	attrPrefix = propPrefix + "attr:"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type bom struct {
	BomFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      tools      `json:"tools"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type             string       `json:"type"`
	BomRef           string       `json:"bom-ref,omitempty"`
	Name             string       `json:"name"`
	Version          string       `json:"version,omitempty"`
	CryptoProperties *cryptoProps `json:"cryptoProperties,omitempty"`
	Evidence         *evidence    `json:"evidence,omitempty"`
	Properties       []property   `json:"properties,omitempty"`
}

type cryptoProps struct {
	AssetType             string          `json:"assetType"`
	AlgorithmProperties   *algorithmProps `json:"algorithmProperties,omitempty"`
	CertificateProperties *certProps      `json:"certificateProperties,omitempty"`
	ProtocolProperties    *protocolProps  `json:"protocolProperties,omitempty"`
}

// protocolProps describes a protocol asset (CycloneDX 1.6 protocolProperties).
type protocolProps struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type algorithmProps struct {
	Primitive              string `json:"primitive,omitempty"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Curve                  string `json:"curve,omitempty"`
}

type certProps struct {
	SubjectName   string `json:"subjectName,omitempty"`
	IssuerName    string `json:"issuerName,omitempty"`
	NotValidAfter string `json:"notValidAfter,omitempty"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

func uuidV4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func primitive(f finding.Finding) string {
	switch f.Algorithm {
	case "RSA":
		if f.Use == "signature" {
			return "signature"
		}
		return "pke"
	case "ECDH", "X25519", "DH":
		return "key-agree"
	case "ML-KEM", "X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "SNTRUP761X25519":
		return "kem"
	case "ECDSA", "EdDSA", "DSA", "ML-DSA", "SLH-DSA", "LMS", "XMSS":
		return "signature"
	case "MD5", "SHA-1":
		return "hash"
	case "3DES", "AES":
		return "block-cipher"
	case "RC4":
		return "stream-cipher"
	}
	return ""
}

func assetType(u finding.Use) string {
	switch u {
	case "certificate":
		return "certificate"
	case "protocol":
		return "protocol"
	case "key-material", "dependency":
		return "related-crypto-material"
	}
	return "algorithm"
}

func componentName(f finding.Finding) string {
	if f.Algorithm == "" {
		if lib := f.Attrs["library"]; lib != "" {
			return string(f.Use) + ":" + lib
		}
		return string(f.Use)
	}
	name := f.Algorithm
	switch {
	case f.KeySize != 0:
		name += "-" + strconv.Itoa(f.KeySize)
	case f.Curve != "":
		name += "-" + f.Curve
	}
	return name
}

func toComponent(f finding.Finding) component {
	cp := &cryptoProps{AssetType: assetType(f.Use)}
	if f.Use == "protocol" {
		// Protocol versions ("TLS1.0") are protocols, not algorithms.
		pp := &protocolProps{Type: "unknown"}
		if v, ok := strings.CutPrefix(f.Algorithm, "TLS"); ok {
			pp.Type, pp.Version = "tls", v
		}
		cp.ProtocolProperties = pp
	} else if f.Algorithm != "" {
		ap := &algorithmProps{Primitive: primitive(f), Curve: f.Curve}
		if f.KeySize != 0 {
			ap.ParameterSetIdentifier = strconv.Itoa(f.KeySize)
		}
		cp.AlgorithmProperties = ap
	}
	if f.Use == "certificate" {
		cp.CertificateProperties = &certProps{SubjectName: f.Attrs["subject"], IssuerName: f.Attrs["issuer"], NotValidAfter: f.Attrs["notAfter"]}
	}
	props := []property{
		{propPrefix + "surface", string(f.Surface)},
		{propPrefix + "use", string(f.Use)},
		{propPrefix + "control", string(f.Control)},
		{propPrefix + "detector", f.Detector},
		{propPrefix + "evidence", f.Evidence},
		{propPrefix + "algorithm", f.Algorithm},
		{propPrefix + "key-size", strconv.Itoa(f.KeySize)},
		{propPrefix + "curve", f.Curve},
	}
	keys := make([]string, 0, len(f.Attrs))
	for k := range f.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		props = append(props, property{attrPrefix + k, f.Attrs[k]})
	}
	return component{
		Type: "cryptographic-asset", BomRef: f.ID, Name: componentName(f),
		CryptoProperties: cp,
		Evidence:         &evidence{Occurrences: []occurrence{{Location: f.Path, Line: f.Line}}},
		Properties:       props,
	}
}

func jsonProp(name string, v any) (property, error) {
	b, err := json.Marshal(v)
	return property{name, string(b)}, err
}

// Marshal renders s as an indented CycloneDX 1.6 JSON document. Every
// attacker-controlled string field is sanitized first (see
// finding.SanitizeScan), so what is written decodes to one-line, capped
// values whatever a scanned tree held.
func Marshal(s finding.Scan) ([]byte, error) {
	finding.SanitizeScan(&s)
	serial, err := uuidV4()
	if err != nil {
		return nil, err
	}
	scope, err := jsonProp(propPrefix+"scope", s.Scope)
	if err != nil {
		return nil, err
	}
	cov, err := jsonProp(propPrefix+"coverage", s.Coverage)
	if err != nil {
		return nil, err
	}
	b := bom{
		BomFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + serial, Version: 1,
		Metadata: metadata{
			Timestamp: s.StartedAt.UTC().Format(time.RFC3339Nano),
			Tools:     tools{Components: []component{{Type: "application", Name: "rsa-scan", Version: s.ScannerVersion}}},
			Component: &component{Type: "device", Name: s.Host},
			Properties: []property{
				{propPrefix + "os", s.OS}, {propPrefix + "arch", s.Arch},
				{propPrefix + "profile", s.Profile}, {propPrefix + "rules-version", s.RulesVersion},
				scope, cov,
				{propPrefix + "finished", s.FinishedAt.UTC().Format(time.RFC3339Nano)},
			},
		},
		Components: make([]component, 0, len(s.Findings)),
	}
	for _, f := range s.Findings {
		b.Components = append(b.Components, toComponent(f))
	}
	return json.MarshalIndent(b, "", "  ")
}

// Unmarshal is the inverse of Marshal. The document may come from an older
// scanner version or from an untrusted file handed to `report --baseline`;
// every attacker-controlled string field is sanitized on the way out (see
// finding.SanitizeScan), so a decoded scan holds only one-line, capped
// values.
func Unmarshal(data []byte) (finding.Scan, error) {
	var b bom
	if err := json.Unmarshal(data, &b); err != nil {
		return finding.Scan{}, err
	}
	if b.BomFormat != "CycloneDX" {
		return finding.Scan{}, fmt.Errorf("cbom: not a CycloneDX document (bomFormat %q)", b.BomFormat)
	}
	var s finding.Scan
	if len(b.Metadata.Tools.Components) > 0 {
		s.ScannerVersion = b.Metadata.Tools.Components[0].Version
	}
	if b.Metadata.Component != nil {
		s.Host = b.Metadata.Component.Name
	}
	var err error
	if b.Metadata.Timestamp != "" {
		if s.StartedAt, err = time.Parse(time.RFC3339Nano, b.Metadata.Timestamp); err != nil {
			return s, fmt.Errorf("cbom: timestamp: %w", err)
		}
	}
	for _, p := range b.Metadata.Properties {
		switch p.Name {
		case propPrefix + "os":
			s.OS = p.Value
		case propPrefix + "arch":
			s.Arch = p.Value
		case propPrefix + "profile":
			s.Profile = p.Value
		case propPrefix + "rules-version":
			s.RulesVersion = p.Value
		case propPrefix + "scope":
			err = json.Unmarshal([]byte(p.Value), &s.Scope)
		case propPrefix + "coverage":
			err = json.Unmarshal([]byte(p.Value), &s.Coverage)
		case propPrefix + "finished":
			s.FinishedAt, err = time.Parse(time.RFC3339Nano, p.Value)
		}
		if err != nil {
			return s, fmt.Errorf("cbom: %s: %w", p.Name, err)
		}
	}
	for _, c := range b.Components {
		f := finding.Finding{ID: c.BomRef}
		if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
			f.Path, f.Line = c.Evidence.Occurrences[0].Location, c.Evidence.Occurrences[0].Line
		}
		for _, p := range c.Properties {
			switch {
			case strings.HasPrefix(p.Name, attrPrefix):
				if f.Attrs == nil {
					f.Attrs = map[string]string{}
				}
				f.Attrs[strings.TrimPrefix(p.Name, attrPrefix)] = p.Value
			case p.Name == propPrefix+"surface":
				f.Surface = finding.Surface(p.Value)
			case p.Name == propPrefix+"use":
				f.Use = finding.Use(p.Value)
			case p.Name == propPrefix+"control":
				f.Control = finding.Control(p.Value)
			case p.Name == propPrefix+"detector":
				f.Detector = p.Value
			case p.Name == propPrefix+"evidence":
				f.Evidence = p.Value
			case p.Name == propPrefix+"algorithm":
				f.Algorithm = p.Value
			case p.Name == propPrefix+"curve":
				f.Curve = p.Value
			case p.Name == propPrefix+"key-size":
				if f.KeySize, err = strconv.Atoi(p.Value); err != nil {
					return s, fmt.Errorf("cbom: %s: %w", p.Name, err)
				}
			}
		}
		s.Findings = append(s.Findings, f)
	}
	finding.SanitizeScan(&s)
	return s, nil
}
