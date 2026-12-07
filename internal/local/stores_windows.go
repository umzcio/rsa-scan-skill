//go:build windows

package local

import (
	"bytes"
	"encoding/pem"
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"rsascan/internal/finding"
)

// winStore is one system certificate store to read.
type winStore struct {
	name     string // shown as store:<name>
	location uint32 // CERT_SYSTEM_STORE_*
	store    string // system store name
	control  finding.Control
	detector string
}

var winStores = []winStore{
	{`CurrentUser\My`, windows.CERT_SYSTEM_STORE_CURRENT_USER, "My", "you", "local.store.certificate"},
	{`LocalMachine\My`, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, "My", "you", "local.store.certificate"},
	{`CurrentUser\Root`, windows.CERT_SYSTEM_STORE_CURRENT_USER, "Root", "vendor", "local.truststore"},
}

// scanStores reads the personal stores (control you) and the trusted roots
// (vendor), read-only.
func scanStores(Options) ([]finding.Finding, finding.Coverage) {
	s := &stores{}
	for _, ws := range winStores {
		data, err := readWinStore(ws)
		if err != nil {
			reason, empty := winStoreFailure(err)
			if !empty {
				s.fail(ws.name, reason, err.Error())
				continue
			}
		}
		s.certs(ws.name, data, ws.control, ws.detector)
	}
	return s.findings, s.cov
}

// readWinStore returns the store's certificates as a PEM stream. Each
// certificate's bytes are copied out of the CAPI context before the next
// enumeration call frees it.
func readWinStore(ws winStore) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(ws.store)
	if err != nil {
		return nil, err
	}
	flags := ws.location | windows.CERT_STORE_READONLY_FLAG | windows.CERT_STORE_OPEN_EXISTING_FLAG
	h, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, uintptr(unsafe.Pointer(name)))
	// CertOpenStore is a Go wrapper taking a uintptr, so the uintptr
	// conversion does not keep name alive through the call by itself.
	runtime.KeepAlive(name)
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(h, 0)
	var buf bytes.Buffer
	var ctx *windows.CertContext
	for {
		ctx, err = windows.CertEnumCertificatesInStore(h, ctx)
		if ctx == nil {
			if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) {
				return buf.Bytes(), nil
			}
			return nil, err
		}
		der := bytes.Clone(unsafe.Slice(ctx.EncodedCert, ctx.Length))
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			windows.CertFreeCertificateContext(ctx)
			return nil, err
		}
	}
}
