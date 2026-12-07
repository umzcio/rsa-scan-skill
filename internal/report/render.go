package report

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

// templateHTML is the self-contained report page. It holds dataMarker once,
// inside <script id="data" type="application/json">, and appHashMarker once,
// in its Content-Security-Policy.
//
//go:embed template.html
var templateHTML string

const (
	dataMarker    = "/*RSA_SCAN_DATA*/"
	appHashMarker = "RSA_SCAN_APP_HASH"
	appOpen       = "<script>"
	scriptClose   = "</script>"
)

var pageParts = sync.OnceValues(func() ([2]string, error) { return splitPage(templateHTML) })

// splitPage returns tmpl split around the data, with the CSP allowing only
// the page's own script (by hash), so injected markup could not run script
// even if a data string ever escaped the JSON. Line endings are normalized to
// LF first: browsers hash the script after the HTML parser turns CRLF and CR
// into LF, so a CRLF checkout would otherwise block the script.
func splitPage(tmpl string) ([2]string, error) {
	var parts [2]string
	tmpl = strings.ReplaceAll(tmpl, "\r\n", "\n")
	tmpl = strings.ReplaceAll(tmpl, "\r", "\n")
	if strings.Count(tmpl, dataMarker) != 1 || strings.Count(tmpl, appHashMarker) != 1 ||
		strings.Count(tmpl, appOpen) != 1 {
		return parts, fmt.Errorf("report: template must hold %s, %s and one bare %s exactly once", dataMarker, appHashMarker, appOpen)
	}
	_, app, _ := strings.Cut(tmpl, appOpen)
	app, _, ok := strings.Cut(app, scriptClose)
	if !ok {
		return parts, fmt.Errorf("report: template script is not closed")
	}
	sum := sha256.Sum256([]byte(app))
	page := strings.Replace(tmpl, appHashMarker, base64.StdEncoding.EncodeToString(sum[:]), 1)
	parts[0], parts[1], _ = strings.Cut(page, dataMarker)
	return parts, nil
}

// Render writes the report page for m. The model is embedded as JSON; the
// page's script renders every string with textContent.
func Render(w io.Writer, m Model) error {
	parts, err := pageParts()
	if err != nil {
		return err
	}
	// Rows already carry every finding (R27); keep the scan metadata and coverage.
	m.Scan.Findings = nil
	// json.Marshal escapes <, > and & (and U+2028/U+2029), so no data string can
	// close the script element. Do not switch to an Encoder with
	// SetEscapeHTML(false).
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	for _, part := range [][]byte{[]byte(parts[0]), data, []byte(parts[1])} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}
