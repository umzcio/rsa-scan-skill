package finding

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// The ID scheme is frozen: changing anything below changes every finding's
// ID, which breaks review.json files and baseline comparisons.
//
// The base ID is the first 16 hex digits of SHA-256 over surface, path (with
// "/" separators), detector, algorithm, curve, key size and trimmed evidence
// (without CR), joined with NUL, plus the key fingerprint when there is one.
// Line numbers are left out so that inserting lines above a finding keeps its
// ID; the fingerprint tells apart same-type keys whose evidence matches, so
// adding a key never renumbers the others. Detectors keep version numbers out
// of evidence so that version bumps keep IDs too.
func baseID(f Finding) string {
	path := strings.ReplaceAll(f.Path, `\`, "/")
	ev := strings.TrimSpace(strings.ReplaceAll(f.Evidence, "\r", ""))
	parts := []string{string(f.Surface), path, f.Detector, f.Algorithm,
		f.Curve, strconv.Itoa(f.KeySize), ev}
	if fp := f.Attrs["fingerprint"]; fp != "" {
		parts = append(parts, fp)
	}
	key := strings.Join(parts, "\x00")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:16]
}

// AssignIDs sets ID on each finding in place. IDs ignore line numbers and
// slice order; findings that would still collide (the same key listed twice,
// or no fingerprint) get -2, -3, ... ordered by line,
// then fingerprint, then evidence.
func AssignIDs(fs []Finding) {
	groups := map[string][]int{}
	for i := range fs {
		b := baseID(fs[i])
		groups[b] = append(groups[b], i)
	}
	for b, idx := range groups {
		slices.SortStableFunc(idx, func(x, y int) int {
			fx, fy := &fs[x], &fs[y]
			return cmp.Or(
				cmp.Compare(fx.Line, fy.Line),
				cmp.Compare(fx.Attrs["fingerprint"], fy.Attrs["fingerprint"]),
				cmp.Compare(fx.Evidence, fy.Evidence),
			)
		})
		for n, i := range idx {
			if n == 0 {
				fs[i].ID = b
			} else {
				fs[i].ID = b + "-" + strconv.Itoa(n+1)
			}
		}
	}
}
