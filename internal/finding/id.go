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
// (without CR), joined with NUL. Line numbers are left out so that inserting
// lines above a finding keeps its ID, and so is the key fingerprint, so that
// renewing a certificate or rotating a key keeps it too. Detectors keep
// version numbers out of evidence so that version bumps keep IDs as well.
func baseID(f Finding) string {
	path := strings.ReplaceAll(f.Path, `\`, "/")
	ev := strings.TrimSpace(strings.ReplaceAll(f.Evidence, "\r", ""))
	return hash16(string(f.Surface), path, f.Detector, f.Algorithm,
		f.Curve, strconv.Itoa(f.KeySize), ev)
}

func hash16(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])[:16]
}

// AssignIDs sets ID on each finding in place. IDs ignore line numbers and
// slice order. Findings that share a base ID (say, several same-type keys in
// one authorized_keys file) are told apart by key fingerprint: each gets the
// hash of base ID and fingerprint, so adding a key never renumbers the
// others. What still collides (the same key listed twice, or no fingerprint)
// gets -2, -3, ... ordered by line, then evidence.
func AssignIDs(fs []Finding) {
	groups := map[string][]int{}
	for i := range fs {
		b := baseID(fs[i])
		groups[b] = append(groups[b], i)
	}
	for b, idx := range groups {
		sub := map[string][]int{}
		for _, i := range idx {
			id := b
			if fp := fs[i].Attrs["fingerprint"]; fp != "" && len(idx) > 1 {
				id = hash16(b, fp)
			}
			sub[id] = append(sub[id], i)
		}
		for id, members := range sub {
			slices.SortStableFunc(members, func(x, y int) int {
				fx, fy := &fs[x], &fs[y]
				return cmp.Or(
					cmp.Compare(fx.Line, fy.Line),
					cmp.Compare(fx.Evidence, fy.Evidence),
				)
			})
			for n, i := range members {
				if n == 0 {
					fs[i].ID = id
				} else {
					fs[i].ID = id + "-" + strconv.Itoa(n+1)
				}
			}
		}
	}
}
