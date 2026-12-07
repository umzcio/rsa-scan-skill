package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

func baseID(f Finding) string {
	path := strings.ReplaceAll(f.Path, `\`, "/")
	ev := strings.TrimSpace(strings.ReplaceAll(f.Evidence, "\r", ""))
	key := strings.Join([]string{string(f.Surface), path, f.Detector, f.Algorithm,
		f.Curve, strconv.Itoa(f.KeySize), ev}, "|")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:16]
}

// AssignIDs sets ID on each finding in place. IDs ignore line numbers and
// slice order; findings that would collide get -2, -3, ... in Line order.
func AssignIDs(fs []Finding) {
	groups := map[string][]int{}
	for i := range fs {
		b := baseID(fs[i])
		groups[b] = append(groups[b], i)
	}
	for b, idx := range groups {
		sort.SliceStable(idx, func(x, y int) bool { return fs[idx[x]].Line < fs[idx[y]].Line })
		for n, i := range idx {
			if n == 0 {
				fs[i].ID = b
			} else {
				fs[i].ID = b + "-" + strconv.Itoa(n+1)
			}
		}
	}
}
