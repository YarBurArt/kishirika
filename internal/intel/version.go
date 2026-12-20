package intel

import (
	"strconv"
	"strings"
)

// parseVersion turns "6.8.0" into [6 8 0]. Non-numeric suffixes are cut, so
// "6.8rc1" parses like "6.8". It returns nil for an empty or non-numeric head.
func parseVersion(s string) []int {
	if s == "" || s == "*" {
		return nil
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		end := 0
		for end < len(part) && part[end] >= '0' && part[end] <= '9' {
			end++
		}
		if end == 0 {
			return nil
		}
		n, err := strconv.Atoi(part[:end])
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// CompareVersion compares dotted versions numerically, padding with zeros.
// It returns -1, 0 or 1.
func CompareVersion(a, b string) int {
	return compareParsed(parseVersion(a), parseVersion(b))
}

func compareParsed(a, b []int) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var av, bv int
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	return 0
}

// inRange reports whether version satisfies an NVD CPE version range.
func inRange(version, startIncl, startExcl, endIncl, endExcl string) bool {
	if startIncl != "" && CompareVersion(version, startIncl) < 0 {
		return false
	}
	if startExcl != "" && CompareVersion(version, startExcl) <= 0 {
		return false
	}
	if endIncl != "" && CompareVersion(version, endIncl) > 0 {
		return false
	}
	if endExcl != "" && CompareVersion(version, endExcl) >= 0 {
		return false
	}
	return true
}
