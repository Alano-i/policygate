package devices

import (
	"strings"
	"unicode"
)

// Boundary strength between two adjacent characters of a device name.
const (
	boundaryNone = iota
	boundarySoft // camelCase, letter/digit or CJK transition inside one word
	boundaryHard // a separator such as "-", "_", "." or a space
)

func isNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// softBoundaryBefore reports whether a sub-word starts at rs[i] (i > 0).
func softBoundaryBefore(rs []rune, i int) bool {
	prev, cur := rs[i-1], rs[i]
	switch {
	case unicode.Is(unicode.Han, prev) || unicode.Is(unicode.Han, cur):
		return true
	case unicode.IsDigit(prev) != unicode.IsDigit(cur):
		return true
	case unicode.IsLower(prev) && unicode.IsUpper(cur):
		return true
	}
	// "HPLaserJet" splits before the last capital of the leading run.
	return unicode.IsUpper(prev) && unicode.IsUpper(cur) && i+1 < len(rs) && unicode.IsLower(rs[i+1])
}

// splitQueryWords splits a catalog query on whitespace and slug separators.
func splitQueryWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("-_./", r)
	})
}

// splitQueryParts additionally splits camelCase and compact model names:
// "iPhone15Pro" gives iphone, 15, pro. Short prefixes stay attached ("iPhone",
// "qBittorrent", "DS920", "U7"), since one or two letters match far too much.
func splitQueryParts(s string) []string {
	var out []string
	for _, word := range strings.FieldsFunc(s, func(r rune) bool { return !isNameRune(r) }) {
		rs := []rune(word)
		start := 0
		for i := 1; i < len(rs); i++ {
			if !softBoundaryBefore(rs, i) {
				continue
			}
			if unicode.IsDigit(rs[i]) && i-start < 3 && !unicode.Is(unicode.Han, rs[i-1]) {
				continue
			}
			if i-start == 1 && unicode.IsLower(rs[start]) {
				continue
			}
			out = append(out, strings.ToLower(string(rs[start:i])))
			start = i
		}
		out = append(out, strings.ToLower(string(rs[start:])))
	}
	return out
}
