package store

import (
	"bytes"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// YAMLValuesEqual reports whether two YAML-decoded Go values are semantically
// equivalent, handling map[string]any, map[any]any, slices, NaN floats, and times.
func YAMLValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	switch va := a.(type) {
	case float64:
		vb, ok := b.(float64)
		if !ok {
			return false
		}
		if math.IsNaN(va) && math.IsNaN(vb) {
			return true
		}
		return va == vb
	case time.Time:
		vb, ok := b.(time.Time)
		return ok && va.Equal(vb)
	case []any:
		vb, ok := b.([]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if !YAMLValuesEqual(va[i], vb[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		switch vb := b.(type) {
		case map[string]any:
			if len(va) != len(vb) {
				return false
			}
			for k, v := range va {
				ov, exists := vb[k]
				if !exists || !YAMLValuesEqual(v, ov) {
					return false
				}
			}
			return true
		case map[any]any:
			if len(va) != len(vb) {
				return false
			}
			for k, v := range va {
				ov, exists := vb[k]
				if !exists || !YAMLValuesEqual(v, ov) {
					return false
				}
			}
			return true
		default:
			return false
		}
	case map[any]any:
		switch vb := b.(type) {
		case map[any]any:
			if len(va) != len(vb) {
				return false
			}
			for k, v := range va {
				ov, exists := vb[k]
				if !exists || !YAMLValuesEqual(v, ov) {
					return false
				}
			}
			return true
		case map[string]any:
			return YAMLValuesEqual(vb, va)
		default:
			return false
		}
	default:
		return reflect.DeepEqual(a, b)
	}
}

// isReadableSupplementaryRune reports whether r is a valid printable 4-byte
// Unicode scalar (> U+FFFF) that yaml.v3 unconditionally escapes as \UXXXXXXXX.
func isReadableSupplementaryRune(r rune) bool {
	return r > 0xFFFF && r <= utf8.MaxRune && utf8.ValidRune(r) && unicode.IsPrint(r)
}

// canSingleQuoteScalar reports whether s can be safely represented as a
// single-line single-quoted YAML scalar without losing readability or fidelity.
func canSingleQuoteScalar(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == '\u0085' || r == '\u2028' || r == '\u2029' || unicode.IsControl(r) {
			return false
		}
		if unicode.IsPrint(r) || r == '\u200d' || r == '\ufe0e' || r == '\ufe0f' {
			continue
		}
		return false
	}
	return true
}

func parseSupplementaryEscape(b []byte) (rune, bool) {
	if len(b) < 10 || b[0] != '\\' || b[1] != 'U' {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[2:10]), 16, 32)
	if err != nil {
		return 0, false
	}
	r := rune(v)
	if !isReadableSupplementaryRune(r) {
		return 0, false
	}
	return r, true
}

// transformDoubleQuotedScalar restores readable 4-byte \UXXXXXXXX escapes inside
// a single YAML double-quoted scalar token. Non-Emoji scalars and escaped literal
// backslashes (such as "\\U0001F680") are returned verbatim.
func transformDoubleQuotedScalar(tok []byte) []byte {
	if len(tok) < 2 || tok[0] != '"' || tok[len(tok)-1] != '"' {
		return tok
	}
	inner := tok[1 : len(tok)-1]
	hasReadableU := false
	for i := 0; i < len(inner); {
		if inner[i] != '\\' {
			i++
			continue
		}
		if _, ok := parseSupplementaryEscape(inner[i:]); ok {
			hasReadableU = true
			i += 10
			continue
		}
		if i+1 < len(inner) {
			i += 2
		} else {
			i++
		}
	}
	if !hasReadableU {
		return tok
	}

	var decoded string
	if err := yaml.Unmarshal(tok, &decoded); err != nil {
		return tok
	}
	if canSingleQuoteScalar(decoded) {
		return []byte("'" + strings.ReplaceAll(decoded, "'", "''") + "'")
	}

	var out bytes.Buffer
	out.Grow(len(tok))
	out.WriteByte('"')
	for i := 0; i < len(inner); {
		if inner[i] != '\\' {
			out.WriteByte(inner[i])
			i++
			continue
		}
		if r, ok := parseSupplementaryEscape(inner[i:]); ok {
			out.WriteRune(r)
			i += 10
			continue
		}
		if i+1 < len(inner) {
			out.Write(inner[i : i+2])
			i += 2
		} else {
			out.WriteByte(inner[i])
			i++
		}
	}
	out.WriteByte('"')
	return out.Bytes()
}

// unescapeYAMLSupplementaryRunes performs a YAML-lexically aware pass over
// block-style YAML emitted by yaml.v3, restoring readable >U+FFFF escapes only
// inside double-quoted scalars. Comments, single-quoted scalars, plain scalars,
// and block scalars (| / >) are copied byte-for-byte.
func unescapeYAMLSupplementaryRunes(src []byte) []byte {
	if !bytes.Contains(src, []byte(`\U`)) {
		return src
	}
	var out bytes.Buffer
	out.Grow(len(src))

	n := len(src)
	i := 0
	for i < n {
		lineStart := i
		// Copy leading indentation.
		for i < n && src[i] == ' ' {
			i++
		}
		out.Write(src[lineStart:i])
		if i >= n {
			break
		}
		if src[i] == '\n' || src[i] == '\r' || src[i] == '#' {
			end := scanLineEnd(src, i)
			out.Write(src[i:end])
			i = end
			continue
		}

		// Track structural indent across leading block sequence / explicit key markers.
		parentIndent := i - lineStart
		hasSeqPrefix := false
		for i < n {
			if (src[i] == '-' || src[i] == '?' || src[i] == ':') &&
				(i+1 >= n || src[i+1] == ' ' || src[i+1] == '\t' || src[i+1] == '\r' || src[i+1] == '\n') {
				if src[i] == '-' {
					parentIndent = i - lineStart
					hasSeqPrefix = true
				}
				j := i + 1
				for j < n && (src[j] == ' ' || src[j] == '\t') {
					j++
				}
				out.Write(src[i:j])
				i = j
				if i >= n || src[i] == '\n' || src[i] == '\r' || src[i] == '#' {
					break
				}
				continue
			}
			break
		}
		if i >= n {
			break
		}
		if src[i] == '\n' || src[i] == '\r' || src[i] == '#' {
			end := scanLineEnd(src, i)
			out.Write(src[i:end])
			i = end
			continue
		}

		// Process node(s) on this line (mapping key and optional value on the same line).
		// Track column of the first node on this line so mapping keys use their own column
		// as parentIndent while sequence-item block/plain scalars use the '-' column.
		firstNodeCol := i - lineStart
		inValue := false
		for i < n {
			// Skip node properties (&anchor / !tag) at node-start position.
			for i < n && (src[i] == '&' || src[i] == '!') {
				propStart := i
				for i < n && src[i] != ' ' && src[i] != '\t' && src[i] != '\r' && src[i] != '\n' {
					i++
				}
				for i < n && (src[i] == ' ' || src[i] == '\t') {
					i++
				}
				out.Write(src[propStart:i])
			}
			if i >= n || src[i] == '\n' || src[i] == '\r' || src[i] == '#' {
				end := scanLineEnd(src, i)
				out.Write(src[i:end])
				i = end
				break
			}

			switch src[i] {
			case '"':
				end := scanDoubleQuotedToken(src, i)
				out.Write(transformDoubleQuotedScalar(src[i:end]))
				i = end
				if !inValue {
					if next, ok := consumeMappingColon(src, i, &out); ok {
						parentIndent = firstNodeCol
						inValue = true
						i = next
						continue
					}
				}
				lineEnd := scanLineEnd(src, i)
				out.Write(src[i:lineEnd])
				i = lineEnd
			case '\'':
				end := scanSingleQuotedToken(src, i)
				out.Write(src[i:end])
				i = end
				if !inValue {
					if next, ok := consumeMappingColon(src, i, &out); ok {
						parentIndent = firstNodeCol
						inValue = true
						i = next
						continue
					}
				}
				lineEnd := scanLineEnd(src, i)
				out.Write(src[i:lineEnd])
				i = lineEnd
			case '|', '>':
				blockIndent := parentIndent
				if !inValue && !hasSeqPrefix {
					blockIndent = firstNodeCol
				}
				if end, ok := scanBlockScalarToken(src, i, blockIndent); ok {
					out.Write(src[i:end])
					i = end
					break
				}
				// Not a valid block scalar header; fall through to plain line handling.
				end := scanPlainLineTail(src, i, &out, !inValue)
				if end.foundColon {
					parentIndent = firstNodeCol
					inValue = true
					i = end.next
					continue
				}
				i = end.next
				if inValue || hasSeqPrefix {
					contEnd := scanPlainContinuation(src, i, parentIndent)
					out.Write(src[i:contEnd])
					i = contEnd
				}
			default:
				end := scanPlainLineTail(src, i, &out, !inValue)
				if end.foundColon {
					parentIndent = firstNodeCol
					inValue = true
					i = end.next
					continue
				}
				i = end.next
				if inValue || hasSeqPrefix {
					contEnd := scanPlainContinuation(src, i, parentIndent)
					out.Write(src[i:contEnd])
					i = contEnd
				}
			}
			break
		}
	}

	return out.Bytes()
}

func scanLineEnd(src []byte, i int) int {
	for i < len(src) {
		if src[i] == '\n' {
			return i + 1
		}
		i++
	}
	return len(src)
}

func scanSingleQuotedToken(src []byte, start int) int {
	p := start + 1
	for p < len(src) {
		if src[p] == '\'' {
			if p+1 < len(src) && src[p+1] == '\'' {
				p += 2
				continue
			}
			return p + 1
		}
		p++
	}
	return len(src)
}

func scanDoubleQuotedToken(src []byte, start int) int {
	p := start + 1
	for p < len(src) {
		if src[p] == '\\' {
			if p+1 < len(src) {
				p += 2
				continue
			}
			p++
			continue
		}
		if src[p] == '"' {
			return p + 1
		}
		p++
	}
	return len(src)
}

func consumeMappingColon(src []byte, i int, out *bytes.Buffer) (int, bool) {
	j := i
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		j++
	}
	if j < len(src) && src[j] == ':' &&
		(j+1 >= len(src) || src[j+1] == ' ' || src[j+1] == '\t' || src[j+1] == '\r' || src[j+1] == '\n') {
		j++
		for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
			j++
		}
		out.Write(src[i:j])
		return j, true
	}
	return i, false
}

type plainScanResult struct {
	next       int
	foundColon bool
}

func scanPlainLineTail(src []byte, start int, out *bytes.Buffer, allowColon bool) plainScanResult {
	i := start
	for i < len(src) {
		c := src[i]
		if c == '\n' {
			out.Write(src[start : i+1])
			return plainScanResult{next: i + 1}
		}
		if c == '#' && i > start && (src[i-1] == ' ' || src[i-1] == '\t') {
			end := scanLineEnd(src, i)
			out.Write(src[start:end])
			return plainScanResult{next: end}
		}
		if allowColon && c == ':' &&
			(i+1 >= len(src) || src[i+1] == ' ' || src[i+1] == '\t' || src[i+1] == '\r' || src[i+1] == '\n') {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
				j++
			}
			out.Write(src[start:j])
			return plainScanResult{next: j, foundColon: true}
		}
		i++
	}
	out.Write(src[start:])
	return plainScanResult{next: len(src)}
}

func scanBlockScalarToken(src []byte, start, parentIndent int) (int, bool) {
	if start >= len(src) || (src[start] != '|' && src[start] != '>') {
		return start, false
	}
	p := start + 1
	explicitIndent := 0
	seenChomp := false
	for p < len(src) {
		c := src[p]
		if (c == '+' || c == '-') && !seenChomp {
			seenChomp = true
			p++
			continue
		}
		if c >= '1' && c <= '9' && explicitIndent == 0 {
			explicitIndent = int(c - '0')
			p++
			continue
		}
		break
	}
	for p < len(src) && (src[p] == ' ' || src[p] == '\t') {
		p++
	}
	if p < len(src) && src[p] == '#' {
		p = scanLineEnd(src, p)
	} else if p < len(src) && src[p] == '\r' {
		p++
		if p < len(src) && src[p] == '\n' {
			p++
		}
	} else if p < len(src) && src[p] == '\n' {
		p++
	} else if p < len(src) {
		return start, false
	}

	bodyIndent := -1
	if explicitIndent > 0 {
		bodyIndent = parentIndent + explicitIndent
	}
	for p < len(src) {
		lineEnd := scanLineEnd(src, p)
		spaces := 0
		for p+spaces < lineEnd && src[p+spaces] == ' ' {
			spaces++
		}
		q := p + spaces
		if q >= lineEnd || src[q] == '\n' || src[q] == '\r' {
			p = lineEnd
			continue
		}
		if bodyIndent < 0 {
			if spaces > parentIndent {
				bodyIndent = spaces
				p = lineEnd
				continue
			}
			break
		}
		if spaces >= bodyIndent {
			p = lineEnd
			continue
		}
		break
	}
	return p, true
}

func scanPlainContinuation(src []byte, p, parentIndent int) int {
	for p < len(src) {
		lineEnd := scanLineEnd(src, p)
		spaces := 0
		for p+spaces < lineEnd && src[p+spaces] == ' ' {
			spaces++
		}
		q := p + spaces
		if q >= lineEnd || src[q] == '\n' || src[q] == '\r' {
			p = lineEnd
			continue
		}
		if spaces > parentIndent {
			p = lineEnd
			continue
		}
		break
	}
	return p
}
