package render

import (
	"regexp"
	"strings"
)

var inlineFlags = regexp.MustCompile(`^\(\?[ims]+\)`)

// Region filters commonly start with a chain of anchored positive or
// negative lookaheads. RE2 does not implement assertions, so compile each
// prefix as a separate anchored expression, then match the remaining body.
func regionFilter(pattern string, fallback bool) func(string) bool {
	f, ok := Filter(pattern)
	if !ok {
		return func(string) bool { return fallback }
	}
	return f
}

// Filter compiles the same lookahead-compatible filters used for rendering.
// Invalid expressions match everything by default and return ok=false.
func Filter(pattern string) (func(string) bool, bool) {
	invalid := func(string) bool { return true }
	if pattern == "" {
		return invalid, false
	}
	if re, err := regexp.Compile(pattern); err == nil {
		return re.MatchString, true
	}
	flags := inlineFlags.FindString(pattern)
	body := strings.TrimPrefix(pattern, flags)
	if !strings.HasPrefix(body, "^") || strings.Contains(flags, "m") {
		return invalid, false
	}
	body = body[1:]
	type assertion struct {
		expr     *regexp.Regexp
		positive bool
	}
	var checks []assertion
	for strings.HasPrefix(body, "(?=") || strings.HasPrefix(body, "(?!") {
		end := closingParen(body)
		if end < 0 {
			return invalid, false
		}
		re, err := regexp.Compile(flags + "^(?:" + body[3:end] + ")")
		if err != nil {
			return invalid, false
		}
		checks = append(checks, assertion{re, body[2] == '='})
		body = body[end+1:]
	}
	re, err := regexp.Compile(flags + "^" + body)
	if err != nil {
		return invalid, false
	}
	return func(name string) bool {
		for _, check := range checks {
			if check.expr.MatchString(name) != check.positive {
				return false
			}
		}
		return re.MatchString(name)
	}, true
}

func closingParen(s string) int {
	depth := 0
	class := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '(':
			if !class {
				depth++
			}
		case ')':
			if !class {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}
