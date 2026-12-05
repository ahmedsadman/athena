// Package dotenv parses uploaded .env files and serialises secrets for the
// consumer API. The parser NEVER expands variables.
package dotenv

import (
	"fmt"
	"strings"

	"athena/internal/validate"
)

// Pair is one parsed KEY=value entry and the line it started on.
type Pair struct {
	Key, Value string
	Line       int
}

// LineError describes a problem on one line. Msg never contains value text.
type LineError struct {
	Line int
	Msg  string
}

// Result is the outcome of Parse: every good pair plus every problem found.
type Result struct {
	Pairs  []Pair
	Errors []LineError
}

// Map returns the parsed pairs as a map.
func (r Result) Map() map[string]string {
	m := make(map[string]string, len(r.Pairs))
	for _, p := range r.Pairs {
		m[p.Key] = p.Value
	}
	return m
}

// Parse reads dotenv data. It strips a UTF-8 BOM, converts CRLF to LF and
// collects errors per line rather than stopping at the first one.
func Parse(data []byte) Result {
	s := strings.TrimPrefix(string(data), "\xEF\xBB\xBF")
	s = validate.NormalizeNewlines(s)

	var res Result
	seen := map[string]int{}
	line := 1
	pos := 0
	for pos < len(s) {
		start := line
		// Take one logical line start.
		eol := strings.IndexByte(s[pos:], '\n')
		var raw string
		if eol < 0 {
			raw, eol = s[pos:], len(s)-pos
		} else {
			raw = s[pos : pos+eol]
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] == '#' {
			pos += eol + 1
			line++
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			trimmed = strings.TrimSpace(rest)
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			res.Errors = append(res.Errors, LineError{start, "expected KEY=value"})
			pos += eol + 1
			line++
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		// The value begins right after '=' within the original text.
		valStart := pos + strings.IndexByte(raw, '=') + 1

		value, next, nlines, msg := parseValue(s, valStart)
		line += nlines
		if msg != "" {
			res.Errors = append(res.Errors, LineError{start, msg})
			pos = next
			continue
		}
		pos = next

		if err := validate.SecretKey(key); err != nil {
			res.Errors = append(res.Errors, LineError{start, err.Error()})
			continue
		}
		if err := validate.SecretValue(value); err != nil {
			res.Errors = append(res.Errors, LineError{start, err.Error()})
			continue
		}
		if first, dup := seen[key]; dup {
			res.Errors = append(res.Errors, LineError{start, fmt.Sprintf("duplicate key (also on line %d)", first)})
			continue
		}
		seen[key] = start
		res.Pairs = append(res.Pairs, Pair{Key: key, Value: value, Line: start})
	}
	return res
}

// parseValue parses a value starting at s[i] (just after '='). It returns the
// value, the offset of the start of the next line, how many newlines were
// consumed (including the terminating one) and an error message ("" if ok).
func parseValue(s string, i int) (value string, next, nlines int, msg string) {
	eolFrom := func(from int) int {
		if e := strings.IndexByte(s[from:], '\n'); e >= 0 {
			return from + e
		}
		return len(s)
	}
	// Skip spaces before the value (not newlines).
	j := i
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j >= len(s) || s[j] != '\'' && s[j] != '"' {
		// Unquoted: rest of the line, inline comment starts at " #".
		end := eolFrom(i)
		v := s[i:end]
		if c := strings.Index(v, " #"); c >= 0 {
			v = v[:c]
		}
		return strings.TrimSpace(v), min(end+1, len(s)), 1, ""
	}

	q := s[j]
	var b strings.Builder
	k := j + 1
	closed := false
	for k < len(s) {
		c := s[k]
		if c == q {
			closed = true
			break
		}
		if q == '"' && c == '\\' && k+1 < len(s) {
			switch s[k+1] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '$':
				b.WriteByte('$')
			default:
				b.WriteByte('\\')
				b.WriteByte(s[k+1])
			}
			k += 2
			continue
		}
		b.WriteByte(c)
		k++
	}
	if !closed {
		// Consume the rest of the input: later lines are likely part of the
		// same value (e.g. a PEM) and must never be parsed as keys.
		return "", len(s), 1, "unterminated quote"
	}
	end := eolFrom(k + 1)
	nl := strings.Count(s[j:k], "\n") + 1
	after := strings.TrimSpace(s[k+1 : end])
	if after != "" && after[0] != '#' {
		return "", min(end+1, len(s)), nl, "unexpected text after closing quote"
	}
	return b.String(), min(end+1, len(s)), nl, ""
}
