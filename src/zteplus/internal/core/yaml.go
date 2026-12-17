package core

import (
	"errors"
	"fmt"
	"strings"
)

// ValidateYAMLStructure is a dependency-free structural pre-check for a Clash
// configuration.  It deliberately does not try to be a YAML parser: the core
// binary (`<core> -t -f`) remains the final authority.  Its job is to reject
// the obvious garbage (scalar documents, tab indentation, unterminated quotes
// or flow collections, indented lines that are neither list items nor
// `key: value`) before a candidate reaches the supervisor and the live data
// plane.
func ValidateYAMLStructure(text string) error {
	if strings.TrimSpace(text) == "" {
		return errors.New("empty document")
	}
	if strings.ContainsRune(text, 0) {
		return errors.New("NUL byte in document")
	}
	hasMapping := false
	blockIndent := -1 // inside a `|` / `>` block scalar
	for i, raw := range strings.Split(text, "\n") {
		lineNo := i + 1
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if blockIndent >= 0 {
			if trimmed == "" || indent > blockIndent {
				continue
			}
			blockIndent = -1
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			return fmt.Errorf("line %d: tab indentation is not valid YAML", lineNo)
		}
		if strings.HasPrefix(trimmed, "-") {
			// A list item may be a scalar or an inline mapping; both are fine.
			if err := validateFlowBalance(trimmed); err != nil {
				return fmt.Errorf("line %d: %w", lineNo, err)
			}
			continue
		}
		key, value, ok := splitMapping(trimmed)
		if !ok {
			return fmt.Errorf("line %d: expected \"key: value\"", lineNo)
		}
		if key == "" {
			return fmt.Errorf("line %d: empty mapping key", lineNo)
		}
		if indent == 0 {
			hasMapping = true
		}
		if err := validateFlowBalance(value); err != nil {
			return fmt.Errorf("line %d: %w", lineNo, err)
		}
		if value == "|" || value == ">" || strings.HasPrefix(value, "|-") || strings.HasPrefix(value, ">-") ||
			strings.HasPrefix(value, "|+") || strings.HasPrefix(value, ">+") {
			blockIndent = indent
		}
	}
	if !hasMapping {
		return errors.New("document must contain at least one top-level mapping key")
	}
	return nil
}

// splitMapping separates `key: value` without being confused by a colon inside
// a quoted key.  A bare scalar line (no colon) is invalid in our subset.
func splitMapping(s string) (key, value string, ok bool) {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if inSingle || inDouble {
				continue
			}
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

// validateFlowBalance checks only values that visibly start a quoted scalar or
// a flow collection.  Plain scalars are left alone (an apostrophe in prose is
// not YAML syntax), which keeps the pre-check conservative.
func validateFlowBalance(value string) error {
	v := strings.TrimSpace(value)
	if v == "" || v[0] == '#' {
		return nil
	}
	switch v[0] {
	case '[', '{':
		var stack []byte
		inSingle, inDouble := false, false
		for i := 0; i < len(v); i++ {
			c := v[i]
			switch {
			case inSingle:
				if c == '\'' {
					if i+1 < len(v) && v[i+1] == '\'' {
						i++
					} else {
						inSingle = false
					}
				}
			case inDouble:
				if c == '\\' {
					i++
				} else if c == '"' {
					inDouble = false
				}
			default:
				switch c {
				case '\'':
					inSingle = true
				case '"':
					inDouble = true
				case '#':
					if i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
						i = len(v)
						continue
					}
				case '[', '{':
					stack = append(stack, c)
				case ']', '}':
					if len(stack) == 0 {
						return fmt.Errorf("unmatched %q in %q", c, v)
					}
					open := stack[len(stack)-1]
					if (c == ']' && open != '[') || (c == '}' && open != '{') {
						return fmt.Errorf("mismatched %q in %q", c, v)
					}
					stack = stack[:len(stack)-1]
				}
			}
		}
		if inSingle || inDouble {
			return fmt.Errorf("unterminated quoted scalar in %q", v)
		}
		if len(stack) != 0 {
			return fmt.Errorf("unterminated flow collection in %q", v)
		}
	case '\'', '"':
		q := v[0]
		escaped := false
		for i := 1; i < len(v); i++ {
			if q == '"' && escaped {
				escaped = false
				continue
			}
			if q == '"' && v[i] == '\\' {
				escaped = true
				continue
			}
			if v[i] == q {
				if q == '\'' && i+1 < len(v) && v[i+1] == '\'' {
					i++
					continue
				}
				rest := strings.TrimSpace(v[i+1:])
				if rest == "" || strings.HasPrefix(rest, "#") {
					return nil
				}
				return fmt.Errorf("trailing data after quoted scalar in %q", v)
			}
		}
		return fmt.Errorf("unterminated quoted scalar in %q", v)
	}
	return nil
}
