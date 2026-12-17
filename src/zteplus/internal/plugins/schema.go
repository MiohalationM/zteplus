package plugins

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// UISchema is the declarative config form rendered by the Web frontend.
type UISchema struct {
	Version     int       `json:"version"`
	Title       string    `json:"title,omitempty"`
	Description string    `json:"description,omitempty"`
	Sections    []Section `json:"sections,omitempty"`
	Fields      []Field   `json:"fields,omitempty"`
}

// Section groups fields.
type Section struct {
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	Description string  `json:"description,omitempty"`
	Fields      []Field `json:"fields"`
}

// Option is a select choice.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Field is one form control.  Supported types: text, password, multiline,
// number, boolean, select.
type Field struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Type        string   `json:"type"`
	Default     any      `json:"default,omitempty"`
	Required    bool     `json:"required,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	Min         *float64 `json:"min,omitempty"`
	Max         *float64 `json:"max,omitempty"`
	Step        *float64 `json:"step,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Options     []Option `json:"options,omitempty"`
	Secret      bool     `json:"secret,omitempty"`
	MaxLength   int      `json:"max_length,omitempty"`
}

var fieldKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ParseUISchema validates and decodes ui-schema.json.
func ParseUISchema(raw []byte) (*UISchema, error) {
	var s UISchema
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("plugins: ui-schema.json: %w", err)
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("plugins: ui-schema version must be 1, got %d", s.Version)
	}
	if len(s.Fields) == 0 && len(s.Sections) == 0 {
		return nil, fmt.Errorf("plugins: ui-schema declares no fields")
	}
	seen := map[string]bool{}
	check := func(f Field) error {
		if !fieldKeyRE.MatchString(f.Key) {
			return fmt.Errorf("plugins: invalid field key %q", f.Key)
		}
		if seen[f.Key] {
			return fmt.Errorf("plugins: duplicate field key %q", f.Key)
		}
		seen[f.Key] = true
		if f.Label == "" {
			return fmt.Errorf("plugins: field %q needs a label", f.Key)
		}
		switch f.Type {
		case "text", "password", "multiline", "number", "boolean", "select":
		default:
			return fmt.Errorf("plugins: field %q has unsupported type %q", f.Key, f.Type)
		}
		if f.Type == "select" && len(f.Options) == 0 {
			return fmt.Errorf("plugins: select %q needs options", f.Key)
		}
		if f.Type == "select" {
			vals := map[string]bool{}
			for _, o := range f.Options {
				if vals[o.Value] {
					return fmt.Errorf("plugins: select %q duplicate option %q", f.Key, o.Value)
				}
				vals[o.Value] = true
			}
		}
		if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
			return fmt.Errorf("plugins: field %q min > max", f.Key)
		}
		if f.Pattern != "" {
			if _, err := regexp.Compile(f.Pattern); err != nil {
				return fmt.Errorf("plugins: field %q pattern: %w", f.Key, err)
			}
		}
		if f.MaxLength < 0 || f.MaxLength > 65536 {
			return fmt.Errorf("plugins: field %q max_length out of range", f.Key)
		}
		if (f.Secret || f.Type == "password") && f.Default != nil {
			if s, ok := f.Default.(string); !ok || s != "" {
				return fmt.Errorf("plugins: secret field %q must not declare a default value", f.Key)
			}
		}
		if f.Default != nil {
			if err := validateFieldValue(f, f.Default); err != nil {
				return fmt.Errorf("plugins: field %q default: %w", f.Key, err)
			}
		}
		return nil
	}
	for _, f := range s.Fields {
		if err := check(f); err != nil {
			return nil, err
		}
	}
	for _, sec := range s.Sections {
		if sec.ID == "" || sec.Title == "" {
			return nil, fmt.Errorf("plugins: section id/title required")
		}
		if len(sec.Fields) == 0 {
			return nil, fmt.Errorf("plugins: section %q has no fields", sec.ID)
		}
		for _, f := range sec.Fields {
			if err := check(f); err != nil {
				return nil, err
			}
		}
	}
	if len(seen) > 100 {
		return nil, fmt.Errorf("plugins: too many fields")
	}
	return &s, nil
}

// AllFields flattens sections.
func (s *UISchema) AllFields() []Field {
	if s == nil {
		return nil
	}
	out := append([]Field(nil), s.Fields...)
	for _, sec := range s.Sections {
		out = append(out, sec.Fields...)
	}
	return out
}

// Defaults returns initial values from the schema.
func (s *UISchema) Defaults() map[string]any {
	out := map[string]any{}
	if s == nil {
		return out
	}
	for _, f := range s.AllFields() {
		if f.Default != nil {
			out[f.Key] = f.Default
		} else {
			switch f.Type {
			case "boolean":
				out[f.Key] = false
			case "number":
				out[f.Key] = float64(0)
			default:
				out[f.Key] = ""
			}
		}
	}
	return out
}

// ValidateConfig validates a full config object against the schema.
func (s *UISchema) ValidateConfig(values map[string]any) error {
	if s == nil {
		return nil
	}
	known := map[string]bool{}
	for _, f := range s.AllFields() {
		known[f.Key] = true
		v, ok := values[f.Key]
		if !ok {
			if f.Required {
				return fmt.Errorf("plugins: field %q is required", f.Key)
			}
			continue
		}
		if err := validateFieldValue(f, v); err != nil {
			return fmt.Errorf("plugins: field %q: %w", f.Key, err)
		}
	}
	var unknown []string
	for k := range values {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("plugins: unknown config key %q", unknown[0])
	}
	return nil
}

func validateFieldValue(f Field, v any) error {
	switch f.Type {
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("expected boolean")
		}
		return nil
	case "number":
		n, ok := toFloat(v)
		if !ok {
			return fmt.Errorf("expected number")
		}
		if f.Min != nil && n < *f.Min {
			return fmt.Errorf("must be >= %v", *f.Min)
		}
		if f.Max != nil && n > *f.Max {
			return fmt.Errorf("must be <= %v", *f.Max)
		}
		return nil
	case "select":
		str, ok := v.(string)
		if !ok {
			return fmt.Errorf("expected string")
		}
		for _, o := range f.Options {
			if o.Value == str {
				return nil
			}
		}
		return fmt.Errorf("value %q not in options", str)
	default:
		str, ok := v.(string)
		if !ok {
			return fmt.Errorf("expected string")
		}
		if f.MaxLength > 0 && len(str) > f.MaxLength {
			return fmt.Errorf("exceeds max_length %d", f.MaxLength)
		}
		if f.Pattern != "" {
			re, err := regexp.Compile(f.Pattern)
			if err != nil {
				return err
			}
			if !re.MatchString(str) {
				return fmt.Errorf("does not match pattern")
			}
		}
		if f.Type == "password" && f.Required && str == "" {
			return fmt.Errorf("must not be empty")
		}
		return nil
	}
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

// MergeDefaults overlays stored values on schema defaults.
func MergeDefaults(s *UISchema, stored map[string]any) map[string]any {
	out := s.Defaults()
	for k, v := range stored {
		out[k] = v
	}
	return out
}

// SecretKeys returns the keys marked secret.
func (s *UISchema) SecretKeys() map[string]bool {
	out := map[string]bool{}
	for _, f := range s.AllFields() {
		if f.Secret || f.Type == "password" {
			out[f.Key] = true
		}
	}
	return out
}

// MaskSecrets returns a copy of values with every declared secret field blanked.
// The empty string is the documented "unchanged" marker on the next PUT, so a
// stored credential never needs to cross the HTTP boundary in either direction.
func (s *UISchema) MaskSecrets(values map[string]any) map[string]any {
	if s == nil || len(values) == 0 {
		return values
	}
	secrets := s.SecretKeys()
	if len(secrets) == 0 {
		return values
	}
	out := make(map[string]any, len(values))
	for k, v := range values {
		out[k] = v
	}
	for k := range secrets {
		if _, ok := out[k]; ok {
			out[k] = ""
		}
	}
	return out
}

// SchemaTitle returns a fallback title.
func (s *UISchema) SchemaTitle() string {
	if s == nil || s.Title == "" {
		return "Plugin configuration"
	}
	return strings.TrimSpace(s.Title)
}
