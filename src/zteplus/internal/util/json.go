package util

import (
	"bytes"
	"encoding/json"
)

// EncodeJSON returns indented JSON without a trailing newline.
func EncodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	return bytes.TrimSuffix(b, []byte("\n")), nil
}
