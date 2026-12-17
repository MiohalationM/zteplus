package webclient

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// xmlPairs flattens a ZTE info XML document into ParaName->ParaValue pairs.
//
// It mirrors probe.py's xml_pairs(): every element whose tag starts with "OBJ_"
// or is named "Instance" contributes the ParaName/ParaValue children found
// anywhere inside it.
func xmlPairs(data []byte) (map[string]string, error) {
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }

	type frame struct {
		name    string
		isObj   bool
		names   []string
		values  []string
		text    string
		inValue bool
		inName  bool
	}
	var stack []*frame
	topObj := func() *frame {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].isObj {
				return stack[i]
			}
		}
		return nil
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("webclient: malformed info xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			f := &frame{name: t.Name.Local, isObj: isObjectTag(t.Name.Local)}
			if f.isObj {
				f.names, f.values = nil, nil
			}
			if obj := topObj(); obj != nil {
				switch f.name {
				case "ParaName":
					obj.inName = true
				case "ParaValue":
					obj.inValue = true
				}
			}
			stack = append(stack, f)

		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			}

		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch f.name {
			case "ParaName", "ParaValue":
				if obj := topObj(); obj != nil {
					value := strings.TrimSpace(f.text)
					if f.name == "ParaName" {
						obj.names = append(obj.names, value)
						obj.inName = false
					} else {
						obj.values = append(obj.values, value)
						obj.inValue = false
					}
				}
			}
			if f.isObj && len(f.names) > 0 && len(f.names) == len(f.values) {
				for i := range f.names {
					if f.names[i] != "" {
						out[f.names[i]] = f.values[i]
					}
				}
			}
		}
	}
	return out, nil
}

func isObjectTag(name string) bool {
	return name == "Instance" || strings.HasPrefix(name, "OBJ_")
}
