package rpkg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/util"
)

func jsonMarshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isSecretField(f UIField) bool {
	return f.Secret || f.Type == "secret" || f.Type == "password"
}

// Defaults returns the default value map declared by schema.
func Defaults(schema *UISchema) map[string]any {
	out := map[string]any{}
	if schema == nil {
		return out
	}
	for _, f := range schema.AllFields() {
		if f.Default != nil {
			out[f.Key] = f.Default
		}
	}
	return out
}

// ValidateValues merges defaults, preserves omitted/blank secret values from prev,
// and validates numeric/port/select/required constraints.
func ValidateValues(schema *UISchema, incoming, prev map[string]any) (map[string]any, error) {
	out := map[string]any{}
	if schema == nil {
		for k, v := range incoming {
			out[k] = v
		}
		return out, nil
	}
	for _, f := range schema.AllFields() {
		v, provided := incoming[f.Key]
		if isSecretField(f) {
			s, _ := v.(string)
			if !provided || s == "" {
				if old, ok := prev[f.Key]; ok && old != "" {
					out[f.Key] = old
					continue
				}
			}
		}
		if !provided || v == nil {
			if f.Default != nil {
				v = f.Default
			} else if f.Required {
				return nil, fmt.Errorf("缺少必填字段 %q", f.Label)
			} else {
				continue
			}
		}
		switch f.Type {
		case "number", "integer", "port":
			n, ok := toInt64(v)
			if !ok {
				return nil, fmt.Errorf("字段 %q 需要整数", f.Label)
			}
			if f.Type == "port" && (n < 1 || n > 65535) {
				return nil, fmt.Errorf("端口 %q 超出 1-65535 范围", f.Label)
			}
			if f.Min != nil && n < *f.Min {
				return nil, fmt.Errorf("字段 %q 不能小于 %d", f.Label, *f.Min)
			}
			if f.Max != nil && n > *f.Max {
				return nil, fmt.Errorf("字段 %q 不能大于 %d", f.Label, *f.Max)
			}
			out[f.Key] = n
		case "bool", "boolean":
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("字段 %q 需要布尔值", f.Label)
			}
			out[f.Key] = b
		case "select":
			s := fmt.Sprint(v)
			if len(f.Options) > 0 {
				matched := false
				for _, opt := range f.Options {
					if opt.Value == s {
						matched = true
						break
					}
				}
				if !matched {
					return nil, fmt.Errorf("字段 %q 选项无效", f.Label)
				}
			}
			out[f.Key] = s
		case "devices":
			var list []string
			switch raw := v.(type) {
			case []any:
				for _, item := range raw {
					if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
						list = append(list, s)
					}
				}
			case []string:
				for _, item := range raw {
					if s := strings.TrimSpace(item); s != "" {
						list = append(list, s)
					}
				}
			case string:
				for _, item := range strings.Split(raw, ",") {
					if s := strings.TrimSpace(item); s != "" {
						list = append(list, s)
					}
				}
			default:
				return nil, fmt.Errorf("字段 %q 需要设备列表", f.Label)
			}
			if f.Required && len(list) == 0 {
				return nil, fmt.Errorf("字段 %q 不能为空", f.Label)
			}
			out[f.Key] = list
		case "usb_path":
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && (strings.ContainsRune(s, 0) || strings.Contains(s, "..")) {
				return nil, fmt.Errorf("字段 %q 路径无效", f.Label)
			}
			if f.Required && s == "" {
				return nil, fmt.Errorf("字段 %q 不能为空", f.Label)
			}
			out[f.Key] = s
		default:
			s := fmt.Sprint(v)
			if f.Required && strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("字段 %q 不能为空", f.Label)
			}
			out[f.Key] = s
		}
	}
	return out, nil
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		if float64(int64(n)) != n {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return i, err == nil
	default:
		return 0, false
	}
}

// MaskSecrets returns a copy of schema-declared values with secret fields blanked
// and a list of set secret keys. Undeclared keys (and all keys when schema is nil)
// are dropped so raw values cannot leak.
func MaskSecrets(schema *UISchema, values map[string]any) (map[string]any, []string) {
	masked := map[string]any{}
	var secretSet []string
	if schema == nil {
		return masked, secretSet
	}
	for _, f := range schema.AllFields() {
		v, ok := values[f.Key]
		if isSecretField(f) {
			if s, ok := v.(string); ok && s != "" {
				secretSet = append(secretSet, f.Key)
			}
			masked[f.Key] = ""
			continue
		}
		if ok {
			masked[f.Key] = v
		}
	}
	return masked, secretSet
}

type RenderOptions struct {
	PreserveMain bool
	CheckSpace   func(int64) error
}

// RenderTemplates renders lightweight {{ .key }} / {{ if .key }}...{{ else }}...{{ end }}
// templates under pkgDir/templates/ into configDir without pulling in reflect-heavy text/template,
// and also writes configDir/main.json with values.
func RenderTemplates(pkgDir, configDir string, values map[string]any, extraVars map[string]string, opts ...RenderOptions) error {
	_, err := RenderTemplatesWithFiles(pkgDir, configDir, values, extraVars, opts...)
	return err
}

// RenderTemplatesWithFiles behaves like RenderTemplates and returns the sorted
// list of relative config filenames managed by this render (including main.json
// when written and every template output file).
func RenderTemplatesWithFiles(pkgDir, configDir string, values map[string]any, extraVars map[string]string, opts ...RenderOptions) ([]string, error) {
	var opt RenderOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	write := func(path string, data []byte) error {
		old, err := os.ReadFile(path)
		if err == nil && bytes.Equal(old, data) {
			return nil
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if opt.CheckSpace != nil {
			if err := opt.CheckSpace(int64(len(data)) + 8192); err != nil {
				return err
			}
		}
		return util.AtomicWriteFile(path, data, 0600)
	}
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return nil, err
	}
	if values == nil {
		values = map[string]any{}
	}
	rawJSON, err := jsonMarshalCanonical(values)
	if err != nil {
		return nil, err
	}
	var renderedFiles []string
	if !opt.PreserveMain {
		if err := write(filepath.Join(configDir, "main.json"), rawJSON); err != nil {
			return nil, err
		}
		renderedFiles = append(renderedFiles, "main.json")
	}
	tplRoot := filepath.Join(pkgDir, "templates")
	fi, err := os.Lstat(tplRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			sort.Strings(renderedFiles)
			return renderedFiles, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("rpkg: templates directory must not be a symlink")
	}
	if !fi.IsDir() {
		sort.Strings(renderedFiles)
		return renderedFiles, nil
	}
	root, err := os.OpenRoot(tplRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	openedInfo, err := root.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(fi, openedInfo) {
		return nil, fmt.Errorf("rpkg: templates directory changed while opening")
	}
	data := map[string]any{}
	for k, v := range values {
		data[k] = v
	}
	for k, v := range extraVars {
		data[k] = v
	}
	err = filepath.WalkDir(tplRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(tplRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("rpkg: template entry %q must not be a symlink", filepath.ToSlash(rel))
		}
		if d.IsDir() {
			return nil
		}
		cleanRel, err := SafeRelPath(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		info, err := root.Lstat(cleanRel)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("rpkg: template entry %q must be a regular file", cleanRel)
		}
		f, err := root.Open(cleanRel)
		if err != nil {
			return err
		}
		fInfo, statErr := f.Stat()
		if statErr != nil || !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
			_ = f.Close()
			if statErr != nil {
				return statErr
			}
			return fmt.Errorf("rpkg: template entry %q changed while reading", cleanRel)
		}
		src, readErr := io.ReadAll(f)
		closeErr := f.Close()
		if readErr != nil || closeErr != nil {
			return errors.Join(readErr, closeErr)
		}
		rendered, err := renderSimpleTemplate(string(src), data)
		if err != nil {
			return fmt.Errorf("rpkg: render template %s: %w", cleanRel, err)
		}
		outRel := strings.TrimSuffix(cleanRel, ".tmpl")
		outRel, err = SafeRelPath(outRel)
		if err != nil {
			return fmt.Errorf("rpkg: invalid template output path for %s: %w", cleanRel, err)
		}
		if opt.PreserveMain && outRel == "main.json" {
			return nil
		}
		dstPath := filepath.Join(configDir, filepath.FromSlash(outRel))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		if err := write(dstPath, []byte(rendered)); err != nil {
			return err
		}
		renderedFiles = append(renderedFiles, outRel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(renderedFiles)
	return renderedFiles, nil
}

func renderSimpleTemplate(src string, data map[string]any) (string, error) {
	var out strings.Builder
	type branch struct {
		parentActive bool
		condTrue     bool
		inElse       bool
	}
	var stack []branch
	active := func() bool {
		if len(stack) == 0 {
			return true
		}
		top := stack[len(stack)-1]
		if !top.parentActive {
			return false
		}
		if top.inElse {
			return !top.condTrue
		}
		return top.condTrue
	}

	i := 0
	for i < len(src) {
		open := strings.Index(src[i:], "{{")
		if open < 0 {
			if active() {
				out.WriteString(src[i:])
			}
			break
		}
		if active() {
			out.WriteString(src[i : i+open])
		}
		closeIdx := strings.Index(src[i+open+2:], "}}")
		if closeIdx < 0 {
			return "", fmt.Errorf("unclosed template tag")
		}
		expr := strings.TrimSpace(src[i+open+2 : i+open+2+closeIdx])
		i = i + open + 2 + closeIdx + 2

		switch {
		case expr == "else":
			if len(stack) == 0 || stack[len(stack)-1].inElse {
				return "", fmt.Errorf("unexpected {{ else }}")
			}
			stack[len(stack)-1].inElse = true
		case expr == "end":
			if len(stack) == 0 {
				return "", fmt.Errorf("unexpected {{ end }}")
			}
			stack = stack[:len(stack)-1]
		case strings.HasPrefix(expr, "if "):
			condExpr := strings.TrimSpace(strings.TrimPrefix(expr, "if "))
			negate := false
			if strings.HasPrefix(condExpr, "not ") {
				negate = true
				condExpr = strings.TrimSpace(strings.TrimPrefix(condExpr, "not "))
			}
			val := lookupTemplateVar(condExpr, data)
			truth := isTruthy(val)
			if negate {
				truth = !truth
			}
			stack = append(stack, branch{parentActive: active(), condTrue: truth})
		default:
			if !active() {
				continue
			}
			val, err := evalTemplateExpr(expr, data)
			if err != nil {
				return "", err
			}
			out.WriteString(val)
		}
	}
	if len(stack) != 0 {
		return "", fmt.Errorf("unclosed {{ if }} block")
	}
	return out.String(), nil
}

func lookupTemplateVar(token string, data map[string]any) any {
	key := strings.TrimPrefix(strings.TrimSpace(token), ".")
	if key == "" {
		return nil
	}
	return data[key]
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	default:
		return fmt.Sprint(v) != ""
	}
}

func evalTemplateExpr(expr string, data map[string]any) (string, error) {
	// Support optional pipes: ".key | json", ".key | yamlQuote"
	parts := strings.Split(expr, "|")
	base := strings.TrimSpace(parts[0])
	var val any
	if strings.HasPrefix(base, "default ") {
		rest := strings.TrimSpace(strings.TrimPrefix(base, "default "))
		if len(rest) > 0 && rest[0] == '"' {
			if end := strings.IndexByte(rest[1:], '"'); end >= 0 {
				defVal := rest[1 : 1+end]
				varTok := strings.TrimSpace(rest[2+end:])
				val = lookupTemplateVar(varTok, data)
				if val == nil || val == "" {
					val = defVal
				}
			}
		}
	} else if strings.HasPrefix(base, "yamlQuote ") {
		arg := lookupTemplateVar(strings.TrimPrefix(base, "yamlQuote "), data)
		if arg == nil {
			val = strconv.Quote("")
		} else {
			val = strconv.Quote(fmt.Sprint(arg))
		}
	} else if strings.HasPrefix(base, "json ") {
		arg := lookupTemplateVar(strings.TrimPrefix(base, "json "), data)
		b, err := json.Marshal(arg)
		if err != nil {
			return "", err
		}
		val = string(b)
	} else {
		val = lookupTemplateVar(base, data)
	}
	for _, pipe := range parts[1:] {
		switch strings.TrimSpace(pipe) {
		case "json":
			b, err := json.Marshal(val)
			if err != nil {
				return "", err
			}
			val = string(b)
		case "yamlQuote":
			if val == nil {
				val = strconv.Quote("")
			} else {
				val = strconv.Quote(fmt.Sprint(val))
			}
		case "":
		default:
			return "", fmt.Errorf("unsupported template filter %q", strings.TrimSpace(pipe))
		}
	}
	if val == nil {
		return "", nil
	}
	return fmt.Sprint(val), nil
}
