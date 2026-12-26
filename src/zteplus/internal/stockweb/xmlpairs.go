package stockweb

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

// VueXML holds the parsed ZTE stock web XML response.
type VueXML struct {
	ErrorID    string
	ErrorType  string
	ErrorStr   string
	ErrorParam string
	Objects    map[string][]map[string]string
}

// ParseVueXML parses ZTE's <ajax_response_xml_root> payload strictly without
// swallowing truncated, multi-root, trailing-garbage, conflicting-error, or malformed XML.
func ParseVueXML(raw []byte) (VueXML, error) {
	res := VueXML{Objects: map[string][]map[string]string{}}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return res, errors.New("原厂接口返回空响应")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true

	var (
		currentObj     string
		inInstance     bool
		currentInst    map[string]string
		pendingKey     string
		currentTag     string
		charBuf        strings.Builder
		depth          int
		rootCount      int
		seenErrorID    bool
		seenErrorType  bool
		seenErrorStr   bool
		seenErrorParam bool
	)

	setUniqueField := func(seen *bool, dst *string, val string) error {
		if *seen && *dst != val {
			return errors.New("原厂接口返回冲突的错误状态字段")
		}
		*seen = true
		*dst = val
		return nil
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return res, errors.New("原厂接口返回 XML 格式不完整或损坏")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				rootCount++
				if rootCount > 1 {
					return res, errors.New("原厂接口返回非法多根节点 XML")
				}
			}
			depth++
			name := strings.TrimSpace(t.Name.Local)
			charBuf.Reset()
			currentTag = name
			if strings.HasPrefix(name, "OBJ_") {
				currentObj = name
			} else if name == "Instance" && currentObj != "" {
				inInstance = true
				currentInst = map[string]string{}
				pendingKey = ""
			}
		case xml.CharData:
			if depth == 0 {
				if len(bytes.TrimSpace(t)) > 0 {
					return res, errors.New("原厂接口 XML 包含非法前置或尾随内容")
				}
				continue
			}
			if currentTag != "" {
				charBuf.Write(t)
			}
		case xml.EndElement:
			depth--
			name := strings.TrimSpace(t.Name.Local)
			text := strings.TrimSpace(charBuf.String())
			switch name {
			case "IF_ERRORID":
				if err := setUniqueField(&seenErrorID, &res.ErrorID, text); err != nil {
					return res, err
				}
			case "IF_ERRORTYPE":
				if err := setUniqueField(&seenErrorType, &res.ErrorType, text); err != nil {
					return res, err
				}
			case "IF_ERRORSTR":
				if err := setUniqueField(&seenErrorStr, &res.ErrorStr, text); err != nil {
					return res, err
				}
			case "IF_ERRORPARAM":
				if err := setUniqueField(&seenErrorParam, &res.ErrorParam, text); err != nil {
					return res, err
				}
			case "ParaName":
				if inInstance {
					pendingKey = text
				}
			case "ParaValue":
				if inInstance && pendingKey != "" {
					currentInst[pendingKey] = text
					pendingKey = ""
				}
			case "Instance":
				if inInstance && currentObj != "" {
					res.Objects[currentObj] = append(res.Objects[currentObj], currentInst)
				}
				inInstance = false
				currentInst = nil
				pendingKey = ""
			default:
				if name == currentObj {
					currentObj = ""
				}
			}
			currentTag = ""
			charBuf.Reset()
		}
	}
	if rootCount != 1 || depth != 0 {
		return res, errors.New("原厂接口未返回有效 XML 响应")
	}
	return res, nil
}

// First returns the first instance map for an object name, or nil if absent.
func (v VueXML) First(obj string) map[string]string {
	list := v.Objects[obj]
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

// sanitizeRouterError maps firmware error fields onto an allowlisted public
// message so raw firmware strings can never leak into MCP responses or audits.
func sanitizeRouterError(code, str string) error {
	trimmedStr := strings.TrimSpace(str)
	if strings.EqualFold(trimmedStr, "SessionTimeout") {
		return ErrSessionExpired
	}
	lower := strings.ToLower(trimmedStr)
	if strings.Contains(lower, "csrf") || strings.Contains(lower, "token") {
		return &RouterError{Code: "csrf", Message: "原厂请求校验令牌失效，请重试"}
	}
	trimmedCode := strings.TrimSpace(code)
	if n, err := strconv.Atoi(trimmedCode); err == nil && n != 0 {
		if n == 3 || n == -3 {
			return &RouterError{Code: strconv.Itoa(n), Message: "原厂规则数量已达上限或参数被拒绝"}
		}
		if n == -1452 {
			return &RouterError{Code: "-1452", Message: "原厂会话令牌已过期，请重试"}
		}
		return &RouterError{Code: strconv.Itoa(n), Message: "错误码 " + strconv.Itoa(n)}
	}
	return &RouterError{Code: "rejected", Message: "操作不被当前固件支持或参数被拒绝"}
}

// CheckError checks read responses for SessionTimeout or explicit error codes.
func (v VueXML) CheckError() error {
	id := strings.TrimSpace(v.ErrorID)
	str := strings.TrimSpace(v.ErrorStr)
	if strings.EqualFold(str, "SessionTimeout") {
		return ErrSessionExpired
	}
	if id != "" && id != "0" {
		return sanitizeRouterError(id, str)
	}
	if str != "" && !strings.EqualFold(str, "SUCC") {
		return sanitizeRouterError(id, str)
	}
	return nil
}

// CheckWriteAck requires explicit success acknowledgement (IF_ERRORSTR=SUCC or
// IF_ERRORID=0 with empty/SUCC IF_ERRORSTR) on mutating POST replies.
func (v VueXML) CheckWriteAck() error {
	if err := v.CheckError(); err != nil {
		return err
	}
	id := strings.TrimSpace(v.ErrorID)
	str := strings.TrimSpace(v.ErrorStr)
	if strings.EqualFold(str, "SUCC") || (id == "0" && str == "") {
		return nil
	}
	return errors.New("原厂接口未返回写入成功确认，请核对当前路由器状态")
}
