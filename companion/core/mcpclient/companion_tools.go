package mcpclient

import (
	"encoding/json"
	"errors"
	"strings"
)

// CompanionToolNames are retired identifiers reserved for migration errors.
var CompanionToolNames = []string{
	"companion_backups_list",
	"companion_inspect",
	"companion_backup_stock",
	"companion_install",
	"companion_restore_stock",
	"companion_rollback_stock_tuning",
}

var errManualOnly = errors.New("本机 AI 操作已停用，请打开 ZTEPlus 工具箱手动操作。包含旧操作的请求未发送。")

func retiredCall(raw []byte) bool {
	var batch []json.RawMessage
	if len(raw) > 0 && raw[0] == '[' {
		if json.Unmarshal(raw, &batch) != nil {
			return true
		}
	} else {
		batch = []json.RawMessage{raw}
	}
	for _, item := range batch {
		var r struct {
			Method string
			Params struct{ Name string }
		}
		_ = json.Unmarshal(item, &r)
		if strings.TrimSpace(r.Method) == "tools/call" && strings.HasPrefix(strings.TrimSpace(r.Params.Name), "companion_") {
			return true
		}
	}
	return false
}
