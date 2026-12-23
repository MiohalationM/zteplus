package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	PluginStop     PluginAction = "stop"
	PluginRevoke   PluginAction = "revoke"
	PluginDelete   PluginAction = "remove"
	PluginRollback PluginAction = "rollback"
	PluginDirect   PluginAction = "direct"
	PluginRestart  PluginAction = "restart"
)

type RescueItem struct {
	ID          string `json:"id"`
	PreviousID  string `json:"previous_id,omitempty"`
	CanRollback bool   `json:"can_rollback,omitempty"`
	Package     string `json:"package,omitempty"`
	Version     string `json:"version"`
	ETag        string `json:"etag"`
	Authorized  bool   `json:"authorized"`
	Autostart   bool   `json:"autostart"`
	Running     bool   `json:"running"`
	Trial       bool   `json:"trial"`
	Previous    string `json:"previous,omitempty"`
	Failures    int    `json:"failures"`
	Business    string `json:"business,omitempty"`
}

var installationID = regexp.MustCompile("^[0-9a-f]{32}$")
var liteRescueID = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,31}$")
var rescueVersion = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$")

func validRescueTarget(lite bool, id, etag string) bool {
	if !installationID.MatchString(etag) {
		return false
	}
	if lite {
		return liteRescueID.MatchString(id)
	}
	return liteRescueID.MatchString(id) || installationID.MatchString(id)
}

func (msg *pluginReply) validate(lite bool) error {
	if msg.Error != "" || msg.Disabled == nil || msg.Ready == nil {
		return errCtlRejected
	}
	if lite {
		running := 0
		msg.Items = []RescueItem{}
		if msg.Item != nil {
			if !msg.Item.CanRollback {
				msg.Item.Previous = ""
				msg.Item.PreviousID = ""
			}
			msg.Items = append(msg.Items, *msg.Item)
			if msg.Item.Running {
				running++
			}
		}
		msg.Plugins.Running = &running
	}
	if msg.Plugins.Running == nil || *msg.Plugins.Running < 0 {
		return errCtlRejected
	}
	seen := map[string]bool{}
	for _, it := range msg.Items {
		if seen[it.ID] || !validRescueTarget(lite, it.ID, it.ETag) || !rescueVersion.MatchString(it.Version) ||
			it.Package != "" && !liteRescueID.MatchString(it.Package) ||
			it.PreviousID != "" && (!lite || !liteRescueID.MatchString(it.PreviousID)) ||
			it.Previous != "" && !rescueVersion.MatchString(it.Previous) || it.Failures < 0 {
			return errCtlRejected
		}
		switch it.Business {
		case "", "ok", "degraded", "unknown":
		default:
			return errCtlRejected
		}
		seen[it.ID] = true
	}
	return nil
}

// The verb, path and shape of each positional token are closed here, even for
// calls from other local clients. Do not pipe any server-supplied shell text.
func rescueControl(ctx context.Context, tr Transport, lite bool, action PluginAction, id, etag string) (*pluginReply, error) {
	const pick = `[ -S ` + runtimeDir + `/control/ctl.sock ] || exit 46
for bin in ` + runtimeDir + "/bin/zteplus " + QDUUZteplusELF + `; do
  [ -f "$bin" ] && [ -x "$bin" ] && [ ! -L "$bin" ] || continue
  exec "$bin" ctl plugins`
	var args string
	switch action {
	case PluginStatus:
		if lite {
			args = " inventory"
		}
	case PluginDisableAll:
		args = " disable-all"
		if lite {
			args = " disable"
		}
	case PluginRecover:
		args = " recover"
	case PluginStop, PluginRevoke, PluginDelete, PluginRollback:
		if !validRescueTarget(lite, id, etag) {
			return nil, errCtlRejected
		}
		if !lite {
			args = " rescue"
		}
		args += " " + string(action) + " " + id + " " + etag
	default:
		return nil, errCtlRejected
	}
	cmd := pick + args + "\ndone\nexit 46"
	if lite {
		cmd = `[ -S /tmp/zteplus-lite/.ctl/plugins ] || exit 46
bin=/tmp/zteplus-lite/bin/zteplus-lite
[ -f "$bin" ] && [ -x "$bin" ] && [ ! -L "$bin" ] || exit 46
exec "$bin" ctl plugins` + args
	}
	limited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _, code, err := tr.Run(limited, cmd)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || code == 46 || strings.TrimSpace(out) == "" {
		if action != PluginStatus && (err != nil || code != 46) {
			return nil, errors.New("操作结果未知，请先查询状态，勿重复提交")
		}
		return nil, errCtlOffline
	}
	var msg pluginReply
	if code != 0 || len(out) > 65536 || json.Unmarshal([]byte(out), &msg) != nil || msg.validate(lite) != nil {
		return nil, errCtlRejected
	}
	return &msg, nil
}

func (r *pluginReply) find(id string) *RescueItem {
	for _, it := range r.Items {
		if it.ID == id {
			return &it
		}
	}
	return nil
}

func rescueOne(ctx context.Context, tr Transport, lite bool, action PluginAction, id, etag string) (*pluginReply, string, error) {
	before, err := rescueControl(ctx, tr, lite, PluginStatus, "", "")
	if err != nil {
		return nil, "", err
	}
	old := before.find(id)
	if old == nil || old.ETag != etag {
		return nil, "", errors.New("插件状态已改变，请重新查询并选择")
	}
	if action == PluginDelete || action == PluginRollback {
		if !*before.Ready || *before.Disabled || old.Trial || action == PluginRollback && old.Previous == "" {
			return nil, "", errCtlRejected
		}
	}
	if _, err = rescueControl(ctx, tr, lite, action, id, etag); err != nil {
		return nil, "", err
	}
	after, err := rescueControl(ctx, tr, lite, PluginStatus, "", "")
	if err != nil || after.Items == nil {
		return nil, "", errors.New("操作已受理，复核失败。请重新查询")
	}
	if lite && action == PluginRollback && old.PreviousID != "" {
		id = old.PreviousID
	}
	item := after.find(id)
	if action == PluginDelete && item == nil && after.Quarantined == 0 {
		return after, "已删除选中插件。", nil
	}
	if item == nil || item.Trial {
		return nil, "", errCtlRejected
	}
	if old.Trial && action == PluginStop {
		return after, "已结束试用，请核对原版本当前状态。", nil
	}
	if item.Running || item.Autostart {
		return nil, "", errCtlRejected
	}
	switch action {
	case PluginStop:
		return after, "已停止并禁止自启。", nil
	case PluginRevoke:
		if !item.Authorized {
			return after, "已停止并撤销授权。", nil
		}
	case PluginRollback:
		if !item.Authorized && item.Version == old.Previous && item.ETag != old.ETag {
			return after, fmt.Sprintf("已回退至 %s，保持停用。", item.Version), nil
		}
	}
	return nil, "", errCtlRejected
}
