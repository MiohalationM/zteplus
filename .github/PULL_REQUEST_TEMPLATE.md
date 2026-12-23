## 变更概述

<!-- 简述本次 PR 解决的问题或新增的能力 -->

## 变更类型

- [ ] Bug 修复
- [ ] 功能增强 / UI 改进
- [ ] 新路由器机型适配（请填写下方「新机型适配验证清单」，规范见 `docs/DEVICE-ADAPTATION.md`）
- [ ] 文档 / 规范 / CI 改进
- [ ] 使用了 AI 辅助开发/适配（已按 `AGENTS.md` 完成人工复核与真机验证）

## 本地自动化检查

- [ ] `(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)`
- [ ] `(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)`
- [ ] `(cd web && npm test && npm run build)`（修改前端时必选）
- [ ] `REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v`

---

## 新机型适配验证清单（仅机型适配 PR 填写）

- **目标机型与后台型号**：（例如：`中兴问天 BE7200 Pro+ / ZXSLC SR7410`）
- **实测固件版本**：（例如：`V1.0.0.7B4.8000`）
- **申请适配级别**：
  - [ ] **Tier 1**（`ZTEPlus-Tool` 冷备 / Telnet / 持久公钥 SSH / 还原原厂）
  - [ ] **`ZTEPlus-Lite (Beta)`**（无 `/Plugin` 软浮点机型：持久 ARMv5 SSH / 轻量面板 / 单槽 `.rpkg`）
  - [ ] **Tier 2**（完整 `ZTEPlus` Web 控制台：加密 DNS / 通用域名过滤 / `.rpkg` 插件 / AI MCP）

### 脱敏真机环境快照

```text
# 请粘贴脱敏后的 uname -a / boardtype / df -h / free -m / iptables -V
# 严禁包含真实 MAC、SN、公网 IP、Wi-Fi 或宽带密码
```

### 真机闭环验收

- [ ] 原厂 `config.bin` 冷备解码与重编码往返校验通过（`byte_identical`）
- [ ] 固化本机公钥 SSH 并自动关闭明文 Telnet，**路由器重启后 SSH 仍自动拉起**
- [ ] 至少实测过一次 **标准卸载或彻底还原原厂**，且原厂 Web / Wi-Fi / 宽带正常恢复
- [ ] （`ZTEPlus-Lite`）`/status` 剩余空间 `≥ 2.50 MiB`、冷启自启正常、两档还原零残留（可选：单槽 `.rpkg` 插件与 `ZTEPlus-Tool` 救援 SSH 校验）
- [ ] （Tier 2）安装 ZTEPlus 后 `:9099` 正常、`/Plugin` 剩余空间 `≥ 2.5 MiB`、加密 DNS 与通用域名过滤正常、重启自启正常、原厂 Wi-Fi 与硬件直连不受影响（可选：`.rpkg` 插件与 `ZTEPlus-Tool` 救援 SSH 校验）
- [ ] 已添加脱敏合成单测（未改动现有 BE5100 基线行为），并同步更新 `docs/COMPATIBILITY.md`（及对应 `docs/devices/<BOARD>.md` 档案）

---

## 隐私与安全自查（所有 PR 必选）

- [ ] 已确认本次提交与描述中**不包含**真实 `config.bin`、原厂 XML、宽带/Wi-Fi 密码、SSH 私钥、个人令牌、真实 MAC 或设备 SN
- [ ] 已确认未引入原厂固件镜像、闭源二进制或第三方转发核心，且 `src/zteplus/go.mod` 保持零第三方依赖
