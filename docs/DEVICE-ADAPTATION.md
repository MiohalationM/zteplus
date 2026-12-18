# 其他中兴路由器机型适配与 PR 规范

本指南面向希望为其他中兴原厂固件路由器添加支持的社区开发者。

**ZTEPlus 工具箱（`ZTEPlus-Tool`）**在核心层已通过 [`companion/core/ztecfg/profile.go`](../companion/core/ztecfg/profile.go) 的 `DeviceProfile` 抽象机型差异；为新机型提交适配 PR 时，不必一口气做完全部功能，可按 **Tier 1 / Tier 2 分级适配** 逐步合并。

> **欢迎使用 AI 辅助适配**：如果你不熟悉 Go 语言但手头有其他中兴路由器真机，可以直接克隆仓库后用 Claude Code、Codex、Cursor 等 AI 助手读取仓库根目录的 **[`AGENTS.md`](../AGENTS.md)** 与本指南，按第 2 节采集脱敏信息交由 AI 生成 `DeviceProfile` 与脱敏单测，再由你在真机按第 4 节跑通验收并提交 PR。
>
> **实战范本**：可以参考 **[`docs/CASE-STUDY-SR7410.md`](CASE-STUDY-SR7410.md)**（问天 BE7200 Pro+ 从零适配到三层多机型统一架构的完整排坑记录）。

---

## 1. 适配分级（降低 PR 门槛）

| 级别 | 支持范围 | 适用场景 | 典型改动 |
| :--- | :--- | :--- | :--- |
| **Tier 1 · 工具箱 / SSH 适配** | `ZTEPlus-Tool` 原厂 `config.bin` 冷备与往返校验、开关 Telnet、一键固化持久公钥 SSH、关闭静默升级、恢复原厂 | 只需要轻量化工具箱管理原厂路由器，或作为 Tier 2 的第一步 | 追加 `DeviceProfile` + 最小合成单测 fixture + 更新兼容性表 |
| **Tier 2 · 完整 ZTEPlus 适配** | 在 Tier 1 基础上完整安装并稳定运行 ZTEPlus Web 控制台（`:9099`）、DNS / 去广告、分流与实用工具 | 路由器具备可持久化插件空间（如 `/Plugin`）、兼容架构与防火墙环境 | 在 Tier 1 基础上核验架构、`/Plugin` 自启与空间预算、`iptables` 引擎与内存余量，并按需补充隔离适配 |

> **提示**：只完成 **Tier 1** 的 PR 同样完全欢迎并可直接合并，合并后会在 [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) 中标注为 `✅ Tier 1（工具箱 / SSH）`。

---

## 2. 第一步：在真机采集脱敏信息

在动代码之前，先通过只读命令确认目标路由器的硬件与系统基线（**输出贴到 PR 前务必删除或打码 SN、MAC、公网 IP、宽带账号与 Wi-Fi 密码**）：

```sh
# 1. 架构、内核与型号标识
uname -a
cat /proc/capability/boardtype 2>/dev/null || true
cat /proc/cpuinfo | head -n 20

# 2. 内存与插件分区可用空间
free -m
df -h

# 3. 原厂配置数据库与插件自启表（只读查看，勿把含密码行贴到公开页面）
sendcmd 1 DB p DevInfo 2>/dev/null | head -n 20
sendcmd 1 DB p PluginInfo 2>/dev/null || true
sendcmd 1 DB p TelnetCfg 2>/dev/null | grep -viE 'pass|pwd|key' || true

# 4. 防火墙、BusyBox 与多机型能力探测节点（Tier 2 必查）
iptables -V
ip6tables -V 2>/dev/null || true
busybox | head -n 2
cat /proc/capability/ethernetmac /proc/capability/portinfo 2>/dev/null || true
ls /sbin/iw /sbin/apstats /sbin/wlanconfig /kmodule/lib 2>/dev/null || true
```

重点确认以下 5 项：
1. **配置容器格式与密钥**：原厂 Web 导出的 `config.bin` 是否为 Type-4 容器，对应的 Key / IV 是什么。
2. **Telnet / 端口控制表名**：XML 中控制局域网 Telnet 的表名是否为 `TelnetCfg` 与 `PortControl`（`ServName=TELNET`）。
3. **静默升级开关表**：原厂自动升级开关是否与 4B8 基线一致（如不同需单独注明，避免误改未知表项）。
4. **插件持久化与自启机制**：是否存在可写 `/Plugin` 分区以及 `PluginInfo` 自启表，重启后 Dropbear SSH 是否能被自动拉起。
5. **Tier 2 专属核验**：CPU 架构（当前 `zteplus.xz` 为静态 ARM64 `aarch64`）、`/Plugin` 扣除安装后是否仍保留 `≥ 2.5 MiB` 安全余量、`iptables` 版本（4B8 基线校验 `iptables 1.4.x` legacy 引擎）。

---

## 3. 第二步：代码改动规范

### 3.1 注册 `DeviceProfile`

在 [`companion/core/ztecfg/profile.go`](../companion/core/ztecfg/profile.go) 的 `defaultProfiles` 中追加新机型条目（保持 `be5100` 在首位作为默认参考机型）：

```go
{
	ID:          "sr7410",                          // 全小写稳定 ID（用于 --profile 参数）
	DisplayName: "中兴问天 BE7200 Pro+（ZXSLC SR7410）", // 界面展示名
	Model:       "BE7200 Pro+ / ZXSLC SR7410",      // 原厂型号标识
	BoardType:   "SR7410",                          // /proc/capability/boardtype
	Keys: []KeyPair{
		{Key: "SR7410Key80748010", IV: "SR7410Iv80748010"},
	},
	ChunkSize:   64 * 1024,
	FirmwareMin: "V1.0.0.7B4.8000",                 // 实测最低可用固件版本
	// 如表名与默认 4B8 不同，显式填写以下可选字段：
	// TelnetTable:             "TelnetCfg",
	// TelnetPortControlTable:  "PortControl",
	// TelnetPortControlServer: "TELNET",
},
```

### 3.2 差异化逻辑隔离原则

- 优先通过 `DeviceProfile` 字段声明差异；如需扩展 `workflow`（例如不同持久化目录、不同 `sendcmd` 升级开关字段或不同 SSH 用户名），**必须通过 Profile 字段或运行时探测控制**。
- **严禁**修改或破坏现有 `be5100`（SR7100）的默认行为与既有单元测试。
- 如果 `tools/zte_cfg.py`（Python 命令行工具）也需要同步支持新密钥，请一并补充到 `tools/zte_cfg.py` 并添加对应单元测试。

### 3.3 编写脱敏单元测试

在 `companion/core/ztecfg/` 中补充或扩展单元测试：
- 验证 `ProfileByID("<new-id>")`、`DefaultProfiles()` 与 `FirmwareSupported(...)` 行为正确。
- 使用**最小合成 XML**（例如只含 `<DB><Tbl name="TelnetCfg">...</Tbl></DB>` 的几行假数据）验证 `Encode` → `Decode` → `EnableLANTelnet` 往返一致。
- **严禁**把真机导出的 `config.bin` 或真实 XML 提交进 `testdata/`。

### 3.4 更新兼容矩阵与文档

在同一个 PR 中同步更新：
- [`docs/COMPATIBILITY.md`](COMPATIBILITY.md)：添加机型行，写明后台型号、实测固件版本、验证级别（Tier 1 或 Tier 2）与注意事项。
- [`README.md`](../README.md)：如已通过真机实测验收，同步加入「支持设备」表。

---

## 4. 第三步：必须完成的真机验证清单

提交新机型适配 PR 时，作者必须在真机上完整跑通所声明 Tier 的验证，并将脱敏摘要贴入 PR 描述：

### Tier 1（工具箱 / SSH）必测项
- [ ] **冷备与往返校验**：`ZTEPlus-Tool` 导出原厂 `config.bin`，解码并重编码通过字节级往返校验（`byte_identical`）。
- [ ] **Telnet → 持久公钥 SSH 闭环**：开启临时 Telnet → 固化本机专属公钥 SSH → 自动关闭明文 Telnet → **重启路由器后** SSH 公钥仍可正常登录。
- [ ] **原厂静默升级检查**：确认升级开关读取与关闭无报错（若机型表结构不同已注明并做安全跳过）。
- [ ] **可逆性验证**：至少实测一次 **还原原厂**（移除 SSH / 关闭 Telnet / 可选回灌冷备 `config.bin`），重启后原厂 Web、Wi-Fi 与宽带均正常恢复。

### Tier 2（完整 ZTEPlus 控制台）附加必测项
- [ ] **安装与健康检查**：通过 `ZTEPlus-Tool` 安装 ZTEPlus 后，`:9099` 控制台正常访问，且 `/Plugin` 剩余空间满足安全底线（`≥ 2.5 MiB`）。
- [ ] **不伤原厂核心体验**：安装后原厂 Wi-Fi、原厂后台、硬件直连均正常工作；关闭代理分流时全流量走原厂直连。
- [ ] **重启自启与可逆卸载**：路由器断电/软重启后 ZTEPlus 自动拉起；执行标准卸载后所有自定义防火墙链清理干净、网络无中断。

---

## 5. 第四步：运行全套本地测试并提交 PR

```bash
cd companion && gofmt -l . && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd ../src/zteplus && gofmt -l . && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd .. && python -m unittest discover -s tools -v
```

全部通过后提交 PR，并按 [`.github/PULL_REQUEST_TEMPLATE.md`](../.github/PULL_REQUEST_TEMPLATE.md) 勾选验证项。

---

## 6. 隐私与合规自查（提交前必看）

- 确认 PR diff 与附件中**零出现**真实 `config.bin`、明文宽带密码、Wi-Fi 密码、SSH 私钥、真实 MAC 地址或设备 SN。
- 确认未包含任何原厂固件镜像、未授权提取的闭源二进制或私人订阅链接。
