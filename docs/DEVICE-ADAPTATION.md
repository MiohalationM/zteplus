# 其他中兴路由器机型适配与 PR 规范

本指南面向希望为其他中兴原厂固件路由器添加支持的社区开发者。

**ZTEPlus 工具箱（`ZTEPlus-Tool`）**在核心层已通过 [`companion/core/ztecfg/profile.go`](../companion/core/ztecfg/profile.go) 的 `DeviceProfile` 抽象机型差异；为新机型提交适配 PR 时，不必一口气做完全部功能，可按 **Tier 1 / Tier 2 分级适配** 逐步合并。

> **欢迎使用 AI 辅助适配**：如果你手头有其他中兴路由器真机，可以直接克隆仓库后让支持读取仓库文件的 AI 编程助手加载 **[`skills/zteplus-device-adapt/SKILL.md`](../skills/zteplus-device-adapt/SKILL.md)** 与 **[`AGENTS.md`](../AGENTS.md)**，按第 2 节采集脱敏信息交由 AI 自动分诊并生成 `DeviceProfile` 与脱敏单测，再由你在真机按第 4 节跑通验收并提交 PR。
>
> **实战范本**：可以参考 **[`docs/devices/CASE-STUDY-SR7410.md`](devices/CASE-STUDY-SR7410.md)**（问天 BE7200 Pro+ 从零适配到三层多机型统一架构的完整排坑记录），以及 **[`docs/devices/README.md`](devices/README.md)** 汇总的 6 款已验证真机硬件档案。
>
> **没有开发经验？** 也可以直接提交 [新机型适配申请 Issue](../.github/ISSUE_TEMPLATE/device_adaptation.yml)，填上型号、固件版本和是否方便协助测试即可。

---

## 0. 现有三层多机型架构（为什么大多数新机型改动很小）

经过 **联发科（巡天 BE5100 / SR7100、巡天 BE5100 Pro+ / SR7110、巡天 BE3600 Pro / SR7011 紧凑档、问天 BE6800 Pro+ / SR7310）**、**高通（问天 BE7200 Pro+ / SR7410）** 以及 **32 位软浮点无 `/Plugin`（巡天 AX3000 / ZXHN E2631 Lite Beta）** 多平台真机验证，ZTEPlus 已收敛为三层多机型统一架构，**无需按机型拆多套安装包**：

1. **引导与容器层（`companion/core/ztecfg/profile.go`）**：`DeviceProfile` 声明机型 Key/IV、表名、最低固件版本和部署布局。工具箱默认将压缩包解压至 `tmpfs`，仅为已核验的机型显式设置 `DirectFlashELF: true`，直接从 `/Plugin` 运行 ELF（如 SR7011）。
2. **运行期硬件层（`src/zteplus/internal/hwprofile/`）**：路由器端按 `/proc/capability/boardtype`、内存、`/Plugin` 空间与防火墙版本自动定档（`compact` 256M / `standard` 512M / `pro` 1G / `ultra` 2G+），据此分配运行期内存、规则与缓存配额。运行期定档不会切换部署布局。
3. **差异适配器层（`src/zteplus/internal/wifi/`、`stocktune/` 等）**：已内置 `iw` 与高通 `wlanconfig`/`apstats` 双 Wi-Fi 适配及 `NatPtMapping`/`FWPM` 自动识别；仅当遇到全新无线命令集或不同架构时，才需要按需新增隔离适配器。

---

## 1. 适配分级（降低 PR 门槛）

| 级别 | 支持范围 | 适用场景 | 典型改动 |
| :--- | :--- | :--- | :--- |
| **Tier 1 · 基础工具箱（`tier1_config`，无 `/Plugin` 机型）** | `ZTEPlus-Tool` 原厂 `config.bin` 冷备与往返校验、开关局域网 Telnet、导入纯净 `config.bin` 还原原厂（`/Plugin` 持久 SSH 与完整 ZTEPlus 安装自动前置安全拦截） | 32 位 ARM 软浮点或无独立 `/Plugin` 分区与 `PluginInfo` 自启表、尚未完成 Lite 适配的原厂机型 | 追加 `NoPluginPlatform: true` 的 `DeviceProfile` + 合成单测 + 架构边界档案与兼容性表 |
| **Tier 1 · 工具箱 / SSH 真机验收阶段** | `ZTEPlus-Tool` 原厂 `config.bin` 冷备与往返校验、开关 Telnet、一键固化持久公钥 SSH、关闭静默升级、恢复原厂 | 具备 `/Plugin` 与已核验的自启机制（如 `PluginInfo` 或 `QDCfg`）。档案能力为 `full`，可先验收 SSH，再单独验收 Tier 2 | 追加 `DeviceProfile` + 最小合成单测 fixture + 更新兼容性表 |
| **`ZTEPlus-Lite (Beta)`（`lite_beta`）** | 在 `tier1_config` 基础上增加静态 ARMv5 软浮点 Dropbear 持久 SSH 与隔离驻留 `/status/zteplus-lite` 的 `zteplus-lite-arm5.xz`（`:1055` DoT DNS、≤35,000 条通用域名过滤、`ZTEPLUS_DNS_REDIR` / `ZTEPLUS_DNS6_GUARD` / `ZTEPLUS_LITE_GUARD`、LAN Hosts、WOL、原厂 UU 安全暂停、`:9099` 离线控制台）；**不含 AI MCP 与原厂无线/硬件调优** | 无 `/Plugin` 与 `PluginInfo`、但具备可用 `/status`（安装后余 `≥ 2.50 MiB`）与文本自启挂钩 `/owdptsplugin/bin/owdpts` 的软浮点机型（如巡天 AX3000 / `ZXHN E2631`） | 追加 `NoPluginPlatform: true` + `LitePlatform: true` 的 `DeviceProfile` + 合成单测 + 核验 `dropbear-arm5.xz` / `zteplus-lite-arm5.xz` 双冷启与两档还原 + 档案与兼容表 |
| **Tier 2 · 完整 ZTEPlus 适配（`full`）** | 在 Tier 1 基础上完整安装并稳定运行 ZTEPlus Web 控制台（`:9099`）、加密 DNS / 通用域名过滤、管家工具、`hwprofile`、`stocktune` 与 AI MCP | 具备可持久化 `/Plugin` 空间、ARM64 架构、`iptables 1.4.x` legacy `REDIRECT` + `cgroups` (`memcg`) / `TUN`（**不依赖 `TPROXY`/`nftables`**）与充足内存余量 | 在 Tier 1 基础上核验架构、`/Plugin` 自启与空间预算、`iptables` 版本与内存余量，并按需补充隔离适配器 |

> **提示**：只完成 **Tier 1**（或 **`ZTEPlus-Lite (Beta)`**）的 PR 同样完全欢迎并可直接合并，合并后会在 [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) 中标注为对应级别。

---

## 2. 第一步：在真机采集脱敏信息

在动代码之前，先通过只读命令确认目标路由器的硬件与系统基线（**输出贴到 Issue 或 PR 前务必删除或打码 SN、MAC、公网 IP、宽带账号与 Wi-Fi 密码**）：

> **兼容性提示**：部分中兴高通机型的精简 BusyBox（如 v1.17.2）没有 `head`、`tail` 与 `sed -E`，以下命令已统一改用 `sed -n` 保证可直接执行。

```sh
# 1. 架构、内核与型号标识
uname -a
cat /proc/capability/boardtype 2>/dev/null || true
sed -n '1,20p' /proc/cpuinfo

# 2. 内存与插件分区可用空间
free -m
df -h

# 3. 原厂配置数据库与插件自启表（只读查看，勿把含密码行贴到公开页面）
sendcmd 1 DB p DevInfo 2>/dev/null | sed -n '1,20p'
sendcmd 1 DB p PluginInfo 2>/dev/null || true
sendcmd 1 DB p TelnetCfg 2>/dev/null | grep -viE 'pass|pwd|key' || true

# 4. 防火墙、BusyBox 与多机型能力探测节点（Tier 2 必查）
iptables -V
ip6tables -V 2>/dev/null || true
busybox 2>&1 | sed -n '1,2p'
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
	// 如有别名或无 /Plugin 平台能力标记，按需声明：
	// Aliases:          []string{"E3710P"},
	// NoPluginPlatform: true, // 无 /Plugin 与 PluginInfo（返回 tier1_config）
	// LitePlatform:     true, // 叠加支持 /status/zteplus-lite Beta（返回 lite_beta）
},
```

`DeviceProfile` 提供 `SupportsPluginPlatform()`、`SupportsLitePlatform()` 与 `SupportTier()`（返回 `"full"` / `"lite_beta"` / `"tier1_config"`）供 `ZTEPlus-Tool` 与 CLI 统一判定与引导。

### 3.2 差异化逻辑隔离与 `ZTEPlus-Tool` 全端同步清单

- 优先通过 `DeviceProfile` 字段声明差异（含 `Aliases` 处理内部主板代号如 `E3710P` → `SR7110`，以及同密钥兄弟机型的 `AcceptsKey` 校验）；如需扩展 `workflow`（例如不同持久化目录、不同 `sendcmd` 升级开关字段或不同 SSH 用户名），**必须通过 Profile 字段或运行时探测控制**。
- **同步核对 `ZTEPlus-Tool`（`companion/` 四端共享核心与界面）**：
  - `companion/core/ztecfg/profile.go`（注册档案，`be5100` 保持首位；按需声明 `Aliases`、`NoPluginPlatform`、`LitePlatform`）；
  - `companion/core/localui/ui/index.html`（唯一机型下拉框 `#gateProfile` 的静态兜底项）与 `app.js`（动态按返回的 `profiles` 列表渲染自动识别文案，同步空回退文案；Android 端直接复用同一套 `localui` 与 Go 核心）；
  - `companion/scripts/package-macos-app.sh` 与 `companion/README.md`；
  - 若新增 `lite_beta` 机型：同步核对 `companion/core/workflow/` 中 Lite SSH/守护安装与两档还原逻辑、`dropbear-arm5.xz`（`tools/build_dropbear_arm5.sh`）软浮点兼容性、`zteplus-lite-arm5.xz`（`src/zteplus/cmd/zteplus-lite/`）体积与禁包门禁；
  - `companion/core/localui/backups_test.go`、`companion/core/workflow/` 与 `companion/cmd/zteplus-tool/cli_test.go` 离线单测。
- **路由器端优先走自动能力探测**：如为标准 ARM64 CSP 机型，通常只需按需在 `src/zteplus/internal/hwprofile/hwprofile.go` 核对档位映射、在 `src/zteplus/internal/app/app.go`（`displayModelName`）补充主板代号映射即可，无需新增分支；确有全新无线命令或防火墙表结构时，再在 `src/zteplus/internal/wifi/` 或 `stocktune/` 下做隔离适配器。
- **严禁**修改或破坏现有已验证机型（`be5100` / `sr7011` / `sr7110` / `sr7310` / `sr7410` / `e2631`）的默认行为与既有单元测试。
- **CI 必填项**。每次注册新机型都必须在同一 PR 中同步 [`tools/zte_cfg.py`](../tools/zte_cfg.py) 与 [`docs/devices/profiles-contract.json`](devices/profiles-contract.json)。`tools/test_profile_contract.py` 核对 Go、JSON 与 Python 的全部档案 ID、板号、别名、最低固件、支持级别和自启方式。JSON 仅包含这些公开字段，禁止写入 Key、IV 或设备凭据。同步补充 `tools/test_zte_cfg.py` 离线测试。

### 3.3 编写脱敏单元测试

在 `companion/core/ztecfg/` 中补充或扩展单元测试：
- 验证 `ProfileByID("<new-id>")`、`DefaultProfiles()` 与 `FirmwareSupported(...)` 行为正确。
- 使用**最小合成 XML**（例如只含 `<DB><Tbl name="TelnetCfg">...</Tbl></DB>` 的几行假数据）验证 `Encode` → `Decode` → `EnableLANTelnet` 往返一致。
- **严禁**把真机导出的 `config.bin` 或真实 XML 提交进 `testdata/`。

### 3.4 更新兼容矩阵与文档

在同一个 PR 中同步更新：
- [`docs/COMPATIBILITY.md`](COMPATIBILITY.md)：添加机型行，写明后台型号、实测固件版本、验证级别（Tier 1 或 Tier 2）与注意事项。
- [`README.md`](../README.md)：如已通过真机实测验收，同步加入「支持设备」表。

### 3.5 一分钟开箱：让 AI 编程助手辅助适配

克隆仓库后，可直接把以下提示词发给支持读写仓库文件的 AI 编程助手：

```text
请先阅读仓库里的 AGENTS.md、skills/zteplus-device-adapt/SKILL.md 和 docs/DEVICE-ADAPTATION.md。
我想为一台新的中兴路由器适配 ZTEPlus（目标：先做 Tier 1 / 完整 Tier 2）。
这是我脱敏后的型号、固件版本与真机信息：
<粘贴脱敏后的型号、固件版本及采集输出，切勿包含 config.bin / 密码 / MAC / SN>
请按工作流先判断改动范围（仅加 DeviceProfile 还是需要补 hwprofile/适配器），不要猜测未知密钥或表名；改动后跑通全部离线测试，并给我一份真机验收清单。
```

---

## 4. 第三步：必须完成的真机验证清单

提交新机型适配 PR 时，作者必须在真机上完整跑通所声明 Tier 的验证，并将脱敏摘要贴入 PR 描述：

### Tier 1（工具箱 / SSH）必测项
- [ ] **冷备与往返校验**：`ZTEPlus-Tool` 导出原厂 `config.bin`，解码并重编码通过字节级往返校验（`byte_identical`）。
- [ ] **Telnet → 持久公钥 SSH 闭环**：开启临时 Telnet → 固化本机专属公钥 SSH → 自动关闭明文 Telnet → **重启路由器后** SSH 公钥仍可正常登录。
- [ ] **原厂静默升级检查**：确认升级开关读取与关闭无报错（若机型表结构不同已注明并做安全跳过）。
- [ ] **可逆性验证**：至少实测一次 **还原原厂**（移除 SSH / 关闭 Telnet / 可选恢复冷备 `config.bin`），重启后原厂 Web、Wi-Fi 与宽带均正常恢复。

### `ZTEPlus-Lite (Beta)`（`lite_beta`）必测项
- [ ] **冷备与往返校验**：导出纯净原厂 `config.bin`，通过字节级往返校验（`byte_identical`），且明确拦截 `/Plugin` 安装路径。
- [ ] **ARMv5 软浮点持久 SSH 闭环**：确认 `dropbear-arm5.xz` 部署至 `/status/zteplus-lite/ssh/`、`< 1 KiB` 文本挂钩写入 `/owdptsplugin/bin/owdpts`、锁定 4 项静默升级并关闭明文 Telnet，**冷重启后** SSH 公钥可正常登录，且 `ZTEPlus-Tool` 插件救援 SSH 通道可用。
- [ ] **空间与安全护栏**：安装 `zteplus-lite-arm5.xz` 后 `/status` 剩余空间 `≥ 2.50 MiB`（坏块为 0）；`:1055` 加密 DoT DNS、≤35,000 条通用隐私/恶意/追踪域名过滤、Hosts、WOL、原厂 UU 安全暂停开关、`:9099` 离线控制台及 `ZTEPLUS_DNS_REDIR` / `ZTEPLUS_DNS6_GUARD` / `ZTEPLUS_LITE_GUARD` 均正常生效。
- [ ] **可选单槽 `.rpkg` 冒烟校验**：如验证单槽扩展能力，实测安装极简脚本包或 ARMv5 静态包、冷重启后状态与救援停用/卸载链路正常。
- [ ] **冷启自启与两档零残留还原**：冷重启后 `ZTEPlus-Lite` 自动拉起；`standard` 卸载后保留 Lite SSH；`full` 还原后恢复 4 项静默升级与原厂 UU 状态、清空 `/owdptsplugin/bin/owdpts` 与 `/status/zteplus-lite`、停止 Dropbear 并关闭 Telnet，原厂 Web/Wi-Fi/宽带正常。

### Tier 2（完整 ZTEPlus 控制台，`full`）附加必测项
- [ ] **安装与健康检查**：通过 `ZTEPlus-Tool` 安装 ZTEPlus 后，`:9099` 控制台正常访问，且 `/Plugin` 剩余空间满足安全底线（`≥ 2.5 MiB`）。
- [ ] **加密 DNS、域名过滤与不伤原厂核心体验**：加密 DNS（DoT/DoH）与通用隐私/恶意/追踪域名过滤工作正常；原厂 Wi-Fi、原厂后台、硬件直连均正常工作，关闭 DNS 过滤时全流量走原厂直连。
- [ ] **可选 `.rpkg` 扩展与救援校验**：安装一款官方市场插件（或通过插件 API 创建 `/bin/sh` 脚本服务），核验冷重启自启、`ZTEPlus-Tool` 插件救援 SSH 通道可达、可应急停用/卸载且不拖垮面板。
- [ ] **重启自启与两档可逆还原**：路由器断电/软重启后 ZTEPlus 自动拉起；执行标准卸载（`standard`）后自定义防火墙链清理干净、网络无中断；至少实测一次完整还原（`full`）确认原厂状态干净恢复。

### 可选进阶：原厂官方固件更新、本地只读归档与离线逆向排查（社区非必选）
完成出厂固件的基线适配并汇报验收后，可按需让用户在原厂管理页检查是否有**新版官方固件**（锁定 4 项静默升级开关不影响手动检查更新）：
- 若确认存在新版并完成官方升级，继续复核 **A/B 切槽后 `/Plugin` 与 `PluginInfo` 自启是否无痛续存**、新版 `config.bin` 密钥与往返校验是否不变、MTD 分区与关键 CSP 表（`TelnetCfg` / `PortControl` / `NatPtMapping` / `WLANBase` / 升级表）是否有变化，并将实测固件范围同步写入 `docs/COMPATIBILITY.md` 与机型档案。
- **可选开发者工具建议**：普通社区 PR **完全不需要**提取或逆向原厂固件；若你在适配全新平台时遇到未知 CSP 表名、新无线驱动栈或想在官方升级前后比对系统差异，可选用零依赖脚本 `tools/fw_archive_audit.py` 在本机 `.gitignore` 忽略的 `work/<board>/fw-<ver>/` 目录执行只读流式归档（`pull`）、离线结构扫描（`audit`）与跨版本差分（`diff`）。板号无法识别时需指定 `--board` 或全新、空的 `--out-dir`。无法确认活动槽时会提示并跳过该槽的归档。**严禁将 `work/` 或任何固件镜像、解包文件提交到仓库或附件。**
- **离线优先测试与云端版本直查顺序（推荐）**：对全新待测路由器进行适配时，建议**先全程拔掉 WAN 离线完成**开箱初始化、纯净原厂 `config.bin` 冷备、硬件探针与 Tier 1/2 基线验证，避免静默升级污染出厂基线；**仅在收尾检查官方云端更新时再接入 WAN 联网**，通过原厂管理页或认证会话（跟踪每步响应头 `x_xsrf_token` 更新 `_sessionTOKEN`）调用 `POST /?_type=vueData&_tag=vue_cloudupload_data`（`IF_ACTION=REFRESH&ReqCode=1` → 轮询 `IF_ACTION=GET&DataHasBeenGot=1`）确认是否存在官方新固件。（仅当把待测机**级联在另一台同为 `192.168.5.1` 的中兴主路由下**做双层路由测试时，才需要临时把待测机改到独立 LAN 网段如 `192.168.6.1` 并关闭 EasyMesh，且导入纯净原厂配置前先拔掉 WAN；普通独立路由器的社区适配无需改网段。）

---

## 5. 第四步：运行全套本地测试并提交 PR

```bash
(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

全部通过后提交 PR，并按 [`.github/PULL_REQUEST_TEMPLATE.md`](../.github/PULL_REQUEST_TEMPLATE.md) 勾选验证项。

---

## 6. 隐私与合规自查（提交前必看）

- 确认 PR diff 与附件中**零出现**真实 `config.bin`、明文宽带密码、Wi-Fi 密码、SSH 私钥、真实 MAC 地址或设备 SN。
- 确认未包含任何原厂固件镜像、未授权提取的闭源二进制或敏感凭据。
