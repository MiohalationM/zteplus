# AGENTS.md — AI 编程助手协作与新机型适配规范

本仓库（**ZTEPlus** & **ZTEPlus 工具箱 `ZTEPlus-Tool`**）明确欢迎开发者使用 AI 编程助手（如 Claude Code、Codex、Cursor、Windsurf、Antigravity 等）参与功能开发、问题排查，尤其是**其他中兴路由器机型的适配 PR**。

在修改代码或协助用户适配新机型前，请先阅读并严格遵守本文件规定的架构边界、安全红线与验证流程。

---

## 1. 仓库结构与硬性架构边界

```text
src/zteplus/      # 路由器端 Go 控制面（纯 Go 标准库零第三方依赖，内嵌 web/dist/）
web/              # Preact + Vite 离线 Web 控制台（构建输出至 src/zteplus/web/dist/）
companion/        # 可独立使用的四端工具箱 ZTEPlus-Tool（独立 go.mod：zteplus-companion）
tools/            # 零 pip 依赖 Python 3.10+ 维护恢复脚本与 meow-rs 构建脚本
plugins/          # .cpk 扩展插件模板
skills/           # AI 技能手册（路由运维 zteplus-router / 新机型适配 zteplus-device-adapt）
docs/             # 安装恢复、机型适配规范、架构设计、API 契约与兼容矩阵
```

修改代码时必须守住以下 **硬性红线（CI 自动门禁或 PR 一票否决）**：

1. **零刷机、严格可逆**：绝不修改原厂只读固件/内核分区，绝不破坏原厂 Wi-Fi 驱动与 FFE/NPU 硬件加速；路由器侧扩展仅驻留原厂 `/Plugin` 与内存 `tmpfs`（`/var/run/zteplus`），日常零闪存磨损，写入 `/Plugin` 后必须保证剩余空间 `≥ 2.5 MiB`（`2,621,440 B`）。
2. **`src/zteplus/go.mod` 严格零第三方依赖**：禁止向 `src/zteplus/go.mod` 引入任何第三方 `require`（第三方依赖仅允许存在于 `companion/go.mod` 且保持最小化）。
3. **前端体积预算与产物同步**：`web/` 零外链脚本/字体，构建后 `src/zteplus/web/dist/` 总 gzip 体积必须 `≤ 250 KiB`、单个 JS chunk 必须 `≤ 100 KiB`。改动 `web/src/` 后必须运行 `npm test && npm run build` 同步提交 `src/zteplus/web/dist/`。
4. **不破坏既有 BE5100 基线**：所有新增机型逻辑必须通过 `DeviceProfile` 字段或显式运行时探测隔离，严禁改变 `be5100`（ZXSLC SR7100，`V1.0.0.4B8.8000+`）的默认行为或破坏既有测试。
5. **保留向后兼容的内部标识符**：对外中文统一称呼为 **`ZTEPlus 工具箱`**（发行产物与英文名 **`ZTEPlus-Tool`**，CLI **`zteplus-tool`**，勿使用「伴侣」称呼）；同时保持既有本机目录（`WorkDir: ZTEPlus`、`ProfileDir: ZTEPlus-Tool`）、Go module `zteplus-companion`、Android `applicationId`、MCP 服务端名与 `companion_*` 工具 ID 不变，避免破坏老用户数据与客户端配置。
6. **全部自动化测试必须 100% 离线**：严禁在任何 Go / JS / Python 单测中连接真实路由器或外网敏感目标。
7. **隐私与合规绝对红线（一票否决）**：
   - 严禁在代码、测试 fixture、文档、日志或 PR 描述中提交真实 `config.bin`、解码后的原始 XML、宽带拨号账号/密码、Wi-Fi 密码、SSH 私钥、AI/HA 令牌、真实 MAC 地址或设备 SN。
   - 严禁提交原厂固件镜像、闭源二进制或个人代理节点/订阅信息；公共文档与文案保持客观中立，避免拉踩第三方固件或使用敏感表述。

---

## 2. AI 辅助新路由器机型适配流程（重点）

如果用户希望你协助为另一款中兴原厂固件路由器做适配，请严格按以下步骤执行，**切忌臆造密钥、表名或跳过真机核验**：

### 第 1 步：先读关键源码与规范
修改任何文件前，先阅读：
- `skills/zteplus-device-adapt/SKILL.md`（AI 新机型适配标准工作流与三层架构分诊清单）
- `docs/DEVICE-ADAPTATION.md`（完整 Tier 1 / Tier 2 适配规范与采集命令）
- `docs/CASE-STUDY-SR7410.md`（BE7200 Pro+ 真机双阶段适配与三层多机型架构实战案例）
- `docs/COMPATIBILITY.md`（现有兼容性矩阵）
- `companion/core/ztecfg/profile.go`、`keys.go`、`telnet.go`、`container.go`
- `companion/core/workflow/device.go`、`backup.go`、`ssh.go`、`restore.go`
- 如同步支持 Python CLI：阅读 `tools/zte_cfg.py` 与 `tools/tests/`

### 第 2 步：确定适配分级并采集脱敏真机信息
- 先与用户确认目标级别：
  - **Tier 1（推荐第一步）**：适配 `ZTEPlus-Tool` 独立工具箱（原厂 `config.bin` 冷备与字节级往返校验、开关 Telnet、一键固化持久公钥 SSH、关闭静默升级、一键还原原厂）。
  - **Tier 2（完整套件）**：在 Tier 1 基础上完整适配 ZTEPlus Web 控制台（需核验 CPU 架构、`/Plugin` 可用空间与自启机制、`iptables` 版本、内存余量）。
- 指导用户运行 `docs/DEVICE-ADAPTATION.md` §2 的只读采集命令，并**明确提醒用户粘贴输出前删除/打码 SN、MAC、公网 IP、宽带账号与 Wi-Fi 密码，绝不要直接发真实 `config.bin`**。
- **禁止猜测参数**：Type-4 容器 Key/IV、表名（`TelnetCfg` / `PortControl` 等）、固件最低版本、升级开关表名必须来自公开社区已验证资料或用户真机实测结果；不确定的项先让用户在真机验证，不要硬猜。

### 第 3 步：最小化、隔离式实现改动
1. **注册 `DeviceProfile`**：在 `companion/core/ztecfg/profile.go` 的 `defaultProfiles` 追加新机型条目（**保持 `be5100` 始终在首位**）。
2. **差异隔离**：优先通过 `DeviceProfile` 字段声明表名、密钥、块大小与能力差异；如需扩展 `workflow`（如不同持久化路径、升级开关字段或 SSH 用户名），必须以 Profile 字段或运行时能力探测驱动，绝不写死影响 `be5100` 的分支。
3. **保持安全门禁完整**：绝不为了“先跑通”而绕过先备份再写入（`ErrBackupRequired`）、往返校验（`byte_identical`）、先验 SSH 后关 Telnet、`/Plugin ≥ 2.5 MiB` 空间底线或原厂 `uu`/`wanchen` 保护。
4. **编写脱敏合成单测**：在 `companion/core/ztecfg/`（及必要时的 `companion/core/workflow/`、`tools/`）补充最小合成 XML 单元测试，覆盖 `ProfileByID`、`FirmwareSupported`、`Encode` → `Decode` → `EnableLANTelnet` 往返一致性。**绝不提交真实路由器导出的 `config.bin` 或真实 XML**。
5. **同步更新文档**：更新 `docs/COMPATIBILITY.md`；仅在用户完成真机验收后，才在 `README.md` 标记为「✅ 真机验证」。

### 第 4 步：交付用户进行真机闭环验证
AI 无法直接替代真机验证。在代码与本地测试全绿后，请向用户输出清晰的 **真机测试步骤**（对照 `docs/DEVICE-ADAPTATION.md` §4）：
- Tier 1：冷备与往返校验 → 开启临时 Telnet → 固化公钥 SSH 并关闭明文 Telnet → **重启路由器后 SSH 仍可登录** → 至少实测一次还原原厂且原厂 Web/Wi-Fi/宽带正常。
- Tier 2（如适用）：安装 ZTEPlus 后 `:9099` 正常、`/Plugin` 余量 `≥ 2.5 MiB`、原厂 Wi-Fi 与直连正常、重启自启正常、标准卸载干净无断网。
- 提醒用户在提交 PR 时按 `.github/PULL_REQUEST_TEMPLATE.md` 完整勾选检查项（可勾选「使用了 AI 辅助开发/适配」）并再次自查脱敏。

---

## 3. 提交前必跑检查命令（与 CI 对齐）

按改动范围运行对应命令，确保全部零告警通过后再提交或交付：

```bash
# 1. 路由器控制面（src/zteplus）
cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...

# 2. 跨平台工具箱 ZTEPlus-Tool（companion）
cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
bash -n companion/scripts/*.sh

# 3. Web 控制台（修改 web/ 时必跑，自动同步 src/zteplus/web/dist/）
cd web && npm test && npm run build

# 4. Python 维护恢复脚本（tools）
python -m unittest discover -s tools -v
```
