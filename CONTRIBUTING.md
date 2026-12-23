# 参与贡献（Contributing）

感谢你关注 **ZTEPlus** 与 **ZTEPlus 工具箱（`ZTEPlus-Tool`）**！无论是修复 Bug、改进交互、完善文档，还是为其他中兴路由器机型提交适配，都非常欢迎通过 Issue 或 Pull Request 参与。

---

## 1. 贡献方向

- **新机型适配（非常欢迎，支持 AI 辅助）**：为其他中兴原厂插件系路由器补充 `DeviceProfile`、验证冷备 / SSH 固化或完整 ZTEPlus 控制台运行。完整流程与验收标准详见 **[`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md)**，使用 AI 编程助手协作请直接遵循 **[`AGENTS.md`](AGENTS.md)**。
- **跨平台真机实测反馈**：特别是 macOS、Linux、Android 端 `ZTEPlus-Tool` 的真实环境体验与问题修复。
- **Web 控制台 / 路由控制面 / 扩展插件**：性能优化、UI 细节打磨、新 `.rpkg` 插件与自动化测试。

---

## 2. 开发原则与安全红线

1. **零刷机与严格可逆**：所有改动只面向原厂插件空间与可回滚配置，禁止修改原厂只读固件分区或破坏原厂 Wi-Fi 驱动与硬件加速。
2. **路由器端控制面保持纯 Go 标准库零依赖**：`src/zteplus/go.mod` 不引入第三方 `require`（CI 会自动强制校验）。
3. **前端保持轻量体积预算**：构建后总 gzip 体积 `≤ 250 KiB`，单个 JS chunk `≤ 100 KiB`（CI 自动校验）。
4. **严禁破坏现有机型行为**：为新机型适配增加的差异化逻辑必须通过 `DeviceProfile` 字段或显式能力探测开关隔离，不能影响现有巡天 BE5100（ZXSLC SR7100）基线。
5. **隐私与合规红线（一票否决）**：
   - 严禁在 PR、Issue、日志或单测 fixture 中提交真实 `config.bin`、解码后的原始 XML、宽带拨号账号/密码、Wi-Fi 密码、SSH 私钥、真实 MAC 地址或设备 SN。
   - 严禁上传原厂固件镜像或闭源二进制文件；新机型容器加解密参数仅限公开社区已验证或作者自行分析得到的机型通用格式常量。

---

## 3. 提交前本地检查

请在提交 PR 前按改动范围运行对应的测试与格式检查（与 `.github/workflows/ci.yml` 保持一致）：

```bash
# 1. 路由器端控制面（src/zteplus）
(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)

# 2. 跨平台工具箱 ZTEPlus-Tool（companion）
(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)

# 3. Web 控制台前端（web，修改 web/ 后需重新构建同步 src/zteplus/web/dist/）
(cd web && npm ci && npm test && npm run build)

# 4. Python 零依赖维护脚本（tools）
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

---

## 4. 欢迎使用 AI 辅助开发与适配

本仓库提供根目录规范文件 **[`AGENTS.md`](AGENTS.md)**，欢迎使用 Claude Code、Codex、Cursor 等 AI 编程助手协助编写补丁、单测或完成其他中兴路由器的 Tier 1 / Tier 2 适配。使用 AI 辅助提交 PR 时只需满足三条基本要求：

1. 让 AI 先读取并遵守 [`AGENTS.md`](AGENTS.md) 中的架构边界、安全红线与离线测试要求；
2. **由贡献者本人在真机完成必要验证**，并人工复核 diff 与隐私脱敏（切勿把真实 `config.bin`、密码或私密数据交给公开提交）；
3. 在 PR 模板中勾选对应项，方便维护者高效审查。

---

## 5. Pull Request 流程

1. Fork 本仓库并从 `main` 切出清晰的功能/适配分支（如 `feat/device-sr7410`、`fix/dns-probe-timeout`）。
2. 保持单次 PR 聚焦单一目标，提交信息推荐使用 Conventional Commits（如 `feat(ztecfg): add SR7410 device profile`、`fix(web): ...`、`docs: ...`）。
3. 创建 PR 时完整填写 [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) 中的勾选清单。
4. 如为**新机型适配 PR**，请务必对照 [`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md) 附上脱敏真机验证记录，并同步更新 [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) 与 [`README.md`](README.md)。

不会写代码但有其他中兴路由器真机？可以直接使用「[新机型适配申请 / 真机信息反馈](.github/ISSUE_TEMPLATE/device_adaptation.yml)」Issue 模板提交脱敏后的设备信息；日常使用交流与想法讨论也欢迎前往 [GitHub Discussions](https://github.com/MiohalationM/zteplus/discussions)。
