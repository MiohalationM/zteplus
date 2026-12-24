# 离线核验、只读巡检与可复现构建工具（`tools/`）

本目录已收敛为 **无状态离线工具、严格只读巡检脚本与静态 Dropbear 可复现构建脚本**，不再承担路由器日常安装、升级或还原写入：

1. **零 `pip` 依赖的 Python 3.10+ 离线 / 只读工具**：仅使用 Python 标准库（内建纯 Python AES-CBC 与 RFC 8032 Ed25519），用于 `config.bin` 容器解码与往返校验、冷备校验、只读体检、机型契约校验、`.rpkg` 插件离线验签与离线固件结构审计；
2. **静态 Dropbear 可复现构建脚本（Shell）**：用于在 CI 或本机从锁定上游源码复现构建 `dropbear-arm5.xz` 与 `dropbear-arm64.xz`（静态链接 MIT `musl libc`）。

> 路由器安装、开启 Telnet / 固化持久公钥 SSH、关闭静默升级、原地升级与两档还原原厂已全部统一收敛至四端工具箱 **[`ZTEPlus-Tool`](../companion/README.md)**（原命令行安装脚本已退役，避免与工具箱并行维护两套写入门禁）。

---

## 1. Python 离线与只读脚本

对于 SR7420 和 SR7410 等共用容器格式的机型，校验器会结合 `DevInfo` 识别型号。`byte_identical` 与 Go 工具箱采用同一口径，每个压缩块都必须通过解压、长度和 CRC 校验，再用原始压缩块重建容器并逐字节比较。这样可以避免主机 zlib 与 zlib-ng 的压缩差异导致误报。命令行运行 `zte_cfg.py` 会在备份旁生成明文 XML，请妥善保管，勿上传或提交。

| 脚本 | 作用说明 | 读写属性 |
| :--- | :--- | :---: |
| [`zte_cfg.py`](zte_cfg.py) | ZTE Type-4 `config.bin` 容器解码、机型密钥自动识别与字节级往返校验（`byte_identical`） | 本地离线 |
| [`test_profile_contract.py`](test_profile_contract.py) | 离线契约测试：校验 `zte_cfg.py` 与公共白名单契约 [`docs/devices/profiles-contract.json`](../docs/devices/profiles-contract.json) 100% 一致，并只读核对 `companion/core/ztecfg/profile.go` 字段 | 本地离线 |
| [`backup.py`](backup.py) | 路由器完整冷备（`config.bin`、`/Plugin` 归档、`device.json`、`manifest.sha256`） | 只读设备 |
| [`verify_backup.py`](verify_backup.py) | 校验 `backup.py` 产物完整性、Type-4 往返一致性与可选 `--live` SSH 连通性 | 只读 |
| [`health_check.py`](health_check.py) | 严格只读健康与暴露面巡检（零写入 `/Plugin` 与配置库，绝不输出密码/密钥/SN） | 只读 |
| [`verify_rpkg.py`](verify_rpkg.py) | 独立离线校验 `.rpkg` 包结构、清单、ELF 架构与可选 Ed25519 签名（不解压、不执行）：`python3 -I tools/verify_rpkg.py --in pkg.rpkg [--pub author.pub] [--current old.rpkg]` | 本地离线 |
| [`fw_archive_audit.py`](fw_archive_audit.py) | 面向核心维护者的只读固件归档（`pull` 至本地 `.gitignore`d `work/`）与离线逆向结构审计（`audit` / `diff`） | 只读设备 / 本地 |
| [`zsh_run.py`](zsh_run.py) | 经局域网 Telnet 批量执行只读/调试命令的辅助脚本 | 视命令 |
| [`aes_pure.py`](aes_pure.py) / [`ed25519_pure.py`](ed25519_pure.py) | 纯标准库 AES-128/192/256 CBC 与 RFC 8032 Ed25519 实现（零第三方依赖基础库） | 内部库 |

---

## 2. 可复现构建脚本（与 `SOURCE-OFFER.md` 对齐）

| 脚本 | 构建产物 | 适用平台 |
| :--- | :--- | :--- |
| [`build_dropbear_arm64.sh`](build_dropbear_arm64.sh) | `companion/core/workflow/assets/dropbear-arm64.xz`（静态 `aarch64-linux-musl` Dropbear 2026.94 + `musl libc`，纯 LZMA2 + CRC32） | 精简 BusyBox 无 `/lib/ld-linux.so.3` 的 ARM64 机型（如 `SR7011`） |
| [`build_dropbear_arm5.sh`](build_dropbear_arm5.sh) | `companion/core/workflow/assets/dropbear-arm5.xz`（静态 `arm-linux-musleabi` 软浮点 Dropbear 2026.94 + `musl libc`，零 VFP/NEON） | 无 `/Plugin` 的 32 位软浮点老机型（如 `E2631` `ZTEPlus-Lite Beta`） |

---

## 3. 运行离线单元测试

本目录全部测试 **100% 离线**（严禁访问真实路由器或外网）：

```bash
python3 -m unittest discover -s tools -v
```
