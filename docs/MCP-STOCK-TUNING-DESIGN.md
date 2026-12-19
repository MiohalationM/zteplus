# ZTEPlus `v1.1` 规划设计：高级 MCP 原厂底层联合调优与工具箱兜底恢复

> **文档状态**：`v1.1` M1 / M2 / M3 已全量实现落地（路由器端 `internal/stocktune` + 38 工具三级 MCP + `ZTEPlus-Tool` 冷备解锁与 SSH 救援回滚 + Web UI 高级折叠区）  
> **关联文档**：[`docs/ROADMAP.md`](ROADMAP.md)、[`docs/API-CONTRACT.md`](API-CONTRACT.md)、[`docs/DEVICE-PROFILE-SR7100.md`](DEVICE-PROFILE-SR7100.md)、[`docs/DEVICE-PROFILE-SR7410.md`](DEVICE-PROFILE-SR7410.md)、[`docs/COMPANION-ARCHITECTURE.md`](COMPANION-ARCHITECTURE.md)、[`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md)

---

## 1. 背景与目标

在 `v1.0.0` 中，ZTEPlus 已提供 **29 个路由器端 MCP 工具**（18 只读 + 11 可控写）与 **5 个 `ZTEPlus-Tool` 本地工具**，覆盖 DNS、去广告、分流规则、按设备策略、抓包探测与快照回滚。但所有操作仍严格停留在 **ZTEPlus 控制面自身配置**，无法触达中兴原厂系统层（射频、DHCP 静态租约、端口转发、FFE/NPU 与内核运行态参数）。

引入受控的 **原厂底层联合调优（Stock System Tuning）** 后，AI 可真正打通「原厂层 + ZTEPlus 层」闭环，例如：

- **NAS 一条龙就绪**：原厂 DHCP 固定内网 IP → ZTEPlus 自动配置 `nas.lan` 内网域名、WOL 唤醒与 IPv6 动态后缀放行。
- **游戏主机联合调优**：原厂固定 IP + UPnP / 端口映射 → ZTEPlus 设为 `direct_clean` 纯净直连并保持与原厂 UU 加速器共存。
- **Wi-Fi 与吞吐联合诊治**：综合 `iw` 邻区干扰 / 终端 RSSI、FFE/NPU 流表、CPU0/CPU1 中断分布与 `net_probe`，区分代理瓶颈与无线/内核瓶颈，按需安全调优 5G/2.4G 信道频宽或 Conntrack / 中断分布。

### 硬性设计原则

1. **坚决不开放裸 Shell 或任意 `sendcmd` 透传**：所有底层能力必须通过强类型、白名单、参数范围受检的结构化 MCP 工具暴露，彻底防止命令注入与 AI 误改关键分区/凭据。
2. **安全气囊先于写能力**：必须先完成「工具箱强制冷备核验解锁 + 超时失联自动回滚 + 工具箱精确撤销」三道防线，再上线任何原厂写工具。
3. **最大兜底落在 `ZTEPlus-Tool`**：Web 控制台不可绕过冷备单方面开启高危权限；一旦发生异常，`ZTEPlus 工具箱` 始终能够按变更日志精准回滚或用同固件 `config.bin` 彻底还原。
4. **跨机型解耦**：所有底层能力由运行时 `CapabilityProbe` 探测启用，绝不将 SR7100 路径硬编码为全局假设，保障未来多机型平滑适配。

---

## 2. 三层 MCP 权限模型与 `ZTEPlus-Tool` 强制核验解锁

现有 [ai.go](../src/zteplus/internal/server/ai.go) 的权限模型为 `Enabled` + `AllowWrite` 两层；`v1.1` 升级为**三层权限隔离**：

| 权限层级 | 包含能力 | 默认状态 | 开启门槛 | 关闭方式 |
| :--- | :--- | :---: | :--- | :--- |
| **Level 1 · 标准只读** | 现有 18 只读工具 + **新增原厂深度只读遥测** | 开启 AI 后默认启用 | Web 控制台开启 AI 接口 | 随时在 Web 关闭 / 逐项禁用 |
| **Level 2 · 标准写入** | 现有 11 个 ZTEPlus 控制面写工具 | 随读写模式开启 | Web 控制台切换为读写模式 | 随时在 Web 切回只读 / 逐项禁用 |
| **Level 3 · 高级原厂底层调优** | 原厂内核运行时调优 + 白名单 CSP 写工具 | **默认锁定关闭** | **必须经 `ZTEPlus-Tool` 核验冷备与救援通道签发解锁凭证 + Web 独立高级折叠区二次确认** | **随时在 Web 一键紧急熔断关闭**（无需工具箱） |

### 2.1 `ZTEPlus-Tool` 强制核验流程（`AuthorizeStockTuning`）

在 Web 控制台「AI 调试与 MCP → 高级：原厂底层联合调优（折叠区）」点击开启时，若路由器端没有有效的工具箱核验凭证，界面禁止开启并引导用户打开 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）** 执行 **「校验冷备并解锁高级调优」**（CLI 等效命令：`zteplus-tool --cli unlock-stock-tuning`）：

1. **本机冷备真实性核验**
   - 检查本机冷备库是否存在当前路由器、**当前固件版本（`softVersion`）**的已校验 `config.bin` 冷备（须同时通过 `VerifyManifest` 与 `ztecfg.RoundTripVerify`）；
   - 若不存在或固件已升级，工具箱当场自动执行一次原厂 `config.bin` 冷备与校验；
   - **Android 端附加门禁**：因卸载 App 会清空应用内部沙箱，解锁前必须确认用户已通过系统 SAF 至少导出一份当前固件的 `config.bin` 到外部存储或云盘。
2. **救援通道可用性体检**
   - 实测独立 SSH（`/Plugin/ssh32`）可登录且原厂 Web（`:80`）可达，确保“工具箱此刻确实具备救回能力”。
3. **签发固件绑定的解锁凭证**
   - 工具箱通过独立 SSH 通道向路由器写入 `/Plugin/zteplus/config/stock-tuning-attestation.json`（权限 `0600`，仅管理员 Session 与本机守护进程可读，不向 AI 暴露）：
     ```json
     {
       "schema_version": 1,
       "attested_by": "ZTEPlus-Tool v1.1.0",
       "attested_at": "2026-12-18T12:50:00Z",
       "host": "192.168.5.1",
       "profile_id": "be5100",
       "firmware": "V1.0.0.4B8.8000",
       "backup_sha256": "<sha256-of-verified-config.bin>",
       "clean_stock": true,
       "external_exported": true,
       "ssh_verified": true
     }
     ```
4. **自动失效与风险展示规则**
   - **固件变更自动失效**：路由器守护进程每次检查 Level 3 权限时比对 `/proc/zte/verinfo/softVersion` 与 `attestation.firmware`，固件版本号一旦变化，Level 3 自动锁回关闭状态，强制重新冷备新版固件 `config.bin` 后才可重开（杜绝用旧固件冷备回灌新固件）。
   - **显式风险提示**：Web 控制台高级区展示当前绑定的冷备摘要、校验时间与明确风险警告（特别是纯 Wi-Fi 操作时调整无线参数可能导致短暂断连），仍支持**逐个工具独立开关**。

---

## 3. 能力分层、白名单范围与永久红线

### 3.1 新增工具规划（按风险分层）

#### 🟢 A. 原厂深度只读遥测（归属 Level 1，零风险）

| 工具名 | 采集来源（按能力探测） | 用途与脱敏红线 |
| :--- | :--- | :--- |
| `stock_wifi_status` | `iw dev`、`iw station dump`、脱敏无线表 | 展示 2.4G / 5G 当前信道、频宽、发射功率、终端 RSSI / 协商速率 / MCS / 重传率；**严禁返回任何 PSK/密钥** |
| `stock_hardware_perf` | `/proc/zte/sys/ffe/ffeinfo`、`/proc/interrupts`、`/proc/softirqs`、`nf_conntrack_count/max`、`bad_blocks`、`MemAvailable`/`Slab` | 联合定位 FFE/NPU 命中与 slowpath、CPU0/CPU1 中断与 `NET_RX` 偏斜、连接追踪水位与闪存健康 |
| `stock_csp_inspect` | 白名单 `sendcmd 1 DB p <Table>` | 仅允许查询白名单表（`DevInfo`、WAN 状态摘要、LAN/DHCP、静态租约、端口转发/UPnP、`PluginInfo`、升级开关），**字段级强制脱敏**（正则剥离 `Pass/Pwd/Key/Secret/PSK/SN/LOID/PIN/User` 敏感项）并**黑名单屏蔽**危险节点（如 `/proc/zte/ledkey_m/errcount` 流式阻塞节点、`/proc/zte/bbx/*`） |

#### 🟡 B. 内存态运行时调优（归属 Level 3，不写闪存、断电重启归零）

| 工具名 | 可调白名单与硬边界 | 说明 |
| :--- | :--- | :--- |
| `stock_runtime_tune` | `nf_conntrack_max`（限定在当前内存安全区间，如 SR7100 上 `16384..40000`）、conntrack 超时微调、`/proc/irq/*/smp_affinity`（受控白名单 IRQ）、`rps_cpus` / TCP 缓冲上限 | 仅写运行态 sysfs/procfs，不落盘闪存；支持 `dry_run`、`apply`（带自动回滚）与 `reset`（恢复启动基线） |

#### 🔴 C. 白名单持久化 CSP 调优（归属 Level 3，受回滚定时器与变更日志保护）

| 工具名 | 允许调整的白名单项 | 强校验与保护 |
| :--- | :--- | :--- |
| `stock_wifi_tune` | 2.4G / 5G 信道、频宽（如 20/40/80/160 MHz）、发射功率档位、频段引导/双频策略 | 严格校验本地区域合法信道集合；**禁止关闭全部 Wi-Fi、禁止改 SSID/密码**；强制走长窗口自动回滚流程（见 §4） |
| `stock_dhcp_leases` | LAN DHCP 静态 IP 绑定（增删改 MAC ↔ 合法 LAN 子网内 IP） | 校验 IP 位于当前 `br0` 子网且不与网关/广播地址冲突，绝不改动网关地址与子网掩码 |
| `stock_port_forward` | 白名单内网端口转发规则、UPnP 开关 | 严禁将路由器自身管理端口（`:22`/`:23`/`:80`/`:443`/`:9099`）映射到 WAN |
| `stock_system_prefs` | LED 开关/定时熄灯、原厂 QoS 开关等非断连偏好项 | 严格枚举值校验 |
| `stock_tuning_control` | `confirm`（确认生效并落盘）、`cancel`（立即回滚当前待确认事务）、`status`（查看待确认倒计时与累计改动）、`rollback_all`（按 journal 一键还原全部底层调优） | 用于闭环控制所有 Level 3 写操作 |

### 3.2 永久安全红线（即使开启 Level 3 亦永远禁止）

- ❌ **绝不提供**任意 Shell 执行（`sh -c`）、任意命令执行、任意文件读写或未登记的 `sendcmd` 透传；
- ❌ **绝不触碰** `mtd*` 裸分区、bootloader（`mtd1`）、tags（`mtd2`）、Wi-Fi 射频校准 `/wlan/caldata`（`mtd3`）、`/defcfg`（`mtd5`）与 A/B 固件槽切换；
- ❌ **绝不修改** WAN 拨号方式与宽带账号密码、LAN 网段与网关 IP、原厂管理员密码、Wi-Fi 密码或一键关闭全部无线；
- ❌ **绝不放开** WAN 侧管理入口（`TelnetCfg.Wan_Enable`、WAN `:22`/`:23`/`:9099`）；
- ❌ **绝不修改或删除** 原厂 `uu`/`wanchen` 及 `ssh32`/`zteplus` 的 `PluginInfo` 自启行；
- ❌ **绝不向 AI 暴露** 管理员 Session、AI/HA Token、私钥、宽带密码、Wi-Fi PSK 或设备 SN。

---

## 4. 状态感知自适应回滚（Dead-Man's Switch · 零用户参数配置）

与 ZTEPlus 自升级试用期（满 35 秒无异常则自动确认）**方向相反**，底层调优可能引起客户端短暂失联，因此必须采用 **默认超时自动回滚（Fail-Safe Rollback）**：**未收到显式 `confirm` 时，守护进程自动将全部改动写回原值。**

### 4.1 设计原则：由系统实时感知硬件就绪，绝不把“填秒数”推给用户

- **不向用户暴露回滚秒数配置项**：普通用户无从判断“该填 90 秒还是 300 秒”，增加滑块只会制造焦虑。界面上只保留极简动作——**「确认保留」** 与 **「立即撤回」**。
- **不能全局写死固定时长**：未来框架要兼容多款中兴机型，不同芯片与固件重载射频、周边扫描、DFS 雷达检测（CAC）或重建 Mesh 的耗时差异很大；硬编码单一秒数要么在慢机型上误回滚，要么在快机型上白等太久。
- **解法：两阶段状态感知（Readiness-Aware）替代死等倒计时**：

| 阶段 | 守护进程监测目标 | 自适应逻辑 |
| :--- | :--- | :--- |
| **阶段 1 · 硬件/服务就绪等待** | 实时监测被改动子系统的就绪信号（如无线接口 `iw` / `operstate` / `carrier` 重新 UP 并恢复广播、或内核参数写入完成） | **接口尚在重载、扫描或 DFS 静默期时，不消耗用户回连确认时间**；快机型 15 秒即进入阶段 2，慢机型哪怕扫描 90 秒也不会提前误回滚。后台附带隐式安全硬护栏（防止驱动异常永不就绪导致卡死），无需用户关心 |
| **阶段 2 · 客户端回连与确认窗** | 从硬件真正就绪（或非断连项生效）起算，等待原管理会话 / AI 客户端回连并提交 `confirm` | 只要客户端回连并点击/调用 `confirm`，倒计时**立刻结束并 `DB save` 落盘**；若连回失败或到期无人确认，自动写回原值。不同机型仅需在 `DeviceProfile` / 能力探测层声明是否具备射频就绪探针及兜底护栏上限，对用户完全透明 |

> **未落盘前断电即回退**：整个待确认期间**绝不执行 `sendcmd 1 DB save`**。即便发生极端失联且用户不想等待自动回滚，直接断电重启路由器（约 1 分钟）即可立刻回到闪存旧配置。

### 4.2 事务状态机（单事务互斥 + 延迟 `DB save`）

```mermaid
flowchart LR
    A["dry_run 预览<br/>参数校验 + 差异输出"] --> B["apply 执行<br/>记录首次原厂基线到 journal<br/>写运行态（暂不 DB save）"]
    B --> C1["阶段 1：等待硬件/射频就绪<br/>实时探测接口 UP（含防卡死硬护栏）"]
    C1 -->|"接口就绪"| C2["阶段 2：等待回连确认<br/>拒绝并发新底层写入"]
    C1 -->|"护栏超时仍未就绪"| E["自动回滚<br/>按原值写回并恢复射频/内核<br/>恢复原厂可用连接"]
    C2 -->|"随时收到 confirm"| D["commit 落盘<br/>执行 DB save + sync<br/>写入审计与通知"]
    C2 -->|"超时未确认 / 收到 cancel"| E
    C2 -->|"期间断电重启"| F["立即回退<br/>因尚未 DB save 闪存<br/>开机自动回到旧配置"]
```

关键约束：
- **单事务互斥**：同一时刻仅允许存在 1 个 `pending` 调优事务；未 `confirm` 或未回滚前拒绝叠加第二笔底层写入，避免回滚状态互相覆盖。
- **延迟落盘**：白名单 CSP 写入在 `apply` 阶段先不执行 `sendcmd 1 DB save`（仅当 `confirm` 成功到达后才执行 `sendcmd 1 DB save && sync`），确保即便发生极端进程崩溃或断电，重启后也会自动回到闪存旧值。
- **确认令牌**：`apply` 返回一次性 `transaction_id` 与 `confirm_deadline`，Web 控制台顶部同步显示实时倒计时条与「确认保留 / 立即撤销」按钮，用户即便不用 AI 也能在浏览器亲手点确认或撤回。

---

## 5. 变更日志与 `ZTEPlus-Tool` 三层恢复兜底

### 5.1 路由器侧轻量变更日志（`stock-tuning-journal.json`）

落盘位置：`/Plugin/zteplus/config/stock-tuning-journal.json`（总大小上限严格限制 ≤ 32 KiB，仅在 `commit` / `rollback` 时写入，日常零闪存磨损；遵守 `/Plugin ≥ 2.5 MiB` 底线）：

- **`baseline`（首次原厂原值快照）**：对于每个被 Level 3 修改过的 `(domain, table, row, field)` 或 `(sysctl_key)`，**仅首次修改时记录其最原始的原厂值**，后续多次微调绝不覆盖首次原厂基线，保证“一键恢复原厂调优前状态”永远准确。
- **`entries`（最近调优记录）**：保留最近 20 条审计摘要（时间、工具名、旧值 → 新值、状态）。

### 5.2 三层兜底恢复矩阵

| 恢复层级 | 适用场景 | 执行路径 | 是否影响宽带 / Wi-Fi 配置 |
| :--- | :--- | :--- | :---: |
| **L1 · 路由器自救** | 改无线后手机连不上、内核参数导致异常 | 状态感知自动回滚（等射频就绪后再起算确认窗，失联自动撤回）；或未落盘前断电重启立即清除改动；或 Web 控制台一键「还原全部底层调优」 | ❌ 不影响 |
| **L2 · `ZTEPlus-Tool` 精确撤销** | Web 控制台打不开或已 `commit` 的多项调优需要回退 | 工具箱新增 **「撤销底层调优」**（及本地 MCP 工具 `companion_rollback_stock_tuning`）：通过独立 `/Plugin/ssh32`（或免重启复用 Telnet）读取 `stock-tuning-journal.json`（或本机同步保存的副本），逐项恢复 `baseline` 原值 + `DB save` + 重置运行时内核参数 | ❌ 不影响 |
| **L3 · `ZTEPlus-Tool` 终极冷备恢复** | 极端失联（连 SSH/面板均异常，仅原厂 Web `:80` 可达） | 工具箱回灌解锁前已验证且绑定同固件版本的原厂 `config.bin` 冷备，彻底回到初始原厂状态 | ⚠️ 恢复至冷备时刻状态（工具箱显式提示并二次确认） |

> **本机副本同步**：每次在 `ZTEPlus-Tool` 解锁或巡检时，工具箱可将路由器上的 `stock-tuning-journal.json` 镜像一份到本机 `workDir`，避免路由器上该文件意外损坏时失去精确字段回滚依据。

---

## 6. 跨机型能力探测（Capability Probe）

为了与后续其他中兴机型适配（见 [`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md)）保持完全兼容，路由器守护进程在启动时执行一次只读能力探测，生成 `StockCapabilities` 结构（驻留内存）：

- `has_sendcmd`：是否存在可执行 `sendcmd`；
- `has_iw`：是否支持 `iw dev` / `iw station dump`；
- `has_ffeinfo`：是否存在 `/proc/zte/sys/ffe/ffeinfo`；
- `has_conntrack_sysctl`：是否存在 `/proc/sys/net/netfilter/nf_conntrack_max`；
- `wifi_apply_mode`：当前机型修改无线 CSP 后热生效方式（`sendcmd_hot` / `local_web_trigger` / `unsupported`）；
- `csp_tables`：白名单表逐一探活结果。

任何未通过探测的能力会在 MCP 中自动标记为不可用并返回明确的 `unsupported_on_device` 错误，绝不盲目执行不兼容命令。

---

## 7. 分阶段开发里程碑与真机摸底清单

建议在 `v1.1` 内按 **M1 → M2 → M3** 顺序推进，每一阶段均可独立通过离线单测与真机验收：

### 里程碑 M1：只读原厂遥测 + 权限 UI 骨架 + 真机生效机制摸底
- **开发内容**：
  - 实现 `StockCapabilities` 探测与 3 个只读工具：`stock_wifi_status`、`stock_hardware_perf`、`stock_csp_inspect`（含严格脱敏与危险节点黑名单）；
  - AI 权限配置扩展 Level 3 结构体、Web 控制台增加折叠的「高级：原厂底层联合调优」区域与风险说明。
- **M1 必做真机摸底（BE5100 `V1.0.0.4B8.8000`）**：
  1. 实测 `sendcmd 1 DB set` 修改 **Wi-Fi 信道/频宽**、**DHCP 静态租约**、**端口转发** 后，`cspd` 是否热生效；若仅改库不生效，记录原厂本机触发重载的精确机制（且确认不触发 `DB save` 能否临时试运行）；
  2. 实测当前参考机型（BE5100）在固定信道 / 自动信道 / 雷达信道切换期间，`iw dev` / `operstate` / 关联终端状态的变化规律，验证「阶段 1（硬件就绪探测）→ 阶段 2（回连确认窗）」的状态信号是否准确可靠，并确定兜底硬护栏边界；
  3. 实测只读采集白名单表对 `/Plugin` 写入量为 `0 B`、内存增量 `< 2 MiB`。

### 里程碑 M2：安全气囊先落地（工具箱强制核验 + 回滚引擎 + 救援撤销）
- **开发内容**：
  - `companion/` 实现 `AuthorizeStockTuning`（冷备校验 + Android SAF 导出确认 + SSH/Web 体检 + 写入 `stock-tuning-attestation.json`）与 `RollbackStockTuning`（按 journal 精确回滚 + 命令行 `zteplus-tool --cli unlock-stock-tuning` / `zteplus-tool --cli rollback-stock-tuning` + 本地 MCP `companion_rollback_stock_tuning`）；
  - `src/zteplus/` 实现 `stock-tuning-attestation.json` 固件绑定门禁、单事务互斥锁、两阶段状态感知自动回滚引擎（硬件就绪探测 + 回连确认窗 + 防卡死硬护栏，零用户参数）与 `stock-tuning-journal.json`；
  - Web 控制台增加「待确认调优倒计时横幅（支持提前确认/一键撤销）」与「一键还原全部底层调优」。
- **验收门禁**：在离线单测与真机上实测「故意不确认 → 超时自动回滚成功」以及「面板停服后由 `ZTEPlus-Tool` 走 SSH 精确撤销成功」。

### 里程碑 M3：上线白名单联合调优写工具与运维手册
- **开发内容**：
  - 上线 `stock_runtime_tune`、`stock_wifi_tune`、`stock_dhcp_leases`、`stock_port_forward`、`stock_system_prefs`、`stock_tuning_control`；
  - 同步更新 [`docs/API-CONTRACT.md`](API-CONTRACT.md) 与 [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md)（补充联合调优 SOP：先只读摸底 → `dry_run` → 确认窗口提示 → `apply` → 重连后 `confirm` → 复测验证）；
  - 完成全套离线竞态单测（`src/zteplus` + `companion` + `web`）与真机三大闭环（NAS 一条龙、游戏主机调优、5G 信道切换含超时回滚与提前确认）。
