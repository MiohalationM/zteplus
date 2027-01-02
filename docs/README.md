# ZTEPlus 文档中心

本目录汇总 **ZTEPlus** 与跨平台独立工具箱 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）** 的使用手册、设备硬件档案、架构设计、API/MCP 契约与版本发布记录。

---

## 按角色快速阅读

| 你想做什么 | 推荐入口 |
| :--- | :--- |
| **新手装机 / 卸载 / 还原原厂** | [`README.md`](../README.md) → [`ZTEPlus 工具箱说明`](../companion/README.md) → [`安装与恢复指南`](INSTALL-AND-RESTORE.md) · [`常见问题解答`](FAQ.md) |
| **进群交流 / 反馈 Bug / 申请新机型** | [`QQ 群规`](QQ-GROUP.md) · [`免责声明`](DISCLAIMER.md) · [`提问与问题反馈`](REPORT.md) · [`新机型适配申请`](ADAPT-REQUEST.md) · [`致谢与赞赏名单`](SPONSORS.md) |
| **查看自己手里的路由器是否支持** | [`兼容性矩阵`](COMPATIBILITY.md) · [`真机硬件档案`](devices/README.md) |
| **为其他中兴路由器提交适配 PR（支持 AI 辅助）** | [`新机型适配与 PR 规范`](DEVICE-ADAPTATION.md) → [`BE7200 Pro+ 实战案例`](devices/CASE-STUDY-SR7410.md) → [`AI 适配技能`](../skills/zteplus-device-adapt/SKILL.md) & [`AGENTS.md`](../AGENTS.md) |
| **让 AI 助手通过 MCP 运维路由器** | [`AI 运维技能手册`](../skills/zteplus-router/SKILL.md) · [`原厂底层联合调优设计`](design/MCP-STOCK-TUNING-DESIGN.md) · [`API 与 MCP 契约`](design/API-CONTRACT.md) |
| **参与前后端或工具箱开发** | [`总体架构设计`](design/ARCHITECTURE-DESIGN.md) · [`五端工具箱架构`](design/COMPANION-ARCHITECTURE.md) · [`密码体系拓扑与引导规范`](design/PASSWORD-TOPOLOGY.md) · [`Web 控制台开发`](../web/README.md) · [`贡献指南`](../CONTRIBUTING.md) |
| **查看架构原则、里程碑与中远期路线图** | [`演进路线图`](ROADMAP.md) · [`插件生态与长期兼容`](design/PLUGIN-ECOSYSTEM.md) · [`双端宿主与授权`](design/PLUGIN-DESIGN.md) · [`RPKG v1`](design/RPKG-V1.md) · [`通用面板、事件与 MCP`](design/CONSOLE-AND-TIMELINE.md) |
| **安装和恢复插件** | [插件 Beta 操作手册](PLUGIN-BETA.md) · [权限预览、独立打开与面板内展示](design/PLUGIN-RISK-AND-UI.md) |
| **复用固件差分、双核调度与压测记录** | [`固件、实机与性能回归`](design/DEVICE-VALIDATION.md) · [`历史实测档案`](devices/README.md) |
| **核查版本变化、GPL 源码与许可证合规** | [`发行说明`](versions/README.md) · [`演进路线图`](ROADMAP.md) · [`可复现构建（SOURCE OFFER）`](../SOURCE-OFFER.md) · [`第三方软件声明`](../THIRD_PARTY_NOTICES.md) |

---

## `docs/` 目录结构

```text
docs/
├── README.md                          # 文档中心索引（本页）
├── INSTALL-AND-RESTORE.md             # 安装、运维与两档复原原厂指南
├── FAQ.md                             # 常见问题解答（选型、工具箱、测速排查与救援）
├── QQ-GROUP.md                        # QQ 群规与群聊交流边界
├── DISCLAIMER.md                      # 免责声明与合规安全边界
├── SPONSORS.md                        # 开发者、社区与赞赏致谢名单（含署名打码规则）
├── REPORT.md                          # 提问前必读与群内 #标签 问题反馈模板
├── ADAPT-REQUEST.md                   # 新机型适配申请指南（可能结果、实测后果与专项免责）
├── COMPATIBILITY.md                   # 路由器机型与五端工具箱兼容性矩阵
├── DEVICE-ADAPTATION.md               # 新机型分级适配规范与脱敏采集命令
├── PLUGIN-BETA.md                     # 插件 Beta 安装、配置、市场与救援手册
├── AUTOMATION.md                      # 健康中心与事件自动化规则说明
├── ROADMAP.md                         # 长期架构原则与演进路线图（v2.4.x / v2.5 .ko / v2.6 ZWRT·OpenWrt）
│
├── devices/                           # 真机硬件档案与适配实战案例（按型号独立归档）
│   ├── README.md                      # 真机硬件横评与架构分层速查表
│   ├── SR7100.md                      # 中兴巡天 BE5100（ZXSLC SR7100）
│   ├── SR7110.md                      # 中兴巡天 BE5100 Pro+（ZXSLC SR7110 / E3710P）
│   ├── SR7115.md                      # 中兴晴天 BE5100 Pro+（ZXSLC SR7115 / E3710P）
│   ├── SR7011.md                      # 中兴巡天 BE3600 Pro（ZXSLC SR7011 · 紧凑档 256M）
│   ├── SR7310.md                      # 中兴问天 BE6800 Pro+（ZXSLC SR7310）
│   ├── SR7410.md                      # 中兴问天 BE7200 Pro+（ZXSLC SR7410）
│   ├── SR7420.md                      # 中兴问天 BE7200 Max（ZXSLC SR7420）
│   ├── SR1010.md                      # 中兴星云 MAX（ZXSLC SR1010 · 纯有线全 2.5G）
│   ├── SR6110.md                      # 中兴巡天 AX3000 Pro+（ZXSLC SR6110 · ZTEPlus-Lite ARM64 Beta）
│   ├── SR6211.md                      # 中兴 AX5400 Pro+（ZXSLC SR6211 · ZTEPlus-Lite ARM64 Beta）
│   ├── E2631.md                       # 中兴巡天 AX3000（ZXHN E2631 · ZTEPlus-Lite Beta）
│   ├── E2633.md                       # 中兴巡天 AX3000（ZXHN E2633 · ZTEPlus-Lite Beta）
│   ├── SR6105.md                      # 中兴晴天墙面路由 AX3000（ZXSLC SR6105 · ZTEPlus-Lite Beta）
│   ├── SR6001T.md                     # 中兴巡天青春版 AX1500（ZXSLC SR6001_T · Tier 1 仅基础工具箱）
│   ├── E2631T.md                      # 中兴巡天 AX3000T（ZXHN E2631_T · Tier 1 仅基础工具箱）
│   ├── CASE-STUDY-SR7410.md           # 问天 BE7200 Pro+ 双阶段适配与三层架构实战案例
│   └── profiles-contract.json         # 机型公开白名单契约（供离线一致性校验）
│
├── design/                            # 总体架构、接口契约与子系统设计
│   ├── ARCHITECTURE-DESIGN.md         # 路由器端总体架构、DNS/过滤数据面与安全护栏
│   ├── COMPANION-ARCHITECTURE.md      # ZTEPlus-Tool 五端统一架构设计
│   ├── API-CONTRACT.md                # HTTP API v1 与 Streamable HTTP MCP 契约
│   ├── PASSWORD-TOPOLOGY.md           # 密码体系拓扑、凭证边界与防混淆引导规范
│   ├── MCP-STOCK-TUNING-DESIGN.md     # Level-3 原厂底层联合调优与双端回滚设计
│   ├── DEVICE-VALIDATION.md           # 固件差异、六机型性能基线、离线回放与补验范围
│   ├── PLUGIN-ECOSYSTEM.md            # 插件身份、能力演进、跨版本兼容与退役规则
│   ├── PLUGIN-DESIGN.md               # 完整版与 Lite 常驻插件、风险授权和恢复验收
│   ├── PLUGIN-RISK-AND-UI.md          # 权限与文件预览、页面声明、脚本授权与隔离
│   ├── RPKG-V1.md                     # RPKG v1/v1.1 插件包、USB 托管、共享运行时与开发工具契约
│   ├── MULTICALL-PLUGIN-BOX-POC.md    # Multi-call 共享运行时 zteplus-box 体积/内存实测与演进方案
│   └── CONSOLE-AND-TIMELINE.md        # 通用控制台、只追加时间线与 AI 运维设计
│
├── versions/                          # 各公开发行版本说明与验证记录
│   └── README.md                      # 版本索引
│
├── assets/                            # Web 控制台与工具箱文档截图素材
└── licenses/                          # 随包分发第三方组件许可证与来源声明（含 LICENSE-musl-MIT.txt）
```

---

## 全仓库文档地图

| 目录 / 文件 | 职责说明 |
| :--- | :--- |
| [`README.md`](../README.md) | 项目总览、核心能力、快速开始、合规声明与支持机型总表 |
| [`AGENTS.md`](../AGENTS.md) | AI 编程助手协作红线、新机型适配 SOP 与提交前门禁命令 |
| [`CONTRIBUTING.md`](../CONTRIBUTING.md) | 贡献方向、开发安全红线、本地检查与 PR 提交流程 |
| [`SOURCE-OFFER.md`](../SOURCE-OFFER.md) | GPL-3.0 对应源码坐标与全平台可复现构建命令 |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | 第三方开源组件清单、版本锁定、哈希与许可证合规说明 |
| [`companion/README.md`](../companion/README.md) | 五端工具箱 `ZTEPlus-Tool`（Win / macOS / Linux / Android / iOS）使用与构建说明 |
| [`web/README.md`](../web/README.md) | 离线 Preact + Vite Web 控制台设计、交互规范与本地开发指南 |
| [`tools/README.md`](../tools/README.md) | 零 pip 依赖 Python 3.10+ 离线核验/只读巡检脚本与静态 Dropbear 可复现构建脚本 |
| [`plugins/README.md`](../plugins/README.md) | 9 款官方独立开源插件（含 `mcast-relay`）与官方统一公共底座（`zteplus-box`）、开发模板及上架指南 |
| [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md) | AI 路由日常排障、加密 DNS / 通用域名过滤、设备管控与原厂硬件调优运维手册 |
| [`skills/zteplus-device-adapt/SKILL.md`](../skills/zteplus-device-adapt/SKILL.md) | AI 辅助新机型三层分诊与全流程适配工作流 |
| [`skills/zteplus-plugin-adapt/SKILL.md`](../skills/zteplus-plugin-adapt/SKILL.md) | 为现有服务选择插件实现方式，检查程序、权限、页面和升级，离线预演双端安装 |
