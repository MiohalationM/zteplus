import { existsSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path/posix'
import { JSDOM } from 'jsdom'
import MarkdownIt from 'markdown-it'
import cjkFriendly from 'markdown-it-cjk-friendly'
import highlight from 'highlight.js'
import { renderMermaidSVG } from 'beautiful-mermaid'
import GithubSlugger from 'github-slugger'
import { devices, escape, github, icon, layout, qqGroupNumber, source, type SearchItem } from './shared.ts'

interface DocEntry {
  file: string
  title: string
  summary?: string
  nested?: boolean
}

interface DocGroup {
  name: string
  glyph: string
  shelf: 'guide' | 'dev'
  defaultOpen?: boolean
  nestedLabel?: string
  entries: DocEntry[]
}

const groups: DocGroup[] = [
  {
    name: '开始使用',
    glyph: 'book-open',
    shelf: 'guide',
    defaultOpen: true,
    entries: [
      { file: 'docs/README.md', title: '文档中心' },
      { file: 'README.md', title: '产品介绍', summary: '核心能力、零刷机架构与安全边界总览' },
      { file: 'docs/INSTALL-AND-RESTORE.md', title: '安装与恢复', summary: '手机/电脑冷备、开 SSH、装面板与两档还原原厂' },
      { file: 'docs/FAQ.md', title: '常见问题解答', summary: '选型档位、安装拦截、恢复原厂后测速异常与应急救援速查' },
      { file: 'companion/README.md', title: 'ZTEPlus 工具箱', summary: '全平台独立工具箱用法、备份校验与救援功能' },
      { file: 'docs/AUTOMATION.md', title: '健康中心与自动化', summary: '异常上传告警、定时动作与事件推送配置' },
    ],
  },
  {
    name: '社区与反馈',
    glyph: 'message-square-text',
    shelf: 'guide',
    defaultOpen: true,
    entries: [
      { file: 'docs/QQ-GROUP.md', title: 'QQ 群规', summary: '群聊边界、禁止 @群主/管理员规则与隐私保护红线' },
      { file: 'docs/DISCLAIMER.md', title: '免责声明', summary: '非官方开源按现状声明、合规范围与操作风险自担' },
      { file: 'docs/REPORT.md', title: '提问与问题反馈', summary: '提问前自检、群内 #标签 一键复制模板与脱敏诊断包导出' },
      { file: 'docs/ADAPT-REQUEST.md', title: '新机型适配申请', summary: '适配可能结果、真机实测后果与风险、专项免责及申请模板' },
      { file: 'docs/SPONSORS.md', title: '致谢与赞赏名单', summary: '代码贡献者、插件作者、社区测试者与赞赏名单（含署名打码规则）' },
    ],
  },
  {
    name: '支持机型',
    glyph: 'router',
    shelf: 'guide',
    defaultOpen: true,
    nestedLabel: `单机硬件实测档案（${devices.length} 款）`,
    entries: [
      { file: 'docs/COMPATIBILITY.md', title: '兼容性矩阵', summary: '核对路由器型号、最低固件版本与支持档位' },
      { file: 'docs/devices/README.md', title: '硬件档案总览', summary: '芯片、内存、闪存与无线方案横向对照' },
      ...devices.map(
        (d): DocEntry => ({
          file: `docs/devices/${d.code}.md`,
          title: d.name,
          nested: true,
        }),
      ),
    ],
  },
  {
    name: '插件与 AI',
    glyph: 'sparkles',
    shelf: 'guide',
    defaultOpen: true,
    entries: [
      { file: 'docs/PLUGIN-BETA.md', title: '插件安装与救援', summary: '通过市场或本地包安装插件，含 USB 外置存储、配置配方恢复与一键救援' },
      { file: 'skills/zteplus-router/SKILL.md', title: 'AI 运维与 MCP 接入', summary: '3 步接入 AI 客户端，只读诊断与授权调优路由器' },
      { file: 'plugins/README.md', title: '官方插件与打包上架', summary: '9 款 MIT 官方插件、官方统一公共底座（zteplus-box）与社区市场发布指南' },
      { file: 'docs/versions/README.md', title: '版本发行记录', summary: '查看 v2.4.8 / v2.4.7 / v2.4.6 / v2.4.5 / v2.4.4 / v2.4.3 / v2.4.2 / v2.4.1 / v2.4.0 / v2.3.9 / v2.3.8 / v2.3.7 / v2.3.6 / v2.3.5 / v2.3.3 / v2.3.2 / v2.3.1 / v2.3.0 / v2.2.0 / v2.1.0 / v2.0.5 / v2.0.4 / v2.0.3 / v2.0.2 / v2.0.1 / v2.0.0 更新亮点与升级建议' },
    ],
  },
  {
    name: '插件开发与契约',
    glyph: 'blocks',
    shelf: 'dev',
    entries: [
      { file: 'skills/zteplus-plugin-adapt/SKILL.md', title: 'AI 辅助封装插件', summary: '免编译 Lua 5.1 / 微工具、静态二进制与网页封装为 .rpkg 插件的完整指南' },
      { file: 'docs/design/RPKG-V1.md', title: 'RPKG v1 / v1.1 / v1.2 契约', summary: '清单字段、统一公共底座与 Lua 沙箱、设备页插槽、plugins:read、USB 外置存储与登录态契约' },
      { file: 'docs/design/MULTICALL-PLUGIN-BOX-POC.md', title: '多调用公共组件', summary: 'zteplus-box 实测体积与 PSS 内存对比及轻量版演进方案' },
      { file: 'docs/design/PLUGIN-ECOSYSTEM.md', title: '生态与长期兼容', summary: '插件身份、签名信任、版本演进与兼容策略' },
      { file: 'docs/design/PLUGIN-DESIGN.md', title: '宿主设计', summary: '完整版多插件与 Lite 单槽隔离、重启与恢复机制' },
      { file: 'docs/design/PLUGIN-RISK-AND-UI.md', title: '权限与自定义界面', summary: '同源反代、界面 SDK、权限预览与只读 MCP 暴露' },
    ],
  },
  {
    name: 'AI 与接口契约',
    glyph: 'code-xml',
    shelf: 'dev',
    entries: [
      { file: 'docs/design/MCP-STOCK-TUNING-DESIGN.md', title: '原厂调优与回退', summary: 'Level-3 无线/硬件底层联合调优与超时自动回滚' },
      { file: 'docs/design/API-CONTRACT.md', title: 'API 与 MCP 契约', summary: 'HTTP API v1 与 Streamable HTTP MCP 工具定义' },
      { file: 'docs/design/CONSOLE-AND-TIMELINE.md', title: '控制台与时间线', summary: '只追加操作时间线、审计日志与事件模型' },
    ],
  },
  {
    name: '新机型适配',
    glyph: 'cpu',
    shelf: 'dev',
    entries: [
      { file: 'docs/DEVICE-ADAPTATION.md', title: '新机型适配规范', summary: '分级适配标准、脱敏只读采集命令与 PR 流程' },
      { file: 'skills/zteplus-device-adapt/SKILL.md', title: 'AI 辅助适配机型', summary: '三层架构分诊与 AI 协助适配新中兴路由器' },
      { file: 'docs/devices/CASE-STUDY-SR7410.md', title: 'BE7200 Pro+ 实战', summary: 'SR7410 双阶段真机适配与问题排查全记录' },
      { file: 'docs/design/DEVICE-VALIDATION.md', title: '真机与性能回归', summary: '多核 CPU0 解锁压测、固件差分与复测口径' },
    ],
  },
  {
    name: '架构、贡献与归档',
    glyph: 'history',
    shelf: 'dev',
    entries: [
      { file: 'CONTRIBUTING.md', title: '贡献指南', summary: '仓库红线、离线门禁与 PR 提交要求' },
      { file: 'docs/design/ARCHITECTURE-DESIGN.md', title: '总体架构', summary: '路由器控制面、DNS/过滤引擎与零闪存磨损设计' },
      { file: 'docs/design/COMPANION-ARCHITECTURE.md', title: '工具箱架构', summary: '全平台统一核心、冷备校验与离线恢复流程' },
      { file: 'docs/design/PASSWORD-TOPOLOGY.md', title: '密码体系与防混淆', summary: '四套独立密码与三类令牌边界、防串填与找回指引' },
      { file: 'web/README.md', title: 'Web 控制台', summary: 'Preact + Vite 离线构建与体积预算规范' },
      { file: 'tools/README.md', title: '离线核验与只读巡检', summary: '零 pip 依赖 Python 校验脚本与静态 Dropbear 构建' },
      { file: 'docs/versions/v2.4.9.md', title: 'v2.4.9 发行说明', summary: '修复面板与官网在线演示深色模式切不回浅色、ZTEPlus-Lite 0.2.6-beta 新增一键清空订阅（#82）、修复工具箱旧版 ThinkLua 识别与登录分支误判（#102）并补全英文 README（PR #103）' },
      { file: 'docs/versions/v2.4.8.md', title: 'v2.4.8 发行说明', summary: '新增晴天 BE5100 Pro+ 完整版与巡天 AX3000 E2633 轻量增强实机验证、解耦版前端外观/壁纸底座与精简视图（#96）、插件市场内嵌下架清单、手机端工具箱单私钥导出与外置持久备份目录，修复桥接体检误报（#95）与 DNS 日志悬停抖动（#98）' },
      { file: 'docs/versions/v2.4.7.md', title: 'v2.4.7 发行说明', summary: '修复高负载测速实时网速 2:1 拍频锯齿（直读机型切换纯 direct 模式、其余机型按原厂实际刷新周期归一化）、修复短弹窗拉长与移动端弹窗底栏裁切等全控制台 UI 巡检问题，网速单位切换改用统一下拉组件' },
      { file: 'docs/versions/v2.4.6.md', title: 'v2.4.6 发行说明', summary: '全机型硬件交换芯片测速适配（修复 BE5100、星云 MAX 等 PPPoE + FFE 下载与今日流量翻倍）、网速单位可选（默认固定 Mbps / MB/s / 自动）、按设备累计流量手动清空（#89）、WAN 统计起点说明（#88）与 Mesh 原厂离线区分' },
      { file: 'docs/versions/v2.4.5.md', title: 'v2.4.5 发行说明', summary: '外网流量拆分物理上限钳制（#86）、IPv6 放行 30 秒自愈、ZTEPlus-Lite 0.2.5-beta 冷启动自动拉取广告订阅、512M 插件内存池与日志轮转加固及工具箱带清单冷备 ZIP / 私钥迁移' },
      { file: 'docs/versions/v2.4.4.md', title: 'v2.4.4 发行说明', summary: '强烈推荐更新：修复开机阻塞原厂服务约 1 分钟与 APP 重启不拨号（#71）、面板重启服务/路由器、USB 插件执行缓存自动回收、今日 WAN 流量持久化、Mesh 子路由备注同步与 ZTEPlus-Lite 0.2.4-beta' },
      { file: 'docs/versions/v2.4.3.md', title: 'v2.4.3 发行说明', summary: '按设备外网流量拆分开关、路由器面板添加到主屏幕、重映射网口原厂丝印、工具箱平滑升级停服轮询与维护锁加固及轻量版插件切换提示修复' },
      { file: 'docs/versions/v2.4.2.md', title: 'v2.4.2 发行说明', summary: '高上传中性提示与单设备忽略、系统更新合并三档并支持自选周一至周日、社区插件第三方标识与首次安装确认、BE7200 Max 运行中换 WAN 口流量跟随与工具箱未登记机型保护' },
      { file: 'docs/versions/v2.4.1.md', title: 'v2.4.1 发行说明', summary: '定时自动升级（每天/每 3 天/每周日与自定义时段）、DNS 日志拦截排行、OTA 快速切源与优先直连 GitHub、晴天 AX3000（SR6105）Lite Beta 初步支持、iOS 17 Safari 弹窗修复、盲插 WAN 统计修复与工具箱登录修复' },
      { file: 'docs/versions/v2.4.0.md', title: 'v2.4.0 发行说明', summary: 'Full/Lite/Web 全栈体积与内存瘦身、ZTEPlus-Lite 0.2.3-beta、多端密码防混淆与原厂密码仅保存模式、BE6800 Pro+ 4B8 同源底包冷备修复、DoH 失效重连、本地时区跨天与 6 小时流量均速修复' },
      { file: 'docs/versions/v2.3.9.md', title: 'v2.3.9 发行说明', summary: '纯内存遥测与异常快照、33 工具只读 MCP 一键体检、工具箱自动发现与接错口提示、跨主机密码隔离、NAS 防误报 PCDN 及插件只读接口扩展' },
      { file: 'docs/versions/v2.3.8.md', title: 'v2.3.8 发行说明', summary: '原厂设备备注同步、30 天分 MAC 流量账本与导出、GitLab/CNB 官方多源自动容灾、ZTEPlus-Lite 0.2.2-beta 时区与清理修复、SSH 多 IP 与诊断升级' },
      { file: 'docs/versions/v2.3.7.md', title: 'v2.3.7 发行说明', summary: '原厂 DNS 恢复自愈、AP/桥接模式 SSH 开机换 IP 自动重绑、设备连接数与估算速率修复、Lite DoH 256M 长稳加固与排障脱敏摘要升级' },
      { file: 'docs/versions/v2.3.6.md', title: 'v2.3.6 发行说明', summary: '联网设备有线口号/Wi-Fi 频段/Mesh 所属节点展示、插件市场官方加速与手动查更新、开放社区公共组件底座、工具箱局域网高速固化 SSH 及多项社区稳定性修复' },
      { file: 'docs/versions/v2.3.5.md', title: 'v2.3.5 发行说明', summary: 'AI 原厂网页接口（:80）MCP 控制、iOS 未签名 IPA 工具箱、AX5400 Pro+ / 星云 MAX 首次开 SSH 稳定性修复、USB 插件双向迁移与增量日志归档' },
      { file: 'docs/versions/v2.3.3.md', title: 'v2.3.3 发行说明', summary: 'AX5400 Pro+ 轻量版 ARM64 适配、设备手动选图标、内置过滤规则多线回退与错误诊断、ZTEPlus-Lite 0.2.1-beta' },
      { file: 'docs/versions/v2.3.2.md', title: 'v2.3.2 发行说明', summary: 'EasyMesh 子路由状态展示、双 WAN 分出口 DNS 与独立测速、系统页自动检查更新、升级内存临时放宽、兼容 Fake-IP 与旧版 SSH 红灯修复' },
      { file: 'docs/versions/v2.3.1.md', title: 'v2.3.1 发行说明', summary: '在线升级空间预检与醒目报错、远程访问加载过渡与资源缓存、侧边栏零闪烁、插件根证书注入与官方插件加速' },
      { file: 'docs/versions/v2.3.0.md', title: 'v2.3.0 发行说明', summary: '新增星云 MAX、AX3000 Pro+、AX3000T 与 AX1500 适配、双 WAN 实时流量、USB 配置同步、256M 过滤门槛优化与全栈稳定性修复' },
      { file: 'docs/versions/v2.2.0.md', title: 'v2.2.0 发行说明', summary: '侧栏远程访问入口、公共组件联动安装与原位空间清理、RPKG v1.2 plugins:read 与红灯/冷启动稳定性修复' },
      { file: 'docs/versions/v2.1.0.md', title: 'v2.1.0 发行说明', summary: 'RPKG v1.1 共享运行时与薄壳、USB 外置存储（Beta）、备份插件配方与多源镜像加速' },
      { file: 'docs/versions/v2.0.5.md', title: 'v2.0.5 发行说明', summary: '插件市场 v2 分类筛选、弱网自动断点续传、一键取消下载与 USB 扩展微标预留' },
      { file: 'docs/versions/v2.0.4.md', title: 'v2.0.4 发行说明', summary: '修复出厂坏块误拦、接入 dl.zteplus.org 首选加速与插件下载进度条' },
      { file: 'docs/versions/v2.0.3.md', title: 'v2.0.3 发行说明', summary: '工具箱排障报告升级、移动端抗断流与报错修复、OTA tmpfs 自动回收' },
      { file: 'docs/versions/v2.0.2.md', title: 'v2.0.2 发行说明', summary: '插件复用宿主通知中心桥接与国内下载加速分流' },
      { file: 'docs/versions/v2.0.1.md', title: 'v2.0.1 发行说明', summary: 'SR7420 适配、宿主 DNS 桥与按网段接管' },
      { file: 'docs/versions/v2.0.0.md', title: 'v2.0.0 发行说明', summary: '完整套件、插件 Beta、AI MCP 与多机型基线' },
      { file: 'docs/versions/v2.0.0-validation.md', title: 'v2.0.0 验证记录', summary: '离线门禁、体积数据与分机型实机验收清单' },
      { file: 'docs/design/V2-FEATURE-REVIEW.md', title: '基础功能评估', summary: '家庭网络核心功能取舍与合规边界复核' },
      { file: 'docs/ROADMAP.md', title: '演进路线图', summary: '阶段里程碑与后续规划' },
    ],
  },
]

function route(file: string) {
  if (file === 'README.md') return '/docs/overview/'
  const slug = file
    .replace(/^docs\//, '')
    .replace(/(README|SKILL)\.md$/, '')
    .replace(/\.md$/, '/')
  return '/docs/' + slug.toLowerCase()
}

const pages = groups.flatMap((g) =>
  g.entries.map((entry) => ({
    file: entry.file,
    title: entry.title,
    summary: entry.summary || '',
    group: g.name,
    shelf: g.shelf,
    path: route(entry.file),
  })),
)

const md = new MarkdownIt({ html: true, linkify: false }).use(cjkFriendly)
const headings = 'h1,h2,h3,h4,h5,h6'

// Older snapshots also index CI-only fixtures in the plugin catalogue. Derive their
// names from the catalogue metadata without ever walking their directories.
const fixtures = new Set([
  ...[...source('README.md').matchAll(/双架构样例 \[`([\w-]+)`\]/g)].map((m) => m[1]),
  ...[...source('plugins/README.md').matchAll(/^\| \[([\w-]+)\/\].*?\| 双架构 CI 契约回归样例/gm)].map(
    (m) => m[1],
  ),
])

function prepare(file: string) {
  let text = source(file).replace(/^---\r?\n[\s\S]*?\n---\r?\n/, '')
  if (file === 'README.md') text = text.replace(/<p>[\s\S]*?<\/p>/, '')
  if (file.startsWith('docs/versions/') && file !== 'docs/versions/README.md' && !/^# /m.test(text)) {
    text = text.replace(/^##/gm, '#')
  }
  for (const id of fixtures) {
    if (!text.includes(id)) continue
    text = text
      .replace(/^### [^\n]+公开样例 [^\n]+ 的独立实机记录[^]*?(?=^## )/m, '')
      .replace(/^# \d[.)] (离线验证家庭服务在线监测|参考样例一键离线验证).*$/gm, '')
      .split('\n')
      .flatMap((line) => {
        if (!line.includes(id)) return [line]
        if (/^(\||- |\s+- |>|<a |bash |这两项检查)/.test(line)) return []
        if (/^(go run|python3 )/.test(line)) return [line.replaceAll(id, 'my-plugin')]
        if (line.startsWith('**首个公开样例')) return []
        return [
          line
            .split(/(?<=。)(?!\*\*)|(?<=。\*\*)/)
            .filter((sentence) => !sentence.includes(id))
            .join(''),
        ]
      })
      .join('\n')
  }
  return text
}

function resolveURL(file: string, url: string) {
  if (url.startsWith('#')) return url
  // Rewrite repository blob links that point to rendered docs so readers stay inside zteplus.org.
  const repoBlobPrefix = github + '/blob/main/'
  if (url.startsWith(repoBlobPrefix)) {
    const [rel, fragment] = decodeURIComponent(url.slice(repoBlobPrefix.length)).split('#')
    const page = pages.find((p) => p.file === rel)
    if (page) return page.path + (fragment ? '#' + fragment : '')
    return url
  }
  if (/^https?:\/\//.test(url)) return url
  const [ref, fragment] = decodeURIComponent(url).split('#')
  let target = join(dirname(file), ref)
  // Release notes are also rendered at the repository root on GitHub.
  if (!existsSync('../' + target) && existsSync('../' + ref)) target = ref
  if (target === '.github/ISSUE_TEMPLATE/device_adaptation.yml')
    return github + '/issues/new?template=device_adaptation.yml'
  const page = pages.find((p) => p.file === target)
  if (page) {
    const anchor = fragment === '01-前端构建契约' ? '0-快速开始前端开发者' : fragment
    return page.path + (anchor ? '#' + anchor : '')
  }
  if (target.startsWith('docs/assets/')) return target.slice(4)
  if (target === 'web/src/mark.svg') return '/assets/mark.svg'
  if (!existsSync('../' + target)) throw new Error(`${file}: missing target ${target}`)
  return `${github}/${statSync('../' + target).isDirectory() ? 'tree' : 'blob'}/main/${target}${fragment ? '#' + fragment : ''}`
}

const alertMeta: Record<string, [string, string, string]> = {
  NOTE: ['note', 'info', '说明'],
  TIP: ['tip', 'lightbulb', '提示'],
  IMPORTANT: ['important', 'sparkles', '重要'],
  WARNING: ['warning', 'triangle-alert', '注意'],
  CAUTION: ['caution', 'octagon-alert', '警示'],
}

const englishSkills: Record<
  string,
  { heading: string; intro: string; steps: [string, string][]; rawLabel: string }
> = {
  'skills/zteplus-router/SKILL.md': {
    heading: '3 步把家里的路由器接入 AI 助手（MCP）',
    intro:
      '下方英文原文是写给 AI 编程助手（Claude Desktop、Cursor、Codex、Antigravity 等）阅读的 Skill 规范。普通用户只需按下面 3 步开启即可直接用自然语言排障和调优：',
    steps: [
      ['在路由器开启 MCP', '打开 ZTEPlus Web 控制台「AI 与 MCP」页，开启只读 MCP 服务并复制配置（默认只读，写入操作需逐项授权）。'],
      ['把地址配进 AI 客户端', '按面板展示的 Streamable HTTP 地址或通过 ZTEPlus-Tool 代理接入你的 AI 客户端。'],
      ['导入下方 Skill 规范（可选）', '在 AI 控制台直接点「复制 Skill」，或把下方英文手册放到 AI 的 skills 目录，让 AI 按安全规范自动排查网络与调优。'],
    ],
    rawLabel: 'AI Agent 技能规范原文（English · 供 AI 客户端加载）',
  },
  'skills/zteplus-device-adapt/SKILL.md': {
    heading: '3 步用 AI 辅助适配一台新的中兴路由器',
    intro:
      '下方英文原文是面向 AI 编程助手的机型适配工作流 Skill。你不需要手工通读全文，直接把下面 3 步交给你的 AI 助手即可：',
    steps: [
      ['先核对规范并脱敏采集', '先看中文《新机型适配规范》，按只读命令采集目标机型的脱敏硬件信息（切勿粘贴 SN/MAC/密码/真实 config.bin）。'],
      ['把本 Skill 交给 AI 助手', '复制下方英文 Skill 或在本地克隆 ZTEPlus 仓库，让 Claude Code / Codex / Cursor 自动读取 skills/zteplus-device-adapt/SKILL.md。'],
      ['离线验通后真机验收提 PR', 'AI 按三层架构补齐机型档案和离线单测后，在真机跑完冷备、SSH、安装与还原实测即可提交 PR。'],
    ],
    rawLabel: 'AI 新机型适配工作流原文（English · 供 AI 编程助手加载）',
  },
}

function renderDocsHub(search: SearchItem[]): { html: string; toc: string; description: string } {
  const verifiedCount = devices.filter((d) => d.verified).length
  const quickCards: [string, string, string, string][] = [
    ['rocket', '第一次安装', '从原厂冷备、开 SSH 到两档还原原厂', '/docs/install-and-restore/'],
    ['router', '核对机型与固件', `已支持 ${devices.length} 款机型（${verifiedCount} 款真机实测）`, '/docs/compatibility/'],
    ['circle-help', '常见问题解答', '安装超时、恢复掉速排查、桥接与应急救援', '/docs/faq/'],
    ['message-square-text', '群规与问题反馈', 'QQ 群规、免责声明与 #标签 一键复制模板', '/docs/report/'],
    ['sparkles', '接入 AI 运维', '通过 MCP 用自然语言诊断网络与调优', '/docs/skills/zteplus-router/'],
    ['blocks', '安装与开发插件', '热加载插件使用、救援与 RPKG v1 封装', '/docs/plugin-beta/'],
  ]

  const guideItems = groups
    .filter((g) => g.shelf === 'guide')
    .flatMap((g) => g.entries.filter((e) => e.file !== 'docs/README.md' && !e.nested))

  const devGroups = groups.filter((g) => g.shelf === 'dev')

  const html = `<article class="prose doc-hub">
    <h1>ZTEPlus 文档中心</h1>
    <p class="hub-lead">面向自有中兴原厂路由器的安装手册、机型硬件档案、插件生态与架构规范。先从下方常用入口出发，或直接搜索关键词。</p>
    <button type="button" class="hub-search" data-search>
      ${icon('search')}<span>搜索 ${pages.length} 篇文档、机型型号、错误提示或命令…</span><kbd>⌘ K</kbd>
    </button>
    <div class="doc-paths">${quickCards
      .map(
        ([glyph, label, hint, url]) =>
          `<a href="${url}">${icon(glyph)}<div><strong>${label}</strong><span>${hint}</span></div>${icon('chevron-right')}</a>`,
      )
      .join('')}</div>

    <h2 id="user-guides">使用指南<a class="hash" aria-label="链接到本节" href="#user-guides">#</a></h2>
    <p class="hub-sub">给路由器机主准备的日常操作手册——从装机冷备、机型核对到插件与 AI 运维。</p>
    <div class="hub-grid">${guideItems
      .map(
        (e) =>
          `<a class="hub-card" href="${route(e.file)}"><strong>${escape(e.title)}</strong><span>${escape(e.summary || '')}</span></a>`,
      )
      .join('')}</div>

    <h2 id="dev-specs">开发者与技术规范<a class="hash" aria-label="链接到本节" href="#dev-specs">#</a></h2>
    <p class="hub-sub">面向插件作者、新机型适配贡献者与架构审查者。左侧栏底部可随时展开全部 ${pages.length} 篇技术档案。</p>
    <div class="hub-dev-grid">${devGroups
      .map(
        (g) => `<section class="hub-dev-card">
          <h3>${icon(g.glyph)}${escape(g.name)}</h3>
          <ul>${g.entries
            .slice(0, 5)
            .map((e) => `<li><a href="${route(e.file)}">${escape(e.title)}</a></li>`)
            .join('')}</ul>
        </section>`,
      )
      .join('')}</div>
  </article>`

  const toc = [
    '<a class="h2" href="#user-guides">使用指南</a>',
    '<a class="h2" href="#dev-specs">开发者与技术规范</a>',
  ].join('')

  search.push({
    path: '/docs/',
    title: '文档中心',
    group: '开始使用',
    section: '',
    body: 'ZTEPlus 文档中心 使用指南 开发者与技术规范 安装与恢复 常见问题解答 FAQ QQ 群规 免责声明 问题反馈 兼容性矩阵 插件安装与救援 AI 运维 新机型适配申请',
  })

  return {
    html,
    toc,
    description: 'ZTEPlus 文档中心：安装与恢复手册、支持机型与固件矩阵、插件开发与 AI MCP 运维指南。',
  }
}

function renderArticle(page: (typeof pages)[number], search: SearchItem[]) {
  const { file, title, group, path } = page
  const rawMd = prepare(file)
  const doc = JSDOM.fragment(md.render(rawMd))

  // Retain only clean static markup and rewrite links/assets.
  for (const el of doc.querySelectorAll('*')) {
    if (
      !/^(H[1-6]|A|P|IMG|PRE|CODE|UL|LI|OL|HR|BR|BLOCKQUOTE|STRONG|EM|S|TABLE|THEAD|TBODY|TR|TH|TD|B|SUB|DIV|DETAILS|SUMMARY|PICTURE|SOURCE)$/.test(
        el.tagName,
      )
    ) {
      el.replaceWith(el.textContent)
      continue
    }
    for (const { name, value } of [...el.attributes]) {
      if (['src', 'href', 'srcset'].includes(name)) {
        el.setAttribute(name, resolveURL(file, value))
      } else if (!['id', 'alt', 'start', 'class', 'media'].includes(name)) el.removeAttribute(name)
    }
  }

  // Convert <picture> with prefers-color-scheme media queries into [data-theme]-aware image pairs.
  for (const pic of [...doc.querySelectorAll('picture')]) {
    const darkSrc = pic.querySelector('source[media*="dark"]')?.getAttribute('srcset')
    const lightImg = pic.querySelector('img')
    if (darkSrc && lightImg) {
      const lightSrc = lightImg.getAttribute('src') || ''
      const alt = lightImg.getAttribute('alt') || ''
      const wrap = pic.ownerDocument.createElement('span')
      wrap.className = 'theme-picture'
      wrap.innerHTML = `<img loading="lazy" class="theme-img-light" src="${escape(lightSrc)}" alt="${escape(alt)}"><img loading="lazy" class="theme-img-dark" src="${escape(darkSrc)}" alt="${escape(alt)}">`
      pic.replaceWith(wrap)
    }
  }

  for (const img of doc.querySelectorAll('img')) img.loading = 'lazy'

  // Convert bare image links inside docs into lightbox zoom buttons so readers never jump to raw .png.
  for (const link of [...doc.querySelectorAll('a[href]')]) {
    const href = link.getAttribute('href') || ''
    const onlyImg =
      link.children.length === 1 &&
      link.firstElementChild?.tagName === 'IMG' &&
      link.textContent.trim() === ''
    if (onlyImg && /\.png(\?.*)?$/i.test(href)) {
      const img = link.firstElementChild!
      const alt = img.getAttribute('alt') || '文档截图'
      const btn = link.ownerDocument.createElement('button')
      btn.setAttribute('type', 'button')
      btn.className = 'shot doc-shot'
      btn.setAttribute('data-zoom', '')
      btn.setAttribute('aria-label', `放大查看${alt}`)
      btn.append(img)
      link.replaceWith(btn)
      continue
    }

    const label = link.textContent.trim()
    const destination = pages.find((p) => href === p.path)
    if (destination && /\.(md|MD)$/.test(label)) link.textContent = destination.title
    if (/^https?:\/\//.test(href)) {
      link.classList.add('ext-link')
      link.setAttribute('target', '_blank')
      link.setAttribute('rel', 'noopener noreferrer')
    }
  }

  // Clean repository-path suffixes from rendered H1 (e.g. "（docs/devices/）").
  const h1 = doc.querySelector('h1')
  if (h1) {
    h1.textContent = h1.textContent.replace(/\s*[（(][^）)]*\/[^）)]*[）)]\s*$/, '').trim()
  }

  // Transform GitHub Alert blockquotes (> [!NOTE|TIP|IMPORTANT|WARNING|CAUTION]) into semantic callouts.
  for (const bq of [...doc.querySelectorAll('blockquote')]) {
    const firstP = bq.querySelector(':scope > p')
    if (!firstP) continue
    const match = firstP.innerHTML.match(/^\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*(?:<br\s*\/?>|\r?\n)?\s*/i)
    if (!match) continue
    const [tone, glyph, label] = alertMeta[match[1].toUpperCase()]
    firstP.innerHTML = firstP.innerHTML.slice(match[0].length)
    if (!firstP.textContent.trim() && !firstP.children.length) firstP.remove()
    const callout = bq.ownerDocument.createElement('div')
    callout.className = `callout callout-${tone}`
    callout.innerHTML = `<div class="callout-title">${icon(glyph)}<span>${label}</span></div>`
    while (bq.firstChild) callout.append(bq.firstChild)
    bq.replaceWith(callout)
  }

  // Render Markdown task-list checkboxes (- [x] / - [ ]) cleanly instead of raw brackets.
  for (const li of doc.querySelectorAll('li')) {
    const html = li.innerHTML
    const taskMatch = html.match(/^(\s*(?:<p>)?)\s*\[([ xX])\]\s+/)
    if (!taskMatch) continue
    const done = taskMatch[2].toLowerCase() === 'x'
    const prefix = taskMatch[1]
    li.classList.add('task-item', done ? 'is-done' : 'is-todo')
    li.parentElement?.classList.add('task-list')
    const box = `<span class="task-box" aria-label="${done ? '已完成' : '待验证'}">${done ? icon('check') : ''}</span>`
    li.innerHTML = prefix + box + html.slice(taskMatch[0].length)
  }

  // Collapse verbose opening metadata blockquotes (>360 chars) into a clean single-layer disclosure.
  const openingBQ = doc.querySelector('h1 + blockquote')
  if (openingBQ) {
    const chars = (openingBQ.textContent || '').replace(/\s+/g, ' ').trim().length
    if (file === 'docs/INSTALL-AND-RESTORE.md' || chars > 360) {
      const more = openingBQ.ownerDocument.createElement('details')
      more.className = 'doc-meta'
      const summaryLabel =
        file === 'docs/INSTALL-AND-RESTORE.md' ? '适用机型、使用范围与安装限制' : '文档状态、适用边界与配套索引'
      more.innerHTML = `<summary>${icon('info')}<span>${summaryLabel}</span>${icon('chevron-down')}</summary>`
      const body = openingBQ.ownerDocument.createElement('div')
      body.className = 'doc-meta-body'
      while (openingBQ.firstChild) body.append(openingBQ.firstChild)
      more.append(body)
      openingBQ.replaceWith(more)
      if (file === 'docs/INSTALL-AND-RESTORE.md') {
        more.insertAdjacentHTML(
          'beforebegin',
          '<p class="doc-lead">仅用于自有零售路由器。请先<a href="/devices/">核对机型与固件</a>，使用原厂管理员密码在局域网内操作，并单独保存冷备。</p>',
        )
      }
    }
  }

  // Clean raw <br> right after <summary> inside repository <details> blocks.
  for (const summary of doc.querySelectorAll('details > summary')) {
    let next = summary.nextSibling
    while (next && ((next.nodeType === 3 && !next.textContent?.trim()) || (next.nodeType === 1 && (next as Element).tagName === 'BR'))) {
      const toRemove = next
      next = next.nextSibling
      toRemove.parentNode?.removeChild(toRemove)
    }
  }

  // Build headings, anchors, right-hand TOC, and search index.
  const slugger = new GithubSlugger()
  const toc: string[] = []
  let item: SearchItem = { path, title, group, section: '', body: '' }
  for (const el of doc.children) {
    if (el.matches(headings)) {
      const label = el.textContent.trim()
      el.id = slugger.slug(label)
      if (el.tagName === 'H1') continue
      search.push(item)
      item = { path: path + '#' + el.id, title, group, section: label, body: '' }
      if (el.matches('h2,h3'))
        toc.push(`<a class="${el.localName}" href="#${escape(el.id)}">${escape(label)}</a>`)
      el.insertAdjacentHTML(
        'beforeend',
        `<a class="hash" aria-label="链接到本节" href="#${escape(el.id)}">#</a>`,
      )
    } else item.body += ' ' + el.textContent.replace(/\s+/g, ' ').trim()
  }
  search.push(item)

  // Wrap tables & code blocks (plus dual light/dark Mermaid diagrams).
  let figure = 0
  for (const el of doc.querySelectorAll('pre,table')) {
    const wrapper = el.ownerDocument.createElement('div')
    wrapper.className = el.tagName === 'PRE' ? 'code-block' : 'table-scroll'
    if (el.tagName === 'TABLE') {
      const cols = el.querySelector('tr')?.children.length || 0
      if (cols >= 5) wrapper.classList.add('is-wide')
    }
    el.replaceWith(wrapper)
    if (el.tagName === 'PRE') {
      const language = el.firstElementChild?.className.replace('language-', '') || 'text'
      const code = el.querySelector('code')!
      if (language === 'mermaid') {
        const stem = '/assets/' + path.split('/').filter(Boolean).join('-') + '-' + ++figure
        const srcCode = code.textContent.replace(/^flowchart LR/, 'flowchart TD')
        const lightSvg = renderMermaidSVG(srcCode, {
          bg: '#f8fbfa',
          fg: '#142622',
          accent: '#007253',
          surface: '#e5f7f0',
          padding: 20,
        }).replace(/@import[^\n]+/g, '')
        const darkSvg = renderMermaidSVG(srcCode, {
          bg: '#171f20',
          fg: '#e8f3f1',
          accent: '#41d6a7',
          surface: '#14352c',
          padding: 20,
        }).replace(/@import[^\n]+/g, '')
        writeFileSync('dist' + stem + '.svg', lightSvg)
        writeFileSync('dist' + stem + '-dark.svg', darkSvg)
        const details = el.ownerDocument.createElement('details')
        details.className = 'diagram-source'
        details.innerHTML = '<summary>查看图表源码</summary>'
        wrapper.replaceWith(details)
        details.append(wrapper)
        details.insertAdjacentHTML(
          'beforebegin',
          `<button type="button" data-zoom class="diagram" aria-label="放大查看${escape(title)}流程图"><img class="theme-img-light" src="${stem}.svg" alt="${escape(title)}流程图"><img class="theme-img-dark" src="${stem}-dark.svg" alt="${escape(title)}流程图"></button>`,
        )
      } else if (highlight.getLanguage(language)) {
        code.innerHTML = highlight.highlight(code.textContent, { language }).value
      }
      wrapper.innerHTML = `<div class="code-bar"><span>${escape(language)}</span><button type="button" data-copy>${icon('copy')}<span>复制</span></button></div>`
    }
    wrapper.append(el)
  }

  // Extract a clean meta description from the first meaningful paragraph.
  let desc = `${title} · ${group} | ZTEPlus 文档中心`
  const firstLead = [...doc.querySelectorAll('p')].find((p) => (p.textContent || '').trim().length >= 24)
  if (firstLead) {
    const clean = firstLead.textContent!.replace(/\s+/g, ' ').trim()
    desc = clean.length > 140 ? clean.slice(0, 139) + '…' : clean
  }

  // Add Chinese 3-step human onboarding card above English Agent Skill playbooks.
  const skillMeta = englishSkills[file]
  if (skillMeta) {
    const skillBody = doc.ownerDocument.createElement('div')
    skillBody.className = 'skill-body'
    skillBody.setAttribute('lang', 'en')
    const firstH1 = doc.querySelector('h1')
    const nodesAfterH1: Node[] = []
    let cur = firstH1 ? firstH1.nextSibling : doc.firstChild
    while (cur) {
      nodesAfterH1.push(cur)
      cur = cur.nextSibling
    }
    for (const node of nodesAfterH1) skillBody.append(node)

    const guide = doc.ownerDocument.createElement('section')
    guide.className = 'skill-guide'
    guide.innerHTML = `
      <div class="skill-guide-head">
        <span class="skill-pill">${icon('sparkles')}中文快速上手</span>
        <button type="button" class="skill-copy-btn" data-copy-raw>${icon('copy')}<span>复制 Skill 原文</span></button>
      </div>
      <h2>${escape(skillMeta.heading)}</h2>
      <p>${escape(skillMeta.intro)}</p>
      <ol class="skill-steps">${skillMeta.steps
        .map(([stepTitle, stepDesc]) => `<li><strong>${escape(stepTitle)}</strong><span>${escape(stepDesc)}</span></li>`)
        .join('')}</ol>
      <textarea class="sr-only" readonly aria-hidden="true" tabindex="-1">${escape(rawMd)}</textarea>`

    const divider = doc.ownerDocument.createElement('div')
    divider.className = 'skill-divider'
    divider.innerHTML = `<span>${escape(skillMeta.rawLabel)}</span>`

    doc.append(guide, divider, skillBody)
    desc = skillMeta.intro
  }

  const article = doc.ownerDocument.createElement('article')
  article.className = 'prose'
  article.append(doc)
  return { html: article.outerHTML, toc: toc.join(''), description: desc }
}

function renderSidebar(currentFile: string) {
  const renderGroup = (g: DocGroup) => {
    const hasCurrent = g.entries.some((e) => e.file === currentFile)
    const open = g.defaultOpen || hasCurrent
    const topEntries = g.entries.filter((e) => !e.nested)
    const nestedEntries = g.entries.filter((e) => e.nested)
    const nestedHasCurrent = nestedEntries.some((e) => e.file === currentFile)

    const links = topEntries
      .map(
        (e) =>
          `<a href="${route(e.file)}"${e.file === currentFile ? ' aria-current="page"' : ''}>${escape(e.title)}</a>`,
      )
      .join('')

    const nestedBlock = nestedEntries.length
      ? `<details class="side-sub"${nestedHasCurrent ? ' open' : ''}>
          <summary>${escape(g.nestedLabel || '更多档案')}${icon('chevron-down')}</summary>
          <div class="side-sub-links">${nestedEntries
            .map(
              (e) =>
                `<a href="${route(e.file)}"${e.file === currentFile ? ' aria-current="page"' : ''}>${escape(e.title)}</a>`,
            )
            .join('')}</div>
        </details>`
      : ''

    return `<details class="side-group"${open ? ' open' : ''}>
      <summary><span class="side-glabel">${icon(g.glyph)}${escape(g.name)}</span>${icon('chevron-down')}</summary>
      <div class="side-links">${links}${nestedBlock}</div>
    </details>`
  }

  const guideHtml = groups.filter((g) => g.shelf === 'guide').map(renderGroup).join('')
  const devHtml = groups.filter((g) => g.shelf === 'dev').map(renderGroup).join('')

  return `<div class="side-shelf">
    <div class="side-shelf-label">使用指南</div>
    ${guideHtml}
  </div>
  <div class="side-shelf side-shelf-dev">
    <div class="side-shelf-label">开发者与技术规范</div>
    ${devHtml}
  </div>`
}

export function buildDocs(search: SearchItem[], write: (path: string, html: string) => void) {
  pages.forEach((page, i) => {
    const { path, title, group, file } = page
    const rendered = i === 0 ? renderDocsHub(search) : renderArticle(page, search)
    const { html, toc, description } = rendered
    const sidebar = renderSidebar(file)

    const pager = [pages[i - 1], pages[i + 1]]
      .map((p, n) => {
        if (!p) return '<span></span>'
        const crossGroup = p.group !== group ? ` · ${p.group}` : ''
        const dir = n ? `下一篇${crossGroup} →` : `← 上一篇${crossGroup}`
        return `<a href="${p.path}"><small>${escape(dir)}</small>${escape(p.title)}</a>`
      })
      .join('')

    const crumbs =
      i === 0
        ? `<div class="crumbs"><span aria-current="page">文档中心</span></div>`
        : `<div class="crumbs"><a href="/docs/">文档中心</a>${icon('chevron-right')}<span>${escape(group)}</span>${icon('chevron-right')}<span aria-current="page">${escape(title)}</span></div>`

    const docFooter = `<footer class="doc-footer">
      <p class="doc-footer-thanks">感谢每一位以任何形式参与 ZTEPlus 建设的人，无论你的名字是否出现在贡献者列表中，你都是这个开源生态的一部分。</p>
      <span>独立开源社区项目，与中兴通讯无关联。按 GPL-3.0 原样提供，请先冷备并自担风险。</span>
      <nav aria-label="文档页脚导航">
        <a href="/download/">下载工具箱</a>
        <a href="/devices/">支持机型</a>
        <a href="/docs/faq/">常见问题</a>
        <a href="/docs/report/">问题反馈</a>
        <a href="/docs/disclaimer/">免责声明</a>
        <a href="/docs/sponsors/">致谢与赞赏</a>
        <button type="button" class="footer-link" data-open="qq-group">QQ 交流群 ${qqGroupNumber}</button>
        <button type="button" class="footer-link" data-open="sponsor">赞赏支持</button>
        <a href="${github}/blob/main/LICENSE">GPL-3.0</a>
        <a href="${github}">GitHub</a>
      </nav>
    </footer>`

    const main = `<div class="doc-tools">
      <button type="button" data-open="sidebar" data-drawer-title="文档导航" data-drawer-side="left">${icon('panel-left')}文档导航</button>
      ${toc ? `<button type="button" data-open="outline" data-drawer-title="本页目录" data-drawer-side="right">本页目录${icon('list')}</button>` : ''}
    </div>
    <div class="doc-layout${toc ? '' : ' no-toc'}">
      <nav class="side" id="sidebar" aria-label="文档导航">${sidebar}</nav>
      <div class="article">
        ${crumbs}
        ${html}
        <div class="edit-links"><a href="${github}/edit/main/${file}" target="_blank" rel="noopener noreferrer">${icon('pencil')}编辑此页</a><a href="${github}/blob/main/${file}" target="_blank" rel="noopener noreferrer">查看源码${icon('arrow-up-right')}</a></div>
        <nav class="pager" aria-label="相邻文档">${pager}</nav>
        ${docFooter}
      </div>
      ${toc ? `<nav class="outline" id="outline" aria-label="本页目录"><strong>${icon('list')}本页目录</strong>${toc}<a class="back-top" href="#main">${icon('arrow-up')}返回顶部</a></nav>` : ''}
    </div>
    <a class="mobile-top" href="#main" aria-label="返回顶部">${icon('arrow-up')}</a>
    <dialog class="drawer" id="doc-drawer"><div class="drawer-top"><span class="drawer-title">文档导航</span><button type="button" data-close aria-label="关闭目录">${icon('x')}</button></div></dialog>`

    write(path, layout(path, title, main, description))
  })
  console.log(`Rendered ${pages.length} documents and ${search.length} searchable sections`)
}
