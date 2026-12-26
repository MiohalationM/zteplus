import { router } from './router.ts'
import { cta, devices, github, githubIcon, icon, latestRelease, qqGroupNumber, qqIcon, shot, textLink } from './shared.ts'

const features = [
  [
    'cpu',
    '释放多核，保留原厂加速',
    '不改只读固件分区，保留原厂 Wi-Fi 7 与 FFE / NPU 硬件转发；自动解除原厂启动器 CPU0 单核限制，让 DNS 与插件充分利用多核。',
  ],
  [
    'database',
    '日志和缓存不写闪存',
    '日志、缓存和日常流量曲线留在内存中。安装后为扩展分区至少保留 2.5 MiB 空间。',
  ],
  ['undo-2', '两档一键还原', '标准卸载保留 SSH，彻底还原会一并移除。两种方式默认都保留宽带和 Wi-Fi 设置。'],
]

const previews: [string, string, string?][] = [
  ['overview-light', '网络总览', 'overview-dark'],
  ['devices-light', '联网设备'],
  ['dns-adblock-light', 'DNS 与过滤'],
  ['utilities-light', '实用工具'],
  ['plugins-light', '插件中心'],
  ['plugin-market-light', '社区市场'],
  ['ai-mcp-light', 'AI 与 MCP'],
  ['toolbox-desktop', '工具箱'],
]
const mobile: [string, string, string?][] = [
  ['mobile-overview', '网络总览'],
  ['mobile-devices', '联网设备'],
  ['mobile-dns', 'DNS 与过滤'],
  ['toolbox-mobile', '工具箱'],
]

function gallery() {
  const modes = [
    ['monitor', '桌面'],
    ['smartphone', '手机'],
    ['moon', '深色'],
  ]
  const panels: [string, string, string?][][] = [previews, mobile, [['overview-dark', '网络总览']]]
  return `<section class="gallery wrap" id="preview" aria-label="界面预览">
    <div class="gallery-bar"><div class="switcher" role="group" aria-label="预览模式">${modes
      .map(
        ([glyph, label], i) =>
          `<button type="button" data-mode="${i}" aria-pressed="${!i}">${icon(glyph)}${label}</button>`,
      )
      .join('')}</div>
      <button type="button" class="expand" data-zoom aria-label="放大当前截图">${icon('maximize-2')}</button></div>
    ${panels
      .map(
        (shots, m) => `<div class="gallery-panel" ${m ? 'hidden' : ''}>
      <div class="stage">${shots
        .map(([file, title, darkFile], i) => {
          const lazy = m || i ? 'loading="lazy" ' : ''
          const imgs = darkFile
            ? `<img class="theme-img-light" ${lazy}src="/assets/${file}.png" alt="${modes[m][1]} · ${title}"><img class="theme-img-dark" ${lazy}src="/assets/${darkFile}.png" alt="${modes[m][1]} · ${title}（深色）">`
            : `<img ${file.includes('dark') ? 'class="is-dark-shot" ' : ''}${lazy}src="/assets/${file}.png" alt="${modes[m][1]} · ${title}">`
          return `<button type="button" class="screen" aria-label="放大${title}" data-zoom ${i ? 'hidden' : ''}>${imgs}</button>`
        })
        .join('')}</div>
      ${shots.length > 1 ? `<div class="shot-tabs" role="group" aria-label="选择截图">${shots.map(([, label], i) => `<button type="button" aria-pressed="${!i}">${label}</button>`).join('')}</div>` : ''}
    </div>`,
      )
      .join('')}
  </section>`
}

const ai = [
  [
    'activity',
    '日常排障',
    '询问谁在占用带宽，查看 DNS 延迟和过滤命中。默认只读，写入逐项授权，修改前自动快照，可一键回滚。',
    '/docs/skills/zteplus-router/',
  ],
  [
    'sliders-horizontal',
    '原厂调优',
    '调整无线信道、硬件加速或 DHCP 前，由工具箱核验同固件冷备，再由你二次确认。超时未确认会自动回退。',
    '/docs/design/mcp-stock-tuning-design/',
  ],
  [
    'blocks',
    '封装插件',
    '声明支持的插件默认接入只读 MCP，受全局开关控制。借助技能手册，让 AI 协助打包和验证新服务。',
    '/docs/skills/zteplus-plugin-adapt/',
  ],
  [
    'router',
    '适配新机型',
    '从脱敏后的硬件信息出发，让 AI 按三层架构定位差异、补齐适配代码，再用真机验收。',
    '/docs/skills/zteplus-device-adapt/',
  ],
]
export const plugins: [string, string, string, string, string, string?][] = [
  [
    'box',
    '官方公共组件',
    'box',
    '8 合 1 官方公共组件，一次安装供全部 8 款官方插件共用，省约 82% 闪存与 60% 物理内存。',
    '~2.89 MiB',
    '一次安装 · 全员共用',
  ],
  [
    'gauge',
    '内网测速',
    'lan-speed',
    '在浏览器测 Wi-Fi 上下行、延迟和抖动，比较不同房间的网络表现。',
    '~15 KiB',
  ],
  [
    'globe',
    '动态域名',
    'ddns',
    '公网地址变化时同步更新域名记录，支持 IPv6 动态前缀拼接与断线重连即刻同步。',
    '~15 KiB',
  ],
  [
    'shield-check',
    '回家组网',
    'wireguard',
    '使用 WireGuard，手机扫码连回家中内网，保留原厂 FFE 硬件加速。',
    '~30 KiB',
  ],
  [
    'network',
    '异地组网',
    'tailscale',
    '通过 Tailscale 连接异地设备，无需公网 IP，自动适配精简核心与子网路由。',
    '~3.65 MiB',
    '含精简核心',
  ],
  [
    'house',
    '内网域名',
    'home-dns',
    '给 NAS 和家中设备设置好记的域名，支持通配符、内网解析和家庭守护。',
    '~15 KiB',
  ],
  [
    'radar',
    '全屋抓包',
    'net-capture',
    '在路由器按设备观察协议、域名与连接异常，短时纯内存抓包并导出 Wireshark PCAP。',
    '~9 KiB',
  ],
  [
    'sliders-horizontal',
    '智能流控',
    'smart-qos',
    'HTB + 内核 fq_codel 上行防卡顿、游戏/交互优先与单设备限速，保留 FFE 加速且内网互传不限速。',
    '~12 KiB',
  ],
  [
    'key-round',
    'SSH 内网穿透',
    'ssh-tunnel',
    '免服务端安装 SSH 反向穿透网关，三步向导连接 VPS 或 Cloudflare，支持单端口泛域名入口、TOTP 2FA 与限时自动关门。',
    '~20 KiB',
  ],
]

function pluginCards(full = false) {
  return `<div class="plugin-grid ${full ? 'complete' : ''}">${plugins
    .map(
      ([glyph, name, id, text, size, sharedNote]) =>
        `<a href="${github}-plugin-${id}" class="plugin-card${id === 'box' ? ' is-runtime' : ''}"><span class="glyph">${icon(glyph)}</span><div><h3>${name}</h3><small>${id === 'box' ? 'zteplus-box' : id}</small></div>
    ${full ? `<p>${text}</p><div class="row meta"><span class="pkg">${id === 'box' ? 'ARM64' : '轻量版'}　${size}${sharedNote ? ` · ${sharedNote}` : ''}</span><span class="repo">${githubIcon}GitHub ${icon('arrow-up-right')}</span></div>` : id === 'box' ? `<span class="runtime-summary">8 合 1 官方公共组件 · ${size} · 一次安装全员共用，省约 82% 闪存与 60% 内存</span>` : ''}</a>`,
    )
    .join('')}
    ${full ? `<a class="author" href="/docs/plugins/"><span class="glyph">${icon('code-xml')}</span><h3>发布你的插件</h3><p>使用 RPKG v1 / v1.1 / v1.2 打包，在独立仓库添加 zteplus-plugin 与 zteplus-cat-* 分类话题，上传 Release 后即可按分类进入市场。</p><span class="author-cta">查看上架指南${icon('arrow-right')}</span></a>` : ''}</div>`
}

const benchmarks: {
  model: string
  title: string
  badge: string
  bars?: [string, string, number, 'base' | 'accent' | 'soft'][]
  kpis?: [string, string][]
  note: string
}[] = [
  {
    model: '问天 BE6800 Pro+ · SR7310',
    title: '解除 CPU0 限制 · 本机慢路径吞吐',
    badge: '+34%',
    bars: [
      ['原厂默认 CPU0', '541.8 Mbps', 74.4, 'base'],
      ['释放至空闲 CPU1', '728.4 Mbps', 100, 'accent'],
    ],
    note: '有线本机 TCP 4 流慢路径对照，避开与 CPU0 网卡中断争抢。',
  },
  {
    model: '巡天 AX3000（Lite）· E2631',
    title: '解除 CPU0 限制 · 3.5 万条过滤 DNS',
    badge: '2.07×',
    bars: [
      ['单核阶段', '1,893.6 QPS', 48.3, 'base'],
      ['双核调度', '3,923.0 QPS', 100, 'accent'],
    ],
    note: '满载 3.5 万条过滤规则，双核调度吞吐翻倍。',
  },
  {
    model: '巡天 BE5100 Pro+ · SR7110',
    title: '高并发零指针 DNS 过滤引擎',
    badge: '32 并发',
    bars: [
      ['本地过滤命中', '7,369.3 QPS', 100, 'accent'],
      ['上游解析吞吐', '3,256.8 QPS', 44.2, 'soft'],
    ],
    note: '规则常驻内存、日常零闪存磨损。',
  },
  {
    model: '巡天 BE3600 Pro (256M) · SR7011',
    title: '小内存紧凑档稳健运行',
    badge: '余 60+ MiB',
    kpis: [
      ['8 并发 DNS · P99 11.15 ms', '1,154.7 QPS'],
      ['带载运行态剩余内存', '60.5–72.5 MiB'],
    ],
    note: '面向 256 MiB 机型独立调优，保持充裕安全余量。',
  },
]

function benchmarkSection(compact = false) {
  const list = compact ? benchmarks.slice(0, 2) : benchmarks
  const headTag = compact ? 'h3' : 'h2'
  const cardTag = compact ? 'h4' : 'h3'
  const link = compact
    ? textLink('/devices/#benchmarks', '查看全部 4 项实测')
    : textLink('/docs/design/device-validation/', '完整测试与复测口径')
  return `<div class="bench-block"${compact ? '' : ' id="benchmarks"'}>
    <div class="row bench-head"><div><${headTag} class="bench-title">底层优化与真机实测参考</${headTag}><p>启动时自动解除原厂启动器遗留的 CPU0 单核限制，释放多核服务 DNS 过滤与路由器本机插件。</p></div>${link}</div>
    <div class="bench-grid">${list
      .map(
        (b) => `<article class="bench-card">
      <div class="row bench-top"><span class="bench-model">${b.model}</span><small>${b.badge}</small></div>
      <${cardTag} class="bench-card-title">${b.title}</${cardTag}>
      ${
        b.bars
          ? `<div class="bench-bars">${b.bars
              .map(
                ([label, value, pct, tone]) => `<div class="bench-bar">
        <div class="bench-bar-meta"><span>${label}</span><strong class="${tone}">${value}</strong></div>
        <div class="bench-track"><span class="bench-fill ${tone}" style="width:${pct}%"></span></div>
      </div>`,
              )
              .join('')}</div>`
          : `<div class="bench-kpis">${(b.kpis || [])
              .map(([label, value]) => `<div class="bench-kpi"><span>${label}</span><strong>${value}</strong></div>`)
              .join('')}</div>`
      }
      <p class="bench-note">${b.note}</p>
    </article>`,
      )
      .join('')}</div>
    <p class="bench-foot">注：以上为对应固件历史真机基线，仅解除启动器进程亲和性限制，不超频、不修改原厂频率 / 中断 / FFE 硬件转发参数（不代表原厂硬件转发上限）。</p>
  </div>`
}

const pluginDevPillars: [string, string, string][] = [
  [
    'box',
    '官方公共组件与轻量版更省空间',
    '一次装好约 2.89 MiB 的 zteplus-box 官方公共组件，其余官方纯 Go 插件轻量版仅 9–30 KiB（闪存省约 82%、并发内存 PSS 降约 60%），支持缺组件一键顺带配好、原位清理旧备份、双 WAN 流量与 USB 外置存储（Beta）。',
  ],
  [
    'sparkles',
    'rpkg init / dev 零路由器开发',
    '内置 rpkg init（script / go / page / runtime）脚手架与 rpkg dev 本地模拟宿主（含 plugins:read 接口 Mock），不连路由器也能调试 SDK、CSP 与宿主能力桥；配齐 Skill 与 8 款 MIT 官方插件源码供 AI 辅助封装。',
  ],
  [
    'share-2',
    '独立仓库发布，直达社区市场',
    '在自己的 GitHub 仓库添加 zteplus-plugin 与 zteplus-cat-* 分类话题并发布 Release，无需向主仓提审即可按架构与空间自动匹配安装；也可在在线体验页拖入本地 .rpkg 预览。',
  ],
]

function steps() {
  return `<div class="trio steps">
    <div><b>01</b><h3>连接自家 Wi-Fi</h3><p>先<a href="/devices/">核对机型和固件</a>，下载并校验 ZTEPlus 工具箱。用 Android 手机、iPhone 或电脑连接路由器。</p></div>
    <div><b>02</b><h3>完成原厂冷备</h3><p>在工具箱内核对网关，输入原厂管理员密码。工具箱会检查机型，导出配置并逐字节校验。</p></div>
    <div><b>03</b><h3>选择安装方式</h3><p>一键安装全套，或仅开启永久公钥 SSH。安装全套后，在浏览器访问网关的 9099 端口。</p></div>
  </div>`
}

export function home() {
  const panelCount = devices.filter((d) => d.tier !== 'Tier 1 工具箱').length
  const toolOnlyCount = devices.length - panelCount
  return `<div class="hero-bg"><section class="wrap hero">
    <div class="hero-copy"><a class="release" href="/docs/versions/${latestRelease}/"><i></i>ZTEPlus ${latestRelease}<span></span>版本说明 ${icon('chevron-right')}</a>
      <h1>原厂固件，<br><em>无损增强。</em></h1>
      <p>为中兴原厂路由器打造的开源增强套件。<br>一部手机，搞定安装、管理与还原。</p>
      <div class="actions">${cta}<a class="btn" href="/demo/">${icon('circle-play')}在线体验</a></div>
      <div class="hero-community">${qqIcon}<button type="button" class="inline-link" data-open="qq-group">加入 QQ 交流群（${qqGroupNumber}）</button><span>·</span><a href="${github}" target="_blank" rel="noopener noreferrer">GitHub 开源</a></div>
    </div>${router()}</section>${gallery()}</div>
    <section class="wrap features-wrap" aria-labelledby="core-features-heading"><h2 id="core-features-heading" class="sr-only">核心设计特点</h2><div class="trio features">${features.map(([glyph, title, text]) => `<div>${icon(glyph)}<h3>${title}</h3><p>${text}</p></div>`).join('')}</div></section>
    <section class="band"><div class="wrap split"><div>
      <div class="eyebrow">${icon('smartphone')}ZTEPlus 工具箱</div>
      <h2>连上 Wi-Fi，<br>从手机开始。</h2>
      <p>Android 手机连上路由器就能安装，不需要电脑和网线。用浏览器看网速、管理设备，设置全屋加密 DNS（DoT / DoH），过滤恶意和追踪域名。</p>
      <p>工具箱也可以独立使用。即使不装控制台，也能冷备配置、开关 Telnet、固化公钥 SSH、关闭静默升级或还原原厂。</p>
      ${textLink('/download/', '获取手机与桌面版工具箱')}</div>
      <div class="devices-art">${shot('toolbox-desktop', 'ZTEPlus 工具箱桌面端')}${shot('toolbox-mobile', 'ZTEPlus 工具箱 Android 端', 'phone')}</div>
    </div></section>
    <section class="wrap space"><div class="eyebrow">${icon('sparkles')}AI 与 MCP · 完整版</div>
      <h2>用对话管理家庭网络</h2><div class="split ai"><div class="use-cases">${ai
        .map(
          ([glyph, title, text, href]) =>
            `<a href="${href}">${icon(glyph)}<div><h3>${title} ${icon('arrow-up-right')}</h3><p>${text}</p></div></a>`,
        )
        .join('')}</div>
        ${shot('ai-mcp-light', 'AI 与 MCP 授权设置')}</div></section>
    <section class="band"><div class="wrap space"><div class="eyebrow">${icon('blocks')}插件生态 · Beta</div>
      <div class="row"><h2>需要什么，就装什么</h2>${textLink('/plugins/', '探索插件生态')}</div>
      <p>插件安装、换图标、启停和卸载都无需重启，侧栏「远程访问」集中管理穿透与组网，装轻量版插件可一键顺带配好官方公共组件，空间不足还能原位清理旧备份。无需固件 SDK，支持 rpkg dev 免真机本地调试。</p>${pluginCards()}</div></section>
    <section class="wrap space"><div class="eyebrow">${icon('router')}支持机型</div>
      <div class="row"><h2>面板与 SSH 支持 ${panelCount} 款（另 ${toolOnlyCount} 款仅工具箱）</h2>${textLink('/devices/', '查询固件与硬件')}</div>
      <div class="model-list">${devices.map((d) => `<a href="${d.path}"><strong>${d.name}</strong><span>${d.code}</span><small>${d.statusLabel}</small>${icon('chevron-right')}</a>`).join('')}</div>
      ${benchmarkSection(true)}
    </section>
    <section class="band start"><div class="wrap space"><div class="eyebrow">${icon('timer')}预计 3–5 分钟</div><h2>三步上手 ZTEPlus</h2>${steps()}
    <div class="actions">${cta}${textLink('/docs/install-and-restore/', '完整安装与恢复指南')}<button type="button" class="text-link" data-open="qq-group">QQ 交流群（${qqGroupNumber}）${icon('qr-code')}</button></div></div></section>`
}

export function devicePage() {
  const panelCount = devices.filter((d) => d.tier !== 'Tier 1 工具箱').length
  const toolOnlyCount = devices.length - panelCount
  const tiers = ['全部', ...new Set(devices.map((d) => d.tier))]
  return `<div class="wrap subpage"><div class="intro"><div class="eyebrow">${icon('router')}硬件档案</div><h1>支持机型</h1>
  <p>在原厂管理页查看设备型号和固件版本，然后与下方的实测档案核对。</p></div>
  <div class="filter"><label>${icon('search')}<input type="search" placeholder="搜索机型或板号，如 BE5100、E3710P" aria-label="搜索机型或板号"></label>
    <div class="switcher" role="group" aria-label="支持档位">${tiers.map((t, i) => `<button aria-pressed="${!i}" data-tier="${i ? t : ''}">${t}</button>`).join('')}</div></div>
  <div class="row results"><span role="status">面板/SSH 支持 ${panelCount} 款，另有 ${toolOnlyCount} 款仅支持工具箱（无面板）</span>${textLink('/docs/compatibility/', '完整兼容性矩阵')}</div>
  <h2 class="sr-only">支持机型列表</h2>
  <div class="models">${devices
    .map(
      (
        d,
      ) => `<a href="${d.path}" class="model" data-model="${[d.name, d.code, d.board, ...d.aliases].join(' ')}" data-grade="${d.tier}" data-verified="${d.verified}">
    <div class="row"><h3>${d.name}</h3><small>${d.statusLabel}</small></div><span>${d.codes}</span>
    <dl><dt>最低固件</dt><dd>${d.min_firmware}</dd><dt>芯片 / 内存</dt><dd>${d.chip} · ${d.ram}</dd><dt>无线方案</dt><dd>${d.wifi}</dd></dl>
    <span class="text-link">查看硬件档案${icon('arrow-right')}</span></a>`,
    )
    .join('')}</div>
  <div id="empty" hidden>没有找到匹配的机型。<button type="button">清除筛选</button></div>
  ${benchmarkSection(false)}
  <aside class="notice">${icon('info')}<div>紧凑完整版适配 256 MiB 内存；其中 <strong>BE3600 Pro（SR7011）</strong>采用原厂 <code>uuplugind</code> 自启（仅路由模式生效），若已安装原厂网易 UU 加速器，工具箱默认只读保护并提供 Beta 链式共存开关，详见<a href="/docs/devices/sr7011/">SR7011 硬件档案</a>。Lite (Beta) 提供轻量控制台、加密 DoT/DoH、实时流量与单设备暂停，不含 AI MCP 或原厂无线调优。<strong>Tier 1 工具箱</strong>机型（128 MiB 内存的巡天青春版 AX1500（<code>SR6001T</code>）与巡天 AX3000T（<code>ZXHN E2631_T</code> / <code>E2631T</code>，64 MiB 闪存））受内存、闪存与原厂无自启守护/权限限制，仅支持配置冷备、开关 Telnet（<code>E2631T</code> 原厂 Telnet 为 root，可免重启关断）与还原原厂，不支持持久 SSH 或控制台。插件 Beta 的实测范围请查看<a href="/docs/versions/v2.0.0-validation/">版本验证记录</a>。</div></aside>
  <div class="actions">${textLink(github + '/issues/new?template=device_adaptation.yml', '申请适配机型')}${textLink('/docs/device-adaptation/', '参与机型适配')}<button type="button" class="text-link" data-open="qq-group">进群交流新机型（QQ ${qqGroupNumber}）${icon('qr-code')}</button></div></div>`
}

export function pluginPage() {
  return `<div class="wrap subpage"><div class="intro"><div class="eyebrow">${icon('blocks')}插件中心 · Beta</div><h1>插件生态</h1>
    <p>在控制台打开「插件 → 探索市场」或侧栏「远程访问」，按 7 大固定分类与近期热度浏览，或直接粘贴任意 GitHub 仓库链接安装。缺官方公共组件时支持一键顺带安装或升级，空间不足可原位清理旧版备份与回滚包，全部公开社区仓库均走 SHA-256 验签镜像加速。</p></div>
    <div class="row"><h2>官方插件 <small>MIT</small></h2>${textLink('/docs/plugin-beta/', '安装与救援手册')}</div>
    ${pluginCards(true)}
    <p class="plugin-footnote">说明：以上为搭配官方公共组件后的轻量版增量体积（<code>tailscale</code> 含精简核心）；不装公共组件时的独立版安装包仍保留在各插件 GitHub Releases 作为可选备用。</p>
    <aside class="notice">${icon('info')}<div>官方插件与公共组件面向 <a href="/devices/">ARM64 完整版机型</a>，不适用于 Lite。RPKG v1.2 新增 <code>plugins:read</code> 只读拓扑能力桥、回滚备份清理、<code>runtime_outdated</code> 链式升级与公共组件优先排序；<code>ssh-tunnel v1.1.0</code> 升级三步引导向导并支持单端口泛域名入口。BE5100 已真机验证公共组件、其中 6 款插件及 Tailscale 精简版，Tailscale 完整版与智能流控（smart-qos）已完成离线 / <code>rpkg dev</code> 及 CI 验签，待真机补测。安装社区插件前请核对来源、签名和权限。</div></aside>
    <section class="split developer"><div>
      <div class="eyebrow">${icon('code-xml')}RPKG v1.2 · 低门槛开发 · 欢迎用 AI 辅助</div>
      <h2>自己做插件其实很简单</h2>
      <div class="dev-pillars">${pluginDevPillars
        .map(
          ([glyph, title, text]) =>
            `<div class="dev-pillar">${icon(glyph)}<div><h3>${title}</h3><p>${text}</p></div></div>`,
        )
        .join('')}</div>
      <div class="dev-links">${textLink('/docs/skills/zteplus-plugin-adapt/', 'AI 插件适配 Skill')}${textLink('/docs/design/rpkg-v1/', 'RPKG v1 / v1.1 / v1.2 契约')}${textLink('/docs/design/multicall-plugin-box-poc/', '公共组件实测')}${textLink('/demo/', '在线拖入 .rpkg 预览')}${textLink(github + '/discussions', '去 Discussions 分享')}</div>
    </div>${shot('plugin-market-light', '社区插件市场')}</section>
    </div>`
}

const platforms: [string, string, string, string, [string, string][]][] = [
  [
    'smartphone',
    'Android',
    '8.0 及以上 · 64 位 ARM',
    '安装 APK，允许访问本地网络。首次安装路由器期间保持 Wi-Fi 连接。',
    [['ARM64 · APK', 'android-arm64.apk']],
  ],
  [
    'smartphone',
    'iOS',
    'iOS 16 及以上 · 未签名 IPA',
    '使用 SideStore / AltStore / TrollStore 自签安装，允许「本地网络」权限；路由器重启等待期间请保持前台亮屏。',
    [['ARM64 · IPA', 'ios-arm64.ipa']],
  ],
  [
    'monitor',
    'Windows',
    'Windows 10 1607+ / 11',
    '直接运行单文件程序。若出现 SmartScreen 提示，先核对来源和摘要，再选择「更多信息 → 仍要运行」。',
    [['x64 · EXE', 'windows-amd64.exe']],
  ],
  [
    'laptop',
    'macOS',
    'macOS 12 及以上',
    '社区版未经公证。校验并解压后运行启动脚本，必要时在「隐私与安全性」中单独允许打开，并授权本地网络。',
    [
      ['Apple Silicon', 'darwin-arm64.zip'],
      ['Intel', 'darwin-amd64.zip'],
    ],
  ],
  [
    'terminal',
    'Linux',
    '内核 3.2 及以上 · 预览版',
    '下载静态程序，用 chmod +x 给文件添加执行权限。没有桌面环境时，运行程序加上 --cli。',
    [
      ['x64', 'linux-amd64'],
      ['ARM64', 'linux-arm64'],
    ],
  ],
]

export function downloadPage() {
  const releases = github + '/releases'
  const dlBase = `https://dl.zteplus.org/${latestRelease}/`
  const ghBase = `${releases}/download/${latestRelease}/`
  return `<div class="wrap subpage download"><div class="intro"><div class="eyebrow">${icon('download')}下载中心</div>
    <h1>获取 ZTEPlus 工具箱</h1><p>用手机或电脑冷备原厂配置、开启永久 SSH，或直接安装整套控制台。默认走官方 Cloudflare 边缘加速分流，免直连 GitHub。</p></div>
    <div class="row release-status"><span id="version" role="status">${latestRelease} · 官方加速分流（dl.zteplus.org）</span>${textLink(releases, 'GitHub 源站与历史版本')}</div>
    <div class="platforms">${platforms
      .map(
        ([glyph, os, info, hint, assets]) => `<section data-os="${os.toLowerCase()}"><div class="platform-top"><div class="glyph">${icon(glyph)}</div><span class="os-badge" hidden>推荐 · 当前系统</span></div>
      <h2>${os}</h2><small>${info}</small>
      <div class="asset-list">${assets.map(([label, file]) => `<a class="btn primary" data-asset="ZTEPlus-Tool-${file}" title="ZTEPlus-Tool-${file}" href="${dlBase}ZTEPlus-Tool-${file}">${icon('download')}${label}</a>`).join('')}</div>
      <p class="os-hint">${hint}</p>
      <details><summary>查看文件名与 GitHub 源站</summary>${assets.map(([, file]) => `<code>ZTEPlus-Tool-${file}</code> <a href="${ghBase}ZTEPlus-Tool-${file}" data-github-asset="ZTEPlus-Tool-${file}">GitHub 源站</a>`).join('<br>')}</details></section>`,
      )
      .join('')}</div>
    <aside class="notice">${icon('star')}<div><strong>开源免费，无广告无收费。</strong>装好用顺手的话，欢迎顺手去 <a href="${github}" target="_blank" rel="noopener noreferrer">GitHub 点个 Star</a>，或加入 <button type="button" class="inline-link" data-open="qq-group">QQ 交流群（${qqGroupNumber}）</button> 一起交流与反馈新机型。</div></aside>
    <details class="verify"><summary>${icon('shield-check')}如何校验下载文件？</summary><p>打开同一版本的 <a href="${dlBase}SHA256SUMS.txt" data-asset="SHA256SUMS.txt">SHA256SUMS.txt</a>（或直接核对 <a href="${ghBase}SHA256SUMS.txt" data-github-asset="SHA256SUMS.txt">GitHub 源站校验文件</a>），按文件名找到对应的 SHA256 值。用下方命令计算本地文件摘要，将「文件名」替换为下载文件的实际名称。Android 可使用本地文件校验工具。逐位核对，一致后再打开。</p>
    <dl><dt>Windows PowerShell</dt><dd><code>Get-FileHash -Algorithm SHA256 "文件名"</code></dd><dt>macOS</dt><dd><code>shasum -a 256 "文件名"</code></dd><dt>Linux</dt><dd><code>sha256sum "文件名"</code></dd></dl></details>
    <section class="quick"><h2>首次安装 · 约 3–5 分钟</h2>${steps()}
    <aside class="notice">${icon('hard-drive')}<div><strong>请单独保存备份。</strong> 手机端（Android / iOS）冷备后点「导出」另存，桌面端备份与 SSH 私钥位于用户目录的 <code>Documents/ZTEPlus</code>。请勿公开这些文件。</div></aside>
    <aside class="notice warn">${icon('triangle-alert')}<div><strong>首次开启临时 Telnet 时路由器会重启约 1 分钟，请勿断电。</strong> 确认设备回连同一 Wi-Fi 后等待向导继续；装好后默认控制台地址为 <code>http://192.168.5.1:9099</code>（若改过网关请替换为实际地址）。</div></aside>
    <div class="actions">${textLink('/docs/install-and-restore/', '安装与恢复指南')}${textLink('/docs/companion/', '工具箱使用手册')}</div></section></div>`
}

export const notFound = `<div class="wrap missing"><div class="eyebrow">${icon('unplug')}404</div><h1>这条链接已断开</h1><p>页面可能已移动。试试搜索文档，或从首页重新出发。</p><div class="actions"><a class="btn primary" href="/">返回首页</a><button type="button" class="btn" data-search>${icon('search')}搜索文档</button></div></div>`
