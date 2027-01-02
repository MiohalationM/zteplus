import { readFileSync } from 'node:fs'

export const origin = 'https://zteplus.org'
export const github = 'https://github.com/MiohalationM/zteplus'
export const cnbReleases = 'https://cnb.cool/zteplus/zteplus/-/releases'
export const latestRelease = 'v2.4.9'
export const qqGroupNumber = '1020223454'
export const qqGroupUrl = 'https://qm.qq.com/q/lRM06u19rW'
export const afdianUrl = 'https://afdian.com/a/miohalation'
export const read = (file: string) => readFileSync(file, 'utf8')
export const source = (file: string) => read('../' + file)
export const escape = (s: string) =>
  s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')
export const icon = (name: string) => {
  const file = read(`node_modules/lucide-static/icons/${name}.svg`)
  return file.slice(file.indexOf('<svg')).replace('<svg', '<svg aria-hidden="true"').replace(/\s+/g, ' ')
}
export const githubIcon = `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .8a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.55v-2.14c-3.21.71-3.89-1.36-3.89-1.36-.52-1.35-1.28-1.7-1.28-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.2 1.77 1.2 1.03 1.78 2.71 1.27 3.37.97.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.7 0-1.26.45-2.3 1.19-3.1-.12-.3-.52-1.48.11-3.06 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.78 0c2.2-1.49 3.16-1.18 3.16-1.18.63 1.58.24 2.76.12 3.06.74.8 1.18 1.84 1.18 3.1 0 4.43-2.69 5.4-5.26 5.69.42.36.78 1.06.78 2.15v3.14c0 .3.2.66.8.55A11.5 11.5 0 0 0 12 .8Z"/></svg>`
export const qqIcon = `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.395 15.035a39.548 39.548 0 0 0-.803-2.264l-1.079-2.695c.001-.032.014-.562.014-.836C19.526 4.632 17.351 0 12 0S4.474 4.632 4.474 9.241c0 .274.013.804.014.836l-1.08 2.695a38.97 38.97 0 0 0-.802 2.264c-1.021 3.283-.69 4.643-.438 4.673.54.065 2.103-2.472 2.103-2.472 0 1.469.756 3.387 2.394 4.771-.612.188-1.363.479-1.845.835-.434.32-.379.646-.301.778.343.578 5.883.369 7.482.189 1.6.18 7.14.389 7.483-.189.078-.132.132-.458-.301-.778-.483-.356-1.233-.646-1.846-.836 1.637-1.384 2.393-3.302 2.393-4.771 0 0 1.563 2.537 2.103 2.472.251-.03.581-1.39-.438-4.673z"/></svg>`
export const textLink = (href: string, label: string) =>
  `<a class="text-link" href="${href}">${label}${icon(href.startsWith('http') ? 'arrow-up-right' : 'arrow-right')}</a>`
export const cta = `<a class="btn primary" href="/download/">${icon('download')}下载工具箱</a>`
export const shot = (file: string, alt: string, cls = '') =>
  `<button type="button" class="shot ${cls}" data-zoom aria-label="放大查看${alt}"><img loading="lazy" src="/assets/${file}.png" alt="${alt}"></button>`
const logo = `<a class="brand" href="/"><img width="32" height="32" alt="" src="/assets/mark.svg">ZTEPlus</a>`
const nav = [
  ['/', '产品概览'],
  ['/demo/', '在线体验'],
  ['/devices/', '支持机型'],
  ['/plugins/', '插件生态'],
  ['/docs/', '文档中心'],
  ['/download/', '下载中心'],
]
export const description =
  '面向自有中兴原厂路由器的开源增强套件。手机连上 Wi-Fi 即可安装，加密 DNS、设备管理、热加载插件与 AI 运维，一键还原原厂。'

export const assetVersions = { style: '', app: '' }

export function setAssetVersions(styleHash: string, appHash: string) {
  assetVersions.style = styleHash
  assetVersions.app = appHash
}

export function layout(path: string, title: string, main: string, desc = description) {
  const docs = path.startsWith('/docs/')
  const links = nav
    .map(
      ([href, text]) =>
        `<a href="${href}"${path === href || (docs && href === '/docs/') ? ' aria-current="page"' : ''}>${text}</a>`,
    )
    .join('')
  const pageTitle = escape(path === '/' ? `ZTEPlus · ${title}` : `${title} · ZTEPlus`)
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${pageTitle}</title><meta name="description" content="${escape(desc)}">
<meta name="color-scheme" content="light dark"><link rel="icon" href="/assets/mark.svg">
${path === '/404.html' ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${origin}${path}">`}
<meta property="og:title" content="${pageTitle}"><meta property="og:description" content="${escape(desc)}">
<meta property="og:image" content="${origin}/assets/overview-light.png">
<script>try{document.documentElement.dataset.theme=localStorage.getItem('site-theme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light')}catch{}</script>
<link rel="preload" as="font" type="font/woff2" href="/assets/inter.woff2" crossorigin>
<link rel="stylesheet" href="/assets/style.css${assetVersions.style ? '?v=' + assetVersions.style : ''}"><script defer src="/assets/app.js${assetVersions.app ? '?v=' + assetVersions.app : ''}"></script>
</head><body class="${docs ? 'docs' : ''}">
<a class="skip" href="#main">跳至正文</a>
<header class="topbar"><div class="wrap top-inner">${logo}<nav aria-label="主导航">${links}</nav>
<div class="tools">
<button type="button" class="search-open" data-search aria-label="搜索文档">${icon('search')}<span>搜索文档</span><kbd>⌘ K</kbd></button>
<button type="button" id="theme" aria-label="切换明暗主题" title="切换明暗主题">${icon('moon')}${icon('sun')}</button>
<button type="button" class="qq-btn" data-open="qq-group" aria-label="加入 QQ 交流群 ${qqGroupNumber}" title="QQ 交流群 ${qqGroupNumber}">${qqIcon}<span>QQ 群</span></button>
<button type="button" class="sponsor-btn" data-open="sponsor" aria-label="赞赏支持持续维护" title="赞赏支持持续维护">${icon('heart')}<span>赞赏</span></button>
<a class="git" href="${github}" aria-label="GitHub 仓库" title="GitHub">${githubIcon}</a>
<button type="button" class="mobile-menu" data-open="menu" aria-label="打开导航">${icon('menu')}</button>
</div></div></header>
<dialog id="menu" class="drawer"><div class="drawer-top">${logo}<button type="button" data-close aria-label="关闭导航">${icon('x')}</button></div><nav>${links}<button type="button" class="drawer-action" data-open="qq-group">QQ 交流群 ${qqGroupNumber} ${icon('qr-code')}</button><button type="button" class="drawer-action" data-open="sponsor">赞赏支持 ${icon('heart')}</button><a href="${github}">GitHub ${icon('arrow-up-right')}</a></nav></dialog>
<main id="main">${main}</main>
${
  docs
    ? ''
    : `<footer><div class="wrap"><div class="footer-top">${logo}<nav>${links}<a href="${github}">GitHub ${icon('arrow-up-right')}</a></nav></div>
<p class="footer-thanks">感谢每一位以任何形式参与 ZTEPlus 建设的人，无论你的名字是否出现在贡献者列表中，你都是这个开源生态的一部分。<a href="/docs/sponsors/">致谢与赞赏名单 →</a></p>
<div class="footer-bottom"><span>独立开源社区项目，与中兴通讯无关联。按 GPL-3.0 原样提供，请先冷备并自担风险。</span><a href="/docs/disclaimer/">免责声明</a><a href="/docs/report/">问题反馈</a><a href="/docs/sponsors/">致谢与赞赏</a><button type="button" class="footer-link" data-open="qq-group">QQ 交流群 ${qqGroupNumber}</button><button type="button" class="footer-link" data-open="sponsor">赞赏支持</button><a href="https://linux.do" target="_blank" rel="noopener noreferrer">LINUX DO 社区</a><a href="${github}/blob/main/LICENSE">核心 GPL-3.0</a><span>官方插件 MIT</span></div></div></footer>`
}
<dialog id="search" aria-label="搜索文档"><div class="search-field">${icon('search')}<input aria-label="输入关键词" type="search" placeholder="搜索文档、机型、命令…" autocomplete="off"><button type="button" class="search-clear" hidden aria-label="清空搜索">${icon('x')}</button><button type="button" data-close aria-label="关闭搜索">${icon('x')}</button></div>
<div class="search-list"><div role="status"></div><div id="results"></div></div>
<div class="search-hints">↑ ↓ 切换　 ↵ 打开　 Esc 关闭</div></dialog>
<dialog id="zoom" aria-label="截图预览"><button type="button" data-close aria-label="关闭预览">${icon('x')}</button><img alt=""></dialog>
<dialog id="qq-group" class="qr-dialog" aria-label="加入 ZTEPlus QQ 交流群"><div class="qr-top"><strong>ZTEPlus 路由交流群</strong><button type="button" data-close aria-label="关闭弹窗">${icon('x')}</button></div><div class="qr-body"><img loading="lazy" width="440" height="753" src="/assets/qq-group-qr.png" alt="ZTEPlus QQ 交流群二维码（群号 ${qqGroupNumber}）"><div class="qr-meta"><span>群号 <code>${qqGroupNumber}</code></span><button type="button" class="qr-copy" data-copy-text="${qqGroupNumber}">${icon('copy')}<span>复制群号</span></button></div><a class="btn primary qr-join" href="${qqGroupUrl}" target="_blank" rel="noopener noreferrer">直接打开 QQ 加群${icon('arrow-up-right')}</a><p>进群前请先阅读 <a href="/docs/qq-group/">QQ 群规</a>、<a href="/docs/disclaimer/">免责声明</a> 与 <a href="/docs/report/">提问指南</a><br>群内严禁 @群主 与 @管理员</p></div></dialog>
<dialog id="sponsor" class="qr-dialog" aria-label="支持 ZTEPlus 持续维护"><div class="qr-top"><strong>支持项目持续维护</strong><button type="button" data-close aria-label="关闭弹窗">${icon('x')}</button></div><div class="qr-body"><img loading="lazy" width="512" height="512" src="/assets/sponsor-wechat.png" alt="微信赞赏码（弥央弥央亮晶晶）"><a class="btn primary qr-join" href="${afdianUrl}" target="_blank" rel="noopener noreferrer">前往爱发电支持${icon('arrow-up-right')}</a><p>全部功能永久开源免费、无付费墙，自愿赞赏请作者喝杯咖啡或帮续个 AI 订阅。<br>写备注将按备注上榜，未写备注微信实名默认打码仅留末字。<br><a href="/docs/sponsors/">查看完整致谢与赞赏名单 →</a></p></div></dialog>
<div id="live-announcer" class="sr-only" aria-live="polite" aria-atomic="true"></div>
</body></html>`
}

export interface SearchItem {
  path: string
  title: string
  group: string
  section: string
  body: string
}

export interface Profile {
  id: string
  board: string
  aliases: string[]
  min_firmware: string
  support_tier: 'full' | 'lite_beta' | 'tier1_config'
}

const profiles: Profile[] = JSON.parse(source('docs/devices/profiles-contract.json')).profiles
const compatRows = source('docs/COMPATIBILITY.md')
  .split('\n')
  .filter((line) => line.startsWith('|'))
const hardware = source('docs/devices/README.md')
  .split('\n')
  .filter((line) => line.startsWith('| **中兴'))
export const devices = hardware.map((row) => {
  const [, model, grade, cpu, , ram, wifi] = row.split('|')
  const board = row.match(/\]\((\w+)\.md\)/)![1]
  const profile = profiles.find((p) => [p.board, ...p.aliases].includes(board))
  if (!profile) throw new Error('Missing profile for ' + board)
  const name = model.match(/\*\*中兴(.+?)\*\*/)![1].trim()
  const tier =
    profile.support_tier === 'lite_beta'
      ? 'Lite (Beta)'
      : profile.support_tier === 'tier1_config'
        ? 'Tier 1 工具箱'
        : grade.includes('紧凑')
          ? '紧凑完整版'
          : '完整版'
  const compatRow = compatRows.find((line) => new RegExp(`\\b${board}\\b`).test(line.split('|')[2] ?? '')) ?? ''
  const verified = !compatRow.includes('🟡')
  const statusLabel = verified
    ? tier
    : /彻底还原[^|]*待验/.test(compatRow)
      ? `${tier} · 彻底还原待验`
      : /卸载[^|]*待验/.test(compatRow)
        ? `${tier} · 卸载待验`
        : `${tier} · 待验收`
  return {
    ...profile,
    name,
    tier,
    verified,
    statusLabel,
    code: board,
    path: `/docs/devices/${board.toLowerCase()}/`,
    codes: [board, ...(profile.board === board ? [] : [profile.board])].join(' / '),
    chip: cpu.match(/`([^`]+)`/)![1],
    ram: ram.match(/`([^`]+)`/)![1],
    wifi: wifi.split('（')[0].replaceAll('`', '').trim(),
  }
})
if (profiles.length !== new Set(devices.map((d) => d.id)).size)
  throw new Error('Hardware index and profile contract differ')
