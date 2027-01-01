import { createHash } from 'node:crypto'
import { buildDemo } from './demo/shell.ts'
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { build } from 'esbuild'
import { buildDocs } from './docs.ts'
import { layout, origin, read, setAssetVersions, type SearchItem } from './shared.ts'
import { home, downloadPage, devicePage, pluginPage, notFound } from './pages.ts'

rmSync('dist', { recursive: true, force: true })
mkdirSync('dist/assets', { recursive: true })
writeFileSync('dist/CNAME', read('CNAME').trim())
copyFileSync('.nojekyll', 'dist/.nojekyll')
for (const file of readdirSync('../docs/assets').filter((f) => f.endsWith('.png'))) {
  copyFileSync('../docs/assets/' + file, 'dist/assets/' + file)
}
copyFileSync('../web/src/mark.svg', 'dist/assets/mark.svg')
copyFileSync(
  'node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2',
  'dist/assets/inter.woff2',
)
for (const pkg of ['@fontsource-variable/inter', 'lucide-static']) {
  copyFileSync(`node_modules/${pkg}/LICENSE`, `dist/assets/${pkg.split('/').at(-1)}-LICENSE.txt`)
}
await build({
  entryPoints: ['src/app.ts', 'src/style.css'],
  bundle: true,
  minify: true,
  outdir: 'dist/assets',
  target: 'es2020',
  external: ['/assets/*'],
})
const shortHash = (file: string) =>
  createHash('sha256').update(readFileSync(file)).digest('hex').slice(0, 8)
setAssetVersions(shortHash('dist/assets/style.css'), shortHash('dist/assets/app.js'))
const urls: string[] = []
function write(path: string, html: string) {
  const out = 'dist' + path + (path.endsWith('/') ? 'index.html' : '')
  if (path.endsWith('/')) urls.push(origin + path)
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, html)
}
for (const [path, title, content, desc] of [
  [
    '/',
    '原厂固件，无损增强',
    home(),
    '中兴原厂路由器免刷机开源开永久 SSH 工具箱与增强面板（支持星云 MAX / BE7200 / BE6800 / BE5100 / BE3600 / AX5400 Pro+ / AX3000）。手机（Android / iOS 未签名 IPA）连 Wi-Fi 即可冷备、开 SSH 并无损部署加密 DNS、热加载插件市场与 AI MCP，随时一键还原。',
  ],
  [
    '/download/',
    '下载中心',
    downloadPage(),
    '下载 ZTEPlus 工具箱（Android APK / iOS 未签名 IPA / Windows / macOS / Linux，提供官方加速分流与 SHA256 校验），支持中兴路由器原厂 config.bin 冷备、开启永久公钥 SSH、关闭静默升级与一键还原原厂。',
  ],
  [
    '/devices/',
    '支持机型',
    devicePage(),
    '查询 ZTEPlus 已支持的中兴路由器型号与板号（问天 BE7200 Max / BE7200 Pro+ / BE6800 Pro+、星云 MAX、巡天 BE5100 Pro+ / BE5100 / BE3600 Pro / AX5400 Pro+ / AX3000 Pro+ / AX3000 / AX3000T / 巡天青春版 AX1500）、最低固件版本与真机实测数据。',
  ],
  [
    '/plugins/',
    '插件生态',
    pluginPage(),
    '探索 ZTEPlus 免重启热加载插件市场：官方统一公共底座（zteplus-box，开放 Lua 5.1 安全沙箱与 7 项微工具）、9 款 MIT 官方开源插件、远程访问集中管理、USB 双向迁移与 RPKG v1.2 零路由器开发指南。',
  ],
  ['/404.html', '页面未找到', notFound, '页面未找到，试试站内搜索或返回 ZTEPlus 首页。'],
] as const)
  write(path, layout(path, title, content, desc))
const search: SearchItem[] = []
buildDocs(search, write)
write('/demo/', await buildDemo())
write('/assets/search.json', JSON.stringify(search))
write(
  '/sitemap.xml',
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.map((url) => `<url><loc>${url}</loc></url>`).join('')}</urlset>`,
)
write('/robots.txt', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`)
