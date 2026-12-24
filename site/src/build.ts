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
    '面向自有中兴原厂路由器的开源增强套件。手机连上 Wi-Fi 即可安装，加密 DNS、设备管理、热加载插件与 AI 运维，一键还原原厂。',
  ],
  [
    '/download/',
    '下载中心',
    downloadPage(),
    '下载 ZTEPlus 工具箱（Android / Windows / macOS / Linux），支持原厂 config.bin 冷备、一键固化公钥 SSH 与无损安装恢复。',
  ],
  [
    '/devices/',
    '支持机型',
    devicePage(),
    '查询 ZTEPlus 已支持的中兴路由器型号、主板代号、最低固件版本、无线方案与多核解除限制实测数据。',
  ],
  [
    '/plugins/',
    '插件生态',
    pluginPage(),
    '探索 ZTEPlus 热加载 RPKG v1 插件生态：5 款 MIT 官方插件源码与免固件 SDK、AI 辅助封装指南。',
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
