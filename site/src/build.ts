import { buildDemo } from './demo/shell.ts'
import { copyFileSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { build } from 'esbuild'
import { buildDocs } from './docs.ts'
import { layout, origin, read, type SearchItem } from './shared.ts'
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
const urls: string[] = []
function write(path: string, html: string) {
  const out = 'dist' + path + (path.endsWith('/') ? 'index.html' : '')
  if (path.endsWith('/')) urls.push(origin + path)
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, html)
}
for (const [path, title, content] of [
  ['/', '不刷机，只加能力', home()],
  ['/download/', '下载中心', downloadPage()],
  ['/devices/', '支持机型', devicePage()],
  ['/plugins/', '插件生态', pluginPage()],
  ['/404.html', '页面未找到', notFound],
])
  write(path, layout(path, title, content))
const search: SearchItem[] = []
buildDocs(search, write)
write('/demo/', await buildDemo())
write('/assets/search.json', JSON.stringify(search))
write(
  '/sitemap.xml',
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.map((url) => `<url><loc>${url}</loc></url>`).join('')}</urlset>`,
)
write('/robots.txt', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`)
