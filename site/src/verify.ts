import { strict as assert } from 'node:assert'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { JSDOM } from 'jsdom'
import { github, latestRelease, origin, read, type SearchItem } from './shared.ts'

assert.equal(read('dist/CNAME'), 'zteplus.org')
for (const f of ['.nojekyll', 'index.html', '404.html']) assert.ok(existsSync('dist/' + f), f)
const pages = new Map<string, Set<string>>()
const refs: [string, string][] = []
const images = new Set<string>()
for (const file of readdirSync('dist', { recursive: true, encoding: 'utf8' }).filter((f) =>
  f.endsWith('.html'),
)) {
  const path = '/' + file.replaceAll('\\', '/').replace(/index\.html$/, '')
  const doc = new JSDOM(read('dist/' + file)).window.document
  if (path === '/demo/console.html') {
    const scripts = [...doc.scripts]
    const runtime = scripts.findIndex((s) => s.getAttribute('src') === '/demo/demo-runtime.js' && !s.type)
    assert.ok(
      runtime >= 0 && runtime < scripts.findIndex((s) => s.type === 'module'),
      'Demo runtime must precede the console',
    )
    assert.ok(doc.getElementById('app'))
  } else
    assert.equal(doc.querySelectorAll('h1').length, 1, 'Missing or repeated primary heading on ' + path)
  assert.equal(
    doc.querySelectorAll('.prose pre').length,
    doc.querySelectorAll('.prose [data-copy]').length,
    'Copy control missing on ' + path,
  )
  if (path === '/download/') {
    const downloads = [...doc.querySelectorAll<HTMLAnchorElement>('a[data-asset]')]
    assert.equal(new Set(downloads.map((link) => link.dataset.asset)).size, 7)
    for (const link of downloads)
      assert.equal(link.href, `https://dl.zteplus.org/${latestRelease}/` + link.dataset.asset)
    const ghFallbacks = [...doc.querySelectorAll<HTMLAnchorElement>('a[data-github-asset]')]
    assert.equal(new Set(ghFallbacks.map((link) => link.dataset.githubAsset)).size, 7)
    for (const link of ghFallbacks)
      assert.equal(link.href, `${github}/releases/download/${latestRelease}/` + link.dataset.githubAsset)
  }
  const ids = [...doc.querySelectorAll('[id]')].map((el) => el.id)
  assert.equal(ids.length, new Set(ids).size, 'Duplicate IDs on ' + path)
  pages.set(path, new Set(ids))
  for (const el of doc.querySelectorAll('[href],[src],[srcset],[data-open],meta[property="og:image"]')) {
    for (const attr of ['href', 'src', 'srcset', 'data-open', 'content']) {
      const value = el.getAttribute(attr)
      if (value) refs.push([path, attr === 'data-open' ? '#' + value : value])
    }
  }
  doc.defaultView?.close()
}
for (const dir of ['assets', 'demo'])
  for (const file of readdirSync('dist/' + dir)) {
    const from = '/' + dir + '/' + file
    if (file.endsWith('.css')) {
      for (const match of read('dist' + from).matchAll(/url\(["']?([^"')]+)["']?\)/g))
        refs.push([from, match[1]])
    }
    // Check Vite's import() targets, static imports and preload map, including
    // route chunks that do not appear in any HTML document.
    if (dir === 'assets' && file.endsWith('.js')) {
      for (const [, ref] of read('dist' + from).matchAll(
        /["']((?:\.\/|\/?assets\/)[\w.-]+\.(?:js|css|svg|woff2))["']/g,
      ))
        refs.push([ref.startsWith('assets/') ? '/' : from, ref])
    }
  }
for (const file of readdirSync('../src/zteplus/web/dist/assets')) {
  assert.ok(
    readFileSync('dist/assets/' + file).equals(readFileSync('../src/zteplus/web/dist/assets/' + file)),
    'Changed console resource: ' + file,
  )
}
const search: SearchItem[] = JSON.parse(read('dist/assets/search.json'))
for (const item of search) refs.push(['/', item.path])
let anchors = 0,
  links = 0,
  assets = 0
const errors: string[] = []
for (const [from, ref] of refs) {
  const url = new URL(ref, origin + from)
  if (url.origin !== origin) continue
  const path = decodeURIComponent(url.pathname)
  const id = decodeURIComponent(url.hash.slice(1))
  if (pages.has(path)) {
    links++
    if (id) anchors++
    if (id && !pages.get(path)!.has(id)) errors.push(`${from} → ${ref}`)
  } else if (existsSync('dist' + path) && !path.endsWith('/')) {
    assets++
    if (path.endsWith('.png')) images.add(path)
  } else errors.push(`${from} → ${ref}`)
}
assert.equal(errors.length, 0, 'Broken links:\n' + errors.join('\n'))
assert.equal(images.size, readdirSync('../docs/assets').filter((f) => f.endsWith('.png')).length)
console.log(
  `Verified ${pages.size} pages, ${links} internal links (${anchors} anchors), ${assets} resource references, ${images.size} screenshots. CNAME and .nojekyll OK.`,
)
