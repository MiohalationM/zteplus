import { updateDownloads } from './downloads.ts'
import { strict as assert } from 'node:assert'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { JSDOM } from 'jsdom'
import { cnbReleases, github, latestRelease, origin, read, type SearchItem } from './shared.ts'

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
    const assetSet = new Set(downloads.map((link) => link.dataset.asset))
    assert.equal(assetSet.size, 8)
    assert.ok(assetSet.has('ZTEPlus-Tool-ios-arm64.ipa'), 'Missing iOS IPA download asset')
    for (const link of downloads)
      assert.equal(link.href, `https://dl.zteplus.org/${latestRelease}/` + link.dataset.asset)
    const cnbFallbacks = [...doc.querySelectorAll<HTMLAnchorElement>('a[data-cnb-asset]')]
    assert.equal(new Set(cnbFallbacks.map((link) => link.dataset.cnbAsset)).size, 8)
    for (const link of cnbFallbacks)
      assert.equal(link.href, `${cnbReleases}/download/${latestRelease}/` + link.dataset.cnbAsset)
    const ghFallbacks = [...doc.querySelectorAll<HTMLAnchorElement>('a[data-github-asset]')]
    assert.equal(new Set(ghFallbacks.map((link) => link.dataset.githubAsset)).size, 8)
    for (const link of ghFallbacks)
      assert.equal(link.href, `${github}/releases/download/${latestRelease}/` + link.dataset.githubAsset)
    const starCta = doc.querySelector<HTMLAnchorElement>('#download-thanks [data-star-cta]')
    assert.ok(starCta, 'Missing post-download Star prompt dialog on /download/')
    assert.equal(starCta.href, github)

    const full = { tag_name: 'v2.4.9', assets: downloads.map(link => ({ name: link.dataset.asset! })) }
    const older = { tag_name: 'v2.3.3', assets: full.assets.filter(a => !a.name.endsWith('.ipa')) }
    for (const first of [full, older, { ...full, assets: full.assets.filter(a => a.name !== 'SHA256SUMS.txt') },
      { ...full, assets: [{ name: 'SHA256SUMS.txt' }] }, { ...full, tag_name: 'bad' }, { ...full, assets: null }]) {
      const copy = doc.cloneNode(true) as Document
      const ios = copy.querySelector('[data-os="ios"]')!
      ios.classList.add('is-recommended')
      const badge = ios.querySelector<HTMLElement>('.os-badge')!
      badge.hidden = false
      const calls: string[] = []
      await updateDownloads(copy, async url => {
        calls.push(String(url))
        return Response.json(calls.length === 1 ? first : older)
      })
      assert.equal(calls[0], 'https://dl.zteplus.org/latest.json')
      assert.equal(calls.length, first === full || first === older ? 1 : 2)
      if (calls.length === 2) assert.match(calls[1], /^https:\/\/api\.github\.com\//)
      const expected = first === full ? full : older
      assert.equal(badge.hidden, first !== full)
      assert.equal(ios.classList.contains('is-recommended'), first === full)
      for (const a of copy.querySelectorAll<HTMLAnchorElement>('[data-asset],[data-cnb-asset],[data-github-asset]')) {
        const name = a.dataset.asset || a.dataset.cnbAsset || a.dataset.githubAsset!
        if (expected.assets.some(asset => asset.name === name)) {
          const base = a.dataset.asset
            ? 'https://dl.zteplus.org'
            : a.dataset.cnbAsset
              ? cnbReleases + '/download'
              : github + '/releases/download'
          assert.equal(a.href, base + '/' + expected.tag_name + '/' + name)
        } else {
          assert.equal(a.href, a.dataset.cnbAsset ? cnbReleases : github + '/releases')
          assert.match(a.textContent!, /Releases.*v2\.3\.3 暂未包含/)
        }
      }
    }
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
const demoRuntime = read('dist/demo/demo-runtime.js')
assert.ok(!demoRuntime.includes('api.github.com') && !demoRuntime.includes('search/repositories'),
  'Online demo must never query live third-party GitHub community repositories')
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
