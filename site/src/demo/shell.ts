import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { plugins } from '../pages.ts'
import { build } from 'esbuild'
import { assetVersions, devices, icon, read, origin, source } from '../shared.ts'

const consoleDir = '../src/zteplus/web/dist'
export async function buildDemo() {
  mkdirSync('dist/demo', { recursive: true })
  // Vite's preload helper and the font stylesheet both use absolute /assets/ URLs.
  cpSync(consoleDir + '/assets', 'dist/assets', { recursive: true, force: false, errorOnExist: true })
  for (const file of ['theme.js', 'licenses.txt', 'geist-license.txt'])
    cpSync(consoleDir + '/' + file, 'dist/demo/' + file)
  const html = read(consoleDir + '/index.html')
    .replace('src="/theme.js"', 'src="/demo/theme.js"')
    .replace(
      '<title>ZTEPlus</title>',
      `<title>ZTEPlus · 模拟控制台</title>
      <meta name="robots" content="noindex">
      <meta name="referrer" content="no-referrer">
      <script src="/demo/demo-runtime.js"></script>`,
    )
  writeFileSync('dist/demo/console.html', html)
  const tools = Array.from(
    source('src/zteplus/internal/server/ai.go').matchAll(
      /Name: "([^"]+)", Category: "([^"]+)", Label: "([^"]+)", Description: "([^"]+)", Write: (true|false)(, StockTuning: true)?/g,
    ),
    ([, name, category, label, description, write, stock]) => ({
      name,
      category,
      label,
      description,
      write: write === 'true',
      stock_tuning: !!stock,
    }),
  )
  if (
    !tools.length ||
    tools.length !==
      (source('src/zteplus/internal/server/ai.go').match(/\{Name: "[^"]+", Category:/g) || []).length
  )
    throw Error('Check the MCP tool catalog format')
  const catalog = plugins.map(([glyph, name, id, description, size]) => ({
    id,
    name,
    description,
    svg: icon(glyph),
    sizes: size.split('/').map((s) => parseFloat(s)),
  }))
  await build({
    entryPoints: ['src/demo/demo-runtime.ts', 'src/demo/toolbar.ts', 'src/demo/demo.css'],
    outdir: 'dist/demo',
    format: 'iife',
    target: 'es2022',
    bundle: true,
    minify: true,
    define: {
      DEMO_TOOLS: JSON.stringify(tools),
      DEMO_CATALOG: JSON.stringify(catalog),
      DEMO_CPU: JSON.stringify(devices.find((d) => d.board === 'SR7100')!.chip),
      DEMO_SKILL: JSON.stringify(source('skills/zteplus-router/SKILL.md')),
    },
  })
  const hashOf = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex').slice(0, 8)
  const demoCssV = hashOf('dist/demo/demo.css')
  const toolbarV = hashOf('dist/demo/toolbar.js')
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
    <meta name="color-scheme" content="light dark">
    <title>在线体验 · ZTEPlus</title><link rel="canonical" href="${origin}/demo/">
    <meta name="description" content="在浏览器中体验真实 ZTEPlus 控制台。无需路由器，模拟家庭网络、加密 DNS 和插件安装。">
    <script>try{var s=localStorage.getItem('site-theme');var m=matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light';var t=(s==='light'||s==='dark')?s:m;document.documentElement.dataset.theme=t;if(s==='light'||s==='dark'){localStorage.setItem('zteplus-theme',s)}else{localStorage.removeItem('zteplus-theme')}}catch{}</script>
    <link rel="icon" href="/assets/mark.svg"><link rel="stylesheet" href="/assets/style.css${assetVersions.style ? '?v=' + assetVersions.style : ''}">
    <link rel="stylesheet" href="/demo/demo.css?v=${demoCssV}"><script defer src="/demo/toolbar.js?v=${toolbarV}"></script>
    </head><body><header>
    <a href="/" class="brand" aria-label="返回官网" title="返回官网">${icon('chevron-left')}<img src="/assets/mark.svg" width="27" height="27" alt="">ZTEPlus</a>
    <div class="badge"><h1>在线交互演示</h1><span>本地模拟数据，不改动任何真实设备</span></div>
    <div class="switcher" role="group" aria-label="预览尺寸">
    <button aria-pressed="true" data-size="desktop" aria-label="桌面视口">${icon('monitor')}<span>桌面</span></button>
    <button aria-pressed="false" data-size="phone" aria-label="手机视口">${icon('smartphone')}<span>手机</span></button></div>
    <button id="reset" title="重置演示" aria-label="重置演示">${icon('rotate-ccw')}<span>重置演示</span></button>
    <a class="btn primary" href="/download/" aria-label="下载工具箱">${icon('download')}<span>下载工具箱</span></a></header>
    <main><iframe title="ZTEPlus 模拟控制台" allow="clipboard-write" src="/demo/console.html"></iframe></main>
    <div role="status" hidden>已重置演示数据</div>
    </body></html>`
}
