import { strict as assert } from 'node:assert'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, resolve, sep } from 'node:path'
import { gzipSync } from 'node:zlib'
import { chromium } from 'playwright'

// Only synthetic files. Include a script and an external image to check isolation.
function archive(invalid = false) {
  const files = {
    'manifest.json': JSON.stringify({
      format: 1,
      id: 'sample-note',
      name: '演示便签',
      version: '1.2.3',
      arch: 'all',
      kind: 'page',
      icon: 'assets/icon.svg',
      web_ui: { static_dir: 'assets', path: '/index.html', mount: 'menu' },
    }),
    'assets/index.html':
      '<link rel="stylesheet" href="theme.css"><h1>静态页已加载</h1><script>throw Error("script ran")</script><img src="https://invalid.example/logo"><img src="icon.svg">',
    'assets/theme.css': 'h1{color:rgb(10,100,50)}',
    'assets/icon.svg':
      '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="12" fill="green"/></svg>',
    'ui-schema.json': JSON.stringify({
      fields: [{ key: 'title', type: 'text', label: '便签标题', default: '旅行计划' }],
    }),
  }
  if (invalid) files['../outside.txt'] = 'invalid path'
  const blocks = []
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text),
      header = Buffer.alloc(512)
    header.write(name)
    header.write(data.length.toString(8).padStart(11, '0'), 124)
    header.fill(32, 148, 156)
    header.write('0', 156)
    header.write('ustar', 257)
    header.write(
      header
        .reduce((n, b) => n + b, 0)
        .toString(8)
        .padStart(6, '0') + '\0 ',
      148,
    )
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512))
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)])
}
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.json': 'application/json',
}
let leakedApiRequests = []
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost')
  if (url.pathname.startsWith('/api/v1/')) {
    leakedApiRequests.push(`${req.method} ${url.pathname}`)
    res.writeHead(500)
    res.end('unexpected real /api/v1 request in demo')
    return
  }
  const file = resolve('dist', '.' + url.pathname + (url.pathname.endsWith('/') ? 'index.html' : ''))
  try {
    assert(file.startsWith(resolve('dist') + sep))
    const data = await readFile(file)
    res.setHeader('content-type', mime[extname(file)] || 'text/plain')
    res.end(data)
  } catch {
    res.writeHead(404)
    res.end()
  }
})
const browser = await chromium.launch(
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : undefined,
)
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const host = 'http://127.0.0.1:' + server.address().port
const page = await browser.newPage({ viewport: { width: 1440, height: 920 }, locale: 'zh-CN' })
page.setDefaultTimeout(4000)
const errors = []
const fail = (e) => {
  errors.push(String(e))
  console.error(e)
}
page.on('pageerror', fail)
page.on('console', (m) => {
  if (m.type() === 'error') fail(m.text())
})
page.on('requestfailed', (r) => fail(r.url() + ' ' + r.failure().errorText))
page.on('response', (r) => {
  if (r.status() >= 400) fail(r.url() + ' ' + r.status())
})
let github = 0
const example = 'example/zteplus-plugin-notes'
await page.route('**/*', async (route) => {
  const u = new URL(route.request().url())
  if (u.origin === host) return route.continue()
  if (u.origin === 'https://api.github.com') {
    github++
    const sample = u.pathname.endsWith('search/repositories')
      ? {
          items: [
            {
              full_name: example,
              description: '社区示例',
              topics: ['zteplus-plugin'],
              stargazers_count: 1,
            },
          ],
        }
      : u.pathname.includes(example)
        ? {
            tag_name: 'v4.0',
            assets: [
              { id: 91, name: 'notes-arm64.rpkg', size: 65536 },
              { id: 92, name: 'notes-armv5.rpkg', size: 2048 },
            ],
          }
        : {}
    return route.fulfill({ json: sample })
  }
  fail('Unexpected external request ' + u)
  await route.fulfill({ body: '' })
})
const consoleFrame = page.frameLocator('iframe').first()
const f = consoleFrame
const body = f.locator('body')
const link = (path) => f.locator('a[href="' + path + '"]:visible').first()
const button = (label, scope = f) => scope.getByRole('button', { name: label, exact: true }).first()
const api = (path, data, method = data ? 'POST' : 'GET') =>
  body.evaluate(
    async (_, [path, body, method]) => {
      const response = await fetch('/api/v1' + path, { method, body: JSON.stringify(body) })
      const json = await response.json()
      if (!response.ok) throw Error(path + ' ' + json.message)
      return json
    },
    [path, data, method],
  )
async function nav(path) {
  await link(path).click()
  await body.evaluate((_, path) => {
    if (location.pathname !== path) throw Error(location.href)
  }, path)
  assert.equal(page.url(), host + '/demo/')
}
async function installed(id) {
  return (await api('/rpkg')).items.find((i) => i.id === id)
}
const free = async () => (await api('/storage')).plugin_free_bytes
try {
  await page.goto(host)
  await page.locator('.actions a[href="/demo/"]').first().click()
  await f
    .getByText(/巡天 BE5100/)
    .first()
    .waitFor()
  const baseline = await free()
  const rate = (await api('/status')).wan.rx_bps
  await body.evaluate(
    () =>
      new Promise((resolve) => {
        const stream = new EventSource('/api/v1/telemetry/stream')
        stream.addEventListener('sample', () => {
          stream.close()
          resolve()
        })
      }),
  )
  assert.notEqual(rate, (await api('/status')).wan.rx_bps)
  console.log('Signed in, live samples, 3 plugins, baseline bytes', baseline)
  await nav('/devices')
  await f.getByText('客厅电视', { exact: true }).first().click()
  const limit = f.getByLabel('模拟限速')
  await limit.fill('2')
  await button('应用', f.locator('.demo-limit')).click()
  await f.getByText('限速已生效').waitFor()
  assert((await api('/devices')).devices[2].rx_bps <= 2e6)
  await page.keyboard.press('Escape')
  const device = (await api('/devices')).devices[2]
  const deviceAPI = '/devices/' + encodeURIComponent(device.mac)
  const paused = await api(deviceAPI, { internet_paused: true, pause_minutes: 15 }, 'PATCH')
  assert.equal(paused.rx_bps, 0)
  assert(paused.pause_until > 0)
  assert((await api(deviceAPI, { internet_paused: false, role: 'direct_clean' }, 'PATCH')).rx_bps > 0)
  await nav('/traffic')
  await button('1 小时').click()
  await button('24 小时').click()
  await nav('/adblock')
  const feed = await api('/feeds/adblock')
  const counts = []
  for (const bundle of feed.meta.bundles) {
    const result = await api('/feeds/adblock', { action: 'install_batch', presets: bundle.preset_ids })
    counts.push(result.meta.merged_rules)
  }
  assert(counts[0] < counts[1] && counts[1] < counts[2])
  await api('/feeds/adblock', { action: 'disable' })
  assert((await api('/status')).adblock.blocklist_domains < counts[2])
  await api('/adblock/blacklist', { domain: 'demo.example' })
  assert((await api('/adblock/manual')).blacklist.includes('demo.example'))
  await api('/adblock/blacklist/demo.example', {}, 'DELETE')
  assert(!(await api('/adblock/manual')).blacklist.includes('demo.example'))
  assert((await api('/adblock/logs?limit=10')).entries.length === 10)
  await f.locator('.page-tabs button').nth(1).click()
  await f.getByText(/上游/).first().waitFor()
  await f.locator('.dns-card-side button.btn').first().click()
  assert((await api('/dns/probe', {})).recommended_domestic.length)

  await f.locator('.page-tabs button').nth(2).click()
  await f.getByText('nas.home.arpa').first().waitFor()
  await nav('/network')
  await f
    .getByText(/SideStore/)
    .first()
    .waitFor()
  await link('/plugins?ui=lan-speed').click()
  await button('开始测速', f.frameLocator('.rpkg-frame')).click()
  await link('/plugins?ui=ddns').click()
  await button('立即同步', f.frameLocator('.rpkg-frame')).click()
  await link('/plugins?ui=home-dns').click()
  const homeDNS = f.frameLocator('.rpkg-frame')
  await homeDNS.getByLabel('域名', { exact: true }).fill('home.example')
  await homeDNS.getByLabel('内网 IP').fill('192.168.5.21')
  await button('添加记录', homeDNS).click()
  await f.locator('body').evaluate(async () => {
    for (let i = 0; i < 10; i++) {
      const r = await fetch('/api/v1/dns').then((r) => r.json())
      if (r.config.hosts.some((h) => h.domain === 'home.example')) return
      await new Promise((resolve) => requestAnimationFrame(resolve))
    }
    throw Error('DNS host not found')
  })
  const tailRepo = 'MiohalationM/zteplus-plugin-tailscale'
  const standalone = await api('/rpkg/market', { repo: tailRepo })
  assert(!standalone.installed_runtimes?.includes('zteplus-box'))
  assert.equal(standalone.assets.find((a) => a.id === standalone.recommended_package_id).variant, 'slim')
  await nav('/plugins')
  await button('探索市场').click()
  const card = f
    .locator('.market-card')
    .filter({ hasText: /wireguard/i })
    .first()
  await button('获取', card).click()
  await f.getByRole('button', { name: /^(推荐安装|安装轻量版|下载并安装)/ }).first().click()
  await nav('/remote')
  const wgTab = f.locator('.remote-page [role="tab"]').filter({ hasText: 'WireGuard 组网' })
  await wgTab.waitFor()
  assert((await free()) < baseline)
  console.log('Marketplace install, bytes remaining', await free())
  await wgTab.click()
  const plugin = f.frameLocator('.rpkg-frame')
  await button('扫码配置预览', plugin).click()
  await plugin.getByText(/示意码/).waitFor()
  await nav('/plugins')
  const inspect = async (buffer) =>
    body.evaluate(
      async (_, array) => {
        const form = new FormData()
        form.append('package', new Blob([new Uint8Array(array)]), 'note.rpkg')
        const r = await fetch('/api/v1/rpkg/inspect', { method: 'POST', body: form })
        return r.ok
      },
      [...buffer],
    )
  assert(await inspect(archive()))
  assert(!(await inspect(archive(true))))
  assert(!(await inspect(Buffer.from('invalid'))))
  await button('导入插件').click()
  await f
    .locator('input[type=file][aria-label="选择插件包"]')
    .setInputFiles({ name: 'sample.rpkg', mimeType: 'application/gzip', buffer: gzipSync(archive()) })
  await f.getByText('演示便签', { exact: true }).first().waitFor()
  await button('立即安装').click()
  await link('/plugins?ui=sample-note').click()
  await plugin.getByText('静态页已加载').waitFor()
  const local = await installed('sample-note')
  assert(local.icon_url.startsWith('data:image/svg+xml'))
  assert.equal(local.config.title, '旅行计划')
  assert.equal(await plugin.locator('h1').evaluate((el) => getComputedStyle(el).color), 'rgb(10, 100, 50)')
  assert.equal(await plugin.locator('script').count(), 0)
  console.log('Local gzip, manifest, schema, sandboxed page, CSS and icon OK')
  await nav('/plugins')
  await f.locator('.rpkg-tabs button').first().click()
  const localCard = f.locator('.rpkg-card').filter({ hasText: '演示便签' })
  await button('配置', localCard).click()
  await f.locator('dialog input').first().waitFor({ state: 'attached' })
  assert.equal((await f.locator('dialog').getByText('便签标题', { exact: false }).count()) > 0, true)
  await f
    .locator('dialog input[type=file]')
    .setInputFiles({
      name: 'new.svg',
      mimeType: 'image/svg+xml',
      buffer: Buffer.from(
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="blue"/></svg>',
      ),
    })
  await button('恢复默认').waitFor()
  assert.notEqual((await installed('sample-note')).icon_url, local.icon_url)
  await button('恢复默认').click()
  await button('上传图标').waitFor()
  assert.equal((await installed('sample-note')).icon_url, local.icon_url)
  await button('取消', f.locator('dialog')).click()
  await button('脚本演示').click()
  await f.locator('.demo-editor input[name=id]').fill('test-script')
  await f.locator('.demo-editor input[name=title]').fill('示例脚本')
  await button('保存并模拟启动').click()
  const scriptCard = f.locator('.rpkg-card').filter({ hasText: '示例脚本' })
  await button('停止', scriptCard).click()
  await button('启动', scriptCard).click()
  await button('日志', scriptCard).click()
  await f
    .getByText(/模拟服务启动/)
    .first()
    .waitFor()
  await page.keyboard.press('Escape')
  await button('脚本演示').click()
  await f.locator('.demo-editor select').selectOption('test-script')
  await f.locator('.demo-editor textarea[name=run]').fill('echo "edited"')
  await button('保存并模拟启动').click()
  assert.equal((await api('/rpkg/test-script/config')).run_script, 'echo "edited"')
  const third = await api('/rpkg/market', { repo: example })
  assert.equal(third.recommended_package_id, 91)
  assert.equal(third.assets[1].arch_match, false)
  const beforeThird = await free()
  const extra = await api('/rpkg/market', { repo: example, package: 91, install: true })
  assert.equal(beforeThird - (await free()), 65536)
  const path = '/rpkg/' + extra.id
  await api(path + '/config', { values: { name: 'example' }, mcp_enabled: false }, 'PUT')
  assert.equal((await installed(extra.id)).config.name, 'example')
  assert.equal((await api('/ai')).plugin_tools.find((i) => i.id === extra.id).enabled, false)
  await api(path + '/stop', {})
  assert.equal((await installed(extra.id)).running, false)
  await api(path + '/start', {})
  assert((await api(path + '/logs')).logs.includes('模拟服务'))
  await api(path + '/remove', {})
  assert.equal(beforeThird, await free())
  const tail = await api('/rpkg/market', { repo: tailRepo })
  // The recommended WireGuard install above also installs the shared runtime.
  assert(tail.installed_runtimes.includes('zteplus-box'))
  assert.equal(tail.recommended_package_id, tail.shared_package_id)
  assert.equal(tail.assets.find((a) => a.id === tail.recommended_package_id).variant, 'shared')
  assert.equal(tail.assets.find((a) => a.variant === 'full').fits_storage, false)
  assert.equal(tail.shared_runtime_repo, 'MiohalationM/zteplus-plugin-box')
  assert(tail.shared_package_id > 0 && tail.standalone_package_id > 0)
  await assert.rejects(api('/rpkg/market', { repo: tailRepo, package: 2, install: true }))
  assert.equal(beforeThird, await free())
  const boxRel = await api('/rpkg/market', { repo: 'MiohalationM/zteplus-plugin-box' })
  assert.equal(boxRel.tag_name, 'v2.5.0')
  const runtimeRepo = 'MiohalationM/zteplus-plugin-runtime'
  const runtime = await api('/rpkg/market', { repo: runtimeRepo })
  assert.equal(runtime.tag_name, 'v1.0.0')
  const base = await api('/rpkg/market', { repo: runtimeRepo, package: runtime.recommended_package_id, install: true })
  assert.equal(base.id, 'zteplus-runtime')
  const installedBase = await installed(base.id)
  assert.equal(installedBase.manifest.kind, 'runtime')
  assert.equal(installedBase.manifest.entry, 'bin/zteplus-runtime')
  assert.equal(installedBase.running, false)
  const updated = await api('/rpkg/market', { repo: tailRepo })
  assert(updated.installed_runtimes.includes(base.id))
  assert.equal(updated.installed_runtime_versions[base.id], '1.0.0')
  await api('/rpkg/zteplus-runtime/remove', {})
  assert.equal((await api('/rpkg/market', { repo: 'MiohalationM/zteplus-plugin-ddns' })).tag_name, 'v1.1.2')
  assert.equal((await api('/rpkg/market', { repo: 'MiohalationM/zteplus-plugin-lan-speed' })).tag_name, 'v1.1.2')
  assert.equal((await api('/rpkg/market', { repo: 'MiohalationM/zteplus-plugin-mcast-relay' })).tag_name, 'v1.0.0')
  const sshRepo = 'MiohalationM/zteplus-plugin-ssh-tunnel'
  const sshRel = await api('/rpkg/market', { repo: sshRepo })
  assert.equal(sshRel.tag_name, 'v1.1.2')
  assert.equal(sshRel.shared_runtime_repo, 'MiohalationM/zteplus-plugin-box')
  await api('/rpkg/market', { repo: sshRepo, package: sshRel.shared_package_id, install: true })
  await nav('/remote')
  await f.locator('.remote-page [role="tab"]').filter({ hasText: 'SSH 内网穿透' }).click()
  await button('探测并锁定指纹', plugin).click()
  await plugin.getByText(/ED25519（已锁定）/).waitFor()
  await button('保存并连接', plugin).click()
  await plugin.getByText(/泛域名就绪/).waitFor()
  assert.equal((await api('/rpkg/ssh-tunnel/rollback', {}, 'DELETE')).ok, true)
  await api('/rpkg/ssh-tunnel/remove', {})
  assert.equal(beforeThird, await free())
  console.log('Schema UI, script editing, lifecycle, third-party, storage floor, rollback cleanup, ssh-tunnel v1.1.0 wizard and variant matching OK')
  await api('/rpkg/market', { repo: tailRepo, package: tail.recommended_package_id, install: true })
  // External API changes are picked up by the mounted page's 10 s inventory poll.
  const remoteTabs = f.locator('.remote-page [role="tab"]')
  await remoteTabs.filter({ hasText: 'Tailscale 组网' }).click({ timeout: 15000 })
  assert.equal(await remoteTabs.filter({ hasText: 'SSH 内网穿透' }).count(), 0)
  await button('启用子网路由', plugin).click()
  await button('停用子网路由', plugin).waitFor()
  await nav('/ai')
  const initial = await api('/ai')
  assert.equal(initial.tools.length, 32)
  function checkStock(state, read, write) {
    assert.equal(state.tools.find(t => t.name === 'stock_web_status').enabled, read)
    assert.equal(state.tools.find(t => t.name === 'stock_web_manage').enabled, write)
  }
  checkStock(initial, false, false)
  await button('开放内置工具').click()
  await button('仅只读诊断').waitFor()
  assert((await api('/ai')).allow_write)
  checkStock(await api('/ai'), false, false)
  await button('仅只读诊断').click()
  assert.equal((await api('/ai')).allow_write, false)
  checkStock(await api('/ai/stock-web/verify', { enable: true }), true, false)
  checkStock(await api('/ai', { allow_write: true }, 'PATCH'), true, true)
  checkStock(await api('/ai/stock-web/credential', {}, 'DELETE'), false, false)
  await api('/ai', { allow_write: false }, 'PATCH')
  const revoked = await api('/ai/token', {}, 'DELETE')
  assert.equal(revoked.enabled, false)
  assert.equal(revoked.configured, false)
  const renewed = await api('/ai', { enabled: true }, 'PATCH')
  assert(renewed.enabled && renewed.configured && renewed.token)
  assert.notEqual(renewed.token, initial.token)
  const clients = f.locator('.ai-tabs button')
  await clients.first().waitFor()
  assert.equal(await clients.count(), 5)
  for (const client of await clients.all()) {
    await client.click()
    await f.locator('.ai-snippet').first().waitFor()
  }
  await nav('/system')
  const tabs = f.locator('.page-tabs button')
  await tabs.nth(1).click()
  await f
    .getByText(/Webhook/i)
    .first()
    .waitFor()
  await tabs.nth(0).click()
  await f.getByText('高级运维与硬件详情', { exact: false }).first().click()
  await f.locator('#health-center').waitFor()
  await button('事件记录').click()
  await f.locator('.event-group').first().waitFor()
  await page.keyboard.press('Escape')
  await page.getByLabel('手机视口').click()
  assert.equal(await body.evaluate(() => innerWidth), 390)
  await page.getByLabel('桌面视口').click()
  const before = await f.locator('html').getAttribute('data-theme')
  const flipped = before === 'light' ? 'dark' : 'light'
  await f.locator('.theme-toggle:visible').first().click()
  await f.locator(`html[data-theme="${flipped}"]`).waitFor()
  await page.waitForTimeout(550)
  await f.locator('.theme-toggle:visible').first().click()
  await f.locator(`html[data-theme="${before}"]`).waitFor()
  await page.locator('#reset').click()
  await f
    .getByText(/巡天 BE5100/)
    .first()
    .waitFor()
  assert.equal(await free(), baseline)
  await nav('/devices')
  await page.reload()
  await f
    .getByText(/巡天 BE5100/)
    .first()
    .waitFor()
  assert(github >= 2)
  const beforeOffline = github
  await page.context().setOffline(true)
  assert.equal((await api('/rpkg/market', { query: '' })).length, 11)
  assert((await api('/rpkg/market', { repo: tailRepo })).recommended_package_id)
  assert.equal(github, beforeOffline)
  await page.context().setOffline(false)
  await page.setViewportSize({ width: 375, height: 812 })
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  assert(await body.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  console.log(
    'DNS, traffic policies, all embedded demos, malformed archives, offline fallback and 375px OK',
  )
  assert.deepEqual(leakedApiRequests, [])
  assert.deepEqual(errors, [])
  console.log('Navigation, timeline, themes, 390px, reset and reload OK. No errors or failed requests.')
} catch (e) {
  console.error('UI:', (await body.innerText({ timeout: 900 }).catch(() => '')).slice(-800))
  throw e
} finally {
  await browser.close()
  server.close()
}
