import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

async function loadDNS() {
  const entry = fileURLToPath(new URL('../src/dns.tsx', import.meta.url))
  const stub = {
    name: 'stub-dns',
    setup(build) {
      build.onResolve({ filter: /^(preact|preact\/.*|lucide-preact|\.\/api|\.\/ui|\.\/i18n|\.\/dns-health|\.\/model)$/ }, () => ({
        path: 'stubs',
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export default noop
          export const env = {}
          const hooks = env.hooks = []
          export function useState(initial) {
            const i = env.cursor++
            if (!(i in hooks)) hooks[i] = initial
            return [hooks[i], value => { hooks[i] = typeof value === "function" ? value(hooks[i]) : value }]
          }
          export const useRef = initial => useState({current: initial})[0]
          export const jsx = (_, props) => props, jsxs = jsx, Fragment = Symbol.for('preact.fragment')
          export const Activity = noop, Check = noop, ListFilter = noop, Pencil = noop, Plus = noop, RefreshCw = noop, Search = noop, ShieldCheck = noop, Trash2 = noop, X = noop, Zap = noop
          export const api = (...args) => env.api(...args), useRemote = () => env.source
          export const autoDecision = noop, upstreamIssue = noop, upstreamStatus = () => ({})
          export const t = { dnsAutoProbeOptions: {}, dnsProbe: 'probe', dnsApply: 'save', dnsAddUpstream: 'add' }
          export const DNS_AUTOPROBE_PRESET_HOURS = [0, 6, 12, 24]
          export const isDNSCaptureActive = noop, resolveDNSActiveScope = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, Failure = noop, Metric = noop, Modal = noop, Read = noop, Select = noop, Selection = noop, Toggle = noop, count = noop, percent = noop, time = noop, useAction = () => ({run: task => task()}),
            useConsole = () => ({status: { recovery: {} }, reload: noop, notify: noop})
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    stdin: { contents: `export * from ${JSON.stringify(entry)}; export {env} from './api'`, resolveDir: process.cwd() },
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stub],
  })
  return import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`)
}

test('dns normalizeDualWANMode defaults cleanly to auto and honors custom/stock', async () => {
  const mod = await loadDNS()
  assert.equal(mod.normalizeDualWANMode(undefined), 'auto')
  assert.equal(mod.normalizeDualWANMode(''), 'auto')
  assert.equal(mod.normalizeDualWANMode('auto'), 'auto')
  assert.equal(mod.normalizeDualWANMode('custom'), 'custom')
  assert.equal(mod.normalizeDualWANMode('stock'), 'stock')
  assert.equal(mod.normalizeDualWANMode('unknown'), 'auto')
})

const upstream = id => ({ id, name: id, address: 'tls://' + id + '.example', role: 'domestic', enabled: true })

async function optimizer() {
  const { DNSOptimizer, env } = await loadDNS()
  env.hooks.length = 0
  const config = { dual_wan_mode: 'custom', upstreams: [upstream('first')], wan2_upstreams: [upstream('second')] }
  const data = {
    config, dual_wan_dns: { active: true, mode: 'custom' }, cache: {}, upstreams_health: [],
    presets: [upstream('preset'), upstream('preset')],
  }
  const pending = Promise.withResolvers()
  const patches = []
  env.source = { data, reload() {} }
  env.api = async (path, method = 'GET', body) => {
    if (path === '/dns/probe') {
      env.body = body
      return pending.promise
    }
    assert.equal(path, '/dns')
    if (method === 'PATCH') patches.push(body)
    return data
  }
  function render() {
    env.cursor = 0
    const card = DNSOptimizer()
    const elements = []
    function visit(node) {
      if (Array.isArray(node)) return node.forEach(visit)
      if (!node || typeof node !== 'object') return
      elements.push(node)
      visit(node.children)
    }
    visit(card.side)
    visit(card.children.children(data))
    return elements
  }
  const tab = index => render().filter(el => el.role === 'tab')[index].onClick()
  const click = label => render().find(el => el.children === label).onClick()
  const toggle = () => render().find(el => el['aria-label']?.endsWith('WAN2 上游 second'))
  function add(candidate) {
    click('add')
    render().find(el => el.save).save(candidate)
  }
  const finish = () => pending.resolve({ results: [{ ...upstream('preset'), ok: true }], recommended_domestic: ['preset'] })
  tab(1)
  return { tab, click, toggle, add, finish, env, config, patches }
}

test('delayed probe patches only the probed WAN even after switching tabs', async () => {
  for (const index of [1, 0]) {
    const ui = await optimizer()
    ui.tab(index)
    const done = ui.click('probe')
    ui.tab(1 - index)
    ui.finish()
    await done
    assert.deepEqual(ui.patches, [{ [index ? 'wan2_upstreams' : 'upstreams']: [upstream('preset')] }])
  }
})

test('WAN2 probe preserves edits made during the request and rejects an empty custom selection', async () => {
  const ui = await optimizer()
  const done = ui.click('probe')
  ui.toggle().onChange()
  ui.finish()
  await done
  assert.equal(ui.toggle().checked, false)
  await assert.rejects(ui.click('save'), /至少启用一个上游/)
  assert.deepEqual(ui.patches, [])
})

test('server changes during WAN2 probe suppress automatic PATCH', async () => {
  const ui = await optimizer()
  const done = ui.click('probe')
  ui.config.upstreams = [upstream('changed')]
  ui.finish()
  await done
  assert.deepEqual(ui.patches, [])
})

test('WAN2 probe includes saved and draft custom candidates once, without saving a dirty draft', async () => {
  const ui = await optimizer()
  ui.add(upstream('new'))
  const done = ui.click('probe')
  assert.equal(ui.env.body.wan, 'wan2')
  assert.deepEqual(ui.env.body.upstreams, ['second', 'new', 'preset'].map(upstream))
  ui.finish()
  await done
  assert.deepEqual(ui.patches, [])
  await ui.click('save')
  assert.deepEqual(ui.patches[0].wan2_upstreams, ['second', 'new'].map(upstream))
})
