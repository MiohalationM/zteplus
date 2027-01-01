import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import { formatSnapshotRestoreWarnings } from '../src/model.ts'

async function loadSystemHelpers() {
  const entry = fileURLToPath(new URL('../src/system.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-system-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact|lucide-preact|\.\/api|\.\/ui|\.\/maintenance|\.\/notifications|\.\/appearance-modal|\.\/ai)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onResolve({ filter: /^preact\// }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export default noop
          export const useCallback = (fn) => fn, useEffect = noop, useRef = () => ({ current: true }), useState = () => [null, noop]
          export const lazy = () => noop, Suspense = noop
          export const jsx = noop, jsxs = noop, Fragment = noop
          export const api = noop, formatApiError = (e) => String(e), useRemote = noop, waitAndReload = noop, waitForServerAndReload = () => noop
          export const Activity = noop, AlertTriangle = noop, Archive = noop, ArrowUpRight = noop, BookOpen = noop, ChevronRight = noop, Clock = noop, Cpu = noop, Download = noop, HardDrive = noop, HeartPulse = noop, Info = noop, LayoutDashboard = noop, Network = noop, Pin = noop, Plus = noop, Power = noop, RefreshCw = noop, RotateCcw = noop, Router = noop, ShieldCheck = noop, Trash2 = noop, Upload = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, CopyButton = noop, Failure = noop, Facts = noop, Loader = noop, Meter = noop, Modal = noop, Password = noop, Selection = noop, Select = noop, Toggle = noop
          export const bytes = (n) => String(n ?? '—'), count = (n) => String(n ?? '0'), time = (v) => v ? 'T(' + v + ')' : '—', uptime = (s) => String(s), useAction = noop, useConsole = noop, useMinimalView = () => [false, noop]
          export const DiagnosticsCard = noop, UpdateCard = noop
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

const systemModPromise = loadSystemHelpers()

test('web package manifests are bumped to v2.0.0', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'))
  assert.equal(pkg.version, '2.0.0')
  assert.equal(lock.version, '2.0.0')
  assert.equal(lock.packages[''].version, '2.0.0')
})

test('formatSnapshotRestoreWarnings preserves ALL warnings instead of truncating to the first item', () => {
  assert.deepEqual(formatSnapshotRestoreWarnings(undefined), [])
  assert.deepEqual(formatSnapshotRestoreWarnings(null), [])
  assert.deepEqual(formatSnapshotRestoreWarnings(['  ', '']), [])
  assert.deepEqual(
    formatSnapshotRestoreWarnings([
      ' DNS 热加载未完成 ',
      '去广告规则需要重试',
      '',
      '设备防火墙策略待重新同步',
    ]),
    ['DNS 热加载未完成', '去广告规则需要重试', '设备防火墙策略待重新同步'],
  )
})

test('buildPlanFacts and formatSnapshotSummary format clean non-proxy backup and snapshot details', async () => {
  const { buildPlanFacts, formatSnapshotSummary } = await systemModPromise

  const fullRows = buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    encrypted: false,
    dns_enabled: true,
    dns_upstreams: 4,
    hosts: 3,
    adblock_enabled: true,
    lists: 3,
    rules: 12,
    devices: 8,
    paused: 1,
    ipv6_rules: 2,
    sidestore_enabled: true,
    wol: 1,
  })
  const fullMap = Object.fromEntries(fullRows)
  assert.deepEqual(Object.keys(fullMap), [
    '备份时间',
    '加密状态',
    'DNS 优选',
    '去广告',
    '设备策略',
    'IPv6 放行规则',
    'SideStore 续签',
    '网络唤醒',
  ])
  assert.equal(fullMap['备份时间'], 'T(2026-12-17T10:00:00Z)')
  assert.equal(fullMap['加密状态'], '未加密（明文）')
  assert.equal(fullMap['DNS 优选'], '已开启 · 4 上游 · 3 内网域名')
  assert.equal(fullMap['去广告'], '已开启 · 列表 3 / 手动规则 12')
  assert.equal(fullMap['IPv6 放行规则'], '2 条')
  assert.equal(fullMap['SideStore 续签'], '已开启')
  assert.equal(fullMap['网络唤醒'], '1 台')

  const minimalRows = buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    devices: 2,
    paused: 0,
    lists: 1,
    rules: 0,
    wol: 0,
  })
  const minimalMap = Object.fromEntries(minimalRows)
  const withRecipes = Object.fromEntries(buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    devices: 2,
    paused: 0,
    lists: 1,
    rules: 0,
    wol: 0,
    plugin_recipes: 3,
  }))
  assert.equal(withRecipes['插件配置配方'], '3 个（恢复后可在插件中心按需应用）')

  const zeroRecipes = Object.fromEntries(buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    devices: 2,
    paused: 0,
    lists: 1,
    rules: 0,
    wol: 0,
    plugin_recipes: 0,
  }))
  assert.equal('插件配置配方' in zeroRecipes, false)

  assert.equal('加密状态' in minimalMap, false)
  assert.equal('DNS 优选' in minimalMap, false)
  assert.equal('IPv6 放行规则' in minimalMap, false)
  assert.equal('SideStore 续签' in minimalMap, false)
  assert.equal('插件配置配方' in minimalMap, false)
  assert.equal(minimalMap['过滤列表 / 手动规则'], '1 / 0')

  assert.equal(
    formatSnapshotSummary({
      dns_enabled: true,
      adblock_enabled: true,
      lists: 2,
      rules: 5,
      devices: 4,
      ipv6_rules: 1,
      sidestore_enabled: true,
    }),
    'DNS 开 · 去广告 开 · 2 列表 / 5 规则 / 4 设备 / 1 IPv6 / SideStore',
  )
  assert.equal(
    formatSnapshotSummary({
      dns_enabled: true,
      adblock_enabled: false,
    }),
    'DNS 开 · 去广告 关',
  )
  assert.equal(formatSnapshotSummary(undefined), '')
})

test('multi-model firmware display and unknownUpgrade copy do not hardcode BE5100 / 4B8', async () => {
  const { resolveSystemFirmware } = await systemModPromise
  const i18nSrc = readFileSync(new URL('../src/i18n.ts', import.meta.url), 'utf8')
  assert.equal(i18nSrc.includes('4B8'), false, 'i18n.ts must not hardcode BE5100 4B8+ firmware copy')
  assert.equal(i18nSrc.includes('伴侣'), false, 'i18n.ts must not contain forbidden terminology')

  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.7B4.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '固件基线', value: 'V1.0.0.7B4.8000' },
  )
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware: 'V1.0.0.7B4.8000', firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '原厂固件', value: 'V1.0.0.7B4.8000' },
  )
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '固件基线', value: '—' },
  )
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7100' } },
      'BE5100 / ZXSLC SR7100',
    ),
    { label: '固件基线', value: 'V1.0.0.4B8.8000' },
  )
})

test('tierMeta maps compact, standard, pro, and ultra hardware tiers cleanly', async () => {
  const { tierMeta } = await systemModPromise
  assert.deepEqual(tierMeta.compact, { label: '紧凑档 · 256M', tone: 'amber' })
  assert.deepEqual(tierMeta.standard, { label: '标准档 · 512M', tone: 'blue' })
  assert.deepEqual(tierMeta.pro, { label: 'Pro 档 · 1G', tone: 'teal' })
  assert.deepEqual(tierMeta.ultra, { label: '旗舰档 · 2G+', tone: 'violet' })
})

test('optional upgrade switch rows and About copy remain intact', async () => {
  const { buildSilentUpgradeRows } = await systemModPromise
  const src = readFileSync(new URL('../src/system.tsx', import.meta.url), 'utf8')
  const fmt = (v) => (v == null ? '—' : v === 0 ? 'OFF(0)' : `ON(${v})`)

  assert.deepEqual(
    buildSilentUpgradeRows(
      {
        known: true,
        all_locked: true,
        auto_upgrade: 0,
        scheduled_upgrade: 0,
        timer_switch: 0,
        upgrade_user_cfg_en: 0,
      },
      fmt,
    ),
    [
      ['自动升级', 'OFF(0)'],
      ['计划升级', 'OFF(0)'],
      ['定时开关', 'OFF(0)'],
      ['用户升级设置', 'OFF(0)'],
    ],
  )
  assert.deepEqual(
    buildSilentUpgradeRows(
      {
        known: true,
        all_locked: true,
        auto_upgrade: 0,
        scheduled_upgrade: 0,
        timer_switch: 0,
        upgrade_user_cfg_en: 0,
        random_upgrade: 0,
      },
      fmt,
    ),
    [
      ['自动升级', 'OFF(0)'],
      ['计划升级', 'OFF(0)'],
      ['定时开关', 'OFF(0)'],
      ['用户升级设置', 'OFF(0)'],
      ['随机静默升级 (RandomUpgrade)', 'OFF(0)'],
    ],
  )
  for (const value of [0, 1]) {
    const rows = buildSilentUpgradeRows({ auto_upgrade: 0, zlink_auto_upgrade: value }, fmt)
    assert.deepEqual(rows[0], ['自动升级', 'OFF(0)'])
    assert.deepEqual(rows.slice(4), [['Zlink 自动升级 (ZlinkUpgradeCfg)', fmt(value)]])
    const both = buildSilentUpgradeRows({ random_upgrade: 0, zlink_auto_upgrade: value }, fmt)
    assert.deepEqual(both.slice(4), [['随机静默升级 (RandomUpgrade)', 'OFF(0)'], rows[4]])
  }
  assert.equal(buildSilentUpgradeRows(undefined, fmt).length, 4)
  assert.equal(src.includes('巡天 BE3600 Pro / BE5100 / BE5100 Pro+ / 问天 BE6800 Pro+ / BE7200 Pro+'), true)
  assert.equal(src.includes('伴侣'), false)
})

test('USB backup helpers build distinct API path vs download URL and BackupCard renders cleanly', async () => {
  const { usbBackupPath, usbBackupDownloadURL } = await systemModPromise
  const sampleName = 'zteplus-backup-20261225-213000.zteplus'
  assert.equal(usbBackupPath(sampleName), `/system/backup/usb/${sampleName}`)
  assert.equal(usbBackupDownloadURL(sampleName), `/api/v1/system/backup/usb/${sampleName}`)

  const entry = fileURLToPath(new URL('../src/system.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-system-usb-backup',
    setup(build) {
      build.onResolve(
        { filter: /^(preact|preact\/.*|lucide-preact|\.\/api|\.\/ui|\.\/maintenance|\.\/notifications|\.\/appearance-modal|\.\/health-center)$/ },
        (args) => ({ path: args.path, namespace: 'stub' }),
      )
      build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
        contents: `
          export const useState = (init) => {
            const h = globalThis.__sysHarness
            const i = h.idx++
            if (!(i in h.states)) h.states[i] = typeof init === 'function' ? init() : init
            return [h.states[i], (v) => { h.states[i] = typeof v === 'function' ? v(h.states[i]) : v }]
          }
          export const useCallback = (fn) => fn
          export const useEffect = () => {}
          export const useRef = (v) => ({ current: v })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
        contents: `
          export const Fragment = Symbol.for('preact.fragment')
          export const jsx = (type, props) => ({ type, props: props ?? {} })
          export const jsxs = jsx
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/compat$/, namespace: 'stub' }, () => ({
        contents: `export const lazy = () => () => null, Suspense = () => null`,
        loader: 'js',
      }))
      build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
        contents: `
          const icon = (name) => () => ({ type: name, props: {} })
          export const Activity = icon('Activity'), AlertTriangle = icon('AlertTriangle'), Archive = icon('Archive'), ArrowUpRight = icon('ArrowUpRight'),
            BookOpen = icon('BookOpen'), ChevronRight = icon('ChevronRight'), Clock = icon('Clock'),
            Cpu = icon('Cpu'), Download = icon('Download'), HardDrive = icon('HardDrive'),
            HeartPulse = icon('HeartPulse'), Info = icon('Info'), LayoutDashboard = icon('LayoutDashboard'), Network = icon('Network'),
            Pin = icon('Pin'), Plus = icon('Plus'), Power = icon('Power'), RefreshCw = icon('RefreshCw'), RotateCcw = icon('RotateCcw'),
            Router = icon('Router'), ShieldCheck = icon('ShieldCheck'), Trash2 = icon('Trash2'), Upload = icon('Upload')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/api$/, namespace: 'stub' }, () => ({
        contents: `
          export const api = (...args) => globalThis.__sysApi.api(...args)
          export const formatApiError = (e) => String(e)
          export const useRemote = (path) => globalThis.__sysApi.useRemote(path)
          export const waitAndReload = () => {}
          export const waitForServerAndReload = () => () => {}
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Badge = comp('Badge'), Button = comp('Button'), Card = comp('Card'),
            Confirm = comp('Confirm'), CopyButton = comp('CopyButton'), Failure = comp('Failure'), Facts = comp('Facts'),
            Loader = comp('Loader'), Meter = comp('Meter'), Modal = comp('Modal'),
            Password = comp('Password'), Selection = comp('Selection'), Select = comp('Select'), Toggle = comp('Toggle')
          export const bytes = (n) => String(n ?? 0) + ' B'
          export const count = (n) => String(n ?? 0)
          export const time = (v) => v ? 'T(' + v + ')' : '—'
          export const uptime = (s) => String(s)
          export const useMinimalView = () => [false, () => {}]
          export const useAction = () => ({
            busy: false,
            error: '',
            clear: () => {},
            run: async (fn) => { await fn() },
          })
          export const useConsole = () => ({
            status: { build: '2.2.0' },
            notify: () => {},
            reload: async () => {},
          })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `export default () => null; export const DiagnosticsCard = () => null, UpdateCard = () => null, HealthCenter = () => null`,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const { BackupCard } = await import(
    `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`
  )

  const flattenText = (node) => {
    if (node == null || typeof node === 'boolean') return ''
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (Array.isArray(node)) return node.map(flattenText).join('')
    if (typeof node === 'object') {
      if (typeof node.type === 'function') return flattenText(node.type(node.props ?? {}))
      return flattenText(node.props?.children)
    }
    return ''
  }
  const collectNodes = (node, pred, out = []) => {
    if (node == null || typeof node !== 'object') return out
    if (Array.isArray(node)) {
      for (const child of node) collectNodes(child, pred, out)
      return out
    }
    if (pred(node)) out.push(node)
    if (typeof node.type === 'function') {
      collectNodes(node.type(node.props ?? {}), pred, out)
    } else if (node.props?.children !== undefined) {
      collectNodes(node.props.children, pred, out)
    }
    return out
  }

  const apiCalls = []
  let usbResponse = { available: false, items: [] }
  globalThis.__sysApi = {
    api: async (...args) => {
      apiCalls.push(args)
      return { ok: true, items: [] }
    },
    useRemote: (path) => {
      if (path === '/system/backup/usb') {
        return { data: usbResponse, error: '', reload: async () => {} }
      }
      return {
        data: { snapshots: [], count: 0, max_count: 5, total_bytes: 0, max_bytes: 524288 },
        error: '',
        reload: async () => {},
      }
    },
  }

  try {
    // 1. Non-USB router (available: false) renders ZERO USB backup UI.
    globalThis.__sysHarness = { idx: 0, states: [] }
    const hiddenTree = BackupCard()
    assert.equal(flattenText(hiddenTree).includes('USB 扩展卷备份'), false)

    // 2. Bound USB router (available: true) renders compact USB backup section, sync, download, and delete.
    usbResponse = {
      available: true,
      mount_point: '/mnt/usb1_1',
      items: [{ name: sampleName, size_bytes: 2048, mod_time: '2026-12-25T13:30:00Z' }],
    }
    globalThis.__sysHarness = { idx: 0, states: [] }
    const visibleTree = BackupCard()
    const visibleText = flattenText(visibleTree)
    assert.equal(visibleText.includes('USB 扩展卷备份'), true)
    assert.equal(visibleText.includes('.zteplus/backups/'), true)
    assert.equal(visibleText.includes('1/10'), true)
    assert.equal(visibleText.includes('/mnt/usb1_1'), true)
    assert.equal(visibleText.includes(sampleName), true)
    assert.equal(visibleText.includes('自动保留最新 10 份'), true)

    // Download link points to /api/v1/system/backup/usb/<name>.
    const links = collectNodes(visibleTree, (n) => n.type === 'a' && n.props?.download === sampleName)
    assert.equal(links.length, 1)
    assert.equal(links[0].props.href, `/api/v1/system/backup/usb/${sampleName}`)

    // Clicking "立即同步到 USB" posts { include_secrets: false } to /system/backup/usb.
    const syncBtn = collectNodes(
      visibleTree,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '立即同步到 USB',
    )[0]
    assert.ok(syncBtn, 'expected 立即同步到 USB button')
    syncBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(apiCalls[0], ['/system/backup/usb', 'POST', { include_secrets: false }])

    // Clicking Delete opens Confirm whose task calls DELETE /system/backup/usb/<name>.
    const delBtn = collectNodes(
      visibleTree,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '删除',
    )[0]
    assert.ok(delBtn, 'expected 删除 button')
    delBtn.props.onClick()
    globalThis.__sysHarness.idx = 0
    const confirmTree = BackupCard()
    const confirmModal = collectNodes(
      confirmTree,
      (n) => typeof n.type === 'function' && n.props?.title === '删除 USB 配置备份',
    )[0]
    assert.ok(confirmModal, 'expected USB backup delete Confirm modal')
    await confirmModal.props.task()
    assert.deepEqual(apiCalls[1], [`/system/backup/usb/${sampleName}`, 'DELETE'])
  } finally {
    delete globalThis.__sysApi
    delete globalThis.__sysHarness
  }
})
