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
      build.onResolve({ filter: /^(preact|lucide-preact|\.\/api|\.\/ui|\.\/maintenance|\.\/notifications|\.\/ai)$/ }, (args) => ({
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
          export const api = noop, useRemote = noop, waitAndReload = noop
          export const Activity = noop, Archive = noop, ArrowUpRight = noop, BookOpen = noop, ChevronRight = noop, Clock = noop, Cpu = noop, Download = noop, HardDrive = noop, HeartPulse = noop, Info = noop, Network = noop, Pin = noop, Plus = noop, RotateCcw = noop, ShieldCheck = noop, Trash2 = noop, Upload = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, Failure = noop, Facts = noop, Loader = noop, Meter = noop, Modal = noop, Password = noop, Selection = noop, Select = noop
          export const bytes = (n) => String(n ?? '—'), time = (v) => v ? 'T(' + v + ')' : '—', uptime = (s) => String(s), useAction = noop, useConsole = noop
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

test('conditional random_upgrade switch row and About copy remain intact', async () => {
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
  assert.equal(buildSilentUpgradeRows(undefined, fmt).length, 4)
  assert.equal(src.includes('巡天 BE3600 Pro / BE5100 / BE5100 Pro+ / 问天 BE6800 Pro+ / BE7200 Pro+'), true)
  assert.equal(src.includes('伴侣'), false)
})
