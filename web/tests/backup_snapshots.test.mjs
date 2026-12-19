import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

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
          export const Archive = noop, ArrowUpRight = noop, BookOpen = noop, ChevronRight = noop, Clock = noop, Cpu = noop, Download = noop, HardDrive = noop, HeartPulse = noop, Info = noop, Network = noop, Pin = noop, Plus = noop, RotateCcw = noop, ShieldCheck = noop, Trash2 = noop, Upload = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, Failure = noop, Facts = noop, Loader = noop, Meter = noop, Modal = noop, Password = noop, Selection = noop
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
  const url = `data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`
  return import(url)
}

const systemModPromise = loadSystemHelpers()

test('web package manifests are bumped to v1.0.0', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'))
  assert.equal(pkg.version, '1.0.0')
  assert.equal(lock.version, '1.0.0')
  assert.equal(lock.packages[''].version, '1.0.0')
})

test('BackupDialog allows optional backup passwords without minLength={10} and BackupCard wires snapshot endpoints', () => {
  const src = readFileSync(new URL('../src/system.tsx', import.meta.url), 'utf8')

  // Password is optional with no 10-char minimum.
  assert.equal(src.includes('minLength={10}'), false, 'backup password must not require minLength={10}')
  assert.equal(src.includes('至少 10 个字符'), false)
  assert.equal(src.includes('required={false}'), true)
  assert.equal(src.includes('备份口令（选填）'), true)
  assert.equal(src.includes('留空则不加密（内网推荐）；填写任意口令则加密'), true)
  assert.equal(src.includes('!restore && password.length > 0'), true)
  assert.equal(src.includes('留空将导出明文 .zteplus 备份，恢复时无需口令；若需分享或存网盘，可设任意长度口令加密。备份含订阅链接与节点配置，不含登录密码与 API 令牌。'), true)
  assert.equal(src.includes("password ? '下载加密备份' : '下载备份'"), true)
  assert.equal(src.includes("password ? '加密备份已开始下载' : '备份已开始下载'"), true)
  assert.equal(src.includes('备份口令（加密备份必填）'), true)
  assert.equal(src.includes('未加密备份请留空；加密备份请填口令'), true)

  // Updated BackupCard coverage description.
  assert.equal(
    src.includes(
      '包含节点订阅、分流与代理链、DNS 优选与内网域名、去广告规则与开关、设备策略、IPv6 规则、SideStore 及网络唤醒；登录密码与 API 令牌不包含在内。',
    ),
    true,
  )

  // Built-in router snapshot API endpoints and controls.
  assert.equal(src.includes("useRemote<SnapshotListResponse>(isMock ? null : '/system/snapshots')"), true)
  assert.equal(src.includes("api('/system/snapshots', 'POST'"), true)
  assert.equal(src.includes('`${snapPath}/preview`'), true)
  assert.equal(src.includes('`${snapPath}/restore`'), true)
  assert.equal(src.includes('/pin`'), true)
  assert.equal(src.includes("deleteTarget.pinned ? '?force=1' : ''"), true)
  assert.equal(src.includes('/api/v1/system/snapshots/${encodeURIComponent(snap.id)}/download'), true)
  assert.equal(src.includes('路由器内置快照'), true)
  assert.equal(src.includes('保存当前快照'), true)
  assert.equal(src.includes('锁定为打底快照（防自动覆盖，AI 与手动均可一键回滚）'), true)
  assert.equal(src.includes('尚未保存快照。建议先保存一份打底快照，AI 调优或手动修改出错时可一键回滚。'), true)

  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')
  assert.equal(css.includes('.snapshot-section'), true)
  assert.equal(css.includes('.snapshot-item'), true)
  assert.equal(css.includes('.snapshot-actions'), true)
})

test('buildPlanFacts and formatSnapshotSummary format rich v1.0.0 backup and snapshot details cleanly', async () => {
  const { buildPlanFacts, formatSnapshotSummary } = await systemModPromise

  const fullRows = buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    encrypted: false,
    proxy_mode: 'hybrid',
    proxy_enabled: true,
    sources: 2,
    chains: 1,
    routing: 'smart',
    automatic: true,
    site_count: 6,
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
  assert.equal(fullMap['备份时间'], 'T(2026-12-17T10:00:00Z)')
  assert.equal(fullMap['加密状态'], '未加密（明文）')
  assert.equal(fullMap['代理模式'], '智能代理')
  assert.equal(fullMap['DNS 优选'], '已开启 · 4 上游 · 3 内网域名')
  assert.equal(fullMap['去广告'], '已开启 · 列表 3 / 手动规则 12')
  assert.equal(fullMap['IPv6 放行规则'], '2 条')
  assert.equal(fullMap['SideStore 续签'], '已开启')
  assert.equal(fullMap['网络唤醒'], '1 台')

  const minimalRows = buildPlanFacts({
    created: '2026-12-17T10:00:00Z',
    devices: 2,
    paused: 0,
    sources: 1,
    lists: 1,
    rules: 0,
    chains: 0,
    wol: 0,
  })
  const minimalMap = Object.fromEntries(minimalRows)
  assert.equal('加密状态' in minimalMap, false)
  assert.equal('DNS 优选' in minimalMap, false)
  assert.equal('IPv6 放行规则' in minimalMap, false)
  assert.equal('SideStore 续签' in minimalMap, false)
  assert.equal(minimalMap['过滤列表 / 手动规则'], '1 / 0')

  assert.equal(
    formatSnapshotSummary({
      proxy_enabled: true,
      proxy_mode: 'hybrid',
      routing: 'smart',
      dns_enabled: true,
      adblock_enabled: true,
      sources: 1,
      lists: 2,
      rules: 5,
      devices: 4,
      ipv6_rules: 1,
      sidestore_enabled: true,
    }),
    '智能代理 · 智能分流 · DNS 开 · 去广告 开 · 1 订阅 / 2 列表 / 5 规则 / 4 设备 / 1 IPv6 / SideStore',
  )
  assert.equal(
    formatSnapshotSummary({
      proxy_enabled: false,
      proxy_mode: 'bypass',
      routing: 'smart',
      dns_enabled: true,
      adblock_enabled: false,
    }),
    '原厂直连 · DNS 开 · 去广告 关',
  )
  assert.equal(formatSnapshotSummary(undefined), '')
})

test('multi-model firmware display and unknownUpgrade copy do not hardcode BE5100 / 4B8', async () => {
  const { resolveSystemFirmware } = await systemModPromise
  const i18nSrc = readFileSync(new URL('../src/i18n.ts', import.meta.url), 'utf8')
  assert.equal(i18nSrc.includes('4B8'), false, 'i18n.ts must not hardcode BE5100 4B8+ firmware copy')
  assert.equal(i18nSrc.includes('伴侣'), false, 'i18n.ts must not contain forbidden terminology')

  // SR7410 with updated firmware_baseline renders its exact firmware cleanly.
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.7B4.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '固件基线', value: 'V1.0.0.7B4.8000' },
  )

  // SR7410 with explicit live firmware field prefers it over firmware_baseline.
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware: 'V1.0.0.7B4.8000', firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '原厂固件', value: 'V1.0.0.7B4.8000' },
  )

  // SR7410 against an older backend returning BE5100 baseline avoids showing wrong 4B8 string.
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7410' } },
      'BE7200 Pro+ / ZXSLC SR7410',
    ),
    { label: '固件基线', value: '—' },
  )

  // BE5100 baseline behavior remains intact.
  assert.deepEqual(
    resolveSystemFirmware(
      { firmware_baseline: 'V1.0.0.4B8.8000', hardware: { board_type: 'SR7100' } },
      'BE5100 / ZXSLC SR7100',
    ),
    { label: '固件基线', value: 'V1.0.0.4B8.8000' },
  )
})
