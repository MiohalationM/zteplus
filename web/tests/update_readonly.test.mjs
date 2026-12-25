import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import { t } from '../src/i18n.ts'
import {
  describeSystemUpdateProgress,
  mergeUpdateProgress,
  parseReleaseNotesBlocks,
  resolveUpdateCheckState,
} from '../src/model.ts'

async function loadParseApiFailure() {
  const entry = fileURLToPath(new URL('../src/api.ts', import.meta.url))
  const stubPlugin = {
    name: 'stub-api-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|\.\/i18n)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn, useEffect = () => {}, useRef = () => ({}), useState = () => [null, () => {}]
          export const t = { errors: {}, timedOut: 'timeout', invalid: 'invalid', disconnected: 'disc' }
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
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  const mod = await import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
  return mod.parseApiFailure
}

const parseApiFailurePromise = loadParseApiFailure()

test('parseApiFailure handles 423 update_pending_readonly in both error/code payload shapes and legacy errors', async () => {
  const parseApiFailure = await parseApiFailurePromise
  const dual = parseApiFailure(
    423,
    JSON.stringify({
      error: 'update_pending_readonly',
      code: 'update_pending_readonly',
      message: '后端只读提示',
    }),
    t.errors,
  )
  assert.equal(dual.code, 'update_pending_readonly')
  assert.equal(dual.message, t.errors.update_pending_readonly)

  const codeWithMsgError = parseApiFailure(
    423,
    JSON.stringify({
      error: '新版本待确认中，当前为只读浏览模式',
      code: 'update_pending_readonly',
    }),
    t.errors,
  )
  assert.equal(codeWithMsgError.code, 'update_pending_readonly')
  assert.equal(codeWithMsgError.message, t.errors.update_pending_readonly)

  const unknownCode = parseApiFailure(
    423,
    JSON.stringify({
      error: '自定义错误文本',
      code: 'custom_lock_code',
    }),
    t.errors,
  )
  assert.equal(unknownCode.code, 'custom_lock_code')
  assert.equal(unknownCode.message, '自定义错误文本')

  const legacy = parseApiFailure(401, JSON.stringify({ error: 'unauthorized', message: 'session required' }), t.errors)
  assert.equal(legacy.code, 'unauthorized')
  assert.equal(legacy.message, t.errors.unauthorized)
})

test('non-blocking upgrade UX removes workspace write-lock wall and auto-modal onboarding', () => {
  const maintenanceSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  assert.equal(maintenanceSrc.includes('config_backup_exists'), false)
  assert.equal(maintenanceSrc.includes('restore_config'), false)
  assert.equal(maintenanceSrc.includes('restoreConfig'), false)
  assert.equal(maintenanceSrc.includes('Ed25519'), false)
  assert.equal(maintenanceSrc.includes('zteplus.xz'), false)

  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  assert.equal(mainSrc.includes('UpdatePendingBanner'), true)
  assert.equal(mainSrc.includes('update-readonly'), false)
  assert.equal(mainSrc.includes('readonlyGuard'), false)
  assert.equal(mainSrc.includes('onClickCapture'), false)
  assert.equal(mainSrc.includes('!updatePending && status?.plugins?.installed'), false)
  assert.equal(mainSrc.includes('OnboardingBanner'), true)
  assert.equal(mainSrc.includes('wizardAuto'), false)
  assert.equal(mainSrc.includes('确认保留'), true)
  assert.equal(mainSrc.includes('回退上一版'), true)
  assert.equal(mainSrc.includes('/system/update/confirm'), true)
  assert.equal(mainSrc.includes('/system/update/rollback'), true)

  const onboardingSrc = readFileSync(new URL('../src/onboarding.tsx', import.meta.url), 'utf8')
  assert.equal(onboardingSrc.includes('export function OnboardingBanner'), true)
  assert.equal(onboardingSrc.includes('一键开启推荐过滤'), true)
  assert.equal(onboardingSrc.includes('自定义选择'), true)
  assert.equal(onboardingSrc.includes('暂不需要'), true)
})

test('UpdateCard removes duplicate pending-update confirm/rollback actions and warning paragraph', () => {
  const maintenanceSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  // Read-only pending details inset remains with pointer to global top banner.
  assert.equal(maintenanceSrc.includes('待确认版本详情'), true)
  assert.equal(maintenanceSrc.includes('请在页面顶部横幅中确认保留新版本或回退上一版。'), true)
  // Duplicate confirm/rollback actions and duplicate read-only warning copy are removed from UpdateCard.
  assert.equal(maintenanceSrc.includes('t.updateConfirmAction'), false)
  assert.equal(maintenanceSrc.includes('t.updateRollbackAction'), false)
  assert.equal(maintenanceSrc.includes('/system/update/confirm'), false)
  assert.equal(maintenanceSrc.includes('当前为只读浏览模式'), false)
  // Post-confirmation rollback (!pending && data.backup?.exists) remains intact.
  assert.equal(maintenanceSrc.includes('!pending && ('), true)
  assert.equal(maintenanceSrc.includes('回退版本'), true)
  assert.equal(maintenanceSrc.includes('/system/update/rollback'), true)
  // Global top banner enters restarting state before apply/rollback POST so SSE
  // cannot flash premature "已升级到新版本 [确认保留]" buttons before page reload.
  assert.equal(maintenanceSrc.includes('setUpdateRestarting?.(true)'), true)
  assert.equal(maintenanceSrc.includes('setUpdateRestarting?.(false)'), true)
})

test('resolveUpdateCheckState maps all 5 check_state values honestly and never claims up-to-date when unreachable/unchecked', () => {
  assert.deepEqual(resolveUpdateCheckState(undefined), {
    state: 'disabled',
    label: '已关闭在线检查',
    tone: 'muted',
  })
  assert.deepEqual(
    resolveUpdateCheckState({ online_enabled: false, check_state: 'up_to_date', last_check: { has_update: false } }),
    { state: 'disabled', label: '已关闭在线检查', tone: 'muted' },
  )
  assert.deepEqual(
    resolveUpdateCheckState({ online_enabled: true, check_state: 'disabled' }),
    { state: 'disabled', label: '已关闭在线检查', tone: 'muted' },
  )
  assert.deepEqual(
    resolveUpdateCheckState({
      online_enabled: true,
      check_state: 'source_unreachable',
      last_check_error: 'TLS handshake timeout',
      last_check: { has_update: false, comparison: 0, latest_version: '2.0.0' },
    }),
    {
      state: 'source_unreachable',
      label: '更新源不可用',
      tone: 'amber',
      detail: 'TLS handshake timeout',
    },
  )
  assert.deepEqual(
    resolveUpdateCheckState({
      online_enabled: true,
      check_state: 'unchecked',
    }),
    { state: 'unchecked', label: '尚未检查', tone: 'muted' },
  )
  assert.deepEqual(
    resolveUpdateCheckState({
      online_enabled: true,
      check_state: 'update_available',
      last_check: { has_update: true, latest_version: '2.1.0', comparison: 1 },
    }),
    { state: 'update_available', label: '发现新版本 2.1.0', tone: 'amber' },
  )
  assert.deepEqual(
    resolveUpdateCheckState({
      online_enabled: true,
      check_state: 'up_to_date',
      last_check: { has_update: false, latest_version: '2.0.0', comparison: 0 },
    }),
    { state: 'up_to_date', label: '已是最新', tone: 'green' },
  )
  assert.deepEqual(
    resolveUpdateCheckState({
      online_enabled: true,
      check_state: 'up_to_date',
      last_check: { has_update: false, latest_version: '1.9.9', comparison: -1 },
    }),
    { state: 'up_to_date', label: '当前版本较新', tone: 'green' },
  )
})

test('parseReleaseNotesBlocks safely parses multi-line markdown, strips links/backticks, and handles legacy notes', () => {
  const v205 = [
    '## ZTEPlus v2.0.5',
    '',
    '聚焦 **社区插件市场 v2** 全面升级：按分类与近期热度浏览插件。',
    '',
    '---',
    '',
    '### 更新亮点',
    '',
    '- **分类浏览与排序**：新增 7 大分类，支持 `owner/repo` 直贴。',
    '- **弱网大包下载**: 改用空闲停滞检测与断点续传。',
    '* 普通星号条目',
    '',
    '### 升级方式',
    '',
    '- **工具箱**：前往 [`zteplus.org/download/`](https://zteplus.org/download/) 下载覆盖安装。',
  ].join('\r\n')

  assert.deepEqual(parseReleaseNotesBlocks(v205), [
    { kind: 'paragraph', text: '聚焦 社区插件市场 v2 全面升级：按分类与近期热度浏览插件。' },
    { kind: 'heading', text: '更新亮点' },
    { kind: 'item', title: '分类浏览与排序', text: '新增 7 大分类，支持 owner/repo 直贴。' },
    { kind: 'item', title: '弱网大包下载', text: '改用空闲停滞检测与断点续传。' },
    { kind: 'item', text: '普通星号条目' },
    { kind: 'heading', text: '升级方式' },
    { kind: 'item', title: '工具箱', text: '前往 zteplus.org/download/ 下载覆盖安装。' },
  ])

  assert.deepEqual(parseReleaseNotesBlocks(''), [])
  assert.deepEqual(parseReleaseNotesBlocks('   \r\n  '), [])
  assert.deepEqual(parseReleaseNotesBlocks('修复若干稳定性问题'), [
    { kind: 'paragraph', text: '修复若干稳定性问题' },
  ])
  assert.deepEqual(parseReleaseNotesBlocks('第一行\n第二行'), [
    { kind: 'paragraph', text: '第一行' },
    { kind: 'paragraph', text: '第二行' },
  ])
  assert.deepEqual(parseReleaseNotesBlocks('<script>alert(1)</script>'), [
    { kind: 'paragraph', text: '<script>alert(1)</script>' },
  ])

  const manyLines = Array.from({ length: 80 }, (_, i) => `- 条目 ${i + 1}`).join('\n')
  const parsedMany = parseReleaseNotesBlocks(manyLines)
  assert.equal(parsedMany.length, 40)
  assert.equal(parsedMany[0].text, '条目 1')
  assert.equal(parsedMany[39].text, '条目 40')
})

test('describeSystemUpdateProgress formats manifest, downloading, stalled, verifying, done, and canceled views', () => {
  assert.deepEqual(
    describeSystemUpdateProgress(
      { active: true, phase: 'manifest', downloaded_bytes: 0, total_bytes: 0 },
      5,
    ),
    {
      label: '正在获取并校验官方签名清单…',
      detail: '已耗时 5s',
      ratio: 0,
      indeterminate: true,
    },
  )

  assert.deepEqual(
    describeSystemUpdateProgress(
      {
        active: true,
        phase: 'downloading',
        source: 'GitHub',
        downloaded_bytes: 2 * 1024 * 1024,
        total_bytes: 4 * 1024 * 1024,
        speed_bps: 512 * 1024,
      },
      4,
    ),
    {
      label: '正在下载新版系统包（GitHub）',
      detail: '2 MiB / 4 MiB · 50% · 512 KiB/s · 已耗时 4s',
      ratio: 0.5,
      indeterminate: false,
    },
  )

  const stalled = describeSystemUpdateProgress(
    {
      active: true,
      phase: 'downloading',
      downloaded_bytes: 1024 * 1024,
      total_bytes: 4 * 1024 * 1024,
      speed_bps: 1024,
      stalled_sec: 7,
    },
    12,
  )
  assert.equal(stalled.label, '正在下载新版系统包…')
  assert.equal(stalled.ratio, 0.25)
  assert.equal(stalled.indeterminate, false)
  assert.equal(stalled.detail, '1 MiB / 4 MiB · 25% · 等待数据 7s · 已耗时 12s')

  const unknownTotal = describeSystemUpdateProgress(
    {
      active: true,
      phase: 'downloading',
      downloaded_bytes: 512 * 1024,
      total_bytes: 0,
      speed_bps: 128 * 1024,
    },
    3,
  )
  assert.equal(unknownTotal.indeterminate, true)
  assert.equal(unknownTotal.detail, '512 KiB · 128 KiB/s · 已耗时 3s')

  for (const phase of ['verifying', 'done']) {
    assert.deepEqual(
      describeSystemUpdateProgress(
        { active: true, phase, downloaded_bytes: 10, total_bytes: 10 },
        9,
      ),
      {
        label: '下载完成，正在核对 SHA-256、解压并验证签名…',
        detail: '已耗时 9s',
        ratio: 1,
        indeterminate: true,
      },
    )
  }

  assert.deepEqual(
    describeSystemUpdateProgress(
      { active: true, phase: 'canceled', downloaded_bytes: 0, total_bytes: 0 },
      6,
    ),
    {
      label: '正在取消下载并清理临时文件…',
      detail: '已耗时 6s',
      ratio: 0,
      indeterminate: true,
    },
  )
})

test('mergeUpdateProgress enforces strict op_id correlation and monotonic verifying/done guard', () => {
  const base = { active: true, op_id: 'op-1', phase: 'downloading', downloaded_bytes: 50, total_bytes: 100 }
  const verifying = { active: true, op_id: 'op-1', phase: 'verifying', downloaded_bytes: 100, total_bytes: 100 }
  const done = { active: false, op_id: 'op-1', phase: 'done', downloaded_bytes: 100, total_bytes: 100 }
  const staleManifest = { active: true, op_id: 'op-1', phase: 'manifest', downloaded_bytes: 0, total_bytes: 0 }
  const staleCanceled = { active: false, op_id: 'op-1', phase: 'canceled', downloaded_bytes: 50, total_bytes: 100 }
  const failed = { active: false, op_id: 'op-1', phase: 'error', downloaded_bytes: 100, total_bytes: 100, error: 'sha mismatch' }
  const wrongOp = { active: true, op_id: 'op-2', phase: 'downloading', downloaded_bytes: 10, total_bytes: 100 }
  const missingOp = { active: true, phase: 'downloading', downloaded_bytes: 10, total_bytes: 100 }

  // Strict op_id correlation
  assert.equal(mergeUpdateProgress(base, wrongOp, 'op-1'), base)
  assert.equal(mergeUpdateProgress(base, missingOp, 'op-1'), base)
  assert.equal(mergeUpdateProgress(undefined, base, ''), undefined)
  assert.equal(mergeUpdateProgress(undefined, base, 'op-1'), base)

  // Monotonic guard from verifying: reject older manifest/downloading/canceled, allow done/error
  assert.equal(mergeUpdateProgress(verifying, base, 'op-1'), verifying)
  assert.equal(mergeUpdateProgress(verifying, staleManifest, 'op-1'), verifying)
  assert.equal(mergeUpdateProgress(verifying, staleCanceled, 'op-1'), verifying)
  assert.equal(mergeUpdateProgress(verifying, done, 'op-1'), done)
  assert.equal(mergeUpdateProgress(verifying, failed, 'op-1'), failed)

  // Monotonic guard from done: reject verifying/downloading/manifest/canceled/error
  assert.equal(mergeUpdateProgress(done, verifying, 'op-1'), done)
  assert.equal(mergeUpdateProgress(done, base, 'op-1'), done)
  assert.equal(mergeUpdateProgress(done, staleManifest, 'op-1'), done)
  assert.equal(mergeUpdateProgress(done, staleCanceled, 'op-1'), done)
  assert.equal(mergeUpdateProgress(done, failed, 'op-1'), done)

  // New op_id supersedes an older completed op_id when expectedOpId matches the new op_id
  const nextOp = { active: true, op_id: 'op-2', phase: 'manifest', downloaded_bytes: 0, total_bytes: 0 }
  assert.equal(mergeUpdateProgress(done, nextOp, 'op-2'), nextOp)
})

test('UpdateCard uses safe ReleaseNotes, progress polling/cancel, and uploadForm without dangerouslySetInnerHTML', () => {
  const maintenanceSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  assert.equal(maintenanceSrc.includes('dangerouslySetInnerHTML'), false)
  assert.equal(maintenanceSrc.includes('<ReleaseNotes notes={check?.notes} />'), true)
  assert.equal(maintenanceSrc.includes('<ReleaseNotes notes={preview.notes} />'), true)
  assert.equal(maintenanceSrc.includes('/system/update/progress'), true)
  assert.equal(maintenanceSrc.includes('/system/update/cancel'), true)
  assert.equal(maintenanceSrc.includes('uploadForm<UpdatePreview>'), true)
  assert.equal(maintenanceSrc.includes('shouldAutoCheckUpdate('), true)
})

async function loadMaintenanceAutoCheck() {
  const entry = fileURLToPath(new URL('../src/maintenance.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-maintenance-deps',
    setup(build) {
      build.onResolve(
        { filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/api|\.\/i18n|\.\/network-summary|\.\/model|\.\/rpkg|\.\/ui)$/ },
        (args) => ({ path: args.path, namespace: 'stub' }),
      )
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export const jsx = noop, jsxs = noop, Fragment = noop
          export const useEffect = () => {}, useRef = (v) => ({ current: v }), useState = (v) => [v, () => {}]
          export const CheckCircle2 = noop, Clock = noop, Download = noop, FileDown = noop, LoaderCircle = noop, RefreshCw = noop, Stethoscope = noop, Trash2 = noop, Upload = noop
          export class ApiError extends Error {}
          export const api = async () => ({}), isRequestAborted = () => false, uploadForm = async () => ({}), useRemote = () => ({}), waitAndReload = () => {}
          export const t = {}
          export const networkRows = () => []
          export const describeSystemUpdateProgress = () => undefined, mergeUpdateProgress = (a) => a, parseReleaseNotesBlocks = () => [], resolveUpdateCheckState = () => ({ state: 'unchecked', label: '', tone: 'muted' })
          export const describeUploadProgress = () => undefined, newMarketOpId = () => 'op'
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, CopyButton = noop, Facts = noop, Failure = noop, Modal = noop, Toggle = noop, bytes = () => '', time = () => '', useAction = () => ({}), useConsole = () => ({ status: {} })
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

test('shouldAutoCheckUpdate refreshes stale or unreachable checks on entering /system while respecting toggles and cooldown', async () => {
  const { shouldAutoCheckUpdate, UPDATE_AUTO_CHECK_COOLDOWN_MS } = await loadMaintenanceAutoCheck()
  const now = Date.parse('2026-12-26T05:10:00Z')
  const staleAt = new Date(now - UPDATE_AUTO_CHECK_COOLDOWN_MS - 5_000).toISOString()
  const freshAt = new Date(now - 15_000).toISOString()

  // Stale cached check triggers automatic refresh on visit.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false }, last_check: { checked_at: staleAt } }, false, now, 0),
    true,
  )
  // Unchecked state triggers automatic check.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false } }, false, now, 0),
    true,
  )
  // Fresh router check within cooldown skips redundant fetch.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false }, last_check: { checked_at: freshAt } }, false, now, 0),
    false,
  )
  // Rapid tab switch within client cooldown skips redundant fetch even if router clock is stale/skewed.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false }, last_check: { checked_at: staleAt } }, false, now, now - 10_000),
    false,
  )
  // After client cooldown expires, re-entering /system checks again.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false }, last_check: { checked_at: staleAt } }, false, now, now - UPDATE_AUTO_CHECK_COOLDOWN_MS),
    true,
  )
  // Previous failure retries once client cooldown allows.
  assert.equal(
    shouldAutoCheckUpdate(
      { online_enabled: true, auto_check: true, pending: false, state: { pending: false }, check_state: 'source_unreachable', last_check_error: 'timeout', last_check: { checked_at: freshAt } },
      false,
      now,
      0,
    ),
    true,
  )
  // Respects online_enabled=false, auto_check=false, and pending confirmation states.
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: false, auto_check: true, pending: false, state: { pending: false } }, false, now, 0),
    false,
  )
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: false, pending: false, state: { pending: false } }, false, now, 0),
    false,
  )
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: true, state: { pending: false } }, false, now, 0),
    false,
  )
  assert.equal(
    shouldAutoCheckUpdate({ online_enabled: true, auto_check: true, pending: false, state: { pending: false } }, true, now, 0),
    false,
  )
})
