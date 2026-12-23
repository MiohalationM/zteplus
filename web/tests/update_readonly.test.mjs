import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import { t } from '../src/i18n.ts'
import { resolveUpdateCheckState } from '../src/model.ts'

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
