import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { t } from '../src/i18n.ts'
import { ALLOW_UPDATE_ATTR, guardUpdateReadonlyEvent, isAllowedDuringUpdate, parseApiFailure } from '../src/readonly.ts'

function fakeElement(matchedSelectors = []) {
  const set = new Set(matchedSelectors)
  return {
    closest(selector) {
      if (set.has(selector)) return this
      for (const part of selector.split(',').map((s) => s.trim())) {
        if (set.has(part)) return this
      }
      return null
    },
  }
}

function fakeEvent(target, extra = {}) {
  let prevented = false
  let stopped = false
  return {
    target,
    type: 'click',
    ...extra,
    preventDefault() {
      prevented = true
    },
    stopPropagation() {
      stopped = true
    },
    get prevented() {
      return prevented
    },
    get stopped() {
      return stopped
    },
  }
}

test('isAllowedDuringUpdate allows navigation, disclosures, view tabs, copy, and explicit allowlist', () => {
  assert.equal(isAllowedDuringUpdate(fakeElement([`[${ALLOW_UPDATE_ATTR}="true"]`, 'button'])), true)
  assert.equal(isAllowedDuringUpdate(fakeElement(['a[href]'])), true)
  assert.equal(isAllowedDuringUpdate(fakeElement(['summary'])), true)
  assert.equal(isAllowedDuringUpdate(fakeElement(['.copy-btn', 'button'])), true)
  assert.equal(isAllowedDuringUpdate(fakeElement(['.tabs:not([role="radiogroup"]) > button', 'button'])), true)
  assert.equal(
    isAllowedDuringUpdate(fakeElement(['.filter-chips:not([role="radiogroup"]) > .filter-chip', 'button'])),
    true,
  )
  // Static text / chart containers stay interactive for reading and scrolling
  assert.equal(isAllowedDuringUpdate(fakeElement([])), true)
  // Text node delegates to parentElement
  assert.equal(isAllowedDuringUpdate({ parentElement: fakeElement(['summary']) }), true)
  assert.equal(isAllowedDuringUpdate({ parentElement: fakeElement(['button']) }), false)
})

test('isAllowedDuringUpdate blocks mutating buttons, inputs, selects, toggles, dropzones, and role=button rows', () => {
  for (const sel of [
    'button',
    'input',
    'select',
    'textarea',
    '.toggle',
    '.drop',
    '[role="button"]',
    'label:has(> input[type="checkbox"]:not([role="switch"]))',
  ]) {
    assert.equal(isAllowedDuringUpdate(fakeElement([sel])), false, `expected ${sel} to be blocked`)
  }
})

test('guardUpdateReadonlyEvent blocks clicks/Enter/Space on mutating controls while preserving Tab/Escape/copy keys', () => {
  const mutBtn = fakeElement(['button'])
  const clickEv = fakeEvent(mutBtn, { type: 'click' })
  assert.equal(guardUpdateReadonlyEvent(clickEv), true)
  assert.equal(clickEv.prevented, true)
  assert.equal(clickEv.stopped, true)

  const enterEv = fakeEvent(mutBtn, { type: 'keydown', key: 'Enter' })
  assert.equal(guardUpdateReadonlyEvent(enterEv), true)
  assert.equal(enterEv.prevented, true)

  const tabEv = fakeEvent(mutBtn, { type: 'keydown', key: 'Tab' })
  assert.equal(guardUpdateReadonlyEvent(tabEv), false)
  assert.equal(tabEv.prevented, false)

  const escEv = fakeEvent(mutBtn, { type: 'keydown', key: 'Escape' })
  assert.equal(guardUpdateReadonlyEvent(escEv), false)

  const copyEv = fakeEvent(fakeElement(['input']), { type: 'keydown', key: 'c', ctrlKey: true })
  assert.equal(guardUpdateReadonlyEvent(copyEv), false)

  const allowedBtn = fakeElement([`[${ALLOW_UPDATE_ATTR}="true"]`, 'button'])
  const allowedClick = fakeEvent(allowedBtn, { type: 'click' })
  assert.equal(guardUpdateReadonlyEvent(allowedClick), false)
  assert.equal(allowedClick.prevented, false)
})

test('parseApiFailure handles 423 update_pending_readonly in both error/code payload shapes and legacy errors', () => {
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

test('upgrade-trial UI removes pre-update config snapshot controls and exposes read-only banner copy', () => {
  const maintenanceSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  assert.equal(maintenanceSrc.includes('config_backup_exists'), false)
  assert.equal(maintenanceSrc.includes('restore_config'), false)
  assert.equal(maintenanceSrc.includes('restoreConfig'), false)
  assert.equal(maintenanceSrc.includes('data-allow-during-update="true"'), true)
  assert.equal(maintenanceSrc.includes('allowDuringUpdate'), true)

  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  assert.equal(mainSrc.includes('UpdatePendingBanner'), true)
  assert.equal(mainSrc.includes('update-readonly'), true)
  assert.equal(mainSrc.includes('/system/update/confirm'), true)
  assert.equal(mainSrc.includes('/system/update/rollback'), true)

  assert.ok(t.updatePendingBanner.includes('只读浏览模式'))
  assert.equal(t.updateConfirmAction, '确认保留新版本')
  assert.equal(t.updateRollbackAction, '立即回退旧版')
  assert.ok(t.errors.update_pending_readonly.length > 0)
})

test('UpdateCard removes duplicate pending-update confirm/rollback actions and warning paragraph', () => {
  const maintenanceSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  // Read-only pending details inset remains with pointer to global top banner.
  assert.equal(maintenanceSrc.includes('待确认版本详情'), true)
  assert.equal(maintenanceSrc.includes('请在页面顶部横幅中确认保留新版本或立即回退旧版。'), true)
  // Duplicate confirm/rollback actions and duplicate read-only warning copy are removed from UpdateCard.
  assert.equal(maintenanceSrc.includes('t.updateConfirmAction'), false)
  assert.equal(maintenanceSrc.includes('t.updateRollbackAction'), false)
  assert.equal(maintenanceSrc.includes('/system/update/confirm'), false)
  assert.equal(maintenanceSrc.includes('当前为只读浏览模式'), false)
  // Post-confirmation rollback (!pending && data.backup?.exists) remains intact.
  assert.equal(maintenanceSrc.includes('!pending && ('), true)
  assert.equal(maintenanceSrc.includes('回退版本'), true)
  assert.equal(maintenanceSrc.includes('/system/update/rollback'), true)
})
