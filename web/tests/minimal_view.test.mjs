import assert from 'node:assert/strict'
import test from 'node:test'
import {
  detectActiveHiddenFeatures,
  getMinimalView,
  isHiddenInMinimalView,
  MINIMAL_VIEW_STORAGE_KEY,
  resolveMobilePages,
  resolveMorePages,
  resolveNavGroups,
  setMinimalView,
  subscribeMinimalView,
} from '../src/view-prefs.ts'

const GROUPS = [
  ['home', 'devices', 'traffic'],
  ['adblock', 'remote', 'network', 'plugins'],
  ['ai', 'system'],
]
const MOBILE = ['home', 'devices', 'adblock', 'plugins']
const MORE = ['traffic', 'remote', 'network', 'ai', 'system']

test('minimal view defaults to false and notifies subscribers on toggle', () => {
  assert.equal(MINIMAL_VIEW_STORAGE_KEY, 'zteplus-minimal-view')
  assert.equal(getMinimalView(), false)

  let calls = 0
  const unsub = subscribeMinimalView(() => {
    calls++
  })
  try {
    setMinimalView(true)
    assert.equal(getMinimalView(), true)
    assert.equal(calls, 1)
    setMinimalView(true)
    assert.equal(calls, 1)
    setMinimalView(false)
    assert.equal(getMinimalView(), false)
    assert.equal(calls, 2)
  } finally {
    unsub()
    setMinimalView(false)
  }
})

test('resolveNavGroups hides 网络增强 in minimal view while preserving 家庭网络 and 管理 (incl. system)', () => {
  const full = resolveNavGroups(GROUPS, false)
  assert.deepEqual(
    full.map((g) => [g.index, g.items]),
    [
      [0, ['home', 'devices', 'traffic']],
      [1, ['adblock', 'remote', 'network', 'plugins']],
      [2, ['ai', 'system']],
    ],
  )

  const minimal = resolveNavGroups(GROUPS, true)
  assert.deepEqual(
    minimal.map((g) => [g.index, g.items]),
    [
      [0, ['home', 'devices', 'traffic']],
      [2, ['ai', 'system']],
    ],
  )

  assert.equal(isHiddenInMinimalView('system'), false)
  assert.equal(isHiddenInMinimalView('home'), false)
  assert.equal(isHiddenInMinimalView('adblock'), true)
  assert.equal(isHiddenInMinimalView('plugins'), true)
})

test('resolveMobilePages and resolveMorePages swap enhancement tabs cleanly in minimal view', () => {
  const fullDock = resolveMobilePages(MOBILE, false)
  assert.deepEqual(fullDock, ['home', 'devices', 'adblock', 'plugins'])
  assert.deepEqual(resolveMorePages(MORE, fullDock, false), ['traffic', 'remote', 'network', 'ai', 'system'])

  const minDock = resolveMobilePages(MOBILE, true)
  assert.deepEqual(minDock, ['home', 'devices', 'traffic', 'system'])
  assert.deepEqual(resolveMorePages(MORE, minDock, true), ['ai'])
})

test('detectActiveHiddenFeatures reports running hidden features accurately', () => {
  assert.deepEqual(detectActiveHiddenFeatures(null), [])

  // Stock passthrough with no plugins and no IPv6 guard active -> no warning.
  assert.deepEqual(
    detectActiveHiddenFeatures({
      safe_mode: false,
      dns_capture_active: false,
      adblock: { enabled: false, capture_active: false, real_running: false },
      plugins: { installed: 0, running: 0, memory_cap_mb: 32, memory_used_mb: 0 },
      stewards: [{ id: 'ipv6-guard', name: 'IPv6 放行', enabled: false, state: 'ready' }],
    }),
    [],
  )

  // Local DNS + adblock + 2 running plugins + active IPv6 guard -> all 3 reminders with direct links.
  const active = detectActiveHiddenFeatures({
    safe_mode: false,
    dns_capture_active: true,
    adblock: { enabled: true, capture_active: true, real_running: true },
    plugins: { installed: 2, running: 2, memory_cap_mb: 32, memory_used_mb: 8 },
    stewards: [{ id: 'ipv6-guard', name: 'IPv6 放行', enabled: true, state: 'active' }],
  })
  assert.deepEqual(
    active.map((x) => [x.id, x.href]),
    [
      ['dns-adblock', '/adblock'],
      ['plugins', '/plugins'],
      ['ipv6-guard', '/network'],
    ],
  )

  // Local DNS optimizer without adblock -> links straight to DNS tab.
  const dnsOnly = detectActiveHiddenFeatures({
    safe_mode: false,
    dns_capture_active: true,
    adblock: { enabled: false, capture_active: false, real_running: false },
    plugins: { installed: 0, running: 0, memory_cap_mb: 32, memory_used_mb: 0 },
  })
  assert.deepEqual(
    dnsOnly.map((x) => [x.id, x.href]),
    [['dns', '/adblock?tab=dns']],
  )
})
