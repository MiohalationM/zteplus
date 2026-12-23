import assert from 'node:assert/strict'
import test from 'node:test'
import {
  isAdblockDNSCaptured,
  isDNSCaptureActive,
  resolveAdblockScopeLabel,
  resolveDNSActiveScope,
  resolveGuardQuickState,
  resolveScopeBarMode,
  resolveScopeBarSummary,
  resolveSecGuardState,
} from '../src/model.ts'

test('resolveScopeBarMode distinguishes standalone DNS capture from stock/safe states', () => {
  assert.equal(resolveScopeBarMode({ safe_mode: false, dns_capture_active: true }), 'standalone_dns')
  assert.equal(resolveScopeBarMode({ safe_mode: false, dns_capture_active: false }), 'none')
  assert.equal(resolveScopeBarMode({ safe_mode: true, dns_capture_active: true }), 'none')
  assert.equal(
    resolveScopeBarMode({ safe_mode: false, recovery: { safe_mode: true }, dns_capture_active: true }),
    'none',
  )
})

test('resolveScopeBarSummary avoids contradicting active plugin redirects or DNS hooks', () => {
  assert.deepEqual(resolveScopeBarSummary('standalone_dns', []), {
    primary: { tone: 'muted', label: '原厂硬件直连' },
    secondary: { tone: 'teal', label: '局域网 DNS 独立接管' },
  })
  assert.deepEqual(resolveScopeBarSummary('none', []), {})
  assert.deepEqual(resolveScopeBarSummary('standalone_dns', [{ id: 'dns-p', name: 'D', dns: true, dns_scope: 'lan' }]), {
    primary: { tone: 'teal', label: '本地 DNS · 插件上游' },
  })
  assert.deepEqual(resolveScopeBarSummary('standalone_dns', [{ id: 'r-dev', name: 'R', redirect: true, redirect_scope: 'devices' }]), {
    primary: { tone: 'violet', label: '部分设备由插件转发' },
  })
  assert.deepEqual(resolveScopeBarSummary('standalone_dns', [{ id: 'r-lan', name: 'R', redirect: true, redirect_scope: 'lan' }]), {
    primary: { tone: 'violet', label: '插件转发已启用' },
  })
  assert.deepEqual(resolveScopeBarSummary('none', [{ id: 'r-legacy', name: 'R', redirect: true, scope: 'lan' }]), {
    primary: { tone: 'violet', label: '插件转发已启用' },
  })
})

test('resolveDNSActiveScope resolves local_resolver and stock accurately including safe mode', () => {
  const standalone = { safe_mode: false, dns_capture_active: true }
  const stock = { safe_mode: false, dns_capture_active: false }
  const safeMode = { safe_mode: true, dns_capture_active: true }

  assert.equal(resolveDNSActiveScope({ active_scope: 'local_resolver' }, standalone), 'local_resolver')
  assert.equal(resolveDNSActiveScope({ active_scope: 'stock' }, stock), 'stock')
  assert.equal(resolveDNSActiveScope({ active_scope: 'local_resolver' }, safeMode), 'stock')
  assert.equal(resolveDNSActiveScope({ dns_capture_active: true }, standalone), 'local_resolver')
  assert.equal(resolveDNSActiveScope({ dns_capture_active: false }, stock), 'stock')
})

test('Adblock scope and GuardQuick helpers surface standalone state and last_error honestly', () => {
  const baseStatus = {
    safe_mode: false,
    dns_capture_active: true,
    adblock: {
      enabled: true,
      paused: false,
      capture_active: true,
      real_running: true,
      blocklist_domains: 12000,
      blacklist_domains: 0,
      pause_remaining_seconds: 0,
      blocked_today: 42,
      allowed_today: 1000,
      whitelist_domains: 0,
      block_mode: 'nxdomain',
      anti_dot: true,
      quic_reject: false,
    },
  }

  assert.equal(isDNSCaptureActive(baseStatus), true)
  assert.equal(isAdblockDNSCaptured(baseStatus.adblock, baseStatus), true)
  assert.deepEqual(resolveGuardQuickState(baseStatus), { label: '过滤中', tone: 'green' })
  assert.equal(resolveAdblockScopeLabel(baseStatus.adblock, baseStatus), '全屋设备（本地 DNS 过滤）')

  // Surface honest adblock.last_error instead of claiming active filtering.
  const errStatus = {
    ...baseStatus,
    adblock: { ...baseStatus.adblock, last_error: 'iptables apply failed' },
  }
  assert.deepEqual(resolveGuardQuickState(errStatus), { label: '规则应用失败', tone: 'red' })
  assert.equal(resolveAdblockScopeLabel(errStatus.adblock, errStatus), '规则应用失败')

  // SafeMode pauses filtering.
  const safeStatus = { ...baseStatus, safe_mode: true }
  assert.equal(isDNSCaptureActive(safeStatus), false)
  assert.deepEqual(resolveGuardQuickState(safeStatus), { label: '安全模式暂停', tone: 'amber' })
  assert.equal(resolveAdblockScopeLabel(safeStatus.adblock, safeStatus), '安全模式暂停')

  // Uncaptured DNS.
  const uncaptured = {
    ...baseStatus,
    dns_capture_active: false,
    adblock: { ...baseStatus.adblock, capture_active: false, real_running: false },
  }
  assert.deepEqual(resolveGuardQuickState(uncaptured), { label: '未接管 DNS', tone: 'amber' })
  assert.equal(resolveAdblockScopeLabel(uncaptured.adblock, uncaptured), '未接管 DNS')

  // Missing rules.
  const noRules = {
    ...baseStatus,
    adblock: { ...baseStatus.adblock, blocklist_domains: 0, blacklist_domains: 0 },
  }
  assert.deepEqual(resolveGuardQuickState(noRules), { label: '待添加规则', tone: 'amber' })

  // Disabled.
  const disabled = {
    ...baseStatus,
    adblock: { ...baseStatus.adblock, enabled: false, capture_active: false },
  }
  assert.deepEqual(resolveGuardQuickState(disabled), { label: '已关闭', tone: 'muted' })
  assert.equal(resolveAdblockScopeLabel(disabled.adblock, disabled), '已关闭')
})

test('resolveSecGuardState reflects real unknown/inactive/stale/active states with summary timestamp', () => {
  assert.deepEqual(resolveSecGuardState({ state: 'unknown', summary: '尚未完成检测' }), {
    state: 'unknown',
    label: '尚未检测',
    tone: 'muted',
    summary: '尚未完成检测',
  })
  assert.deepEqual(resolveSecGuardState({ state: 'inactive', summary: 'iptables 校验失败' }), {
    state: 'inactive',
    label: '未生效',
    tone: 'red',
    summary: 'iptables 校验失败',
  })
  assert.deepEqual(resolveSecGuardState({ state: 'stale', summary: '上次检测 2026-12-21T00:00:00Z' }), {
    state: 'stale',
    label: '检测过期',
    tone: 'amber',
    summary: '上次检测 2026-12-21T00:00:00Z',
  })
  assert.deepEqual(resolveSecGuardState({ state: 'active', summary: '封堵 8085/8086（上次检测 2026-12-21T05:00:00Z）' }), {
    state: 'active',
    label: '已生效',
    tone: 'green',
    summary: '封堵 8085/8086（上次检测 2026-12-21T05:00:00Z）',
  })
  // Never reports active when no check timestamp exists on fallback security payload.
  assert.equal(resolveSecGuardState(undefined, { sec_guard: true, last_check: '0001-01-01T00:00:00Z' }).state, 'unknown')
  assert.equal(resolveSecGuardState(undefined, undefined).state, 'unknown')
})
