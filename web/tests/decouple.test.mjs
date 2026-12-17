import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { t } from '../src/i18n.ts'
import {
  isActiveProxyMode,
  isAdblockDNSCaptured,
  isDNSCaptureActive,
  isProxyEnabled,
  preferredProxyMode,
  resolveAdblockScopeLabel,
  resolveDNSActiveScope,
  resolveGuardQuickState,
  resolveScopeBarMode,
} from '../src/model.ts'

test('proxy mode helpers separate ON/OFF state from remembered working mode', () => {
  assert.equal(isActiveProxyMode('hybrid'), true)
  assert.equal(isActiveProxyMode('explicit'), true)
  assert.equal(isActiveProxyMode('tun_only'), true)
  assert.equal(isActiveProxyMode('bypass'), false)
  assert.equal(isActiveProxyMode(undefined), false)

  assert.equal(isProxyEnabled({ mode: 'bypass' }), false)
  assert.equal(isProxyEnabled({ mode: 'hybrid' }), true)
  assert.equal(isProxyEnabled({ mode: 'explicit' }), true)
  assert.equal(isProxyEnabled({ mode: 'tun_only' }), true)

  assert.equal(preferredProxyMode({ mode: 'bypass', preferred_mode: 'explicit' }), 'explicit')
  assert.equal(preferredProxyMode({ mode: 'bypass', preferred_mode: 'tun_only' }), 'tun_only')
  assert.equal(preferredProxyMode({ mode: 'bypass' }), 'hybrid')
  assert.equal(preferredProxyMode({ mode: 'tun_only' }), 'tun_only')
})

test('resolveScopeBarMode distinguishes transparent proxy, standalone DNS capture, and stock/safe states', () => {
  assert.equal(
    resolveScopeBarMode({ safe_mode: false, ipv4_transparent_proxy: true, dns_capture_active: true }),
    'proxy',
  )
  assert.equal(
    resolveScopeBarMode({ safe_mode: false, ipv4_transparent_proxy: false, dns_capture_active: true }),
    'standalone_dns',
  )
  assert.equal(
    resolveScopeBarMode({ safe_mode: false, ipv4_transparent_proxy: false, dns_capture_active: false }),
    'none',
  )
  assert.equal(
    resolveScopeBarMode({ safe_mode: true, ipv4_transparent_proxy: false, dns_capture_active: true }),
    'none',
  )
  assert.equal(
    resolveScopeBarMode({
      safe_mode: false,
      recovery: { safe_mode: true },
      ipv4_transparent_proxy: true,
      dns_capture_active: true,
    }),
    'none',
  )
})

test('resolveDNSActiveScope resolves core_hybrid, local_resolver, and stock accurately including safe mode', () => {
  const proxyOnStatus = { safe_mode: false, ipv4_transparent_proxy: true, dns_capture_active: true }
  const proxyOffStandalone = { safe_mode: false, ipv4_transparent_proxy: false, dns_capture_active: true }
  const proxyOffStock = { safe_mode: false, ipv4_transparent_proxy: false, dns_capture_active: false }
  const safeModeStatus = { safe_mode: true, ipv4_transparent_proxy: false, dns_capture_active: true }

  assert.equal(resolveDNSActiveScope({ active_scope: 'core_hybrid' }, proxyOnStatus), 'core_hybrid')
  assert.equal(resolveDNSActiveScope({ active_scope: 'local_resolver' }, proxyOffStandalone), 'local_resolver')
  assert.equal(resolveDNSActiveScope({ active_scope: 'stock' }, proxyOffStock), 'stock')
  assert.equal(resolveDNSActiveScope({ active_scope: 'local_resolver' }, safeModeStatus), 'stock')

  // Legacy fallback when active_scope is absent.
  assert.equal(resolveDNSActiveScope({ smart_running: true }, proxyOnStatus), 'core_hybrid')
  assert.equal(resolveDNSActiveScope({ dns_capture_active: true }, proxyOffStandalone), 'local_resolver')
  assert.equal(resolveDNSActiveScope({ dns_capture_active: false }, proxyOffStock), 'stock')
})

test('Adblock scope and GuardQuick helpers work standalone when Proxy is OFF', () => {
  const standaloneStatus = {
    safe_mode: false,
    ipv4_transparent_proxy: false,
    dns_capture_active: true,
    adblock: {
      enabled: true,
      paused: false,
      capture_active: true,
      real_running: true,
      smart_running: false,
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

  assert.equal(isDNSCaptureActive(standaloneStatus), true)
  assert.equal(isAdblockDNSCaptured(standaloneStatus.adblock, standaloneStatus), true)
  assert.deepEqual(resolveGuardQuickState(standaloneStatus), { label: '过滤中', tone: 'green' })
  assert.equal(
    resolveAdblockScopeLabel(standaloneStatus.adblock, standaloneStatus),
    '全屋设备（独立 DNS 模式 · 不依赖代理）',
  )

  // Proxy ON + Adblock ON (hybrid)
  const hybridStatus = {
    ...standaloneStatus,
    ipv4_transparent_proxy: true,
    adblock: { ...standaloneStatus.adblock, smart_running: true, real_running: true },
  }
  assert.deepEqual(resolveGuardQuickState(hybridStatus), { label: '过滤中', tone: 'green' })
  assert.equal(resolveAdblockScopeLabel(hybridStatus.adblock, hybridStatus), '智能分流、直连 + 去广告')

  // SafeMode ON pauses Adblock and DNS capture
  const safeStatus = { ...standaloneStatus, safe_mode: true }
  assert.equal(isDNSCaptureActive(safeStatus), false)
  assert.equal(isAdblockDNSCaptured(safeStatus.adblock, safeStatus), false)
  assert.deepEqual(resolveGuardQuickState(safeStatus), { label: '安全模式暂停', tone: 'amber' })
  assert.equal(resolveAdblockScopeLabel(safeStatus.adblock, safeStatus), '安全模式暂停')

  // Adblock ON without DNS capture
  const uncapturedStatus = {
    ...standaloneStatus,
    dns_capture_active: false,
    adblock: { ...standaloneStatus.adblock, capture_active: false, real_running: false },
  }
  assert.deepEqual(resolveGuardQuickState(uncapturedStatus), { label: '未接管 DNS', tone: 'amber' })
  assert.equal(resolveAdblockScopeLabel(uncapturedStatus.adblock, uncapturedStatus), '未接管 DNS')

  // Adblock ON without rules yet
  const noRulesStatus = {
    ...standaloneStatus,
    adblock: { ...standaloneStatus.adblock, blocklist_domains: 0, blacklist_domains: 0 },
  }
  assert.deepEqual(resolveGuardQuickState(noRulesStatus), { label: '待添加规则', tone: 'amber' })

  // Adblock OFF
  const offStatus = {
    ...standaloneStatus,
    adblock: { ...standaloneStatus.adblock, enabled: false, capture_active: false },
  }
  assert.deepEqual(resolveGuardQuickState(offStatus), { label: '已关闭', tone: 'muted' })
  assert.equal(resolveAdblockScopeLabel(offStatus.adblock, offStatus), '已关闭')
})

test('frontend sources contain zero stale bypass-pauses-DNS/Adblock/Hosts coupling copy', () => {
  const srcDir = new URL('../src/', import.meta.url)
  const files = readdirSync(srcDir).filter((f) => f.endsWith('.ts') || f.endsWith('.tsx'))
  assert.ok(files.length >= 10)

  const forbiddenCopy = [
    '一并暂停',
    '广告过滤、DNS 优选与内网域名暂停',
    '当前模式未接管局域网 DNS，切换到「智能代理」后生效',
    '当前模式未过滤',
    '未接管流量，暂不可暂停',
    '内网域名暂不生效；切换到「智能代理」后自动对局域网设备生效',
    '配置已保存，切换到「智能代理」后生效。',
  ]

  for (const name of files) {
    const content = readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8')
    for (const phrase of forbiddenCopy) {
      assert.equal(content.includes(phrase), false, `stale coupling copy "${phrase}" found in src/${name}`)
    }
  }

  // Verify decoupled mode / switch exports and copy.
  const modeSrc = readFileSync(new URL('../src/mode.tsx', import.meta.url), 'utf8')
  assert.equal(modeSrc.includes('export function ProxyMasterToggle'), true)
  assert.equal(modeSrc.includes("const primary: ActiveProxyMode[] = ['hybrid']"), true)

  const dnsSrc = readFileSync(new URL('../src/dns.tsx', import.meta.url), 'utf8')
  assert.equal(dnsSrc.includes('const dnsCaptured = status.ipv4_transparent_proxy'), false)
  assert.equal(dnsSrc.includes('本地 DNS 解析器 :1054 独立接管局域网 DNS'), true)
  assert.equal(dnsSrc.includes('代理核心协同解析'), true)

  // Verify i18n copy stays positive and decoupled.
  assert.equal(t.modeSummary.bypass.includes('独立生效'), true)
  assert.equal(t.modeInfo(7890).bypass.includes('不受影响'), true)
  assert.equal(t.modeInfo(7890).explicit.includes('独立生效'), true)
  assert.equal(t.dnsAntiPollutionHint.includes('关闭代理时同样独立生效'), true)
})
