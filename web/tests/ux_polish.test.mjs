import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { t } from '../src/i18n.ts'
import {
  DEFAULT_AD_PROGRESS_TEXT,
  canEditSites,
  formatAdProgressText,
  isAdSlotConfigured,
  isAdSlotOnline,
  maskFeedURL,
  resolveProxyFeedError,
  resolveProxyFeedStatus,
  summarizeStandbyOutlet,
} from '../src/model.ts'

test('maskFeedURL returns concise host preview while hiding paths, tokens, and credentials', () => {
  assert.equal(maskFeedURL(''), '')
  assert.equal(maskFeedURL('   '), '')
  assert.equal(maskFeedURL(undefined), '')
  assert.equal(
    maskFeedURL('https://sub.example.com/api/v1/client/subscribe?token=abcdef1234567890'),
    'sub.example.com/•••',
  )
  assert.equal(
    maskFeedURL('https://sub.example.com:8443/sub?key=secret#frag'),
    'sub.example.com:8443/•••',
  )
  assert.equal(
    maskFeedURL('https://user:pass@private.example.net/list.yaml'),
    'private.example.net/•••',
  )
  assert.equal(maskFeedURL('https://rules.example.org/'), 'rules.example.org')
  assert.equal(maskFeedURL('https://rules.example.org'), 'rules.example.org')
  assert.equal(maskFeedURL('sub.example.org/path/to/sub'), 'sub.example.org/•••')
})

test('formatAdProgressText formats live progress and elapsed seconds cleanly', () => {
  assert.equal(formatAdProgressText('正在并发下载规则 (2/4)…', 5), '正在并发下载规则 (2/4)… · 已用 5s')
  assert.equal(formatAdProgressText('', 0), `${DEFAULT_AD_PROGRESS_TEXT} · 已用 0s`)
  assert.equal(formatAdProgressText('   ', 12.9), `${DEFAULT_AD_PROGRESS_TEXT} · 已用 12s`)
  assert.equal(formatAdProgressText('正在写入闪存缓存…', -3), '正在写入闪存缓存… · 已用 0s')
  assert.equal(formatAdProgressText(undefined, 8, t.adblockProgressDefault), `${t.adblockProgressDefault} · 已用 8s`)
})

test('resolveProxyFeedStatus and resolveProxyFeedError present calm standby copy when Proxy is OFF', () => {
  const fmt = (iso) => `T(${iso})`

  // Proxy OFF, online subscription saved without nodes yet -> calm standby, no 等待下载 / 重试
  const offEmpty = resolveProxyFeedStatus(
    {
      count: 0,
      hours: 12,
      url: 'https://sub.example.com/api?token=abc',
      next_refresh: '2026-12-17T02:00:00Z',
      error: '请先启动核心，再验证节点',
    },
    false,
    fmt,
  )
  assert.equal(offEmpty, '每 12 小时更新 · 已保存 · 开启代理后自动同步')
  assert.equal(offEmpty.includes('等待下载'), false)
  assert.equal(offEmpty.includes('重试'), false)

  // Proxy OFF, online subscription with validated nodes
  const offValidated = resolveProxyFeedStatus(
    {
      count: 42,
      hours: 24,
      url: 'https://sub.example.com/api?token=abc',
      updated: '2026-12-17T01:00:00Z',
    },
    false,
    fmt,
  )
  assert.equal(offValidated, '每 24 小时更新 · 已验证 42 个节点 · 开启代理后生效 · 上次 T(2026-12-17T01:00:00Z)')

  // Proxy OFF, disabled subscription stays disabled
  const offDisabled = resolveProxyFeedStatus(
    { count: 10, hours: 12, disabled: true, updated: '2026-12-17T01:00:00Z' },
    false,
    fmt,
  )
  assert.equal(offDisabled, '已停用 · 上次 T(2026-12-17T01:00:00Z)')

  // Proxy ON preserves normal live schedule and retry timestamps
  const onRetry = resolveProxyFeedStatus(
    {
      count: 0,
      hours: 12,
      url: 'https://sub.example.com/api?token=abc',
      next_refresh: '2026-12-17T02:00:00Z',
      error: '订阅地址不可达',
    },
    true,
    fmt,
  )
  assert.equal(onRetry, '每 12 小时更新 · 等待下载 · 重试 T(2026-12-17T02:00:00Z)')

  // Core-stopped errors are suppressed when Proxy is OFF, while real URL/HTTP errors stay visible
  assert.equal(resolveProxyFeedError('请先启动核心，再验证节点', false), undefined)
  assert.equal(resolveProxyFeedError('core_unreachable', false), undefined)
  assert.equal(resolveProxyFeedError('订阅地址返回 404', false), '订阅地址返回 404')
  assert.equal(resolveProxyFeedError('请先启动核心，再验证节点', true), '请先启动核心，再验证节点')
})

test('isAdSlotOnline and isAdSlotConfigured handle URL-bearing slots cleanly', () => {
  assert.equal(isAdSlotOnline({ url: 'https://example.com/ads.txt', hours: 0 }), true)
  assert.equal(isAdSlotConfigured({ url: 'https://example.com/ads.txt', hours: 0, count: 0 }), true)
})

test('canEditSites permits editing saved site rules in both hybrid and bypass modes', () => {
  const dailyPlan = { daily: true, custom: false }
  assert.equal(canEditSites({ mode: 'hybrid', safe_mode: false }, dailyPlan), true)
  assert.equal(canEditSites({ mode: 'bypass', safe_mode: false }, dailyPlan), true)
  assert.equal(canEditSites({ mode: 'explicit', safe_mode: false }, dailyPlan), false)
  assert.equal(canEditSites({ mode: 'tun_only', safe_mode: false }, dailyPlan), false)
  assert.equal(canEditSites({ mode: 'bypass', safe_mode: true }, dailyPlan), false)
  assert.equal(canEditSites({ mode: 'bypass', safe_mode: false, recovery: { safe_mode: true } }, dailyPlan), false)
  assert.equal(canEditSites({ mode: 'bypass', safe_mode: false }, { daily: false, custom: false }), false)
  assert.equal(canEditSites({ mode: 'bypass', safe_mode: false }, { daily: true, custom: true }), false)
})

test('summarizeStandbyOutlet summarizes strategy, selection, chains, and site exceptions accurately', () => {
  assert.deepEqual(
    summarizeStandbyOutlet({
      daily: true,
      custom: false,
      automatic: true,
      sites: { proxy: 'github.com openai.com', direct: 'nas.local', routes: ['chat.example.com', '', '', ''] },
      chains: [{ label: '日本家宽' }, { label: '' }, { label: '美国家宽' }, { label: '' }],
    }),
    {
      strategyLabel: '智能分流',
      selectionLabel: '自动选点',
      chainCount: 2,
      chainLabel: '已配置 2 条',
      siteExceptionCount: 4,
    },
  )

  assert.deepEqual(
    summarizeStandbyOutlet({
      daily: true,
      custom: false,
      automatic: false,
      sites: { routing: 'selective', proxy: 'example.org', direct: '' },
      chains: [],
    }),
    {
      strategyLabel: '仅名单代理',
      selectionLabel: '手动选择',
      chainCount: 0,
      chainLabel: '未配置',
      siteExceptionCount: 1,
    },
  )

  assert.equal(
    summarizeStandbyOutlet({ daily: true, custom: false, sites: { routing: 'global' } }).strategyLabel,
    '全局代理',
  )
  assert.equal(summarizeStandbyOutlet({ daily: false, custom: false }).strategyLabel, '沿用原有规则')
  assert.equal(summarizeStandbyOutlet({ daily: true, custom: true }).strategyLabel, '自定义核心配置')
})

test('feed.tsx implements ProxySettingsModal URL editing, URL chips, and live adblock progress polling', () => {
  const feedSrc = readFileSync(new URL('../src/feed.tsx', import.meta.url), 'utf8')
  // ProxySettingsModal URL field with reveal toggle + copy + direct settings submit
  assert.equal(feedSrc.includes('订阅链接'), true)
  assert.equal(feedSrc.includes("type={showUrl ? 'text' : 'password'}"), true)
  assert.equal(feedSrc.includes('<EyeOff /> : <Eye />'), true)
  assert.equal(feedSrc.includes('<CopyButton value={trimmedUrl}'), true)
  assert.equal(feedSrc.includes("action: 'settings'"), true)
  assert.equal(feedSrc.includes('body.url = nextUrl'), true)

  // Masked URL chip rendered on proxy rows and custom online adblock rows
  assert.equal(feedSrc.includes('function FeedURLChip'), true)
  assert.equal(feedSrc.includes('<FeedURLChip url={entry.url} />'), true)
  assert.equal(feedSrc.includes('!entry.preset && online && <FeedURLChip url={entry.url} />'), true)

  // Live 1000ms adblock progress polling + progress banner inside card & modal
  assert.equal(feedSrc.includes("api<FeedStatus>('/feeds/adblock')"), true)
  assert.equal(feedSrc.includes('window.setInterval(poll, 1000)'), true)
  assert.equal(feedSrc.includes('adblock-progress-banner'), true)
  assert.equal(feedSrc.includes('formatAdProgressText('), true)
})

test('proxy.tsx fetches outlet and renders editable routing + standby summary when Proxy is OFF', () => {
  const proxySrc = readFileSync(new URL('../src/proxy.tsx', import.meta.url), 'utf8')
  // Outlet fetched even when Proxy is OFF (only gated by !safe)
  assert.equal(proxySrc.includes('useRemote<Outlet>(!safe && (!compact || show) ? outletPath : null, 30000)'), true)
  // Saved RoutingPlan rendered in offline mode on left card when Proxy is OFF
  assert.equal(proxySrc.includes('<RoutingPlan plan={plan} offline edit={() => edit({ plan })} />'), true)
  // SiteEditor writable check uses canEditSites (allows bypass mode)
  assert.equal(proxySrc.includes('canEditSites(status, plan)'), true)
  // Right card renders StandbyOutlet with 待命 · 原厂直连 and Facts rows
  assert.equal(proxySrc.includes('function StandbyOutlet'), true)
  assert.equal(proxySrc.includes('t.proxyStandbyBadge'), true)
  assert.equal(proxySrc.includes('t.proxyStandbyExplain'), true)
  assert.equal(proxySrc.includes("'选点方式'"), true)
  assert.equal(proxySrc.includes("'双跳代理链'"), true)
  assert.equal(proxySrc.includes("'策略模式'"), true)
  assert.equal(t.proxyStandbyBadge, '待命 · 原厂直连')
  assert.equal(t.proxyStandbyExplain, '开启代理后自动启用以下出口配置')
})
