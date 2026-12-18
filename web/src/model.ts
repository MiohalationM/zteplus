export type Mode = 'bypass' | 'explicit' | 'hybrid' | 'tun_only'
export type ActiveProxyMode = 'hybrid' | 'explicit' | 'tun_only'
export type DNSActiveScope = 'core_hybrid' | 'local_resolver' | 'stock'
export type Role = 'smart' | 'adblock_only' | 'direct_clean' | 'global'
export type RememberMode = 'session' | '7d' | '30d' | 'persistent'
export type Auth = {
  version: string
  model?: string
  authenticated: boolean
  setup_required?: boolean
  csrf_token?: string
  username?: string
  remember?: RememberMode
  persistent?: boolean
  expires_at?: string
}

export interface Rate {
  time: string
  rx_bps: number
  tx_bps: number
}
export interface Sample extends Rate {
  mem_total_bytes: number
  mem_available_bytes: number
  cpu_percent: number
  conntrack_entries: number
}
export interface WAN {
  iface: string
  rx_bps: number
  tx_bps: number
  rx_bytes_total: number
  tx_bytes_total: number
  daily_rx_bytes: number
  daily_tx_bytes: number
  upload_download_ratio: number
  pcdn_alert: boolean
  pcdn_window_minutes: number
  pcdn_ratio_threshold: number
  pcdn_min_upload_mib: number
  conntrack_entries: number
}
export interface Device {
  mac: string
  ip?: string
  hostname?: string
  alias?: string
  vendor?: string
  interface?: string
  role: Role
  route?: string
  adblock_bypass: boolean
  uu_coexist: boolean
  smart_home: boolean
  internet_paused: boolean
  pause_until?: number
  online: boolean
  known: boolean
  last_seen: string
  conn_count: number
  rx_bps_est: number
  rate_source?: 'wifi' | 'port'
  rx_bps?: number
  tx_bps?: number
  internal?: boolean
  signal_dbm?: number
  link_mbps?: number
  wifi_mode?: string
  tx_bps_est: number
  rx_bytes_est: number
  tx_bytes_est: number
}
export interface Adblock {
  smart_running?: boolean
  real_running?: boolean
  capture_active?: boolean
  enabled: boolean
  paused: boolean
  pause_remaining_seconds: number
  paused_until?: string
  blocked_today: number
  errors_today?: number
  recovered_today?: number
  allowed_today: number
  blocklist_domains: number
  whitelist_domains: number
  blacklist_domains: number
  block_mode: string
  anti_dot: boolean
  quic_reject: boolean
  lists?: string[]
}
export type AdblockStatus = Adblock
export interface Storage {
  plugin_free_bytes: number
  plugin_floor_bytes: number
  plugin_installable_bytes?: number
  plugin_total_bytes: number
  plugin_installed_bytes?: number
  runtime_free_bytes: number
}
export type ResourceTier = 'standard' | 'pro' | 'ultra'
export interface EthPort {
  name: string
  max_speed_mbps: number
  role: 'wan' | 'lan' | string
  link_up: boolean
}
export interface RadioSummary {
  iface: string
  band: string
  channel?: number
  width_mhz?: number
  tx_power_dbm?: number
  client_count: number
  mlo?: boolean
}
export interface USBInfo {
  present: boolean
  ports?: number
  connected_devices: number
  samba_enabled?: boolean
  netbios_name?: string
}
export interface TierLimits {
  core_memory_limit_mb: number
  go_memory_limit_mb: number
  plugin_memory_cap_mb: number
  dns_cache_ceiling: number
  dns_cache_max_bytes: number
  max_snapshots: number
  max_snapshots_bytes: number
  adblock_max_rules?: number
  adblock_flash_budget_bytes?: number
}
export interface HardwareProfile {
  board_type?: string
  cpu_name?: string
  cpu_cores: number
  ram_mb: number
  mem_total_bytes?: number
  flash_mb?: number
  tier: ResourceTier
  conntrack_max: number
  ffe_max_flows: number
  wifi_vendor: string
  has_mlo: boolean
  ports?: EthPort[]
  radios?: RadioSummary[]
  usb: USBInfo
  capabilities: string[]
  limits: TierLimits
}
export interface Core {
  driver: string
  running: boolean
  state: string
  version?: string
  tun_stack?: string
  config_sha256?: string
  lkg_available: boolean
  lkg_updated_at?: string
  last_error?: string
  rss_bytes?: number
  pid?: number
}
export interface Recovery {
  state: string
  crashes_in_120s: number
  last_crash?: string
  safe_mode: boolean
  safe_mode_since?: string
  bypass_since?: string
  last_action?: string
}
export interface ProxyState {
  mode: Mode
  preferred_mode?: ActiveProxyMode
  explicit_port: number
  core: Core
  recovery: Recovery
  ipv4_transparent_proxy: boolean
  ipv6_stock_direct: boolean
  dns_capture_active: boolean
}
export interface ClockStatus {
  time: string
  build_epoch: string
  clamped: boolean
  sntp_ok: boolean
  suspect: boolean
  error?: string
}
export interface Status extends ProxyState {
  version: string
  build: string
  model: string
  kernel?: string
  safe_mode: boolean
  update_pending?: boolean
  uptime_seconds: number
  time: string
  wan: WAN
  adblock: Adblock
  clock?: ClockStatus
  devices: { online: number; total: number; unknown: number }
  plugins: { installed: number; running: number; memory_cap_mb: number; memory_used_mb: number }
  storage: Storage
  stewards?: { id: string; name: string; enabled: boolean; state: string; summary?: string }[]
  alerts?: { id: string; time: string; code: string; message: string; level: string }[]
  onboarding?: {
    needed: boolean
    completed: boolean
    has_subscription: boolean
    smart_routing: boolean
    has_adblock: boolean
  }
}

export type AdPresetCategory = 'cn' | 'global' | 'privacy' | 'device'

export interface AdPreset {
  id: string
  name?: string
  description?: string
  url: string
  hours: number
  recommended?: boolean
  homepage?: string
  category?: AdPresetCategory
  rule_hint?: number
  size_hint_kb?: number
  tags?: string[]
  warning?: string
}

export interface AdBundle {
  id: string
  name: string
  description: string
  preset_ids: string[]
  rule_hint?: number
  recommended?: boolean
  tags?: string[]
}

export interface AdFeedMeta {
  auto_refresh: boolean
  refresh_hours: number
  next_refresh?: string
  max_lists: number
  max_rules: number
  max_list_bytes: number
  merged_rules: number
  merged_block: number
  merged_allow: number
  flash_used_bytes: number
  flash_budget_bytes: number
  plugin_free_bytes?: number
  plugin_floor_bytes?: number
  bundles?: AdBundle[]
  busy?: boolean
  progress?: string
}

export type DNSAutoApplyStatus = 'probed' | 'kept' | 'applied' | 'skipped' | 'failed'

export interface DNSStatusSummary {
  active_scope?: DNSActiveScope
  dns_capture_active?: boolean
  smart_running?: boolean
  resolver_active?: boolean
}

export function isActiveProxyMode(mode?: string): mode is ActiveProxyMode {
  return mode === 'hybrid' || mode === 'explicit' || mode === 'tun_only'
}

export function isProxyEnabled(status: Pick<ProxyState, 'mode'>): boolean {
  return status.mode !== 'bypass'
}

export function preferredProxyMode(status: Pick<ProxyState, 'preferred_mode' | 'mode'>): ActiveProxyMode {
  if (isActiveProxyMode(status.preferred_mode)) return status.preferred_mode
  if (isActiveProxyMode(status.mode)) return status.mode
  return 'hybrid'
}

export function isDNSCaptureActive(
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
  override?: boolean,
): boolean {
  if (status.safe_mode || status.recovery?.safe_mode) return false
  if (override !== undefined) return override
  if (status.dns_capture_active !== undefined) return status.dns_capture_active
  return !!status.ipv4_transparent_proxy
}

export function isAdblockDNSCaptured(
  adblock: Pick<Adblock, 'capture_active'>,
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): boolean {
  return isDNSCaptureActive(status, adblock.capture_active)
}

export function resolveScopeBarMode(
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): 'proxy' | 'standalone_dns' | 'none' {
  if (status.safe_mode || status.recovery?.safe_mode) return 'none'
  if (status.ipv4_transparent_proxy) return 'proxy'
  if (status.dns_capture_active) return 'standalone_dns'
  return 'none'
}

export function resolveDNSActiveScope(
  view: DNSStatusSummary,
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): DNSActiveScope {
  if (status.safe_mode || status.recovery?.safe_mode) return 'stock'
  if (view.active_scope === 'core_hybrid' || view.active_scope === 'local_resolver' || view.active_scope === 'stock') {
    return view.active_scope
  }
  if (status.ipv4_transparent_proxy && view.smart_running) return 'core_hybrid'
  if (isDNSCaptureActive(status, view.dns_capture_active) || view.resolver_active) return 'local_resolver'
  return 'stock'
}

export function resolveAdblockScopeLabel(
  data: Pick<Adblock, 'enabled' | 'paused' | 'smart_running' | 'real_running' | 'capture_active'>,
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): string {
  if (!data.enabled) return '已关闭'
  if (status.safe_mode || status.recovery?.safe_mode) return '安全模式暂停'
  const dnsCaptured = isAdblockDNSCaptured(data, status)
  if (!dnsCaptured) return '未接管 DNS'
  if (data.paused) return '已暂停'
  if (!status.ipv4_transparent_proxy && data.real_running) return '全屋设备（独立 DNS 模式 · 不依赖代理）'
  if (data.smart_running && data.real_running) return '智能分流、直连 + 去广告'
  if (data.smart_running) return '智能分流'
  if (data.real_running) return '直连 + 去广告'
  return '未运行'
}

export function resolveGuardQuickState(
  status: Pick<Status, 'safe_mode' | 'ipv4_transparent_proxy' | 'adblock'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): { label: string; tone: 'green' | 'amber' | 'muted' } {
  const { adblock } = status
  if (!adblock.enabled) return { label: '已关闭', tone: 'muted' }
  if (status.safe_mode || status.recovery?.safe_mode) return { label: '安全模式暂停', tone: 'amber' }
  if (!adblock.blocklist_domains && !adblock.blacklist_domains) return { label: '待添加规则', tone: 'amber' }
  if (adblock.paused) return { label: '已暂停', tone: 'amber' }
  const dnsCaptured = isDNSCaptureActive(status)
  if (!dnsCaptured) return { label: '未接管 DNS', tone: 'amber' }
  if (adblock.capture_active || adblock.real_running || adblock.smart_running) {
    return { label: '过滤中', tone: 'green' }
  }
  return { label: '解析器离线', tone: 'amber' }
}

export const DEFAULT_AD_MAX_LISTS = 16
export const DEFAULT_AD_MAX_RULES = 800000
export const DEFAULT_AD_MAX_LIST_BYTES = 8 * 1024 * 1024
export const DEFAULT_AD_FLASH_BUDGET_BYTES = 8 * 1024 * 1024
export const AD_REFRESH_PRESET_HOURS = [0, 6, 12, 24, 72, 168] as const
export const DNS_AUTOPROBE_PRESET_HOURS = [0, 6, 12, 24, 72] as const
export const MAX_SITE_RULES = 256
export const MAX_SITE_RULE_BYTES = 16384

export function adSlotIndex(kind: string): number {
  if (kind === 'adblock') return 0
  const m = /^adblock(\d+)$/.exec(kind)
  if (!m) return -1
  const n = Number(m[1])
  return n >= 2 ? n - 1 : -1
}

export function adSlotKinds(maxLists = DEFAULT_AD_MAX_LISTS, sourceKeys?: string[]): string[] {
  const cap = Math.max(1, Math.floor(maxLists) || DEFAULT_AD_MAX_LISTS)
  const list: string[] = ['adblock']
  for (let i = 2; i <= cap; i++) list.push(`adblock${i}`)
  if (sourceKeys?.length) {
    const seen = new Set(list)
    const extras = sourceKeys
      .filter((k) => !seen.has(k) && adSlotIndex(k) >= 0)
      .sort((a, b) => adSlotIndex(a) - adSlotIndex(b))
    list.push(...extras)
  }
  return list
}

export function isAdSlotOnline(entry?: { online?: boolean; url?: string; hours?: number }): boolean {
  if (!entry) return false
  if (entry.online !== undefined) return entry.online
  return !!(entry.hours || entry.url)
}

export function isAdSlotConfigured(entry?: {
  online?: boolean
  url?: string
  hours?: number
  count?: number
  exceptions?: number
  error?: string
  disabled?: boolean
}): boolean {
  if (!entry) return false
  return !!(entry.online || entry.url || entry.hours || entry.count || entry.exceptions || entry.error || entry.disabled)
}

export const DEFAULT_AD_PROGRESS_TEXT = '正在并发下载、去重合并并写入规则…'

export function formatAdProgressText(
  progress?: string,
  elapsedSeconds = 0,
  fallback = DEFAULT_AD_PROGRESS_TEXT,
): string {
  const text = progress?.trim() || fallback
  const secs = Number.isFinite(elapsedSeconds) ? Math.max(0, Math.floor(elapsedSeconds)) : 0
  return `${text} · 已用 ${secs}s`
}

export function maskFeedURL(raw?: string): string {
  const trimmed = (raw || '').trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    const host = parsed.host
    if (!host) return '•••'
    const hasDetails = (parsed.pathname && parsed.pathname !== '/') || !!parsed.search || !!parsed.hash
    return hasDetails ? `${host}/•••` : host
  } catch {
    const withoutScheme = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    const withoutAuth = withoutScheme.includes('@') ? withoutScheme.slice(withoutScheme.indexOf('@') + 1) : withoutScheme
    const cut = withoutAuth.search(/[/?#]/)
    const host = (cut >= 0 ? withoutAuth.slice(0, cut) : withoutAuth).trim()
    if (!host) return '•••'
    return cut >= 0 ? `${host}/•••` : host
  }
}

export interface ProxyFeedSummaryInput {
  count: number
  hours: number
  url?: string
  disabled?: boolean
  updated?: string
  next_refresh?: string
  error?: string
  settings?: { manual_refresh?: boolean }
}

export function resolveProxyFeedStatus(
  entry: ProxyFeedSummaryInput,
  proxyOn: boolean,
  formatTime: (iso: string) => string,
): string {
  const isOnline = !!(entry.hours || entry.url)
  if (entry.disabled) {
    const last = entry.updated ? `上次 ${formatTime(entry.updated)}` : ''
    return ['已停用', last].filter(Boolean).join(' · ')
  }
  const schedule = !isOnline
    ? '本地导入'
    : entry.settings?.manual_refresh
      ? '手动刷新'
      : `每 ${entry.hours || 12} 小时更新`
  if (!proxyOn) {
    const standby = entry.count > 0 ? `已验证 ${entry.count} 个节点 · 开启代理后生效` : '已保存 · 开启代理后自动同步'
    const last = entry.updated ? `上次 ${formatTime(entry.updated)}` : ''
    return [schedule, standby, last].filter(Boolean).join(' · ')
  }
  const last = entry.updated ? `上次 ${formatTime(entry.updated)}` : isOnline ? '等待下载' : ''
  const next = entry.next_refresh ? `${entry.error ? '重试' : '下次'} ${formatTime(entry.next_refresh)}` : ''
  return [schedule, last, next].filter(Boolean).join(' · ')
}

export function resolveProxyFeedError(error: string | undefined, proxyOn: boolean): string | undefined {
  if (!error) return undefined
  if (!proxyOn && /请先启动核心|核心未运行|core_unreachable/.test(error)) return undefined
  return error
}

export function canEditSites(
  status: Pick<Status, 'mode' | 'safe_mode'> & { recovery?: { safe_mode?: boolean } },
  plan: { daily: boolean; custom?: boolean },
): boolean {
  if (status.safe_mode || status.recovery?.safe_mode) return false
  if (plan.custom || !plan.daily) return false
  return status.mode === 'hybrid' || status.mode === 'bypass'
}

export interface StandbyOutletInput {
  custom?: boolean
  daily?: boolean
  automatic?: boolean
  sites?: { routing?: string; proxy?: string; direct?: string; routes?: string[] }
  chains?: { label?: string }[]
}

export function summarizeStandbyOutlet(plan?: StandbyOutletInput): {
  strategyLabel: string
  selectionLabel: string
  chainCount: number
  chainLabel: string
  siteExceptionCount: number
} {
  const strategyLabel = plan?.custom
    ? '自定义核心配置'
    : !plan?.daily
      ? '沿用原有规则'
      : plan.sites?.routing === 'selective'
        ? '仅名单代理'
        : plan.sites?.routing === 'global'
          ? '全局代理'
          : '智能分流'
  const selectionLabel = plan?.automatic ? '自动选点' : '手动选择'
  const chainCount = (plan?.chains || []).filter((c) => !!c.label?.trim()).length
  const chainLabel = chainCount > 0 ? `已配置 ${chainCount} 条` : '未配置'
  const countDomains = (text?: string) => (text ? text.trim().split(/\s+/).filter(Boolean).length : 0)
  const siteExceptionCount =
    countDomains(plan?.sites?.proxy) +
    countDomains(plan?.sites?.direct) +
    (plan?.sites?.routes || []).reduce((sum, text) => sum + countDomains(text), 0)
  return { strategyLabel, selectionLabel, chainCount, chainLabel, siteExceptionCount }
}

export function formatRuleHint(n?: number): string {
  if (!n || n <= 0 || !Number.isFinite(n)) return ''
  if (n >= 10000) {
    const wan = (Math.round(n / 1000) / 10).toFixed(1).replace(/\.0$/, '')
    return `约 ${wan} 万条`
  }
  return `约 ${Math.round(n).toLocaleString('zh-CN')} 条`
}

const utf8Encoder = new TextEncoder()

export function siteRulesByteLength(rules: { domain: string; target: string }[]): number {
  const join = (target: string) =>
    rules
      .filter((r) => r.target === target)
      .map((r) => r.domain)
      .join('\n')
  const parts = [join('proxy'), join('direct'), join('route1'), join('route2'), join('route3'), join('route4')]
  return parts.reduce((sum, s) => sum + utf8Encoder.encode(s).length, 0)
}

export const PROXY_SUBSCRIPTION_SLOTS = ['proxy', 'proxy2', 'proxy3'] as const
export type ProxySubscriptionSlot = (typeof PROXY_SUBSCRIPTION_SLOTS)[number]

export interface ParsedSubscriptionBatch {
  urls: string[]
  duplicates: number
  invalid: string[]
}

export function parseSubscriptionURLs(raw: string): ParsedSubscriptionBatch {
  const urls: string[] = []
  const invalid: string[] = []
  const seen = new Set<string>()
  let duplicates = 0
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    try {
      const parsed = new URL(trimmed)
      if (parsed.protocol !== 'https:' || !parsed.hostname) {
        invalid.push(trimmed)
        continue
      }
    } catch {
      invalid.push(trimmed)
      continue
    }
    if (seen.has(trimmed)) {
      duplicates++
      continue
    }
    seen.add(trimmed)
    urls.push(trimmed)
  }
  return { urls, duplicates, invalid }
}

export interface SubscriptionSlotAssignment {
  slot: ProxySubscriptionSlot
  url: string
  replaces: boolean
}

export interface BatchSubscriptionPlan {
  assignments: SubscriptionSlotAssignment[]
  overflow: number
}

export function planProxySubscriptionSlots(
  urls: string[],
  configuredSlots: ReadonlySet<string>,
  preferredSlot?: ProxySubscriptionSlot,
): BatchSubscriptionPlan {
  if (!urls.length) return { assignments: [], overflow: 0 }
  if (urls.length === 1) {
    const target: ProxySubscriptionSlot =
      preferredSlot || PROXY_SUBSCRIPTION_SLOTS.find((s) => !configuredSlots.has(s)) || 'proxy'
    return {
      assignments: [{ slot: target, url: urls[0], replaces: configuredSlots.has(target) }],
      overflow: 0,
    }
  }
  const emptyPool: ProxySubscriptionSlot[] = []
  if (preferredSlot && !configuredSlots.has(preferredSlot)) {
    emptyPool.push(preferredSlot)
  }
  for (const s of PROXY_SUBSCRIPTION_SLOTS) {
    if (!configuredSlots.has(s) && !emptyPool.includes(s)) {
      emptyPool.push(s)
    }
  }
  const assignments: SubscriptionSlotAssignment[] = []
  const count = Math.min(urls.length, emptyPool.length)
  for (let i = 0; i < count; i++) {
    assignments.push({ slot: emptyPool[i], url: urls[i], replaces: false })
  }
  return {
    assignments,
    overflow: Math.max(0, urls.length - emptyPool.length),
  }
}
