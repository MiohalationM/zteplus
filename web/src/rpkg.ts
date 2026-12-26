import type { PluginHookBadge } from './model'

export type ConfigFileSpec = {
  name: string
  description?: string
  default?: string
}

export type NetworkSpec = {
  dns_port?: number
  auto_dns_port?: boolean
  redirect_tcp_port?: number
  auto_redirect_tcp?: boolean
  redirect_udp_port?: number
  auto_redirect_udp?: boolean
  redirect_cidrs?: string[]
  lan_ports?: string[]
  net_up?: string
  net_down?: string
}

export type DeviceActionSpec = {
  label: string
  path?: string
}

export type WebUISpec = {
  port?: number
  auto_port?: boolean
  unix_socket?: boolean
  path?: string
  static_dir?: string
  mount?: 'panel' | 'menu' | 'standalone'
  title?: string
  device_action?: DeviceActionSpec
}

export type PackageDependency = {
  id: string
  min_version?: string
  repo?: string
}

export type Requirements = {
  min_ram_mb?: number
  capabilities?: string[]
  storage?: 'any' | 'usb_preferred' | 'usb_required'
}

export type HealthcheckSpec = {
  http_path?: string
  interval_s?: number
  timeout_s?: number
  retries?: number
}

export type RuntimeSummary = {
  text?: string
  metrics?: Record<string, string>
  updated_at?: string
}

export type ActionSpec = {
  id: string
  label: string
  command: string
  args?: string[]
  timeout_s?: number
}

export type RpkgManifest = {
  format: number
  id: string
  name: string
  version: string
  revision?: number
  min_host_version?: string
  description?: string
  icon?: string
  author?: string
  homepage?: string
  publisher?: string
  arch: string
  kind: 'service' | 'task' | 'page' | 'runtime'
  entry?: string
  entry_mode?: 'extract' | 'xz_runtime'
  stop?: string
  reload?: string
  schedule?: string
  healthcheck?: HealthcheckSpec
  requires?: Requirements
  requires_pkg?: PackageDependency
  host_api?: string[]
  config_file?: string
  args?: string[]
  restart?: string
  memory_mb?: number
  cpu_affinity?: string
  privileged?: boolean
  config_files?: ConfigFileSpec[]
  network?: NetworkSpec
  web_ui?: WebUISpec
  actions?: ActionSpec[]
}

export type UIField = {
  key: string
  label: string
  type?: string
  default?: unknown
  required?: boolean
  secret?: boolean
  placeholder?: string
  help?: string
  min?: number
  max?: number
  options?: { value: string; label: string }[]
}

export type UISchema = {
  version?: number
  fields?: UIField[]
  sections?: { id: string; title: string; fields: UIField[] }[]
}

export type RpkgReport = {
  manifest: RpkgManifest
  schema?: UISchema
  files: { path: string; size: number }[]
  package_bytes: number
  expanded_bytes: number
  package_sha256: string
  signature_status: 'verified' | 'signed_unverified' | 'unsigned'
  publisher?: string
  warnings?: string[]
}

export type NetworkScope = 'off' | 'lan' | 'devices'

export type NetworkConfig = {
  dns_scope?: NetworkScope
  redirect_scope?: NetworkScope
  devices?: string[]
}

export type NetworkStatus = {
  dns_active: boolean
  dns_answered: number
  dns_fallback: number
  redirect_active: boolean
  redirect_chain?: string
  ipv6_nat: boolean
}

export type PluginItem = {
  id: string
  manifest: RpkgManifest
  schema?: UISchema
  signature_status: 'verified' | 'signed_unverified' | 'unsigned'
  publisher?: string
  package_sha256: string
  state: 'stopped' | 'starting' | 'running' | 'backoff' | 'failed' | 'waiting_usb' | 'usb_detached'
  running: boolean
  autostart: boolean
  storage_location?: 'internal' | 'usb'
  usb_volume_id?: string
  pid?: number
  rss_bytes?: number
  disk_bytes?: number
  prev_bytes?: number
  internal_prev_bytes?: number
  cgroup_active?: boolean
  started_at?: string
  last_error?: string
  crash_count?: number
  config?: Record<string, unknown>
  secret_set?: string[]
  config_file_names?: string[]
  config_files?: Record<string, string>
  can_auto_update?: boolean
  network_config: NetworkConfig
  network_status: NetworkStatus
  active_admin_port?: number
  active_dns_port?: number
  active_redirect_tcp?: number
  active_redirect_udp?: number
  missing_dependency?: string
  depended_by?: string[]
  last_run_at?: string
  last_run_ok?: boolean
  next_run_at?: string
  health_state?: string
  runtime_summary?: RuntimeSummary
  web_ui_path?: string
  direct_ui_url?: string
  icon_url?: string
  custom_icon?: boolean
  mcp_enabled: boolean
  market_repo?: string
  auto_update?: boolean
  update_status?: string
  rollback_available: boolean
  previous_version?: string
  installed_at?: string
  etag: string
}

export type PluginInventory = {
  items: PluginItem[]
  available: boolean
  reason?: string
  quarantined: number
}

export type Placement = {
  id: string
  title: string
  mount: string
  web_ui_path: string
  direct_ui_url?: string
  icon_url?: string
  running: boolean
  kind: string
}

export type ActionResult = {
  ok: boolean
  exit_code: number
  output: string
}

export type ConfigPatch = {
  values?: Record<string, unknown>
  files?: Record<string, string>
  autostart?: boolean
  network?: NetworkConfig
  mcp_enabled?: boolean
  auto_update?: boolean
  restart?: boolean
}

export function sigLabel(status: string): string {
  switch (status) {
    case 'verified':
      return '已验证签名'
    case 'signed_unverified':
      return '未核验公钥'
    default:
      return '未签名'
  }
}

export function allSchemaFields(schema?: UISchema): UIField[] {
  if (!schema) return []
  return [...(schema.fields ?? []), ...(schema.sections ?? []).flatMap((s) => s.fields ?? [])]
}

export function hasNetworkHook(m: RpkgManifest): boolean {
  const n = m.network
  return !!(
    n &&
    ((n.dns_port ?? 0) > 0 ||
      n.auto_dns_port ||
      (n.redirect_tcp_port ?? 0) > 0 ||
      n.auto_redirect_tcp ||
      (n.redirect_udp_port ?? 0) > 0 ||
      n.auto_redirect_udp)
  )
}

export const OFFICIAL_RUNTIME_ID = 'zteplus-box'
export const OFFICIAL_RUNTIME_REPO = 'MiohalationM/zteplus-plugin-box'

export const CATEGORY_OWNED_PLUGINS: Readonly<Record<string, 'remote'>> = {
  'ssh-tunnel': 'remote',
  wireguard: 'remote',
  tailscale: 'remote',
}

export function menuPlacements(list: Placement[]): Placement[] {
  return (list ?? []).filter(
    (p) =>
      p.mount === 'menu' &&
      (p.running || p.kind === 'page') &&
      !Object.prototype.hasOwnProperty.call(CATEGORY_OWNED_PLUGINS, p.id),
  )
}

export function canSwitchToLightVariant(item: PluginItem, hasBoxInstalled: boolean): boolean {
  if (!hasBoxInstalled || item.manifest.kind === 'runtime' || item.id === OFFICIAL_RUNTIME_ID) return false
  const repo = (item.market_repo ?? '').trim().toLowerCase()
  if (!repo.startsWith('miohalationm/zteplus-plugin-')) return false
  return !item.manifest.requires_pkg || (item.disk_bytes ?? 0) > 512 * 1024
}

export function isSpaceShortageError(err?: string): boolean {
  if (!err) return false
  return /可用闪存空间不足|insufficient_space|\bspace\b|空间不足|闪存空间/i.test(err)
}

export type RuntimeOutdatedInfo = {
  kind: 'outdated' | 'unavailable'
  reason?: string
  message: string
  requiredId?: string
  requiredMinVersion?: string
  installedVersion?: string
  requiredRepo?: string
  canAutoChainOfficial: boolean
}

export function parseRuntimeOutdatedError(err: unknown): RuntimeOutdatedInfo | undefined {
  if (!err || typeof err !== 'object') return undefined
  const e = err as { code?: unknown; message?: unknown; details?: Record<string, unknown> }
  const code = typeof e.code === 'string' ? e.code : ''
  const detailErr = typeof e.details?.error === 'string' ? e.details.error : ''
  const tag = code === 'runtime_unavailable' || detailErr === 'runtime_unavailable'
    ? 'unavailable'
    : code === 'runtime_outdated' || detailErr === 'runtime_outdated'
      ? 'outdated'
      : ''
  if (!tag) return undefined
  const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : undefined)
  const requiredId = str(e.details?.required_id)
  const requiredRepo = str(e.details?.required_repo)
  const reason = str(e.details?.reason)
  const canAutoChainOfficial =
    tag === 'outdated' &&
    requiredId === OFFICIAL_RUNTIME_ID &&
    requiredRepo?.toLowerCase() === OFFICIAL_RUNTIME_REPO.toLowerCase()
  const fallbackMsg = tag === 'unavailable'
    ? '依赖的公共组件当前不可用，请检查 USB 存储连接或插件状态'
    : '依赖的公共组件版本过低或未安装'
  return {
    kind: tag,
    reason,
    message: typeof e.message === 'string' && e.message.trim() ? e.message.trim() : fallbackMsg,
    requiredId,
    requiredMinVersion: str(e.details?.required_min_version),
    installedVersion: str(e.details?.installed_version),
    requiredRepo,
    canAutoChainOfficial,
  }
}

export type StorageTarget = 'internal' | 'usb'

export type USBVolume = {
  mount_point: string
  device: string
  fs_type: string
  total_bytes: number
  free_bytes: number
  read_only: boolean
  no_exec: boolean
  exec_capable: boolean
  volume_id?: string
  bound: boolean
}

export type USBStorageStatus = {
  ejected?: boolean
  events?: boolean
  plugin_logs?: boolean
  log_error?: string
  archived?: number
  merged?: number
  dropped_bytes?: number
  bound_volume_id?: string
  active_volume?: USBVolume
  volumes: USBVolume[]
  beta: boolean
}

export type USBShareInfo = {
  sambaEnabled: boolean
  statusLabel: '已开启' | '未开启'
  netbiosName?: string
  host?: string
  uncPath?: string
  smbUrl?: string
}

export function resolveUSBShareInfo(
  usb?: { present?: boolean; samba_enabled?: boolean; netbios_name?: string } | null,
  hostname?: string,
): USBShareInfo | null {
  if (!usb?.present) return null
  const sambaEnabled = Boolean(usb.samba_enabled)
  const netbiosName = (usb.netbios_name || '').trim() || undefined
  const rawHost = (hostname ?? (typeof location !== 'undefined' ? location.hostname : '')).trim()
  const cleanHost = rawHost.replace(/^\[|\]$/g, '')
  const isIPv6 = cleanHost.includes(':')
  const host = cleanHost || undefined
  const uncPath = host && !isIPv6 ? `\\\\${host}` : undefined
  const smbUrl = host ? (isIPv6 ? `smb://[${host}]` : `smb://${host}`) : undefined
  return {
    sambaEnabled,
    statusLabel: sambaEnabled ? '已开启' : '未开启',
    netbiosName,
    host,
    uncPath,
    smbUrl,
  }
}

export type BackupPluginRecipe = {
  id: string
  name: string
  version: string
  kind: string
  market_repo?: string
  publisher?: string
  signature_status?: string
  autostart?: boolean
  mcp_enabled?: boolean
  auto_update?: boolean
  storage_location?: string
  network?: { dns_scope?: string; redirect_scope?: string; devices?: string[] }
  values?: Record<string, unknown>
}

export const MAX_INTERNAL_PACKAGE_BYTES = 32 * 1024 * 1024
export const MAX_USB_PACKAGE_BYTES = 128 * 1024 * 1024

export function recommendedStorageTarget(reqStorage?: string, usbBound?: boolean): StorageTarget {
  return usbBound && (reqStorage === 'usb_preferred' || reqStorage === 'usb_required') ? 'usb' : 'internal'
}

export function validateUploadFile(pkg?: File, storage: StorageTarget = 'internal'): void {
  const limit = storage === 'usb' ? MAX_USB_PACKAGE_BYTES : MAX_INTERNAL_PACKAGE_BYTES
  const limitLabel = storage === 'usb' ? '128 MiB' : '32 MiB'
  if (!pkg || !/\.rpkg$/i.test(pkg.name) || pkg.size <= 0 || pkg.size > limit) {
    throw new Error(`请选择有效的 .rpkg 安装包（不超过 ${limitLabel}）`)
  }
}

export function validateIconFile(file?: File): void {
  if (!file || !/\.(png|webp|jpe?g|svg)$/i.test(file.name) || file.size <= 0 || file.size > 64 * 1024) {
    throw new Error('请选择有效的图标文件（PNG / WebP / JPG / SVG，不超过 64 KiB）')
  }
}

export function devicePluginBadges(
  device: { mac?: string; ip?: string; role?: string; internet_paused?: boolean; uu_coexist?: boolean; adblock_bypass?: boolean },
  hooks?: PluginHookBadge[],
): PluginHookBadge[] {
  if (device.internet_paused || device.role === 'direct_clean' || device.uu_coexist || !hooks?.length) return []
  const mac = (device.mac ?? '').trim().toLowerCase()
  const ip = (device.ip ?? '').trim()
  const matchesScope = (h: PluginHookBadge, scope?: 'lan' | 'devices'): boolean => {
    if (scope === 'lan') return true
    if (scope === 'devices' && h.devices?.length) {
      return h.devices.some((entry) => {
        const target = entry.trim()
        return (!!mac && target.toLowerCase() === mac) || (!!ip && target === ip)
      })
    }
    return false
  }
  const matched: PluginHookBadge[] = []
  for (const h of hooks) {
    const dnsScope = h.dns_scope ?? h.scope
    const redirScope = h.redirect_scope ?? h.scope
    const dnsHit = !!h.dns && !device.adblock_bypass && matchesScope(h, dnsScope)
    const redirHit = !!h.redirect && matchesScope(h, redirScope)
    if (dnsHit || redirHit) {
      matched.push({ ...h, dns: dnsHit, redirect: redirHit })
    }
  }
  return matched
}

export function formatHookLabel(h: PluginHookBadge): string {
  const kind = h.dns && h.redirect ? 'DNS + 转发' : h.redirect ? '流量转发' : 'DNS'
  return `${kind} · ${h.name}`
}

export function formatCpuAffinity(val?: string): string | undefined {
  const v = (val ?? '').trim().toLowerCase()
  if (!v || v === 'auto') return undefined
  if (v === 'non_cpu0') return '性能优先'
  return `核心 ${v}`
}

export function formatDynamicPorts(
  item: Pick<
    PluginItem,
    'running' | 'manifest' | 'active_admin_port' | 'active_dns_port' | 'active_redirect_tcp' | 'active_redirect_udp'
  >,
): string[] {
  if (!item.running) return []
  const out: string[] = []
  if (item.manifest.web_ui?.auto_port && (item.active_admin_port ?? 0) > 0) {
    out.push(`Web :${item.active_admin_port}`)
  }
  if (item.manifest.network?.auto_dns_port && (item.active_dns_port ?? 0) > 0) {
    out.push(`DNS :${item.active_dns_port}`)
  }
  if (item.manifest.network?.auto_redirect_tcp && (item.active_redirect_tcp ?? 0) > 0) {
    out.push(`TCP :${item.active_redirect_tcp}`)
  }
  if (item.manifest.network?.auto_redirect_udp && (item.active_redirect_udp ?? 0) > 0) {
    out.push(`UDP :${item.active_redirect_udp}`)
  }
  return out
}

export type MarketAsset = {
  id: number
  name: string
  size: number
  download_count?: number
  variant?: 'full' | 'slim' | 'shared' | ''
  arch_match?: boolean
  fits_storage?: boolean
  fits_usb?: boolean
}

export type MarketRelease = {
  tag_name: string
  name?: string
  published_at?: string
  html_url?: string
  body?: string
  total_downloads?: number
  recommended_package_id?: number
  recommended_reason?: string
  host_arch?: string
  plugin_free_bytes?: number
  plugin_budget_bytes?: number
  usb_bound?: boolean
  usb_free_bytes?: number
  usb_budget_bytes?: number
  installed_runtimes?: string[]
  installed_runtime_versions?: Record<string, string>
  shared_runtime_matched?: boolean
  shared_runtime_repo?: string
  shared_package_id?: number
  standalone_package_id?: number
  builtin_applets?: string[]
  repo_topics?: string[]
  repo_topics_known?: boolean
  repo_stars?: number
  repo_html_url?: string
  assets: MarketAsset[]
}

export type MarketCategoryId =
  | 'all'
  | 'network'
  | 'dns'
  | 'security'
  | 'monitor'
  | 'smarthome'
  | 'storage'
  | 'tools'
export type MarketSourceFilter = 'all' | 'official' | 'community'
export type MarketListSort = 'hot' | 'stars' | 'updated' | 'best'
export type MarketHardwareTag = 'lite' | 'usb'

export type MarketCategoryDef = {
  id: Exclude<MarketCategoryId, 'all'>
  label: string
  topic: string
  keywords: readonly string[]
}

export const MARKET_CATEGORIES: readonly MarketCategoryDef[] = [
  {
    id: 'network',
    label: '网络与互联',
    topic: 'zteplus-cat-network',
    keywords: [
      'vpn', 'wireguard', 'tailscale', 'mesh', 'ddns', 'ipv6', 'qos', 'sqm',
      'proxy', 'tunnel', 'frp', 'zerotier', 'easytier', 'routing', 'gateway',
      'nat', 'upnp', 'networking',
    ],
  },
  {
    id: 'dns',
    label: 'DNS 与过滤',
    topic: 'zteplus-cat-dns',
    keywords: [
      'dns', 'adblock', 'doh', 'dot', 'hosts', 'smartdns', 'mosdns',
      'adguard', 'pihole', 'unbound', 'coredns', 'dnscrypt', 'filter',
    ],
  },
  {
    id: 'security',
    label: '安全与管控',
    topic: 'zteplus-cat-security',
    keywords: [
      'security', 'firewall', 'parental', 'acme', 'ssl', 'tls', 'cert',
      'certificate', 'audit', 'acl', 'auth', 'ids', 'ips', 'guard',
    ],
  },
  {
    id: 'monitor',
    label: '监控与诊断',
    topic: 'zteplus-cat-monitor',
    keywords: [
      'capture', 'pcap', 'speedtest', 'lan-speed', 'monitor', 'traffic',
      'sniffer', 'metrics', 'netflow', 'ping', 'diagnostic', 'diagnostics',
      'iperf', 'iperf3', 'bandwidth', 'telemetry', 'prometheus',
    ],
  },
  {
    id: 'smarthome',
    label: '智能家居与通知',
    topic: 'zteplus-cat-smarthome',
    keywords: [
      'mihome', 'homeassistant', 'hass', 'mqtt', 'wol', 'wake-on-lan', 'iot',
      'notify', 'notification', 'webhook', 'bark', 'telegram', 'smarthome',
      'smart-home', 'homekit', 'matter', 'zigbee',
    ],
  },
  {
    id: 'storage',
    label: '存储与下载',
    topic: 'zteplus-cat-storage',
    keywords: [
      'storage', 'usb', 'smb', 'samba', 'webdav', 'alist', 'openlist', 'aria2',
      'ftp', 'sftp', 'nas', 'dlna', 'backup', 'sync', 'rclone', 'mount', 'disk',
    ],
  },
  {
    id: 'tools',
    label: '实用工具',
    topic: 'zteplus-cat-tools',
    keywords: [],
  },
]

const categoryById = new Map(MARKET_CATEGORIES.map((c) => [c.id, c]))
const categoryByTopic = new Map(MARKET_CATEGORIES.map((c) => [c.topic, c.id]))
const fallbackCategoryOrder: readonly Exclude<MarketCategoryId, 'all'>[] = [
  'dns',
  'security',
  'monitor',
  'smarthome',
  'storage',
  'network',
]
const reservedMarketTopics = new Set([
  'zteplus-plugin',
  'zteplus',
  'zteplus-lite',
  'zteplus-usb',
])
const noiseTopics = new Set([
  ...reservedMarketTopics,
  'router',
  'zte',
  'rpkg',
  'plugin',
  'plugins',
  'golang',
  'go',
  'linux',
  'arm64',
  'armv5',
])
const repoSlugRe = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}\/[a-zA-Z0-9_.-]{1,100}$/

function matchesKeyword(value: string, keyword: string): boolean {
  if (value === keyword) return true
  return value.split(/[-_]+/).includes(keyword)
}

function matchCategoryByValues(values: string[]): Exclude<MarketCategoryId, 'all'> | undefined {
  for (const id of fallbackCategoryOrder) {
    const def = categoryById.get(id)
    if (!def) continue
    if (values.some((val) => def.keywords.some((kw) => matchesKeyword(val, kw)))) {
      return id
    }
  }
  return undefined
}

export function marketCategoryLabel(id: MarketCategoryId): string {
  if (id === 'all') return '全部分类'
  return categoryById.get(id)?.label ?? '实用工具'
}

export function classifyMarketRepo(repo: { full_name: string; topics?: string[] }): Exclude<MarketCategoryId, 'all'> {
  const topics = (repo.topics ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean)
  for (const topic of topics) {
    const explicit = categoryByTopic.get(topic)
    if (explicit) return explicit
  }
  const featureTopics = topics.filter((t) => !t.startsWith('zteplus-cat-') && !reservedMarketTopics.has(t))
  const byTopic = matchCategoryByValues(featureTopics)
  if (byTopic) return byTopic
  const idx = repo.full_name.indexOf('/')
  const rawName = (idx >= 0 ? repo.full_name.slice(idx + 1) : repo.full_name).trim().toLowerCase()
  const shortName = rawName.startsWith('zteplus-plugin-') ? rawName.slice('zteplus-plugin-'.length) : rawName
  if (shortName) {
    const byName = matchCategoryByValues([shortName])
    if (byName) return byName
  }
  return 'tools'
}

export function isOfficialMarketRepo(fullName: string): boolean {
  const idx = fullName.indexOf('/')
  return idx > 0 && fullName.slice(0, idx).toLowerCase() === 'miohalationm'
}

export function marketHardwareTags(topics?: string[]): MarketHardwareTag[] {
  const set = new Set((topics ?? []).map((t) => t.trim().toLowerCase()))
  const tags: MarketHardwareTag[] = []
  if (set.has('zteplus-lite')) tags.push('lite')
  if (set.has('zteplus-usb')) tags.push('usb')
  return tags
}

export function visibleMarketTopics(topics?: string[], limit = 2): string[] {
  const cap = Math.max(0, limit)
  if (cap === 0) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of topics ?? []) {
    const tag = raw.trim()
    const key = tag.toLowerCase()
    if (!tag || noiseTopics.has(key) || key.startsWith('zteplus-cat-') || seen.has(key)) continue
    seen.add(key)
    out.push(tag)
    if (out.length >= cap) break
  }
  return out
}

function normalizeRepoSlug(owner: string, rawRepo: string): string | undefined {
  const repo = rawRepo.toLowerCase().endsWith('.git') && rawRepo.length > 4 ? rawRepo.slice(0, -4) : rawRepo
  if (!owner || !repo || repo === '.' || repo === '..') return undefined
  const slug = `${owner}/${repo}`
  return repoSlugRe.test(slug) ? slug : undefined
}

export function parseMarketRepoInput(input: string): string | undefined {
  const trimmed = input.trim()
  if (!trimmed) return undefined
  if (repoSlugRe.test(trimmed)) {
    const idx = trimmed.indexOf('/')
    return normalizeRepoSlug(trimmed.slice(0, idx), trimmed.slice(idx + 1))
  }
  let candidate = trimmed
  if (/^(www\.)?github\.com\//i.test(candidate)) {
    candidate = `https://${candidate}`
  }
  if (!/^https?:\/\//i.test(candidate)) return undefined
  let parsed: URL
  try {
    parsed = new URL(candidate)
  } catch {
    return undefined
  }
  const host = parsed.hostname.toLowerCase()
  if (host !== 'github.com' && host !== 'www.github.com') return undefined
  const segments = parsed.pathname.split('/').filter(Boolean)
  if (segments.length < 2) return undefined
  return normalizeRepoSlug(segments[0], segments[1])
}

type MarketSortable = {
  full_name: string
  stargazers_count: number
  forks_count?: number
  pushed_at?: string
  updated_at?: string
}

function marketRepoTimestampMs(repo: Pick<MarketSortable, 'pushed_at' | 'updated_at'>): number {
  const raw = repo.pushed_at || repo.updated_at || ''
  if (!raw) return 0
  const ts = Date.parse(raw)
  return Number.isFinite(ts) && ts > 0 ? ts : 0
}

export function marketHotScore(repo: MarketSortable, nowMs = Date.now()): number {
  const stars = Math.max(0, Number.isFinite(repo.stargazers_count) ? repo.stargazers_count : 0)
  const forks = Math.max(
    0,
    typeof repo.forks_count === 'number' && Number.isFinite(repo.forks_count) ? repo.forks_count : 0,
  )
  const ts = marketRepoTimestampMs(repo)
  const recency = ts ? 30 / (1 + Math.max(0, (nowMs - ts) / 86_400_000) / 14) : 0
  return Math.log2(stars + 2) * 18 + Math.min(stars, 100) * 0.35 + recency + Math.log2(forks + 1) * 4
}

export function sortMarketRepos<T extends MarketSortable>(
  repos: T[],
  sort: MarketListSort,
  nowMs = Date.now(),
): T[] {
  const copy = repos.slice()
  if (sort === 'hot') {
    copy.sort((a, b) => {
      const diff = marketHotScore(b, nowMs) - marketHotScore(a, nowMs)
      if (diff !== 0) return diff
      if (b.stargazers_count !== a.stargazers_count) return b.stargazers_count - a.stargazers_count
      const tDiff = marketRepoTimestampMs(b) - marketRepoTimestampMs(a)
      if (tDiff !== 0) return tDiff
      return a.full_name.localeCompare(b.full_name)
    })
  } else if (sort === 'stars') {
    copy.sort((a, b) => {
      if (b.stargazers_count !== a.stargazers_count) return b.stargazers_count - a.stargazers_count
      const tDiff = marketRepoTimestampMs(b) - marketRepoTimestampMs(a)
      if (tDiff !== 0) return tDiff
      return a.full_name.localeCompare(b.full_name)
    })
  }
  return copy
}

function safeGithubHttpsUrl(raw?: string): string | undefined {
  const trimmed = raw?.trim()
  if (!trimmed) return undefined
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return undefined
  }
  const host = parsed.hostname.toLowerCase()
  if (parsed.protocol !== 'https:' || (host !== 'github.com' && host !== 'www.github.com')) return undefined
  return trimmed
}

export function marketReleasePageUrl(
  repo: string,
  release?: { html_url?: string; tag_name?: string },
  repoUrl?: string,
): string | undefined {
  const direct = safeGithubHttpsUrl(release?.html_url)
  if (direct) return direct
  const slug = parseMarketRepoInput(repo)
  const tag = release?.tag_name?.trim()
  if (slug && tag) return `https://github.com/${slug}/releases/tag/${encodeURIComponent(tag)}`
  const fallbackRepoUrl = safeGithubHttpsUrl(repoUrl)
  if (fallbackRepoUrl) return fallbackRepoUrl
  if (slug) return `https://github.com/${slug}`
  return undefined
}

export function canInstallMarketPackage(asset?: MarketAsset, storage: StorageTarget = 'internal'): boolean {
  if (!asset || !asset.name.toLowerCase().endsWith('.rpkg')) return false
  if (storage === 'usb') return asset.arch_match !== false && asset.fits_usb === true
  return asset.arch_match === true && asset.fits_storage !== false
}

export function pickRecommendedPackage(
  rel: Pick<MarketRelease, 'assets' | 'recommended_package_id' | 'installed_runtimes' | 'shared_runtime_matched'>,
  storage: StorageTarget = 'internal',
): number {
  const candidates = rel.assets.filter((a) => canInstallMarketPackage(a, storage))
  const byRec = candidates.find((a) => a.id === rel.recommended_package_id)
  if (byRec) return byRec.id
  const runtimeMatched = rel.shared_runtime_matched !== undefined
    ? rel.shared_runtime_matched
    : Boolean(rel.installed_runtimes?.length)
  if (runtimeMatched) {
    const shared = candidates.find((a) => a.variant === 'shared')
    if (shared) return shared.id
  }
  return candidates.find((a) => a.variant !== 'shared')?.id ?? candidates[0]?.id ?? 0
}

export function marketVariantLabel(variant?: MarketAsset['variant']): string {
  if (variant === 'full') return '独立版'
  if (variant === 'slim') return '精简版'
  if (variant === 'shared') return '轻量版'
  return ''
}

export type SmartInstallPlan = {
  mode: 'normal' | 'shared_ready' | 'chain_runtime'
  sharedAsset?: MarketAsset
  standaloneAsset?: MarketAsset
  sharedRuntimeRepo?: string
}

export function resolveSmartInstallPlan(
  rel: Pick<
    MarketRelease,
    | 'assets'
    | 'shared_package_id'
    | 'standalone_package_id'
    | 'shared_runtime_repo'
    | 'shared_runtime_matched'
    | 'plugin_budget_bytes'
  >,
  storage: StorageTarget = 'internal',
): SmartInstallPlan {
  const sharedId = (rel.shared_package_id ?? 0) > 0 ? rel.shared_package_id! : 0
  const sharedRepo = rel.shared_runtime_repo?.trim() || ''
  const standaloneId = (rel.standalone_package_id ?? 0) > 0 ? rel.standalone_package_id! : 0
  const sharedAsset = sharedId ? rel.assets.find((a) => a.id === sharedId) : undefined
  const standaloneAsset = standaloneId ? rel.assets.find((a) => a.id === standaloneId) : undefined
  if (!sharedAsset || !sharedRepo || !canInstallMarketPackage(sharedAsset, storage)) {
    return { mode: 'normal' }
  }
  if (rel.shared_runtime_matched === true) {
    return { mode: 'shared_ready', sharedAsset, standaloneAsset, sharedRuntimeRepo: sharedRepo }
  }
  const budgetFits = storage === 'usb' || rel.plugin_budget_bytes == null || rel.plugin_budget_bytes >= 3 * 1024 * 1024
  if (budgetFits) {
    return { mode: 'chain_runtime', sharedAsset, standaloneAsset, sharedRuntimeRepo: sharedRepo }
  }
  return { mode: 'normal', sharedAsset, standaloneAsset, sharedRuntimeRepo: sharedRepo }
}

export function formatPackageOptionLabel(
  asset: MarketAsset,
  recommendedId: number | undefined,
  sizeText: string,
  downloadsText = '',
  storage: StorageTarget = 'internal',
): string {
  const variant = marketVariantLabel(asset.variant)
  const parts = [variant, asset.name, sizeText, downloadsText].filter(Boolean)
  const archMismatch = storage === 'usb' ? asset.arch_match === false : asset.arch_match !== true
  const outOfSpace = storage === 'usb' ? asset.fits_usb !== true : asset.fits_storage === false
  if (archMismatch) {
    parts.push('架构不匹配')
  } else if (outOfSpace) {
    parts.push(storage === 'usb' ? 'USB 空间不足' : '空间不足')
  } else if (recommendedId && asset.id === recommendedId) {
    parts.push('推荐')
  }
  return parts.join(' · ')
}

function formatUSBFitHint(rel: Pick<MarketRelease, 'usb_budget_bytes' | 'usb_free_bytes'>): string {
  const freeBytes = rel.usb_budget_bytes ?? rel.usb_free_bytes
  return typeof freeBytes === 'number' && Number.isFinite(freeBytes)
    ? `当前 USB 扩展盘剩余空间不足（约 ${formatTransferBytes(freeBytes)}）`
    : '当前 USB 扩展盘剩余空间不足'
}

export function marketPackageHint(
  rel: Pick<
    MarketRelease,
    | 'recommended_package_id'
    | 'recommended_reason'
    | 'installed_runtimes'
    | 'shared_runtime_matched'
    | 'builtin_applets'
    | 'usb_bound'
    | 'usb_free_bytes'
    | 'usb_budget_bytes'
  > & { assets?: MarketAsset[] },
  selected?: MarketAsset,
  storage: StorageTarget = 'internal',
): { tone: 'blue' | 'amber'; text: string } | undefined {
  if (!selected) {
    const pkgs = rel.assets?.filter((a) => a.name.toLowerCase().endsWith('.rpkg'))
    if (!pkgs?.length) return undefined
    const hasArch = pkgs.some((a) => (storage === 'usb' ? a.arch_match !== false : a.arch_match === true))
    if (!hasArch) {
      return { tone: 'amber', text: '当前版本暂无适配本机架构的插件包，无法安装' }
    }
    if (!pkgs.some((a) => canInstallMarketPackage(a, storage))) {
      if (storage === 'usb') {
        return { tone: 'amber', text: formatUSBFitHint(rel) }
      }
      if (rel.usb_bound && pkgs.some((a) => canInstallMarketPackage(a, 'usb'))) {
        return { tone: 'amber', text: '内置闪存空间不足，可切换安装目标为 USB 扩展存储' }
      }
      return { tone: 'amber', text: rel.recommended_reason || '当前可用空间不足，请先清理闲置插件' }
    }
    return undefined
  }
  if (storage === 'usb') {
    if (selected.fits_usb !== true) {
      return { tone: 'amber', text: formatUSBFitHint(rel) }
    }
    if (selected.arch_match === false) {
      return { tone: 'amber', text: '该安装包与当前设备架构不匹配，可能无法正常运行' }
    }
  } else {
    if (selected.fits_storage === false) {
      if (rel.usb_bound && selected.fits_usb === true && selected.arch_match !== false) {
        return { tone: 'amber', text: '内置闪存空间不足，可切换安装目标为 USB 扩展存储' }
      }
      if (selected.id === rel.recommended_package_id && rel.recommended_reason) {
        return { tone: 'amber', text: rel.recommended_reason }
      }
      if (rel.recommended_package_id && rel.recommended_package_id !== selected.id) {
        return { tone: 'amber', text: '该版本超出当前可用空间，建议改选推荐版本或先清理闲置插件' }
      }
      return { tone: 'amber', text: '该版本超出当前可用空间，请先清理闲置插件' }
    }
    if (selected.arch_match === false) {
      return { tone: 'amber', text: '该安装包与当前设备架构不匹配，可能无法正常运行' }
    }
  }
  if (selected.variant === 'shared') {
    const hasRuntime = rel.shared_runtime_matched !== undefined
      ? rel.shared_runtime_matched
      : (rel.installed_runtimes?.length ?? 0) > 0
    const hasBuiltin = (rel.builtin_applets?.length ?? 0) > 0
    const hasSupport = hasRuntime || hasBuiltin
    const runtimeParts = [
      hasRuntime
        ? (rel.installed_runtimes?.length ? `已安装 ${rel.installed_runtimes.join('、')}` : '已安装官方公共组件')
        : '',
      hasBuiltin ? `内置支持 ${rel.builtin_applets!.join('、')}` : '',
    ].filter(Boolean)
    if (
      rel.recommended_reason &&
      (!rel.recommended_package_id || selected.id === rel.recommended_package_id) &&
      (hasSupport || rel.shared_runtime_matched !== false || rel.recommended_reason.includes('需配合'))
    ) {
      const text = hasBuiltin && !rel.recommended_reason.includes('内置')
        ? `${rel.recommended_reason} · 宿主已内置支持 ${rel.builtin_applets!.join('、')}`
        : rel.recommended_reason
      return {
        tone: hasSupport ? 'blue' : rel.recommended_reason.includes('需配合') ? 'amber' : 'blue',
        text,
      }
    }
    return hasSupport
      ? { tone: 'blue', text: `轻量版需配合官方公共组件：${runtimeParts.join('，')}` }
      : { tone: 'amber', text: '轻量版需配合官方公共组件 zteplus-box 使用' }
  }
  if (rel.recommended_reason && (!rel.recommended_package_id || selected.id === rel.recommended_package_id)) {
    return { tone: 'blue', text: rel.recommended_reason }
  }
  return undefined
}

export type MarketProgress = {
  active: boolean
  op_id?: string
  repo?: string
  package_id?: number
  source?: string
  file_name?: string
  phase?: 'metadata' | 'pubkey' | 'downloading' | 'resuming' | 'installing' | 'done' | 'canceled' | 'error' | ''
  downloaded_bytes: number
  total_bytes: number
  speed_bps?: number
  resumes?: number
  max_resumes?: number
  stalled_sec?: number
  started_at?: number
  error?: string
}

export type AmbiguousInstallOutcome =
  | { kind: 'done' }
  | { kind: 'installing'; error: string }
  | { kind: 'canceled' }
  | { kind: 'error'; error: string }

export function reconcileAmbiguousInstallError(
  opId: string,
  snap: MarketProgress | undefined,
  fallbackErr: unknown,
): AmbiguousInstallOutcome {
  const id = opId.trim()
  if (id && snap && snap.op_id?.trim() === id) {
    if (snap.phase === 'done') return { kind: 'done' }
    if (snap.active && snap.phase === 'installing') {
      return {
        kind: 'installing',
        error: '下载已完成，路由器仍在后台写入安装，请稍后刷新「已安装」列表确认，暂勿重复安装',
      }
    }
    if (snap.phase === 'canceled') return { kind: 'canceled' }
    if (snap.phase === 'error' && snap.error) {
      return { kind: 'error', error: snap.error }
    }
  }
  return {
    kind: 'error',
    error: fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr),
  }
}

export type MarketReleaseStat = {
  tag: string
  downloads: number
}

export function newMarketOpId(): string {
  try {
    const raw = globalThis.crypto?.randomUUID?.()
    if (raw && /^[a-zA-Z0-9._-]{1,64}$/.test(raw)) return raw
  } catch {
    /* crypto.randomUUID may be restricted on insecure HTTP LAN origins */
  }
  return `mkt-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`.slice(0, 64)
}

function isLockedMarketPhase(phase?: MarketProgress['phase']): boolean {
  return phase === 'installing' || phase === 'done'
}

export function mergeMarketProgress(
  prev: MarketProgress | undefined,
  snap: MarketProgress,
  ctx: { opId: string; repo: string; pkgId: number },
): MarketProgress | undefined {
  const snapOpId = snap.op_id?.trim() ?? ''
  const matched = snapOpId
    ? Boolean(ctx.opId && snapOpId === ctx.opId)
    : Boolean(
        snap.active &&
        snap.repo?.toLowerCase() === ctx.repo.toLowerCase() &&
        snap.package_id === ctx.pkgId,
      )
  if (!matched) return prev
  if (prev && isLockedMarketPhase(prev.phase)) {
    if (prev.phase === 'done') return snap.phase === 'done' ? snap : prev
    if (!isLockedMarketPhase(snap.phase)) return prev
  }
  return snap
}

export function mergeReleaseStats(
  prev: Record<string, MarketReleaseStat>,
  repoName: string,
  rel: Pick<MarketRelease, 'tag_name' | 'total_downloads'>,
): Record<string, MarketReleaseStat> {
  const key = repoName.toLowerCase()
  const tag = rel.tag_name?.trim() ?? ''
  const downloads = typeof rel.total_downloads === 'number' && Number.isFinite(rel.total_downloads) && rel.total_downloads >= 0
    ? rel.total_downloads
    : -1
  if (!tag && downloads < 0) return prev
  const existing = prev[key]
  const prevTag = existing?.tag ?? ''
  const tagChanged = Boolean(tag && prevTag && tag !== prevTag)
  const nextTag = tag || prevTag
  const nextDownloads = downloads >= 0 ? downloads : (tagChanged ? -1 : (existing?.downloads ?? -1))
  if (existing && existing.tag === nextTag && existing.downloads === nextDownloads) return prev
  return {
    ...prev,
    [key]: { tag: nextTag, downloads: nextDownloads },
  }
}

export type TransferView = {
  label: string
  detail: string
  ratio: number
  indeterminate: boolean
}

export function formatTransferBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '0 B'
  const power = value > 0 ? Math.min(4, Math.floor(Math.log(value) / Math.log(1024))) : 0
  return `${Number((value / 1024 ** power).toFixed(power >= 2 ? 2 : 1))} ${['B', 'KiB', 'MiB', 'GiB', 'TiB'][power]}`
}

export function describeMarketProgress(
  progress: MarketProgress | undefined,
  fallbackName = '',
  elapsedSec = 0,
): TransferView {
  const name = progress?.file_name || fallbackName
  const source = progress?.source?.trim() || ''
  const secSuffix = elapsedSec >= 2 ? `已耗时 ${elapsedSec}s` : ''
  const phase = progress?.phase || 'metadata'
  if (phase === 'pubkey') {
    return {
      label: '正在获取并核验发布者公钥…',
      detail: [name, secSuffix].filter(Boolean).join(' · '),
      ratio: 0,
      indeterminate: true,
    }
  }
  if (phase === 'canceled') {
    return {
      label: '正在取消下载并清理临时文件…',
      detail: [name, secSuffix].filter(Boolean).join(' · '),
      ratio: 0,
      indeterminate: true,
    }
  }
  if (phase === 'resuming') {
    const total = progress?.total_bytes ?? 0
    const downloaded = Math.max(0, Math.min(progress?.downloaded_bytes ?? 0, total || Number.MAX_SAFE_INTEGER))
    const hasTotal = total > 0
    const ratio = hasTotal ? Math.max(0, Math.min(1, downloaded / total)) : 0
    const pct = hasTotal ? `${Math.round(ratio * 100)}%` : ''
    const sizeText = hasTotal
      ? `${formatTransferBytes(downloaded)} / ${formatTransferBytes(total)}`
      : downloaded > 0
        ? formatTransferBytes(downloaded)
        : ''
    const resumes = Math.max(1, progress?.resumes ?? 1)
    const maxResumes = progress?.max_resumes ?? 0
    const attempt = maxResumes > 0 ? `第 ${resumes}/${maxResumes} 次` : `第 ${resumes} 次`
    const attemptDetail = source ? `${attempt} · ${source}` : attempt
    return {
      label: `正在自动断点续传（${attemptDetail}）…`,
      detail: [sizeText, pct, secSuffix].filter(Boolean).join(' · ') || name,
      ratio,
      indeterminate: !hasTotal || downloaded === 0,
    }
  }
  if (phase === 'downloading') {
    const total = progress?.total_bytes ?? 0
    const downloaded = Math.max(0, Math.min(progress?.downloaded_bytes ?? 0, total || Number.MAX_SAFE_INTEGER))
    const hasTotal = total > 0
    const ratio = hasTotal ? Math.max(0, Math.min(1, downloaded / total)) : 0
    const pct = hasTotal ? `${Math.round(ratio * 100)}%` : ''
    const stalledSec = progress?.stalled_sec ?? 0
    const speedOrStall = stalledSec >= 3
      ? `等待数据 ${stalledSec}s`
      : (progress?.speed_bps ?? 0) > 0
        ? `${formatTransferBytes(progress!.speed_bps!)}/s`
        : ''
    const resumeText = (progress?.resumes ?? 0) > 0 ? `已续传 ${progress!.resumes} 次` : ''
    const sizeText = hasTotal
      ? `${formatTransferBytes(downloaded)} / ${formatTransferBytes(total)}`
      : downloaded > 0
        ? formatTransferBytes(downloaded)
        : ''
    return {
      label: name
        ? (source ? `正在下载 ${name}（${source}）` : `正在下载 ${name}`)
        : (source ? `正在下载插件包（${source}）…` : '正在下载插件包…'),
      detail: [sizeText, pct, speedOrStall, resumeText, secSuffix].filter(Boolean).join(' · ') || '正在连接 GitHub 下载节点…',
      ratio,
      indeterminate: !hasTotal || downloaded === 0,
    }
  }
  if (phase === 'installing' || phase === 'done') {
    return {
      label: '下载完成，正在验签并安装到路由器…',
      detail: [name, secSuffix].filter(Boolean).join(' · '),
      ratio: 1,
      indeterminate: true,
    }
  }
  return {
    label: '正在核对 GitHub 最新发布信息…',
    detail: [name, secSuffix].filter(Boolean).join(' · '),
    ratio: 0,
    indeterminate: true,
  }
}

export function describeUploadProgress(
  stage: 'inspect' | 'install' | 'start',
  fileName: string,
  loaded: number,
  total: number,
  speedBps = 0,
  elapsedSec = 0,
): TransferView {
  const secSuffix = elapsedSec >= 2 ? `已耗时 ${elapsedSec}s` : ''
  if (stage === 'start') {
    return {
      label: '安装完成，正在启动插件…',
      detail: [fileName, secSuffix].filter(Boolean).join(' · '),
      ratio: 1,
      indeterminate: true,
    }
  }
  const hasTotal = total > 0
  const clamped = hasTotal ? Math.max(0, Math.min(loaded, total)) : Math.max(0, loaded)
  const ratio = hasTotal ? clamped / total : 0
  const uploadDone = hasTotal && clamped >= total
  if (uploadDone) {
    return {
      label: stage === 'inspect' ? '上传完成，正在解析清单与签名…' : '上传完成，正在验签并写入 /Plugin…',
      detail: [fileName, formatTransferBytes(total), secSuffix].filter(Boolean).join(' · '),
      ratio: 1,
      indeterminate: true,
    }
  }
  const pct = hasTotal ? `${Math.round(ratio * 100)}%` : ''
  const speed = speedBps > 0 ? `${formatTransferBytes(speedBps)}/s` : ''
  const sizeText = hasTotal
    ? `${formatTransferBytes(clamped)} / ${formatTransferBytes(total)}`
    : clamped > 0
      ? formatTransferBytes(clamped)
      : ''
  return {
    label: stage === 'inspect' ? `正在上传 ${fileName} 以读取信息` : `正在上传 ${fileName}`,
    detail: [sizeText, pct, speed, secSuffix].filter(Boolean).join(' · ') || '正在发送安装包…',
    ratio,
    indeterminate: !hasTotal || clamped === 0,
  }
}
