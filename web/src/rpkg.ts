import type { PluginHookBadge } from './model'

export type ConfigFileSpec = {
  name: string
  description?: string
  default?: string
}

export type NetworkSpec = {
  dns_port?: number
  redirect_tcp_port?: number
  redirect_udp_port?: number
  lan_ports?: string[]
  net_up?: string
  net_down?: string
}

export type WebUISpec = {
  port?: number
  path?: string
  static_dir?: string
  mount?: 'panel' | 'menu' | 'standalone'
  title?: string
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
  description?: string
  icon?: string
  author?: string
  homepage?: string
  publisher?: string
  arch: string
  kind: 'service' | 'task' | 'page'
  entry?: string
  stop?: string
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
  state: 'stopped' | 'starting' | 'running' | 'backoff' | 'failed'
  running: boolean
  autostart: boolean
  pid?: number
  rss_bytes?: number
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
  return !!(n && ((n.dns_port ?? 0) > 0 || (n.redirect_tcp_port ?? 0) > 0 || (n.redirect_udp_port ?? 0) > 0))
}

export function menuPlacements(list: Placement[]): Placement[] {
  return (list ?? []).filter((p) => p.mount === 'menu' && (p.running || p.kind === 'page'))
}

export function validateUploadFile(pkg?: File): void {
  if (!pkg || !/\.rpkg$/i.test(pkg.name) || pkg.size <= 0 || pkg.size > 32 * 1024 * 1024) {
    throw new Error('请选择有效的 .rpkg 安装包（不超过 32 MiB）')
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

export type MarketAsset = {
  id: number
  name: string
  size: number
  download_count?: number
  variant?: 'full' | 'slim' | ''
  arch_match?: boolean
  fits_storage?: boolean
}

export type MarketRelease = {
  tag_name: string
  name?: string
  published_at?: string
  body?: string
  total_downloads?: number
  recommended_package_id?: number
  recommended_reason?: string
  host_arch?: string
  plugin_free_bytes?: number
  plugin_budget_bytes?: number
  assets: MarketAsset[]
}

export function canInstallMarketPackage(asset?: MarketAsset): boolean {
  return asset?.arch_match === true && asset.fits_storage !== false && asset.name.toLowerCase().endsWith('.rpkg')
}

export function pickRecommendedPackage(rel: Pick<MarketRelease, 'assets' | 'recommended_package_id'>): number {
  const candidates = rel.assets.filter(canInstallMarketPackage)
  return candidates.find((a) => a.id === rel.recommended_package_id)?.id ?? candidates[0]?.id ?? 0
}

export function marketVariantLabel(variant?: MarketAsset['variant']): string {
  if (variant === 'full') return '完整版'
  if (variant === 'slim') return '精简版'
  return ''
}

export function formatPackageOptionLabel(
  asset: MarketAsset,
  recommendedId: number | undefined,
  sizeText: string,
  downloadsText = '',
): string {
  const variant = marketVariantLabel(asset.variant)
  const parts = [variant, asset.name, sizeText, downloadsText].filter(Boolean)
  if (asset.arch_match !== true) {
    parts.push('架构不匹配')
  } else if (asset.fits_storage === false) {
    parts.push('空间不足')
  } else if (recommendedId && asset.id === recommendedId) {
    parts.push('推荐')
  }
  return parts.join(' · ')
}

export function marketPackageHint(
  rel: Pick<MarketRelease, 'recommended_package_id' | 'recommended_reason'> & { assets?: MarketAsset[] },
  selected?: MarketAsset,
): { tone: 'blue' | 'amber'; text: string } | undefined {
  if (!selected) {
    const pkgs = rel.assets?.filter((a) => a.name.toLowerCase().endsWith('.rpkg'))
    if (!pkgs?.length) return undefined
    if (!pkgs.some((a) => a.arch_match === true)) {
      return { tone: 'amber', text: '当前版本暂无适配本机架构的插件包，无法安装' }
    }
    if (!pkgs.some(canInstallMarketPackage)) {
      return { tone: 'amber', text: rel.recommended_reason || '当前可用空间不足，请先清理闲置插件' }
    }
    return undefined
  }
  if (selected.fits_storage === false) {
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
  if (rel.recommended_reason && (!rel.recommended_package_id || selected.id === rel.recommended_package_id)) {
    return { tone: 'blue', text: rel.recommended_reason }
  }
  return undefined
}

export type MarketProgress = {
  active: boolean
  repo?: string
  package_id?: number
  file_name?: string
  phase?: 'metadata' | 'pubkey' | 'downloading' | 'installing' | 'done' | 'error' | ''
  downloaded_bytes: number
  total_bytes: number
  speed_bps?: number
  started_at?: number
  error?: string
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
  if (phase === 'downloading') {
    const total = progress?.total_bytes ?? 0
    const downloaded = Math.max(0, Math.min(progress?.downloaded_bytes ?? 0, total || Number.MAX_SAFE_INTEGER))
    const hasTotal = total > 0
    const ratio = hasTotal ? Math.max(0, Math.min(1, downloaded / total)) : 0
    const pct = hasTotal ? `${Math.round(ratio * 100)}%` : ''
    const speed = (progress?.speed_bps ?? 0) > 0 ? `${formatTransferBytes(progress!.speed_bps!)}/s` : ''
    const sizeText = hasTotal
      ? `${formatTransferBytes(downloaded)} / ${formatTransferBytes(total)}`
      : downloaded > 0
        ? formatTransferBytes(downloaded)
        : ''
    return {
      label: name ? `正在下载 ${name}` : '正在下载插件包…',
      detail: [sizeText, pct, speed, secSuffix].filter(Boolean).join(' · ') || '正在连接 GitHub 下载节点…',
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
