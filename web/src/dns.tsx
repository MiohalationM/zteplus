import { useRef, useState } from 'preact/hooks'
import { Activity, Check, ListFilter, Pencil, Plus, RefreshCw, Search, ShieldCheck, Trash2, X, Zap } from 'lucide-preact'
import { api, useRemote } from './api'
import { autoDecision, upstreamIssue, upstreamStatus } from './dns-health'
import { t } from './i18n'
import {
  DNS_AUTOPROBE_PRESET_HOURS,
  isDNSCaptureActive,
  resolveDNSActiveScope,
  type DNSActiveScope,
  type DNSAutoApplyStatus,
  type Device,
} from './model'
import { Badge, Button, Card, Confirm, Failure, Metric, Modal, Read, Select, Selection, Toggle, count, percent, time, useAction, useConsole } from './ui'

type Strategy = 'fastest' | 'race' | 'failover'
type DualWANMode = 'auto' | 'custom' | 'stock'
type Role = 'domestic'
type Protocol = 'doh' | 'dot' | 'udp'
type PresetGroup = 'domestic_encrypted' | 'domestic_udp'
type PickerFilter = 'all' | PresetGroup

interface Upstream {
  id: string
  name: string
  address: string
  role: Role
  enabled: boolean
}
interface Host {
  domain: string
  ip: string
  enabled: boolean
  note?: string
}
interface Health {
  id: string
  name: string
  address: string
  role: Role
  queries: number
  errors: number
  consecutive_fails: number
  ewma_ms: number
  last_rtt_ms: number
  last_error?: string
  last_ok?: string
  cooldown_until?: string
  tripped: boolean
  success_rate: number
  stock?: boolean
}
interface Preset {
  id: string
  name: string
  address: string
  role: Role
  note?: string
  protocol?: Protocol
  group?: PresetGroup
  provider?: string
  tags?: string[]
}
interface CacheView {
  entries: number
  capacity: number
  hits: number
  misses: number
  hit_rate: number
}
export function resolveStockDNSAddr(effectiveStock?: string, host?: string): string {
  const trimmed = (effectiveStock || '').trim()
  if (trimmed) return trimmed
  const h = (host || '').trim()
  if (h) return h.includes(':') && !h.startsWith('[') ? `[${h}]:53` : `${h}:53`
  return '本机:53'
}

export function resolveExampleHostIP(host?: string): string {
  const h = (host || '').trim()
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (m && m.slice(1).every((part) => Number(part) <= 255)) {
    const last = Number(m[4]) === 10 ? 20 : 10
    return `${m[1]}.${m[2]}.${m[3]}.${last}`
  }
  return '192.168.5.10'
}

interface DNSConfig {
  strategy: Strategy
  upstreams: Upstream[]
  hosts: Host[]
  stock_fallback: boolean
  cache_enabled: boolean
  cache_size: number
  min_ttl: number
  max_ttl: number
  anti_pollution: boolean
  anti_dot: boolean
  quic_reject: boolean
  auto_probe_hours: number
  auto_apply: boolean
  dual_wan_mode?: DualWANMode
  wan2_upstreams?: Upstream[]
}
interface DualWANDNSView {
  active: boolean
  mode: DualWANMode
  wan1_iface?: string
  wan2_iface?: string
  wan2_mark?: number
  wan2_bound_count: number
  wan2_bound_ips?: string[]
  wan2_stock_dns?: string[]
  wan2_active: boolean
  upstreams_health?: Health[]
  cache?: CacheView
}
interface DNSView {
  config: DNSConfig
  presets: Preset[]
  upstreams_health: Health[]
  cache: CacheView
  cache_ceiling?: number
  effective_stock: string
  running: boolean
  smart_running?: boolean
  applied_strategy: string
  resolver_active: boolean
  active_scope?: DNSActiveScope
  dns_capture_active?: boolean
  last_auto_probe_at?: string
  next_auto_probe_at?: string
  last_auto_apply_at?: string
  last_auto_apply_status?: DNSAutoApplyStatus
  last_auto_apply_summary?: string
  auto_probe_running?: boolean
  dual_wan_dns?: DualWANDNSView
}
interface ProbeEntry {
  id?: string
  name?: string
  address: string
  role?: Role
  protocol?: Protocol
  group?: PresetGroup
  ok: boolean
  rtt_ms: number
  cold_ms?: number
  rcode: number
  answers?: string[]
  error?: string
  skipped?: boolean
  stock?: boolean
}
interface ProbeResult {
  results: ProbeEntry[]
  recommended_domestic: string[]
  recommended_domestic_udp?: string[]
}

const maxUpstreams = 12
const maxProbeTargets = 64
const stickyUnsavedStyle = {
  position: 'sticky' as const,
  bottom: '12px',
  zIndex: 10,
  background: 'color-mix(in srgb, var(--amber-soft) 94%, var(--panel))',
  boxShadow: '0 8px 24px color-mix(in srgb, var(--text) 12%, transparent)',
}

const strategies: { id: Strategy; label: string; hint: string }[] = [
  { id: 'fastest', label: '最快优先', hint: '按实测延迟排序，主路超时自动补发备用' },
  { id: 'race', label: '双路竞速', hint: '前两个国内上游同时查询，取最快结果' },
  { id: 'failover', label: '主备顺序', hint: '严格按顺序使用，故障上游自动跳过' },
]

const dualWanModes: { id: DualWANMode; label: string; hint: string }[] = [
  { id: 'auto', label: '同上游 · 分口出站', hint: '共用上方 DNS 列表，WAN2 绑定设备自动经 WAN2 出口查询并独立缓存，避免跨运营商 CDN 偏移。' },
  { id: 'custom', label: 'WAN2 独立上游', hint: '为 WAN2 单独指定上游服务器，按 WAN2 出口独立测速与缓存。' },
  { id: 'stock', label: 'WAN2 原厂直连', hint: '绑定 WAN2 的设备保持原厂分口 DNS，不经过本机 DNS 优选与域名过滤。' },
]

export function normalizeDualWANMode(mode?: string): DualWANMode {
  if (mode === 'custom' || mode === 'stock') return mode
  return 'auto'
}

const groupMeta: Record<PresetGroup, { title: string; short: string }> = {
  domestic_encrypted: { title: '国内加密 DNS（DoH / DoT · 更安全）', short: '国内加密' },
  domestic_udp: { title: '国内高速 UDP（114 / 火山 / 百度 / 三网）', short: '国内 UDP' },
}
const groupOrder: PresetGroup[] = ['domestic_encrypted', 'domestic_udp']
const pickerTabs: { id: PickerFilter; label: string }[] = [
  { id: 'all', label: '全部' },
  { id: 'domestic_encrypted', label: groupMeta.domestic_encrypted.short },
  { id: 'domestic_udp', label: groupMeta.domestic_udp.short },
]

function pick(presets: Preset[], ids: string[]): Upstream[] {
  return presets
    .filter((p) => ids.includes(p.id))
    .map((p) => ({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true }))
}

function defaultDomesticPresets(presets: Preset[]): Upstream[] {
  const chosen = pick(presets, ['alidns-doh', 'dnspod-doh'])
  if (chosen.length) return chosen
  return presets
    .slice(0, 2)
    .map((p) => ({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true }))
}

const latency = (ms?: number) => (ms && ms > 0 ? `${Math.round(ms)} ms` : '—')
const okRate = (value: number) => percent(Math.max(0, Math.min(1, value)))
const isStockEntry = (r: ProbeEntry) => !!(r.stock || r.id === 'stock')

function inferProtocol(address: string, proto?: string): Protocol {
  if (proto === 'doh' || proto === 'dot' || proto === 'udp') return proto
  if (address.startsWith('https://')) return 'doh'
  if (address.startsWith('tls://')) return 'dot'
  return 'udp'
}

function protoLabel(p: Protocol): string {
  return p === 'doh' ? 'DoH' : p === 'dot' ? 'DoT' : 'UDP'
}

function inferGroup(_role?: string, address = '', group?: string, stock?: boolean): PresetGroup {
  if (group === 'domestic_encrypted' || group === 'domestic_udp') return group
  if (stock || inferProtocol(address) === 'udp') return 'domestic_udp'
  return 'domestic_encrypted'
}

function filterTags(tags: string[] | undefined, max: number, skipRec = false): string[] {
  if (!tags?.length) return []
  return tags.filter((tag) => !(skipRec && tag === '推荐')).slice(0, max)
}

function entryToUpstream(hit: ProbeEntry, fallbackRole: Role = 'domestic', preset?: Preset): Upstream {
  const uid =
    hit.id ||
    preset?.id ||
    `custom-${hit.address.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase()}`.slice(0, 32)
  return {
    id: uid,
    name: hit.name || preset?.name || uid,
    address: hit.address,
    role: hit.role || preset?.role || fallbackRole,
    enabled: true,
  }
}

function RuntimeIssue({ health }: { health?: Health }) {
  const issue = upstreamIssue(health)
  if (!issue) return null
  return <div class="stack tight">
    <small class="amber">{issue.message}</small>
    {issue.until && <small>冷却至 {time(issue.until)}</small>}
    {issue.lastOK && <small>上次成功 {time(issue.lastOK)}</small>}
  </div>
}

function AutoProbeHistory({ view, dirty }: { view: DNSView; dirty: boolean }) {
  const decision = autoDecision(view)
  if (!view.config.auto_probe_hours && !view.last_auto_apply_status && !view.last_auto_probe_at) return null
  return <div class="dns-autoprobe-meta">
    <div class="row wrap">
      <small>上次结果</small>
      <Badge tone={decision.tone}>{decision.label}</Badge>
      <small>{decision.mode}</small>
    </div>
    {!!decision.summary && <small>{decision.summary}</small>}
    {view.last_auto_probe_at && <small>{t.dnsAutoProbeLastCheck} {time(view.last_auto_probe_at)}</small>}
    {view.last_auto_apply_at && <small>{t.dnsAutoProbeLastApply} {time(view.last_auto_apply_at)}</small>}
    {view.config.auto_probe_hours > 0 && <small>{t.dnsAutoProbeNextCheck} {
      view.auto_probe_running ? '检测中，结束后重新安排' : decision.next ? time(decision.next) : '等待宿主安排'
    }</small>}
    {dirty && <small class="amber">以上结果与计划对应已保存的设置。当前修改尚未生效。</small>}
    {view.last_auto_apply_status === 'failed' && <small>
      请核对上游健康记录和外网连接。可在<a href="/system">系统与维护</a>运行体检，恢复前先预览已有快照。
    </small>}
  </div>
}

function sameUpstreams(a?: Upstream[], b?: Upstream[]): boolean {
  return (
    !!a &&
    !!b &&
    a.length === b.length &&
    a.every((u, i) => u.id === b[i].id && u.address === b[i].address && u.role === b[i].role && u.enabled === b[i].enabled)
  )
}

function sameConfig(a: DNSConfig, b: DNSConfig): boolean {
  return (
    a.strategy === b.strategy &&
    a.stock_fallback === b.stock_fallback &&
    a.cache_enabled === b.cache_enabled &&
    a.cache_size === b.cache_size &&
    a.min_ttl === b.min_ttl &&
    a.max_ttl === b.max_ttl &&
    a.anti_pollution === b.anti_pollution &&
    a.anti_dot === b.anti_dot &&
    a.quic_reject === b.quic_reject &&
    (a.auto_probe_hours || 0) === (b.auto_probe_hours || 0) &&
    !!a.auto_apply === !!b.auto_apply &&
    normalizeDualWANMode(a.dual_wan_mode) === normalizeDualWANMode(b.dual_wan_mode) &&
    sameUpstreams(a.upstreams, b.upstreams) &&
    sameUpstreams(a.wan2_upstreams || [], b.wan2_upstreams || [])
  )
}

function resolveProbeIDs(result: ProbeResult, ids: string[], role: Role): Upstream[] {
  const byKey = new Map<string, ProbeEntry>()
  for (const r of result.results) {
    if (r.id) byKey.set(r.id, r)
    byKey.set(r.address, r)
  }
  const out: Upstream[] = []
  const seen = new Set<string>()
  for (const id of ids) {
    const hit = byKey.get(id)
    if (!hit || !hit.ok || hit.skipped || isStockEntry(hit) || seen.has(hit.address)) continue
    seen.add(hit.address)
    out.push(entryToUpstream(hit, role))
  }
  return out
}

function buildRecommendedConfig(
  baseCfg: DNSConfig,
  result: ProbeResult,
  domesticIDs: string[],
): DNSConfig | null {
  const chosen: Upstream[] = []
  const seen = new Set<string>()
  for (const u of resolveProbeIDs(result, domesticIDs, 'domestic')) {
    if (seen.has(u.address) || chosen.length >= maxUpstreams) continue
    seen.add(u.address)
    chosen.push(u)
  }
  if (!chosen.length) return null
  return {
    ...baseCfg,
    upstreams: chosen,
    anti_pollution: false,
  }
}

function AddUpstream({ close, save }: { close: () => void; save: (u: Upstream) => void }) {
  return (
    <form
      class="inset stack"
      onSubmit={(e) => {
        e.preventDefault()
        const data = new FormData(e.currentTarget)
        const address = String(data.get('address') || '').trim()
        if (!address) return
        const slug = address.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'dns'
        const id = `custom-${slug}`.slice(0, 32).replace(/-+$/, '')
        save({
          id,
          name: String(data.get('name') || address).trim().slice(0, 48),
          address,
          role: 'domestic',
          enabled: true,
        })
        close()
      }}
    >
      <div class="row">
        <b>{t.dnsAddUpstream}</b>
        <Button kind="ghost" class="square push" icon={<X />} aria-label={t.cancel} onClick={close} />
      </div>
      <label>
        {t.name}
        <input name="name" maxLength={48} placeholder={t.optional} />
      </label>
      <label>
        {t.dnsAddress}
        <input name="address" required spellcheck={false} placeholder="https://223.5.5.5/dns-query 或 114.114.114.114:53" />
        <small>{t.dnsAddressHint}</small>
      </label>
      <div class="actions">
        <Button type="submit" kind="primary" icon={<Plus />}>
          {t.add}
        </Button>
      </div>
    </form>
  )
}

function PresetPickerModal({
  presets,
  selected,
  totalCount,
  measured,
  probeResult,
  probeBusy,
  probeError,
  actionError,
  actionBusy,
  dirty,
  hasFastest,
  hasFastestUdp,
  onProbe,
  onPickFastest,
  onPickFastestUdp,
  onSaveAndClose,
  onToggle,
  close,
}: {
  presets: Preset[]
  selected: Set<string>
  totalCount: number
  measured: Record<string, ProbeEntry>
  probeResult?: ProbeResult
  probeBusy: boolean
  probeError: string
  actionError: string
  actionBusy: boolean
  dirty: boolean
  hasFastest: boolean
  hasFastestUdp: boolean
  onProbe: () => void
  onPickFastest: () => void
  onPickFastestUdp: () => void
  onSaveAndClose: () => void
  onToggle: (p: Preset) => void
  close: () => void
}) {
  const [groupFilter, setGroupFilter] = useState<PickerFilter>('all')
  const [query, setQuery] = useState('')
  const atLimit = totalCount >= maxUpstreams
  const q = query.trim().toLowerCase()
  const hasProbed = Object.keys(measured).length > 0

  const recDomSet = new Set((probeResult?.recommended_domestic || []).filter((id) => id !== 'stock'))
  const recUdpSet = new Set((probeResult?.recommended_domestic_udp || []).filter((id) => id !== 'stock'))

  const availablePresets = presets
  const tabs = pickerTabs
  const activeFilter: PickerFilter = groupFilter
  const allowedGroups: PresetGroup[] = groupOrder

  const matchesQuery = (p: Preset) => {
    if (!q) return true
    const hay = [p.name, p.id, p.address, p.provider, p.note, p.protocol, ...(p.tags || [])]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(q)
  }

  const grouped: Record<PresetGroup, Preset[]> = {
    domestic_encrypted: [],
    domestic_udp: [],
  }
  for (const p of availablePresets) {
    if (!matchesQuery(p)) continue
    grouped[inferGroup(p.role, p.address, p.group)].push(p)
  }
  if (hasProbed) {
    const rankOf = (p: Preset) => {
      const m = measured[p.id] || measured[p.address]
      if (!m) return 1
      if (m.ok) return 0
      if (m.skipped) return 2
      return 3
    }
    for (const g of allowedGroups) {
      grouped[g].sort((a, b) => {
        const diff = rankOf(a) - rankOf(b)
        if (diff !== 0) return diff
        const ma = measured[a.id] || measured[a.address]
        const mb = measured[b.id] || measured[b.address]
        if (ma?.ok && mb?.ok) return ma.rtt_ms - mb.rtt_ms
        return 0
      })
    }
  }
  const visibleGroups = (activeFilter === 'all' ? allowedGroups : [activeFilter]).filter((g) => grouped[g].length > 0)

  const renderGrid = (items: Preset[], group: PresetGroup) => (
    <div class="dns-preset-grid">
      {items.map((p) => {
        const active = selected.has(p.id) || selected.has(p.address)
        const m = measured[p.id] || measured[p.address]
        const proto = inferProtocol(p.address, p.protocol)
        const rec = hasProbed && (recDomSet.has(p.id) || recDomSet.has(p.address))
        const recUdp =
          hasProbed &&
          group === 'domestic_udp' &&
          !rec &&
          (recUdpSet.has(p.id) || recUdpSet.has(p.address))
        const tags = filterTags(p.tags, 3, hasProbed)
        return (
          <button
            key={p.id}
            type="button"
            class="choice"
            aria-pressed={active}
            disabled={!active && atLimit}
            onClick={() => onToggle(p)}
          >
            <div>
              <span class="dns-preset-title">
                <b>{p.name}</b>
                <span class="dns-tag">{protoLabel(proto)}</span>
                {tags.map((tag) => (
                  <span class="dns-tag" key={tag}>
                    {tag}
                  </span>
                ))}
                {rec && <Badge tone="blue">推荐</Badge>}
                {recUdp && <Badge tone="teal">最快 UDP</Badge>}
                {m &&
                  (m.skipped ? (
                    <Badge tone="muted">已跳过</Badge>
                  ) : m.ok ? (
                    <Badge tone={m.rtt_ms <= 60 ? 'green' : m.rtt_ms <= 150 ? 'teal' : 'amber'}>
                      {`${m.rtt_ms} ms`}
                    </Badge>
                  ) : (
                    <Badge tone="red">{m.error || t.dnsProbeFailed}</Badge>
                  ))}
              </span>
              <small class="truncate">
                {p.provider && !p.name.includes(p.provider) ? `${p.provider} · ` : ''}
                {p.address}
              </small>
              {p.note && <small>{p.note}</small>}
            </div>
            {active && <Check class="blue" />}
          </button>
        )
      })}
    </div>
  )

  return (
    <Modal title={`选择 DNS 服务器（${availablePresets.length}）`} close={close} busy={actionBusy} wide>
      <div class="modal-sticky dns-picker-head">
        <div class="dns-picker-toolbar">
          <div class="tabs dns-picker-tabs" role="radiogroup" aria-label="按分组筛选 DNS 服务器">
            <Selection value={activeFilter} />
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="radio"
                aria-checked={activeFilter === tab.id}
                aria-pressed={activeFilter === tab.id}
                onClick={() => setGroupFilter(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <div class="actions">
            <Button kind="primary" icon={<Zap />} busy={probeBusy} disabled={actionBusy} onClick={onProbe}>
              {probeBusy ? '测速中…' : '一键测速'}
            </Button>
            {hasFastest && (
              <Button kind="ghost" icon={<Check />} disabled={probeBusy || actionBusy} onClick={onPickFastest}>
                选用最快组合
              </Button>
            )}
            {hasFastestUdp && (
              <Button kind="ghost" disabled={probeBusy || actionBusy} onClick={onPickFastestUdp}>
                改选最快 UDP
              </Button>
            )}
          </div>
        </div>
        <div class="search">
          <Search />
          <input
            type="search"
            aria-label="搜索 DNS 服务器"
            placeholder="搜索名称、地址、运营商或标签（如 114、火山、DoT、电信）"
            value={query}
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
        </div>
        <Failure error={probeError} />
        <Failure error={actionError} />
      </div>

      {visibleGroups.length === 0 ? (
        <div class="empty">没有匹配的 DNS 服务器，可调整筛选条件或使用「添加自定义 DNS」。</div>
      ) : (
        <div class="stack">
          {visibleGroups.map((group) => {
            const items = grouped[group]
            const selectedInGroup = items.filter((p) => selected.has(p.id) || selected.has(p.address)).length
            const okInGroup = hasProbed
              ? items.filter((p) => (measured[p.id] || measured[p.address])?.ok).length
              : 0
            return (
              <div class="dns-probe-group" key={group}>
                <div class="dns-group-head">
                  <b>{groupMeta[group].title}</b>
                  <Badge tone={group === 'domestic_encrypted' ? 'teal' : 'blue'}>
                    已选 {selectedInGroup} / {items.length}
                  </Badge>
                  {hasProbed && (
                    <small class="muted">
                      {okInGroup} / {items.length} 可用 · 按延迟排序
                    </small>
                  )}
                </div>
                {renderGrid(items, group)}
              </div>
            )
          })}
        </div>
      )}

      <div class="actions between dns-picker-foot">
        <small class={atLimit ? 'amber' : 'muted'}>
          已选 {totalCount} / {maxUpstreams} 个服务器
          {atLimit ? '（已达上限，取消勾选后再更换）' : '，点击即可勾选或取消。'}
        </small>
        <div class="actions">
          {dirty && (
            <Button kind="primary" icon={<Activity />} busy={actionBusy} onClick={onSaveAndClose}>
              {t.dnsApply}
            </Button>
          )}
          <Button kind={dirty ? '' : 'primary'} disabled={actionBusy} onClick={close}>
            {dirty ? '暂存返回' : '关闭'}
          </Button>
        </div>
      </div>
    </Modal>
  )
}

// The DNS tab: master toggle, unified server library + speedtest modal,
// upstream table and collapsed low-level tunables.
export function DNSOptimizer() {
  const { status, reload, notify } = useConsole()
  const [draft, setDraft] = useState<DNSConfig>()
  const source = useRemote<DNSView>('/dns', draft ? 0 : 30000)
  const action = useAction()
  const probe = useAction()
  const wan2Probe = useAction()
  const [wanTab, setWanTab] = useState<'wan1' | 'wan2'>('wan1')
  const [adding, setAdding] = useState(false)
  const [picking, setPicking] = useState(false)
  const [addingWan2, setAddingWan2] = useState(false)
  const [pickingWan2, setPickingWan2] = useState(false)
  const [advOpen, setAdvOpen] = useState(false)
  const [capNote, setCapNote] = useState('')
  const [numDraft, setNumDraft] = useState<{ min_ttl?: string; max_ttl?: string; cache_size?: string }>({})
  const [probeResult, setProbeResult] = useState<ProbeResult>()
  const [measured, setMeasured] = useState<Record<string, ProbeEntry>>({})
  const [wan2ProbeResult, setWan2ProbeResult] = useState<ProbeResult>()
  const [wan2Measured, setWan2Measured] = useState<Record<string, ProbeEntry>>({})
  const rememberedDomesticRef = useRef<Upstream[]>([])
  const data = source.data
  const config = draft || data?.config
  const dirty = !!draft
  const editVersion = useRef(0)

  const numVal = (key: 'min_ttl' | 'max_ttl' | 'cache_size', cfgVal: number) =>
    numDraft[key] !== undefined ? numDraft[key]! : String(cfgVal)
  const onNumInput = (key: 'min_ttl' | 'max_ttl' | 'cache_size', raw: string) => {
    editVersion.current++
    setNumDraft((prev) => ({ ...prev, [key]: raw }))
    const trimmed = raw.trim()
    if (trimmed !== '') {
      const v = Number(trimmed)
      if (Number.isFinite(v)) edit({ [key]: v })
    }
  }
  const onNumBlur = (key: 'min_ttl' | 'max_ttl' | 'cache_size') => {
    setNumDraft((prev) => {
      if (!(key in prev)) return prev
      const next = { ...prev }
      delete next[key]
      return next
    })
  }

  function applyDraft(next: DNSConfig) {
    editVersion.current++
    if (data && sameConfig(next, data.config)) {
      setDraft(undefined)
    } else {
      setDraft(next)
    }
  }
  function edit(patch: Partial<DNSConfig>) {
    if (!config) return
    applyDraft({ ...config, ...patch })
  }
  function update(list: Upstream[]) {
    setCapNote('')
    if (!list.length) {
      edit({ upstreams: [], anti_pollution: false, stock_fallback: true })
    } else {
      edit({ upstreams: list })
    }
  }
  function toggle(id: string) {
    if (!config) return
    update(config.upstreams.map((u) => (u.id === id ? { ...u, enabled: !u.enabled } : u)))
  }
  function remove(id: string) {
    if (!config) return
    update(config.upstreams.filter((u) => u.id !== id))
  }
  function add(u: Upstream) {
    if (!config) return
    const rest = config.upstreams.filter((x) => x.id !== u.id && x.address !== u.address)
    if (rest.length >= maxUpstreams) return
    setCapNote('')
    edit({ upstreams: [...rest, u] })
  }
  function togglePreset(p: Preset) {
    if (!config) return
    const exists = config.upstreams.some((u) => u.id === p.id || u.address === p.address)
    if (exists) {
      update(config.upstreams.filter((u) => u.id !== p.id && u.address !== p.address))
    } else {
      add({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true })
    }
  }
  function updateWan2(list: Upstream[]) {
    edit({ wan2_upstreams: list })
  }
  function addWan2(u: Upstream) {
    if (!config) return
    const cur = config.wan2_upstreams || []
    const rest = cur.filter((x) => x.id !== u.id && x.address !== u.address)
    if (rest.length >= maxUpstreams) return
    edit({ wan2_upstreams: [...rest, u] })
  }
  function toggleWan2Preset(p: Preset) {
    if (!config) return
    const cur = config.wan2_upstreams || []
    const exists = cur.some((u) => u.id === p.id || u.address === p.address)
    if (exists) {
      updateWan2(cur.filter((u) => u.id !== p.id && u.address !== p.address))
    } else {
      addWan2({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true })
    }
  }
  function toggleMaster(on: boolean) {
    if (!config || !data) return
    setCapNote('')
    let next: DNSConfig
    if (!on) {
      const curDom = config.upstreams
      if (curDom.length) rememberedDomesticRef.current = curDom
      setAdding(false)
      setPicking(false)
      next = { ...config, upstreams: [], anti_pollution: false, stock_fallback: true }
    } else {
      const remDom = rememberedDomesticRef.current
      const optimal =
        !remDom.length && probeResult
          ? buildRecommendedConfig(config, probeResult, probeResult.recommended_domestic || [])
          : null
      if (remDom.length) {
        next = { ...config, upstreams: [...remDom], anti_pollution: false }
      } else if (optimal) {
        next = optimal
      } else {
        const dom = defaultDomesticPresets(data.presets)
        next = { ...config, upstreams: dom, anti_pollution: false }
      }
    }
    if (sameConfig(next, data.config)) {
      setDraft(undefined)
      setProbeResult(undefined)
      return
    }
    void action.run(() => saveConfig(next), on ? '已开启 DNS 优选' : '已切换为原厂默认 DNS')
  }
  async function saveConfig(next: DNSConfig) {
    if (next.dual_wan_mode === 'custom' && !next.wan2_upstreams?.some((u) => u.enabled)) {
      throw new Error('WAN2 自定义模式下，请至少启用一个上游 DNS 服务器。')
    }
    editVersion.current++
    await api('/dns', 'PATCH', next)
    setDraft(undefined)
    setNumDraft({})
    setCapNote('')
    setProbeResult(undefined)
    await source.reload()
    void reload()
  }
  async function save() {
    if (!config) return
    await saveConfig(config)
  }
  async function runProbe(probedWan: 'wan1' | 'wan2', autoApply: boolean) {
    if (!data || !config) return
    const wan2 = probedWan === 'wan2'
    const version = editVersion.current
    const snapshot = JSON.stringify(data.config)
    const candidates = wan2 ? config.wan2_upstreams || [] : config.upstreams
    const seen = new Set<string>()
    const upstreams: Upstream[] = []
    for (const { id, name, address, role } of [...candidates, ...data.presets]) {
      if (!address || address === 'stock' || seen.has(address)) continue
      seen.add(address)
      upstreams.push({ id, name, address, role, enabled: true })
      if (upstreams.length === maxProbeTargets) break
    }
    const body = wan2 ? { wan: probedWan, upstreams } : draft ? { upstreams } : {}
    const result = await api<ProbeResult>('/dns/probe', 'POST', body)
    const map: Record<string, ProbeEntry> = {}
    for (const entry of result.results) {
      if (entry.id) map[entry.id] = entry
      map[entry.address] = entry
    }
    const showResult = wan2 ? setWan2ProbeResult : setProbeResult
    const showMeasured = wan2 ? setWan2Measured : setMeasured
    showResult(result)
    showMeasured(map)
    const label = wan2 ? 'WAN2 测速完成' : '测速完成'
    if (!autoApply) return notify(label + '，已按实测延迟排序')
    const picked = resolveProbeIDs(result, result.recommended_domestic || [], 'domestic').slice(0, maxUpstreams)
    if (!picked.length) return notify(label + '，未找到可用的推荐组合，请手动选择', 'warn')
    if (dirty || Object.keys(numDraft).length || version !== editVersion.current) {
      return notify(label + '，已保留当前编辑，仅展示推荐组合')
    }
    if (wan2 && config.dual_wan_mode !== 'custom') {
      return notify(label + '，切换到自定义模式后可选择推荐组合')
    }
    // Polling pauses while editing. Recheck the server and local edits after the await.
    const latest = await api<DNSView>('/dns')
    if (version !== editVersion.current || JSON.stringify(latest.config) !== snapshot) {
      return notify(label + '，设置已变化，仅展示推荐组合')
    }
    await api('/dns', 'PATCH', wan2 ? { wan2_upstreams: picked } : { upstreams: picked })
    await source.reload()
    void reload()
    notify(label + '，已自动应用推荐组合')
  }
  function sortUpstreamsByRTT() {
    if (!config || !config.upstreams.length) return
    const sorted = [...config.upstreams].sort((a, b) => {
      const ma = measured[a.id] || measured[a.address]
      const mb = measured[b.id] || measured[b.address]
      const ra = ma?.ok ? ma.rtt_ms : Number.MAX_SAFE_INTEGER
      const rb = mb?.ok ? mb.rtt_ms : Number.MAX_SAFE_INTEGER
      return ra - rb
    })
    update(sorted)
  }

  const optimizerOn = !!config && config.upstreams.length > 0
  const hasDualWan = !!data?.dual_wan_dns?.active
  const activeWanTab: 'wan1' | 'wan2' = hasDualWan ? wanTab : 'wan1'
  const activeDwMode = normalizeDualWANMode(config?.dual_wan_mode || data?.dual_wan_dns?.mode)
  const headerProbingWan2 = activeWanTab === 'wan2' && activeDwMode !== 'stock'

  return (
    <Card
      title={
        <>
          <ShieldCheck class="blue" />
          {t.dnsTitle}
        </>
      }
      side={
        data && (
          <div class="dns-card-side">
            <Toggle
              label={optimizerOn ? '已开启' : '原厂默认'}
              aria-label="开启或关闭 DNS 优选"
              checked={optimizerOn}
              disabled={action.busy || probe.busy || wan2Probe.busy}
              onChange={(e) => toggleMaster(e.currentTarget.checked)}
            />
            {optimizerOn && (
              <Button
                icon={<Zap />}
                busy={headerProbingWan2 ? wan2Probe.busy : probe.busy}
                disabled={action.busy || (activeWanTab === 'wan2' && activeDwMode === 'stock')}
                onClick={() =>
                  headerProbingWan2
                    ? wan2Probe.run(() => runProbe('wan2', true))
                    : probe.run(() => runProbe('wan1', true))
                }
                title={headerProbingWan2 ? '按 WAN2 出口测速并优选推荐组合' : undefined}
              >
                {t.dnsProbe}
              </Button>
            )}
          </div>
        )
      }
    >
      <Read source={source}>
        {(view) => {
          const cfg = config || view.config
          const isOn = cfg.upstreams.length > 0
          const health = new Map(view.upstreams_health.map((h) => [h.id, h]))
          const presetByKey = new Map<string, Preset>()
          for (const p of view.presets) {
            presetByKey.set(p.id, p)
            presetByKey.set(p.address, p)
          }
          const rows = cfg.upstreams
          const atLimit = rows.length >= maxUpstreams
          const safe = status.safe_mode || status.recovery.safe_mode
          const activeScope = resolveDNSActiveScope(view, status)
          const stockAddr = resolveStockDNSAddr(
            view.effective_stock,
            typeof window !== 'undefined' ? window.location?.hostname : undefined,
          )
          const stockHealth = health.get('stock') || view.upstreams_health.find((h) => h.stock)
          const stockIssue = upstreamIssue(stockHealth)
          const stockMeasured = measured['stock'] || measured[stockAddr]
          const stockRtt = stockMeasured?.ok ? stockMeasured.rtt_ms : stockHealth?.ewma_ms
          const hasActiveDomestic = rows.some((u) => u.enabled)
          const pickerPresetCount = view.presets.length

          const recommendedCfg = probeResult
            ? buildRecommendedConfig(cfg, probeResult, probeResult.recommended_domestic || [])
            : null
          const recommendedUdpCfg =
            probeResult && probeResult.recommended_domestic_udp?.length
              ? buildRecommendedConfig(cfg, probeResult, probeResult.recommended_domestic_udp)
              : null

          let probeCount = 0
          if (probeResult) {
            for (const r of probeResult.results) {
              if (isStockEntry(r) || r.skipped) continue
              probeCount++
            }
          }
          const isTweaked = !recommendedCfg || !sameUpstreams(cfg.upstreams, recommendedCfg.upstreams)

          const selectedKeys = new Set<string>()
          for (const u of rows) {
            selectedKeys.add(u.id)
            selectedKeys.add(u.address)
          }

          const dnsCaptured = isDNSCaptureActive(status, view.dns_capture_active)
          const dotActive = cfg.anti_dot && dnsCaptured
          const guardBadge = safe
            ? { tone: 'muted', label: '安全模式暂停' }
            : dotActive
              ? { tone: 'teal', label: '防加密 DNS 绕过已生效' }
              : cfg.anti_dot && !dnsCaptured
                ? { tone: 'muted', label: '启用本地 DNS 后生效' }
                : { tone: 'muted', label: '已关闭' }
          const switchingToStock = view.config.upstreams.length > 0
          const dw = view.dual_wan_dns
          const dwMode = normalizeDualWANMode(cfg.dual_wan_mode || dw?.mode)
          const wan2Rows = cfg.wan2_upstreams || []
          const wan2Health = new Map((dw?.upstreams_health || []).map((h) => [h.id, h]))
          const wan2StockAddr = dw?.wan2_stock_dns?.[0] || stockAddr
          const wan2StockHealth = wan2Health.get('stock') || dw?.upstreams_health?.find((h) => h.stock)
          const wan2SelectedKeys = new Set<string>()
          for (const u of wan2Rows) {
            wan2SelectedKeys.add(u.id)
            wan2SelectedKeys.add(u.address)
          }
          const wan2RecUpstreams = wan2ProbeResult
            ? resolveProbeIDs(wan2ProbeResult, wan2ProbeResult.recommended_domestic || [], 'domestic')
            : []
          const wan2RecUdpUpstreams = wan2ProbeResult
            ? resolveProbeIDs(wan2ProbeResult, wan2ProbeResult.recommended_domestic_udp || [], 'domestic')
            : []
          const displayCache = activeWanTab === 'wan2' && dw?.cache ? dw.cache : view.cache
          const displayCacheTotal = displayCache.hits + displayCache.misses
          const wan2StatusTone =
            dwMode === 'stock'
              ? 'muted'
              : dirty && dwMode !== dw?.mode
                ? 'amber'
                : dw?.wan2_active
                  ? dwMode === 'custom'
                    ? 'teal'
                    : 'green'
                  : 'muted'
          const wan2StatusLabel =
            dwMode === 'stock'
              ? 'WAN2 原厂直连'
              : dirty && dwMode !== dw?.mode
                ? '待保存生效'
                : dw?.wan2_active
                  ? dwMode === 'custom'
                    ? 'WAN2 独立上游'
                    : 'WAN2 分口出站'
                  : '等待本地 DNS'
          const switchWan2Mode = (nextMode: DualWANMode) => {
            if (nextMode === 'custom' && !wan2Rows.length) {
              const seed = rows.length ? rows.map((u) => ({ ...u })) : defaultDomesticPresets(view.presets)
              edit({ dual_wan_mode: 'custom', wan2_upstreams: seed })
            } else {
              edit({ dual_wan_mode: nextMode })
            }
          }
          const sortWan2ByRTT = () => {
            if (!wan2Rows.length) return
            const sorted = [...wan2Rows].sort((a, b) => {
              const ma = wan2Measured[a.id] || wan2Measured[a.address]
              const mb = wan2Measured[b.id] || wan2Measured[b.address]
              const ra = ma?.ok ? ma.rtt_ms : Number.MAX_SAFE_INTEGER
              const rb = mb?.ok ? mb.rtt_ms : Number.MAX_SAFE_INTEGER
              return ra - rb
            })
            updateWan2(sorted)
          }
          const antiBypassSection = (
            <div class="inset dns-guard-box">
              <div class="dns-guard-head">
                <b>防加密 DNS 绕过</b>
                <Badge tone={guardBadge.tone}>{guardBadge.label}</Badge>
              </div>
              <small class="muted">
                拦截 853 端口绕过，防止设备跳过域名过滤与 DNS 优选。
              </small>
              <Toggle
                label={t.dnsAntiDOT}
                checked={cfg.anti_dot}
                disabled={action.busy}
                onChange={(e) => edit({ anti_dot: e.currentTarget.checked })}
              />
              {cfg.anti_dot && !dnsCaptured && !safe && (
                <small class="muted">当前使用原厂默认 DNS；开启 DNS 优选、域名过滤或内网域名后自动生效。</small>
              )}
            </div>
          )

          if (!isOn) {
            return (
              <div class="stack">
                {safe && (
                  <div class="hint amber" role="note">
                    安全模式中，DNS 优选与过滤已暂停；退出安全模式后自动恢复。
                  </div>
                )}
                <div class="inset dns-off-card">
                  <div class="stack tight">
                    <div class="row wrap">
                      <b>原厂默认模式</b>
                      <Badge tone={switchingToStock || safe ? 'amber' : 'green'}>
                        {switchingToStock
                          ? '待保存'
                          : safe
                            ? '安全模式暂停'
                            : activeScope === 'local_resolver'
                              ? '本地解析器运行中'
                              : '原厂直通'}
                      </Badge>
                    </div>
                    <small>
                      {activeScope === 'stock'
                        ? `当前使用原厂默认 DNS（${stockAddr}）；开启 DNS 优选、域名过滤或内网域名后自动启用本地 DNS。`
                        : `DNS 优选已关闭，上游沿用原厂默认 DNS（${stockAddr}）；本地 DNS 仍为域名过滤或内网域名提供支持。`}
                    </small>
                  </div>
                  <Button
                    kind="primary"
                    icon={<Zap />}
                    busy={probe.busy}
                    disabled={action.busy}
                    onClick={() => probe.run(() => runProbe('wan1', true))}
                  >
                    开启并测速优选
                  </Button>
                </div>
                {dw?.active && (
                  <div class="inset dns-guard-box">
                    <div class="dns-guard-head">
                      <b>双 WAN 第二出口（{dw.wan2_iface || 'WAN2'}）</b>
                      <Badge tone={wan2StatusTone}>{wan2StatusLabel}</Badge>
                    </div>
                    <label class="scene-row">
                      WAN2 绑定设备（{count(dw.wan2_bound_count)} 台）
                      <Select
                        aria-label="双 WAN DNS 策略"
                        value={dwMode}
                        disabled={action.busy}
                        options={dualWanModes.map((m) => ({ value: m.id, label: m.label }))}
                        onChange={(v) => switchWan2Mode(normalizeDualWANMode(v))}
                      />
                    </label>
                  </div>
                )}
                {antiBypassSection}
                <AutoProbeHistory view={view} dirty={dirty} />
                <Failure error={probe.error} />
                <Failure error={action.error} />
                {dirty && (
                  <div class="unsaved-bar dirty sticky" style={stickyUnsavedStyle}>
                    <small class="amber">
                      {switchingToStock
                        ? '已切换为原厂默认 DNS，点击「保存并应用」后生效。'
                        : '防绕过保护设置已修改，点击「保存并应用」后生效。'}
                    </small>
                    <div class="actions">
                      <Button disabled={action.busy} onClick={() => { setNumDraft({}); setDraft(undefined) }}>
                        {t.cancel}
                      </Button>
                      <Button
                        kind="primary"
                        busy={action.busy}
                        icon={<Activity />}
                        onClick={() => action.run(save, t.dnsSaved)}
                      >
                        {t.dnsApply}
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            )
          }

          return (
            <div class="stack">
              {safe && (
                <div class="hint amber" role="note">
                  安全模式中，本地 DNS 已暂停；退出安全模式后自动恢复。
                </div>
              )}
              {!safe && !dnsCaptured && view.config.upstreams.length > 0 && (
                <div class="hint amber" role="note">
                  本地 DNS 暂未生效，请检查服务状态或运行一键网络体检。
                </div>
              )}
              <div class="dns-head">
                <Metric
                  label={t.dnsStrategy}
                  value={strategies.find((s) => s.id === cfg.strategy)?.label || cfg.strategy}
                />
                <Metric
                  label={activeWanTab === 'wan2' ? 'WAN2 缓存命中率' : t.dnsCacheHit}
                  value={
                    !cfg.cache_enabled ? (
                      '已关闭'
                    ) : displayCacheTotal === 0 ? (
                      <>
                        等待查询
                        <small class="muted">
                          {count(displayCache.entries)} / {count(displayCache.capacity)}
                        </small>
                      </>
                    ) : (
                      <>
                        {okRate(displayCache.hit_rate)}
                        <small class="muted">
                          {count(displayCache.entries)} / {count(displayCache.capacity)}
                        </small>
                      </>
                    )
                  }
                />
                <Button
                  kind="ghost"
                  icon={<Trash2 />}
                  busy={action.busy}
                  onClick={() => action.run(() => api('/dns/cache/clear', 'POST'), t.dnsCacheCleared, source.reload)}
                >
                  {t.dnsClearCache}
                </Button>
              </div>
              <small class="muted">
                {activeWanTab === 'wan2' && dw?.active
                  ? dwMode === 'stock'
                    ? `绑定到 ${dw.wan2_iface || 'WAN2'} 的 ${count(dw.wan2_bound_count)} 台设备直通原厂分口 DNS（${wan2StockAddr}），不经过本地过滤。`
                    : dwMode === 'custom'
                      ? `${count(dw.wan2_bound_count)} 台 WAN2 绑定设备使用下方独立上游，经 ${dw.wan2_iface || 'WAN2'} 出站解析并独立缓存。`
                      : `共用 WAN1 上游列表，${count(dw.wan2_bound_count)} 台 WAN2 绑定设备自动经 ${dw.wan2_iface || 'WAN2'} 出站解析并独立缓存。`
                  : activeScope === 'local_resolver'
                    ? `日常上网保持原厂硬件直连；加密 DNS、缓存与内网域名由本地 DNS 独立处理（原厂备用 ${stockAddr}）。`
                    : '当前使用原厂默认 DNS；开启 DNS 优选、域名过滤或内网域名后自动启用本地 DNS。'}
              </small>
              {capNote && <small class="amber">{capNote}</small>}
              <Failure error={activeWanTab === 'wan2' ? wan2Probe.error : probe.error} />

              {dw?.active && (
                <div class="dns-wan-bar">
                  <div class="tabs" role="tablist" aria-label="双 WAN 出口">
                    <Selection value={activeWanTab} />
                    <button
                      type="button"
                      role="tab"
                      aria-selected={activeWanTab === 'wan1'}
                      aria-pressed={activeWanTab === 'wan1'}
                      onClick={() => setWanTab('wan1')}
                    >
                      WAN1 · {dw.wan1_iface || '主出口'}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={activeWanTab === 'wan2'}
                      aria-pressed={activeWanTab === 'wan2'}
                      onClick={() => setWanTab('wan2')}
                    >
                      WAN2 · {dw.wan2_iface || '第二出口'}
                      {dw.wan2_bound_count > 0 && <span class="dns-wan-count">{count(dw.wan2_bound_count)}</span>}
                    </button>
                  </div>
                  <div class="dns-wan-bar-meta">
                    <Select
                      aria-label="WAN2 DNS 策略"
                      value={dwMode}
                      disabled={action.busy}
                      options={dualWanModes.map((m) => ({ value: m.id, label: m.label }))}
                      onChange={(v) => switchWan2Mode(normalizeDualWANMode(v))}
                    />
                  </div>
                </div>
              )}

              {activeWanTab === 'wan1' && probeResult && (
                <div class="inset dns-probe-bar" role="status">
                  <div class="stack tight">
                    <div class="row wrap">
                      <b>测速完成（共 {probeCount} 个候选）</b>
                      <Badge tone={dirty ? 'amber' : isTweaked ? 'teal' : 'blue'}>
                        {dirty ? (isTweaked ? '待保存 · 已自定义' : '待保存 · 推荐组合') : isTweaked ? '已自定义组合' : '当前组合与推荐一致'}
                      </Badge>
                    </div>
                    <small class="muted">
                      {dirty
                        ? isTweaked
                          ? '已按你的选择调整，保存后生效。'
                          : '已填入推荐组合，保存后生效。'
                        : '可查看实测结果，按需选择推荐组合。'}
                    </small>
                  </div>
                  <div class="actions">
                    <Button icon={<ListFilter />} onClick={() => setPicking(true)}>
                      查看全部实测 / 自由挑选
                    </Button>
                    {recommendedUdpCfg && (
                      <Button
                        kind="ghost"
                        disabled={action.busy}
                        onClick={() => {
                          setCapNote('')
                          applyDraft(recommendedUdpCfg)
                        }}
                      >
                        改选最快 UDP
                      </Button>
                    )}
                    {isTweaked && recommendedCfg && (
                      <Button
                        kind="ghost"
                        icon={<RefreshCw />}
                        disabled={action.busy}
                        onClick={() => {
                          setCapNote('')
                          applyDraft(recommendedCfg)
                        }}
                      >
                        恢复推荐
                      </Button>
                    )}
                    <Button
                      kind="primary"
                      icon={<Activity />}
                      busy={action.busy}
                      disabled={!dirty}
                      onClick={() => action.run(save, t.dnsSaved)}
                    >
                      {t.dnsApply}
                    </Button>
                    <Button
                      kind="ghost"
                      class="square"
                      icon={<X />}
                      aria-label={t.close}
                      onClick={() => setProbeResult(undefined)}
                    />
                  </div>
                </div>
              )}

              {activeWanTab === 'wan2' && dw?.active ? (
                dwMode === 'stock' ? (
                  <div class="inset dns-off-card">
                    <div class="stack tight">
                      <div class="row wrap">
                        <b>WAN2 原厂直连</b>
                        <Badge tone="muted">{count(dw.wan2_bound_count)} 台绑定设备</Badge>
                      </div>
                      <small class="muted">
                        绑定到 {dw.wan2_iface || 'WAN2'} 的设备直接沿用原厂分口 DNS（{wan2StockAddr}），不经过本地 DNS 优选与域名过滤。
                      </small>
                    </div>
                    <Button kind="primary" disabled={action.busy} onClick={() => switchWan2Mode('auto')}>
                      启用分口出站
                    </Button>
                  </div>
                ) : (
                  <>
                    <div class="dns-table" role="table" aria-label="WAN2 上游服务器">
                      <div class="dns-row dns-row-head" role="row">
                        <span role="columnheader">{t.dnsUpstreams}</span>
                        <span role="columnheader">{t.dnsRole}</span>
                        <span role="columnheader">{t.dnsLatency}</span>
                        <span role="columnheader">{t.dnsSuccess}</span>
                        <span role="columnheader">{t.operation}</span>
                      </div>
                      {(dwMode === 'custom' ? wan2Rows : rows).map((u) => {
                        const live = wan2Health.get(u.id)
                        const h = live?.address === u.address ? live : undefined
                        const m = wan2Measured[u.address] || (wan2Measured[u.id]?.address === u.address ? wan2Measured[u.id] : undefined)
                        const preset = presetByKey.get(u.id) || presetByKey.get(u.address)
                        const proto = inferProtocol(u.address, preset?.protocol)
                        const st = upstreamStatus(u.enabled, h, m?.ok)
                        const rtt = m?.ok ? m.rtt_ms : h?.ewma_ms
                        return (
                          <div class="dns-row" role="row" key={u.id}>
                            <div class="shrink dns-main">
                              <b>{u.name || u.id}</b>
                              <small class="truncate">{u.address}</small>
                              {u.enabled && <RuntimeIssue health={h} />}
                            </div>
                            <div class="dns-meta">
                              <Badge tone={proto === 'udp' ? 'blue' : 'teal'}>
                                {`WAN2 · ${protoLabel(proto)}`}
                              </Badge>
                              <span class="dns-latency">{latency(rtt)}</span>
                              <span class="dns-success">
                                <Badge tone={st.tone}>{st.label}</Badge>
                                {h && h.queries > 0 && <small class="muted">{okRate(h.success_rate)}</small>}
                              </span>
                            </div>
                            <span class="dns-actions">
                              {dwMode === 'custom' ? (
                                <>
                                  <Toggle
                                    label=""
                                    aria-label={`启用或停用 WAN2 上游 ${u.name}`}
                                    checked={u.enabled}
                                    onChange={() =>
                                      updateWan2(wan2Rows.map((x) => (x.id === u.id ? { ...x, enabled: !x.enabled } : x)))
                                    }
                                  />
                                  <Button
                                    kind="ghost"
                                    class="square red"
                                    icon={<Trash2 />}
                                    aria-label={`移除 WAN2 上游 ${u.name}`}
                                    onClick={() => updateWan2(wan2Rows.filter((x) => x.id !== u.id))}
                                  />
                                </>
                              ) : (
                                <small class="muted dns-stock-tag">跟随 WAN1</small>
                              )}
                            </span>
                          </div>
                        )
                      })}
                      {cfg.stock_fallback && (
                        <div class="dns-row dns-row-stock" role="row">
                          <div class="shrink dns-main">
                            <b>原厂 WAN2 运营商 DNS</b>
                            <small class="truncate">{wan2StockAddr}</small>
                          </div>
                          <div class="dns-meta">
                            <Badge tone="muted">WAN2 备用</Badge>
                            <span class="dns-latency">{latency(wan2StockHealth?.ewma_ms)}</span>
                            <span class="dns-success">
                              <Badge tone="teal">自动备用</Badge>
                            </span>
                          </div>
                          <span class="dns-actions">
                            <small class="muted dns-stock-tag">自动备用</small>
                          </span>
                        </div>
                      )}
                    </div>
                    {dwMode === 'custom' ? (
                      <>
                        <div class="row wrap">
                          <Button kind="primary" icon={<ListFilter />} onClick={() => setPickingWan2(true)}>
                            选择 DNS 服务器（{pickerPresetCount}）
                          </Button>
                          <Button icon={<Plus />} disabled={wan2Rows.length >= maxUpstreams} onClick={() => setAddingWan2((v) => !v)}>
                            {t.dnsAddUpstream}
                          </Button>
                          <Button
                            kind="ghost"
                            icon={<RefreshCw />}
                            disabled={!wan2Rows.length || !wan2ProbeResult}
                            onClick={sortWan2ByRTT}
                          >
                            {t.dnsSortByRTT}
                          </Button>
                        </div>
                        {addingWan2 && <AddUpstream close={() => setAddingWan2(false)} save={addWan2} />}
                        {pickingWan2 && (
                          <PresetPickerModal
                            presets={view.presets}
                            selected={wan2SelectedKeys}
                            totalCount={wan2Rows.length}
                            measured={wan2Measured}
                            probeResult={wan2ProbeResult}
                            probeBusy={wan2Probe.busy}
                            probeError={wan2Probe.error}
                            actionError={action.error}
                            actionBusy={action.busy}
                            dirty={dirty}
                            hasFastest={wan2RecUpstreams.length > 0}
                            hasFastestUdp={wan2RecUdpUpstreams.length > 0}
                            onProbe={() => void wan2Probe.run(() => runProbe('wan2', false))}
                            onPickFastest={() => {
                              if (wan2RecUpstreams.length) edit({ dual_wan_mode: 'custom', wan2_upstreams: wan2RecUpstreams })
                            }}
                            onPickFastestUdp={() => {
                              if (wan2RecUdpUpstreams.length) edit({ dual_wan_mode: 'custom', wan2_upstreams: wan2RecUdpUpstreams })
                            }}
                            onSaveAndClose={() =>
                              void action.run(save, t.dnsSaved, () => {
                                setPickingWan2(false)
                              })
                            }
                            onToggle={toggleWan2Preset}
                            close={() => setPickingWan2(false)}
                          />
                        )}
                      </>
                    ) : (
                      <div class="row wrap">
                        <Button icon={<Pencil />} disabled={action.busy} onClick={() => switchWan2Mode('custom')}>
                          改用 WAN2 独立上游
                        </Button>
                      </div>
                    )}
                  </>
                )
              ) : (
                <>
                  <div class="dns-table" role="table" aria-label={t.dnsUpstreams}>
                <div class="dns-row dns-row-head" role="row">
                  <span role="columnheader">{t.dnsUpstreams}</span>
                  <span role="columnheader">{t.dnsRole}</span>
                  <span role="columnheader">{t.dnsLatency}</span>
                  <span role="columnheader">{t.dnsSuccess}</span>
                  <span role="columnheader">{t.operation}</span>
                </div>
                {rows.map((u) => {
                  const live = health.get(u.id)
                  const h = live?.address === u.address ? live : undefined
                  const m = measured[u.address] || (measured[u.id]?.address === u.address ? measured[u.id] : undefined)
                  const preset = presetByKey.get(u.id) || presetByKey.get(u.address)
                  const proto = inferProtocol(u.address, preset?.protocol)
                  const status = upstreamStatus(u.enabled, h, m?.ok)
                  const rtt = m?.ok ? m.rtt_ms : h?.ewma_ms
                  return (
                    <div class="dns-row" role="row" key={u.id}>
                      <div class="shrink dns-main">
                        <b>{u.name || u.id}</b>
                        <small class="truncate">{u.address}</small>
                        {u.enabled && <RuntimeIssue health={h} />}
                        {m?.skipped ? (
                          <small class="muted">已跳过测速</small>
                        ) : m && !m.ok ? (
                          <small class="red">{m.error || t.dnsProbeFailed}</small>
                        ) : null}
                      </div>
                      <div class="dns-meta">
                        <Badge tone={proto === 'udp' ? 'blue' : 'teal'}>
                          {`国内 · ${protoLabel(proto)}`}
                        </Badge>
                        <span class="dns-latency">
                          {m?.skipped ? (
                            <span class="muted">—</span>
                          ) : (
                            <>
                              {latency(rtt)}
                              {m?.ok && h?.ewma_ms ? <small class="muted"> · 平均 {latency(h.ewma_ms)}</small> : null}
                            </>
                          )}
                        </span>
                        <span class="dns-success">
                          <Badge tone={status.tone}>{status.label}</Badge>
                          {h && h.queries > 0 && (
                            <small class="muted">{okRate(h.success_rate)}</small>
                          )}
                        </span>
                      </div>
                      <span class="dns-actions">
                        <Toggle label="" aria-label={t.dnsToggle} checked={u.enabled} onChange={() => toggle(u.id)} />
                        <Button
                          kind="ghost"
                          class="square red"
                          icon={<Trash2 />}
                          aria-label={`${t.remove} ${u.name}`}
                          onClick={() => remove(u.id)}
                        />
                      </span>
                    </div>
                  )
                })}
                {cfg.stock_fallback && (
                  <div class="dns-row dns-row-stock" role="row">
                    <div class="shrink dns-main">
                      <b>原厂 / 运营商本地 DNS</b>
                      <small class="truncate">{stockAddr}</small>
                      <RuntimeIssue health={stockHealth} />
                    </div>
                    <div class="dns-meta">
                      <Badge tone="muted">{hasActiveDomestic ? '本地基准 · 备用' : '本地基准'}</Badge>
                      <span class="dns-latency">{latency(stockRtt)}</span>
                      <span class="dns-success">
                        <Badge tone={stockIssue || (!dnsCaptured && !dirty) ? 'amber' : hasActiveDomestic ? 'teal' : 'green'}>
                          {stockIssue ? upstreamStatus(true, stockHealth).label : !dnsCaptured ? (dirty ? '保存后生效' : '未启用') : hasActiveDomestic ? '备用上游' : '当前生效'}
                        </Badge>
                        {stockHealth && stockHealth.queries > 0 && (
                          <small class="muted">{okRate(stockHealth.success_rate)}</small>
                        )}
                      </span>
                    </div>
                    <span class="dns-actions">
                      <small class="muted dns-stock-tag">{hasActiveDomestic ? '自动备用' : '默认解析'}</small>
                    </span>
                  </div>
                )}
              </div>
              <div class="row wrap">
                <Button kind="primary" icon={<ListFilter />} onClick={() => setPicking(true)}>
                  选择 DNS 服务器（{pickerPresetCount}）
                </Button>
                <Button icon={<Plus />} disabled={atLimit} onClick={() => setAdding((v) => !v)}>
                  {t.dnsAddUpstream}
                </Button>
                <Button
                  kind="ghost"
                  icon={<RefreshCw />}
                  disabled={!rows.length || !probeResult}
                  onClick={sortUpstreamsByRTT}
                >
                  {t.dnsSortByRTT}
                </Button>
              </div>
              {adding && <AddUpstream close={() => setAdding(false)} save={add} />}
              {picking && (
                <PresetPickerModal
                  presets={view.presets}
                  selected={selectedKeys}
                  totalCount={rows.length}
                  measured={measured}
                  probeResult={probeResult}
                  probeBusy={probe.busy}
                  probeError={probe.error}
                  actionError={action.error}
                  actionBusy={action.busy}
                  dirty={dirty}
                  hasFastest={!!recommendedCfg}
                  hasFastestUdp={!!recommendedUdpCfg}
                  onProbe={() => void probe.run(() => runProbe('wan1', false))}
                  onPickFastest={() => {
                    if (!recommendedCfg) return
                    setCapNote('')
                    applyDraft(recommendedCfg)
                  }}
                  onPickFastestUdp={() => {
                    if (!recommendedUdpCfg) return
                    setCapNote('')
                    applyDraft(recommendedUdpCfg)
                  }}
                  onSaveAndClose={() =>
                    void action.run(save, t.dnsSaved, () => {
                      setPicking(false)
                    })
                  }
                  onToggle={togglePreset}
                  close={() => setPicking(false)}
                />
              )}
                </>
              )}

              {(() => {
                const autoHours = cfg.auto_probe_hours || 0
                const autoApply = autoHours > 0 && !!cfg.auto_apply
                const autoProbeOptions = [
                  ...DNS_AUTOPROBE_PRESET_HOURS.map((h) => ({
                    value: String(h),
                    label: t.dnsAutoProbeOptions[String(h)] || `每 ${h} 小时`,
                  })),
                  ...(autoHours > 0 && !(DNS_AUTOPROBE_PRESET_HOURS as readonly number[]).includes(autoHours)
                    ? [{ value: String(autoHours), label: `每 ${autoHours} 小时` }]
                    : []),
                ]
                return (
                  <div class="inset dns-autoprobe-box">
                    <div class="dns-guard-head">
                      <b>{t.dnsAutoProbeTitle}</b>
                      {view.auto_probe_running ? (
                        <Badge tone="blue">{t.dnsAutoProbeRunning}</Badge>
                      ) : autoHours === 0 ? (
                        <Badge tone="muted">{t.dnsAutoProbeOff}</Badge>
                      ) : autoApply ? (
                        <Badge tone="teal">{t.dnsAutoProbeModeAutoApply(autoHours)}</Badge>
                      ) : (
                        <Badge tone="blue">{t.dnsAutoProbeModeProbeOnly(autoHours)}</Badge>
                      )}
                    </div>
                    <label class="scene-row">
                      {t.dnsAutoProbeInterval}
                      <Select
                        aria-label={t.dnsAutoProbeInterval}
                        value={String(autoHours)}
                        disabled={action.busy}
                        options={autoProbeOptions}
                        onChange={(nextVal) => {
                          const h = Number(nextVal)
                          edit(h > 0 ? { auto_probe_hours: h } : { auto_probe_hours: 0, auto_apply: false })
                        }}
                      />
                    </label>
                    {autoHours > 0 && (
                      <Toggle
                        label={t.dnsAutoApply}
                        checked={autoApply}
                        disabled={action.busy}
                        onChange={(e) => edit({ auto_apply: e.currentTarget.checked })}
                      />
                    )}
                    <small class="muted">{t.dnsAutoProbeHint}</small>
                    <AutoProbeHistory view={view} dirty={dirty} />
                  </div>
                )
              })()}

              <details class="disclosure" open={advOpen} onToggle={(e) => setAdvOpen(e.currentTarget.open)}>
                <summary>{t.dnsAdvanced}</summary>
                {advOpen && (
                  <div class="dns-settings">
                    <div class="field-group">
                      <span class="field-label">{t.dnsStrategy}</span>
                      <div class="tabs" role="radiogroup" aria-label={t.dnsStrategy}>
                        <Selection value={cfg.strategy} />
                        {strategies.map((s) => (
                          <button
                            key={s.id}
                            type="button"
                            role="radio"
                            aria-checked={cfg.strategy === s.id}
                            aria-pressed={cfg.strategy === s.id}
                            onClick={() => edit({ strategy: s.id })}
                          >
                            {s.label}
                          </button>
                        ))}
                      </div>
                      <small>{strategies.find((s) => s.id === cfg.strategy)?.hint}</small>
                    </div>
                    <Toggle
                      label={t.dnsStockFallback}
                      checked={cfg.stock_fallback}
                      onChange={(e) => edit({ stock_fallback: e.currentTarget.checked })}
                    />
                    <Toggle
                      label={t.dnsCache}
                      checked={cfg.cache_enabled}
                      onChange={(e) => edit({ cache_enabled: e.currentTarget.checked })}
                    />
                    {cfg.cache_enabled && (
                      <div class="dns-ttl">
                        <label>
                          {t.dnsMinTTL}
                          <input
                            type="number"
                            min={0}
                            max={300}
                            value={numVal('min_ttl', cfg.min_ttl)}
                            onInput={(e) => onNumInput('min_ttl', e.currentTarget.value)}
                            onBlur={() => onNumBlur('min_ttl')}
                          />
                        </label>
                        <label>
                          {t.dnsMaxTTL}
                          <input
                            type="number"
                            min={30}
                            max={86400}
                            value={numVal('max_ttl', cfg.max_ttl)}
                            onInput={(e) => onNumInput('max_ttl', e.currentTarget.value)}
                            onBlur={() => onNumBlur('max_ttl')}
                          />
                        </label>
                        <label>
                          {t.dnsCacheSize}
                          <input
                            type="number"
                            min={256}
                            max={data?.cache_ceiling || 8192}
                            step={256}
                            value={numVal('cache_size', cfg.cache_size)}
                            onInput={(e) => onNumInput('cache_size', e.currentTarget.value)}
                            onBlur={() => onNumBlur('cache_size')}
                          />
                        </label>
                      </div>
                    )}
                  </div>
                )}
              </details>

              {antiBypassSection}
              <Failure error={action.error} />
              <div class={`unsaved-bar ${dirty ? 'dirty sticky' : ''}`} style={dirty ? stickyUnsavedStyle : undefined}>
                <small class={dirty ? 'amber' : 'muted'}>
                  {dirty
                    ? '配置已修改，点击「保存并应用」后生效。'
                    : safe
                      ? '已保存，退出安全模式后自动生效。'
                      : dnsCaptured
                        ? '当前配置已生效。'
                        : '已保存，本地 DNS 启动后自动生效。'}
                </small>
                <div class="actions">
                  <Button
                    disabled={!dirty || action.busy}
                    onClick={() => {
                      setCapNote('')
                      setNumDraft({})
                      setDraft(undefined)
                    }}
                  >
                    {t.cancel}
                  </Button>
                  <Button
                    kind="primary"
                    busy={action.busy}
                    disabled={!dirty}
                    icon={<Activity />}
                    onClick={() => action.run(save, t.dnsSaved)}
                  >
                    {t.dnsApply}
                  </Button>
                </div>
              </div>
            </div>
          )
        }}
      </Read>
    </Card>
  )
}

const ipv4Re = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const domainRe = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/
function isValidHostIP(raw: string): boolean {
  if (ipv4Re.test(raw)) return true
  if (!raw.includes(':') || raw.includes(':::')) return false
  const halves = raw.split('::')
  if (halves.length > 2) return false
  const parts = halves.flatMap((h) => (h ? h.split(':') : []))
  if (halves.length === 1 ? parts.length !== 8 : parts.length > 7) return false
  return parts.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p))
}

function HostForm({
  title,
  initial,
  existing,
  editIndex,
  devices,
  busy,
  onSubmit,
  close,
}: {
  title: string
  initial?: Host
  existing: Host[]
  editIndex: number
  devices: Device[]
  busy: boolean
  onSubmit: (host: Host) => Promise<void>
  close: () => void
}) {
  const [domain, setDomain] = useState(initial?.domain || '')
  const [ip, setIP] = useState(initial?.ip || '')
  const [note, setNote] = useState(initial?.note || '')
  const [err, setErr] = useState('')
  const exampleIP = resolveExampleHostIP(typeof location !== 'undefined' ? location.hostname : '')
  const lanDevices = devices.filter((d) => !d.internal && d.ip)

  return (
    <form
      class="inset stack"
      onSubmit={(e) => {
        e.preventDefault()
        const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '')
        const cleanIP = ip.trim()
        const cleanNote = note.trim().slice(0, 64) || undefined
        if (!cleanDomain || cleanDomain.length > 253 || !domainRe.test(cleanDomain)) {
          setErr('请输入有效域名（如 nas.lan）。')
          return
        }
        if (!isValidHostIP(cleanIP)) {
          setErr(`请输入有效的局域网 IP 地址（如 ${exampleIP}）。`)
          return
        }
        const duplicate = existing.some((h, i) => i !== editIndex && h.domain.toLowerCase() === cleanDomain)
        if (duplicate) {
          setErr(`域名「${cleanDomain}」已存在，请直接编辑原有记录或更换域名。`)
          return
        }
        setErr('')
        void onSubmit({ domain: cleanDomain, ip: cleanIP, enabled: initial?.enabled ?? true, note: cleanNote })
      }}
    >
      <div class="row">
        <b>{title}</b>
        <Button kind="ghost" class="square push" icon={<X />} aria-label={t.cancel} disabled={busy} onClick={close} />
      </div>
      {lanDevices.length > 0 && (
        <label>
          从局域网设备快速填入
          <Select
            aria-label="从局域网设备快速填入"
            value=""
            placeholder="选择局域网设备自动填入 IP…"
            disabled={busy}
            options={[
              { value: '', label: '选择局域网设备自动填入 IP…' },
              ...lanDevices.map((d) => ({
                value: d.mac,
                label: `${d.alias || d.hostname || d.vendor || d.mac} · ${d.ip}`,
              })),
            ]}
            onChange={(nextMac) => {
              const picked = lanDevices.find((d) => d.mac === nextMac)
              if (!picked || !picked.ip) return
              setIP(picked.ip)
              const label = picked.alias || picked.hostname || picked.vendor || ''
              if (!note && label) setNote(label.slice(0, 64))
              if (!domain && label) {
                const slug = label
                  .toLowerCase()
                  .replace(/[^a-z0-9-]+/g, '-')
                  .replace(/^-+|-+$/g, '')
                  .slice(0, 32)
                if (slug) setDomain(`${slug}.lan`)
              }
              setErr('')
            }}
          />
        </label>
      )}
      <label>
        {t.dnsHostsDomain}
        <input
          required
          maxLength={253}
          spellcheck={false}
          disabled={busy}
          value={domain}
          onInput={(e) => {
            setDomain(e.currentTarget.value)
            setErr('')
          }}
          placeholder="nas.lan"
        />
      </label>
      <label>
        {t.dnsHostsIP}
        <input
          required
          spellcheck={false}
          disabled={busy}
          value={ip}
          onInput={(e) => {
            setIP(e.currentTarget.value)
            setErr('')
          }}
          placeholder={exampleIP}
        />
        <small>{t.dnsHostsIPHint}</small>
      </label>
      <label>
        {t.note}
        <input
          maxLength={64}
          disabled={busy}
          value={note}
          onInput={(e) => setNote(e.currentTarget.value)}
          placeholder={t.optional}
        />
      </label>
      <Failure error={err} />
      <div class="actions">
        <Button disabled={busy} onClick={close}>
          {t.cancel}
        </Button>
        <Button type="submit" kind="primary" busy={busy} icon={initial ? <Check /> : <Plus />}>
          {initial ? t.save : t.add}
        </Button>
      </div>
    </form>
  )
}

// The hosts tab: immediate-save editor for LAN custom domains (zero silent loss
// on tab switch) with inline editing, validation, duplicate guard and /devices quick-fill.
export function DNSHosts() {
  const { status, reload } = useConsole()
  const source = useRemote<DNSView>('/dns')
  const devices = useRemote<{ devices: Device[] | null }>('/devices')
  const action = useAction()
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [removing, setRemoving] = useState<{ index: number; host: Host } | null>(null)
  const limit = 256
  const current = source.data?.config.hosts ?? []
  const safe = status.safe_mode || status.recovery.safe_mode
  const anyEnabled = current.some((h) => h.enabled)
  const dnsCaptured = isDNSCaptureActive(status, source.data?.dns_capture_active)

  async function persist(next: Host[], message: string, done?: () => void) {
    await action.run(
      async () => {
        await api('/dns', 'PATCH', { hosts: next })
        await source.reload()
        void reload()
      },
      message,
      done,
    )
  }
  function toggle(index: number) {
    const next = current.map((h, i) => (i === index ? { ...h, enabled: !h.enabled } : h))
    void persist(next, t.dnsHostsSaved)
  }
  async function add(host: Host) {
    await persist(
      [...current, host],
      safe ? '内网域名已保存（退出安全模式后生效）' : '内网域名已添加并立即生效',
      () => setAdding(false),
    )
  }
  async function saveEdit(index: number, host: Host) {
    const next = current.map((h, i) => (i === index ? host : h))
    await persist(next, t.dnsHostsSaved, () => setEditing(null))
  }

  return (
    <Card
      title={
        <>
          <ShieldCheck class="teal" />
          {t.dnsHostsTitle}
        </>
      }
      side={
        <Badge tone={current.length ? 'teal' : 'muted'}>
          {current.length} / {limit}
        </Badge>
      }
    >
      <Read source={source}>
        {() => (
          <div class="stack tight">
            <small class="muted">{t.dnsHostsHint}</small>
            {safe ? (
              <div class="hint amber" role="note">
                安全模式中，内网域名已暂停；退出安全模式后自动恢复。
              </div>
            ) : (
              anyEnabled && !dnsCaptured && (
                <div class="hint amber" role="note">
                  当前未检测到本地 DNS，请检查服务状态。
                </div>
              )
            )}
            <div class="dns-table dns-hosts" role="table" aria-label={t.dnsHostsTitle}>
              <div class="dns-row dns-row-head dns-host-row" role="row">
                <span role="columnheader">{t.dnsHostsDomain}</span>
                <span role="columnheader">{t.dnsHostsIP}</span>
                <span role="columnheader">{t.note}</span>
                <span role="columnheader">{t.operation}</span>
              </div>
              {!current.length && <p class="empty">{t.dnsHostsEmpty}</p>}
              {current.map((h, index) => (
                <div key={`${h.domain}-${index}`}>
                  <div class="dns-row dns-host-row" role="row">
                    <div class="shrink dns-main">
                      <b>{h.domain}</b>
                      {!h.enabled && <small class="muted">{t.dnsHostsDisabled}</small>}
                    </div>
                    <div class="dns-host-meta">
                      <code class="truncate">{h.ip}</code>
                      <small class="truncate muted">{h.note || '—'}</small>
                    </div>
                    <span class="dns-actions">
                      <Toggle
                        label=""
                        aria-label={t.dnsHostsToggle}
                        checked={h.enabled}
                        disabled={action.busy}
                        onChange={() => toggle(index)}
                      />
                      <Button
                        kind="ghost"
                        class="square"
                        icon={<Pencil />}
                        disabled={action.busy}
                        aria-label={`${t.edit} ${h.domain}`}
                        onClick={() => {
                          setAdding(false)
                          setEditing(editing === index ? null : index)
                        }}
                      />
                      <Button
                        kind="ghost"
                        class="square red"
                        icon={<Trash2 />}
                        disabled={action.busy}
                        aria-label={`${t.remove} ${h.domain}`}
                        onClick={() => setRemoving({ index, host: h })}
                      />
                    </span>
                  </div>
                  {editing === index && (
                    <div class="dns-host-edit">
                      <HostForm
                        title={`编辑内网域名 · ${h.domain}`}
                        initial={h}
                        existing={current}
                        editIndex={index}
                        devices={devices.data?.devices || []}
                        busy={action.busy}
                        onSubmit={(nextHost) => saveEdit(index, nextHost)}
                        close={() => setEditing(null)}
                      />
                    </div>
                  )}
                </div>
              ))}
            </div>
            <div class="row">
              <Button
                icon={<Plus />}
                disabled={current.length >= limit || action.busy}
                onClick={() => {
                  setEditing(null)
                  setAdding((v) => !v)
                }}
              >
                {t.dnsHostsAdd}
              </Button>
            </div>
            {adding && current.length < limit && (
              <HostForm
                title={t.dnsHostsAdd}
                existing={current}
                editIndex={-1}
                devices={devices.data?.devices || []}
                busy={action.busy}
                onSubmit={add}
                close={() => setAdding(false)}
              />
            )}
            <Failure error={action.error} />
          </div>
        )}
      </Read>
      {removing && (
        <Confirm
          title="删除内网域名"
          danger
          close={() => setRemoving(null)}
          task={async () => {
            const next = current.filter((_, i) => i !== removing.index)
            await api('/dns', 'PATCH', { hosts: next })
            await source.reload()
            void reload()
            if (editing === removing.index) setEditing(null)
          }}
          success="内网域名已删除"
        >
          确定删除内网域名「{removing.host.domain}」（{removing.host.ip}）？删除后将立即生效。
        </Confirm>
      )}
    </Card>
  )
}

export default DNSOptimizer
