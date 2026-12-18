import { useRef, useState } from 'preact/hooks'
import { Activity, Check, Info, ListFilter, Pencil, Plus, RefreshCw, Search, ShieldCheck, Trash2, X, Zap } from 'lucide-preact'
import { api, useRemote } from './api'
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
type Role = 'domestic' | 'overseas'
type Protocol = 'doh' | 'dot' | 'udp'
type PresetGroup = 'domestic_encrypted' | 'domestic_udp' | 'overseas'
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
}
interface DNSView {
  config: DNSConfig
  presets: Preset[]
  upstreams_health: Health[]
  cache: CacheView
  cache_ceiling?: number
  effective_stock: string
  running: boolean
  smart_running: boolean
  applied_strategy: string
  resolver_active: boolean
  proxy_ready?: boolean
  proxy_mode?: string
  active_scope?: DNSActiveScope
  dns_capture_active?: boolean
  last_auto_probe_at?: string
  next_auto_probe_at?: string
  last_auto_apply_at?: string
  last_auto_apply_status?: DNSAutoApplyStatus
  last_auto_apply_summary?: string
  auto_probe_running?: boolean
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
  via_proxy?: boolean
  skipped?: boolean
  stock?: boolean
}
interface ProbeResult {
  proxy_ready?: boolean
  results: ProbeEntry[]
  recommended_domestic: string[]
  recommended_domestic_udp?: string[]
  recommended_overseas: string[]
}

const maxUpstreams = 12
const maxProbeTargets = 64
const noProxyOverseasHint = '海外防污染 DNS 需要开启代理分流并选中可用节点；国内加密 DNS、本地缓存与定时优选在关闭代理时同样独立生效。'

const strategies: { id: Strategy; label: string; hint: string }[] = [
  { id: 'fastest', label: '最快优先', hint: '按实测延迟排序，主路超时自动补发备用' },
  { id: 'race', label: '双路竞速', hint: '前两个国内上游同时查询，取最快结果' },
  { id: 'failover', label: '主备顺序', hint: '严格按顺序使用，故障上游自动跳过' },
]

const groupMeta: Record<PresetGroup, { title: string; short: string }> = {
  domestic_encrypted: { title: '国内加密（DoH / DoT · 防劫持）', short: '国内加密' },
  domestic_udp: { title: '国内高速 UDP（114 / 火山 / 百度 / 三网）', short: '国内 UDP' },
  overseas: { title: '海外防污染（走代理 · DoH / DoT）', short: '海外(走代理)' },
}
const groupOrder: PresetGroup[] = ['domestic_encrypted', 'domestic_udp', 'overseas']
const pickerTabs: { id: PickerFilter; label: string }[] = [
  { id: 'all', label: '全部' },
  { id: 'domestic_encrypted', label: groupMeta.domestic_encrypted.short },
  { id: 'domestic_udp', label: groupMeta.domestic_udp.short },
  { id: 'overseas', label: groupMeta.overseas.short },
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
    .filter((p) => p.role !== 'overseas')
    .slice(0, 2)
    .map((p) => ({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true }))
}

function defaultOverseasPresets(presets: Preset[]): Upstream[] {
  const chosen = pick(presets, ['cf-doh', 'google-doh'])
  if (chosen.length) return chosen
  return presets
    .filter((p) => p.role === 'overseas')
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

function inferGroup(role?: string, address = '', group?: string, stock?: boolean): PresetGroup {
  if (group === 'domestic_encrypted' || group === 'domestic_udp' || group === 'overseas') return group
  if (role === 'overseas') return 'overseas'
  if (stock || inferProtocol(address) === 'udp') return 'domestic_udp'
  return 'domestic_encrypted'
}

function filterTags(tags: string[] | undefined, isOverseas: boolean, max: number, skipRec = false): string[] {
  if (!tags?.length) return []
  return tags.filter((tag) => !(isOverseas && tag === '走代理') && !(skipRec && tag === '推荐')).slice(0, max)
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

function statusOf(
  u: Upstream,
  antiPollution: boolean,
  proxyReady: boolean,
  h?: Health,
  m?: ProbeEntry,
): { tone: string; label: string } {
  if (!u.enabled) return { tone: 'muted', label: '已停用' }
  if (u.role === 'overseas') {
    if (!proxyReady) return { tone: 'muted', label: '需开启代理' }
    if (!antiPollution) return { tone: 'muted', label: '待开启防污染' }
    return { tone: 'violet', label: '经代理生效' }
  }
  if (!h) return m?.ok ? { tone: 'teal', label: '已测通' } : { tone: 'muted', label: '待检测' }
  if (h.tripped) return { tone: 'amber', label: '异常冷却' }
  if (h.queries > 0 && h.errors >= h.queries) return { tone: 'red', label: '异常' }
  return { tone: 'green', label: '正常' }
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
    sameUpstreams(a.upstreams, b.upstreams)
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
  proxyReady: boolean,
  domesticIDs: string[],
  includeOverseas = proxyReady && baseCfg.anti_pollution,
): DNSConfig | null {
  const chosen: Upstream[] = []
  const seen = new Set<string>()
  const pushList = (list: Upstream[]) => {
    for (const u of list) {
      if (seen.has(u.address) || chosen.length >= maxUpstreams) continue
      seen.add(u.address)
      chosen.push(u)
    }
  }
  pushList(resolveProbeIDs(result, domesticIDs, 'domestic'))
  let addedOverseas = false
  if (proxyReady && includeOverseas && chosen.length < maxUpstreams) {
    const over = resolveProbeIDs(result, result.recommended_overseas || [], 'overseas')
    const before = chosen.length
    pushList(over)
    addedOverseas = chosen.length > before
  }
  if (!chosen.length) return null
  return {
    ...baseCfg,
    upstreams: chosen,
    anti_pollution: includeOverseas ? addedOverseas || baseCfg.anti_pollution : false,
  }
}

function AddUpstream({ noProxy, close, save }: { noProxy: boolean; close: () => void; save: (u: Upstream) => void }) {
  const [role, setRole] = useState<Role>('domestic')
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
          role: noProxy ? 'domestic' : role,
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
      {!noProxy && (
        <div class="field-group">
          <span class="field-label">{t.dnsRole}</span>
          <div class="tabs" role="radiogroup" aria-label={t.dnsRole}>
            <Selection value={role} />
            {([
              ['domestic', t.dnsDomestic],
              ['overseas', t.dnsOverseas],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                role="radio"
                aria-checked={role === val}
                aria-pressed={role === val}
                onClick={() => setRole(val)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      )}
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
  actionBusy,
  dirty,
  noProxy,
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
  actionBusy: boolean
  dirty: boolean
  noProxy: boolean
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
  const recOverSet = new Set(probeResult?.recommended_overseas || [])

  const availablePresets = noProxy
    ? presets.filter((p) => inferGroup(p.role, p.address, p.group) !== 'overseas')
    : presets
  const tabs = noProxy ? pickerTabs.filter((tab) => tab.id !== 'overseas') : pickerTabs
  const activeFilter: PickerFilter = noProxy && groupFilter === 'overseas' ? 'all' : groupFilter
  const allowedGroups: PresetGroup[] = noProxy ? ['domestic_encrypted', 'domestic_udp'] : groupOrder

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
    overseas: [],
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
        const isOver = group === 'overseas'
        const rec =
          hasProbed &&
          (isOver
            ? recOverSet.has(p.id) || recOverSet.has(p.address)
            : recDomSet.has(p.id) || recDomSet.has(p.address))
        const recUdp =
          hasProbed &&
          group === 'domestic_udp' &&
          !rec &&
          (recUdpSet.has(p.id) || recUdpSet.has(p.address))
        const tags = filterTags(p.tags, isOver, 3, hasProbed)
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
                {isOver && <Badge tone="violet">走代理</Badge>}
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
                    <Badge tone={isOver ? 'green' : m.rtt_ms <= 60 ? 'green' : m.rtt_ms <= 150 ? 'teal' : 'amber'}>
                      {isOver && m.via_proxy ? `经代理 · ${m.rtt_ms} ms` : `${m.rtt_ms} ms`}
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
                  {group === 'overseas' && <Badge tone="violet">走代理</Badge>}
                  <Badge tone={group === 'domestic_encrypted' ? 'teal' : group === 'domestic_udp' ? 'blue' : 'muted'}>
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
          {noProxy && <small class="muted">{noProxyOverseasHint}</small>}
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
            完成
          </Button>
        </div>
      </div>
    </Modal>
  )
}

// The DNS tab: master toggle, proxy-aware overseas toggle, unified server
// library + speedtest modal, upstream table and collapsed low-level tunables.
export function DNSOptimizer() {
  const { status, reload, notify } = useConsole()
  const source = useRemote<DNSView>('/dns')
  const action = useAction()
  const probe = useAction()
  const [draft, setDraft] = useState<DNSConfig>()
  const [adding, setAdding] = useState(false)
  const [picking, setPicking] = useState(false)
  const [advOpen, setAdvOpen] = useState(false)
  const [capNote, setCapNote] = useState('')
  const [probeResult, setProbeResult] = useState<ProbeResult>()
  const [measured, setMeasured] = useState<Record<string, ProbeEntry>>({})
  const rememberedDomesticRef = useRef<Upstream[]>([])
  const rememberedOverseasRef = useRef<Upstream[]>([])
  const rememberedAntiRef = useRef<boolean | undefined>(undefined)
  const data = source.data
  const config = draft || data?.config
  const dirty = !!draft

  function applyDraft(next: DNSConfig) {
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
    const patch: Partial<DNSConfig> = {
      upstreams: [...rest, u],
    }
    if (u.role === 'overseas' && !config.anti_pollution) patch.anti_pollution = true
    edit(patch)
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
  function toggleMaster(on: boolean) {
    if (!config || !data) return
    const proxyReady = data.proxy_ready !== false
    setCapNote('')
    let next: DNSConfig
    if (!on) {
      const curDom = config.upstreams.filter((u) => u.role !== 'overseas')
      const curOver = config.upstreams.filter((u) => u.role === 'overseas')
      if (curDom.length) rememberedDomesticRef.current = curDom
      if (curOver.length) rememberedOverseasRef.current = curOver
      rememberedAntiRef.current = config.anti_pollution
      setAdding(false)
      setPicking(false)
      next = { ...config, upstreams: [], anti_pollution: false, stock_fallback: true }
    } else {
      // Restore remembered picks first so accidental OFF -> ON loses nothing.
      const remDom = rememberedDomesticRef.current
      const remAnti = rememberedAntiRef.current
      const wantRemAnti = proxyReady && !!remAnti
      const remOver = wantRemAnti
        ? rememberedOverseasRef.current.slice(0, Math.max(0, maxUpstreams - remDom.length))
        : []
      const optimal =
        !remDom.length && !remOver.length && probeResult
          ? buildRecommendedConfig(
              config,
              probeResult,
              probeResult.proxy_ready ?? proxyReady,
              probeResult.recommended_domestic || [],
              probeResult.proxy_ready ?? proxyReady,
            )
          : null
      if (remDom.length || remOver.length) {
        next = { ...config, upstreams: [...remDom, ...remOver], anti_pollution: wantRemAnti }
      } else if (optimal) {
        next = optimal
      } else {
        const dom = defaultDomesticPresets(data.presets)
        const over = proxyReady ? defaultOverseasPresets(data.presets).slice(0, Math.max(0, maxUpstreams - dom.length)) : []
        next = { ...config, upstreams: [...dom, ...over], anti_pollution: proxyReady && over.length > 0 }
      }
    }
    if (sameConfig(next, data.config)) {
      setDraft(undefined)
      setProbeResult(undefined)
      return
    }
    void action.run(() => saveConfig(next), on ? '已开启 DNS 优选' : '已切换为原厂默认 DNS')
  }
  function toggleOverseas(on: boolean) {
    if (!config || !data) return
    if (!on) {
      const curOver = config.upstreams.filter((u) => u.role === 'overseas')
      if (curOver.length) rememberedOverseasRef.current = curOver
      rememberedAntiRef.current = false
      setCapNote('')
      const domestic = config.upstreams.filter((u) => u.role !== 'overseas')
      if (!domestic.length) {
        applyDraft({ ...config, upstreams: [], anti_pollution: false, stock_fallback: true })
      } else {
        applyDraft({ ...config, upstreams: domestic, anti_pollution: false })
      }
      return
    }
    const domestic = config.upstreams.filter((u) => u.role !== 'overseas')
    const domAddrs = new Set(domestic.map((u) => u.address))
    const existingOver = config.upstreams.filter((u) => u.role === 'overseas')
    let candidates: Upstream[] = existingOver
    if (!candidates.length && rememberedOverseasRef.current.length) {
      candidates = rememberedOverseasRef.current
    }
    if (!candidates.length && probeResult?.recommended_overseas?.length) {
      candidates = resolveProbeIDs(probeResult, probeResult.recommended_overseas, 'overseas')
    }
    if (!candidates.length) {
      candidates = defaultOverseasPresets(data.presets)
    }
    candidates = candidates.filter((u) => !domAddrs.has(u.address))
    const available = Math.max(0, maxUpstreams - domestic.length)
    const added = candidates.slice(0, available)
    if (candidates.length > available) {
      setCapNote(
        available === 0
          ? `上游已满 ${maxUpstreams} 个，已保留全部国内上游；请先移除 1–2 个国内上游后再补充海外防污染。`
          : `受限于最多 ${maxUpstreams} 个上游，已保留全部国内上游并补充 ${added.length} 个海外上游。`,
      )
    } else {
      setCapNote('')
    }
    rememberedAntiRef.current = true
    applyDraft({ ...config, upstreams: [...domestic, ...added], anti_pollution: true })
  }
  async function saveConfig(next: DNSConfig) {
    await api('/dns', 'PATCH', next)
    setDraft(undefined)
    setCapNote('')
    setProbeResult(undefined)
    await source.reload()
    void reload()
  }
  async function save() {
    if (!config) return
    await saveConfig(config)
  }
  async function runProbe(fromOff = false, autoApply = true) {
    const presetAddrs = new Set((data?.presets || []).map((p) => p.address))
    const savedAddrs = new Set((data?.config.upstreams || []).map((u) => u.address))
    const unsavedCustom = (draft?.upstreams || []).filter(
      (u) => u.address && u.address !== 'stock' && !presetAddrs.has(u.address) && !savedAddrs.has(u.address),
    )
    let body: { upstreams?: Upstream[] } = {}
    if (unsavedCustom.length > 0 && data) {
      const merged: Upstream[] = [...unsavedCustom]
      const seen = new Set(merged.map((u) => u.address))
      for (const p of data.presets) {
        if (!seen.has(p.address) && merged.length < maxProbeTargets) {
          seen.add(p.address)
          merged.push({ id: p.id, name: p.name, address: p.address, role: p.role, enabled: true })
        }
      }
      body = { upstreams: merged }
    }
    const result = await api<ProbeResult>('/dns/probe', 'POST', body)
    const map: Record<string, ProbeEntry> = {}
    for (const entry of result.results) {
      if (entry.id) map[entry.id] = entry
      map[entry.address] = entry
    }
    setProbeResult(result)
    setMeasured(map)
    let autoPicked = false
    if (autoApply) {
      const base = draft || data?.config
      if (base) {
        const probeProxy = result.proxy_ready ?? data?.proxy_ready !== false
        const wantAnti = fromOff ? probeProxy : probeProxy && base.anti_pollution
        const optimal = buildRecommendedConfig(base, result, probeProxy, result.recommended_domestic || [], wantAnti)
        if (optimal) {
          setCapNote('')
          setDraft(optimal)
          autoPicked = true
        }
      }
    }
    notify(autoPicked ? '测速完成，已选出推荐组合，请点击「保存并应用」生效' : '测速完成，已按实测延迟排序')
    return result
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
              disabled={action.busy || probe.busy}
              onChange={(e) => toggleMaster(e.currentTarget.checked)}
            />
            {optimizerOn && (
              <Button icon={<Zap />} busy={probe.busy} disabled={action.busy} onClick={() => probe.run(() => runProbe(false, true))}>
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
          const noProxy = view.proxy_ready === false
          const proxyReady = !noProxy
          const safe = status.safe_mode || status.recovery.safe_mode
          const activeScope = resolveDNSActiveScope(view, status)
          const isCoreHybrid = activeScope === 'core_hybrid'
          const cacheTotal = view.cache.hits + view.cache.misses
          const stockAddr = view.effective_stock || '192.168.5.1:53'
          const stockHealth = health.get('stock') || view.upstreams_health.find((h) => h.stock)
          const stockMeasured = measured['stock'] || measured[stockAddr]
          const stockRtt = stockMeasured?.ok ? stockMeasured.rtt_ms : stockHealth?.ewma_ms
          const hasActiveDomestic = rows.some((u) => u.enabled && u.role !== 'overseas')
          const hasOverseas = rows.some((u) => u.role === 'overseas')
          const showNoProxyNotice = noProxy && (cfg.anti_pollution || hasOverseas)
          const pickerPresetCount = noProxy
            ? view.presets.filter((p) => inferGroup(p.role, p.address, p.group) !== 'overseas').length
            : view.presets.length

          const probeProxyReady = probeResult?.proxy_ready ?? proxyReady
          const recommendedCfg = probeResult
            ? buildRecommendedConfig(
                cfg,
                probeResult,
                probeProxyReady,
                probeResult.recommended_domestic || [],
                probeProxyReady && cfg.anti_pollution,
              )
            : null
          const recommendedUdpCfg =
            probeResult && probeResult.recommended_domestic_udp?.length
              ? buildRecommendedConfig(
                  cfg,
                  probeResult,
                  probeProxyReady,
                  probeResult.recommended_domestic_udp,
                  probeProxyReady && cfg.anti_pollution,
                )
              : null

          let probeCount = 0
          let hiddenSkippedOverseas = false
          if (probeResult) {
            for (const r of probeResult.results) {
              if (isStockEntry(r)) continue
              const p = (r.id && presetByKey.get(r.id)) || presetByKey.get(r.address)
              const g = inferGroup(r.role || p?.role, r.address, r.group || p?.group, false)
              if (g === 'overseas' && r.skipped) {
                hiddenSkippedOverseas = true
                continue
              }
              probeCount++
            }
          }
          const isTweaked = !!recommendedCfg && !sameUpstreams(cfg.upstreams, recommendedCfg.upstreams)

          const selectedKeys = new Set<string>()
          for (const u of rows) {
            selectedKeys.add(u.id)
            selectedKeys.add(u.address)
          }

          const dnsCaptured = isDNSCaptureActive(status, view.dns_capture_active)
          const proxyCaptured = !safe && status.ipv4_transparent_proxy
          const dotActive = cfg.anti_dot && dnsCaptured
          const quicActive = cfg.quic_reject && proxyCaptured
          const guardBadge = safe
            ? { tone: 'muted', label: '安全模式暂停' }
            : dotActive && quicActive
              ? { tone: 'teal', label: '全部生效' }
              : dotActive && cfg.quic_reject && !proxyCaptured
                ? { tone: 'teal', label: 'DoT 已生效 · QUIC 需开启代理' }
                : dotActive
                  ? { tone: 'teal', label: 'DoT 已生效' }
                  : quicActive
                    ? { tone: 'teal', label: 'QUIC 已生效' }
                    : cfg.anti_dot && !dnsCaptured
                      ? { tone: 'muted', label: '启用本地 DNS 接管后生效' }
                      : cfg.quic_reject && !proxyCaptured
                        ? { tone: 'muted', label: '开启代理后生效' }
                        : { tone: 'muted', label: '已关闭' }
          const switchingToStock = view.config.upstreams.length > 0
          const antiBypassSection = (
            <div class="inset dns-guard-box">
              <div class="dns-guard-head">
                <b>防绕过保护</b>
                <Badge tone={guardBadge.tone}>{guardBadge.label}</Badge>
              </div>
              <small class="muted">
                防 DoT 绕过（TCP 853）在局域网 DNS 接管时独立生效（关闭代理同样有效）；防 QUIC 绕过（UDP 443）仅在开启透明代理分流时生效。
              </small>
              <Toggle
                label={t.dnsAntiDOT}
                checked={cfg.anti_dot}
                disabled={action.busy}
                onChange={(e) => edit({ anti_dot: e.currentTarget.checked })}
              />
              {cfg.anti_dot && !dnsCaptured && !safe && (
                <small class="muted">当前使用原厂默认 DNS（未接管局域网 DNS），开启 DNS 优选、去广告或内网域名后防 DoT 绕过自动生效。</small>
              )}
              <Toggle
                label={t.dnsQuic}
                checked={cfg.quic_reject}
                disabled={action.busy}
                onChange={(e) => edit({ quic_reject: e.currentTarget.checked })}
              />
              {cfg.quic_reject && !proxyCaptured && !safe && (
                <small class="muted">当前代理分流未开启，防 QUIC 绕过暂未激活；开启智能代理或全流量代理后自动生效。</small>
              )}
            </div>
          )

          if (!isOn) {
            return (
              <div class="stack">
                {safe && (
                  <div class="hint amber" role="note">
                    安全模式中，局域网 DNS 接管已暂停；退出安全模式后自动恢复。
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
                            : activeScope === 'core_hybrid'
                              ? '代理核心托管'
                              : activeScope === 'local_resolver'
                                ? '本地解析器运行中'
                                : '原厂直通'}
                      </Badge>
                    </div>
                    <small>
                      {activeScope === 'stock'
                        ? `当前使用原厂默认 DNS（${stockAddr}，未接管局域网 DNS，零额外劫持）；开启 DNS 优选、广告过滤或添加内网域名后自动启用本地接管。`
                        : activeScope === 'local_resolver'
                          ? `DNS 优选已关闭，当前上游沿用原厂默认 DNS（${stockAddr}）；本地 DNS 解析器 :1054 仍独立接管局域网 DNS 以支持去广告或内网域名。`
                          : `DNS 优选已关闭，当前沿用原厂 / 运营商本地 DNS（${stockAddr}），最稳定、零额外开销。`}
                    </small>
                  </div>
                  <Button
                    kind="primary"
                    icon={<Zap />}
                    busy={probe.busy}
                    disabled={action.busy}
                    onClick={() => probe.run(() => runProbe(true, true))}
                  >
                    开启并测速优选
                  </Button>
                </div>
                {antiBypassSection}
                <Failure error={probe.error} />
                <Failure error={action.error} />
                {dirty && (
                  <div class="unsaved-bar dirty">
                    <small class="amber">
                      {switchingToStock
                        ? '已切换为原厂默认 DNS，点击「保存并应用」后生效。'
                        : '防绕过保护设置已修改，点击「保存并应用」后生效。'}
                    </small>
                    <div class="actions">
                      <Button disabled={action.busy} onClick={() => setDraft(undefined)}>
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
                  安全模式中，局域网 DNS 接管已暂停；退出安全模式后自动恢复。
                </div>
              )}
              {!safe && !dnsCaptured && view.config.upstreams.length > 0 && (
                <div class="hint amber" role="note">
                  本地 DNS 解析器暂未接管局域网 DNS，请检查服务状态或运行一键网络体检。
                </div>
              )}
              <div class="dns-head">
                <Metric
                  label={t.dnsStrategy}
                  value={strategies.find((s) => s.id === cfg.strategy)?.label || cfg.strategy}
                />
                {isCoreHybrid ? (
                  <Metric
                    label="解析与缓存"
                    value={
                      <>
                        代理服务托管
                        <small class="muted">
                          {cacheTotal > 0
                            ? `直连去广告缓存命中 ${okRate(view.cache.hit_rate)} (${count(view.cache.entries)} / ${count(view.cache.capacity)})`
                            : '本地 DNS 解析器服务直连去广告设备'}
                        </small>
                      </>
                    }
                  />
                ) : (
                  <Metric
                    label={t.dnsCacheHit}
                    value={
                      !cfg.cache_enabled ? (
                        '已关闭'
                      ) : cacheTotal === 0 ? (
                        <>
                          等待查询
                          <small class="muted">
                            {count(view.cache.entries)} / {count(view.cache.capacity)}
                          </small>
                        </>
                      ) : (
                        <>
                          {okRate(view.cache.hit_rate)}
                          <small class="muted">
                            {count(view.cache.entries)} / {count(view.cache.capacity)}
                          </small>
                        </>
                      )
                    }
                  />
                )}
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
                {activeScope === 'core_hybrid'
                  ? '代理核心协同解析（智能设备走代理分流，直连/去广告设备走本地解析器 :1054）。'
                  : activeScope === 'local_resolver'
                    ? `本地 DNS 解析器 :1054 独立接管局域网 DNS（无需开启代理，TCP/UDP 保持原厂硬件直连；国内加密 DNS、缓存、定时优选与内网域名均独立生效；原厂备用 ${stockAddr}）。`
                    : '当前使用原厂默认 DNS（未接管局域网 DNS，零额外劫持）；开启 DNS 优选、广告过滤或添加内网域名后自动启用本地接管。'}
              </small>

              {proxyReady && (
                <div class="dns-overseas-bar">
                  <Toggle
                    label={t.dnsAntiPollution}
                    checked={cfg.anti_pollution}
                    disabled={action.busy || probe.busy}
                    onChange={(e) => toggleOverseas(e.currentTarget.checked)}
                  />
                  <small class="muted">{t.dnsAntiPollutionHint}</small>
                  {capNote && <small class="amber">{capNote}</small>}
                </div>
              )}

              {showNoProxyNotice && (
                <div class="hint dns-info" role="note">
                  <Info />
                  <span>海外防污染 DNS 需要开启代理分流并选中可用节点；国内加密 DNS、本地缓存与定时优选在关闭代理时同样独立生效。</span>
                </div>
              )}
              <Failure error={probe.error} />

              {probeResult && (
                <div class="inset dns-probe-bar" role="status">
                  <div class="stack tight">
                    <div class="row wrap">
                      <b>
                        测速完成（共 {probeCount} 个{!probeProxyReady || hiddenSkippedOverseas ? '国内' : ''}候选）
                      </b>
                      <Badge tone={dirty ? 'amber' : isTweaked ? 'teal' : 'blue'}>
                        {dirty ? (isTweaked ? '待保存 · 已自定义' : '待保存 · 推荐组合') : isTweaked ? '已自定义组合' : '已自动勾选最优组合'}
                      </Badge>
                    </div>
                    <small class="muted">
                      {isTweaked
                        ? '已按你的选择调整组合，点击「保存并应用」生效，也可打开服务器库查看全部实测延迟。'
                        : '已自动勾选最优组合并填入下方列表，点击「保存并应用」生效，也可打开服务器库自由挑选。'}
                    </small>
                    {(!probeProxyReady || hiddenSkippedOverseas) && <small class="muted">{noProxyOverseasHint}</small>}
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
                          setDraft(recommendedUdpCfg)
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
                          setDraft(recommendedCfg)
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

              <div class="dns-table" role="table" aria-label={t.dnsUpstreams}>
                <div class="dns-row dns-row-head" role="row">
                  <span role="columnheader">{t.dnsUpstreams}</span>
                  <span role="columnheader">{t.dnsRole}</span>
                  <span role="columnheader">{t.dnsLatency}</span>
                  <span role="columnheader">{t.dnsSuccess}</span>
                  <span role="columnheader">{t.operation}</span>
                </div>
                {rows.map((u) => {
                  const h = health.get(u.id)
                  const m = measured[u.id] || measured[u.address]
                  const preset = presetByKey.get(u.id) || presetByKey.get(u.address)
                  const proto = inferProtocol(u.address, preset?.protocol)
                  const status = statusOf(u, cfg.anti_pollution, proxyReady, h, m)
                  const rtt = m?.ok ? m.rtt_ms : h?.ewma_ms
                  return (
                    <div class="dns-row" role="row" key={u.id}>
                      <div class="shrink dns-main">
                        <b>{u.name || u.id}</b>
                        <small class="truncate">{u.address}</small>
                        {m?.skipped ? (
                          <small class="muted">代理未就绪（已跳过海外测速）</small>
                        ) : m && !m.ok ? (
                          <small class="red">{m.error || t.dnsProbeFailed}</small>
                        ) : null}
                      </div>
                      <div class="dns-meta">
                        <Badge tone={u.role === 'overseas' ? 'violet' : proto === 'udp' ? 'blue' : 'teal'}>
                          {u.role === 'overseas' ? t.dnsOverseas : `国内 · ${protoLabel(proto)}`}
                        </Badge>
                        <span class="dns-latency">
                          {m?.skipped ? (
                            <span class="muted">—</span>
                          ) : m?.ok && m.via_proxy ? (
                            `经代理 · ${Math.round(m.rtt_ms)} ms`
                          ) : (
                            <>
                              {latency(rtt)}
                              {m?.ok && h?.ewma_ms ? <small class="muted"> · 平均 {latency(h.ewma_ms)}</small> : null}
                            </>
                          )}
                        </span>
                        <span class="dns-success">
                          <Badge tone={status.tone}>{status.label}</Badge>
                          {h && h.queries > 0 && u.role !== 'overseas' && (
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
                    </div>
                    <div class="dns-meta">
                      <Badge tone="muted">{hasActiveDomestic ? '本地基准 · 备用' : '本地基准'}</Badge>
                      <span class="dns-latency">{latency(stockRtt)}</span>
                      <span class="dns-success">
                        <Badge tone={stockHealth?.tripped || (!dnsCaptured && !dirty) ? 'amber' : hasActiveDomestic ? 'teal' : 'green'}>
                          {stockHealth?.tripped ? '异常冷却' : !dnsCaptured ? (dirty ? '保存后生效' : '未接管') : hasActiveDomestic ? '备用就绪' : '当前生效'}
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
              {noProxy && !showNoProxyNotice && <small class="muted">{noProxyOverseasHint}</small>}
              {adding && <AddUpstream noProxy={noProxy} close={() => setAdding(false)} save={add} />}
              {picking && (
                <PresetPickerModal
                  presets={view.presets}
                  selected={selectedKeys}
                  totalCount={rows.length}
                  measured={measured}
                  probeResult={probeResult}
                  probeBusy={probe.busy}
                  probeError={probe.error}
                  actionBusy={action.busy}
                  dirty={dirty}
                  noProxy={noProxy}
                  hasFastest={!!recommendedCfg}
                  hasFastestUdp={!!recommendedUdpCfg}
                  onProbe={() => void probe.run(() => runProbe(false, false))}
                  onPickFastest={() => {
                    if (!recommendedCfg) return
                    setCapNote('')
                    setDraft(recommendedCfg)
                  }}
                  onPickFastestUdp={() => {
                    if (!recommendedUdpCfg) return
                    setCapNote('')
                    setDraft(recommendedUdpCfg)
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
                const summaryTone =
                  view.last_auto_apply_status === 'applied'
                    ? 'green'
                    : view.last_auto_apply_status === 'failed'
                      ? 'amber'
                      : 'muted'
                const stamps = [
                  view.last_auto_probe_at ? `${t.dnsAutoProbeLastCheck} ${time(view.last_auto_probe_at)}` : '',
                  view.last_auto_apply_at ? `${t.dnsAutoProbeLastApply} ${time(view.last_auto_apply_at)}` : '',
                  autoHours > 0 && view.next_auto_probe_at ? `${t.dnsAutoProbeNextCheck} ${time(view.next_auto_probe_at)}` : '',
                ].filter(Boolean)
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
                    {(view.last_auto_apply_summary || stamps.length > 0) && (
                      <div class="dns-autoprobe-meta">
                        {view.last_auto_apply_summary && (
                          <small class={summaryTone}>{view.last_auto_apply_summary}</small>
                        )}
                        {stamps.length > 0 && <small class="muted">{stamps.join(' · ')}</small>}
                      </div>
                    )}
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
                            value={cfg.min_ttl}
                            onInput={(e) => {
                              const v = e.currentTarget.valueAsNumber
                              if (Number.isFinite(v)) edit({ min_ttl: v })
                            }}
                          />
                        </label>
                        <label>
                          {t.dnsMaxTTL}
                          <input
                            type="number"
                            min={30}
                            max={86400}
                            value={cfg.max_ttl}
                            onInput={(e) => {
                              const v = e.currentTarget.valueAsNumber
                              if (Number.isFinite(v)) edit({ max_ttl: v })
                            }}
                          />
                        </label>
                        <label>
                          {t.dnsCacheSize}
                          <input
                            type="number"
                            min={256}
                            max={data?.cache_ceiling || 8192}
                            step={256}
                            value={cfg.cache_size}
                            onInput={(e) => {
                              const v = e.currentTarget.valueAsNumber
                              if (Number.isFinite(v)) edit({ cache_size: v })
                            }}
                          />
                        </label>
                      </div>
                    )}
                  </div>
                )}
              </details>

              {antiBypassSection}
              <Failure error={action.error} />
              <div class={`unsaved-bar ${dirty ? 'dirty' : ''}`}>
                <small class={dirty ? 'amber' : 'muted'}>
                  {dirty
                    ? '配置已修改，点击「保存并应用」后生效（切换标签会放弃未保存修改）。'
                    : safe
                      ? '配置已保存，退出安全模式后自动恢复生效。'
                      : dnsCaptured
                        ? '当前配置已生效。'
                        : '配置已保存，本地 DNS 解析器启动后自动生效。'}
                </small>
                <div class="actions">
                  <Button
                    disabled={!dirty || action.busy}
                    onClick={() => {
                      setCapNote('')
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
          setErr('请输入有效域名（如 nas.lan，仅限字母、数字、连字符和点）。')
          return
        }
        if (!isValidHostIP(cleanIP)) {
          setErr('请输入有效的局域网 IPv4 / IPv6 地址（如 192.168.5.10）。')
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
          placeholder="192.168.5.10"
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
                安全模式中，局域网 DNS 接管已暂停；退出安全模式后内网域名自动恢复生效。
              </div>
            ) : (
              anyEnabled && !dnsCaptured && (
                <div class="hint amber" role="note">
                  当前未检测到本地 DNS 接管，请检查本地 DNS 解析器状态。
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
