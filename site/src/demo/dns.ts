import { MiB, devices, iso, now, type Body, type RequestData } from './household.ts'
import { storage } from './plugins.ts'
const presets = ['awavenue', 'anti_ad', 'adguard_dns', 'oisd_small', 'hagezi_pro', 'hagezi_tif_mini'].map(
  (id, i) => ({
    id,
    hours: 24,
    url: 'https://rules.example/' + id,
    rule_hint: [10920, 89422, 95410, 47896, 194765, 63210][i],
    category: i < 2 ? 'cn' : i > 3 ? 'privacy' : 'global',
  }),
)
const bundles = ['极简', '均衡', '强效'].map((name, i) => {
  const list = [[0], [1, 2], [1, 4, 5]][i].map((k) => presets[k])
  return {
    name,
    id: ['minimal', 'balanced', 'strong'][i],
    description: ['轻量过滤，节省内存', '兼顾中文内容与家庭隐私', '加强追踪和恶意域名过滤'][i],
    preset_ids: list.map((p) => p.id),
    rule_hint: list.reduce((n, p) => n + p.rule_hint, 0),
    recommended: i === 1,
  }
})
const source = (id: string) => {
  const preset = presets.find((p) => p.id === id)!
  return {
    preset: id,
    online: true,
    url: preset.url,
    count: preset.rule_hint,
    bytes: preset.rule_hint * 12,
    exceptions: 130,
    skipped: 0,
    hours: 24,
    disabled: false,
    updated: iso(-1200),
  }
}
const slot = (i: number) => (i ? 'adblock' + (i + 1) : 'adblock')
const batch = (ids: string[]) => Object.fromEntries(ids.slice(0, 16).map((id, i) => [slot(i), source(id)]))
let sources: Record<string, Body> = batch(bundles[1].preset_ids),
  previous: typeof sources | undefined
const settings = { auto_refresh: true, refresh_hours: 24 }
const active = () => Object.values(sources).filter((s) => !s.disabled)
const count = () => active().reduce((n, s) => n + s.count, 0)
const manual: Record<string, string[]> = { whitelist: ['updates.example'], blacklist: ['tracker.example'] }
let enabled = true,
  until = 0,
  blocked = 4889,
  allowed = 29806
const logs: Body[] = []
const upstreams = [
  ['阿里 DNS', 'tls://dns.alidns.com'],
  ['腾讯 DNSPod', 'https://doh.pub/dns-query'],
  ['阿里 DNS', 'https://dns.alidns.com/dns-query'],
  ['腾讯 DNSPod', 'tls://dot.pub'],
  ['阿里 DNS', '223.5.5.5:53'],
].map(([name, address], i) => ({
  id: 'dns-' + i,
  name,
  address,
  role: 'domestic',
  protocol: address.startsWith('tls') ? 'dot' : address.startsWith('https') ? 'doh' : 'udp',
  group: i === 4 ? 'domestic_udp' : 'domestic_encrypted',
  enabled: true,
}))
export const dnsConfig = {
  strategy: 'fastest',
  upstreams: upstreams.slice(0, 2),
  hosts: [{ domain: 'nas.home.arpa', ip: devices[3].ip, enabled: true, note: '家庭 NAS' }],
  stock_fallback: true,
  cache_enabled: true,
  cache_size: 8192,
  min_ttl: 60,
  max_ttl: 86400,
  anti_pollution: false,
  anti_dot: false,
  quic_reject: false,
  auto_probe_hours: 12,
  auto_apply: true,
}
let cache = { entries: 1021, hits: 18425, misses: 7506 }
export function adblock() {
  const paused = until > now()
  return {
    enabled,
    paused,
    paused_until: paused ? new Date(until * 1000).toISOString() : undefined,
    pause_remaining_seconds: Math.max(0, until - now()),
    blocked_today: blocked,
    allowed_today: allowed,
    blocklist_domains: count(),
    whitelist_domains: manual.whitelist.length,
    blacklist_domains: manual.blacklist.length,
    block_mode: 'nxdomain',
    anti_dot: dnsConfig.anti_dot,
    quic_reject: dnsConfig.quic_reject,
    lists: active().map((s) => s.preset || 'custom'),
    smart_running: true,
    real_running: true,
    capture_active: true,
  }
}
function match(domain: string) {
  if (manual.whitelist.includes(domain)) return 'user whitelist'
  if (manual.blacklist.includes(domain)) return 'user blacklist'
  if (count() && /ads|tracking|metrics|tracker/.test(domain)) return 'imported list'
  return ''
}
function queryLog(t: number) {
  const pool = devices.filter((d) => d.online && !d.internet_paused && d.role !== 'direct_clean')
  const d = pool[t % pool.length]
  if (!d) return
  const domains = [
    'media.example',
    'updates.example',
    'ads.example',
    'shop.example',
    'metrics.example',
    'music.example',
    'tracker.example',
    'video.example',
    ...dnsConfig.hosts.filter((h) => h.enabled).map((h) => h.domain),
  ]
  const domain = domains[t % domains.length]
  const filtering = enabled && until <= now() && !d.adblock_bypass
  const reason = filtering ? match(domain) : ''
  const action =
    reason === 'user blacklist' ? 'blacklisted' : reason === 'imported list' ? 'blocked' : 'allowed'
  if (action === 'allowed') allowed++
  else blocked++
  if (dnsConfig.cache_enabled) {
    if (t % 4) cache.hits++
    else {
      cache.misses++
      cache.entries = Math.min(dnsConfig.cache_size, cache.entries + 1)
    }
  }
  logs.unshift({
    time: new Date(t * 1000).toISOString(),
    domain,
    client: d.ip,
    device_mac: d.mac,
    action,
    reason,
    policy: { filtering, action, reason },
    qtype: t % 3 ? 1 : 28,
    rcode: 0,
    elapsed_ms: (t % 19) + 1,
  })
  if (logs.length > 500) logs.pop()
}
for (let i = 119; i >= 0; i--) queryLog(now() - i)
setInterval(() => queryLog(now()), 1000)
let preview: Body = {}
function feed(key: string, b: Body) {
  const a = b.action
  if (a === 'lookup') {
    const reason = match(b.domain)
    return { reason, matches: reason === 'imported list' ? [1] : [], count: reason ? 1 : 0 }
  }
  if (a === 'preview') {
    const n = b.text ? b.text.split('\n').filter(Boolean).length : 2156
    preview = {
      url: b.url,
      count: n,
      bytes: n * 12,
      exceptions: 0,
      skipped: 0,
      hours: 24,
      online: !!b.url,
      updated: iso(),
      preview: crypto.randomUUID(),
    }
    return preview
  }
  if (a && a !== 'undo') previous = structuredClone(sources)
  switch (a) {
    case 'install_batch':
      sources = batch(b.presets)
      break
    case 'install':
      sources[key] = source(b.preset)
      break
    case 'apply':
      sources[key] = preview
      break
    case 'disable':
    case 'enable':
      sources[key].disabled = a === 'disable'
      break
    case 'remove':
      delete sources[key]
      break
    case 'refresh_all':
      for (const s of Object.values(sources)) s.updated = iso()
      break
    case 'refresh':
      sources[key].updated = iso()
      break
    case 'settings':
      settings.auto_refresh = b.auto_refresh ?? settings.auto_refresh
      settings.refresh_hours = b.hours || settings.refresh_hours
      break
    case 'undo':
      if (previous) sources = previous
      previous = undefined
  }
  return {
    sources,
    presets,
    count: count(),
    merged: count(),
    undo: !!previous,
    meta: {
      ...settings,
      bundles,
      max_lists: 16,
      max_rules: 800000,
      max_list_bytes: 12 * MiB,
      merged_rules: count(),
      merged_block: count(),
      merged_allow: manual.whitelist.length,
      flash_used_bytes: count() * 8,
      flash_budget_bytes: 8 * MiB,
      ...storage(),
    },
  }
}
export function dns({ path, method, query, body }: RequestData) {
  if (path.startsWith('/feeds/')) return feed(path.split('/')[2], body)
  if (path === '/dns') {
    if (method === 'PATCH') Object.assign(dnsConfig, body)
    const health = dnsConfig.upstreams.map((s, i) => ({
      ...s,
      queries: 4280,
      errors: 0,
      consecutive_fails: 0,
      ewma_ms: 12 + i * 4,
      last_rtt_ms: 11 + i * 5,
      last_ok: iso(),
      tripped: false,
      success_rate: 1,
    }))
    return {
      config: dnsConfig,
      presets: upstreams,
      upstreams_health: health,
      cache: {
        ...cache,
        capacity: dnsConfig.cache_size,
        hit_rate: cache.hits / (cache.hits + cache.misses || 1),
      },
      cache_ceiling: 32768,
      effective_stock: '192.168.5.1',
      running: true,
      smart_running: true,
      applied_strategy: dnsConfig.strategy,
      resolver_active: true,
      active_scope: 'local_resolver',
      dns_capture_active: true,
    }
  }
  if (path === '/dns/probe') {
    const results = (body.upstreams || upstreams).map((s: Body, i: number) => ({
      ...s,
      ok: true,
      rcode: 0,
      protocol: s.protocol || (/^tls:/.test(s.address) ? 'dot' : /^https:/.test(s.address) ? 'doh' : 'udp'),
      rtt_ms: 8 + ((i + now()) % 11),
      cold_ms: 32 + i,
    }))
    const best = (udp: boolean) =>
      results
        .filter((r: Body) => (r.protocol === 'udp') === udp)
        .sort((a: Body, b: Body) => a.rtt_ms - b.rtt_ms)
        .slice(0, 2)
        .map((s: Body) => s.id)
    return { results, recommended_domestic: best(false), recommended_domestic_udp: best(true) }
  }
  if (path === '/dns/cache/clear') {
    cache = { entries: 0, hits: 0, misses: 0 }
    return { ok: true }
  }
  if (!path.startsWith('/adblock')) return
  const [, , op, domain] = path.split('/')
  if (op === 'logs') {
    if (method === 'DELETE') logs.length = 0
    const device = query.get('device'),
      action = query.get('action')
    return {
      entries: logs
        .filter(
          (l) =>
            (!device || l.device_mac === device) && (!action || action === 'all' || action === l.action),
        )
        .slice(0, Number(query.get('limit')) || 100),
    }
  }
  if (op === 'pause') until = now() + body.minutes * 60
  if (op === 'resume') until = 0
  if (method === 'PATCH') enabled = body.enabled ?? enabled
  if (op === 'manual') return manual
  if (op === 'whitelist' || op === 'blacklist') {
    if (body.domains != null && !Array.isArray(body.domains)) throw new Error('域名列表无效')
    const inputs: string[] = domain ? [decodeURIComponent(domain)] : [...(body.domains ?? [])]
    if (!domain && body.domain != null) inputs.unshift(body.domain)
    const names = new Set(inputs.map((value) => {
      if (typeof value !== 'string') throw new Error('域名无效')
      const name = value.trim().toLowerCase().replace(/^\|\|(.+)\^$/, '$1').replace(/\.$/, '').replace(/^[*+]\./, '')
      if (name.length > 253 || name.split('.').some((label) =>
        !/^[a-z0-9_-]{1,63}$/.test(label) || label.startsWith('-') || label.endsWith('-'),
      )) {
        throw new Error('域名无效')
      }
      return name
    }))
    if (!names.size) throw new Error('请输入域名')
    manual[op] = manual[op].filter((s) => !names.has(s))
    if (method === 'POST') {
      const other = op === 'whitelist' ? 'blacklist' : 'whitelist'
      manual[other] = manual[other].filter((s) => !names.has(s))
      manual[op].push(...names)
    }
    return manual
  }
  return adblock()
}
