import type { Device, Sample, WAN } from '../../../web/src/model.ts'

export const MiB = 1024 * 1024
export const iso = (offset = 0) => new Date(Date.now() + offset * 1000).toISOString()
export const now = () => Math.floor(Date.now() / 1000)
export const model = '巡天 BE5100 · ZXSLC SR7100'
declare const DEMO_VERSION: string
export const version = DEMO_VERSION
export const boot = now() - 319206
export type Body = Record<string, any>
export type RequestData = { path: string; method: string; body: Body; query: URLSearchParams }
const names = [
  '客厅游戏主机',
  '书房电脑',
  '客厅电视',
  '家庭 NAS',
  '随身手机',
  '阅读平板',
  '智能音箱',
  '卧室空调',
]
const loads = [6, 18, 28, 7, 5, 3, 0.4, 0]
export const devices: (Device & { limit?: number })[] = names.map((alias, i) => {
  const wired = i < 2 || i === 3
  const lanPort = i === 0 ? 1 : i === 1 ? 2 : 3
  return {
    alias,
    icon: i === 7 ? 'smarthome' : undefined,
    mac: '02:00:00:00:00:' + String(i + 10),
    ip: '192.168.5.' + (21 + i),
    hostname: 'home-' + (i + 1),
    interface: wired ? `eth${lanPort}` : i > 5 ? 'wlan0' : 'wlan1',
    connection_type: wired ? 'wired' : 'wifi',
    port_label: wired ? `LAN${lanPort}` : undefined,
    wifi_band: wired ? undefined : i > 5 ? '2.4G' : '5G',
    signal_dbm: wired ? undefined : -42 - i * 3,
    wifi_mode: wired ? undefined : i > 5 ? '802.11n' : '802.11be',
    link_mbps: wired ? 1000 : 866,
    role: i === 0 ? 'direct_clean' : 'adblock_only',
    adblock_bypass: false,
    uu_coexist: i === 0,
    smart_home: i >= 6,
    internet_paused: false,
    online: i !== 7,
    known: true,
    last_seen: iso(i === 7 ? -3600 : 0),
    conn_count: 0,
    rx_bps_est: 0,
    tx_bps_est: 0,
    rx_bytes_est: loads[i] * 125 * MiB,
    tx_bytes_est: loads[i] * 15 * MiB,
    rate_source: wired ? 'port' : 'wifi',
  }
})
function rates(i: number, t: number) {
  const d = devices[i]
  const wave = 1 + 0.37 * Math.sin(t / 6 + i * 2) + 0.19 * Math.cos(t / 2 + i) + 0.28 * Math.sin(t / 21 + i)
  const cap = d.internet_paused || !d.online ? 0 : (d.limit || 2500) * 1e6
  return [
    Math.round(Math.min(cap, loads[i] * wave * 1e6)),
    Math.round(Math.min(cap, loads[i] * (i === 3 ? 0.87 : 0.05) * (2 - wave * 0.8) * 1e6)),
  ]
}
function sample(t: number, advance = false): Sample {
  let rx = 0,
    tx = 0,
    connections = 0
  devices.forEach((d, i) => {
    if (d.pause_until && d.pause_until <= t) {
      d.internet_paused = false
      d.pause_until = 0
    }
    const [down, up] = rates(i, t)
    rx += down
    tx += up
    const count = down ? Math.round(18 + Math.sqrt(down) / 30) : 0
    connections += count
    if (advance) {
      d.rx_bps = d.rx_bps_est = down
      d.tx_bps = d.tx_bps_est = up
      d.rx_bytes_est += Math.floor(down / 8)
      d.tx_bytes_est += Math.floor(up / 8)
      d.conn_count = count
      if (d.online) d.last_seen = iso()
    }
  })
  return {
    time: new Date(t * 1000).toISOString(),
    rx_bps: rx,
    tx_bps: tx,
    cpu_percent: Math.round(8 + rx / 5e6 + Math.sin(t / 4) * 4),
    mem_total_bytes: 512 * MiB,
    mem_available_bytes: Math.round((231 + Math.sin(t / 14) * 7) * MiB),
    conntrack_entries: connections,
  }
}
const live = Array.from({ length: 120 }, (_, i) => sample(now() - 120 + i))
let last = sample(now(), true)
live.push(last)
const liveMinRx = (last.rx_bps / 8) * 60
const liveMinTx = (last.tx_bps / 8) * 60
const history = Array.from({ length: 1440 }, (_, i) => {
  const t = now() - (1440 - i) * 60
  const factor = Math.max(
    0.08,
    Math.min(1, 0.48 + 0.26 * Math.cos(t / 7900) + 0.14 * Math.sin(t / 1300) + 0.08 * Math.cos(t / 240)),
  )
  const blend = i > 1424 ? (i - 1424) / 16 : 0
  const rx = 520e6 * factor * (1 - blend) + liveMinRx * blend
  const tx = 92e6 * factor * (1 - blend) + liveMinTx * blend
  return {
    time: new Date(t * 1000).toISOString(),
    rx_bytes: Math.round(rx),
    tx_bytes: Math.round(tx),
    sampled_seconds: 60,
  }
})
let bucket = {
  time: iso(),
  rx_bytes: Math.floor(last.rx_bps / 8),
  tx_bytes: Math.floor(last.tx_bps / 8),
  sampled_seconds: 1,
}
let wanBreakdownEnabled = false
let deviceTrafficClearedAt = 0
let deviceTrafficWANClearedAt = 0
setInterval(() => {
  last = sample(now(), true)
  live.push(last)
  live.shift()
  bucket.rx_bytes += Math.floor(last.rx_bps / 8)
  bucket.tx_bytes += Math.floor(last.tx_bps / 8)
  if (++bucket.sampled_seconds === 60) {
    history.push(bucket)
    history.shift()
    bucket = { time: iso(), rx_bytes: 0, tx_bytes: 0, sampled_seconds: 0 }
  }
  window.dispatchEvent(new CustomEvent('demo-sample', { detail: last }))
}, 1000)
export function wan(): WAN {
  const total = (key: 'rx_bytes' | 'tx_bytes') => history.reduce((n, p) => n + p[key], bucket[key])
  const down = total('rx_bytes'),
    up = total('tx_bytes')
  return {
    ...last,
    iface: 'ppp0',
    rx_bytes_total: down + 46 * 1024 * MiB,
    tx_bytes_total: up + 8 * 1024 * MiB,
    daily_rx_bytes: down,
    daily_tx_bytes: up,
    upload_download_ratio: up / down,
    pcdn_alert: false,
    pcdn_window_minutes: 30,
    pcdn_ratio_threshold: 3,
    pcdn_min_upload_mib: 500,
  }
}
export function household({ path, body, query }: RequestData) {
  if (path === '/telemetry/live') return { samples: live.slice(-Number(query.get('limit') || 60)) }
  if (path === '/telemetry/history') {
    const n = Number.parseInt(query.get('range') || '') * 60 || 1440
    return { bucket_seconds: 60, points: [...history, bucket].slice(-n) }
  }
  if (path === '/traffic/wan-breakdown') {
    wanBreakdownEnabled = !!body.enabled
    return { supported: true, enabled: wanBreakdownEnabled, active_flows: wanBreakdownEnabled ? 42 : 0 }
  }
  if (path === '/traffic/devices/clear') {
    const scope = String(body.scope || 'all')
    if (scope === 'wan') deviceTrafficWANClearedAt = now()
    else deviceTrafficClearedAt = now()
    return { cleared: devices.length }
  }
  if (path === '/traffic/devices') {
    const days = Math.max(1, Math.min(30, Number(query.get('days') || 7) || 7))
    const today = new Date().toISOString().slice(0, 10)
    const since = new Date(Date.now() - (days - 1) * 86400 * 1000).toISOString().slice(0, 10)
    const scale = Math.min(days, 7) * 0.65
    const rows = deviceTrafficClearedAt
      ? []
      : devices
          .filter((d) => d.rx_bytes_est > 0 || d.tx_bytes_est > 0)
          .map((d, i) => {
            const rx = Math.round(d.rx_bytes_est * scale)
            const tx = Math.round(d.tx_bytes_est * scale * (i === 3 ? 5 : 1))
            const wanFactor = i === 3 ? 0.35 : 0.92
            const wanRx = deviceTrafficWANClearedAt ? 0 : Math.round(rx * wanFactor)
            const wanTx = deviceTrafficWANClearedAt ? 0 : Math.round(tx * wanFactor)
            return {
              mac: d.mac,
              ip: d.ip,
              name: d.alias || d.hostname || d.ip,
              online: d.online,
              rx_bytes: rx,
              tx_bytes: tx,
              total_bytes: rx + tx,
              wan_rx_bytes: wanRx,
              wan_tx_bytes: wanTx,
              upload_ratio: rx > 0 ? tx / rx : tx > 0 ? 999 : 0,
              ignore_high_upload: !!(d as Body).ignore_high_upload,
              possible_local_transfer: i === 3,
              days_active: Math.min(days, 7),
              source: d.rate_source === 'port' ? 'wired' : 'wifi',
            }
          })
    return {
      days,
      since_date: since,
      until_date: today,
      retention_days: 30,
      tracked_days: Math.min(days, 7),
      total_rx_bytes: rows.reduce((s, r) => s + r.rx_bytes, 0),
      total_tx_bytes: rows.reduce((s, r) => s + r.tx_bytes, 0),
      pcdn_ratio_threshold: 0.8,
      pcdn_min_upload_mib: 512,
      export_overdue: false,
      wan_breakdown: { supported: true, enabled: wanBreakdownEnabled, active_flows: wanBreakdownEnabled ? 42 : 0 },
      devices: rows,
    }
  }
  if (path === '/devices') return { devices }
  if (path.startsWith('/devices/')) {
    const d = devices.find((d) => d.mac === decodeURIComponent(path.split('/')[2]))
    if (!d) throw Error('未找到设备')
    Object.assign(d, body)
    if ('internet_paused' in body)
      d.pause_until = d.internet_paused && body.pause_minutes ? now() + 60 * body.pause_minutes : 0
    d.access_ipv4 = d.access_ipv6 = 'applied'
    last = sample(now(), true)
    return d
  }
}
