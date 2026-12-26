import type { Device, Sample, WAN } from '../../../web/src/model.ts'

export const MiB = 1024 * 1024
export const iso = (offset = 0) => new Date(Date.now() + offset * 1000).toISOString()
export const now = () => Math.floor(Date.now() / 1000)
export const model = '巡天 BE5100 · ZXSLC SR7100'
export const version = '2.3.5'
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
export const devices: (Device & { limit?: number })[] = names.map((alias, i) => ({
  alias,
  icon: i === 7 ? 'smarthome' : undefined,
  mac: '02:00:00:00:00:' + String(i + 10),
  ip: '192.168.5.' + (21 + i),
  hostname: 'home-' + (i + 1),
  interface: i < 2 || i === 3 ? 'eth0' : i > 5 ? 'wlan0' : 'wlan1',
  signal_dbm: i === 2 || i >= 4 ? -42 - i * 3 : undefined,
  wifi_mode: i > 5 ? '802.11n' : '802.11be',
  link_mbps: i < 2 ? 1000 : 866,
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
  rate_source: i < 2 || i === 3 ? 'port' : 'wifi',
}))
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
const history = Array.from({ length: 1440 }, (_, i) => {
  const t = now() - (1440 - i) * 60
  const factor = Math.max(
    0.02,
    0.45 + 0.26 * Math.cos(t / 7900) + 0.09 * Math.cos(t / 200) + 0.07 * Math.sin(t / 420),
  )
  return {
    time: new Date(t * 1000).toISOString(),
    rx_bytes: Math.round(23e6 * factor),
    tx_bytes: Math.round(4e6 * factor),
    sampled_seconds: 60,
  }
})
let bucket = { time: iso(), rx_bytes: 0, tx_bytes: 0, sampled_seconds: 0 }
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
