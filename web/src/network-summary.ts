type Band = {
  band: string
  stations: number
  weak_rssi: number
  rssi_samples: number
  low_snr: number
  snr_samples: number
  min_tx_mbps?: number
  min_rx_mbps?: number
}

export type NetworkSummary = {
  collected_at: string
  ipv4_default_route?: boolean
  ipv6_default_route?: boolean
  ipv6?: { global: boolean; br0_global: boolean; bridge_iface?: string; ula: boolean; link_local: boolean }
  station_links?: { sampled: number; carrier: number }
  dhcp?: { configured_ranges: number; range_addresses: number; observed_in_ranges?: number }
  clock?: { before_build: boolean; sntp_applied: boolean; clamped: boolean }
  band_quality?: Band[]
}

const flag = (v?: boolean) => (v === true ? '有' : v === false ? '未见' : '未知')
const count = (v?: number) => (Number.isSafeInteger(v) && v! >= 0 ? String(v) : '未知')
const rate = (v?: number) => (Number.isFinite(v) && v! > 0 ? v!.toFixed(1) : '—')
const fraction = (n: number, total: number) => (total > 0 ? count(n) + '/' + count(total) : '未知')

// The clipboard and the screen use exactly the same fields. Never copy raw JSON.
export function networkRows(n: NetworkSummary): [string, string][] {
  const d = n.dhcp, s = n.station_links, c = n.clock, v = n.ipv6
  const rows: [string, string][] = [
    ['默认路由', 'IPv4 ' + flag(n.ipv4_default_route) + ' · IPv6 ' + flag(n.ipv6_default_route)],
    ['IPv6 地址', v ? '全局 ' + flag(v.global) + ' · ' + (v.bridge_iface || 'br0') + ' 全局 ' + flag(v.br0_global) + ' · ULA ' + flag(v.ula) + ' · 链路本地 ' + flag(v.link_local) : '未知'],
    ['DHCP 地址池', d ? count(d.configured_ranges) + ' 段共 ' + count(d.range_addresses) + ' 个地址 · 范围内主机表地址 ' + count(d.observed_in_ranges) + ' 个（含可能过期的记录）' : '未读到可核对的地址范围'],
    ['无线客户端接口', s ? '有链路 ' + fraction(s.carrier, s.sampled) + ' · Mesh 节点状态请在原厂页核对' : '未知 · Mesh 节点状态请在原厂页核对'],
    ['ZTEPlus 校时', !c ? '未知' : c.before_build ? '时间早于构建日期，请检查系统时间' : c.sntp_applied ? '最近一次检查已通过 SNTP 调整' : c.clamped ? '已推进至构建时间，尚未确认同步' : '时间未早于构建日期，尚未确认同步'],
  ]
  if (v?.global && n.ipv6_default_route === false)
    rows.push(['建议核对', '已见 IPv6 全局地址，未见通用默认路由。请在原厂页检查 IPv6 上联和路由模式。'])
  if (!n.band_quality?.length) rows.push(['Wi-Fi', '暂无可用终端样本'])
  for (const b of n.band_quality ?? []) {
    const band = ['2.4G', '5G', '6G', 'MLO'].includes(b.band) ? b.band : '频段未知'
    rows.push(['Wi-Fi ' + band, count(b.stations) + ' 个样本 · 弱信号 ' + fraction(b.weak_rssi, b.rssi_samples) +
      ' · 低信噪比 ' + fraction(b.low_snr, b.snr_samples) + ' · 最低收发链路速率 RX/TX ' +
      rate(b.min_rx_mbps) + '/' + rate(b.min_tx_mbps) + ' Mbps'])
  }
  return rows
}
