import type { DualWANInfo, Rate, WANInterface } from './model'

export function dualWanModeLabel(info?: DualWANInfo): string {
  if (!info?.enabled) return ''
  switch (info.mode) {
    case 'load_balance':
      return info.ratio ? `双 WAN · 负载均衡 ${info.ratio}` : '双 WAN · 负载均衡'
    case 'policy_bind': {
      const n = info.bound_ips?.length || 0
      return n > 0 ? `双 WAN · 策略分流（${n} 设备）` : '双 WAN · 策略分流'
    }
    case 'failover':
      return '双 WAN · 主备'
    default:
      return '双 WAN'
  }
}

export function wanSharePercent(w: Pick<WANInterface, 'rx_bps' | 'tx_bps'>, totalBps: number): number {
  if (!Number.isFinite(totalBps) || totalBps <= 0) return 0
  const bps = Math.max(0, w.rx_bps) + Math.max(0, w.tx_bps)
  return Math.max(0, Math.min(100, Math.round((bps / totalBps) * 100)))
}

export type WANStatsScope = 'total' | 'daily'

export function wanTrafficBytes(
  w: Pick<WANInterface, 'rx_bytes_total' | 'tx_bytes_total' | 'daily_rx_bytes' | 'daily_tx_bytes'>,
  scope: WANStatsScope,
): { rx: number; tx: number; total: number } {
  const rx = Math.max(0, Number(scope === 'daily' ? w.daily_rx_bytes : w.rx_bytes_total) || 0)
  const tx = Math.max(0, Number(scope === 'daily' ? w.daily_tx_bytes : w.tx_bytes_total) || 0)
  return { rx, tx, total: rx + tx }
}

// Compute integer traffic share percentages (0..100) for each WAN interface so
// active interfaces always sum cleanly to 100%.
export function wanTrafficShares(
  ifaces: Pick<WANInterface, 'id' | 'rx_bytes_total' | 'tx_bytes_total' | 'daily_rx_bytes' | 'daily_tx_bytes'>[],
  scope: WANStatsScope,
): Record<string, number> {
  const out: Record<string, number> = {}
  const totals = ifaces.map((w) => ({ id: w.id, bytes: wanTrafficBytes(w, scope).total }))
  const sum = totals.reduce((acc, item) => acc + item.bytes, 0)
  if (!Number.isFinite(sum) || sum <= 0) {
    for (const item of totals) out[item.id] = 0
    return out
  }
  let assigned = 0
  let maxId = totals[0]?.id ?? ''
  let maxBytes = -1
  for (const item of totals) {
    const pct = Math.round((item.bytes / sum) * 100)
    out[item.id] = pct
    assigned += pct
    if (item.bytes > maxBytes) {
      maxBytes = item.bytes
      maxId = item.id
    }
  }
  if (maxId && assigned !== 100) {
    out[maxId] = Math.max(0, Math.min(100, out[maxId] + (100 - assigned)))
  }
  return out
}

export function wanRoleLabel(role?: string, mode?: string): string {
  if (role === 'primary') return '主线'
  if (role === 'secondary') {
    if (mode === 'policy_bind') return '分流'
    if (mode === 'load_balance') return '副线'
    return '备线'
  }
  return ''
}

export function wanUploadRatio(rxBytes: number, txBytes: number): number | null {
  const rx = Math.max(0, Number(rxBytes) || 0)
  const tx = Math.max(0, Number(txBytes) || 0)
  if (rx <= 0) return tx > 0 ? Infinity : null
  return tx / rx
}

export function projectLiveWanPoints(
  history: Rate[],
  wanView: string,
  wanIDs: string[],
  compareDir: 'rx_bps' | 'tx_bps',
): Rate[] {
  if (wanIDs.length < 2 || wanView === 'all') return history
  if (wanView === 'compare') {
    const [id0, id1] = wanIDs
    return history.map((p) => {
      const w0 = p.wans?.find((w) => w.id === id0)
      const w1 = p.wans?.find((w) => w.id === id1)
      return {
        time: p.time,
        rx_bps: w0 ? w0[compareDir] : 0,
        tx_bps: w1 ? w1[compareDir] : 0,
      }
    })
  }
  return history.map((p) => {
    const w = p.wans?.find((x) => x.id === wanView)
    return { time: p.time, rx_bps: w?.rx_bps ?? 0, tx_bps: w?.tx_bps ?? 0 }
  })
}
