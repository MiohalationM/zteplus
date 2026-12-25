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
