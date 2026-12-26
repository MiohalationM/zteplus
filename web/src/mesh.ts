import type { MeshNode, MeshTopology } from './model'

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/

export function formatMeshSpeed(mbps?: number): string {
  if (!mbps || !Number.isFinite(mbps) || mbps <= 0) return ''
  if (mbps >= 1000) {
    const g = mbps / 1000
    return `${Number.isInteger(g) ? g : Number(g.toFixed(1))}G`
  }
  return `${Math.round(mbps)}M`
}

export function formatMeshBackhaul(node: Pick<MeshNode, 'online' | 'backhaul' | 'port_label' | 'interface' | 'band' | 'rssi_dbm' | 'link_mbps' | 'model' | 'name'>): string {
  if (!node.online) {
    return node.model && node.model !== node.name ? `已离线 · ${node.model}` : '已离线'
  }
  const rate = formatMeshSpeed(node.link_mbps)
  if (node.backhaul === 'wireless') {
    const parts = [
      node.band ? `无线 ${node.band}` : '无线回程',
      node.rssi_dbm && node.rssi_dbm < 0 ? `${node.rssi_dbm} dBm` : '',
      rate,
    ].filter(Boolean)
    return parts.join(' · ')
  }
  if (node.backhaul === 'wired') {
    const port = node.port_label || node.interface || ''
    const parts = ['有线', port, rate].filter(Boolean)
    return parts.join(' · ')
  }
  return rate || node.model || '已连接'
}

export function formatMeshSummary(mesh?: MeshTopology): { text: string; tone: 'ok' | 'warn' | 'muted' } {
  if (!mesh || !mesh.total_count) return { text: '', tone: 'muted' }
  if (mesh.online_count === mesh.total_count) {
    return { text: `${mesh.online_count} 台在线`, tone: 'ok' }
  }
  return { text: `${mesh.online_count}/${mesh.total_count} 在线`, tone: 'warn' }
}

export function meshAdminURL(ip?: string): string {
  const s = (ip || '').trim()
  if (!IPV4_RE.test(s)) return ''
  const octets = s.split('.').map(Number)
  if (octets.some((n) => n < 0 || n > 255)) return ''
  if (octets[0] === 0 || octets[0] === 127) return ''
  return `http://${s}/`
}

export function computeMiniDeviceLimit(
  routerNaturalHeight: number,
  fixedChromeHeight: number,
  rowHeight: number,
  minRows = 5,
  maxRows = 10,
): number {
  if (!Number.isFinite(routerNaturalHeight) || !Number.isFinite(fixedChromeHeight) || !Number.isFinite(rowHeight) || rowHeight <= 0) {
    return minRows
  }
  const available = routerNaturalHeight - fixedChromeHeight
  if (available <= 0) return minRows
  const fitted = Math.floor((available + rowHeight * 0.25) / rowHeight)
  return Math.max(minRows, Math.min(maxRows, fitted))
}
