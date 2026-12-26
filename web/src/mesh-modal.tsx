import { ArrowUpRight, Router } from 'lucide-preact'
import { formatMeshBackhaul, meshAdminURL } from './mesh'
import type { MeshNode } from './model'
import { Badge, Button, CopyButton, count, Facts, Modal, uptime, type Child } from './ui'

export function MeshNodeModal({ node, close }: { node: MeshNode; close: () => void }) {
  const adminURL = node.online ? meshAdminURL(node.ip) : ''
  const ifaceLabel =
    node.port_label && node.interface && node.port_label !== node.interface
      ? `${node.port_label} (${node.interface})`
      : node.port_label || node.interface || ''
  const rows: [Child, Child][] = []
  if (node.model) rows.push(['设备型号', node.model])
  rows.push([
    '回程链路',
    (node.hops ?? 1) > 1 ? `${formatMeshBackhaul(node)} · 第 ${node.hops} 跳` : formatMeshBackhaul(node),
  ])
  if (node.parent_name && (node.hops ?? 1) > 1) rows.push(['上级节点', node.parent_name])
  if (node.online) rows.push(['挂载终端', `${count(node.client_count)} 台在线`])
  if (node.online && (node.uptime_seconds ?? 0) > 0) rows.push(['在线时长', uptime(node.uptime_seconds!)])
  if (node.ip) {
    rows.push([
      '管理 IP',
      <span class="copy-wrap">
        <span class="mono">{node.ip}</span>
        <CopyButton value={node.ip} label="复制 IP 地址" />
      </span>,
    ])
  }
  if (node.mac) {
    rows.push([
      'MAC 地址',
      <span class="copy-wrap">
        <span class="mono">{node.mac}</span>
        <CopyButton value={node.mac} label="复制 MAC 地址" />
      </span>,
    ])
  }
  if (ifaceLabel) rows.push(['接入端口', ifaceLabel])

  return (
    <Modal title={node.name} close={close}>
      <div class="device-identity">
        <div class="device-glyph" aria-hidden="true">
          <Router />
          <i class={`dot ${node.online ? 'green' : 'muted'}`} />
        </div>
        <div class="shrink">
          <b>{node.model || 'Mesh 子路由'}</b>
          <small>{formatMeshBackhaul(node)}</small>
        </div>
        <Badge tone={node.online ? 'green' : 'amber'}>{node.online ? '在线' : '离线'}</Badge>
      </div>
      <Facts rows={rows} />
      <div class="actions">
        <Button onClick={close}>关闭</Button>
        {adminURL && (
          <a class="btn primary" href={adminURL} target="_blank" rel="noopener noreferrer">
            打开子路由后台
            <ArrowUpRight />
          </a>
        )}
      </div>
    </Modal>
  )
}
