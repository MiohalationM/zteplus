import { ArrowUpRight, Router } from 'lucide-preact'
import { useEffect, useState } from 'preact/hooks'
import { api } from './api'
import { initialMeshAliasDraft, isMeshAliasDirty } from './device-traffic'
import { formatMeshBackhaul, meshAdminURL } from './mesh'
import type { MeshNode } from './model'
import { Badge, Button, CopyButton, count, Facts, Failure, Modal, uptime, useAction, useConsole, type Child } from './ui'

export function MeshNodeModal({ node, close }: { node: MeshNode; close: () => void }) {
  const { reload, notify } = useConsole()
  const action = useAction()
  const currentAlias = (node.alias || '').trim()
  const [initialDraft, setInitialDraft] = useState(() => initialMeshAliasDraft(node))
  const [draft, setDraft] = useState(initialDraft)
  useEffect(() => {
    const nextInitial = initialMeshAliasDraft(node)
    setInitialDraft(nextInitial)
    setDraft(nextInitial)
    action.clear()
  }, [node.id, node.alias])

  const nextAlias = draft.trim()
  const dirty = isMeshAliasDirty(node, draft, initialDraft)
  const fallbackName = node.stock_alias || node.stock_name || node.model || node.name
  const adminURL = node.online ? meshAdminURL(node.ip) : ''
  const ifaceLabel =
    node.port_label && node.interface && node.port_label !== node.interface
      ? `${node.port_label} (${node.interface})`
      : node.port_label || node.interface || ''
  const rows: [Child, Child][] = []
  if (node.model) rows.push(['设备型号', node.model])
  if (node.stock_alias && node.stock_alias !== node.name) rows.push(['原厂名称', node.stock_alias])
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

  function submitRename(e: Event) {
    e.preventDefault()
    if (!node.mac || !dirty || action.busy) return
    void action.run(async () => {
      await api(`/devices/${encodeURIComponent(node.mac!)}`, 'PATCH', { alias: nextAlias })
      await reload()
      notify(nextAlias ? '已更新子路由名称' : '已恢复默认名称')
    })
  }

  return (
    <Modal title={node.name} close={close} busy={action.busy}>
      <div class="device-identity">
        <div class="device-glyph" aria-hidden="true">
          <Router />
          <i class={`dot ${node.online ? (node.stock_offline ? 'amber' : 'green') : 'muted'}`} />
        </div>
        <div class="shrink">
          <b>{node.model || 'Mesh 子路由'}</b>
          <small>{formatMeshBackhaul(node)}</small>
        </div>
        <Badge tone={node.online && !node.stock_offline ? 'green' : 'amber'}>
          {node.online ? (node.stock_offline ? '原厂离线' : '在线') : '离线'}
        </Badge>
      </div>
      {node.online && node.stock_offline && (
        <small class="amber">
          原厂后台显示该子路由已离线（仅网络连通），下挂无线设备可能显示为有线；重启主路由或子路由通常可恢复。
        </small>
      )}
      {node.mac && (
        <form class="stack" onSubmit={submitRename}>
          <label>
            节点名称
            <div class="row">
              <input
                name="mesh_alias"
                style={{ flex: 1 }}
                value={draft}
                disabled={action.busy}
                onInput={(e) => setDraft(e.currentTarget.value)}
                placeholder={fallbackName}
              />
              <Button kind="primary" type="submit" style={{ flex: 'none' }} busy={action.busy} disabled={!dirty}>
                {currentAlias && !nextAlias ? '恢复默认' : '保存'}
              </Button>
            </div>
            <small class="muted">
              {currentAlias
                ? `仅在 ZTEPlus 内显示并同步更新下挂设备上级标签；清空保存恢复「${fallbackName}」。`
                : node.stock_alias
                  ? `已带出原厂名称「${node.stock_alias}」，可直接修改；自定义名称仅在 ZTEPlus 内生效，不改写原厂。`
                  : initialDraft
                    ? '已带出当前名称，可直接修改；自定义名称仅在 ZTEPlus 内生效并同步下挂设备上级标签。'
                    : '仅在 ZTEPlus 内自定义显示并同步下挂设备上级标签；原厂名称会自动只读同步。'}
            </small>
          </label>
          <Failure error={action.error} />
        </form>
      )}
      <Facts rows={rows} />
      <div class="actions">
        <Button onClick={close} disabled={action.busy}>关闭</Button>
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
