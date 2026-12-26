import { ArrowDown, ArrowUp } from 'lucide-preact'
import { useRemote } from './api'
import { PluginFrame } from './rpkg-frame'
import {
  collectDeviceActions,
  deviceActionURL,
  deviceFrame,
  rateRule,
  type DevicePluginAction,
  type QoSState,
} from './deviceLimits'
import type { Device } from './model'
import type { PluginInventory } from './rpkg'
import { Button, Modal, useConsole } from './ui'

export function useDeviceQoS(enabled: boolean) {
  const { status } = useConsole()
  const installed = enabled && (status.plugins?.installed ?? 0) > 0
  const inventory = useRemote<PluginInventory>(installed ? '/rpkg' : null, 30000, { shareCache: true })
  const plugin = inventory.data?.items.find((p) => p.id === 'smart-qos')
  const legacy = /^v?1\.[01]\./.test(plugin?.manifest.version || '')
  const ready = plugin?.running && plugin.web_ui_path && !legacy
  const source = useRemote<QoSState>(ready ? '/rpkg-ui/smart-qos/api/limits' : null, 15000)
  const actions = collectDeviceActions(inventory.data?.items)
  return {
    plugin, legacy, state: source.data, actions,
    error: inventory.error || source.error,
    reload: async () => { await Promise.all([inventory.reload(), source.reload()]) },
  }
}

export function DeviceMetrics({ device, name, down, up, qos, open }: {
  device: Device; name: string; down: string; up: string; qos: ReturnType<typeof useDeviceQoS>; open: () => void
}) {
  const rule = rateRule(qos.state, device.mac)
  const active = rule?.enabled && qos.state?.active && !qos.error
  const rateLabel = (enabled: boolean) => qos.error ? '待核对' : !enabled ? '未启用' : rule?.tcp_limit_state === 'waiting' ? '待确认' : '上限'
  const blocked = rule?.tcp_limit_state === 'limited'
  const failed = rule?.tcp_limit_state === 'unavailable'
  const content = (
    <>
      <span>
        <span><ArrowDown class="blue" />{down}</span>
        {!!rule?.down_limit_mbps && (
          <small>{rateLabel(!!active && qos.state?.mode === 'both')} {rule.down_limit_mbps} Mbps</small>
        )}
      </span>
      <span>
        <span><ArrowUp class="upload" />{up}</span>
        {!!rule?.up_limit_mbps && <small>{rateLabel(!!active && qos.state?.mode !== 'tcp_only')} {rule.up_limit_mbps} Mbps</small>}
      </span>
      <span>
        <span>{device.online ? `${device.conn_count} 条` : '—'}</span>
        {!!rule?.tcp_limit && (
          <small class={blocked || failed ? 'amber' : ''}>
            {failed || qos.error ? '待核对' : blocked ? 'TCP 已达' : active ? 'TCP 上限' : '未启用'} {rule.tcp_limit}
          </small>
        )}
      </span>
    </>
  )
  // Keep the row purely informational when smart-qos is not installed.
  if (!qos.plugin) {
    return <div class="device-metrics">{content}</div>
  }
  const label = `设置「${name}」的限速与连接`
  return (
    <button type="button" class="device-metrics" title={label}
      aria-label={`${label}，下载 ${down}，上传 ${up}，连接数 ${device.online ? device.conn_count : '未知'}`}
      onClick={(e) => { e.stopPropagation(); open() }}>
      {content}
    </button>
  )
}

type QoS = ReturnType<typeof useDeviceQoS>

function qosHint(qos: QoS, mac: string) {
  if (!qos.plugin) return '未安装智能流控插件。'
  if (qos.legacy) return '请将智能流控更新到支持设备上限的版本，旧版仍可从插件面板设置带宽。'
  if (!qos.plugin.running) return '请先启动智能流控插件。'
  if ((!qos.state && qos.error) || !qos.plugin.web_ui_path) return '无法读取上限。请检查插件状态，或更新智能流控及其共享运行时。'
  if (!qos.state) return '正在读取智能流控…'
  if (qos.state.paused) return '智能流控已暂停，请在插件中恢复。'
  if (!qos.state.active) return '请在智能流控中启用流控。只需限制连接时可选择「仅限连接数」。'
  if (rateRule(qos.state, mac)?.enabled === false) return '此设备的规则已停用，请在智能流控中管理。'
  return ''
}

export function DeviceLimitsDialog({ device, name, qos, close }: {
  device: Device; name: string; qos: QoS; close: () => void
}) {
  const { notify, status } = useConsole()
  const hint = qosHint(qos, device.mac)
  const customAction = qos.plugin?.manifest.web_ui?.device_action
  const frameSrc =
    customAction && qos.plugin?.web_ui_path
      ? deviceActionURL({ webUIPath: qos.plugin.web_ui_path, path: customAction.path || '/#mac={mac}' }, device) ||
        deviceFrame(device.mac)
      : deviceFrame(device.mac)
  return (
    <Modal title={customAction?.label || '限速与连接'} close={close} closeOnBackdrop={false}>
      <div class="stack tight">
        <div class="row">
          <b class="truncate">{name}</b>
          <a class="subtle-link push" href={qos.plugin ? '/plugins?ui=smart-qos' : '/plugins'} target="_blank" rel="noopener noreferrer">
            {qos.plugin ? '智能流控' : '插件中心'}
          </a>
        </div>
        <small>{device.mac} · {device.online ? device.ip || '在线' : '离线'}</small>
        {status.wan.dual_wan?.enabled && qos.state?.wan && (
          <small class="amber">双 WAN 仅限制 {qos.state.wan} 出口，TCP 连接数按设备汇总。</small>
        )}
        {!!(parseInt(device.mac.slice(0, 2), 16) & 2) && <small class="amber">可能使用随机 MAC，更换地址后需重新设置。</small>}
      </div>
      {hint ? (
        <div class="inset stack tight">
          <span>{hint}</span>
          <Button onClick={() => void qos.reload()}>重新读取</Button>
        </div>
      ) : (
        <div class="device-limit-frame">
          <PluginFrame src={frameSrc} title="智能流控设备规则" minHeight={180}
            notify={(message, tone) => { notify(message, tone); void qos.reload() }} />
        </div>
      )}
    </Modal>
  )
}

export function DevicePluginActionDialog({
  device,
  name,
  pluginAction,
  close,
}: {
  device: Device
  name: string
  pluginAction: DevicePluginAction
  close: () => void
}) {
  const { notify } = useConsole()
  const src = deviceActionURL(pluginAction, device)
  return (
    <Modal title={pluginAction.label} close={close} closeOnBackdrop={false}>
      <div class="stack tight">
        <div class="row">
          <b class="truncate">{name}</b>
          <a class="subtle-link push" href={`/plugins?ui=${encodeURIComponent(pluginAction.id)}`} target="_blank" rel="noopener noreferrer">
            {pluginAction.name}
          </a>
        </div>
        <small>{device.mac} · {device.online ? device.ip || '在线' : '离线'}</small>
      </div>
      {src ? (
        <div class="device-limit-frame">
          <PluginFrame src={src} title={`${pluginAction.name} · ${pluginAction.label}`} minHeight={180} notify={notify} />
        </div>
      ) : (
        <div class="inset">
          <span>插件页面地址无效。</span>
        </div>
      )}
    </Modal>
  )
}
