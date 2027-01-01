import { useEffect, useState } from 'preact/hooks'
import { lazy, Suspense } from 'preact/compat'
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  Cpu,
  Cable,
  Tablet,
  Watch,
  HardDrive,
  Printer,
  Camera,
  Lightbulb,
  Speaker,
  Network,
  Gamepad2,
  House,
  Pause,
  Play,
  Laptop,
  MonitorSmartphone,
  RefreshCw,
  Search,
  Smartphone,
  Tv,
  Wifi,
} from 'lucide-preact'
import { api, useRemote } from './api'
import { DeviceLimitsDialog, DeviceMetrics, DevicePluginActionDialog, useDeviceQoS } from './device-limits'
import { hasLimits, rateRule, type DevicePluginAction } from './deviceLimits'
import { initialDeviceAliasDraft, resolveDeviceAliasPatch, resolveDeviceName } from './device-traffic'
import { accessResult, isDNSCaptureActive, type Device, type Role, type StockAliasSyncResult } from './model'
import { deviceConnectionType, formatDeviceLinkLabel, formatMeshSpeed } from './mesh'
import { formatHookLabel } from './rpkg-nav'
import { devicePluginBadges } from './rpkg'
import { t } from './i18n'
import {
  Badge,
  Button,
  Card,
  CopyButton,
  Failure,
  Facts,
  Link,
  Modal,
  names,
  Read,
  Save,
  Selection,
  speed,
  time,
  Toggle,
  uptime,
  useAction,
  useConsole,
  useSpeedUnit,
  type Close,
} from './ui'

interface Vendors {
  conflict: boolean
}
const DeviceDNSHistory = lazy(() => import('./adblock').then((m) => ({ default: m.DeviceDNSHistory })))
const deviceName = resolveDeviceName
const isGameConsole = (device: Device) => {
  const hint = `${device.alias || ''} ${device.stock_alias || ''} ${device.hostname || ''} ${device.vendor || ''}`
  return !!(device.uu_coexist || /ps[345]|xbox|playstation|nintendo|switch|steam\s*deck|游戏机/i.test(hint))
}

const deviceIconOptions = [
  { key: 'phone', label: '手机', Icon: Smartphone },
  { key: 'laptop', label: '电脑', Icon: Laptop },
  { key: 'tablet', label: '平板', Icon: Tablet },
  { key: 'tv', label: '电视', Icon: Tv },
  { key: 'gamepad', label: '游戏机', Icon: Gamepad2 },
  { key: 'nas', label: 'NAS', Icon: HardDrive },
  { key: 'speaker', label: '音箱', Icon: Speaker },
  { key: 'watch', label: '手表', Icon: Watch },
  { key: 'camera', label: '摄像头', Icon: Camera },
  { key: 'light', label: '照明', Icon: Lightbulb },
  { key: 'printer', label: '打印机', Icon: Printer },
  { key: 'smarthome', label: '家居', Icon: House },
  { key: 'iot', label: '传感器', Icon: Cpu },
  { key: 'router', label: '网络', Icon: Network },
  { key: 'wired', label: '有线', Icon: Cable },
  { key: 'wifi', label: '无线', Icon: Wifi },
] as const

const deviceIconMap: Record<string, typeof Smartphone> = Object.fromEntries(
  deviceIconOptions.map(({ key, Icon }) => [key, Icon]),
)

export function inferDeviceIcon(device: Device) {
  const hint = `${device.alias || ''} ${device.stock_alias || ''} ${device.hostname || ''} ${device.vendor || ''}`
  const conn = deviceConnectionType(device)
  return device.internal || device.is_mesh_node ? Network : /ipad|tablet|matepad|平板/i.test(hint) ? Tablet :
    /watch|手表/i.test(hint) ? Watch : /synology|qnap|diskstation|\bnas\b/i.test(hint) ? HardDrive :
    /printer|打印机/i.test(hint) ? Printer : /camera|摄像|ipc[-_]/i.test(hint) ? Camera :
    /yeelink|light|灯/i.test(hint) ? Lightbulb : /speaker|homepod|音箱/i.test(hint) ? Speaker :
    isGameConsole(device)
      ? Gamepad2
      : /tv|电视|mibox/i.test(hint)
        ? Tv
        : device.smart_home ? House : /veth|vcli|lxc|lumi|aqara|chuangmi|mibt|miap|espressif|tasmota|tuya/i.test(hint)
          ? Cpu
          : /phone|ipad|watch|redmi|android|pixel|iphone/i.test(hint)
            ? Smartphone
            : /pc|book|desktop|laptop|asustek|microsoft|windows/i.test(hint)
              ? Laptop
              : conn === 'wifi' ? Wifi : conn === 'wired' ? Cable : MonitorSmartphone
}

function DeviceGlyph({ device }: { device: Device }) {
  const Icon = (device.icon && deviceIconMap[device.icon]) || inferDeviceIcon(device)
  return (
    <div class="device-glyph">
      <Icon />
      <i class={`dot ${device.online ? 'green' : 'muted'}`} />
    </div>
  )
}

type DeviceActionProps = {
  device: Device
  reload: () => Promise<void>
  action: ReturnType<typeof useAction>
  onRequestPause?: () => void
}

const pauseDurations = [
  [15, '15 分钟'],
  [30, '30 分钟'],
  [60, '1 小时'],
  [120, '2 小时'],
  [0, '直到手动恢复'],
] as const

function DevicePauseButton({ device, reload, action, onRequestPause }: DeviceActionProps) {
  const [confirmPause, askPause] = useState(false)
  const [minutes, duration] = useState<number>(15)
  const modalAction = useAction()
  const { notify } = useConsole()
  async function patch(values: Partial<Device> & { pause_minutes?: number }) {
    const result = await api<Device>(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', values)
    notify(accessResult(result))
    await reload()
  }
  return (
    <>
      <Button
        class="push"
        icon={device.internet_paused ? <Play /> : <Pause />}
        busy={action.busy}
        disabled={action.busy}
        kind={device.internet_paused ? 'primary' : ''}
        onClick={() => {
          if (device.internet_paused) {
            void action.run(() => patch({ internet_paused: false }))
          } else if (onRequestPause) {
            onRequestPause()
          } else {
            modalAction.clear()
            askPause(true)
          }
        }}
      >
        {device.internet_paused ? '恢复上网' : '暂停上网'}
      </Button>
      {!onRequestPause && confirmPause && (
        <Modal title="暂停上网" close={() => askPause(false)} busy={modalAction.busy}>
          <p>
            暂停「{deviceName(device)}」的互联网访问，局域网通信不受影响；可随时在「已暂停」中恢复。
          </p>
          <div class="field-group">
            <span class="field-label">暂停时长</span>
            <div class="filter-chips" role="radiogroup" aria-label="暂停时长">
              {pauseDurations.map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  class="filter-chip"
                  role="radio"
                  aria-checked={minutes === val}
                  aria-pressed={minutes === val}
                  disabled={modalAction.busy}
                  onClick={() => duration(val)}
                >
                  {label}
                </button>
              ))}
            </div>
            {!!minutes && <small>临时暂停在服务重启后自动解除。</small>}
          </div>
          <Failure error={modalAction.error} />
          <div class="actions">
            <Button disabled={modalAction.busy} onClick={() => askPause(false)}>
              {t.cancel}
            </Button>
            <Button
              kind="danger"
              busy={modalAction.busy}
              onClick={() =>
                void modalAction.run(
                  () => patch({ internet_paused: true, pause_minutes: minutes }),
                  undefined,
                  () => askPause(false),
                )
              }
            >
              确认暂停
            </Button>
          </div>
        </Modal>
      )}
    </>
  )
}

function DeviceEditor({ device, close, reload, stockWebReady, showLimits, limitsLabel, openLimits, pluginActions, openPluginAction }: Close & {
  device: Device
  reload: () => Promise<void>
  stockWebReady: boolean
  showLimits: boolean
  limitsLabel: string
  openLimits: () => void
  pluginActions: readonly DevicePluginAction[]
  openPluginAction: (act: DevicePluginAction) => void
}) {
  const action = useAction()
  const pauseAction = useAction()
  const { status, reload: reloadStatus, notify } = useConsole()
  const hooks = status?.plugins?.active_hooks ?? []
  const pHooks = device.internal ? [] : devicePluginBadges(device, hooks)
  const [initialAlias] = useState(() => initialDeviceAliasDraft(device))
  const [alias, setAlias] = useState(initialAlias)
  const [syncStock, setSyncStock] = useState(stockWebReady && !device.is_mesh_node)
  const [icon, setIcon] = useState(device.icon || '')
  const [role, setRole] = useState<Role>(device.role)
  const [uu, setUU] = useState(device.uu_coexist)
  const [adblockBypass, setAdblockBypass] = useState(device.adblock_bypass)
  const [ignoreHighUpload, setIgnoreHighUpload] = useState(!!device.ignore_high_upload)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [pausePickerOpen, setPausePickerOpen] = useState(false)
  const [pauseMinutes, setPauseMinutes] = useState<number>(15)
  const allowsBypassToggle = role !== 'direct_clean'
  const roleChoices = names(t.roles).filter(
    (key) => key === 'adblock_only' || key === 'direct_clean' || key === device.role,
  )
  const save = (patch: Partial<Device> & { sync_stock?: boolean }) =>
    action.run(
      async () => {
        let updated: Device | undefined
        if (Object.keys(patch).length) {
          updated = await api<Device>(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', patch)
        }
        await reload()
        if (device.is_mesh_node && 'alias' in patch) {
          await reloadStatus()
        }
        if (updated?.stock_sync_ok === true) {
          notify('已保存并同步到中兴原厂')
        } else if (updated?.stock_sync_ok === false) {
          notify(`本地备注已保存，同步原厂失败：${updated.stock_sync_error || '请检查原厂后台连接'}`)
        } else {
          notify(t.saved)
        }
      },
      undefined,
      close,
    )
  const aliasPreview = alias.trim() !== initialAlias ? alias.trim() : (device.alias || '')
  const previewDevice: Device = { ...device, alias: aliasPreview, icon }
  const AutoIcon = inferDeviceIcon({ ...device, alias: aliasPreview, icon: '' })
  return (
    <Modal title={deviceName(device)} close={close} busy={action.busy || pauseAction.busy}>
      <div class="device-identity">
        <DeviceGlyph device={previewDevice} />
        <div class="shrink">
          <div class="copy-wrap">
            <b>{device.ip || device.hostname || '—'}</b>
            {device.ip && <CopyButton value={device.ip} label="复制 IP 地址" />}
          </div>
          <div class="copy-wrap">
            <small>
              {device.mac}
              {device.vendor && ` · ${device.vendor}`}
            </small>
            <CopyButton value={device.mac} label="复制 MAC 地址" />
          </div>
        </div>
        <DevicePauseButton
          device={device}
          reload={reload}
          action={pauseAction}
          onRequestPause={() => {
            pauseAction.clear()
            setPausePickerOpen((v) => !v)
          }}
        />
      </div>
      {pausePickerOpen && !device.internet_paused && (
        <div class="inset stack tight" role="region" aria-label="暂停上网设置">
          <small>
            暂停「{deviceName(device)}」的互联网访问，局域网通信不受影响；可随时在「已暂停」中恢复。
          </small>
          <div class="field-group">
            <span class="field-label">暂停时长</span>
            <div class="filter-chips" role="radiogroup" aria-label="暂停时长">
              {pauseDurations.map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  class="filter-chip"
                  role="radio"
                  aria-checked={pauseMinutes === val}
                  aria-pressed={pauseMinutes === val}
                  disabled={pauseAction.busy}
                  onClick={() => setPauseMinutes(val)}
                >
                  {label}
                </button>
              ))}
            </div>
            {!!pauseMinutes && <small>临时暂停在服务重启后自动解除。</small>}
          </div>
          <div class="actions">
            <Button disabled={pauseAction.busy} onClick={() => setPausePickerOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              kind="danger"
              busy={pauseAction.busy}
              onClick={() =>
                void pauseAction.run(
                  async () => {
                    const result = await api<Device>(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', {
                      internet_paused: true,
                      pause_minutes: pauseMinutes,
                    })
                    notify(accessResult(result))
                    await reload()
                  },
                  undefined,
                  () => setPausePickerOpen(false),
                )
              }
            >
              确认暂停
            </Button>
          </div>
        </div>
      )}
      <Failure error={pauseAction.error} />
      {!!device.pause_until && (
        <small class="amber">预计 {time(new Date(device.pause_until * 1000).toISOString())} 恢复上网</small>
      )}
      {!device.internal && device.mac && showLimits && (
        <Button class="settings-link" disabled={action.busy || pauseAction.busy} onClick={openLimits}>
          {limitsLabel} <ChevronRight class="push" />
        </Button>
      )}
      {!device.internal && device.mac && pluginActions.map((act) => (
        <Button
          key={act.id}
          class="settings-link"
          disabled={action.busy || pauseAction.busy}
          onClick={() => openPluginAction(act)}
        >
          {act.label} <ChevronRight class="push" />
        </Button>
      ))}
      <details class="disclosure">
        <summary>{t.connectionInfo}</summary>
        {(() => {
          const conn = deviceConnectionType(device)
          const linkSpeed = device.link_mbps
            ? conn === 'wired'
              ? formatMeshSpeed(device.link_mbps) || `${device.link_mbps} Mbps`
              : `${Math.round(device.link_mbps)} Mbps`
            : ''
          const detailRows: [string, string | number][] = []
          if (device.stock_alias) detailRows.push(['原厂备注', device.stock_alias])
          if (device.hostname) detailRows.push([t.hostname, device.hostname])
          if (device.vendor) detailRows.push([t.vendor, device.vendor])
          if (device.ipv6) detailRows.push(['IPv6', device.ipv6])
          if (conn === 'wifi') {
            detailRows.push([
              '连接方式',
              device.is_mesh_node
                ? device.wifi_band
                  ? `无线回程 ${device.wifi_band}`
                  : '无线回程'
                : device.wifi_band
                  ? `Wi-Fi ${device.wifi_band}`
                  : 'Wi-Fi',
            ])
          } else if (conn === 'wired') {
            detailRows.push(['连接方式', device.is_mesh_node ? '有线回程' : '有线连接'])
          }
          if (device.is_mesh_node) {
            detailRows.push(['设备类型', 'Mesh 子路由'])
            detailRows.push(['上级节点', device.mesh_parent || '主路由'])
          } else if (device.mesh_parent) {
            detailRows.push(['接入节点', device.mesh_parent])
          } else if (conn) {
            detailRows.push(['接入节点', '主路由'])
          }
          if (conn === 'wired' && device.port_label) {
            detailRows.push(['物理端口', device.port_label])
          }
          if (linkSpeed) {
            detailRows.push([conn === 'wired' ? '协商速率' : '无线链路速率', linkSpeed])
          }
          if (conn === 'wifi' && device.wifi_mode) {
            detailRows.push(['无线规格', device.wifi_mode])
          }
          if (conn === 'wifi' && device.signal_dbm && device.signal_dbm < 0) {
            detailRows.push(['信号强度', `${device.signal_dbm} dBm`])
          }
          if (device.interface) detailRows.push([t.iface, device.interface])
          if (device.online && device.uptime_seconds && device.uptime_seconds > 0) {
            detailRows.push(['在线时长', uptime(device.uptime_seconds)])
          }
          detailRows.push([
            '速率来源',
            device.rate_source === 'wifi'
              ? '无线终端实时计数'
              : device.rate_source === 'port'
                ? '有线端口实时计数'
                : device.online
                  ? '按公网连接占比估算（非实测）'
                  : '—',
          ])
          detailRows.push([t.lastSeen, time(device.last_seen)])
          detailRows.push([t.connection, device.conn_count])
          if (pHooks.length) {
            detailRows.push(['插件增强', pHooks.map(formatHookLabel).join('；')])
          }
          return <Facts rows={detailRows} />
        })()}
      </details>
      {!device.internal && device.mac && (
        <details class="disclosure" onToggle={(e) => setHistoryOpen(e.currentTarget.open)}>
          <summary>DNS 查询与命中来源</summary>
          {historyOpen && (
            <Suspense fallback={<small>{t.loading}</small>}>
              <DeviceDNSHistory key={device.mac} mac={device.mac} />
            </Suspense>
          )}
        </details>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          const values = {
            role,
            icon,
            uu_coexist: role === 'direct_clean' ? uu : false,
            adblock_bypass: allowsBypassToggle ? adblockBypass : false,
          }
          const changed = names(values).filter((k) => values[k] !== (device[k] ?? ''))
          const patch: Partial<Device> & { sync_stock?: boolean } = Object.fromEntries(changed.map((k) => [k, values[k]]))
          if (ignoreHighUpload !== !!device.ignore_high_upload) {
            patch.ignore_high_upload = ignoreHighUpload
          }
          Object.assign(
            patch,
            resolveDeviceAliasPatch(device, alias, {
              initialAlias,
              stockWebReady,
              syncStock,
            }),
          )
          void save(patch)
        }}
      >
        <label>
          {t.alias}
          <input
            name="alias"
            value={alias}
            onInput={(e) => setAlias(e.currentTarget.value)}
            placeholder={device.stock_alias || device.mesh_name || device.hostname}
          />
          {!device.alias && device.stock_alias ? (
            <small class="muted">已带出原厂备注「{device.stock_alias}」，可直接修改；清空保存仍沿用原厂备注。</small>
          ) : device.alias && (device.stock_alias || device.mesh_name || device.hostname) ? (
            <small class="muted">清空保存可恢复默认名称「{device.stock_alias || device.mesh_name || device.hostname}」。</small>
          ) : null}
        </label>
        {device.is_mesh_node ? (
          <small class="muted">
            子路由支持只读同步原厂名称；本地修改仅在 ZTEPlus 内生效，并自动更新拓扑卡片及下挂设备的上级标签。
          </small>
        ) : stockWebReady ? (
          <label class="row">
            <input
              type="checkbox"
              checked={syncStock}
              disabled={action.busy || !alias.trim()}
              onChange={(e) => setSyncStock(e.currentTarget.checked)}
            />
            <span>保存备注时同时同步到中兴原厂</span>
          </label>
        ) : (
          <small class="muted">
            前往 <a href="/ai">AI 与 MCP</a> 验证保存原厂后台密码后，修改备注可同时同步回中兴原厂（可选择仅保存密码，无需开启 AI 接口）。
          </small>
        )}
        <div class="field-group">
          <span class="field-label">设备图标</span>
          <div class="icon-picker" role="group" aria-label="设备图标">
            <button
              type="button"
              class="icon-pick"
              aria-pressed={icon === ''}
              disabled={action.busy}
              title="按名称自动识别"
              onClick={() => setIcon('')}
            >
              <AutoIcon />
              <span>自动</span>
            </button>
            {deviceIconOptions.map(({ key, label, Icon }) => (
              <button
                key={key}
                type="button"
                class="icon-pick"
                aria-pressed={icon === key}
                disabled={action.busy}
                title={label}
                onClick={() => setIcon(key)}
              >
                <Icon />
                <span>{label}</span>
              </button>
            ))}
          </div>
        </div>
        <div class="field-group">
          <span class="field-label">{t.role}</span>
          <div class="choices" role="radiogroup" aria-label={t.role}>
            {roleChoices.map((key) => (
              <button
                key={key}
                type="button"
                role="radio"
                class="choice"
                aria-checked={role === key}
                aria-pressed={role === key}
                disabled={action.busy}
                onClick={() => {
                  const next = key as Role
                  setRole(next)
                  if (next !== 'direct_clean') setUU(false)
                  if (next === 'direct_clean') setAdblockBypass(false)
                }}
              >
                <div>
                  <b>{t.roles[key]}</b>
                  <small>{t.roleInfo[key]}</small>
                </div>
                {role === key && <Check class="blue" />}
              </button>
            ))}
          </div>
          <small class="muted">
            游戏主机、办公 VPN 或需要原厂 DNS 的设备，可设为「纯净直连」。
          </small>
          {isGameConsole(device) && role !== 'direct_clean' && (
            <small class="amber">若这台主机使用网易 UU 加速器，建议设为「纯净直连」。</small>
          )}
        </div>
        {status.safe_mode || status.recovery.safe_mode ? (
          <small class="amber">安全模式中，域名过滤已暂停；退出安全模式后自动恢复。</small>
        ) : isDNSCaptureActive(status) ? (
          <small class="muted">「纯净直连」与「跳过域名过滤」实时生效。</small>
        ) : (
          <small class="amber">{t.roleInactive}</small>
        )}
        {allowsBypassToggle && (
          <Toggle
            label={t.adSkip}
            checked={adblockBypass}
            onChange={(e) => setAdblockBypass(e.currentTarget.checked)}
          />
        )}
        <Toggle
          label="忽略高上传提示（适用于 NAS / 网盘同步等）"
          checked={ignoreHighUpload}
          onChange={(e) => setIgnoreHighUpload(e.currentTarget.checked)}
        />
        {role === 'direct_clean' && (
          <label>
            <input
              type="checkbox"
              checked={uu}
              disabled={action.busy}
              onChange={(e) => setUU(e.currentTarget.checked)}
            />
            游戏主机 / UU 共存豁免（跳过插件转发与本地 DNS）
          </label>
        )}
        <Save action={action} />
      </form>
    </Modal>
  )
}

export function DeviceList({ view = 'full', maxRows = 5 }: { view?: 'full' | 'mini' | 'rank'; maxRows?: number }) {
  const source = useRemote<{ devices: Device[] | null; stock_web_ready?: boolean }>('/devices', 6000)
  const [search, query] = useState('')
  const [filter, select] = useState('all')
  const [sortBy, setSortBy] = useState<'total' | 'down' | 'up'>('total')
  const [selected, edit] = useState<Device>()
  const [limitDevice, setLimitDevice] = useState<Device>()
  const [pluginActionModal, setPluginActionModal] = useState<{ device: Device; actionId: string }>()
  const [confirmSync, setConfirmSync] = useState(false)
  const syncAction = useAction()
  const qos = useDeviceQoS(view === 'full' || !!selected || !!limitDevice || !!pluginActionModal)
  const stockWebReady = !!source.data?.stock_web_ready
  const [resumingMac, setResumingMac] = useState('')
  const currentAction = qos.actions.find(a => a.id === pluginActionModal?.actionId)
  useEffect(() => {
    if (pluginActionModal && !currentAction) setPluginActionModal(undefined)
  }, [pluginActionModal, currentAction])
  const resumeAction = useAction()
  const { notify, status } = useConsole()
  const [speedUnit] = useSpeedUnit()
  const hooks = status?.plugins?.active_hooks ?? []
  const filters = { all: t.all, online: t.online, offline: t.offline, wired: '有线', wifi: '无线', paused: '已暂停', limits: '已设上限' }
  const devices = (source.data?.devices || []).filter((d) => !d.internal)
  const target = limitDevice && (devices.find((d) => d.mac === limitDevice.mac) || { ...limitDevice, online: false })
  const limited = (d: Device) => hasLimits(rateRule(qos.state, d.mac))
  const filterCounts: Record<keyof typeof filters, number> = {
    all: devices.length,
    online: devices.filter((d) => d.online).length,
    offline: devices.filter((d) => !d.online).length,
    wired: devices.filter((d) => deviceConnectionType(d) === 'wired').length,
    wifi: devices.filter((d) => deviceConnectionType(d) === 'wifi').length,
    paused: devices.filter((d) => d.internet_paused).length,
    limits: devices.filter(limited).length,
  }
  const filtered = filter !== 'all' || !!search.trim()
  function clearFilters() {
    select('all')
    query('')
  }
  const rows = devices.filter((device) => {
    if (view === 'rank' || (view === 'mini' && filter === 'all')) return device.online
    const found = [
      device.mac,
      device.alias,
      device.stock_alias,
      device.mesh_name,
      device.hostname,
      device.ip,
      device.vendor,
      device.interface,
      device.port_label,
      device.wifi_band,
      device.mesh_parent,
      formatDeviceLinkLabel(device),
    ]
      .join(' ')
      .toLowerCase()
      .includes(search.toLowerCase().trim())
    if (!found) return false
    if (filter === 'paused') return device.internet_paused
    if (filter === 'limits') return limited(device)
    if (filter === 'wired') return deviceConnectionType(device) === 'wired'
    if (filter === 'wifi') return deviceConnectionType(device) === 'wifi'
    return filter === 'all' || device.online === (filter === 'online')
  })
  const download = (d: Device) => (d.rate_source ? d.rx_bps || 0 : d.rx_bps_est)
  const upload = (d: Device) => (d.rate_source ? d.tx_bps || 0 : d.tx_bps_est)
  const totalRate = (d: Device) => download(d) + upload(d)
  if (view === 'rank') {
    const metric = sortBy === 'down' ? download : sortBy === 'up' ? upload : totalRate
    rows.sort((a, b) => metric(b) - metric(a))
  }
  if (view === 'mini') {
    rows.sort((a, b) => totalRate(b) - totalRate(a))
    rows.splice(Math.max(1, maxRows))
  }
  const titles = { rank: t.ranking, full: t.clients, mini: t.onlineDevices }
  const total = view === 'mini' && !filtered ? filterCounts.online : rows.length
  const sortLabels: Record<typeof sortBy, string> = { total: '总速率', down: t.download, up: t.upload }
  const list = (
    <Card
      class={`device-list list-${view}`}
      title={
        <>
          <MonitorSmartphone class="blue" />
          {titles[view]}
          {source.data && <span class="device-count">{total}</span>}
        </>
      }
      side={
        view === 'rank' ? (
          <div class="row wrap">
            <div class="tabs">
              <Selection value={sortBy} />
              {names(sortLabels).map((key) => (
                <button key={key} aria-pressed={sortBy === key} onClick={() => setSortBy(key)}>
                  {sortLabels[key]}
                </button>
              ))}
            </div>
            <Link page="devices">{t.seeAll}</Link>
          </div>
        ) : view === 'full' ? (
          <Button
            kind="ghost"
            icon={<RefreshCw />}
            disabled={syncAction.busy || !!status.update_pending}
            onClick={() => {
              syncAction.clear()
              setConfirmSync(true)
            }}
          >
            同步原厂备注
          </Button>
        ) : undefined
      }
    >
      {view === 'full' && (
        <div class="stack tight">
          <div class="filters">
            <div class="search">
              <Search />
              <input
                type="search"
                aria-label={t.deviceSearch}
                placeholder={t.deviceSearch}
                value={search}
                onInput={(e) => query(e.currentTarget.value)}
              />
            </div>
          </div>
          <div class="filter-chips" role="group" aria-label={t.device}>
            {names(filters).filter((key) => key !== 'limits' || !!qos.state || filter === key).map((key) => (
              <button
                key={key}
                type="button"
                class={`filter-chip ${key === 'paused' && filterCounts.paused > 0 ? 'warn' : ''}`}
                aria-pressed={filter === key}
                onClick={() => select(key)}
              >
                {filters[key]}
                {source.data && <span>{filterCounts[key]}</span>}
              </button>
            ))}
          </div>
        </div>
      )}
      <Read source={source}>
        {() =>
          !rows.length ? (
            <div class="empty">
              {filtered ? t.noMatchingDevices : t.empty}
              {filtered && (
                <Button onClick={clearFilters}>
                  {t.clearFilters}
                </Button>
              )}
              {view === 'mini' && <Link page="devices">{t.seeAll}</Link>}
            </div>
          ) : (
            <div class="device-list-body">
              <div class="device-row row-label">
                <span>{t.device}</span>
                <span>{t.role}</span>
                {view === 'full' ? (
                  <div class="device-metrics">
                    <span>{t.download}</span><span>{t.upload}</span><span>连接数</span>
                  </div>
                ) : <><span>{t.download}</span><span>{t.upload}</span></>}
              </div>
              {rows.map((device) => {
                const pHooks = device.internal ? [] : devicePluginBadges(device, hooks)
                const down = !device.online ? '—' : device.rate_source ? speed(device.rx_bps || 0, speedUnit) : `≈${speed(device.rx_bps_est, speedUnit)}`
                const up = !device.online ? '—' : `${device.rate_source ? '' : '≈'}${speed(upload(device), speedUnit)}`
                return (
                <div
                  key={device.mac}
                  class="device-row"
                  style={{ cursor: 'pointer' }}
                  onClick={() => edit(device)}
                >
                  <button type="button" class="row device-open" title={deviceName(device)}>
                    <DeviceGlyph device={device} />
                    <div class="shrink">
                      <b class="truncate">
                        {device.internet_paused && <span class="red">{accessResult(device)} · </span>}
                        {deviceName(device)}
                      </b>
                      <small class="truncate">
                        {[
                          device.ip || device.mac,
                          device.vendor && device.vendor !== deviceName(device) ? device.vendor : '',
                          formatDeviceLinkLabel(device),
                        ]
                          .filter(Boolean)
                          .join(' · ')}{' '}
                      </small>
                    </div>
                  </button>
                  <div class="role row wrap">
                    <span class="truncate">{t.roles[device.role] || device.role}</span>
                    {device.is_mesh_node && (
                      <Badge tone="muted" title="EasyMesh 子路由节点">子路由</Badge>
                    )}
                    {!!device.ip && (status.wan.dual_wan?.bound_ips?.includes(device.ip) ?? false) && (
                      <Badge tone="ok" title="已按原厂策略绑定走第二 WAN">WAN2</Badge>
                    )}
                    {pHooks.length > 0 && (
                      <Badge
                        tone="violet"
                        title={pHooks.map(formatHookLabel).join('；')}
                      >
                        {view === 'mini'
                          ? `插件${pHooks.length > 1 ? ` +${pHooks.length - 1}` : ''}`
                          : `插件 · ${pHooks[0].name}${pHooks.length > 1 ? ` +${pHooks.length - 1}` : ''}`}
                      </Badge>
                    )}
                    {view === 'full' && device.internet_paused && (
                      <Button
                        kind="ghost"
                        class="inline-btn"
                        icon={<Play />}
                        busy={resumingMac === device.mac}
                        disabled={resumeAction.busy || !!status.update_pending}
                        onClick={(e) => {
                          e.stopPropagation()
                          setResumingMac(device.mac)
                          void resumeAction.run(
                            async () => {
                              try {
                                const result = await api<Device>(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', { internet_paused: false })
                                notify(accessResult(result))
                                await source.reload()
                              } finally {
                                setResumingMac('')
                              }
                            },
                          )
                        }}
                      >
                        恢复上网
                      </Button>
                    )}
                  </div>
                  {view === 'full' ? (
                    <DeviceMetrics device={device} name={deviceName(device)} down={down} up={up}
                      qos={qos} open={() => setLimitDevice(device)} />
                  ) : (
                    <>
                      <span title={device.online && !device.rate_source ? t.estimateRateTitle : undefined}>
                        <ArrowDown class="blue" />{down}
                      </span>
                      <span title={device.online && !device.rate_source ? t.estimateRateTitle : undefined}>
                        <ArrowUp class="upload" />{up}
                      </span>
                    </>
                  )}
                  <ChevronRight class="muted" />
                </div>
                )
              })}
              <Failure error={resumeAction.error} />
              <div class="device-foot">
                <small>{t.estimateHelp}{view === 'full' && !!qos.plugin && ' 点击速率或连接数设置上限。'}</small>
                {view === 'mini' && <Link page="devices">{t.seeAll}</Link>}
              </div>
            </div>
          )
        }
      </Read>
      {confirmSync && (
        <Modal title="同步原厂备注" close={() => setConfirmSync(false)} busy={syncAction.busy}>
          <p>
            将读取中兴原厂已设置的设备备注，并直接覆盖 ZTEPlus 中对应设备的备注名；原厂未命名的设备保持不变。
          </p>
          <Failure error={syncAction.error} />
          <div class="actions">
            <Button disabled={syncAction.busy} onClick={() => setConfirmSync(false)}>
              {t.cancel}
            </Button>
            <Button
              kind="primary"
              busy={syncAction.busy}
              onClick={() =>
                void syncAction.run(
                  async () => {
                    const res = await api<StockAliasSyncResult>('/devices/sync-stock-aliases', 'POST')
                    await source.reload()
                    notify(
                      res.updated > 0
                        ? `已同步 ${res.updated} 台设备的原厂备注`
                        : res.unchanged > 0
                          ? `原厂备注已是最新（${res.unchanged} 台一致）`
                          : '原厂暂未读取到可同步的自定义备注',
                    )
                  },
                  undefined,
                  () => setConfirmSync(false),
                )
              }
            >
              确认覆盖同步
            </Button>
          </div>
        </Modal>
      )}
      {selected && (
        <DeviceEditor
          key={selected.mac}
          device={devices.find((d) => d.mac === selected.mac) || selected}
          close={() => edit(undefined)}
          reload={source.reload}
          stockWebReady={stockWebReady}
          showLimits={!!qos.plugin}
          limitsLabel={qos.plugin?.manifest.web_ui?.device_action?.label || '限速与连接'}
          openLimits={() => setLimitDevice(selected)}
          pluginActions={qos.actions}
          openPluginAction={(act) => setPluginActionModal({ device: selected, actionId: act.id })}
        />
      )}
      {target && (
        <DeviceLimitsDialog key={target.mac} device={target} name={deviceName(target)}
          qos={qos} close={() => setLimitDevice(undefined)} />
      )}
      {pluginActionModal && currentAction && (
        <DevicePluginActionDialog
          key={`${currentAction.id}:${pluginActionModal.device.mac}`}
          device={devices.find((d) => d.mac === pluginActionModal.device.mac) || { ...pluginActionModal.device, online: false }}
          name={deviceName(devices.find((d) => d.mac === pluginActionModal.device.mac) || pluginActionModal.device)}
          pluginAction={currentAction}
          close={() => setPluginActionModal(undefined)}
        />
      )}
    </Card>
  )
  if (view !== 'full') return list
  return <DevicesWithConflictGuard list={list} />
}

// Only surface a banner when a genuine port conflict with stock game
// accelerators is detected; otherwise stay invisible.
function DevicesWithConflictGuard({ list }: { list: ReturnType<typeof Card> }) {
  const vendors = useRemote<Vendors>('/vendors', 60000)
  if (!vendors.data?.conflict) return list
  return (
    <div class="stack">
      <Failure error={t.conflict} />
      {list}
    </div>
  )
}

export function Devices() {
  return <DeviceList />
}
