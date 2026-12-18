import { useEffect, useState } from 'preact/hooks'
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  Cpu,
  Cable, Tablet, Watch, HardDrive, Printer, Camera, Lightbulb, Speaker, Network,
  Gamepad2,
  House, Pause, Play,
  Laptop,
  MonitorSmartphone,
  RefreshCw,
  Search,
  Smartphone,
  Tv,
  Wifi,
} from 'lucide-preact'
import { api, useRemote } from './api'
import { isDNSCaptureActive, type Device, type Role } from './model'
import { t } from './i18n'
import { automaticSource, connectionPath, connectionRule, routeLabel, sourceLabel, type SourcePolicy } from './routing'
import {
  Button,
  bytes,
  Card,
  CopyButton,
  Failure,
  Facts,
  Link,
  Modal,
  names,
  Read,
  Save,
  Select,
  Selection,
  speed,
  time,
  Toggle,
  useAction,
  useConsole,
  type Close,
  type SelectGroup,
  type SelectOption,
} from './ui'

interface Vendors {
  conflict: boolean
}
const deviceName = (device: Device) => device.alias || device.hostname || device.vendor || device.ip || device.mac
const isGameConsole = (device: Device) => {
  const hint = `${device.alias || ''} ${device.hostname || ''} ${device.vendor || ''}`
  return !!(device.uu_coexist || /ps[345]|xbox|playstation|nintendo|switch|steam\s*deck|游戏机/i.test(hint))
}

function formatDeviceRoute(route: string, chains?: { label: string }[]) {
  const match = /^ZTEPLUS-R(\d+)$/.exec(route)
  if (match) {
    const label = chains?.[Number(match[1]) - 1]?.label
    if (label) return label
  }
  return routeLabel(route)
}

function DeviceGlyph({ device }: { device: Device }) {
  const hint = `${device.alias || ''} ${device.hostname || ''} ${device.vendor || ''}`
  const Icon =
    device.internal ? Network : /ipad|tablet|matepad|平板/i.test(hint) ? Tablet :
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
              : device.interface?.startsWith('eth') ? Cable : device.interface?.startsWith('wlan') ? Wifi : MonitorSmartphone
  return (
    <div class="device-glyph">
      <Icon />
      <i class={`dot ${device.online ? 'green' : 'muted'}`} />
    </div>
  )
}

type CoreConnection = {
  id?: string
  metadata?: {
    sourceIP?: string
    host?: string
    destinationIP?: string
    destinationPort?: string
    network?: string
  }
  chains?: string[]
  rule?: string
  rulePayload?: string
  upload?: number
  download?: number
  start?: string
}

function DeviceConnections({ device }: { device: Device }) {
  const { status } = useConsole()
  const [open, setOpen] = useState(false)
  const [entries, setEntries] = useState<CoreConnection[]>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [revision, refresh] = useState(0)

  const safe = status.safe_mode || status.recovery.safe_mode
  const cannotInspectReason = safe
    ? '当前处于安全模式，所有设备均使用原厂直连，代理核心无连接记录。'
    : status.mode === 'bypass'
      ? '代理分流已关闭，流量走原厂硬件直连；开启代理后可查看代理连接。'
      : !status.core.running
        ? '代理核心当前未运行，暂时无法查询代理连接。'
        : device.role === 'direct_clean'
          ? '该设备当前为「纯净直连」，所有流量跳过代理核心直接出网，不会出现在代理连接记录中。'
          : device.role === 'adblock_only'
            ? '该设备当前为「直连 + 去广告」，网页与 TCP 连接不经过代理核心（仅 DNS 过滤广告）。'
            : ''

  useEffect(() => {
    const deviceIP = device.ip
    if (!open || !deviceIP || cannotInspectReason) return
    let current = true
    setEntries(undefined)
    setError('')
    setLoading(true)
    void api<{ connections?: CoreConnection[] | null }>('/proxy/outlet','POST',{action:'diagnose',name:deviceIP})
      .then((result) => {
        if (!current) return
        if (!Array.isArray(result.connections)) throw new Error('核心未返回有效的连接列表')
        setEntries(result.connections)
      })
      .catch((reason) => {
        if (current) setError((reason as Error).message)
      })
      .finally(() => {
        if (current) setLoading(false)
      })
    return () => { current = false }
  }, [open, device.ip, cannotInspectReason, revision])

  return (
    <details class="disclosure" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>当前连接诊断</summary>
      {open && (
        <div class="stack tight">
          {cannotInspectReason ? (
            <div class="hint">{cannotInspectReason}</div>
          ) : (
            <>
              <small>
                {status.mode === 'explicit'
                  ? '手动端口代理模式下，仅显示手动配置了代理端口的活动连接。'
                  : '仅显示经过代理核心的 IPv4 活动连接。'}
              </small>
              {!device.ip ? <small>设备当前没有 IPv4 地址，暂时无法匹配连接。</small> : <>
                <div class="row wrap between">
                  <small>{entries ? `当前匹配 ${entries.length} 条（最多 50 条）` : '查询结果仅在本次打开期间显示。'}</small>
                  <Button kind="ghost" icon={<RefreshCw />} disabled={loading} onClick={() => refresh(value => value + 1)}>
                    重新查询
                  </Button>
                </div>
                {loading && <small>正在读取当前连接…</small>}
                <Failure error={error} retry={() => refresh(value => value + 1)} />
                {!loading && !error && entries?.length === 0 && <small>当前没有匹配到活动连接。</small>}
                <div class="manual-rules">
                  {entries?.map((entry, index) => {
                    const metadata = entry.metadata || {}
                    const destination = metadata.host || metadata.destinationIP || '未知目标'
                    return (
                      <div class="item" key={entry.id || `${metadata.sourceIP}-${metadata.destinationIP}-${entry.start}-${index}`}>
                        <div>
                          <b>{destination}{metadata.destinationPort ? `:${metadata.destinationPort}` : ''}</b>
                          <small>{connectionPath(entry)} · {connectionRule(entry)}</small>
                          <small>{metadata.network?.toUpperCase() || '未知协议'} · 上传 {bytes(entry.upload)} · 下载 {bytes(entry.download)}</small>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </>}
            </>
          )}
        </div>
      )}
    </details>
  )
}

type DeviceActionProps = {
  device: Device
  reload: () => Promise<void>
  action: ReturnType<typeof useAction>
}

const pauseDurations = [
  [15, '15 分钟'],
  [30, '30 分钟'],
  [60, '1 小时'],
  [120, '2 小时'],
  [0, '直到手动恢复'],
] as const

function DevicePauseButton({ device, reload, action }: DeviceActionProps) {
  const [confirmPause, askPause] = useState(false)
  const [minutes, duration] = useState<number>(15)
  const modalAction = useAction()
  async function patch(values: Partial<Device> & { pause_minutes?: number }) {
    await api(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', values)
    await reload()
  }
  const save = (values: Partial<Device>, message: string) => action.run(() => patch(values), message)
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
            void save({ internet_paused: false }, '已恢复上网')
          } else {
            modalAction.clear()
            askPause(true)
          }
        }}
      >
        {device.internet_paused ? '恢复上网' : '暂停上网'}
      </Button>
      {confirmPause && (
        <Modal title="暂停上网" close={() => askPause(false)} busy={modalAction.busy}>
          <p>
            暂停「{deviceName(device)}」通过本路由器访问互联网，保留局域网通信。已建立的连接可能延迟断开，可在「已暂停」中随时恢复。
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
                  '已暂停上网',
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

type DeviceOutlets = {
  nodes?: Record<string, { region?: string; disabled?: boolean; source?: string }>
  chains?: { label: string }[]
  device_routes?: Record<string, string>
  policy?: SourcePolicy
  custom: boolean
}
function DeviceRoute({ value, change, active, saved }: { value: string; change: (s:string) => void; active: boolean; saved?: string }) {
  const { status } = useConsole()
  const plan = useRemote<DeviceOutlets>(active ? '/proxy/outlet' : null)
  const nodes = Object.entries(plan.data?.nodes ?? {}).filter(([, q]) => !q.disabled).sort()
  const codes = new Set<string>()
  for (const [name, q] of nodes) {
    if (q.region && automaticSource(name, plan.data?.policy)) codes.add(q.region)
  }
  const chains = (plan.data?.chains ?? []).map((c, i) => ({ id: `ZTEPLUS-R${i + 1}`, label: c.label })).filter(c => c.label)
  const available = active && plan.data && !plan.data.custom
  const missing = value && (!available || !nodes.some(([name]) => name === value) && !chains.some(c => c.id === value) && !codes.has(value.replace(/^region:/, '')))
  const current = saved && saved === value && plan.data?.device_routes?.[saved]
  const safe = status.safe_mode || status.recovery.safe_mode
  const unavailableHint = active && !plan.data
    ? '正在读取出口…'
    : safe
      ? '安全模式中，已暂停设备独立出口。'
      : status.mode === 'bypass'
        ? '代理分流已关闭，流量走原厂硬件直连；开启代理后可设置设备独立出口。'
        : status.mode !== 'hybrid'
          ? '设备独立出口仅在智能代理模式下生效。'
          : !status.core.running
            ? '代理核心未运行，启动核心后可设置独立出口。'
            : plan.data?.custom
              ? '当前使用自定义核心配置，恢复内置托管配置后可设置独立出口。'
              : '独立出口当前不可用。'
  const routeOpts: SelectOption[] = [
    { value: '', label: '跟随智能分流' },
    ...(missing ? [{ value, label: `${formatDeviceRoute(value, plan.data?.chains)}${plan.data ? ' · 暂不可用' : ''}` }] : []),
  ]
  const routeGroups: SelectGroup[] = []
  if (available && codes.size > 0) {
    routeGroups.push({
      label: '按地区自动选点',
      options: [...codes].sort().map(code => ({ value: `region:${code}`, label: routeLabel(`region:${code}`) })),
    })
  }
  if (available && chains.length > 0) {
    routeGroups.push({
      label: '代理链',
      options: chains.map(c => ({ value: c.id, label: c.label })),
    })
  }
  if (available && nodes.length > 0) {
    routeGroups.push({
      label: '固定节点',
      options: nodes.map(([name, q]) => ({ value: name, label: [q.source || sourceLabel(name), routeLabel(name)].filter(Boolean).join(' · ') })),
    })
  }
  return <label>设备出口
    <Select
      aria-label="设备出口"
      value={value}
      disabled={!available && !value}
      options={routeOpts}
      groups={routeGroups}
      onChange={change}
    />
    <Failure error={plan.error} retry={plan.reload} />
    {!available ? (!plan.error && <small>{unavailableHint}</small>) : value ? <>
      <small>该设备的国内外 IPv4 TCP 连接均使用此出口，出口失效时暂停相关连接，其他流量沿用原策略。</small>
      {saved === value && <small class={!current || current === 'REJECT' ? 'amber' : ''}>{!current ? '暂时无法确认实际出口' : current === 'REJECT' ? '暂无可用出口' : `当前选择 · ${chains.find(c => c.id===current)?.label || routeLabel(current)}`}</small>}
    </> : <small>{plan.data && !nodes.length ? '请先在代理分流页导入节点。' : '可为设备指定地区、节点或代理链，最多共用 4 种独立出口。'}</small>}
  </label>
}

function DeviceEditor({ device, close, reload }: Close & { device: Device; reload: () => Promise<void> }) {
  const action = useAction()
  const pauseAction = useAction()
  const { status } = useConsole()
  const [alias, setAlias] = useState(device.alias || '')
  const [role, setRole] = useState(device.role)
  const [route, setRoute] = useState(device.route ?? '')
  const proxyRole = role === 'smart' || role === 'global'
  const [uu, setUU] = useState(device.uu_coexist)
  const [adblockBypass, setAdblockBypass] = useState(device.adblock_bypass)
  const save = (patch: Partial<Device>, message = t.saved) =>
    action.run(
      async () => {
        if (Object.keys(patch).length) await api(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', patch)
        await reload()
      },
      message,
      close,
    )
  return (
    <Modal title={deviceName(device)} close={close} busy={action.busy || pauseAction.busy}>
      <div class="device-identity">
        <DeviceGlyph device={device} />
        <div class="shrink">
          <div class="copy-wrap">
            <b>{device.ip || device.hostname || '—'}</b>
            {device.ip && <CopyButton value={device.ip} label="复制 IP 地址" />}
          </div>
          <div class="copy-wrap">
            <small>{device.mac}{device.vendor && ` · ${device.vendor}`}</small>
            <CopyButton value={device.mac} label="复制 MAC 地址" />
          </div>
        </div>
        <DevicePauseButton device={device} reload={reload} action={pauseAction} />
      </div>
      <Failure error={pauseAction.error} />
      {!!device.pause_until && <small class="amber">预计 {time(new Date(device.pause_until * 1000).toISOString())} 恢复上网</small>}
      <details class="disclosure">
        <summary>{t.connectionInfo}</summary>
        <Facts rows={[
          [t.hostname, device.hostname],
          [t.vendor, device.vendor],
          [t.iface, device.interface],
          ['速率来源', device.rate_source === 'wifi' ? '无线终端实时计数' : device.rate_source === 'port' ? '有线端口实时计数' : device.online ? t.estimate : '—'],
          ['无线下行链路', device.link_mbps ? `${device.link_mbps} Mbps` : undefined],
          ['无线规格', device.wifi_mode],
          ['信号', device.signal_dbm ? `${device.signal_dbm} dBm` : undefined],
          [t.lastSeen, time(device.last_seen)],
          [t.connection, device.conn_count],
        ]} />
      </details>
      <DeviceConnections key={device.mac} device={device} />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          const values = {
            role,
            route: proxyRole ? route : '',
            alias: alias.trim(),
            uu_coexist: role === 'direct_clean' ? uu : false,
            adblock_bypass: proxyRole ? adblockBypass : false,
          }
          const changed = names(values).filter((k) => values[k] !== (device[k] ?? ''))
          void save(Object.fromEntries(changed.map((k) => [k, values[k]])))
        }}
      >
        <label>
          {t.alias}
          <input name="alias" value={alias} onInput={(e) => setAlias(e.currentTarget.value)} placeholder={device.hostname} />
        </label>
        <div class="field-group">
          <span class="field-label">{t.role}</span>
          <div class="choices" role="radiogroup" aria-label={t.role}>
            {names(t.roles)
              .filter((key) => key !== 'global' || device.role === 'global')
              .map((key) => (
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
                    if (next !== 'smart' && next !== 'global') setAdblockBypass(false)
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
          <small class="muted">如设备本身开着独立代理或公司 VPN，且节点不在路由器订阅中，可设为「纯净直连」避免双重代理。</small>
          {isGameConsole(device) && role !== 'direct_clean' && (
            <small class="amber">若这台主机使用网易 UU 路由器加速，建议切换为「纯净直连」，避免与代理分流冲突。</small>
          )}
        </div>
        {proxyRole && <DeviceRoute value={route} saved={device.route} change={setRoute} active={status.mode === 'hybrid' && status.core.running && !status.safe_mode && !status.recovery.safe_mode} />}
        {!proxyRole && device.route && <small>保存后将解除独立出口。</small>}
        {status.safe_mode || status.recovery.safe_mode ? (
          <small class="amber">安全模式中，设备分流与广告过滤策略均已暂停；退出安全模式后自动恢复。</small>
        ) : !status.ipv4_transparent_proxy && isDNSCaptureActive(status) ? (
          <small class="muted">
            代理已关闭，当前「纯净直连」与「跳过去广告」的 DNS / 广告过滤策略仍实时生效；开启代理后自动恢复分流策略。
          </small>
        ) : !status.ipv4_transparent_proxy ? (
          <small class="amber">{t.roleInactive}</small>
        ) : null}
        {proxyRole && (
          <Toggle
            label={t.adSkip}
            checked={adblockBypass}
            onChange={(e) => setAdblockBypass(e.currentTarget.checked)}
          />
        )}
        {role === 'direct_clean' && (
          <label>
            <input
              type="checkbox"
              checked={uu}
              disabled={action.busy}
              onChange={(e) => setUU(e.currentTarget.checked)}
            />
            标记为游戏主机图标
          </label>
        )}
        <Save action={action} />
      </form>
    </Modal>
  )
}

export function DeviceList({ view = 'full' }: { view?: 'full' | 'mini' | 'rank' }) {
  const { status } = useConsole()
  const source = useRemote<{ devices: Device[] | null }>('/devices', 6000)
  const [search, query] = useState('')
  const [filter, select] = useState('all')
  const [sortBy, setSortBy] = useState<'total' | 'down' | 'up'>('total')
  const [selected, edit] = useState<Device>()
  const [resumingMac, setResumingMac] = useState('')
  const resumeAction = useAction()
  const filters = { all: t.all, online: t.online, offline: t.offline, route: '独立出口', paused: '已暂停' }
  const devices = (source.data?.devices || []).filter(d => !d.internal)
  const hasChainRoute = devices.some(d => /^ZTEPLUS-R\d+$/.test(d.route || ''))
  const outlet = useRemote<DeviceOutlets>(
    hasChainRoute && status.core.running && status.mode !== 'bypass' && !status.safe_mode && !status.recovery.safe_mode
      ? '/proxy/outlet'
      : null,
    30000,
  )
  const filterCounts: Record<keyof typeof filters, number> = {
    all: devices.length,
    online: devices.filter(d => d.online).length,
    offline: devices.filter(d => !d.online).length,
    route: devices.filter(d => !!d.route).length,
    paused: devices.filter(d => d.internet_paused).length,
  }
  const filtered = filter !== 'all' || !!search.trim()
  function clearFilters() {
    select('all')
    query('')
  }
  const rows = devices.filter((device) => {
    if (view === 'rank' || (view === 'mini' && filter === 'all')) return device.online
    const found = [device.mac, device.alias, device.hostname, device.ip, device.vendor, device.interface]
      .join(' ')
      .toLowerCase()
      .includes(search.toLowerCase().trim())
    if (!found) return false
    if (filter === 'route') return !!device.route
    if (filter === 'paused') return device.internet_paused
    return filter === 'all' || device.online === (filter === 'online')
  })
  const download = (d: Device) => d.rate_source ? d.rx_bps || 0 : d.rx_bps_est
  const upload = (d: Device) => d.rate_source ? d.tx_bps || 0 : d.tx_bps_est
  const totalRate = (d: Device) => download(d) + upload(d)
  if (view === 'rank') {
    const metric = sortBy === 'down' ? download : sortBy === 'up' ? upload : totalRate
    rows.sort((a, b) => metric(b) - metric(a))
  }
  if (view === 'mini') {
    rows.sort((a, b) => totalRate(b) - totalRate(a))
    rows.splice(5)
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
        ) : undefined
      }
    >
      {view === 'full' && (
        <div class="stack tight">
          <div class="filters" data-allow-during-update="true">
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
            {names(filters).map((key) => (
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
              {filtered && <Button data-allow-during-update="true" onClick={clearFilters}>{t.clearFilters}</Button>}
              {view === 'mini' && <Link page="devices">{t.seeAll}</Link>}
            </div>
          ) : (
            <div>
              <div class="device-row row-label">
                <span>{t.device}</span>
                <span>{t.role}</span>
                <span>
                  {t.download}
                </span>
                <span>
                  {t.upload}
                </span>
              </div>
              {rows.map((device) => (
                <div
                  key={device.mac}
                  class="device-row"
                  role="button"
                  tabIndex={0}
                  style={{ cursor: 'pointer' }}
                  onClick={() => edit(device)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      edit(device)
                    }
                  }}
                >
                  <div class="row">
                    <DeviceGlyph device={device} />
                    <div class="shrink">
                      <b class="truncate">{device.internet_paused && <span class="red">已暂停 · </span>}{deviceName(device)}</b>
                      <small class="truncate">
                        {[
                          device.ip || device.mac,
                          device.vendor && device.vendor !== deviceName(device) ? device.vendor : '',
                          device.rate_source === 'port' ? `${device.interface} 端口` : device.interface,
                        ]
                          .filter(Boolean)
                          .join(' · ')}{' '}
                      </small>
                    </div>
                  </div>
                  <div class="role row wrap">
                    <span class="truncate">{device.route ? formatDeviceRoute(device.route, outlet.data?.chains) : t.roles[device.role] || device.role}</span>
                    {view === 'full' && device.internet_paused && (
                      <Button
                        kind="ghost"
                        class="inline-btn"
                        icon={<Play />}
                        busy={resumingMac === device.mac}
                        disabled={resumeAction.busy}
                        onClick={(e) => {
                          e.stopPropagation()
                          setResumingMac(device.mac)
                          void resumeAction.run(
                            async () => {
                              try {
                                await api(`/devices/${encodeURIComponent(device.mac)}`, 'PATCH', { internet_paused: false })
                                await source.reload()
                              } finally {
                                setResumingMac('')
                              }
                            },
                            '已恢复上网',
                          )
                        }}
                      >
                        恢复上网
                      </Button>
                    )}
                  </div>
                  <span>
                    <ArrowDown class="blue" />
                    {!device.online ? '—' : device.rate_source ? speed(device.rx_bps || 0) : `≈${speed(device.rx_bps_est)}`}
                  </span>
                  <span>
                    <ArrowUp class="upload" />
                    {!device.online ? '—' : `${device.rate_source ? '' : '≈'}${speed(upload(device))}`}
                  </span>
                  <ChevronRight class="muted" />
                </div>
              ))}
              <Failure error={resumeAction.error} />
              <div class="device-foot">
                <small>{t.estimateHelp}</small>
                {view === 'mini' && <Link page="devices">{t.seeAll}</Link>}
              </div>
            </div>
          )
        }
      </Read>
      {selected && <DeviceEditor device={devices.find(d => d.mac === selected.mac) || selected} close={() => edit(undefined)} reload={source.reload} />}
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
