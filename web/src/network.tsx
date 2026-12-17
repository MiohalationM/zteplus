import { useState } from 'preact/hooks'
import { ChevronDown, ChevronUp, HousePlug, LockKeyhole, Network, Plus, Power, RefreshCw, Settings2, Smartphone, Trash2, Wifi } from 'lucide-preact'
import Plugins from './plugins'
import { api, useRemote } from './api'
import { t } from './i18n'
import type { Adblock, Device, Mode, WAN } from './model'
import {
  Badge,
  Button,
  Card,
  Confirm,
  CopyButton,
  Empty,
  Facts,
  Failure,
  Modal,
  names,
  Password,
  Read,
  Save,
  Select,
  Selection,
  bytes,
  speed,
  time,
  Toggle,
  useAction,
  useConsole,
  type Close,
} from './ui'

interface Target {
  id: string
  name: string
  mac: string
  broadcast: string
  port: number
}
interface Rule {
  id: string
  name: string
  suffix: string
  proto: string
  ports: number[]
  enabled: boolean
}
type Proto = 'both' | 'tcp' | 'udp'
type Kind = 'wol' | 'ipv6'

// Extract the canonical low 64-bit suffix (e.g. "::1a2b:3c4d:5e6f:7890") when a
// user pastes a full IPv6 address (with optional brackets, /prefix, or %zone).
function extractIPv6Suffix(raw: string): string | null {
  let s = raw.trim()
  if (!s) return null
  if (s.startsWith('[') && s.includes(']')) s = s.slice(1, s.indexOf(']'))
  const slash = s.indexOf('/')
  if (slash >= 0) s = s.slice(0, slash)
  const pct = s.indexOf('%')
  if (pct >= 0) s = s.slice(0, pct)
  if (!s.includes(':') || s.includes('.')) return null

  const parts = s.split('::')
  if (parts.length > 2) return null
  const left = parts[0] ? parts[0].split(':') : []
  const right = parts.length === 2 && parts[1] ? parts[1].split(':') : []
  const hex = /^[0-9a-fA-F]{1,4}$/
  if (left.some((g) => !hex.test(g)) || right.some((g) => !hex.test(g))) return null

  let groups: number[]
  if (parts.length === 1) {
    if (left.length !== 8) return null
    groups = left.map((g) => parseInt(g, 16))
  } else {
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    groups = [
      ...left.map((g) => parseInt(g, 16)),
      ...Array<number>(missing).fill(0),
      ...right.map((g) => parseInt(g, 16)),
    ]
  }
  const hasUpper = groups.slice(0, 4).some((g) => g !== 0)
  const low = groups.slice(4)
  const hasLower = low.some((g) => g !== 0)
  if (!hasUpper || !hasLower) return null
  let firstNonZero = 0
  while (firstNonZero < low.length - 1 && low[firstNonZero] === 0) firstNonZero++
  return `::${low
    .slice(firstNonZero)
    .map((g) => g.toString(16))
    .join(':')}`
}

function parsePorts(raw: string): number[] {
  const parts = raw
    .trim()
    .split(/[\s,，]+/)
    .filter(Boolean)
  const ports = [...new Set(parts.map(Number))].sort((a, b) => a - b)
  if (
    ports.length === 0 ||
    ports.length > 15 ||
    parts.some((value) => !/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535)
  ) {
    throw new Error(t.badPorts)
  }
  return ports
}

function normalizeProto(value?: string): Proto {
  if (value === 'tcp' || value === 'udp') return value
  return 'both'
}

function AddWOLModal({ close, reload }: Close & { reload: () => Promise<void> }) {
  const action = useAction()
  // WOL is far easier when the MAC can be copied from an already-known device.
  const devices = useRemote<{ devices: Device[] | null }>('/devices', 0)
  const [name, setName] = useState('')
  const [mac, setMac] = useState('')
  const options = (devices.data?.devices || []).filter((d) => d.mac && !d.internal)
  function fill(nextMac: string) {
    setMac(nextMac)
    const hit = options.find((d) => d.mac === nextMac)
    if (hit) setName(hit.alias || hit.hostname || hit.vendor || hit.ip || nextMac)
  }
  async function save(data: FormData) {
    const fields = Object.fromEntries(data)
    await api('/wol', 'POST', { ...fields, port: Number(fields.port) || 9 })
    await reload()
  }
  return (
    <Modal title={t.addWol} close={close} busy={action.busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          const data = new FormData(e.currentTarget)
          void action.run(() => save(data), t.added, close)
        }}
      >
        {options.length > 0 && (
          <label>
            {t.wolFromDevice}
            <Select
              aria-label={t.wolFromDevice}
              value={mac}
              options={[
                { value: '', label: t.select },
                ...options.map((device) => ({
                  value: device.mac,
                  label: `${device.alias || device.hostname || device.vendor || device.ip || device.mac} · ${device.mac}`,
                })),
              ]}
              onChange={fill}
            />
          </label>
        )}
        <label>
          {t.name}
          <input name="name" maxLength={64} required value={name} onInput={(e) => setName(e.currentTarget.value)} />
        </label>
        <label>
          MAC
          <input name="mac" required spellcheck={false} value={mac} onInput={(e) => setMac(e.currentTarget.value)} />
        </label>
        <details class="disclosure">
          <summary>高级网络参数（可选）</summary>
          <div class="stack tight">
            <label>
              {t.broadcast}
              <input name="broadcast" placeholder="留空自动使用局域网广播地址" spellcheck={false} />
            </label>
            <label>
              {t.ports}
              <input name="port" type="number" min={1} max={65535} defaultValue="9" />
            </label>
            <label>
              {t.deviceId}
              <input name="id" placeholder={t.optional} />
            </label>
          </div>
        </details>
        <Save action={action} label={t.add} />
      </form>
    </Modal>
  )
}

function IPv6RuleModal({
  initial,
  close,
  reload,
}: Close & {
  initial?: Rule
  reload: () => Promise<void>
}) {
  const action = useAction()
  const [name, setName] = useState(initial?.name || '')
  const [suffix, setSuffix] = useState(initial?.suffix || '')
  const [portsText, setPortsText] = useState(initial ? initial.ports.join(', ') : '')
  const [proto, setProto] = useState<Proto>(normalizeProto(initial?.proto))
  const [enabled, setEnabled] = useState(initial ? initial.enabled : true)
  const extracted = extractIPv6Suffix(suffix)

  async function save() {
    const ports = parsePorts(portsText)
    const finalSuffix = extracted || suffix.trim()
    if (!finalSuffix) throw new Error('请输入设备的 IPv6 低 64 位后缀')
    const payload = {
      name: name.trim(),
      suffix: finalSuffix,
      proto,
      ports,
      enabled,
    }
    if (initial) {
      await api(`/ipv6/${encodeURIComponent(initial.id)}`, 'PATCH', payload)
    } else {
      await api('/ipv6', 'POST', payload)
    }
    await reload()
  }

  return (
    <Modal title={initial ? '编辑 IPv6 放行规则' : t.addIPv6} close={close} busy={action.busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void action.run(save, initial ? '放行规则已更新' : t.added, close)
        }}
      >
        <label>
          规则名称 / 备注
          <input
            name="name"
            maxLength={64}
            required
            placeholder="例如：书房 NAS 远程访问"
            value={name}
            disabled={action.busy}
            onInput={(e) => setName(e.currentTarget.value)}
          />
        </label>
        <label>
          设备固定后缀（低 64 位）
          <input
            name="suffix"
            required
            placeholder="::1a2b:3c4d:5e6f:7890（可直接粘贴完整 IPv6 地址）"
            spellcheck={false}
            value={suffix}
            disabled={action.busy}
            onInput={(e) => setSuffix(e.currentTarget.value)}
          />
          <small>支持直接粘贴完整公网 IPv6 地址，将自动提取后半段低 64 位后缀。</small>
        </label>
        {extracted && (
          <div class="row wrap between inset" role="status">
            <small class="shrink">
              已识别完整 IPv6 地址，低 64 位后缀：<code>{extracted}</code>
            </small>
            <Button
              kind="ghost"
              class="inline-btn"
              disabled={action.busy}
              onClick={() => setSuffix(extracted)}
            >
              一键提取后缀
            </Button>
          </div>
        )}
        <label>
          放行端口
          <input
            name="ports"
            placeholder="443, 8443"
            required
            value={portsText}
            disabled={action.busy}
            onInput={(e) => setPortsText(e.currentTarget.value)}
          />
          <small>{t.portsHint}</small>
        </label>
        <div class="field-group">
          <span class="field-label">{t.proto}</span>
          <div class="tabs" role="radiogroup" aria-label={t.proto}>
            <Selection value={proto} />
            {([
              ['both', t.both],
              ['tcp', 'TCP'],
              ['udp', 'UDP'],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                role="radio"
                aria-checked={proto === val}
                aria-pressed={proto === val}
                disabled={action.busy}
                onClick={() => setProto(val)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <Toggle
          label={initial ? '启用此规则' : t.enableRule}
          checked={enabled}
          disabled={action.busy}
          onChange={(e) => setEnabled(e.currentTarget.checked)}
        />
        <Save action={action} label={initial ? t.save : t.add} />
      </form>
    </Modal>
  )
}

function Targets({ kind }: { kind: Kind }) {
  const wol = kind === 'wol'
  const source = useRemote<{ devices?: Target[]; rules?: Rule[] }>(`/${kind}`)
  const [add, open] = useState(false)
  const [editing, setEditing] = useState<Rule>()
  const [selected, select] = useState<Target | Rule>()
  const action = useAction()
  const path = (id: string) => `/${kind}/${encodeURIComponent(id)}`
  return (
    <Card
      title={
        wol ? (
          <>
            <Wifi class="blue" />
            {t.wol}
          </>
        ) : (
          <>
            <Network class="violet" />
            {t.guard}
          </>
        )
      }
      side={
        <Button icon={<Plus />} onClick={() => open(true)}>
          {t.add}
        </Button>
      }
    >
      {!wol && (
        <small>只匹配设备 IPv6 地址的后半段（低 64 位），宽带重拨导致公网前缀变化时放行规则仍自动生效。</small>
      )}
      <Read source={source}>
        {(data) => {
          const rows = (wol ? data.devices : data.rules) || []
          return !rows.length ? (
            <Empty />
          ) : (
            <div>
              {rows.map((row) => (
                <div class="item" key={row.id}>
                  <div class="shrink">
                    <b class="row wrap">
                      <span>{row.name || row.id}</span>
                      {!('mac' in row) && !row.enabled && <Badge tone="muted">{t.disabled}</Badge>}
                    </b>
                    {'mac' in row ? (
                      <small>
                        {row.mac}
                        <br />
                        {row.broadcast ? `${row.broadcast}:${row.port}` : `自动局域网广播 · 端口 ${row.port}`}
                      </small>
                    ) : (
                      <small>
                        <code>{row.suffix}</code> · {row.proto === 'both' ? t.both : row.proto.toUpperCase()}
                        <br />
                        端口：{row.ports.join(', ')}
                      </small>
                    )}
                  </div>
                  {'mac' in row ? (
                    <Button
                      icon={<Power />}
                      disabled={action.busy}
                      onClick={() => void action.run(() => api(`${path(row.id)}/wake`, 'POST'), t.wakeSent)}
                    >
                      {t.wake}
                    </Button>
                  ) : (
                    <>
                      <Toggle
                        label=""
                        aria-label={`${row.enabled ? t.disable : t.enable} ${row.name || row.id}`}
                        checked={row.enabled}
                        disabled={action.busy}
                        onChange={(e) => {
                          const nextEnabled = e.currentTarget.checked
                          void action.run(
                            async () => {
                              await api(path(row.id), 'PATCH', { enabled: nextEnabled })
                              await source.reload()
                            },
                            nextEnabled ? '已启用放行规则' : '已停用放行规则',
                          )
                        }}
                      />
                      <Button
                        class="square"
                        kind="ghost"
                        icon={<Settings2 />}
                        disabled={action.busy}
                        aria-label={`${t.edit} ${row.name || row.id}`}
                        onClick={() => setEditing(row)}
                      />
                    </>
                  )}
                  <Button
                    class="square red"
                    icon={<Trash2 />}
                    kind="ghost"
                    disabled={action.busy}
                    aria-label={`${t.remove} ${row.name || row.id}`}
                    onClick={() => select(row)}
                  />
                </div>
              ))}
            </div>
          )
        }}
      </Read>
      <Failure error={action.error} />
      {add && (wol ? <AddWOLModal close={() => open(false)} reload={source.reload} /> : <IPv6RuleModal close={() => open(false)} reload={source.reload} />)}
      {editing && <IPv6RuleModal key={editing.id} initial={editing} close={() => setEditing(undefined)} reload={source.reload} />}
      {selected && (
        <Confirm
          title={`${t.remove} · ${selected.name}`}
          danger
          close={() => select(undefined)}
          success={t.removed}
          task={async () => {
            await api(path(selected.id), 'DELETE')
            await source.reload()
          }}
        >
          {wol ? t.removeWol : t.removeIPv6}
        </Confirm>
      )}
    </Card>
  )
}

interface BridgeState {
  presence: { macs: string[] | null }
  wan: WAN
  proxy_mode: Mode
  adblock: Adblock
}

interface HATokenStatus {
  configured: boolean
  masked?: string
  token?: string
}

const haActionKeys = names(t.haOps).filter((k) => k !== 'state') as Exclude<keyof typeof t.haOps, 'state'>[]

function Bridge() {
  const { status } = useConsole()
  const tokenRemote = useRemote<HATokenStatus>('/system/ha-token')
  const tokenAction = useAction()
  const action = useAction()
  const [open, setOpen] = useState(false)
  const [confirmDialog, setConfirmDialog] = useState<'rotate' | 'disable'>()
  const [freshToken, setFreshToken] = useState('')
  const [testToken, setTestToken] = useState('')
  const [operation, set] = useState<Exclude<keyof typeof t.haOps, 'state'> | 'verify'>('verify')
  const [haMode, setHaMode] = useState<Mode>(status.mode)
  const [wolMac, setWolMac] = useState('')
  const [current, update] = useState<BridgeState>()
  const wolEnabled = open && operation === 'wol'
  const wolTargets = useRemote<{ devices?: Target[] }>(wolEnabled ? '/wol' : null, 0)
  const lanDevices = useRemote<{ devices?: Device[] | null }>(wolEnabled ? '/devices' : null, 0)
  const wolChoices: { mac: string; label: string }[] = []
  const seenMac = new Set<string>()
  for (const item of wolTargets.data?.devices || []) {
    const key = item.mac.toLowerCase()
    if (!key || seenMac.has(key)) continue
    seenMac.add(key)
    wolChoices.push({ mac: item.mac, label: `${item.name || item.id}（已存唤醒）· ${item.mac}` })
  }
  for (const d of lanDevices.data?.devices || []) {
    const key = (d.mac || '').toLowerCase()
    if (!key || d.internal || seenMac.has(key)) continue
    seenMac.add(key)
    wolChoices.push({ mac: d.mac, label: `${d.alias || d.hostname || d.vendor || d.ip || d.mac} · ${d.mac}` })
  }
  const tokenInfo = tokenRemote.data

  async function generateToken() {
    const res = await api<HATokenStatus>('/system/ha-token', 'POST')
    if (res.token) {
      setFreshToken(res.token)
      setTestToken(res.token)
      setOpen(true)
    }
    await tokenRemote.reload()
  }

  async function disableToken() {
    await api<HATokenStatus>('/system/ha-token', 'DELETE')
    setFreshToken('')
    setTestToken('')
    update(undefined)
    await tokenRemote.reload()
  }

  async function send(data: FormData) {
    update(undefined)
    const token = testToken.trim()
    if (!token) throw new Error('请输入访问令牌')
    if (operation === 'verify') {
      update(await api<BridgeState>('/ha/state', 'GET', undefined, token))
      return
    }
    const body = {
      action: operation,
      mode: data.get('mode') || undefined,
      mac: operation === 'wol' ? (wolMac.trim() || String(data.get('mac') || '').trim() || undefined) : undefined,
      minutes: data.has('minutes') ? Number(data.get('minutes')) : undefined,
    }
    const result = await api<{ state: BridgeState }>('/ha/action', 'POST', body, token)
    update(result.state)
  }

  return (
    <Card
      title={
        <>
          <HousePlug class="teal" />
          {t.bridge}
        </>
      }
      side={
        <div class="row wrap">
          {tokenInfo && (
            <Badge tone={tokenInfo.configured ? 'green' : 'muted'}>
              {tokenInfo.configured ? '令牌已启用' : '未启用'}
            </Badge>
          )}
          <Button icon={open ? <ChevronUp /> : <ChevronDown />} onClick={() => setOpen((v) => !v)}>
            {open ? '收起调试' : '调试接口'}
          </Button>
        </div>
      }
    >
      <small>生成独立访问令牌后，可将路由器状态与常用控制接入 Home Assistant；支持随时重置或停用令牌。</small>
      <Failure error={tokenRemote.error} retry={tokenRemote.reload} />
      {tokenInfo && (
        <div class="row wrap between inset">
          <div class="stack tight shrink">
            <div class="row wrap">
              <LockKeyhole class="muted" size={16} />
              <b>{tokenInfo.configured ? '当前访问令牌' : '尚未生成访问令牌'}</b>
              {tokenInfo.configured && tokenInfo.masked && <code class="commit-tag">{tokenInfo.masked}</code>}
            </div>
            <small class="muted">
              {tokenInfo.configured
                ? '令牌已安全保存，如需更换可点击「重置令牌」。'
                : '点击右侧按钮生成高强度随机令牌，生成后将仅显示一次。'}
            </small>
          </div>
          <div class="actions">
            {tokenInfo.configured ? (
              <>
                <Button
                  icon={<RefreshCw />}
                  disabled={tokenAction.busy}
                  onClick={() => setConfirmDialog('rotate')}
                >
                  重置令牌
                </Button>
                <Button
                  kind="ghost"
                  class="red"
                  icon={<Trash2 />}
                  disabled={tokenAction.busy}
                  onClick={() => setConfirmDialog('disable')}
                >
                  停用令牌
                </Button>
              </>
            ) : (
              <Button
                kind="primary"
                icon={<LockKeyhole />}
                busy={tokenAction.busy}
                disabled={tokenAction.busy}
                onClick={() => void tokenAction.run(generateToken, '已生成 Home Assistant 访问令牌')}
              >
                生成访问令牌
              </Button>
            )}
          </div>
        </div>
      )}
      {freshToken && (
        <div class="stack tight hint amber" role="status">
          <div class="row wrap between">
            <b>新访问令牌（仅显示一次，请立即保存）</b>
            <CopyButton value={freshToken} label="复制访问令牌" />
          </div>
          <code class="hash selectable">{freshToken}</code>
          <small>已自动填入下方调试输入框，可直接验证连接；关闭或刷新页面后将不再显示明文。</small>
        </div>
      )}
      <Failure error={tokenAction.error} />
      {open && (
        <div class="stack">
          <div class="row between inset">
            <code class="truncate">GET /api/v1/ha/state · POST /api/v1/ha/action</code>
            <CopyButton value={`${location.origin}/api/v1/ha/state`} label="复制接口地址" />
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              const data = new FormData(e.currentTarget)
              void action.run(() => send(data), operation === 'verify' ? t.haOK : t.success)
            }}
          >
            <Password
              label={t.haToken}
              icon={null}
              name="token"
              autoComplete="off"
              required
              value={testToken}
              disabled={action.busy}
              placeholder="粘贴或使用上方生成的访问令牌"
              onInput={(e) => setTestToken(e.currentTarget.value)}
            />
            <Select
              aria-label={t.haAction}
              value={operation}
              disabled={action.busy}
              options={[
                { value: 'verify', label: '检查连接并读取状态' },
                ...haActionKeys.map((k) => ({ value: k, label: t.haOps[k] })),
              ]}
              onChange={(next) => set(next as typeof operation)}
            />
            {operation === 'wol' && (
              <>
                {wolChoices.length > 0 && (
                  <label>
                    从已有设备选择
                    <Select
                      aria-label="从已有设备选择"
                      value={wolChoices.some((c) => c.mac === wolMac) ? wolMac : ''}
                      disabled={action.busy}
                      options={[
                        { value: '', label: t.select },
                        ...wolChoices.map((c) => ({ value: c.mac, label: c.label })),
                      ]}
                      onChange={(next) => {
                        if (next) setWolMac(next)
                      }}
                    />
                  </label>
                )}
                <label>
                  MAC
                  <input
                    name="mac"
                    required
                    spellcheck={false}
                    placeholder="例如 AA:BB:CC:DD:EE:FF"
                    value={wolMac}
                    disabled={action.busy}
                    onInput={(e) => setWolMac(e.currentTarget.value)}
                  />
                </label>
              </>
            )}
            {operation === 'proxy_mode' && (
              <label>
                {t.mode}
                <Select
                  name="mode"
                  aria-label={t.mode}
                  value={haMode}
                  disabled={action.busy}
                  options={names(t.modes).map((k) => ({ value: k, label: t.modes[k] }))}
                  onChange={(next) => setHaMode(next as Mode)}
                />
                <small>{t.modeInfo(status.explicit_port)[haMode]}</small>
              </label>
            )}
            {operation === 'adblock_pause' && (
              <label>
                {t.minutes}
                <input name="minutes" type="number" min={1} max={1440} defaultValue="5" required disabled={action.busy} />
              </label>
            )}
            <Save label={operation === 'verify' ? '检查连接并读取状态' : t.haAction} action={action} />
          </form>
          {current && (
            <Facts
              rows={[
                [t.onlineDevices, current.presence.macs?.length || 0],
                [t.download, speed(current.wan.rx_bps)],
                [t.upload, speed(current.wan.tx_bps)],
                [t.mode, t.modes[current.proxy_mode]],
                [t.pages.adblock, current.adblock.paused ? t.paused : current.adblock.enabled ? t.on : t.off],
              ]}
            />
          )}
        </div>
      )}
      {confirmDialog === 'rotate' && (
        <Confirm
          title="重置 Home Assistant 访问令牌"
          close={() => setConfirmDialog(undefined)}
          success="已生成新的访问令牌"
          task={generateToken}
        >
          重置后原有访问令牌将立即失效，已接入的 Home Assistant 需更新为新令牌。
        </Confirm>
      )}
      {confirmDialog === 'disable' && (
        <Confirm
          title="停用 Home Assistant 访问令牌"
          danger
          close={() => setConfirmDialog(undefined)}
          success="已停用访问令牌"
          task={disableToken}
        >
          停用后 Home Assistant 桥接接口将立即拒绝所有访问请求，随时可重新生成新令牌。
        </Confirm>
      )}
    </Card>
  )
}

type SideStoreStatus = {
  enabled: boolean
  running: boolean
  supported: boolean
  iface: string
  target_ip: string
  packets_reflected: number
  bytes_reflected: number
  last_active?: string
  error?: string
}

function SideStoreCard() {
  const source = useRemote<SideStoreStatus>('/sidestore', 15000)
  const action = useAction()
  const st = source.data
  const on = !!st?.enabled
  return (
    <Card
      title={
        <>
          <Smartphone class="blue" />
          SideStore 局域网续签
        </>
      }
      side={
        st && (
          <Toggle
            label=""
            aria-label="启用 SideStore 局域网续签"
            checked={on}
            disabled={action.busy || !st.supported}
            onChange={(e) => {
              const next = e.currentTarget.checked
              void action.run(async () => {
                await api<SideStoreStatus>('/sidestore', 'PATCH', { enabled: next })
                await source.reload()
              }, next ? '已开启 SideStore 局域网续签' : '已关闭 SideStore 局域网续签')
            }}
          />
        )
      }
    >
      <Read source={source}>
        {(data) => (
          <div class="stack tight">
            <div class="row wrap" style={{ gap: '8px' }}>
              <Badge tone={data.running ? 'green' : 'muted'}>
                {data.running ? `运行中 · ${data.target_ip}` : data.supported ? '未启用' : '当前平台不支持'}
              </Badge>
              {data.running && (
                <small class="muted">
                  已回环 {data.packets_reflected.toLocaleString('zh-CN')} 包
                  {data.bytes_reflected > 0 ? ` · ${bytes(data.bytes_reflected)}` : ''}
                  {data.last_active ? ` · 最近 ${time(data.last_active, false)}` : ''}
                </small>
              )}
            </div>
            <small>
              在路由器侧提供轻量 <code>10.7.0.1</code> 局域网回环（等同 LocalDevVPN），连接本路由器 Wi-Fi 的 iOS 设备可在 SideStore 内直接无线续签，无需手机另开 VPN。
            </small>
            {data.error && <small class="amber">{data.error}</small>}
            <Failure error={action.error} />
            <details class="disclosure">
              <summary>iPhone 与代理共存说明</summary>
              <div class="stack tight">
                <small>1. 首次仍需电脑生成配对文件并导入 SideStore；此后连接本路由器 Wi-Fi 打开 SideStore 即可无线续签。</small>
                <small>
                  2. 若 iPhone 同时开启了本机代理工具（如 Shadowrocket / Surge / Quantumult X），请将 <code>10.7.0.1/32</code> 加入排除路由/直连，避免流量被本机接管。
                </small>
                <small>3. 路由器仅对发往 10.7.0.1 的局域网数据包做本地源/目交换，不经过公网，几乎不占内存。</small>
              </div>
            </details>
          </div>
        )}
      </Read>
    </Card>
  )
}

export default function NetworkTools() {
  const { status } = useConsole()
  const hasPlugins = status.plugins.installed > 0
  return (
    <div class="stack">
      <div class="columns">
        <Targets kind="wol" />
        <Targets kind="ipv6" />
        <SideStoreCard />
        <Bridge />
        {!hasPlugins && <Plugins />}
      </div>
      {hasPlugins && <Plugins />}
    </div>
  )
}
