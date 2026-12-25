import { useState } from 'preact/hooks'
import { HousePlug, LockKeyhole, Network, Plus, Power, RefreshCw, Settings2, Smartphone, Trash2, Wifi } from 'lucide-preact'
import { api, useRemote } from './api'
import { ExtensionStrip } from './ext-strip'
import { t } from './i18n'
import type { Device } from './model'
import {
  Badge,
  Button,
  Card,
  Confirm,
  CopyButton,
  Empty,
  Failure,
  Modal,
  Read,
  Save,
  Select,
  Selection,
  bytes,
  time,
  Toggle,
  useAction,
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
  const [wakingId, setWakingId] = useState('')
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
        <small>仅匹配设备 IPv6 后 64 位，宽带重拨前缀变化后依然有效。</small>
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
                      busy={wakingId === row.id}
                      disabled={action.busy}
                      onClick={() => {
                        setWakingId(row.id)
                        void action.run(
                          async () => {
                            try {
                              await api(`${path(row.id)}/wake`, 'POST')
                            } finally {
                              setWakingId('')
                            }
                          },
                          t.wakeSent,
                        )
                      }}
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

interface HATokenStatus {
  configured: boolean
  masked?: string
  token?: string
}

const HA_TOKEN_PLACEHOLDER = '<YOUR_HA_TOKEN>'

function buildHAYaml(origin: string, token: string): string {
  return [
    'rest:',
    `  - resource: ${origin}/api/v1/ha/state`,
    '    scan_interval: 30',
    '    headers:',
    `      Authorization: "Bearer ${token}"`,
    '    sensor:',
    '      - name: "路由器在线设备"',
    '        value_template: "{{ (value_json.presence.macs or []) | length }}"',
    '      - name: "路由器下载速率"',
    '        value_template: "{{ (value_json.wan.rx_bps / 1000000) | round(2) }}"',
    '        unit_of_measurement: "Mbps"',
    '      - name: "路由器过滤状态"',
    '        value_template: "{{ \'paused\' if value_json.adblock.paused else (\'on\' if value_json.adblock.enabled else \'off\') }}"',
    '',
    'rest_command:',
    '  zteplus_action:',
    `    url: ${origin}/api/v1/ha/action`,
    '    method: post',
    '    content_type: "application/json"',
    '    headers:',
    `      Authorization: "Bearer ${token}"`,
    '    payload: \'{"action": "{{ action }}", "mac": "{{ mac | default() }}", "minutes": {{ minutes | default(5) }}}\'',
  ].join('\n')
}

function Bridge() {
  const tokenRemote = useRemote<HATokenStatus>('/system/ha-token')
  const tokenAction = useAction()
  const [confirmDialog, setConfirmDialog] = useState<'rotate' | 'disable'>()
  const [freshToken, setFreshToken] = useState('')
  const tokenInfo = tokenRemote.data
  const origin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : 'http://192.168.5.1:9099'
  const stateURL = `${origin}/api/v1/ha/state`
  const actionURL = `${origin}/api/v1/ha/action`
  const previewToken = freshToken || (tokenInfo?.configured && tokenInfo.masked ? tokenInfo.masked : HA_TOKEN_PLACEHOLDER)
  const copyToken = freshToken || HA_TOKEN_PLACEHOLDER
  const haYamlPreview = buildHAYaml(origin, previewToken)
  const haYamlCopy = buildHAYaml(origin, copyToken)

  async function generateToken() {
    const res = await api<HATokenStatus>('/system/ha-token', 'POST')
    if (res.token) setFreshToken(res.token)
    await tokenRemote.reload()
  }

  async function disableToken() {
    await api<HATokenStatus>('/system/ha-token', 'DELETE')
    setFreshToken('')
    await tokenRemote.reload()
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
        tokenInfo && (
          <Badge tone={tokenInfo.configured ? 'green' : 'muted'}>
            {tokenInfo.configured ? '令牌已启用' : '未启用'}
          </Badge>
        )
      }
    >
      <small>生成访问令牌后，可将路由器状态与常用操作接入 Home Assistant。</small>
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
                ? '令牌已安全保存，点击「重置令牌」可更换。'
                : '点击生成随机令牌，生成后仅显示一次。'}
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
          <small>已自动填入下方 Home Assistant 接入指引；关闭或刷新页面后将不再显示明文。</small>
        </div>
      )}
      <Failure error={tokenAction.error} />
      <details class="disclosure" open={!!freshToken || undefined}>
        <summary>Home Assistant 接入指引</summary>
        <div class="stack tight">
          <div class="row wrap between inset">
            <code class="truncate">GET {stateURL} · POST {actionURL}</code>
            <CopyButton value={stateURL} label="复制接口地址" />
          </div>
          <div class="ai-snippet">
            <div class="ai-snippet-head">
              <span class="ai-snippet-label">configuration.yaml</span>
              <CopyButton value={haYamlCopy} label="复制 configuration.yaml" />
            </div>
            <pre class="ai-code selectable">
              <code>{haYamlPreview}</code>
            </pre>
          </div>
          <small class="muted">
            {freshToken
              ? '示例已填入新生成的访问令牌；复制后粘贴到 Home Assistant 的 configuration.yaml 并重载配置即可。'
              : `预览已脱敏；点击复制后请将 ${HA_TOKEN_PLACEHOLDER} 替换为你保存的访问令牌。`}
            常用动作：<code>wol</code>（需填 mac）、<code>adblock_pause</code>（可填 minutes）、<code>adblock_resume</code>、<code>adblock_toggle</code>。
          </small>
        </div>
      </details>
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
              提供轻量 <code>10.7.0.1</code> 局域网回环，连接本路由器 Wi-Fi 的 iOS 设备可直接在 SideStore 无线续签。
            </small>
            {data.error && <small class="amber">{data.error}</small>}
            <Failure error={action.error} />
            <details class="disclosure">
              <summary>使用与共存说明</summary>
              <div class="stack tight">
                <small>1. 首次仍需电脑生成配对文件并导入 SideStore；此后连接本路由器 Wi-Fi 即可无线续签。</small>
                <small>
                  2. 若 iPhone 开启了其他 VPN 工具，请将 <code>10.7.0.1/32</code> 设为直连排除。
                </small>
                <small>3. 仅在局域网内回环转发 10.7.0.1 流量，不经公网，占用极低。</small>
              </div>
            </details>
          </div>
        )}
      </Read>
    </Card>
  )
}

export default function NetworkTools() {
  return (
    <div class="stack">
      <div class="columns">
        <Targets kind="wol" />
        <Targets kind="ipv6" />
        <SideStoreCard />
        <Bridge />
      </div>
      <ExtensionStrip
        title="网络扩展"
        items={[
          {
            id: 'ddns',
            repo: 'MiohalationM/zteplus-plugin-ddns',
            name: '动态域名 DDNS',
            desc: '自动将变化的公网 IPv4 / IPv6 同步到域名解析。',
          },
        ]}
      />
    </div>
  )
}
