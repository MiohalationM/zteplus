import { useEffect, useRef, useState } from 'preact/hooks'
import {
  Archive,
  Check,
  CheckCircle2,
  ChevronRight,
  Download,
  LoaderCircle,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-preact'
import { api, useRemote } from './api'
import {
  Badge,
  Button,
  Confirm,
  CopyButton,
  Facts,
  Failure,
  Modal,
  Select,
  Selection,
  Toggle,
  bytes,
  time,
  useAction,
  useConsole,
  type SelectGroup,
} from './ui'

type ChinaIPBackup = { path: string; exists: boolean; size: number; sha256?: string; mod_time?: string }
type ChinaIPPreset = { id: string; name: string; url: string; note?: string }
type ChinaIPStatus = {
  path: string
  exists: boolean
  size: number
  sha256?: string
  mod_time?: string
  rules_count: number
  loaded_rules?: number
  backup?: ChinaIPBackup
  runtime_path?: string
  runtime_ready: boolean
  plugin_free_bytes?: number
  plugin_floor_bytes?: number
  presets?: ChinaIPPreset[]
  auto_update?: boolean
  preset_id?: string
  interval_hours?: number
  last_check?: string
  next_check?: string
  last_error?: string
}
type ChinaIPApplyResult = {
  ok: boolean
  unchanged?: boolean
  status: ChinaIPStatus
}
type ChinaIPPreview = {
  confirm: string
  expires_at: string
  source?: string
  sha256: string
  size: number
  plugin_free_bytes?: number
  plugin_floor_bytes?: number
  current_sha256?: string
  current_size?: number
}

function shortHash(value?: string) {
  if (!value) return '—'
  return `${value.slice(0, 16)}…`
}

function Hash({ value }: { value?: string }) {
  if (!value) return <span>—</span>
  return (
    <span class="copy-wrap">
      <code class="hash">{value}</code>
      <CopyButton value={value} label="复制 SHA-256" />
    </span>
  )
}
const ruleIntervalOptions = [
  [24, '每天'],
  [72, '每 3 天'],
  [168, '每 7 天'],
  [336, '每 14 天'],
  [720, '每 30 天'],
] as const

function intervalLabel(hours?: number) {
  const h = hours || 168
  const hit = ruleIntervalOptions.find(([v]) => v === h)
  if (hit) return hit[1]
  const days = Math.max(1, Math.round(h / 24))
  return days === 1 ? '每天' : `每 ${days} 天`
}

const ruleMirrorOptions = [
  {
    id: 'jsdelivr',
    label: 'MetaCubeX（jsDelivr 国内加速）',
    note: 'jsDelivr 国内 CDN 加速，下载更快',
    ipPreset: 'metacubex-jsdelivr',
    domainPreset: 'metacubex-domain-jsdelivr',
    gfwPreset: 'metacubex-gfw-jsdelivr',
  },
  {
    id: 'fastly',
    label: 'MetaCubeX（Fastly CDN 加速）',
    note: 'Fastly 线路加速，主 CDN 波动时更稳',
    ipPreset: 'metacubex-fastly',
    domainPreset: 'metacubex-domain-fastly',
    gfwPreset: 'metacubex-gfw-fastly',
  },
  {
    id: 'github',
    label: 'MetaCubeX（GitHub 官方源）',
    note: 'GitHub 官方源，更新最及时',
    ipPreset: 'metacubex-github',
    domainPreset: 'metacubex-domain-github',
    gfwPreset: 'metacubex-gfw-github',
  },
] as const

type MirrorID = (typeof ruleMirrorOptions)[number]['id']

export type CustomRuleSetPreset = {
  id: string
  name: string
  behavior: 'domain' | 'ipcidr'
  path: string
  default_action: string
  size_hint: string
  desc: string
}

export type CustomRuleSetStatus = {
  id: string
  name: string
  behavior: 'domain' | 'ipcidr'
  preset_id?: string
  url?: string
  action: string
  enabled: boolean
  exists: boolean
  size: number
  sha256?: string
  mod_time?: string
  rules_count: number
  loaded_rules?: number
  current_outlet?: string
  last_error?: string
}

export type CustomRuleSetsView = {
  max_items: number
  mirror: MirrorID
  items: CustomRuleSetStatus[]
  presets: CustomRuleSetPreset[]
  plugin_free_bytes?: number
  plugin_floor_bytes?: number
}

function resolveMirrorID(ipPresetID?: string, domainPresetID?: string, gfwPresetID?: string): MirrorID {
  const id = ipPresetID || domainPresetID || gfwPresetID || ''
  if (id.includes('fastly')) return 'fastly'
  if (id.includes('github')) return 'github'
  return 'jsdelivr'
}

function rulesetSummary(data?: ChinaIPStatus, missingText = '未安装') {
  if (!data) return '读取中…'
  if (!data.exists) return missingText
  const n = data.loaded_rules ?? data.rules_count ?? 0
  return [
    n > 0 ? `${n.toLocaleString('zh-CN')} 条` : '',
    bytes(data.size),
    data.mod_time ? `更新于 ${time(data.mod_time)}` : '',
  ]
    .filter(Boolean)
    .join(' · ')
}

function coreCountShort(data?: ChinaIPStatus) {
  if (!data?.exists) return '未安装'
  const n = data.loaded_rules ?? data.rules_count ?? 0
  return n > 0 ? n.toLocaleString('zh-CN') : bytes(data.size)
}

export function RulesetPanel({
  exitGroups,
  exitLabel,
  openSignal,
  onCustomChange,
  changed,
}: {
  exitGroups?: SelectGroup[]
  exitLabel?: (action: string) => string
  openSignal?: number
  onCustomChange?: (items: CustomRuleSetStatus[]) => void
  changed?: () => void
} = {}) {
  const { notify, reload: reloadConsole } = useConsole()
  const ipRemote = useRemote<ChinaIPStatus>('/rules/china-ip', 30000)
  const domainRemote = useRemote<ChinaIPStatus>('/rules/china-domain', 30000)
  const gfwRemote = useRemote<ChinaIPStatus>('/rules/gfw', 30000)
  const customRemote = useRemote<CustomRuleSetsView>('/rules/custom', 30000)
  const action = useAction()
  const [open, setOpen] = useState(false)
  const [tab, setTab] = useState<'core' | 'custom'>('core')
  const [busyOp, setBusyOp] = useState('')
  const [advTarget, setAdvTarget] = useState<'ip' | 'domain' | 'gfw'>('ip')
  const [url, setUrl] = useState('')
  const [file, setFile] = useState<File>()
  const [preview, setPreview] = useState<ChinaIPPreview>()
  const [confirmRollback, askRollback] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState<CustomRuleSetStatus>()

  // Custom ruleset add state
  const [selectedPresets, setSelectedPresets] = useState<string[]>([])
  const [showCustomForm, setShowCustomForm] = useState(false)
  const [customName, setCustomName] = useState('')
  const [customBehavior, setCustomBehavior] = useState<'domain' | 'ipcidr'>('domain')
  const [customExit, setCustomExit] = useState('proxy')
  const [customURL, setCustomURL] = useState('')
  const [customFile, setCustomFile] = useState<File>()

  const prevSignal = useRef(openSignal || 0)
  useEffect(() => {
    if (openSignal && openSignal !== prevSignal.current) {
      prevSignal.current = openSignal
      setTab('core')
      setOpen(true)
    }
  }, [openSignal])

  useEffect(() => {
    if (customRemote.data) {
      onCustomChange?.(customRemote.data.items || [])
    }
  }, [customRemote.data])

  const ipData = ipRemote.data
  const domainData = domainRemote.data
  const gfwData = gfwRemote.data
  const customData = customRemote.data
  const customItems = customData?.items || []
  const maxCustom = customData?.max_items || 16
  const presets = customData?.presets || []
  const enabledCustom = customItems.filter((it) => it.enabled)

  const ipReady = !!ipData?.exists
  const domainReady = !!domainData?.exists
  const gfwReady = !!gfwData?.exists
  const loaded = !!ipData || !!domainData || !!gfwData
  const readyCount = Number(ipReady) + Number(domainReady) + Number(gfwReady)

  const autoUpdate = (ipData?.auto_update ?? domainData?.auto_update ?? gfwData?.auto_update) !== false
  const intervalHours = ipData?.interval_hours || domainData?.interval_hours || gfwData?.interval_hours || 168
  const selectHoursValue = ruleIntervalOptions.some(([v]) => v === intervalHours) ? intervalHours : 168
  const mirrorID = resolveMirrorID(ipData?.preset_id, domainData?.preset_id, gfwData?.preset_id)
  const activeMirror = ruleMirrorOptions.find((m) => m.id === mirrorID) || ruleMirrorOptions[0]

  const advEndpoint = advTarget === 'ip' ? '/rules/china-ip' : advTarget === 'domain' ? '/rules/china-domain' : '/rules/gfw'
  const advLabel = advTarget === 'ip' ? '大陆 IP 规则库' : advTarget === 'domain' ? '国内全量域名库' : '海外加速规则库'
  const advData = advTarget === 'ip' ? ipData : advTarget === 'domain' ? domainData : gfwData
  const advCount = advData ? (advData.loaded_rules ?? advData.rules_count ?? 0) : 0

  const effectiveExitGroups: SelectGroup[] = exitGroups?.length
    ? exitGroups
    : [
        {
          label: '基础出口',
          options: [
            { value: 'proxy', label: '跟随默认代理' },
            { value: 'direct', label: '直连（不走代理）' },
          ],
        },
      ]

  const formatExit = (act: string) => {
    if (exitLabel) return exitLabel(act)
    if (act === 'direct') return '直连'
    if (!act || act === 'proxy') return '默认代理'
    return act
  }

  function runOp(op: string, task: () => Promise<unknown>, message?: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  async function reloadAll() {
    await Promise.all([ipRemote.reload(), domainRemote.reload(), gfwRemote.reload(), customRemote.reload()])
    void reloadConsole()
    changed?.()
  }

  async function saveSharedSettings(patch: { auto_update?: boolean; interval_hours?: number; mirror?: MirrorID }) {
    const m = patch.mirror ? ruleMirrorOptions.find((x) => x.id === patch.mirror) : undefined
    const ipBody: Record<string, unknown> = { action: 'settings' }
    const domBody: Record<string, unknown> = { action: 'settings' }
    const gfwBody: Record<string, unknown> = { action: 'settings' }
    if (patch.auto_update !== undefined) {
      ipBody.auto_update = patch.auto_update
      domBody.auto_update = patch.auto_update
      gfwBody.auto_update = patch.auto_update
    }
    if (patch.interval_hours !== undefined) {
      ipBody.interval_hours = patch.interval_hours
      domBody.interval_hours = patch.interval_hours
      gfwBody.interval_hours = patch.interval_hours
    }
    if (m) {
      ipBody.preset_id = m.ipPreset
      domBody.preset_id = m.domainPreset
      gfwBody.preset_id = m.gfwPreset
    }
    await Promise.all([
      api<ChinaIPStatus>('/rules/china-ip', 'POST', ipBody),
      api<ChinaIPStatus>('/rules/china-domain', 'POST', domBody),
      api<ChinaIPStatus>('/rules/gfw', 'POST', gfwBody),
    ])
    await Promise.all([ipRemote.reload(), domainRemote.reload(), gfwRemote.reload(), customRemote.reload()])
  }

  async function updateAll() {
    setPreview(undefined)
    const ipPreset = ipData?.presets?.find((p) => p.id === activeMirror.ipPreset) || ipData?.presets?.[0]
    const domPreset = domainData?.presets?.find((p) => p.id === activeMirror.domainPreset) || domainData?.presets?.[0]
    const gfwPreset = gfwData?.presets?.find((p) => p.id === activeMirror.gfwPreset) || gfwData?.presets?.[0]
    const ipRes = await api<ChinaIPApplyResult>('/rules/china-ip', 'POST', {
      action: 'update',
      preset_id: ipPreset?.id || activeMirror.ipPreset,
      ...(ipPreset?.url ? { url: ipPreset.url } : {}),
    })
    const domRes = await api<ChinaIPApplyResult>('/rules/china-domain', 'POST', {
      action: 'update',
      preset_id: domPreset?.id || activeMirror.domainPreset,
      ...(domPreset?.url ? { url: domPreset.url } : {}),
    })
    const gfwRes = await api<ChinaIPApplyResult>('/rules/gfw', 'POST', {
      action: 'update',
      preset_id: gfwPreset?.id || activeMirror.gfwPreset,
      ...(gfwPreset?.url ? { url: gfwPreset.url } : {}),
    })
    if (customItems.some((it) => it.preset_id || it.url)) {
      await api<CustomRuleSetsView>('/rules/custom', 'POST', { action: 'refresh_all', mirror: activeMirror.id })
    }
    await reloadAll()
    if (ipRes.unchanged && domRes.unchanged && gfwRes.unchanged) {
      notify('全部核心规则库均已是最新，无需重复写入')
      return
    }
    const parts: string[] = []
    if (!ipRes.unchanged) parts.push('大陆 IP')
    if (!domRes.unchanged) parts.push('国内域名')
    if (!gfwRes.unchanged) parts.push('海外加速')
    notify(`已热更新 ${parts.join('、')}规则库`)
  }

  async function previewFile(picked?: File) {
    const target = picked || file
    if (!target) throw new Error('请选择 .mrs 规则库文件')
    if (target.size > 4 * 1024 * 1024) throw new Error('规则库不能超过 4 MiB')
    const form = new FormData()
    form.append('file', target)
    const result = await api<ChinaIPPreview>(advEndpoint, 'POST', form)
    setPreview(result)
  }

  async function updateAdvURL() {
    if (!url.trim()) throw new Error('请输入 HTTPS 下载地址')
    setPreview(undefined)
    const res = await api<ChinaIPApplyResult>(advEndpoint, 'POST', {
      action: 'update',
      url: url.trim(),
    })
    await reloadAll()
    const n = res.status?.loaded_rules ?? res.status?.rules_count ?? 0
    notify(
      res.unchanged
        ? `当前已是最新${advLabel}，无需重复写入`
        : n > 0
          ? `${advLabel}已热更新（${n.toLocaleString('zh-CN')} 条）`
          : `${advLabel}已热更新`,
    )
  }

  async function applyAdvRules() {
    if (!preview) return
    const res = await api<ChinaIPApplyResult>(advEndpoint, 'POST', { action: 'apply', confirm: preview.confirm })
    setPreview(undefined)
    setFile(undefined)
    await reloadAll()
    notify(res.unchanged ? '当前已是相同规则库，无需重复写入' : `${advLabel}已热更新`)
  }

  async function rollbackAdvRules() {
    await api(advEndpoint, 'POST', { action: 'rollback' })
    await reloadAll()
  }

  async function installSelectedPresets() {
    if (!selectedPresets.length) return
    await api<CustomRuleSetsView>('/rules/custom', 'POST', {
      action: 'batch_presets',
      presets: selectedPresets,
      mirror: activeMirror.id,
    })
    setSelectedPresets([])
    await reloadAll()
  }

  async function submitCustomRuleSet() {
    const name = customName.trim()
    if (!name) throw new Error('请填写规则库名称')
    if (customFile) {
      if (customFile.size > 4 * 1024 * 1024) throw new Error('规则库不能超过 4 MiB')
      const form = new FormData()
      form.append('name', name)
      form.append('behavior', customBehavior)
      form.append('exit', customExit)
      form.append('file', customFile)
      await api<CustomRuleSetsView>('/rules/custom', 'POST', form)
    } else {
      if (!customURL.trim()) throw new Error('请填写 HTTPS .mrs 地址或上传本地 .mrs 文件')
      await api<CustomRuleSetsView>('/rules/custom', 'POST', {
        action: 'add',
        name,
        behavior: customBehavior,
        url: customURL.trim(),
        exit: customExit,
      })
    }
    setCustomName('')
    setCustomURL('')
    setCustomFile(undefined)
    setCustomExit('proxy')
    setShowCustomForm(false)
    await reloadAll()
  }

  async function patchCustom(id: string, patch: Record<string, unknown>) {
    await api<CustomRuleSetsView>(`/rules/custom/${encodeURIComponent(id)}`, 'PATCH', patch)
    await reloadAll()
  }

  async function removeCustom(id: string) {
    await api<CustomRuleSetsView>(`/rules/custom/${encodeURIComponent(id)}`, 'DELETE')
    await reloadAll()
  }

  const nextCheck = ipData?.next_check || domainData?.next_check || gfwData?.next_check
  const lastCheck = ipData?.last_check || domainData?.last_check || gfwData?.last_check
  const lastErr = ipData?.last_error || domainData?.last_error || gfwData?.last_error
  const installedIDs = new Set(customItems.flatMap((it) => (it.preset_id ? [it.id, it.preset_id] : [it.id])))
  const remainingSlots = Math.max(0, maxCustom - customItems.length)

  return (
    <div class="ruleset-bar inset">
      <div class="row wrap between">
        <div class="row wrap" style={{ gap: '6px' }}>
          <ShieldCheck class="teal" size={16} />
          <b>分流规则库</b>
          {loaded && (
            <Badge tone={readyCount === 3 ? 'green' : 'amber'}>
              {readyCount === 3 ? '核心 3/3' : `核心 ${readyCount}/3`}
            </Badge>
          )}
          {enabledCustom.length > 0 && <Badge tone="blue">{`场景 ${enabledCustom.length}`}</Badge>}
        </div>
        <div class="actions">
          <Button
            kind={readyCount < 3 ? 'primary' : 'ghost'}
            class="compact-btn"
            icon={readyCount < 3 ? <Download /> : <RefreshCw />}
            busy={busyOp === 'update'}
            disabled={action.busy}
            onClick={() => runOp('update', updateAll)}
          >
            {readyCount < 3 ? '一键安装' : '检查更新'}
          </Button>
          <Button
            class="compact-btn"
            onClick={() => {
              setTab(enabledCustom.length > 0 && readyCount === 3 ? 'custom' : 'core')
              setOpen(true)
            }}
          >
            管理规则库
            <ChevronRight />
          </Button>
        </div>
      </div>

      {loaded && (
        <small class="muted">
          大陆 IP {coreCountShort(ipData)} · 国内域名 {coreCountShort(domainData)} · 海外加速 {coreCountShort(gfwData)}
        </small>
      )}

      {enabledCustom.length > 0 && (
        <div class="row wrap" style={{ gap: '6px' }}>
          {enabledCustom.map((rs) => (
            <button
              type="button"
              key={rs.id}
              class="rs-chip"
              onClick={() => {
                setTab('custom')
                setOpen(true)
              }}
            >
              <span>{rs.name}</span>
              <span class="rs-chip-arrow">→</span>
              <b>{formatExit(rs.action)}</b>
            </button>
          ))}
        </div>
      )}

      <Failure error={(!open && (action.error || ipRemote.error || domainRemote.error || gfwRemote.error)) || undefined} />

      {open && (
        <Modal title="分流规则库管理" close={() => setOpen(false)} busy={action.busy} wide>
          <div class="tabs" role="tablist" aria-label="规则库分类">
            <Selection value={tab} />
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'core'}
              aria-pressed={tab === 'core'}
              onClick={() => setTab('core')}
            >
              基础规则库 ({readyCount}/3)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'custom'}
              aria-pressed={tab === 'custom'}
              onClick={() => setTab('custom')}
            >
              场景与自定义 ({customItems.length}/{maxCustom})
            </button>
          </div>

          {tab === 'core' && (
            <div class="stack">
              <div class="ruleset-list">
                <div class="ruleset-item">
                  <div>
                    <b>大陆 IP 规则库（china-ip.mrs）</b>
                    <small>{rulesetSummary(ipData, '未安装，智能分流需按大陆 IP 直连')}</small>
                  </div>
                  <Badge tone={ipData?.runtime_ready ? 'green' : ipReady ? 'amber' : 'muted'}>
                    {ipData?.runtime_ready ? '已加载' : ipReady ? '未加载' : '未安装'}
                  </Badge>
                </div>
                <div class="ruleset-item">
                  <div>
                    <b>国内全量域名（china-domain.mrs · cn.mrs）</b>
                    <small>{rulesetSummary(domainData, '未安装，命中全量国内域名直接直连，不触发海外 DNS')}</small>
                  </div>
                  <Badge tone={domainData?.runtime_ready ? 'green' : domainReady ? 'amber' : 'muted'}>
                    {domainData?.runtime_ready ? '已加载' : domainReady ? '未加载' : '未安装'}
                  </Badge>
                </div>
                <div class="ruleset-item">
                  <div>
                    <b>海外加速名单（gfw.mrs）</b>
                    <small>{rulesetSummary(gfwData, '未安装，智能代理与仅名单代理模式共用，免 DNS 预判代理')}</small>
                  </div>
                  <Badge tone={gfwData?.runtime_ready ? 'green' : gfwReady ? 'amber' : 'muted'}>
                    {gfwData?.runtime_ready ? '已加载' : gfwReady ? '未加载' : '未安装'}
                  </Badge>
                </div>
              </div>

              <div class="stack tight">
                <div class="row wrap between">
                  <label class="shrink" style={{ flex: '1 1 220px' }}>
                    统一更新源（同时作用于基础规则与场景预设）
                    <Select
                      aria-label="规则库统一更新源"
                      value={activeMirror.id}
                      disabled={action.busy}
                      options={ruleMirrorOptions.map((m) => ({ value: m.id, label: m.label }))}
                      onChange={(next) =>
                        runOp('preset-select', () => saveSharedSettings({ mirror: next as MirrorID }), '已切换规则库统一更新源')
                      }
                    />
                  </label>
                  <Button
                    kind={readyCount < 3 ? 'primary' : ''}
                    icon={readyCount < 3 ? <Download /> : <RefreshCw />}
                    busy={busyOp === 'update'}
                    disabled={action.busy}
                    style={{ alignSelf: 'flex-end' }}
                    onClick={() => runOp('update', updateAll)}
                  >
                    {readyCount < 3 ? '一键安装全部' : '全部检查更新'}
                  </Button>
                </div>
                <small>{activeMirror.note}；失败时自动切换备用源，内容无变化时跳过写入存储。</small>
              </div>

              <div class="stack tight divider" style={{ paddingTop: '12px' }}>
                <Toggle
                  label={`自动更新全部规则库（${intervalLabel(intervalHours)}）`}
                  checked={autoUpdate}
                  disabled={action.busy}
                  onChange={(e) => {
                    const enabled = e.currentTarget.checked
                    runOp(
                      'auto',
                      () => saveSharedSettings({ auto_update: enabled }),
                      enabled ? `已开启${intervalLabel(intervalHours)}自动更新规则库` : '已关闭规则库自动更新',
                    )
                  }}
                />
                {autoUpdate && (
                  <label class="scene-row">
                    更新周期
                    <Select
                      aria-label="规则库更新周期"
                      value={String(selectHoursValue)}
                      disabled={action.busy}
                      options={ruleIntervalOptions.map(([val, text]) => ({ value: String(val), label: text }))}
                      onChange={(next) => {
                        const nextHours = Number(next)
                        runOp(
                          'interval',
                          () => saveSharedSettings({ interval_hours: nextHours }),
                          `已设为${intervalLabel(nextHours)}自动更新全部规则库`,
                        )
                      }}
                    />
                  </label>
                )}
                <small>
                  {autoUpdate
                    ? `统一调度核心与场景规则库更新，仅内容变化时写入存储${nextCheck ? ` · 下次检查 ${time(nextCheck)}` : ''}${lastCheck ? ` · 上次检查 ${time(lastCheck)}` : ''}`
                    : '已关闭定时更新，仅在你手动检查或上传文件时更新。'}
                </small>
                {lastErr && <small class="amber">上次自动检查失败：{lastErr}</small>}
              </div>

              {preview && (
                <div class="stack tight inset" role="status">
                  <div class="row wrap between">
                    <b>{advLabel}预览已就绪</b>
                    <Badge>{preview.source === 'fetch' ? '在线下载' : '本地上传'}</Badge>
                  </div>
                  <Facts
                    rows={[
                      ['新文件大小', bytes(preview.size)],
                      ['当前规则库', preview.current_size ? `${bytes(preview.current_size)} · ${shortHash(preview.current_sha256)}` : '无旧文件'],
                      ['本次确认有效至', time(preview.expires_at)],
                    ]}
                  />
                  <small>新 SHA-256：<Hash value={preview.sha256} /></small>
                  <div class="actions">
                    <Button kind="primary" busy={busyOp === 'apply'} disabled={action.busy} icon={<CheckCircle2 />} onClick={() => runOp('apply', applyAdvRules)}>
                      应用并热重载
                    </Button>
                    <Button disabled={action.busy} onClick={() => { setPreview(undefined); setFile(undefined) }}>
                      取消
                    </Button>
                  </div>
                </div>
              )}

              <details class="disclosure">
                <summary>手动上传、自定义地址与版本回退</summary>
                <div class="stack">
                  <div class="tabs" role="tablist" aria-label="高级操作目标规则库">
                    <Selection value={advTarget} />
                    <button
                      type="button"
                      role="tab"
                      aria-selected={advTarget === 'ip'}
                      aria-pressed={advTarget === 'ip'}
                      onClick={() => { setAdvTarget('ip'); setPreview(undefined); setFile(undefined); setUrl('') }}
                    >
                      大陆 IP
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={advTarget === 'domain'}
                      aria-pressed={advTarget === 'domain'}
                      onClick={() => { setAdvTarget('domain'); setPreview(undefined); setFile(undefined); setUrl('') }}
                    >
                      国内域名
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={advTarget === 'gfw'}
                      aria-pressed={advTarget === 'gfw'}
                      onClick={() => { setAdvTarget('gfw'); setPreview(undefined); setFile(undefined); setUrl('') }}
                    >
                      海外加速
                    </button>
                  </div>
                  {advData && (
                    <>
                      <Facts
                        rows={[
                          ['规则路径', advData.path],
                          ['文件大小', advData.exists ? bytes(advData.size) : '—'],
                          ...(advCount > 0 ? [['规则条目', advCount] as [string, number]] : []),
                          ['修改时间', time(advData.mod_time)],
                          ['内存运行副本', advData.runtime_ready ? '已就绪' : '未加载'],
                          [
                            '上一版本备份',
                            advData.backup?.exists
                              ? `${bytes(advData.backup.size)} · ${shortHash(advData.backup.sha256)} · ${time(advData.backup.mod_time)}`
                              : '暂无旧版备份',
                          ],
                          [
                            '可用存储空间',
                            advData.plugin_free_bytes != null
                              ? `${bytes(advData.plugin_free_bytes)} / 安全底线 ${bytes(advData.plugin_floor_bytes)}`
                              : '—',
                          ],
                        ]}
                      />
                      {advData.sha256 && <small>当前规则库 SHA-256：<Hash value={advData.sha256} /></small>}
                    </>
                  )}
                  <div class="stack">
                    <label>
                      上传离线 .mrs 到{advLabel}（最大 4 MiB，选定后自动校验）
                      <input
                        type="file"
                        accept=".mrs"
                        disabled={action.busy}
                        onChange={(e) => {
                          const picked = e.currentTarget.files?.[0]
                          setFile(picked)
                          setPreview(undefined)
                          action.clear()
                          if (picked) runOp('file', () => previewFile(picked))
                        }}
                      />
                    </label>
                    {busyOp === 'file' && (
                      <div class="hint dns-info" role="status">
                        <LoaderCircle class="spin blue" />
                        <span>正在上传并校验本地规则库…</span>
                      </div>
                    )}
                    <label>
                      或 HTTPS 下载地址（覆盖{advLabel}）
                      <input
                        value={url}
                        onInput={(e) => setUrl(e.currentTarget.value)}
                        placeholder={
                          advTarget === 'ip'
                            ? 'https://example.com/china-ip.mrs'
                            : advTarget === 'domain'
                              ? 'https://example.com/cn.mrs'
                              : 'https://example.com/gfw.mrs'
                        }
                        spellcheck={false}
                        disabled={action.busy}
                      />
                    </label>
                    <div class="actions left">
                      <Button icon={<Download />} busy={busyOp === 'url'} disabled={!url.trim() || action.busy} onClick={() => runOp('url', updateAdvURL)}>
                        下载并热更新
                      </Button>
                      {advData?.backup?.exists && (
                        <Button icon={<Archive />} disabled={action.busy} onClick={() => askRollback(true)}>
                          回退上一版本
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              </details>
            </div>
          )}

          {tab === 'custom' && (
            <div class="stack">
              <small>
                按应用/场景为指定规则库分配独立出口（直连、默认代理、地区自动选点、双跳代理链或固定节点），优先级高于默认海外/国内规则，最多 {maxCustom} 个。
              </small>

              {customItems.length > 0 ? (
                <div class="ruleset-list">
                  {customItems.map((rs) => {
                    const n = rs.loaded_rules ?? rs.rules_count ?? 0
                    return (
                      <div key={rs.id} class="custom-rs-row">
                        <div class="stack tight shrink">
                          <div class="row wrap" style={{ gap: '6px' }}>
                            <b>{rs.name}</b>
                            <Badge tone="muted">{rs.behavior === 'ipcidr' ? 'IP 段' : '域名'}</Badge>
                            {!rs.enabled && <Badge tone="muted">已停用</Badge>}
                          </div>
                          <small class="muted">
                            {[
                              n > 0 ? `${n.toLocaleString('zh-CN')} 条` : '',
                              rs.size ? bytes(rs.size) : '',
                              rs.current_outlet ? `当前 ${rs.current_outlet.replace(/^\[S\d\]\s*/, '')}` : '',
                            ]
                              .filter(Boolean)
                              .join(' · ')}
                          </small>
                          {rs.last_error && <small class="amber">{rs.last_error}</small>}
                        </div>
                        <div class="custom-rs-controls">
                          <Select
                            aria-label={`${rs.name} 出口`}
                            value={rs.action}
                            disabled={action.busy}
                            groups={effectiveExitGroups}
                            onChange={(nextExit) =>
                              runOp(`exit-${rs.id}`, () => patchCustom(rs.id, { exit: nextExit }), `已更新「${rs.name}」出口`)
                            }
                          />
                          <Toggle
                            label=""
                            aria-label={`启用 ${rs.name}`}
                            checked={rs.enabled}
                            disabled={action.busy}
                            onChange={(e) => {
                              const nextEnabled = e.currentTarget.checked
                              runOp(
                                `toggle-${rs.id}`,
                                () => patchCustom(rs.id, { enabled: nextEnabled }),
                                nextEnabled ? `已启用「${rs.name}」` : `已停用「${rs.name}」`,
                              )
                            }}
                          />
                          {(rs.preset_id || rs.url) && (
                            <Button
                              kind="ghost"
                              aria-label={`更新 ${rs.name}`}
                              icon={<RefreshCw />}
                              busy={busyOp === `refresh-${rs.id}`}
                              disabled={action.busy}
                              onClick={() => runOp(`refresh-${rs.id}`, () => patchCustom(rs.id, { refresh: true }), `已更新「${rs.name}」`)}
                            />
                          )}
                          <Button
                            kind="ghost"
                            class="red"
                            aria-label={`删除 ${rs.name}`}
                            icon={<Trash2 />}
                            disabled={action.busy}
                            onClick={() => setConfirmDelete(rs)}
                          />
                        </div>
                      </div>
                    )
                  })}
                </div>
              ) : (
                <div class="inset">
                  <small class="muted">暂未启用场景分流规则。可在下方勾选常用场景预设一键安装，或添加自定义 .mrs 规则库。</small>
                </div>
              )}

              {remainingSlots > 0 && (
                <div class="stack tight divider" style={{ paddingTop: '12px' }}>
                  <div class="row wrap between">
                    <b>精选轻量场景预设（还可添加 {remainingSlots} 个）</b>
                    <Button
                      kind="ghost"
                      icon={<Plus />}
                      disabled={action.busy}
                      onClick={() => setShowCustomForm((v) => !v)}
                    >
                      {showCustomForm ? '收起自定义 .mrs' : '添加自定义 .mrs'}
                    </Button>
                  </div>

                  {showCustomForm && (
                    <form
                      class="stack inset"
                      onSubmit={(e) => {
                        e.preventDefault()
                        runOp('add-custom', submitCustomRuleSet, '自定义规则库已添加并热重载')
                      }}
                    >
                      <div class="columns">
                        <label>
                          规则库名称
                          <input
                            required
                            maxLength={48}
                            placeholder="例如：公司内网 / 流媒体自选"
                            value={customName}
                            disabled={action.busy}
                            onInput={(e) => setCustomName(e.currentTarget.value)}
                          />
                        </label>
                        <label>
                          匹配类型
                          <Select
                            aria-label="自定义规则库类型"
                            value={customBehavior}
                            disabled={action.busy}
                            options={[
                              { value: 'domain', label: '域名规则（domain .mrs）' },
                              { value: 'ipcidr', label: 'IP 网段（ipcidr .mrs）' },
                            ]}
                            onChange={(v) => setCustomBehavior(v as 'domain' | 'ipcidr')}
                          />
                        </label>
                      </div>
                      <label>
                        指定出口
                        <Select
                          aria-label="自定义规则库出口"
                          value={customExit}
                          disabled={action.busy}
                          groups={effectiveExitGroups}
                          onChange={setCustomExit}
                        />
                      </label>
                      <label>
                        HTTPS .mrs 地址（支持定时更新）
                        <input
                          placeholder="https://cdn.jsdelivr.net/gh/.../xxx.mrs"
                          spellcheck={false}
                          value={customURL}
                          disabled={action.busy || !!customFile}
                          onInput={(e) => setCustomURL(e.currentTarget.value)}
                        />
                      </label>
                      <label>
                        或上传本地 .mrs 文件（最大 4 MiB）
                        <input
                          type="file"
                          accept=".mrs"
                          disabled={action.busy}
                          onChange={(e) => {
                            const picked = e.currentTarget.files?.[0]
                            setCustomFile(picked)
                            if (picked) setCustomURL('')
                          }}
                        />
                      </label>
                      <div class="actions">
                        <Button type="button" disabled={action.busy} onClick={() => setShowCustomForm(false)}>
                          取消
                        </Button>
                        <Button type="submit" kind="primary" busy={busyOp === 'add-custom'} disabled={action.busy}>
                          添加并应用
                        </Button>
                      </div>
                    </form>
                  )}

                  <div class="preset-grid">
                    {presets.map((p) => {
                      const already = installedIDs.has(p.id)
                      const checked = selectedPresets.includes(p.id)
                      const limitHit = !checked && selectedPresets.length >= remainingSlots
                      return (
                        <button
                          type="button"
                          key={p.id}
                          class={`preset-tile ${checked ? 'selected' : ''}`}
                          disabled={already || limitHit || action.busy}
                          aria-pressed={checked}
                          onClick={() =>
                            setSelectedPresets((prev) =>
                              prev.includes(p.id) ? prev.filter((x) => x !== p.id) : [...prev, p.id],
                            )
                          }
                        >
                          <div class="row between" style={{ gap: '6px' }}>
                            <b>{p.name}</b>
                            {already ? (
                              <Badge tone="green">已添加</Badge>
                            ) : checked ? (
                              <Check class="blue" size={16} />
                            ) : (
                              <small class="muted">{p.size_hint}</small>
                            )}
                          </div>
                          <small class="muted">{p.desc}</small>
                        </button>
                      )
                    })}
                  </div>
                  {selectedPresets.length > 0 && (
                    <div class="actions">
                      <Button disabled={action.busy} onClick={() => setSelectedPresets([])}>
                        清空选择
                      </Button>
                      <Button
                        kind="primary"
                        icon={<Download />}
                        busy={busyOp === 'batch-presets'}
                        disabled={action.busy}
                        onClick={() =>
                          runOp(
                            'batch-presets',
                            installSelectedPresets,
                            `已安装 ${selectedPresets.length} 个场景规则库`,
                          )
                        }
                      >
                        安装所选预设 ({selectedPresets.length})
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          <Failure error={action.error} />

          {confirmRollback && (
            <Confirm
              title={`回退${advLabel}`}
              close={() => askRollback(false)}
              success="规则库已回退"
              task={rollbackAdvRules}
            >
              将恢复为上一版本的{advLabel}并热重载代理核心。
            </Confirm>
          )}
          {confirmDelete && (
            <Confirm
              title={`删除规则库 · ${confirmDelete.name}`}
              danger
              close={() => setConfirmDelete(undefined)}
              success={`已删除「${confirmDelete.name}」`}
              task={async () => {
                const targetID = confirmDelete.id
                setConfirmDelete(undefined)
                await removeCustom(targetID)
              }}
            >
              确认删除「{confirmDelete.name}」并清理本地 .mrs 文件？代理将自动热重载，相关站点恢复跟随默认分流策略。
            </Confirm>
          )}
        </Modal>
      )}
    </div>
  )
}

export const ChinaIPCard = RulesetPanel
