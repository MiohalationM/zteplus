import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Check, Download, LoaderCircle, Rss, ShieldCheck, Upload, X } from 'lucide-preact'
import { api, useRemote } from './api'
import { describeAdPreset, type AdPreset } from './feed'
import { t } from './i18n'
import {
  PROXY_SUBSCRIPTION_SLOTS,
  formatRuleHint,
  maskFeedURL,
  parseSubscriptionURLs,
  planProxySubscriptionSlots,
  type ProxySubscriptionSlot,
} from './model'
import { regionLabel, sourceNames } from './routing'
import { Badge, Button, Facts, Failure, Select, Selection, count, useAction, useConsole, type Child } from './ui'

type FeedStatus = {
  merged?: number
  count: number
  exceptions?: number
  skipped?: number
  hours?: number
  url?: string
  preview?: string
  preset?: string
  disabled?: boolean
  sources?: Record<string, FeedStatus>
  presets?: AdPreset[]
  error?: string
}
type NodeQuality = {
  region?: string
  disabled?: boolean
}
type Outlet = {
  daily?: boolean
  automatic?: boolean
  policy?: { regions?: string; strict?: boolean }
  nodes?: Record<string, NodeQuality>
  china_ip_rules_ready?: boolean
  china_ip_rules_loaded?: number
}

type RuleLibraryStatus = {
  exists?: boolean
  runtime_ready?: boolean
  rules_count?: number
  loaded_rules?: number
  presets?: { id: string; url: string }[]
}

type BatchImportResult = {
  slot: ProxySubscriptionSlot
  url: string
  ok: boolean
  count?: number
  error?: string
}

const steps = ['导入节点订阅', '智能分流与地区偏好', '启用去广告规则', '完成与核验']
const fallbackRegions = [
  { code: 'HK', label: '香港', count: 0 },
  { code: 'JP', label: '日本', count: 0 },
  { code: 'SG', label: '新加坡', count: 0 },
  { code: 'TW', label: '台湾', count: 0 },
  { code: 'US', label: '美国', count: 0 },
]
const defaultChinaIPPreset = {
  id: 'metacubex-jsdelivr',
  url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs',
}
const defaultChinaDomainPreset = {
  id: 'metacubex-domain-jsdelivr',
  url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs',
}
const defaultGFWPreset = {
  id: 'metacubex-gfw-jsdelivr',
  url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs',
}
const fallbackAdPreset: AdPreset = {
  id: 'awavenue',
  name: '秋风广告规则（AWAvenue）',
  url: 'https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash.yaml',
  hours: 24,
  recommended: true,
}

// Dedicated wizard dialog: identical visual shell to Modal, but never dismisses on accidental backdrop clicks.
function WizardDialog({
  title,
  close,
  busy,
  children,
}: {
  title: string
  close: () => void
  busy?: boolean
  children: Child
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = dialog.current!
    element.showModal()
    return () => element.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      class="wide-modal"
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault()
        if (!busy) close()
      }}
    >
      <div class="modal-inner">
        <div class="card-head modal-head">
          <h2>{title}</h2>
          <Button disabled={busy} kind="ghost" aria-label={t.close} class="square" icon={<X />} onClick={close} />
        </div>
        <div class="modal-body">{children}</div>
      </div>
    </dialog>
  )
}

export default function OnboardingWizard({ close }: { close: () => void }) {
  const { status, reload, notify } = useConsole()
  const action = useAction()
  const chinaIPAction = useAction()
  const [busyOp, setBusyOp] = useState<'preview' | 'apply' | 'batch' | ''>('')
  const [step, setStep] = useState(0)

  // Step 1 subscription (supports single or multi-line batch HTTPS URLs across proxy/proxy2/proxy3)
  const [mode, setMode] = useState<'url' | 'file'>('url')
  const [feedURL, setFeedURL] = useState('')
  const [feedText, setFeedText] = useState('')
  const [targetSlot, setTargetSlot] = useState<ProxySubscriptionSlot>('proxy')
  const slotTouched = useRef(false)
  const [feedPreview, setFeedPreview] = useState<{ slot: ProxySubscriptionSlot; data: FeedStatus }>()
  const [batchProgress, setBatchProgress] = useState('')
  const [batchResults, setBatchResults] = useState<BatchImportResult[]>([])

  // Step 2 smart routing (hydrates existing policy when reopening wizard)
  const [regions, setRegions] = useState<string[]>([])
  const [fallback, setFallback] = useState(true)
  const regionsTouched = useRef(false)

  // Step 3 adblock
  const adFeed = useRemote<FeedStatus>('/feeds/adblock')
  const [presetId, setPresetId] = useState('')

  // Step 4 summary & live Step 2 regions
  const proxyFeed = useRemote<FeedStatus>('/feeds/proxy')
  const outlet = useRemote<Outlet>('/proxy/outlet')
  const chinaDomain = useRemote<RuleLibraryStatus>(step === 3 ? '/rules/china-domain' : null)
  const gfwRules = useRemote<RuleLibraryStatus>(step === 3 ? '/rules/gfw' : null)
  const presets = adFeed.data?.presets || []
  const installedAdPresets = new Set(
    Object.values(adFeed.data?.sources || {})
      .map((entry) => entry.preset)
      .filter((id): id is string => !!id),
  )
  const recommendedPreset =
    presets.find((p) => describeAdPreset(p).recommended && !installedAdPresets.has(p.id)) ||
    presets.find((p) => describeAdPreset(p).recommended) ||
    presets[0] ||
    fallbackAdPreset
  const preset = presets.find((p) => p.id === presetId) || recommendedPreset

  const proxySources = proxyFeed.data?.sources
  const configuredProxySlots = new Set<string>(
    PROXY_SUBSCRIPTION_SLOTS.filter((id) => {
      const entry = proxySources?.[id]
      return !!(entry?.url || entry?.hours || entry?.count || entry?.error || entry?.disabled)
    }),
  )
  const emptyProxySlots = PROXY_SUBSCRIPTION_SLOTS.filter((id) => !configuredProxySlots.has(id))

  useEffect(() => {
    if (!slotTouched.current && proxySources) {
      setTargetSlot(emptyProxySlots[0] || 'proxy')
    }
  }, [proxySources, emptyProxySlots.join(',')])

  useEffect(() => {
    if (!regionsTouched.current && outlet.data?.policy) {
      const saved = (outlet.data.policy.regions || '').trim().split(/\s+/).filter(Boolean)
      if (saved.length > 0) setRegions(saved)
      setFallback(!outlet.data.policy.strict)
    }
  }, [outlet.data?.policy?.regions, outlet.data?.policy?.strict])

  useEffect(() => {
    if (step === 1) {
      void Promise.all([proxyFeed.reload(), outlet.reload()])
    }
    if (step === 2 && presets.length && (!presetId || !presets.some((p) => p.id === presetId))) {
      setPresetId(recommendedPreset.id)
    }
    if (step === 3) {
      void Promise.all([proxyFeed.reload(), adFeed.reload(), outlet.reload(), chinaDomain.reload(), gfwRules.reload()])
    }
  }, [step, presets.map((p) => p.id).join(','), presetId, recommendedPreset.id])

  const subscriptionCount = proxyFeed.data?.sources
    ? Object.values(proxyFeed.data.sources).reduce((total, entry) => total + (entry.disabled ? 0 : entry.count || 0), 0)
    : proxyFeed.data?.count || 0

  const parsedURLs = parseSubscriptionURLs(feedURL)
  const batchPlan = planProxySubscriptionSlots(parsedURLs.urls, configuredProxySlots, targetSlot)
  const isBatchURL = mode === 'url' && parsedURLs.urls.length > 1

  const liveNodes = Object.values(outlet.data?.nodes || {}).filter((n) => !n.disabled)
  const liveRegionCounts = new Map<string, number>()
  for (const node of liveNodes) {
    if (node.region) liveRegionCounts.set(node.region, (liveRegionCounts.get(node.region) || 0) + 1)
  }
  const liveRegions = [...liveRegionCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([code, n]) => ({ code, label: regionLabel(code), count: n }))
  const regionChoices = liveRegions.length > 0 ? liveRegions : fallbackRegions
  const hasNodes = subscriptionCount > 0 || liveNodes.length > 0

  function go(next: number) {
    action.clear()
    chinaIPAction.clear()
    setFeedPreview(undefined)
    setBatchProgress('')
    setStep(next)
  }

  async function dismiss() {
    try {
      await api('/system/onboarding', 'POST', { action: 'dismiss' })
    } catch {
      /* closing the wizard is always allowed */
    }
    await reload()
    close()
  }

  async function uploadAndPreview(file: File) {
    if (file.size > 2 * 1024 * 1024) throw new Error('节点文件不能超过 2 MiB')
    const text = await file.text()
    setFeedText(text)
    setFeedPreview(undefined)
    setBusyOp('preview')
    try {
      const result = await api<FeedStatus>(`/feeds/${targetSlot}`, 'POST', { action: 'preview', text })
      setFeedPreview({ slot: targetSlot, data: result })
    } finally {
      setBusyOp('')
    }
  }

  async function previewSubscription() {
    setBatchResults([])
    if (mode === 'url') {
      if (parsedURLs.invalid.length > 0) {
        throw new Error(`存在 ${parsedURLs.invalid.length} 条无效链接，请仅填写公网 https:// 订阅地址`)
      }
      if (!parsedURLs.urls.length) {
        throw new Error('请输入至少一条 HTTPS 订阅链接')
      }
      const assigned = batchPlan.assignments[0]
      if (!assigned) {
        throw new Error('没有可用的订阅槽位')
      }
      setBusyOp('preview')
      try {
        const result = await api<FeedStatus>(`/feeds/${assigned.slot}`, 'POST', {
          action: 'preview',
          url: assigned.url,
          hours: 12,
        })
        setFeedPreview({ slot: assigned.slot, data: result })
      } finally {
        setBusyOp('')
      }
      return
    }
    setBusyOp('preview')
    try {
      const result = await api<FeedStatus>(`/feeds/${targetSlot}`, 'POST', { action: 'preview', text: feedText })
      setFeedPreview({ slot: targetSlot, data: result })
    } finally {
      setBusyOp('')
    }
  }

  async function applySubscription() {
    if (!feedPreview?.data.preview) throw new Error('请先预览订阅')
    setBusyOp('apply')
    try {
      await api(`/feeds/${feedPreview.slot}`, 'POST', { action: 'apply', preview: feedPreview.data.preview })
      notify(`节点订阅已保存至「${sourceNames[feedPreview.slot]}」`)
      setFeedURL('')
      setFeedText('')
      slotTouched.current = false
      await Promise.all([reload(), proxyFeed.reload(), outlet.reload()])
      go(1)
    } finally {
      setBusyOp('')
    }
  }

  async function applyBatchSubscriptions() {
    if (parsedURLs.invalid.length > 0) {
      throw new Error(`存在 ${parsedURLs.invalid.length} 条无效链接，请先修正为公网 https:// 地址`)
    }
    if (batchPlan.overflow > 0) {
      if (emptyProxySlots.length === 0) {
        throw new Error('3 个订阅槽位均已占用，请先在「代理 → 节点订阅」清理槽位，或每次输入 1 条替换指定槽位')
      }
      throw new Error(`当前仅剩 ${emptyProxySlots.length} 个空闲槽位，请保留最多 ${emptyProxySlots.length} 条链接`)
    }
    if (!batchPlan.assignments.length) {
      throw new Error('请输入至少一条 HTTPS 订阅链接')
    }
    setBusyOp('batch')
    setBatchResults([])
    const results: BatchImportResult[] = []
    try {
      for (let i = 0; i < batchPlan.assignments.length; i++) {
        const item = batchPlan.assignments[i]
        setBatchProgress(`正在导入第 ${i + 1}/${batchPlan.assignments.length} 条（${sourceNames[item.slot]}）…`)
        try {
          const prev = await api<FeedStatus>(`/feeds/${item.slot}`, 'POST', {
            action: 'preview',
            url: item.url,
            hours: 12,
          })
          if (!prev.preview) throw new Error('未返回预览令牌')
          await api(`/feeds/${item.slot}`, 'POST', { action: 'apply', preview: prev.preview })
          results.push({ slot: item.slot, url: item.url, ok: true, count: prev.count })
        } catch (err) {
          results.push({
            slot: item.slot,
            url: item.url,
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        }
        setBatchResults([...results])
      }
      slotTouched.current = false
      await Promise.all([reload(), proxyFeed.reload(), outlet.reload()])
      const okItems = results.filter((r) => r.ok)
      const failedItems = results.filter((r) => !r.ok)
      const totalNodes = okItems.reduce((sum, r) => sum + (r.count || 0), 0)
      if (failedItems.length === 0) {
        setFeedURL('')
        notify(`已批量导入 ${okItems.length} 条订阅（共 ${count(totalNodes)} 个节点）`)
        go(1)
      } else {
        setFeedURL(failedItems.map((r) => r.url).join('\n'))
        if (okItems.length > 0) {
          notify(`已导入 ${okItems.length} 条订阅，${failedItems.length} 条失败（已保留失败链接方便重试）`)
        } else {
          throw new Error(`${failedItems.length} 条订阅均导入失败，请检查下方原因后重试`)
        }
      }
    } finally {
      setBatchProgress('')
      setBusyOp('')
    }
  }

  async function applySmartRouting() {
    const validRegions = regions.filter((code) => regionChoices.some((r) => r.code === code))
    const policy = { regions: validRegions.join(' '), strict: validRegions.length > 0 && !fallback }
    if (status.mode !== 'hybrid') {
      await api('/proxy/mode', 'POST', { mode: 'hybrid' })
    }
    await api('/proxy/outlet', 'POST', { action: 'daily' })
    if (hasNodes) {
      await api('/proxy/outlet', 'POST', { action: 'auto', policy })
      notify('已开启智能分流与自动选点')
    } else {
      notify('已开启智能分流，稍后导入订阅即可开启自动选点')
    }
    await Promise.all([reload(), outlet.reload()])
    go(2)
  }

  async function enableAdblock() {
    await api<FeedStatus>('/feeds/adblock', 'POST', {
      action: 'install',
      preset: preset.id,
    })
    await api('/adblock', 'PATCH', { enabled: true })
    notify(`已启用 ${describeAdPreset(preset).name}`)
    await Promise.all([adFeed.reload(), reload()])
    go(3)
  }

  const needChinaIP = !!outlet.data && !outlet.data.china_ip_rules_ready
  const needChinaDomain = !!chinaDomain.data && (!chinaDomain.data.exists || !chinaDomain.data.runtime_ready)
  const needGFW = !!gfwRules.data && (!gfwRules.data.exists || !gfwRules.data.runtime_ready)

  async function installRoutingRules() {
    const domainPreset = chinaDomain.data?.presets?.[0] || defaultChinaDomainPreset
    const gfwPreset = gfwRules.data?.presets?.[0] || defaultGFWPreset
    try {
      if (needChinaIP) {
        await api('/rules/china-ip', 'POST', {
          action: 'update',
          url: defaultChinaIPPreset.url,
          preset_id: defaultChinaIPPreset.id,
        })
      }
      if (needChinaDomain) {
        await api('/rules/china-domain', 'POST', {
          action: 'update',
          url: domainPreset.url,
          preset_id: domainPreset.id,
        })
      }
      if (needGFW) {
        await api('/rules/gfw', 'POST', {
          action: 'update',
          url: gfwPreset.url,
          preset_id: gfwPreset.id,
        })
      }
      notify('分流规则库已安装并热加载')
    } finally {
      await Promise.all([outlet.reload(), chinaDomain.reload(), gfwRules.reload(), reload()])
    }
  }

  async function finish() {
    await api('/system/onboarding', 'POST', { action: 'complete' })
    notify('快速配置已完成')
    await reload()
    close()
    history.pushState(null, '', '/')
    window.dispatchEvent(new PopStateEvent('popstate'))
  }

  const adCount = adFeed.data?.merged ?? adFeed.data?.count ?? 0
  const routing =
    status.mode === 'bypass'
      ? '代理已关闭（原厂硬件直连）'
      : outlet.data?.automatic
        ? `智能分流 · 自动选点${outlet.data.policy?.regions ? ` · ${outlet.data.policy.regions.split(' ').map(regionLabel).join(' / ')}` : ''}`
        : outlet.data?.daily
          ? '智能分流（未开启自动选点）'
          : '默认策略'
  const coreLabel = status.core.running
    ? `运行中${status.core.version ? ` · ${status.core.version}` : ''}`
    : status.mode === 'bypass'
      ? '未运行（代理已关闭）'
      : status.core.state || '未运行'
  const anyBusy = action.busy || chinaIPAction.busy

  function handleDialogClose() {
    if (anyBusy) return
    if (step === 3) {
      void action.run(finish)
      return
    }
    void dismiss()
  }

  const showSlotPicker = mode === 'file' || (!isBatchURL && (emptyProxySlots.length === 0 || configuredProxySlots.size > 0))

  return (
    <WizardDialog title="快速配置向导" close={handleDialogClose} busy={anyBusy}>
      <div class="wizard-steps" role="tablist" aria-label="配置步骤">
        {steps.map((name, index) => (
          <button
            type="button"
            role="tab"
            aria-selected={index === step}
            disabled={anyBusy}
            class={`wizard-step ${index === step ? 'active' : ''} ${index < step ? 'done' : ''}`}
            key={name}
            onClick={() => {
              if (index !== step) go(index)
            }}
          >
            <span>{index < step ? <Check /> : index + 1}</span>
            {name}
          </button>
        ))}
      </div>

      {step === 0 && (
        <>
          <h3>
            <Rss class="blue" />
            导入节点订阅
          </h3>
          <p>
            支持一次粘贴 1～3 条公网 HTTPS 订阅链接批量导入，也支持上传文件或批量粘贴单节点分享链接；代理订阅为可选项，如暂不需要代理可直接跳过。
          </p>
          {proxySources && (
            <div class="slot-strip" aria-label="当前订阅槽位状态">
              {PROXY_SUBSCRIPTION_SLOTS.map((id) => {
                const entry = proxySources[id]
                const used = configuredProxySlots.has(id)
                return (
                  <span key={id} class={`slot-pill ${used ? 'used' : ''}`}>
                    <b>{sourceNames[id]}</b>
                    <span>
                      {used ? (entry?.disabled ? '已停用' : `${count(entry?.count || 0)} 节点`) : '空闲'}
                    </span>
                  </span>
                )
              })}
            </div>
          )}
          {hasNodes && (
            <div class="hint dns-info" role="status">
              <Check class="green" />
              <span>
                当前已有 {count(subscriptionCount)} 个订阅节点
                {emptyProxySlots.length > 0
                  ? `，继续输入新链接将自动写入空闲槽位（剩余 ${emptyProxySlots.length} 个），不会覆盖已有订阅。`
                  : '，3 个订阅槽位均已占用（可选择槽位替换，或直接进入下一步）。'}
              </span>
            </div>
          )}
          <div class="tabs">
            <Selection value={mode} />
            <button
              type="button"
              disabled={action.busy}
              aria-pressed={mode === 'url'}
              onClick={() => {
                setMode('url')
                setFeedPreview(undefined)
                setBatchResults([])
                action.clear()
              }}
            >
              HTTPS 订阅（支持批量）
            </button>
            <button
              type="button"
              disabled={action.busy}
              aria-pressed={mode === 'file'}
              onClick={() => {
                setMode('file')
                setFeedPreview(undefined)
                setBatchResults([])
                action.clear()
              }}
            >
              本地文件或粘贴节点
            </button>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (isBatchURL) {
                void action.run(applyBatchSubscriptions)
              } else if (feedPreview?.data.preview) {
                void action.run(applySubscription)
              } else {
                void action.run(previewSubscription)
              }
            }}
          >
            {showSlotPicker && (
              <label>
                保存到槽位
                <Select
                  aria-label="保存到槽位"
                  disabled={action.busy}
                  value={targetSlot}
                  options={PROXY_SUBSCRIPTION_SLOTS.map((id) => ({
                    value: id,
                    label: `${sourceNames[id]}${configuredProxySlots.has(id) ? '（已有配置 · 将替换）' : '（空闲）'}`,
                  }))}
                  onChange={(next) => {
                    slotTouched.current = true
                    setTargetSlot(next as ProxySubscriptionSlot)
                    setFeedPreview(undefined)
                    action.clear()
                  }}
                />
              </label>
            )}
            {mode === 'url' ? (
              <>
                <label>
                  订阅直链（可每行一条，最多一次导入 {Math.max(1, emptyProxySlots.length)} 条）
                  <textarea
                    rows={3}
                    required
                    autoComplete="off"
                    spellcheck={false}
                    placeholder={'https://example.com/sub1\nhttps://example.com/sub2（支持每行粘贴一条，最多 3 条同时写入空闲槽位）'}
                    value={feedURL}
                    onInput={(e) => {
                      setFeedURL(e.currentTarget.value)
                      setFeedPreview(undefined)
                      setBatchResults([])
                      action.clear()
                    }}
                    disabled={action.busy}
                  />
                </label>
                <small>
                  仅支持公网 HTTPS 直链，每 12 小时自动更新一次；空行与 `#` 注释行会自动忽略。
                </small>
                {parsedURLs.invalid.length > 0 && (
                  <div class="hint amber" role="alert">
                    发现 {parsedURLs.invalid.length} 条非 HTTPS 链接（如 {maskFeedURL(parsedURLs.invalid[0]) || parsedURLs.invalid[0]}），请仅保留公网 https:// 地址。
                  </div>
                )}
                {parsedURLs.invalid.length === 0 && batchPlan.overflow > 0 && (
                  <div class="hint amber" role="alert">
                    {emptyProxySlots.length === 0
                      ? '3 个订阅槽位均已占用；请先到「代理 → 节点订阅」清理槽位，或改为输入 1 条链接替换指定槽位。'
                      : `当前剩余 ${emptyProxySlots.length} 个空闲槽位，已超出 ${batchPlan.overflow} 条；请保留最多 ${emptyProxySlots.length} 条链接。`}
                  </div>
                )}
                {parsedURLs.invalid.length === 0 && batchPlan.overflow === 0 && batchPlan.assignments.length > 0 && (
                  <small>
                    将导入至：
                    <b>
                      {batchPlan.assignments
                        .map((a) => `${sourceNames[a.slot]}${a.replaces ? '（替换）' : ''}`)
                        .join('、')}
                    </b>
                    {parsedURLs.duplicates > 0 ? `（已自动去重 ${parsedURLs.duplicates} 条重复链接）` : ''}
                  </small>
                )}
                {busyOp === 'batch' && batchProgress && (
                  <div class="hint dns-info" role="status">
                    <LoaderCircle class="spin blue" />
                    <span>{batchProgress}</span>
                  </div>
                )}
              </>
            ) : (
              <>
                <label>
                  选择 UTF-8 节点文件（选定后自动预览）
                  <input
                    type="file"
                    accept=".yaml,.yml,.txt,text/plain"
                    disabled={action.busy}
                    onChange={(e) => {
                      const file = e.currentTarget.files?.[0]
                      if (file) void action.run(() => uploadAndPreview(file))
                    }}
                  />
                </label>
                {busyOp === 'preview' && (
                  <div class="hint dns-info" role="status">
                    <LoaderCircle class="spin blue" />
                    <span>正在解析并预览节点…</span>
                  </div>
                )}
                <label>
                  或粘贴 Clash YAML、Base64 订阅，或批量粘贴多条分享链接（每行一条）
                  <textarea
                    rows={5}
                    required
                    spellcheck={false}
                    value={feedText}
                    onInput={(e) => {
                      setFeedText(e.currentTarget.value)
                      setFeedPreview(undefined)
                    }}
                    disabled={action.busy}
                    placeholder={'vless://…\ntrojan://…\nss://…\n或粘贴 Clash proxies: YAML（支持多条节点链接一次导入）'}
                  />
                </label>
              </>
            )}
            {feedPreview && !isBatchURL && (
              <div class="stack tight inset" role="status">
                <b>识别到 {count(feedPreview.data.count)} 个订阅节点</b>
                <small>
                  确认后将{configuredProxySlots.has(feedPreview.slot) ? '替换' : '保存'}至「{sourceNames[feedPreview.slot]}」。
                </small>
              </div>
            )}
            {batchResults.length > 0 && (
              <div class="stack tight inset" role="status">
                <b>批量导入结果</b>
                <ul class="batch-results">
                  {batchResults.map((r) => (
                    <li key={`${r.slot}-${r.url}`}>
                      <Badge tone={r.ok ? 'green' : 'amber'}>{r.ok ? '成功' : '失败'}</Badge>
                      <span>
                        <b>{sourceNames[r.slot]}</b>（{maskFeedURL(r.url)}）：
                        {r.ok ? `已保存 ${count(r.count || 0)} 个节点` : r.error}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <Failure error={action.error} />
            <div class="actions">
              {isBatchURL ? (
                <Button
                  type="submit"
                  kind="primary"
                  icon={<Upload />}
                  busy={busyOp === 'batch'}
                  disabled={action.busy || parsedURLs.invalid.length > 0 || batchPlan.overflow > 0}
                >
                  {busyOp === 'batch' ? '正在批量导入…' : `批量导入（${batchPlan.assignments.length} 条订阅）`}
                </Button>
              ) : feedPreview ? (
                <>
                  <Button
                    type="button"
                    icon={<Upload />}
                    busy={busyOp === 'preview'}
                    disabled={action.busy}
                    onClick={() => void action.run(previewSubscription)}
                  >
                    重新预览
                  </Button>
                  <Button
                    type="submit"
                    kind="primary"
                    busy={busyOp === 'apply'}
                    disabled={action.busy}
                  >
                    保存并继续
                  </Button>
                </>
              ) : (
                <Button
                  type="submit"
                  kind="primary"
                  icon={<Upload />}
                  busy={busyOp === 'preview'}
                  disabled={action.busy || (mode === 'url' && parsedURLs.invalid.length > 0)}
                >
                  预览订阅
                </Button>
              )}
              <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(1)}>
                {hasNodes ? '保留现有订阅，下一步' : '跳过此步'}
              </Button>
              <Button type="button" kind="ghost" disabled={action.busy} onClick={() => void dismiss()}>
                稍后配置
              </Button>
            </div>
          </form>
        </>
      )}

      {step === 1 && (
        <>
          <h3>
            <Check class="blue" />
            开启智能分流与地区偏好
          </h3>
          <p>
            {hasNodes
              ? '开启「国内外智能分流 + 自动选点」，大陆地址直连、其余站点默认代理，并在常用地区中自动选择可用节点。'
              : '开启「国内外智能分流」，大陆地址直连、其余站点默认代理；稍后导入订阅即可开启自动选点。'}
          </p>
          {hasNodes ? (
            <>
              <div class="region-options">
                {regionChoices.map((r) => {
                  const chosen = regions.includes(r.code)
                  return (
                    <button
                      type="button"
                      key={r.code}
                      class="choice"
                      aria-pressed={chosen}
                      disabled={!chosen && regions.length >= 3}
                      onClick={() => {
                        regionsTouched.current = true
                        setRegions(chosen ? regions.filter((code) => code !== r.code) : [...regions, r.code])
                      }}
                    >
                      {chosen && <Check class="blue" />}
                      {r.label}
                      {r.count > 0 && <span class="muted">({r.count})</span>}
                    </button>
                  )
                })}
              </div>
              <small>最多选择 3 个地区；不选则使用全部地区。</small>
              {regions.length > 0 && (
                <label class="row">
                  <input
                    type="checkbox"
                    checked={fallback}
                    onChange={(e) => {
                      regionsTouched.current = true
                      setFallback(e.currentTarget.checked)
                    }}
                  />
                  所选地区都不可用时，尝试其他地区
                </label>
              )}
            </>
          ) : (
            <div class="hint amber" role="status">
              当前尚未导入节点订阅；如暂不需要代理可直接跳过此步，广告过滤、DNS 优选与内网域名均可在关闭代理时独立生效。
            </div>
          )}
          <Failure error={action.error} />
          <div class="actions">
            <Button type="button" disabled={action.busy} onClick={() => go(0)}>
              上一步
            </Button>
            <Button
              kind="primary"
              busy={action.busy}
              disabled={action.busy}
              onClick={() => void action.run(applySmartRouting)}
            >
              {status.mode !== 'hybrid' ? '切换智能代理并开启智能分流' : '开启智能分流并继续'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(2)}>
              跳过此步
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => void dismiss()}>
              稍后配置
            </Button>
          </div>
          {status.mode !== 'hybrid' && (
            <small class="amber">
              当前为「{t.modeShort[status.mode] || t.modes[status.mode] || status.mode}」模式，点击主按钮将自动开启智能代理并启用智能分流；如暂不需要代理可跳过此步。
            </small>
          )}
        </>
      )}

      {step === 2 && (
        <>
          <h3>
            <ShieldCheck class="teal" />
            启用去广告规则
          </h3>
          <p>选择推荐的内置 DNS 过滤预设并一键启用，规则列表会按统一周期自动更新；即使关闭代理分流，广告过滤、DNS 优选与内网域名也会通过本地 DNS 独立生效。</p>
          <div class="choices onboarding-ad-choices">
            {(presets.length ? presets : [fallbackAdPreset]).map((p) => {
              const info = describeAdPreset(p)
              const hint = formatRuleHint(info.rule_hint)
              const alreadyOn = installedAdPresets.has(p.id)
              return (
                <button
                  type="button"
                  key={p.id}
                  class="choice"
                  aria-pressed={preset.id === p.id}
                  disabled={action.busy}
                  onClick={() => {
                    setPresetId(p.id)
                    action.clear()
                  }}
                >
                  <div class="shrink">
                    <span class="preset-choice-head">
                      <b>{info.name}</b>
                      {info.recommended && <Badge tone="blue">推荐</Badge>}
                      {alreadyOn && <Badge tone="green">已启用</Badge>}
                      {hint && <Badge tone="muted">{hint}</Badge>}
                    </span>
                    {info.description && <small>{info.description}</small>}
                    {info.warning && (
                      <div class="preset-warning" role="note">
                        <AlertTriangle />
                        <span>{info.warning}</span>
                      </div>
                    )}
                  </div>
                  {preset.id === p.id && <Check class="blue" />}
                </button>
              )
            })}
          </div>
          <Failure error={action.error} />
          <div class="actions">
            <Button type="button" disabled={action.busy} onClick={() => go(1)}>
              上一步
            </Button>
            <Button
              kind="primary"
              icon={<Check />}
              busy={action.busy}
              disabled={action.busy}
              onClick={() => void action.run(enableAdblock)}
            >
              {action.busy ? '正在启用…' : installedAdPresets.has(preset.id) ? '重新同步并继续' : '立即启用并继续'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(3)}>
              {adCount > 0 ? '保留现有规则，下一步' : '跳过此步'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => void dismiss()}>
              稍后配置
            </Button>
          </div>
        </>
      )}

      {step === 3 && (
        <>
          <h3>
            <Check class="green" />
            配置完成与核验
          </h3>
          <Facts
            rows={[
              ['节点订阅', `${count(subscriptionCount)} 个节点`],
              ['分流策略', routing],
              [
                '大陆 IP 规则库',
                outlet.data?.china_ip_rules_ready
                  ? `已就绪${outlet.data.china_ip_rules_loaded ? ` · ${count(outlet.data.china_ip_rules_loaded)} 条` : ''}`
                  : <Badge tone="amber">未安装或未加载</Badge>,
              ],
              [
                '国内全量域名库',
                chinaDomain.data?.exists && chinaDomain.data?.runtime_ready
                  ? `已就绪${(chinaDomain.data.loaded_rules ?? chinaDomain.data.rules_count) ? ` · ${count((chinaDomain.data.loaded_rules ?? chinaDomain.data.rules_count)!)} 条` : ''}`
                  : chinaDomain.data
                    ? <Badge tone="amber">未安装或未加载</Badge>
                    : '—',
              ],
              [
                '海外加速名单',
                gfwRules.data?.exists && gfwRules.data?.runtime_ready
                  ? `已就绪${(gfwRules.data.loaded_rules ?? gfwRules.data.rules_count) ? ` · ${count((gfwRules.data.loaded_rules ?? gfwRules.data.rules_count)!)} 条` : ''}`
                  : gfwRules.data
                    ? <Badge tone="amber">未安装或未加载</Badge>
                    : '—',
              ],
              ['广告过滤规则', `${count(adCount)} 条拦截规则`],
              ['代理核心', coreLabel],
              ['代理模式', t.modes[status.mode] || status.mode],
            ]}
          />
          {(needChinaIP || needChinaDomain || needGFW) && (
            <div class="row wrap between inset" role="status">
              <div class="shrink">
                <b>{status.mode === 'bypass' && !hasNodes ? '核心分流规则库尚未安装（当前未开代理，可选）' : '尚未安装完整核心分流规则库'}</b>
                <small class="muted">一键安装大陆 IP、国内全量域名与海外加速名单后，智能分流和仅名单代理均可免 DNS 精准分流。</small>
              </div>
              <Button
                icon={<Download />}
                busy={chinaIPAction.busy}
                disabled={anyBusy}
                onClick={() => void chinaIPAction.run(installRoutingRules)}
              >
                一键安装分流规则库
              </Button>
            </div>
          )}
          <Failure error={chinaIPAction.error} />
          <small>完成后会自动关闭本向导，你仍可在「系统与维护 → 系统状态 → 快速配置向导」中随时重新打开。</small>
          <Failure error={action.error} />
          <div class="actions">
            <Button type="button" disabled={anyBusy} onClick={() => go(2)}>
              上一步
            </Button>
            <Button kind="primary" busy={action.busy} disabled={anyBusy} onClick={() => void action.run(finish)}>
              完成并进入控制台
            </Button>
          </div>
        </>
      )}
    </WizardDialog>
  )
}
