import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Check, Download, LoaderCircle, Rss, ShieldCheck, Upload, X } from 'lucide-preact'
import { api, useRemote } from './api'
import { describeAdPreset, type AdPreset } from './feed'
import { t } from './i18n'
import { formatRuleHint } from './model'
import { regionLabel } from './routing'
import { Badge, Button, Facts, Failure, Password, Selection, count, useAction, useConsole, type Child } from './ui'

type FeedStatus = {
  merged?: number
  count: number
  exceptions?: number
  skipped?: number
  hours?: number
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
  const [busyOp, setBusyOp] = useState<'preview' | 'apply' | ''>('')
  const [step, setStep] = useState(0)

  // Step 1 subscription
  const [mode, setMode] = useState<'url' | 'file'>('url')
  const [feedURL, setFeedURL] = useState('')
  const [feedText, setFeedText] = useState('')
  const [feedPreview, setFeedPreview] = useState<FeedStatus>()

  // Step 2 smart routing
  const [regions, setRegions] = useState<string[]>([])
  const [fallback, setFallback] = useState(true)

  // Step 3 adblock
  const adFeed = useRemote<FeedStatus>('/feeds/adblock')
  const [presetId, setPresetId] = useState('')

  // Step 4 summary & live Step 2 regions
  const proxyFeed = useRemote<FeedStatus>('/feeds/proxy')
  const outlet = useRemote<Outlet>('/proxy/outlet')
  const chinaDomain = useRemote<RuleLibraryStatus>(step === 3 ? '/rules/china-domain' : null)
  const gfwRules = useRemote<RuleLibraryStatus>(step === 3 ? '/rules/gfw' : null)
  const presets = adFeed.data?.presets || []
  const recommendedPreset = presets.find((p) => describeAdPreset(p).recommended) || presets[0] || fallbackAdPreset
  const preset = presets.find((p) => p.id === presetId) || recommendedPreset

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
      const result = await api<FeedStatus>('/feeds/proxy', 'POST', { action: 'preview', text })
      setFeedPreview(result)
    } finally {
      setBusyOp('')
    }
  }

  async function previewSubscription() {
    setBusyOp('preview')
    try {
      const body =
        mode === 'url'
          ? { action: 'preview', url: feedURL.trim(), hours: 12 }
          : { action: 'preview', text: feedText }
      const result = await api<FeedStatus>('/feeds/proxy', 'POST', body)
      setFeedPreview(result)
    } finally {
      setBusyOp('')
    }
  }

  async function applySubscription() {
    if (!feedPreview?.preview) throw new Error('请先预览订阅')
    setBusyOp('apply')
    try {
      await api('/feeds/proxy', 'POST', { action: 'apply', preview: feedPreview.preview })
      notify('节点订阅已保存')
      await Promise.all([reload(), proxyFeed.reload(), outlet.reload()])
      go(1)
    } finally {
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

  return (
    <WizardDialog title="快速配置向导" close={handleDialogClose} busy={anyBusy}>
      <div class="wizard-steps" aria-label="配置步骤">
        {steps.map((name, index) => (
          <div class={`wizard-step ${index === step ? 'active' : ''} ${index < step ? 'done' : ''}`} key={name}>
            <span>{index < step ? <Check /> : index + 1}</span>
            {name}
          </div>
        ))}
      </div>

      {step === 0 && (
        <>
          <h3>
            <Rss class="blue" />
            导入节点订阅
          </h3>
          <p>导入第三方或自建节点订阅后，下一步可开启智能分流并自动选择可用出口；代理订阅为可选项，如暂不需要代理可直接跳过，广告过滤、DNS 优选与内网域名均支持独立运行。</p>
          <div class="tabs">
            <Selection value={mode} />
            <button
              type="button"
              disabled={action.busy}
              aria-pressed={mode === 'url'}
              onClick={() => {
                setMode('url')
                setFeedPreview(undefined)
                action.clear()
              }}
            >
              HTTPS 订阅
            </button>
            <button
              type="button"
              disabled={action.busy}
              aria-pressed={mode === 'file'}
              onClick={() => {
                setMode('file')
                setFeedPreview(undefined)
                action.clear()
              }}
            >
              本地文件或粘贴
            </button>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (feedPreview?.preview) {
                void action.run(applySubscription)
              } else {
                void action.run(previewSubscription)
              }
            }}
          >
            {mode === 'url' ? (
              <>
                <Password
                  label="订阅直链"
                  icon={<Rss size={18} />}
                  required
                  autoComplete="off"
                  spellcheck={false}
                  placeholder="https://…"
                  value={feedURL}
                  onInput={(e) => {
                    setFeedURL(e.currentTarget.value)
                    setFeedPreview(undefined)
                  }}
                  disabled={action.busy}
                />
                <small>仅支持公网 HTTPS 直链，每 12 小时自动更新一次。</small>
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
                  或粘贴 Clash YAML / 分享链接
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
                    placeholder="proxies:&#10;  - { name: …, type: …, server: …, port: … }"
                  />
                </label>
              </>
            )}
            {feedPreview && (
              <div class="stack tight inset" role="status">
                <b>识别到 {count(feedPreview.count)} 个订阅节点</b>
                <small>确认后将替换或保存到主订阅。</small>
              </div>
            )}
            <Failure error={action.error} />
            <div class="actions">
              {feedPreview ? (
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
                  disabled={action.busy}
                >
                  预览订阅
                </Button>
              )}
              <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(1)}>
                跳过此步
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
                      onClick={() => setRegions(chosen ? regions.filter((code) => code !== r.code) : [...regions, r.code])}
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
                  <input type="checkbox" checked={fallback} onChange={(e) => setFallback(e.currentTarget.checked)} />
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
              {action.busy ? '正在启用…' : '立即启用并继续'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(3)}>
              跳过此步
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
                <b>尚未安装完整核心分流规则库</b>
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
