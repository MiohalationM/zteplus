import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Check, Eye, EyeOff, Layers, Link2, ListFilter, LoaderCircle, RefreshCw, Rss } from 'lucide-preact'
import { api, useRemote } from './api'
import { t } from './i18n'
import {
  AD_REFRESH_PRESET_HOURS,
  DEFAULT_AD_FLASH_BUDGET_BYTES,
  DEFAULT_AD_MAX_LIST_BYTES,
  DEFAULT_AD_MAX_LISTS,
  DEFAULT_AD_MAX_RULES,
  PROXY_SUBSCRIPTION_SLOTS,
  adSlotIndex,
  adSlotKinds,
  formatAdProgressText,
  formatRuleHint,
  isAdSlotConfigured,
  isAdSlotOnline,
  isProxyEnabled,
  maskFeedURL,
  parseSubscriptionURLs,
  planProxySubscriptionSlots,
  resolveProxyFeedError,
  resolveProxyFeedStatus,
  type AdBundle,
  type AdFeedMeta,
  type AdPreset,
  type AdPresetCategory,
  type ProxySubscriptionSlot,
} from './model'
import { sourceNames } from './routing'
import {
  Badge,
  Button,
  Card,
  Confirm,
  CopyButton,
  Failure,
  Meter,
  Modal,
  Password,
  Read,
  Select,
  Selection,
  bytes,
  count,
  time,
  useAction,
  useConsole,
} from './ui'

export { maskFeedURL }
export type { AdBundle, AdFeedMeta, AdPreset, AdPresetCategory }

interface AdPresetFallback {
  name: string
  description: string
  recommended?: boolean
  homepage?: string
  author?: string
  category?: AdPresetCategory
  rule_hint?: number
  size_hint_kb?: number
  warning?: string
}

function presetFallback(
  id: string,
  extra: Omit<AdPresetFallback, 'name' | 'description' | 'warning'>,
): AdPresetFallback {
  const copy = t.adPresets[id]
  return {
    name: copy?.name || id,
    description: copy?.description || '',
    warning: copy?.warning,
    ...extra,
  }
}

export const adPresetMeta: Record<string, AdPresetFallback> = {
  awavenue: presetFallback('awavenue', {
    recommended: true,
    homepage: 'https://github.com/TG-Twilight/AWAvenue-Ads-Rule',
    author: 'AWAvenue-Ads-Rule',
    category: 'cn',
    rule_hint: 977,
    size_hint_kb: 6,
  }),
  anti_ad: presetFallback('anti_ad', {
    recommended: true,
    homepage: 'https://github.com/privacy-protection-tools/anti-AD',
    author: 'privacy-protection-tools',
    category: 'cn',
    rule_hint: 101300,
    size_hint_kb: 731,
  }),
  adguard_dns: presetFallback('adguard_dns', {
    recommended: true,
    homepage: 'https://github.com/AdguardTeam/AdguardFilters',
    author: 'AdGuard',
    category: 'global',
    rule_hint: 205600,
    size_hint_kb: 1606,
  }),
  oisd_small: presetFallback('oisd_small', {
    homepage: 'https://oisd.nl/',
    author: 'OISD',
    category: 'global',
    rule_hint: 68800,
    size_hint_kb: 553,
  }),
  oisd_big: presetFallback('oisd_big', {
    homepage: 'https://oisd.nl/',
    author: 'OISD',
    category: 'global',
    rule_hint: 217300,
    size_hint_kb: 1539,
  }),
  hagezi_normal: presetFallback('hagezi_normal', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'global',
    rule_hint: 177600,
    size_hint_kb: 1258,
  }),
  hagezi_pro: presetFallback('hagezi_pro', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'global',
    rule_hint: 237100,
    size_hint_kb: 1640,
  }),
  hagezi_tif_mini: presetFallback('hagezi_tif_mini', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'privacy',
    rule_hint: 125900,
    size_hint_kb: 805,
  }),
  adrules_dns: presetFallback('adrules_dns', {
    homepage: 'https://github.com/Cats-Team/AdRules',
    author: 'Cats-Team',
    category: 'cn',
    rule_hint: 227100,
    size_hint_kb: 1749,
  }),
  adblockdnslite: presetFallback('adblockdnslite', {
    homepage: 'https://github.com/217heidai/adblockfilters',
    author: '217heidai/adblockfilters',
    category: 'cn',
    rule_hint: 8500,
    size_hint_kb: 57,
  }),
  easylistchina: presetFallback('easylistchina', {
    homepage: 'https://github.com/easylist/easylistchina',
    author: 'The EasyList authors',
    category: 'cn',
    rule_hint: 5800,
    size_hint_kb: 40,
  }),
  easyprivacy: presetFallback('easyprivacy', {
    homepage: 'https://easylist.to/',
    author: 'The EasyList authors',
    category: 'privacy',
    rule_hint: 43700,
    size_hint_kb: 300,
  }),
  peterlowe: presetFallback('peterlowe', {
    homepage: 'https://pgl.yoyo.org/adservers/',
    author: 'Peter Lowe',
    category: 'global',
    rule_hint: 3600,
    size_hint_kb: 22,
  }),
  hagezi_xiaomi: presetFallback('hagezi_xiaomi', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'device',
    rule_hint: 364,
    size_hint_kb: 2,
  }),
  hagezi_huawei: presetFallback('hagezi_huawei', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'device',
    rule_hint: 147,
    size_hint_kb: 1,
  }),
  hagezi_winoffice: presetFallback('hagezi_winoffice', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'device',
    rule_hint: 400,
    size_hint_kb: 2,
  }),
  hagezi_apple: presetFallback('hagezi_apple', {
    homepage: 'https://github.com/hagezi/dns-blocklists',
    author: 'HaGeZi',
    category: 'device',
    rule_hint: 98,
    size_hint_kb: 1,
  }),
}

const adCategoryFilters: { id: 'all' | AdPresetCategory; label: string }[] = [
  { id: 'all', label: t.adblockCategories.all },
  { id: 'cn', label: t.adblockCategories.cn },
  { id: 'global', label: t.adblockCategories.global },
  { id: 'privacy', label: t.adblockCategories.privacy },
  { id: 'device', label: t.adblockCategories.device },
]

export function describeAdPreset(p: AdPreset) {
  const fallback = adPresetMeta[p.id]
  return {
    name: p.name || fallback?.name || p.id,
    description: p.description || fallback?.description || '',
    recommended: p.recommended ?? fallback?.recommended ?? false,
    homepage: p.homepage || fallback?.homepage,
    author: fallback?.author,
    category: (p.category || fallback?.category || 'global') as AdPresetCategory,
    rule_hint: p.rule_hint ?? fallback?.rule_hint,
    size_hint_kb: p.size_hint_kb ?? fallback?.size_hint_kb,
    tags: p.tags || [],
    warning: p.warning || fallback?.warning,
  }
}

export const reasons: Record<string, string> = {
  'user whitelist': '手动放行',
  'user blacklist': '手动拦截',
  'list exception': '列表例外',
  'imported list': '列表拦截',
  'global adblock pause': '过滤已暂停',
  'list match': '基础列表拦截',
}

export type FeedStatus = {
  merged?: number
  added?: number
  removed?: number
  undo?: boolean
  matches?: number[]
  reason?: string
  settings?: { label?: string; priority?: number; usage?: string; manual_refresh?: boolean }
  disabled?: boolean
  quota?: { used: number; total?: number; expires?: number }
  sources?: Record<string, FeedStatus>
  presets?: AdPreset[]
  preset?: string
  online?: boolean
  url?: string
  bytes?: number
  meta?: AdFeedMeta
  count: number
  exceptions: number
  skipped: number
  hours: number
  updated?: string
  next_refresh?: string
  preview?: string
  error?: string
}

function FeedURLChip({ url }: { url?: string }) {
  const masked = maskFeedURL(url)
  if (!url || !masked) return null
  return (
    <span class="feed-url-chip" title={masked}>
      <Link2 aria-hidden="true" />
      <code class="truncate">{masked}</code>
      <CopyButton value={url} label="复制订阅链接" />
    </span>
  )
}

function Quota({ quota }: Pick<FeedStatus, 'quota'>) {
  if (!quota) return null
  return (
    <small>
      {(!!quota.used || !!quota.total) && `已用 ${bytes(quota.used)}${quota.total ? ` / ${bytes(quota.total)}` : ''} `}
      {!!quota.expires && `到期 ${time(new Date(quota.expires * 1000).toISOString())}`}
    </small>
  )
}

type Slot = keyof typeof sourceNames
const slots = Object.keys(sourceNames) as Slot[]

function adRefreshLabel(entry: FeedStatus) {
  const online = isAdSlotOnline(entry)
  const origin = entry.disabled ? '已停用' : online ? '在线订阅' : '本地导入'
  const stamp = entry.updated
    ? `${online ? '上次' : '更新于'} ${time(entry.updated)}`
    : online && !entry.disabled
      ? '等待下载'
      : ''
  const size = entry.bytes ? bytes(entry.bytes) : ''
  return [origin, stamp, size].filter(Boolean).join(' · ')
}

function usageLabel(id: Slot, entry: FeedStatus) {
  if (id === 'fallback') return '应急备用节点'
  if (entry.settings?.usage === 'manual') return '仅手动'
  const priority = entry.settings?.priority || slots.indexOf(id) + 1
  return `${entry.settings?.usage === 'backup' ? '同地区备用' : '日常使用'} · ${['', '高', '中', '低'][priority]}优先级`
}

function ProxySettingsModal({
  slot,
  current,
  action,
  close,
  reload,
  changed,
}: {
  slot: Slot
  current?: FeedStatus
  action: ReturnType<typeof useAction>
  close: () => void
  reload: () => Promise<void>
  changed?: () => void
}) {
  const isOnline = !!(current?.url || current?.hours)
  const prevUrl = (current?.url || '').trim()
  const [url, setUrl] = useState(current?.url || '')
  const [showUrl, setShowUrl] = useState(false)
  const [usage, setUsage] = useState(current?.settings?.usage || 'daily')
  const [priority, setPriority] = useState(current?.settings?.priority || slots.indexOf(slot) + 1)
  const [hours, setHours] = useState(String(current?.hours || 12))
  const trimmedUrl = url.trim()
  const urlChanged = isOnline && trimmedUrl !== prevUrl
  return (
    <Modal title={sourceNames[slot]} close={close} busy={action.busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          const form = new FormData(e.currentTarget)
          void action.run(
            async () => {
              if (isOnline) {
                const nextHours = Number(hours)
                if (!Number.isInteger(nextHours) || nextHours < 1 || nextHours > 168) {
                  throw new Error('刷新间隔需为 1–168 之间的整数小时')
                }
                const nextUrl = url.trim()
                if (prevUrl && !nextUrl) {
                  throw new Error('请输入有效的 HTTPS 订阅链接')
                }
                const nextUrlChanged = nextUrl !== prevUrl
                if (nextUrlChanged || nextHours !== current?.hours) {
                  const body: { action: 'settings'; hours: number; url?: string } = {
                    action: 'settings',
                    hours: nextHours,
                  }
                  if (nextUrlChanged && nextUrl) body.url = nextUrl
                  await api(`/feeds/${slot}`, 'POST', body)
                }
              }
              await api('/proxy/nodes', 'POST', {
                name: slot,
                source: {
                  label: form.get('label'),
                  usage: slot === 'fallback' ? '' : usage,
                  priority: slot === 'fallback' ? 0 : priority,
                  manual_refresh: form.has('manual'),
                },
              })
              await reload()
              changed?.()
            },
            urlChanged ? '订阅链接与设置已保存' : '订阅设置已保存',
            close,
          )
        }}
      >
        {isOnline && (
          <label>
            订阅链接
            <div class="password url-secret">
              <Rss size={18} />
              <input
                type={showUrl ? 'text' : 'password'}
                name="url"
                value={url}
                placeholder="https://…"
                autoComplete="off"
                autoCapitalize="off"
                spellcheck={false}
                disabled={action.busy}
                onInput={(e) => setUrl(e.currentTarget.value)}
              />
              <div class="secret-actions">
                <Button
                  class="square"
                  kind="ghost"
                  aria-label={showUrl ? '隐藏订阅链接' : '显示订阅链接'}
                  title={showUrl ? '隐藏订阅链接' : '显示订阅链接'}
                  disabled={action.busy}
                  onClick={() => setShowUrl((v) => !v)}
                  icon={showUrl ? <EyeOff /> : <Eye />}
                />
                <CopyButton value={trimmedUrl} label="复制订阅链接" />
              </div>
            </div>
            <small>默认隐藏以防窥视，可直接显示、复制或修改 HTTPS 订阅链接后保存。</small>
          </label>
        )}
        <label>
          显示名称
          <input name="label" maxLength={32} defaultValue={current?.settings?.label} placeholder={sourceNames[slot]} />
        </label>
        {slot !== 'fallback' && (
          <>
            <div class="field-group">
              <span class="field-label">参与方式</span>
              <div class="tabs" role="radiogroup" aria-label="参与方式">
                <Selection value={usage} />
                {([
                  ['daily', '日常使用'],
                  ['backup', '同地区备用'],
                  ['manual', '仅手动'],
                ] as const).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    role="radio"
                    aria-checked={usage === val}
                    aria-pressed={usage === val}
                    onClick={() => setUsage(val)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div class="field-group">
              <span class="field-label">优先级</span>
              <div class="tabs" role="radiogroup" aria-label="优先级">
                <Selection value={String(priority)} />
                {([
                  [1, '高'],
                  [2, '中'],
                  [3, '低'],
                ] as const).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    role="radio"
                    aria-checked={priority === val}
                    aria-pressed={priority === val}
                    onClick={() => setPriority(val)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </>
        )}
        {isOnline && (
          <>
            <label>
              刷新间隔（小时）
              <input
                type="number"
                name="hours"
                min="1"
                max="168"
                required
                value={hours}
                disabled={action.busy}
                onInput={(e) => setHours(e.currentTarget.value)}
              />
              <small>支持 1–168 小时，仅调整间隔时不会重新下载订阅。</small>
            </label>
            <label>
              <input type="checkbox" name="manual" defaultChecked={current?.settings?.manual_refresh} /> 仅启动时下载及手动刷新
            </label>
          </>
        )}
        <Failure error={action.error} />
        <div class="actions">
          <Button type="submit" kind="primary" busy={action.busy}>
            {action.busy && urlChanged ? '正在验证并保存…' : '保存设置'}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function AdBundleGrid({
  bundles,
  installedPresets,
  remainingSlots,
  busyOp,
  busy,
  presetTitle,
  onApply,
}: {
  bundles: AdBundle[]
  installedPresets: Set<string>
  remainingSlots: number
  busyOp: string
  busy: boolean
  presetTitle: (id: string) => string
  onApply: (bundle: AdBundle) => void
}) {
  if (!bundles.length) return null
  return (
    <div class="stack tight">
      <div class="row wrap between">
        <span class="adblock-section-title">
          <Layers />
          <b>{t.adblockBundlesTitle}</b>
        </span>
        <small class="muted">一键合并安装，自动去重、零已知误杀</small>
      </div>
      <div class="adblock-bundles">
        {bundles.map((b) => {
          const missing = b.preset_ids.filter((id) => !installedPresets.has(id))
          const done = b.preset_ids.length > 0 && missing.length === 0
          const noSpace = !done && missing.length > remainingSlots
          const hint = formatRuleHint(b.rule_hint)
          return (
            <div key={b.id} class={`adblock-bundle-card ${b.recommended ? 'recommended' : ''}`}>
              <div class="stack tight">
                <div class="preset-choice-head">
                  <b>{b.name}</b>
                  {b.recommended && <Badge tone="blue">推荐</Badge>}
                  {hint && <Badge tone="teal">{hint}</Badge>}
                </div>
                <small>{b.description}</small>
                <small class="muted">含：{b.preset_ids.map(presetTitle).join(' + ')}</small>
                {!!b.tags?.length && (
                  <div class="row wrap adblock-tags">
                    {b.tags.map((tag) => (
                      <span key={tag} class="dns-tag">
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </div>
              <div class="adblock-bundle-foot">
                {done ? (
                  <Badge tone="green">{t.adblockBundleApplied}</Badge>
                ) : (
                  <Button
                    type="button"
                    kind={b.recommended ? 'primary' : ''}
                    busy={busyOp === `bundle:${b.id}`}
                    disabled={busy || noSpace}
                    title={noSpace ? `还需 ${missing.length} 个空余位置（当前剩 ${remainingSlots} 个）` : undefined}
                    onClick={() => onApply(b)}
                  >
                    {t.adblockBundleApply}
                  </Button>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function FeedCard({ kind, changed }: { kind: 'proxy' | 'adblock'; changed?: () => void }) {
  const proxy = kind === 'proxy'
  const { status, notify } = useConsole()
  const proxyOn = isProxyEnabled(status)
  const [slot, setSlot] = useState<Slot>('proxy')
  const source = useRemote<FeedStatus>(`/feeds/${kind}`, 60000)
  const prevProxyOn = useRef(proxyOn)
  useEffect(() => {
    if (proxy && prevProxyOn.current !== proxyOn) {
      prevProxyOn.current = proxyOn
      void source.reload()
    }
  }, [proxy, proxyOn, source.reload])
  const [adSlot, setAdSlot] = useState('adblock')
  const [match, setMatch] = useState<FeedStatus>()
  const path = `/feeds/${proxy ? slot : adSlot}`
  const sources = source.data?.sources
  const meta = source.data?.meta
  const maxLists = meta?.max_lists || DEFAULT_AD_MAX_LISTS
  const maxRules = meta?.max_rules || DEFAULT_AD_MAX_RULES
  const maxListBytes = meta?.max_list_bytes || DEFAULT_AD_MAX_LIST_BYTES
  const flashBudgetBytes = meta?.flash_budget_bytes || DEFAULT_AD_FLASH_BUDGET_BYTES
  const mergedRules = meta?.merged_rules ?? source.data?.merged ?? 0
  const mergedBlock = meta?.merged_block ?? source.data?.merged ?? 0
  const mergedAllow = meta?.merged_allow ?? 0
  const flashUsedBytes = meta?.flash_used_bytes ?? 0
  const adAutoRefresh = meta ? meta.auto_refresh : true
  const adRefreshHours = meta?.refresh_hours || 24
  const bundles = meta?.bundles || []
  const adSlots = adSlotKinds(maxLists, sources ? Object.keys(sources) : undefined)
  const current = sources?.[proxy ? slot : adSlot]
  const configured = (id: string) => {
    const entry = sources?.[id]
    if (proxy) return !!(entry?.url || entry?.hours || entry?.count || entry?.exceptions || entry?.error || entry?.disabled)
    return isAdSlotConfigured(entry)
  }
  const configuredAdSlots = adSlots.filter(configured)
  const emptyAdSlots = adSlots.filter((id) => !configured(id))
  const adEmpty = emptyAdSlots[0]
  const remainingSlots = emptyAdSlots.length
  const hasOnlineAdSlots = configuredAdSlots.some((id) => {
    const entry = sources?.[id]
    return isAdSlotOnline(entry) && !entry?.disabled
  })
  const installedPresets = new Set(
    adSlots
      .map((id) => sources?.[id]?.preset)
      .filter((id): id is string => !!id),
  )
  const activeCount = slots.reduce((total, id) => total + (sources?.[id]?.disabled ? 0 : sources?.[id]?.count || 0), 0)
  const empty = slots.find((id) => !configured(id))
  const action = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [liveProgress, setLiveProgress] = useState('')
  const [elapsed, setElapsed] = useState(0)
  const [dialog, show] = useState<'preset' | 'url' | 'file' | 'remove' | 'disable' | 'settings' | 'undo'>()
  const localAdBusy =
    !proxy &&
    (busyOp === 'install_batch' || busyOp === 'install' || busyOp === 'refresh_all' || busyOp.startsWith('bundle:'))
  const adProgressActive = localAdBusy || (!proxy && !!meta?.busy)
  const adBusy = action.busy || (!proxy && !!meta?.busy)
  useEffect(() => {
    if (!adProgressActive) {
      setLiveProgress('')
      setElapsed(0)
      return
    }
    let disposed = false
    let inFlight = false
    const startedAt = Date.now()
    setElapsed(0)
    const tick = window.setInterval(() => {
      if (!disposed) setElapsed(Math.max(0, Math.floor((Date.now() - startedAt) / 1000)))
    }, 1000)
    const poll = () => {
      if (disposed || inFlight) return
      inFlight = true
      void api<FeedStatus>('/feeds/adblock')
        .then((res) => {
          if (disposed) return
          const nextProg = res.meta?.progress?.trim() || ''
          if (nextProg) setLiveProgress(nextProg)
          if (!localAdBusy && !res.meta?.busy) {
            void source.reload()
          }
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false
        })
    }
    const first = window.setTimeout(poll, 350)
    const timer = window.setInterval(poll, 1000)
    return () => {
      disposed = true
      clearTimeout(first)
      clearInterval(tick)
      clearInterval(timer)
    }
  }, [adProgressActive, localAdBusy, source.reload])
  const [replacing, setReplacing] = useState(false)
  const [presetID, selectPreset] = useState('')
  const [selectedPresets, setSelectedPresets] = useState<string[]>([])
  const [category, setCategory] = useState<'all' | AdPresetCategory>('all')
  const [preview, setPreview] = useState<FeedStatus>()
  const [proxyURLInput, setProxyURLInput] = useState('')
  const [proxyBatchProgress, setProxyBatchProgress] = useState('')
  const [proxyBatchResults, setProxyBatchResults] = useState<
    { slot: ProxySubscriptionSlot; url: string; ok: boolean; count?: number; error?: string }[]
  >([])
  const configuredProxySlots = new Set<string>(proxy ? PROXY_SUBSCRIPTION_SLOTS.filter(configured) : [])
  const emptyProxySlots = proxy ? PROXY_SUBSCRIPTION_SLOTS.filter((id) => !configured(id)) : []
  const allowProxyBatchURL = proxy && dialog === 'url' && !configured(slot) && slot !== 'fallback'
  const parsedProxyURLs = allowProxyBatchURL ? parseSubscriptionURLs(proxyURLInput) : { urls: [], duplicates: 0, invalid: [] }
  const proxyBatchPlan = allowProxyBatchURL
    ? planProxySubscriptionSlots(parsedProxyURLs.urls, configuredProxySlots, slot as ProxySubscriptionSlot)
    : { assignments: [], overflow: 0 }
  const isProxyBatchURL = allowProxyBatchURL && parsedProxyURLs.urls.length > 1
  const presets = source.data?.presets || []
  const preset = presets.find((p) => p.id === presetID) || presets.find((p) => describeAdPreset(p).recommended) || presets[0]
  const missingAdRules = !proxy && mergedRules === 0 && configuredAdSlots.length === 0
  const selectedPresetUsedElsewhere = !!(preset && adSlots.some((id) => id !== adSlot && sources?.[id]?.preset === preset.id))
  const batchMode = !proxy && !replacing && dialog === 'preset'
  const allPresetsAdded = presets.length > 0 && presets.every((p) => installedPresets.has(p.id))

  const categoryCounts = presets.reduce<Record<string, number>>(
    (acc, p) => {
      const cat = describeAdPreset(p).category
      acc.all = (acc.all || 0) + 1
      acc[cat] = (acc[cat] || 0) + 1
      return acc
    },
    { all: 0 },
  )
  const filteredPresets =
    category === 'all' ? presets : presets.filter((p) => describeAdPreset(p).category === category)

  const adRefreshSelectOptions = [
    ...AD_REFRESH_PRESET_HOURS.map((h) => ({
      value: String(h),
      label: t.adblockRefreshOptions[String(h)] || `每 ${h} 小时`,
    })),
    ...(adAutoRefresh && !(AD_REFRESH_PRESET_HOURS as readonly number[]).includes(adRefreshHours)
      ? [{ value: String(adRefreshHours), label: `每 ${adRefreshHours} 小时` }]
      : []),
  ]

  function runOp(op: string, task: () => Promise<void>, message?: string, done?: () => void) {
    setBusyOp(op)
    void action.run(
      async () => {
        try {
          await task()
        } finally {
          setBusyOp('')
        }
      },
      message,
      done,
    )
  }
  const summary = (s: FeedStatus) =>
    proxy ? `${count(s.count)} 个订阅条目` : `${count(s.count)} 条拦截 · ${count(s.exceptions)} 条例外 · 跳过 ${count(s.skipped)} 条`
  const presetTitle = (id?: string) => {
    if (!id) return ''
    const found = presets.find((p) => p.id === id)
    if (found) return describeAdPreset(found).name
    return adPresetMeta[id]?.name || id
  }
  function open(next?: typeof dialog, preferredPreset?: string, replaceMode?: boolean) {
    action.clear()
    setPreview(undefined)
    setProxyURLInput('')
    setProxyBatchProgress('')
    setProxyBatchResults([])
    const isReplace = replaceMode !== undefined ? replaceMode : next ? replacing : false
    if (replaceMode !== undefined || !next) setReplacing(isReplace)
    if (next === 'preset') {
      setCategory('all')
      const available = presets.filter((p) => !installedPresets.has(p.id))
      if (isReplace) {
        const nextPreset = preferredPreset || available[0]?.id || presets[0]?.id || ''
        selectPreset(nextPreset)
      } else {
        setSelectedPresets([])
      }
    }
    show(next)
  }
  async function change(operation: string, target = path) {
    try {
      await api(target, 'POST', { action: operation, preview: preview?.preview })
      setMatch(undefined)
      changed?.()
    } finally {
      setPreview(undefined)
      await source.reload()
    }
  }
  async function installPreset(p: AdPreset) {
    await api<FeedStatus>(path, 'POST', { action: 'install', preset: p.id })
    setMatch(undefined)
    changed?.()
    await source.reload()
  }
  async function installBatchPresets(ids: string[]) {
    if (!ids.length) return
    try {
      await api<FeedStatus>('/feeds/adblock', 'POST', { action: 'install_batch', presets: ids })
      setMatch(undefined)
      changed?.()
    } finally {
      await source.reload()
    }
  }
  function applyBundle(bundle: AdBundle, closeModal = false) {
    runOp(
      `bundle:${bundle.id}`,
      () => installBatchPresets(bundle.preset_ids),
      `已启用推荐组合「${bundle.name}」`,
      closeModal ? () => open() : undefined,
    )
  }
  function toggleBatchPreset(id: string) {
    action.clear()
    setSelectedPresets((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id)
      if (prev.length >= remainingSlots) return prev
      return [...prev, id]
    })
  }

  const selectedPresetInfo = preset ? describeAdPreset(preset) : undefined
  const ruleRatio = maxRules > 0 ? mergedRules / maxRules : 0
  const flashRatio = flashBudgetBytes > 0 ? flashUsedBytes / flashBudgetBytes : 0
  const progressBanner = adProgressActive ? (
    <div class="adblock-progress-banner" role="status" aria-live="polite">
      <LoaderCircle class="spin blue" />
      <span>{formatAdProgressText(liveProgress || meta?.progress, elapsed, t.adblockProgressDefault)}</span>
    </div>
  ) : null

  return (
    <Card
      class={proxy ? 'source-card span' : 'feed-card span'}
      title={
        <>
          <Rss class={proxy ? 'blue' : 'teal'} />
          {proxy ? '节点订阅' : '过滤列表'}
        </>
      }
      side={
        proxy &&
        sources &&
        empty && (
          <Button
            kind="primary"
            disabled={action.busy}
            onClick={() => {
              setSlot(empty)
              open(empty === 'fallback' ? 'file' : 'url')
            }}
          >
            添加订阅或节点
          </Button>
        )
      }
    >
      <Read source={source}>
        {(s) =>
          proxy ? (
            <>
              {!sources && <Failure error="请更新 ZTEPlus 服务后再管理多个订阅来源" />}
              {slots.filter(configured).map((id) => {
                const entry = sources![id]
                const online = !!(entry.hours || entry.url)
                const feedError = resolveProxyFeedError(entry.error, proxyOn)
                return (
                  <div key={id} class="row wrap between source-row">
                    <div class="stack tight">
                      <div class="row wrap">
                        <b>{entry.settings?.label || sourceNames[id]}</b>
                        {entry.settings?.label && <small>{sourceNames[id]}</small>}
                        <Badge tone={!proxyOn && !entry.disabled && entry.count === 0 ? 'muted' : undefined}>
                          {!proxyOn && !entry.disabled && entry.count === 0 ? '待同步' : `${entry.count} 个条目`}
                        </Badge>
                      </div>
                      {(!entry.disabled || !!entry.url) && (
                        <div class="row wrap source-meta-row">
                          {!entry.disabled && <small>{usageLabel(id, entry)}</small>}
                          <FeedURLChip url={entry.url} />
                        </div>
                      )}
                      <small>{resolveProxyFeedStatus(entry, proxyOn, time)}</small>
                      <Quota quota={entry.quota} />
                      <Failure error={feedError} />
                    </div>
                    <div class="actions">
                      {online && !entry.disabled && (
                        <Button
                          icon={<RefreshCw />}
                          busy={busyOp === `refresh:${id}`}
                          disabled={action.busy}
                          onClick={() => runOp(`refresh:${id}`, () => change('refresh', `/feeds/${id}`), '已刷新')}
                        >
                          刷新
                        </Button>
                      )}
                      {entry.disabled ? (
                        <Button
                          busy={busyOp === `toggle:${id}`}
                          disabled={action.busy}
                          onClick={() => runOp(`toggle:${id}`, () => change('enable', `/feeds/${id}`), '已启用')}
                        >
                          启用
                        </Button>
                      ) : (
                        !!(entry.count || online) && (
                          <Button
                            disabled={action.busy}
                            onClick={() => {
                              setSlot(id)
                              open('disable')
                            }}
                          >
                            停用
                          </Button>
                        )
                      )}
                      <Button
                        disabled={action.busy}
                        onClick={() => {
                          setSlot(id)
                          open('settings')
                        }}
                      >
                        设置
                      </Button>
                      <Button
                        disabled={action.busy}
                        onClick={() => {
                          setSlot(id)
                          open(online ? 'url' : 'file')
                        }}
                      >
                        更换
                      </Button>
                      <Button
                        kind="ghost"
                        class="red"
                        disabled={action.busy}
                        onClick={() => {
                          setSlot(id)
                          open('remove')
                        }}
                      >
                        移除
                      </Button>
                    </div>
                  </div>
                )
              })}
              <small>
                {slots.some(configured)
                  ? `已启用 ${activeCount} / 512 个条目`
                  : '先添加主订阅，再到「当前出口」开启自动选点或手动固定节点。'}
              </small>
              {!dialog && <Failure error={action.error} />}
            </>
          ) : (
            <>
              <div class="row wrap between">
                <div class="stack tight">
                  <b>合并去重后 {count(mergedRules)} 条规则</b>
                  <small class="muted">
                    已启用 {configuredAdSlots.length} / {maxLists} 个列表
                  </small>
                </div>
                <div class="actions">
                  {s.undo && (
                    <Button disabled={adBusy} onClick={() => open('undo')}>
                      恢复上一版规则
                    </Button>
                  )}
                  {adEmpty && (
                    <Button
                      kind="primary"
                      icon={<ListFilter />}
                      disabled={adBusy}
                      onClick={() => {
                        setAdSlot(adEmpty)
                        open(presets.length ? 'preset' : 'url', undefined, false)
                      }}
                    >
                      添加列表
                    </Button>
                  )}
                </div>
              </div>

              <div class="adblock-budget">
                <div class="gauge inset">
                  <div class="gauge-head">
                    <span>{t.adblockRuleBudget}</span>
                    <b>
                      {count(mergedRules)} / {count(maxRules)} 条
                    </b>
                  </div>
                  <Meter
                    label={t.adblockRuleBudget}
                    value={mergedRules}
                    max={maxRules}
                    tone={ruleRatio >= 0.85 ? 'amber' : 'teal'}
                  />
                  <small class="muted">
                    拦截 {count(mergedBlock)} 条{mergedAllow > 0 ? ` · 例外 ${count(mergedAllow)} 条` : ''}
                  </small>
                </div>
                <div class="gauge inset">
                  <div class="gauge-head">
                    <span>{t.adblockFlashBudget}</span>
                    <b>
                      {bytes(flashUsedBytes)} / {bytes(flashBudgetBytes)}
                    </b>
                  </div>
                  <Meter
                    label={t.adblockFlashBudget}
                    value={flashUsedBytes}
                    max={flashBudgetBytes}
                    tone={flashRatio >= 0.85 ? 'amber' : 'blue'}
                  />
                  <small class="muted">
                    {meta?.plugin_free_bytes != null
                      ? `可用存储 ${bytes(meta.plugin_free_bytes)}`
                      : '按去重规则与缓存空间动态管控'}
                  </small>
                </div>
              </div>

              <div class="inset adblock-refresh-bar">
                <div class="adblock-refresh-controls">
                  <label class="adblock-refresh-field">
                    <span>{t.adblockRefreshTitle}</span>
                    <Select
                      aria-label={t.adblockRefreshTitle}
                      value={adAutoRefresh ? String(adRefreshHours) : '0'}
                      disabled={adBusy}
                      options={adRefreshSelectOptions}
                      onChange={(nextVal) => {
                        const v = Number(nextVal)
                        runOp(
                          'ad-refresh',
                          async () => {
                            await api(
                              '/feeds/adblock',
                              'POST',
                              v > 0 ? { action: 'settings', auto_refresh: true, hours: v } : { action: 'settings', auto_refresh: false },
                            )
                            await source.reload()
                            changed?.()
                          },
                          t.adblockRefreshUpdated,
                        )
                      }}
                    />
                  </label>
                  <Button
                    icon={<RefreshCw />}
                    busy={busyOp === 'refresh_all'}
                    disabled={adBusy || !hasOnlineAdSlots}
                    onClick={() => runOp('refresh_all', () => change('refresh_all', '/feeds/adblock'), t.adblockRefreshAllDone)}
                  >
                    {t.adblockRefreshAll}
                  </Button>
                </div>
                <small class="muted">
                  {!adAutoRefresh
                    ? t.adblockRefreshManualNote
                    : meta?.next_refresh
                      ? t.adblockRefreshNextNote(time(meta.next_refresh))
                      : t.adblockRefreshIdleNote}
                </small>
              </div>

              {progressBanner}

              {missingAdRules && bundles.length > 0 && (
                <AdBundleGrid
                  bundles={bundles}
                  installedPresets={installedPresets}
                  remainingSlots={remainingSlots}
                  busyOp={busyOp}
                  busy={adBusy}
                  presetTitle={presetTitle}
                  onApply={(b) => applyBundle(b, false)}
                />
              )}

              {configuredAdSlots.map((id) => {
                const entry = sources![id]
                const slotNum = adSlotIndex(id) + 1
                const online = isAdSlotOnline(entry)
                return (
                  <div key={id} class="row wrap between source-row">
                    <div class="stack tight">
                      <div class="row wrap source-meta-row">
                        <b>
                          列表 {slotNum} · {presetTitle(entry.preset) || (online ? '自定义订阅' : '本地导入')}
                        </b>
                        {!entry.preset && online && <FeedURLChip url={entry.url} />}
                      </div>
                      <small>{summary(entry)}</small>
                      <small>{adRefreshLabel(entry)}</small>
                      <Failure error={entry.error} />
                    </div>
                    <div class="actions">
                      {online && !entry.disabled && (
                        <Button
                          busy={busyOp === `refresh:${id}`}
                          disabled={adBusy}
                          onClick={() => runOp(`refresh:${id}`, () => change('refresh', `/feeds/${id}`), '已更新')}
                        >
                          立即更新
                        </Button>
                      )}
                      <Button
                        busy={busyOp === `toggle:${id}`}
                        disabled={adBusy}
                        onClick={() =>
                          runOp(`toggle:${id}`, () => change(entry.disabled ? 'enable' : 'disable', `/feeds/${id}`), '已更新')
                        }
                      >
                        {entry.disabled ? '启用' : '停用'}
                      </Button>
                      <Button
                        disabled={adBusy}
                        onClick={() => {
                          setAdSlot(id)
                          open(entry.preset ? 'preset' : online ? 'url' : 'file', entry.preset, true)
                        }}
                      >
                        更换
                      </Button>
                      <Button
                        class="red"
                        kind="ghost"
                        disabled={adBusy}
                        onClick={() => {
                          setAdSlot(id)
                          open('remove')
                        }}
                      >
                        移除
                      </Button>
                    </div>
                  </div>
                )
              })}

              <small>
                {missingAdRules
                  ? '可直接点击上方推荐组合一键启用，或点击「添加列表」自由挑选预设、订阅链接或导入本地规则。'
                  : '支持 AdBlock / uBlock 域名规则、例外、hosts 与纯域名；页面元素隐藏仍由浏览器插件负责。'}
              </small>
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  const domain = new FormData(e.currentTarget).get('domain')
                  runOp('lookup', async () =>
                    setMatch(await api<FeedStatus>('/feeds/adblock', 'POST', { action: 'lookup', domain })),
                  )
                }}
              >
                <div class="row wrap">
                  <input required name="domain" placeholder="输入域名查询过滤来源" onInput={() => setMatch(undefined)} />
                  <Button type="submit" busy={busyOp === 'lookup'} disabled={action.busy}>
                    查询规则
                  </Button>
                </div>
                {match && (
                  <small>
                    {reasons[match.reason || ''] || '未命中，允许解析'}
                    {match.matches && ` · 列表 ${match.matches.join('、')}`}
                  </small>
                )}
              </form>
              {!dialog && <Failure error={action.error} />}
            </>
          )
        }
      </Read>
      {dialog === 'settings' && proxy ? (
        <ProxySettingsModal
          key={slot}
          slot={slot}
          current={current}
          action={action}
          close={() => open()}
          reload={source.reload}
          changed={changed}
        />
      ) : dialog === 'disable' ? (
        <Confirm title={`停用${sourceNames[slot]}`} close={() => open()} task={() => change('disable')} success="已停用">
          保留来源设置，暂停刷新并移出节点列表。若正在使用此来源，自动模式会尝试切换，手动固定的出口将暂停。
        </Confirm>
      ) : dialog === 'undo' ? (
        <Confirm
          title="恢复上一版规则"
          close={() => open()}
          task={() => change('undo', '/feeds/adblock')}
          success="已恢复上一版过滤列表"
        >
          将恢复为上一次修改前的过滤列表配置，是否继续？
        </Confirm>
      ) : dialog === 'remove' ? (
        <Confirm title="移除当前来源" danger close={() => open()} task={() => change('remove')} success="已移除">
          {proxy
            ? `移除「${sourceNames[slot]}」。如果当前出口属于该来源，自动模式会尝试其他节点，手动模式需重新选择出口。`
            : '移除导入列表及其例外，保留手动设置的黑白名单。'}
        </Confirm>
      ) : (
        dialog && (
          <Modal
            wide={!proxy && dialog === 'preset'}
            title={
              proxy
                ? '导入代理节点'
                : batchMode
                  ? '添加内置过滤列表'
                  : `${replacing ? '更换' : '导入'} DNS 过滤列表 ${adSlotIndex(adSlot) + 1}`
            }
            close={() => open()}
            busy={action.busy}
          >
            {proxy && (
              <label>
                保存到
                <Select
                  aria-label="保存到"
                  disabled={action.busy || configured(slot)}
                  value={slot}
                  options={slots.map((id) => ({
                    value: id,
                    label: `${sourceNames[id]}${configured(id) ? ' · 替换' : ''}`,
                    disabled: id !== slot && configured(id),
                  }))}
                  onChange={(next) => {
                    setSlot(next as Slot)
                    setPreview(undefined)
                    action.clear()
                  }}
                />
              </label>
            )}
            {proxy && slot === 'fallback' && <small>只导入一个节点。日常候选均未通过检测时才会使用。</small>}

            {!proxy && dialog === 'preset' ? (
              <div class="modal-sticky adblock-picker-sticky">
                <div class="tabs">
                  <Selection value={dialog} />
                  {!!presets.length && (
                    <button type="button" disabled={action.busy} aria-pressed={true} onClick={() => open('preset')}>
                      内置推荐
                    </button>
                  )}
                  <button type="button" disabled={action.busy} aria-pressed={false} onClick={() => open('url')}>
                    HTTPS 订阅
                  </button>
                  <button type="button" disabled={action.busy} aria-pressed={false} onClick={() => open('file')}>
                    文件或粘贴
                  </button>
                </div>
                <div class="stack tight">
                  <div class="row wrap between">
                    <small>
                      已用 <b>{configuredAdSlots.length}</b> / {maxLists} 列表 · {count(mergedRules)} / {count(maxRules)} 条
                    </small>
                    <small class="muted">
                      {batchMode
                        ? selectedPresets.length > 0
                          ? `已勾选 ${selectedPresets.length} 个（剩余 ${Math.max(0, remainingSlots - selectedPresets.length)} 空位）`
                          : `还可添加 ${remainingSlots} 个列表`
                        : `缓存 ${bytes(flashUsedBytes)} / ${bytes(flashBudgetBytes)}`}
                    </small>
                  </div>
                  <Meter
                    label={t.adblockRuleBudget}
                    value={mergedRules}
                    max={maxRules}
                    tone={ruleRatio >= 0.85 ? 'amber' : 'teal'}
                  />
                </div>
                <div class="filter-chips" role="group" aria-label="规则分类筛选">
                  {adCategoryFilters.map((cat) => {
                    const n = categoryCounts[cat.id] || 0
                    if (cat.id !== 'all' && n === 0) return null
                    return (
                      <button
                        key={cat.id}
                        type="button"
                        class="filter-chip"
                        aria-pressed={category === cat.id}
                        disabled={action.busy}
                        onClick={() => setCategory(cat.id)}
                      >
                        {cat.label}
                        <span>{n}</span>
                      </button>
                    )
                  })}
                </div>
                {progressBanner}
              </div>
            ) : (
              <div class="tabs">
                <Selection value={dialog} />
                {!!presets.length && (
                  <button type="button" disabled={action.busy} aria-pressed={dialog === 'preset'} onClick={() => open('preset')}>
                    内置推荐
                  </button>
                )}
                <button type="button" disabled={action.busy} aria-pressed={dialog === 'url'} onClick={() => open('url')}>
                  HTTPS 订阅
                </button>
                <button type="button" disabled={action.busy} aria-pressed={dialog === 'file'} onClick={() => open('file')}>
                  文件或粘贴
                </button>
              </div>
            )}

            <form
              key={`${dialog}-${replacing}`}
              onInput={() => setPreview(undefined)}
              onSubmit={(e) => {
                e.preventDefault()
                if (dialog === 'preset') {
                  if (batchMode) {
                    const countSel = selectedPresets.length
                    const single = countSel === 1 ? presets.find((p) => p.id === selectedPresets[0]) : undefined
                    const msg = single
                      ? `已启用 ${describeAdPreset(single).name}`
                      : `已批量添加 ${countSel} 个过滤列表`
                    runOp('install_batch', () => installBatchPresets(selectedPresets), msg, () => open())
                    return
                  }
                  if (preset) {
                    const info = describeAdPreset(preset)
                    runOp('install', () => installPreset(preset), `已启用 ${info.name}`, () => open())
                    return
                  }
                }
                const form = new FormData(e.currentTarget)
                setPreview(undefined)
                if (allowProxyBatchURL) {
                  const hours = Number(form.get('hours')) || 12
                  if (parsedProxyURLs.invalid.length > 0) {
                    void action.run(async () => {
                      throw new Error(`存在 ${parsedProxyURLs.invalid.length} 条非 HTTPS 链接，请仅填写公网 https:// 地址`)
                    })
                    return
                  }
                  if (proxyBatchPlan.overflow > 0) {
                    void action.run(async () => {
                      throw new Error(`当前剩余 ${emptyProxySlots.length} 个空闲订阅槽位，请保留最多 ${emptyProxySlots.length} 条链接`)
                    })
                    return
                  }
                  if (isProxyBatchURL) {
                    runOp('proxy_batch', async () => {
                      setProxyBatchResults([])
                      const results: { slot: ProxySubscriptionSlot; url: string; ok: boolean; count?: number; error?: string }[] = []
                      try {
                        for (let i = 0; i < proxyBatchPlan.assignments.length; i++) {
                          const item = proxyBatchPlan.assignments[i]
                          setProxyBatchProgress(`正在导入第 ${i + 1}/${proxyBatchPlan.assignments.length} 条（${sourceNames[item.slot]}）…`)
                          try {
                            const prev = await api<FeedStatus>(`/feeds/${item.slot}`, 'POST', {
                              action: 'preview',
                              url: item.url,
                              hours,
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
                          setProxyBatchResults([...results])
                        }
                        setMatch(undefined)
                        changed?.()
                        await source.reload()
                        const okItems = results.filter((r) => r.ok)
                        const failedItems = results.filter((r) => !r.ok)
                        const totalNodes = okItems.reduce((sum, r) => sum + (r.count || 0), 0)
                        if (failedItems.length === 0) {
                          notify(`已批量导入 ${okItems.length} 条订阅（共 ${count(totalNodes)} 个节点）`)
                          open()
                        } else {
                          setProxyURLInput(failedItems.map((r) => r.url).join('\n'))
                          if (okItems.length > 0) {
                            notify(`已导入 ${okItems.length} 条订阅，${failedItems.length} 条失败（已保留失败链接）`)
                          } else {
                            throw new Error(`${failedItems.length} 条订阅均导入失败，请检查下方原因后重试`)
                          }
                        }
                      } finally {
                        setProxyBatchProgress('')
                      }
                    })
                    return
                  }
                  const single = proxyBatchPlan.assignments[0]
                  if (!single) {
                    void action.run(async () => {
                      throw new Error('请输入至少一条公网 https:// 订阅链接')
                    })
                    return
                  }
                  void action.run(async () => {
                    setPreview(await api<FeedStatus>(`/feeds/${single.slot}`, 'POST', { action: 'preview', url: single.url, hours }))
                  })
                  return
                }
                void action.run(async () => {
                  const body =
                    dialog === 'url'
                      ? proxy
                        ? { url: String(form.get('url')).trim(), hours: Number(form.get('hours')) }
                        : { url: String(form.get('url')).trim() }
                      : { text: form.get('rules') }
                  setPreview(await api<FeedStatus>(path, 'POST', { action: 'preview', ...body }))
                })
              }}
            >
              {dialog === 'preset' && batchMode ? (
                <>
                  {bundles.length > 0 && category === 'all' && (
                    <AdBundleGrid
                      bundles={bundles}
                      installedPresets={installedPresets}
                      remainingSlots={remainingSlots}
                      busyOp={busyOp}
                      busy={action.busy}
                      presetTitle={presetTitle}
                      onApply={(b) => applyBundle(b, true)}
                    />
                  )}
                  <small class="muted">
                    {allPresetsAdded
                      ? '所有内置推荐列表均已添加，可切换到「HTTPS 订阅」或「文件或粘贴」添加自定义列表。'
                      : '勾选下方内置列表可一次合并安装，全部列表按「统一自动更新」周期自动刷新。'}
                  </small>
                  <div class="choices">
                    {filteredPresets.map((p) => {
                      const info = describeAdPreset(p)
                      const alreadyAdded = installedPresets.has(p.id)
                      const checked = !alreadyAdded && selectedPresets.includes(p.id)
                      const capped = !checked && selectedPresets.length >= remainingSlots
                      const hint = formatRuleHint(info.rule_hint)
                      return (
                        <button
                          type="button"
                          key={p.id}
                          role="checkbox"
                          aria-checked={alreadyAdded || checked}
                          aria-pressed={checked}
                          class="choice"
                          disabled={action.busy || alreadyAdded || capped}
                          onClick={() => toggleBatchPreset(p.id)}
                        >
                          <div class="shrink">
                            <span class="preset-choice-head">
                              <b>{info.name}</b>
                              {info.recommended && <Badge tone="blue">推荐</Badge>}
                              {hint && <Badge tone="muted">{hint}</Badge>}
                              {alreadyAdded && <Badge tone="green">已添加</Badge>}
                            </span>
                            {info.description && <small>{info.description}</small>}
                            {!!info.tags.length && (
                              <div class="row wrap adblock-tags">
                                {info.tags.map((tag) => (
                                  <span key={tag} class="dns-tag">
                                    {tag}
                                  </span>
                                ))}
                              </div>
                            )}
                            {info.warning && (
                              <div class="preset-warning" role="note">
                                <AlertTriangle />
                                <span>{info.warning}</span>
                              </div>
                            )}
                          </div>
                          <span class={`check-box ${alreadyAdded || checked ? 'on' : ''}`} aria-hidden="true">
                            {(alreadyAdded || checked) && <Check />}
                          </span>
                        </button>
                      )
                    })}
                  </div>
                </>
              ) : dialog === 'preset' && preset && selectedPresetInfo ? (
                <>
                  <div class="choices">
                    {filteredPresets.map((p) => {
                      const info = describeAdPreset(p)
                      const enabledElsewhere = adSlots.some((id) => id !== adSlot && sources?.[id]?.preset === p.id)
                      const hint = formatRuleHint(info.rule_hint)
                      return (
                        <button
                          type="button"
                          key={p.id}
                          class="choice"
                          disabled={action.busy || enabledElsewhere}
                          aria-pressed={p.id === preset.id && !enabledElsewhere}
                          onClick={() => {
                            selectPreset(p.id)
                            setPreview(undefined)
                            action.clear()
                          }}
                        >
                          <div class="shrink">
                            <span class="preset-choice-head">
                              <b>{info.name}</b>
                              {info.recommended && <Badge tone="blue">推荐</Badge>}
                              {hint && <Badge tone="muted">{hint}</Badge>}
                              {enabledElsewhere && <Badge tone="green">已添加</Badge>}
                            </span>
                            {info.description && <small>{info.description}</small>}
                            {!!info.tags.length && (
                              <div class="row wrap adblock-tags">
                                {info.tags.map((tag) => (
                                  <span key={tag} class="dns-tag">
                                    {tag}
                                  </span>
                                ))}
                              </div>
                            )}
                            {info.warning && (
                              <div class="preset-warning" role="note">
                                <AlertTriangle />
                                <span>{info.warning}</span>
                              </div>
                            )}
                          </div>
                          {p.id === preset.id && !enabledElsewhere && <Check class="blue" />}
                        </button>
                      )
                    })}
                  </div>
                  <small class="preset-links">
                    {selectedPresetInfo.author && <>{selectedPresetInfo.author} · </>}
                    <a href={preset.url} target="_blank" rel="noreferrer">
                      查看原始列表
                    </a>
                    {selectedPresetInfo.homepage && (
                      <>
                        {' · '}
                        <a href={selectedPresetInfo.homepage} target="_blank" rel="noreferrer">
                          项目主页
                        </a>
                      </>
                    )}
                  </small>
                  <small>
                    {selectedPresetUsedElsewhere
                      ? '该预设已在其他列表启用，请选择其他列表或切换到「HTTPS 订阅」/「文件或粘贴」。'
                      : '点击「立即启用」将直接下载并合并生效，后续由顶部统一自动更新周期管理。'}
                  </small>
                </>
              ) : dialog === 'url' ? (
                <>
                  {allowProxyBatchURL ? (
                    <>
                      <label>
                        订阅直链（可每行一条，最多一次批量导入 {Math.max(1, emptyProxySlots.length)} 条）
                        <textarea
                          name="url"
                          rows={3}
                          required
                          autoComplete="off"
                          spellcheck={false}
                          placeholder={'https://example.com/sub1\nhttps://example.com/sub2（支持每行粘贴一条，自动写入空闲槽位）'}
                          value={proxyURLInput}
                          onInput={(e) => {
                            setProxyURLInput(e.currentTarget.value)
                            setPreview(undefined)
                            setProxyBatchResults([])
                            action.clear()
                          }}
                          disabled={action.busy}
                        />
                      </label>
                      {parsedProxyURLs.invalid.length > 0 && (
                        <div class="hint amber" role="alert">
                          发现 {parsedProxyURLs.invalid.length} 条非 HTTPS 链接，请仅填写公网 https:// 地址。
                        </div>
                      )}
                      {parsedProxyURLs.invalid.length === 0 && proxyBatchPlan.overflow > 0 && (
                        <div class="hint amber" role="alert">
                          当前剩余 {emptyProxySlots.length} 个空闲订阅槽位，已超出 {proxyBatchPlan.overflow} 条；请保留最多 {emptyProxySlots.length} 条链接。
                        </div>
                      )}
                      {parsedProxyURLs.invalid.length === 0 &&
                        proxyBatchPlan.overflow === 0 &&
                        proxyBatchPlan.assignments.length > 1 && (
                          <small>
                            将批量导入至：
                            <b>{proxyBatchPlan.assignments.map((a) => sourceNames[a.slot]).join('、')}</b>
                            {parsedProxyURLs.duplicates > 0 ? `（已自动去重 ${parsedProxyURLs.duplicates} 条）` : ''}
                          </small>
                        )}
                      {busyOp === 'proxy_batch' && proxyBatchProgress && (
                        <div class="hint dns-info" role="status">
                          <LoaderCircle class="spin blue" />
                          <span>{proxyBatchProgress}</span>
                        </div>
                      )}
                      {proxyBatchResults.length > 0 && (
                        <div class="stack tight inset" role="status">
                          <b>批量导入结果</b>
                          <ul class="batch-results">
                            {proxyBatchResults.map((r) => (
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
                    </>
                  ) : (
                    <Password
                      label="订阅直链"
                      icon={<Rss size={18} />}
                      name="url"
                      required
                      autoComplete="off"
                      spellcheck={false}
                      placeholder="https://…"
                      disabled={action.busy}
                    />
                  )}
                  {proxy && (
                    <label>
                      刷新间隔（小时）
                      <input
                        type="number"
                        name="hours"
                        min="1"
                        max="168"
                        required
                        defaultValue={current?.hours || 12}
                        disabled={action.busy}
                      />
                    </label>
                  )}
                  <small>
                    {proxy
                      ? '重启后路由器会重新下载订阅，请使用可直连的公网 HTTPS 地址。'
                      : '路由器需能访问公网 HTTPS 直链；保存后将跟随「过滤列表」顶部的统一自动更新周期自动刷新。'}
                  </small>
                </>
              ) : (
                <>
                  <label>
                    选择 UTF-8 文件
                    <input
                      type="file"
                      accept=".yaml,.yml,.txt,.list,text/plain"
                      disabled={action.busy}
                      onChange={(e) => {
                        const file = e.currentTarget.files?.[0]
                        const field = e.currentTarget.form?.elements.namedItem('rules') as HTMLTextAreaElement
                        if (!file) return
                        field.value = ''
                        setPreview(undefined)
                        void action.run(async () => {
                          const limit = proxy ? 2 ** 21 : maxListBytes
                          if (file.size > limit) throw new Error(`文件超过 ${bytes(limit)}`)
                          field.value = await file.text()
                        })
                      }}
                    />
                  </label>
                  <label>
                    {proxy ? '或粘贴 Clash YAML、分享链接或 Base64 列表' : '或粘贴内容'}
                    <textarea
                      name="rules"
                      rows={6}
                      spellcheck={false}
                      required
                      disabled={action.busy}
                      placeholder={
                        proxy
                          ? 'vless://…\ntrojan://…\nss://…\n或粘贴 Clash proxies: YAML（支持多条节点链接一次导入）'
                          : '||ads.example.org^\n@@||safe.ads.example.org^\n0.0.0.0 tracker.example.org'
                      }
                    />
                  </label>
                </>
              )}
              <small>
                {proxy
                  ? '每份最多 2 MiB，所有来源合计 512 个节点。'
                  : `单份上限 ${bytes(maxListBytes)}，最多 ${maxLists} 份列表，合并去重上限 ${count(maxRules)} 条（按去重规则与缓存空间动态管控）。`}
                {dialog !== 'preset' && location.protocol === 'http:' && ' 当前管理页使用 HTTP，请在可信局域网内操作。'}
              </small>
              {dialog !== 'preset' && preview && (
                <div class="stack tight" role="status">
                  <b>{summary(preview)}</b>
                  {proxy && <Quota quota={preview.quota} />}
                  {!proxy && (
                    <small>
                      合并后新增 {preview.added || 0} 条，移除 {preview.removed || 0} 条。域名规则覆盖子域名，hosts
                      精确匹配。例外优先于列表拦截，手动黑白名单优先级最高。
                    </small>
                  )}
                  {proxy && configured(slot) && (
                    <small>将替换并启用「{sourceNames[slot]}」。如固定节点消失，需重新选择出口。</small>
                  )}
                </div>
              )}
              <Failure error={action.error} />
              <div class="actions">
                {dialog === 'preset' ? (
                  batchMode ? (
                    <Button
                      type="submit"
                      kind="primary"
                      busy={busyOp === 'install_batch'}
                      disabled={action.busy || selectedPresets.length === 0}
                      icon={<Check />}
                    >
                      {busyOp === 'install_batch'
                        ? '正在合并添加…'
                        : selectedPresets.length > 1
                          ? `批量添加（已选 ${selectedPresets.length} 个）`
                          : '添加选中列表'}
                    </Button>
                  ) : (
                    <Button
                      type="submit"
                      kind="primary"
                      busy={busyOp === 'install'}
                      disabled={action.busy || selectedPresetUsedElsewhere}
                      icon={<Check />}
                    >
                      {busyOp === 'install' ? '正在启用…' : '立即启用'}
                    </Button>
                  )
                ) : isProxyBatchURL ? (
                  <Button
                    type="submit"
                    kind="primary"
                    busy={busyOp === 'proxy_batch'}
                    disabled={action.busy || parsedProxyURLs.invalid.length > 0 || proxyBatchPlan.overflow > 0}
                    icon={<Check />}
                  >
                    {busyOp === 'proxy_batch' ? '正在批量导入…' : `批量导入（${proxyBatchPlan.assignments.length} 条订阅）`}
                  </Button>
                ) : (
                  <>
                    <Button
                      type="submit"
                      kind={preview ? '' : 'primary'}
                      disabled={action.busy || (allowProxyBatchURL && parsedProxyURLs.invalid.length > 0)}
                      icon={<ListFilter />}
                    >
                      {action.busy && !preview ? '正在检查…' : '预览'}
                    </Button>
                    {preview && (
                      <Button
                        kind="primary"
                        busy={action.busy}
                        onClick={() => action.run(() => change('apply'), '已保存并应用', () => open())}
                      >
                        保存并应用
                      </Button>
                    )}
                  </>
                )}
              </div>
            </form>
          </Modal>
        )
      )}
    </Card>
  )
}
