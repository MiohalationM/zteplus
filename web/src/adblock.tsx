import { useEffect, useMemo, useState } from 'preact/hooks'
import { BookOpenCheck, ChevronRight, ListChecks, MonitorSmartphone, Pause, Play, RefreshCw, Search, ShieldCheck, Trash2 } from 'lucide-preact'
import { lazy, Suspense } from 'preact/compat'
import { api, useRemote, type Remote } from './api'
import { ExtensionStrip } from './ext-strip'
import { FeedCard, reasons } from './feed'
import { t } from './i18n'
import {
  isAdblockDNSCaptured,
  resolveAdblockScopeLabel,
  resolveGuardQuickState,
  type Adblock as AdStatus,
  type Device,
} from './model'
import {
  Badge,
  Button,
  Card,
  Confirm,
  count,
  Empty,
  Facts,
  Failure,
  Link,
  Loader,
  Metric,
  Modal,
  percent,
  Read,
  Select,
  Selection,
  time,
  Toggle,
  useAction,
  useConsole,
} from './ui'

// The DNS and LAN-host editors stay in their own chunk so the main bundle
// remains well under the 100 KiB single-file budget.
const DNSOptimizer = lazy(() => import('./dns').then((m) => ({ default: m.DNSOptimizer })))
const DNSHosts = lazy(() => import('./dns').then((m) => ({ default: m.DNSHosts })))

interface Entry {
  time: string
  domain: string
  client: string
  device_mac?: string
  policy?: {
    filtering: boolean
    action: string
    reason?: string
    list?: { generation: number; sources?: number; slot?: number; updated?: string }
  }
  action: string
  qtype: number
  rcode: number
  elapsed_ms?: number
  retried?: boolean
  reason?: string
}

function classifyEntry(entry: Entry): string {
  if (entry.action === 'blocked' || entry.action === 'blacklisted') return entry.action
  if (entry.rcode === 3) return 'nxdomain'
  if (entry.action === 'error' || entry.rcode > 0) return 'error'
  return entry.action
}

function QueryResult({ entry }: { entry: Entry }) {
  const kind = classifyEntry(entry)
  const blocked = kind === 'blocked' || kind === 'blacklisted'
  const missing = kind === 'nxdomain'
  const failed = kind === 'error'
  const reason = entry.reason === 'lan host' ? '本地解析' : entry.reason && (reasons[entry.reason] || entry.reason)
  const messages: Record<number, string> = { 1: '请求格式错误', 2: '上游解析失败', 4: '上游不支持', 5: '上游拒绝查询' }
  const detail = failed ? reason || messages[entry.rcode] || `错误码 ${entry.rcode}` : reason
  return (
    <div>
      <Badge tone={failed || blocked ? 'red' : missing || entry.action === 'paused' ? 'amber' : 'green'}>
        {failed ? '解析失败' : missing ? '域名不存在' : t.actions[entry.action] || entry.action}
      </Badge>
      {detail && <small>{detail}</small>}
    </div>
  )
}
type List = 'whitelist' | 'blacklist'
type Manual = Record<List, string[] | null>
const setRule = (domain: string, list: List, remove = false) =>
  remove
    ? api(`/adblock/${list}/${encodeURIComponent(domain.trim())}`, 'DELETE')
    : api(`/adblock/${list}`, 'POST', { domain: domain.trim() })

const qtypeLabels: Record<number, string> = {
  1: 'A (IPv4)',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA (IPv6)',
  33: 'SRV',
  64: 'SVCB',
  65: 'HTTPS',
}
function formatQType(qtype: number) {
  return qtypeLabels[qtype] || `类型 ${qtype}`
}

const pauseDurations = [
  [5, '5 分钟'],
  [15, '15 分钟'],
  [60, '1 小时'],
] as const

function AdblockMasterToggle({
  data,
  compact = false,
  action,
}: {
  data: AdStatus
  compact?: boolean
  action: ReturnType<typeof useAction>
}) {
  const { status } = useConsole()
  return (
    <Toggle
      label={compact ? '' : data.enabled ? '已开启' : '已关闭'}
      aria-label="开启或关闭 DNS 域名过滤"
      checked={data.enabled}
      disabled={action.busy || status.safe_mode}
      onChange={(e) => {
        const next = e.currentTarget.checked
        void action.run(
          () => api('/adblock', 'PATCH', { enabled: next }),
          next ? '已开启 DNS 域名过滤' : '已关闭 DNS 域名过滤（已保留规则，随时可重新开启）',
        )
      }}
    />
  )
}

function PauseButton({ data }: { data: AdStatus }) {
  const { status, reload } = useConsole()
  const action = useAction()
  const [left, setLeft] = useState(data.pause_remaining_seconds)
  const [picking, setPicking] = useState(false)
  const [minutes, setMinutes] = useState<5 | 15 | 60>(5)
  useEffect(() => {
    if (!data.paused) {
      setLeft(0)
      return
    }
    const expires = data.paused_until ? Date.parse(data.paused_until) : Date.now() + data.pause_remaining_seconds * 1000
    let refreshed = false
    const tick = () => {
      const next = Math.ceil(Math.max(0, expires - Date.now()) / 1000)
      setLeft(next)
      if (next === 0 && !refreshed) {
        refreshed = true
        void reload()
      }
    }
    tick()
    const timer = setInterval(tick, 1000)
    return () => clearInterval(timer)
  }, [data.paused, data.paused_until, data.pause_remaining_seconds])

  const hasRules = data.blocklist_domains > 0 || data.blacklist_domains > 0
  const dnsCaptured = isAdblockDNSCaptured(data, status)
  const activeFilter = dnsCaptured && hasRules

  if (!data.enabled) return null

  const paused = data.paused
  const remaining = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`
  const pauseLabel = (m: number) => (m === 60 ? '1 小时' : `${m} 分钟`)

  return (
    <>
      <Button
        busy={action.busy}
        kind={paused ? 'primary' : ''}
        icon={paused ? <Play /> : <Pause />}
        disabled={status.safe_mode || (!paused && !activeFilter)}
        title={!paused && !activeFilter ? (!dnsCaptured ? '本地 DNS 未开启，暂不可暂停' : '尚未加载过滤规则') : undefined}
        onClick={() => {
          if (paused) {
            void action.run(() => api('/adblock/resume', 'POST'), t.resumed)
          } else {
            action.clear()
            setPicking(true)
          }
        }}
      >
        {paused ? `${t.resume} · ${remaining}` : '暂停过滤'}
      </Button>
      {!picking && <Failure error={action.error} />}
      {picking && (
        <Modal title="暂停域名过滤" close={() => setPicking(false)} busy={action.busy}>
          <p>临时暂停全屋域名过滤，到时自动恢复，现有规则与黑白名单都会保留。</p>
          <div class="field-group">
            <span class="field-label">暂停时长</span>
            <div class="tabs" role="radiogroup" aria-label="暂停时长">
              <Selection value={String(minutes)} />
              {pauseDurations.map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  role="radio"
                  aria-checked={minutes === val}
                  aria-pressed={minutes === val}
                  onClick={() => setMinutes(val)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <Failure error={action.error} />
          <div class="actions">
            <Button disabled={action.busy} onClick={() => setPicking(false)}>
              {t.cancel}
            </Button>
            <Button
              kind="primary"
              busy={action.busy}
              icon={<Pause />}
              onClick={() =>
                void action.run(
                  () => api('/adblock/pause', 'POST', { minutes }),
                  `域名过滤已暂停 ${pauseLabel(minutes)}，到时自动恢复`,
                  () => setPicking(false),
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

export function GuardQuick() {
  const { status } = useConsole()
  const { adblock } = status
  const toggleAction = useAction()
  const guardState = resolveGuardQuickState(status)
  return (
    <Card
      class="quick guard-quick"
      title={
        <>
          <ShieldCheck class="teal" />
          <Link class="section-link" page="adblock">
            {t.pages.adblock}
          </Link>
        </>
      }
      side={
        <div class="dns-card-side">
          <span class={`state ${guardState.tone}`}>
            <i class="dot" />
            {guardState.label}
          </span>
          <AdblockMasterToggle data={adblock} compact action={toggleAction} />
        </div>
      }
    >
      <div class="guard-stats">
        <Metric label={t.blocked} value={count(adblock.blocked_today)} />
        <PauseButton data={adblock} />
      </div>
      <Failure error={toggleAction.error || adblock.last_error} />
    </Card>
  )
}

function parseDomains(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\s,，;；]+/)
        .map((s) => s.trim().toLowerCase().replace(/\.+$/, ''))
        .filter(Boolean),
    ),
  )
}

function RuleCard({ data, rules }: { data: AdStatus; rules: Remote<Manual> }) {
  const action = useAction()
  const [list, select] = useState<List>('whitelist')
  const [domain, change] = useState('')
  const pendingDomains = parseDomains(domain)
  const submitAdd = () => {
    const items = parseDomains(domain)
    if (!items.length) return
    void action.run(
      async () => {
        const added = new Set<string>()
        try {
          for (const item of items) {
            await setRule(item, list, false)
            added.add(item)
          }
          change('')
        } catch (err) {
          if (added.size > 0) {
            change(items.filter((item) => !added.has(item)).join('\n'))
          }
          throw err
        } finally {
          await rules.reload()
        }
      },
      items.length > 1 ? `已添加 ${items.length} 个域名到${list === 'whitelist' ? t.white : t.black}` : t.rulesUpdated,
    )
  }
  const removeRule = (name: string) =>
    action.run(
      async () => {
        await setRule(name, list, true)
        await rules.reload()
      },
      t.rulesUpdated,
    )
  return (
    <Card
      title={
        <>
          <BookOpenCheck class="blue" />
          {t.custom}
        </>
      }
    >
      <div class="tabs">
        <Selection value={list} />
        <button type="button" aria-pressed={list === 'whitelist'} onClick={() => select('whitelist')}>
          {t.white} · {data.whitelist_domains}
        </button>
        <button type="button" aria-pressed={list === 'blacklist'} onClick={() => select('blacklist')}>
          {t.black} · {data.blacklist_domains}
        </button>
      </div>
      <small>
        {list === 'whitelist' ? '发生误拦截时可加入白名单。' : '将需要拦截的域名加入黑名单。'}支持批量粘贴（Ctrl/Cmd + Enter 提交）。
      </small>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          submitAdd()
        }}
      >
        <div class="row rule-entry">
          <textarea
            class="rule-input"
            rows={2}
            aria-label={t.domain}
            placeholder="example.com（多个域名可用空格或换行分隔）"
            disabled={action.busy}
            value={domain}
            onInput={(e) => change(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !e.isComposing) {
                e.preventDefault()
                submitAdd()
              }
            }}
            autoCapitalize="off"
            spellcheck={false}
          />
          <Button busy={action.busy} disabled={!pendingDomains.length} type="submit" kind="primary">
            {pendingDomains.length > 1 ? `添加 (${pendingDomains.length})` : t.add}
          </Button>
        </div>
        <Failure error={action.error} />
      </form>
      <Read source={rules}>
        {(values) => {
          const entries = values[list] || []
          if (!entries.length)
            return (
              <small class="inset">
                暂无{list === 'whitelist' ? t.white : t.black}域名。也可以在下方查询日志里直接添加。
              </small>
            )
          return (
            <div class="manual-rules">
              {entries
                .slice()
                .sort()
                .map((name) => (
                  <div class="item" key={name}>
                    <span>{name}</span>
                    <Button
                      kind="ghost"
                      class="red push"
                      aria-label={`移除 ${name}`}
                      icon={<Trash2 />}
                      disabled={action.busy}
                      onClick={() => removeRule(name)}
                    >
                      {t.remove}
                    </Button>
                  </div>
                ))}
            </div>
          )
        }}
      </Read>
    </Card>
  )
}

const logFilters: [string, string][] = [
  ['', t.all],
  ['blocked', t.actions.blocked],
  ['allowed', t.actions.allowed],
  ['paused', t.actions.paused],
  ['whitelisted', t.actions.whitelisted],
  ['blacklisted', t.actions.blacklisted],
  ['nxdomain', '域名不存在'],
  ['error', t.actions.error],
]
const clientSideFilters = new Set(['nxdomain', 'error', 'allowed'])

function historicalPolicy(entry: Entry) {
  const policy = entry.policy
  if (!policy?.action) return '未记录当时策略'
  if (policy.reason === 'lan host') return '本地解析'
  if (!policy.filtering) return '过滤已关闭'
  if (!policy.reason) return policy.action === 'allowed' ? '未命中规则，放行' : '未记录命中来源'
  return reasons[policy.reason] || '未记录命中来源'
}

export function DeviceDNSHistory({ mac }: { mac: string }) {
  const source = useRemote<{ entries: Entry[] | null }>(`/adblock/logs?device=${encodeURIComponent(mac)}&limit=20`)
  return (
    <>
      <small>从最近 500 条查询中查找，仅显示能明确归属到这台设备的记录（通常延迟约 20 秒）。</small>
      <Read source={source}>
        {({ entries }) => {
          // Older panels may ignore the device filter. Never join by IP.
          const history = (entries || []).filter((row) => row.device_mac === mac.toLowerCase()).reverse()
          if (!history.length) return <Empty text="暂无可归属到这台设备的 DNS 查询" />
          return (
            <div class="query-list">
              {history.map((entry, index) => {
                const list = entry.policy?.list
                const listLabel = list?.slot
                  ? `列表 ${list.slot}`
                  : list?.sources
                    ? `${list.sources} 份合并列表，具体来源未知`
                    : '来源列表未知'
                return (
                  <div class="item" key={`${entry.time}_${index}`}>
                    <div class="shrink">
                      <b>{entry.domain}</b>
                      <small>{time(entry.time)} · {entry.client} · {formatQType(entry.qtype)}</small>
                      <small>当时策略 · {historicalPolicy(entry)}</small>
                      {list && (
                        <small>
                          {listLabel} · 本次运行第 {list.generation} 版
                          {list.updated && ` · 最近更新 ${time(list.updated)}`}
                        </small>
                      )}
                    </div>
                    <QueryResult entry={{ ...entry, reason: entry.action === 'error' ? entry.reason : undefined }} />
                  </div>
                )
              })}
            </div>
          )
        }}
      </Read>
      <Button kind="ghost" onClick={() => void source.reload()}>刷新记录</Button>
    </>
  )
}

function DNSLog({ rules, changed }: { rules: Remote<Manual>; changed: () => Promise<void> }) {
  const [filter, setFilter] = useState('')
  const [search, query] = useState('')
  const [limit, more] = useState(100)
  const [livePoll, setLivePoll] = useState(true)
  const [interacting, setInteracting] = useState(false)
  const [confirm, ask] = useState(false)
  const [applied, setApplied] = useState<Record<string, List>>({})
  const [pendingKey, setPendingKey] = useState('')
  const [refreshing, setRefreshing] = useState(false)
  const clientFilter = clientSideFilters.has(filter)
  const logPath = clientFilter
    ? '/adblock/logs?limit=500'
    : `/adblock/logs?limit=${limit}&action=${filter}`
  const source = useRemote<{ entries: Entry[] | null }>(logPath, livePoll && !interacting ? 5000 : 0)
  const devicesSource = useRemote<{ devices: Device[] | null }>('/devices', 30000)
  const action = useAction()

  useEffect(() => {
    setApplied({})
  }, [rules.data])

  const deviceByMAC = useMemo(() => {
    const map = new Map<string, string>()
    for (const d of devicesSource.data?.devices || []) {
      if (d.mac && !d.internal) {
        const label = d.alias || d.hostname || d.vendor
        if (label) map.set(d.mac.toLowerCase(), label)
      }
    }
    return map
  }, [devicesSource.data])

  const normDomain = (d: string) => d.trim().toLowerCase().replace(/\.+$/, '')
  const whiteSet = useMemo(() => new Set((rules.data?.whitelist || []).map(normDomain)), [rules.data?.whitelist])
  const blackSet = useMemo(() => new Set((rules.data?.blacklist || []).map(normDomain)), [rules.data?.blacklist])

  const add = (domain: string, list: List) => {
    const clean = normDomain(domain)
    const key = `${clean}:${list}`
    setPendingKey(key)
    void action.run(
      async () => {
        try {
          await setRule(clean, list)
          setApplied((prev) => ({ ...prev, [clean]: list }))
          await changed()
          if (livePoll) await source.reload()
        } finally {
          setPendingKey('')
        }
      },
      `${clean} · ${list === 'whitelist' ? '已加入白名单' : '已加入黑名单'}`,
    )
  }

  const q = search.trim().toLowerCase()
  const matched = (source.data?.entries || [])
    .filter((row) => {
      if (clientFilter && classifyEntry(row) !== filter) return false
      if (!q) return true
      const clientName = deviceByMAC.get(row.device_mac || '') || ''
      return `${row.domain} ${row.client} ${clientName}`.toLowerCase().includes(q)
    })
    .sort((a, b) => Date.parse(b.time) - Date.parse(a.time))
  const entries = clientFilter ? matched.slice(0, limit) : matched
  const canLoadMore = clientFilter
    ? matched.length > limit && limit < 500
    : source.data?.entries?.length === limit && limit < 500

  return (
    <Card
      title={
        <>
          <ListChecks class="blue" />
          {t.log}
        </>
      }
      side={
        <div class="actions">
          <Button
            kind="ghost"
            icon={<RefreshCw />}
            busy={refreshing}
            disabled={action.busy}
            onClick={async () => {
              if (refreshing) return
              setRefreshing(true)
              try {
                await source.reload()
              } finally {
                setRefreshing(false)
              }
            }}
          >
            刷新
          </Button>
          <Button
            kind={livePoll ? '' : 'primary'}
            icon={livePoll ? <Pause /> : <Play />}
            onClick={() => setLivePoll((v) => !v)}
          >
            {livePoll ? '暂停刷新' : '恢复刷新'}
          </Button>
          <Button icon={<Trash2 />} onClick={() => ask(true)}>
            {t.clear}
          </Button>
        </div>
      }
    >
      <div class="filters">
        <div class="search">
          <Search />
          <input
            type="search"
            placeholder="搜索域名、设备名或客户端 IP"
            aria-label={t.logSearch}
            value={search}
            onInput={(e) => query(e.currentTarget.value)}
          />
        </div>
        <Select
          aria-label={t.action}
          value={filter}
          options={logFilters.map(([key, label]) => ({ value: key, label }))}
          onChange={(next) => {
            setFilter(next)
            more(100)
          }}
        />
      </div>
      {!livePoll ? (
        <small class="amber">已暂停日志自动刷新，方便核对或加白/拉黑域名。</small>
      ) : interacting ? (
        <small class="muted">指针停留或焦点在日志列表内，已临时暂停自动刷新。</small>
      ) : null}
      <Failure error={action.error} />
      <Read source={source}>
        {() => (
          <>
            {!entries.length && <Empty />}
            <div
              class="query-list"
              onMouseEnter={() => setInteracting(true)}
              onMouseLeave={() => setInteracting(false)}
              onFocusIn={() => setInteracting(true)}
              onFocusOut={(e) => {
                if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                  setInteracting(false)
                }
              }}
            >
              {entries.map((entry, index) => {
                const clientName = deviceByMAC.get(entry.device_mac || '')
                const clean = normDomain(entry.domain)
                const manualState: List | undefined =
                  applied[clean] ?? (whiteSet.has(clean) ? 'whitelist' : blackSet.has(clean) ? 'blacklist' : undefined)
                return (
                  <div class="query" key={`${entry.time}_${index}`}>
                    <div class="shrink">
                      <b>{entry.domain}</b>
                      <small>
                        {clientName ? `${clientName} (${entry.client})` : entry.client} · {time(entry.time, false)} ·{' '}
                        {formatQType(entry.qtype)}
                        {entry.elapsed_ms !== undefined && ` · ${entry.elapsed_ms} ms`}
                        {entry.retried && ' · 已重试'}
                      </small>
                    </div>
                    <QueryResult entry={entry} />
                    <div class="row">
                      {manualState === 'whitelist' ? (
                        <Badge tone="green">已加白</Badge>
                      ) : (
                        entry.action !== 'whitelisted' && (
                          <Button
                            busy={pendingKey === `${clean}:whitelist`}
                            disabled={action.busy}
                            onClick={() => add(entry.domain, 'whitelist')}
                          >
                            {t.whiteAdd}
                          </Button>
                        )
                      )}
                      {manualState === 'blacklist' ? (
                        <Badge tone="red">已拉黑</Badge>
                      ) : (
                        entry.action !== 'blacklisted' && (
                          <Button
                            busy={pendingKey === `${clean}:blacklist`}
                            disabled={action.busy}
                            onClick={() => add(entry.domain, 'blacklist')}
                          >
                            {t.blackAdd}
                          </Button>
                        )
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
            {canLoadMore && (
              <div class="actions center-actions">
                <Button onClick={() => more(Math.min(500, limit + 100))}>{t.moreLogs}</Button>
              </div>
            )}
          </>
        )}
      </Read>
      {confirm && (
        <Confirm
          title={t.clear}
          danger
          close={() => ask(false)}
          task={async () => {
            await api('/adblock/logs', 'DELETE')
            await source.reload()
          }}
          success={t.cleared}
        >
          {t.clearAsk}
        </Confirm>
      )}
    </Card>
  )
}

type Tab = 'adblock' | 'dns' | 'hosts'
const tabs: { id: Tab; label: string }[] = [
  { id: 'adblock', label: t.dnsTabAdblock },
  { id: 'dns', label: t.dnsTabDns },
  { id: 'hosts', label: t.dnsTabHosts },
]

function AdblockTab({ data, rules, openDNS }: { data: AdStatus; rules: Remote<Manual>; openDNS: () => void }) {
  const { status } = useConsole()
  const toggleAction = useAction()
  const safe = status.safe_mode || status.recovery.safe_mode
  const dnsCaptured = isAdblockDNSCaptured(data, status)
  return (
    <>
      <div class="columns">
        <FeedCard />
        <Card
          title={
            <>
              <ShieldCheck class="teal" />
              {t.dnsTabAdblock}
            </>
          }
          side={
            <div class="dns-card-side">
              <AdblockMasterToggle data={data} action={toggleAction} />
              <PauseButton data={data} />
            </div>
          }
        >
          <Failure error={toggleAction.error || data.last_error} />
          <div class="metrics">
            <Metric label={t.blocked} value={count(data.blocked_today)} />
            <Metric label={t.allowed} value={count(data.allowed_today)} />
            <Metric
              label={t.blockRate}
              value={
                data.blocked_today + data.allowed_today
                  ? percent(data.blocked_today / (data.blocked_today + data.allowed_today))
                  : '—'
              }
            />
          </div>
          <Facts
            rows={[
              [t.blocklist, count(data.blocklist_domains)],
              ['今日解析失败', data.errors_today === undefined ? '—' : count(data.errors_today)],
              ['今日重试后恢复', data.recovered_today === undefined ? '—' : count(data.recovered_today)],
              ['过滤范围', resolveAdblockScopeLabel(data, status)],
            ]}
          />
          <small>
            {!data.enabled
              ? '域名过滤已关闭，规则与黑白名单均已保留，开启开关即可恢复。'
              : safe
                ? '安全模式中，域名过滤已暂停；退出安全模式后自动恢复。'
                : !dnsCaptured
                  ? '本地 DNS 暂未开启，请检查服务状态或安全模式。'
                  : data.paused
                    ? '过滤已暂停，恢复后继续使用现有规则。'
                    : !data.blocklist_domains && !data.blacklist_domains
                      ? '暂未添加规则，可在上方「过滤列表」一键启用推荐组合或手动添加黑名单。'
                      : '当前由本地 DNS 执行全屋域名过滤，保持原厂硬件直连；「纯净直连」或「跳过域名过滤」的设备不受影响。'}
          </small>
          <div class="card-links">
            <a href="/devices" class="settings-link">
              <MonitorSmartphone /> 选择要过滤的设备 <ChevronRight class="push" />
            </a>
            <button type="button" class="settings-link" onClick={openDNS}>
              <ShieldCheck /> {t.dnsManage} <ChevronRight class="push" />
            </button>
          </div>
        </Card>
        <RuleCard data={data} rules={rules} />
      </div>
      <DNSLog rules={rules} changed={rules.reload} />
      <ExtensionStrip
        title="DNS 扩展"
        items={[
          {
            id: 'home-dns',
            repo: 'MiohalationM/zteplus-plugin-home-dns',
            name: '家庭 DNS 增强',
            desc: '自定义分流解析、上游策略与本地缓存优化。',
          },
        ]}
      />
    </>
  )
}

export function Adblock() {
  const { status, tab: contextTab, setTab } = useConsole()
  const [local, setLocal] = useState<Tab>((contextTab as Tab) || 'adblock')
  const rules = useRemote<Manual>('/adblock/manual', 60000)
  const data = status.adblock
  useEffect(() => {
    // Deep links (/dns) and plain nav clicks (/adblock) both drive the tab.
    setLocal((contextTab as Tab) || 'adblock')
  }, [contextTab])
  function select(next: Tab) {
    setLocal(next)
    setTab(next === 'adblock' ? undefined : next)
  }
  return (
    <div class="stack">
      <div class="tabs page-tabs">
        <Selection value={local} />
        {tabs.map((item) => (
          <button key={item.id} type="button" aria-pressed={local === item.id} onClick={() => select(item.id)}>
            {item.label}
          </button>
        ))}
      </div>
      {local === 'adblock' && <AdblockTab data={data} rules={rules} openDNS={() => select('dns')} />}
      {local === 'dns' && (
        <Suspense fallback={<Loader />}>
          <DNSOptimizer />
        </Suspense>
      )}
      {local === 'hosts' && (
        <Suspense fallback={<Loader />}>
          <DNSHosts />
        </Suspense>
      )}
    </div>
  )
}
