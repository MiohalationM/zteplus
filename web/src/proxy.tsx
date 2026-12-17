import { useEffect, useRef, useState } from 'preact/hooks'
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Globe2,
  Radio,
  RefreshCw,
  Route,
  Search,
  Timer,
  Trash2,
  Waypoints,
} from 'lucide-preact'
import { api, ApiError, useRemote } from './api'
import { coreEditor } from './forms'
import { FeedCard } from './feed'
import { RulesetPanel, type CustomRuleSetStatus } from './rulesets'
import { ModeButton, ProxyMasterToggle } from './mode'
import {
  canEditSites,
  isProxyEnabled,
  MAX_SITE_RULES,
  MAX_SITE_RULE_BYTES,
  preferredProxyMode,
  siteRulesByteLength,
  summarizeStandbyOutlet,
} from './model'
import { automaticSource, connectionPath, connectionRule, regionLabel, routeLabel as title, sourceIndex, sourceLabel, sourceNames, type SourcePolicy, type Connection } from './routing'
import { t } from './i18n'
import {
  Badge,
  Button,
  bytes,
  Card,
  Confirm,
  Facts,
  Failure,
  Link,
  Loader,
  Modal,
  names,
  Read,
  Save,
  Select,
  State,
  Toggle,
  time,
  useAction,
  useConsole,
  type Child,
  type Close,
  type SelectGroup,
  type SelectOption,
} from './ui'

interface Node {
  type?: string
  now?: string
  all?: string[]
  alive?: boolean
  history?: { delay?: number }[]
}
type Nodes = { proxies?: Record<string, Node> }
type Routing = 'smart' | 'global' | 'selective'
type Scenes = { apple?: string; microsoft?: string; steam?: string }
type Sites = { routing?: Exclude<Routing, 'smart'>; proxy: string; direct: string; routes?: string[]; scenes?: Scenes }
type SceneRule = { id: string; label: string; mode: string; target: string; domains: string[] }
type Chain = { label: string; front: string; region: string; source: string; exit: string; backup: string }
type RouteStatus = { state: string; front: string; exit: string; delay_ms: number }
const routeID = (slot: number) => `ZTEPLUS-R${slot + 1}`
type Policy = SourcePolicy & { regions: string; strict: boolean }
type Quality = { speed_bps?:number; grade?: string; corrected?: boolean; source?: string; disabled?: boolean; region?: string; samples?: number; passed?: number; median?: number; p90?: number; slow?: number; down_bps?: number; up_bps?: number; traffic_ready?: boolean }
type Outlet = {
  device_routes?: Record<string, string>
  local_domains?: string[]
  chains?: Chain[]
  routes?: RouteStatus[]
  policy: Policy
  issue?: string
  recent?: { time:number; reason:string; from:string; to:string }[]
  nodes?: Record<string, Quality>
  busy?: boolean
  domains: string[]
  sites: Sites
  scene_rules?: SceneRule[]
  daily: boolean
  custom: boolean
  automatic: boolean
  china_ip_rules_ready: boolean
  china_ip_rules_loaded?: number
  notice_markers: string[]
  checked: number
  delay_ms: number
  failures: number
  switches: number
}
const outletPath = '/proxy/outlet'
const delayURLs = [
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
]
function nodeInfo(name: string, q?: Quality, policy?: Policy, detailed = false) {
  const manual = policy?.sources?.[sourceIndex(name)]?.usage === 'manual'
  return [
    q?.source || sourceLabel(name), q?.region && (regionLabel(q.region) + (q.corrected ? '（手动）' : '')),
    manual && '仅手动',
    q?.disabled ? '已停用' : q?.grade === '样本不足' ? '观察中' : q?.grade,
    q?.samples && `通过 ${q.passed || 0}/${q.samples}`,
    detailed && q?.median && `延迟中位数 ${q.median} ms`,
    detailed && q?.p90 && `P90 ≤ ${q.p90} ms`,
    q?.speed_bps && `实测 ${(q.speed_bps*8/1e6).toFixed(1)} Mbps`,
    detailed && q?.slow && `高延迟（≥1s）${q.slow} 次`,
  ].filter(Boolean).join(' · ')
}
const proxyPath = (name: string) => `/api/core/proxies/${encodeURIComponent(name)}`
function isNotice(name: string, markers: string[]) {
  const lower = name.toLowerCase()
  return markers.some(marker => lower.includes(marker))
}
function panelURL() {
  const proto = location.protocol === 'https:' ? 'https' : 'http'
  const params = new URLSearchParams({
    hostname: location.hostname,
    port: location.port || (proto === 'https' ? '443' : '80'),
    protocol: proto,
    secondaryPath: '/api/core',
    label: 'ZTEPlus',
    disableUpgradeCore: '1',
    disableTunMode: '1',
  })
  return `/panel/?${params}`
}

type Speed = { id: string; running: boolean; current?: string; results?: {name:string; error?:string; bps:number; first_ms:number; total_ms:number; bytes:number}[] }

function NodePicker({
  close,
  nodes,
  groups,
  markers,
  quality,
  policy,
  automatic,
  reload,
}: Close & {
  nodes: Record<string, Node>
  groups: string[]
  markers: string[]
  quality?: Record<string, Quality>
  policy?: Policy
  automatic?: boolean
  reload: () => Promise<void>
}) {
  const [group, setGroup] = useState(groups[0])
  const [delays, setDelays] = useState<Record<string, number | string>>({})
  const [sortByDelay, setSortByDelay] = useState(false)
  const [probeError, setProbeError] = useState('')
  const [testing, test] = useState('')
  const [progress, update] = useState('')
  const stop = useRef(false)
  useEffect(() => () => { stop.current = true }, [])
  const [search, setSearch] = useState('')
  const action = useAction()
  const selected = nodes[group]
  const entries = selected?.all || []
  const notices: string[] = [], options: string[] = []
  for (const name of entries) {
    if (name.startsWith('ZTEPLUS-') || name === 'REJECT' && group === 'PROXY') continue
    if (!nodes[name]?.all?.length && isNotice(name, markers)) notices.push(name)
    else options.push(name)
  }
  const [page, setPage] = useState(0)
  const [checked, select] = useState<string[]>([])
  const [editing, manage] = useState(false)
  const [region, changeRegion] = useState('')
  const [size, setSize] = useState(2)
  const [speed, showSpeed] = useState<Speed>()
  const speedPath = '/proxy/speedtest'
  useEffect(() => {
    if (!speed?.running) return
    let disposed = false
    const timer = setTimeout(() => {
      void api<{speed: Speed}>(speedPath).then(data => {
        if (disposed) return
        showSpeed(data.speed)
        if (!data.speed.running) void reload()
      }).catch(() => { if (!disposed) setProbeError('测速状态读取失败，请重新打开节点列表') })
    }, 1000)
    return () => { disposed = true; clearTimeout(timer) }
  }, [speed])
  useEffect(() => {
    if (group !== 'PROXY') return
    let disposed = false
    void api<{speed:Speed}>(speedPath).then(({speed}) => {
      if (disposed) return
      showSpeed(previous => previous?.running ? previous : speed)
      if (speed.running) manage(true)
    }).catch(() => {})
    return () => { disposed = true }
  }, [group])
  const batch = checked.filter(name => options.includes(name) && quality?.[name])
  const canTest = batch.filter(name => !quality?.[name]?.disabled)
  function toggleNode(name:string) {
    select(batch.includes(name) ? batch.filter(n=>n!==name) : [...batch,name])
  }
  function changeNodes(patch: {region?:string;disabled?:boolean}) {
    void action.run(async () => {
      await api('/proxy/nodes', 'POST', {names:batch, ...patch})
      await reload()
      select([])
    }, '已更新节点')
  }
  function download(cancel=false) {
    void action.run(async () => {
      const data = await api<{speed:Speed}>(speedPath, 'POST', cancel ? {action:'cancel',name:speed?.id} : {names:canTest, size})
      showSpeed(data.speed)
      if (!data.speed.running) await reload()
    })
  }
  const regions = [...new Set(options.map(name => quality?.[name]?.region).filter((code): code is string => !!code))]
  const [area, setArea] = useState('')
  const searchable = options.length > 8
  const selectedArea = regions.length > 1 && regions.includes(area) ? area : ''
  const term = searchable ? search.trim().toLowerCase() : ''
  const visible = options.filter(name => {
    const info = quality?.[name]
    if (selectedArea && info?.region !== selectedArea) return false
    return !term || `${name} ${title(name)} ${info?.region || ''} ${nodeInfo(name,info,policy)}`.toLowerCase().includes(term)
  })
  const getDelay = (name: string) =>
    Object.hasOwn(delays, name) ? delays[name] : nodes[name]?.history?.at(-1)?.delay ?? quality?.[name]?.median
  const hasDelay = Object.keys(delays).length > 0 || options.some((name) => {
    const d = getDelay(name)
    return typeof d === 'number' && d > 0
  })
  if (sortByDelay) {
    const score = (name: string) => {
      if (name === 'DIRECT') return 1e9
      const d = getDelay(name)
      if (typeof d === 'number' && d > 0) return d
      if (typeof d === 'string' || d === 0) return 1e8
      return 1e7
    }
    visible.sort((a, b) => {
      const diff = score(a) - score(b)
      if (diff !== 0) return diff
      return Number(b === selected?.now) - Number(a === selected?.now)
    })
  } else if (group === 'PROXY') {
    const rank = (name: string) => name === selected?.now ? -1 : Number(name === 'DIRECT')
    visible.sort((a, b) => rank(a) - rank(b))
  }
  const activePage = Math.min(page, Math.max(0, Math.ceil(visible.length / 50)-1))
  const shown = visible.slice(activePage*50, activePage*50+50)
  const manual = !selected?.type || selected.type.toLowerCase() === 'selector'
  async function choose(name: string) {
    if (group === 'PROXY') await api(outletPath, 'POST', { action: 'select', name })
    else await api(proxyPath(group), 'PUT', { name })
    const result = await api<Nodes>('/api/core/proxies')
    void reload()
    if (result.proxies?.[group]?.now !== name) throw new Error(t.notSelected)
  }
  const targets = visible.filter(n => n !== 'DIRECT' && n !== 'REJECT' && !quality?.[n]?.disabled && !nodes[n]?.all?.length)
  const pageTargets = shown.filter(n => n !== 'DIRECT' && n !== 'REJECT' && !quality?.[n]?.disabled && !nodes[n]?.all?.length)
  function measure(queue: string[]) {
    stop.current = false
    setProbeError('')
    test(queue.length === 1 ? queue[0] : '*')
    let next = 0, done = 0, passed = 0, fallback = 0
    const summary = () => `已测 ${done}/${queue.length} · 通过 ${passed} · 失败 ${done - passed}${fallback ? ` · 备用站通过 ${fallback}` : ''}`
    update(summary())
    async function probe(name: string) {
      if (group === 'PROXY') {
        try {
          const result = await api<{delay_ms: number; retried?: boolean}>(outletPath, 'POST', { action: 'probe', name })
          if (result.retried && result.delay_ms) fallback++
          return result.delay_ms || '未通过'
        } catch (err) {
          stop.current = true
          setProbeError(err instanceof Error ? err.message : t.disconnected)
          return
        }
      }
      let timeout = true
      for (const url of delayURLs) {
        if (stop.current) return
        const query = new URLSearchParams({ timeout: '3000', url })
        try {
          const result = await api<{ delay: number }>(`${proxyPath(name)}/delay?${query}`)
          if (result.delay > 0) {
            if (url !== delayURLs[0]) fallback++
            return result.delay
          }
          timeout = false
        } catch (err) {
          if (stop.current) return
          // A session or controller failure affects the entire queue.
          if (!(err instanceof ApiError) || [401, 403, 429].includes(err.status) ||
              err.code === 'core_unreachable' || err.code === 'core_api_disabled') {
            stop.current = true
            setProbeError(err instanceof Error ? err.message : t.disconnected)
            return
          }
          if (err.status !== 504 && err.status !== 408) timeout = false
        }
      }
      return timeout ? '超时' : '探测失败'
    }
    async function worker() {
      while (!stop.current && next < queue.length) {
        const name = queue[next++]
        const delay = await probe(name)
        if (stop.current || delay === undefined) return
        setDelays(prev => ({ ...prev, [name]: delay }))
        done++
        if (typeof delay === 'number') passed++
        update(summary())
      }
    }
    void Promise.all(Array.from({length: Math.min(3, queue.length)}, worker)).finally(() => {
      test('')
      void reload()
    })
  }
  return (
    <Modal title={t.choose} close={close} busy={action.busy} wide>
      <div class="modal-sticky">
        {groups.length > 1 && <label>
          {t.group}
          <Select
            aria-label={t.group}
            value={group}
            disabled={action.busy || !!testing}
            options={groups.map((name) => ({ value: name, label: name }))}
            onChange={(next) => {
              action.clear()
              setProbeError('')
              update('')
              setSearch('')
              setArea('')
              setPage(0)
              setSortByDelay(false)
              select([])
              manage(false)
              setGroup(next)
            }}
          />
        </label>}
        {(searchable || regions.length > 1) && (
          <div class="filters node-search">
            {searchable && (
              <div class="search">
                <Search />
                <input
                  type="search"
                  aria-label={t.searchNode}
                  placeholder="搜索节点、来源或质量"
                  value={search}
                  onInput={(event) => { setPage(0); setSearch(event.currentTarget.value) }}
                />
              </div>
            )}
            {regions.length > 1 && (
              <Select
                aria-label="按地区筛选"
                value={selectedArea}
                options={[
                  { value: '', label: '全部地区' },
                  ...regions.map((code) => ({ value: code, label: regionLabel(code) })),
                ]}
                onChange={(next) => { setArea(next); setPage(0) }}
              />
            )}
          </div>
        )}
        <div class="row wrap">
          {testing ? <Button onClick={() => { stop.current = true }}>停止检测</Button> : <>
            <Button disabled={action.busy || !targets.length || speed?.running} icon={<Timer />} onClick={() => measure(targets)}>
              测延迟 · {targets.length}
            </Button>
            {pageTargets.length > 0 && pageTargets.length < targets.length && (
              <Button disabled={action.busy || speed?.running} icon={<Timer />} onClick={() => measure(pageTargets)}>
                测本页延迟 · {pageTargets.length}
              </Button>
            )}
          </>}
          {hasDelay && (
            <button
              type="button"
              class="filter-chip"
              aria-pressed={sortByDelay}
              disabled={action.busy}
              onClick={() => { setSortByDelay(v => !v); setPage(0) }}
            >
              {sortByDelay ? '已按延迟排序' : '按延迟排序'}
            </button>
          )}
          {group === 'PROXY' && <>
            <Button onClick={() => {manage(!editing); select([])}}>{editing ? '完成' : '测速与管理'}</Button>
            {editing && <Button onClick={() => select(shown.filter(n => quality?.[n]))}>选中本页</Button>}
            {editing && batch.length > 0 && <Button kind="ghost" onClick={() => select([])}>清空选择</Button>}
            {editing && <small>已选 {batch.length} 个</small>}
          </>}
          {progress && <small role="status">{progress}</small>}
        </div>
        {visible.length>50 && <div class="row between"><Button disabled={!activePage} onClick={()=>setPage(activePage-1)}>上一页</Button><small>{activePage+1} / {Math.ceil(visible.length/50)}</small><Button disabled={(activePage+1)*50>=visible.length} onClick={()=>setPage(activePage+1)}>下一页</Button></div>}
      </div>
      {group === 'PROXY' && <>
        {editing && <div class="inset stack tight node-tools">
          <div class="filter-chips" role="group" aria-label="快捷地区选择">
            {(['HK', 'TW', 'JP', 'SG', 'US', 'KR', 'GB', 'DE'] as const).map((code) => (
              <button
                key={code}
                type="button"
                class="filter-chip"
                aria-pressed={region === code}
                disabled={action.busy}
                onClick={() => changeRegion(region === code ? '' : code)}
              >
                {regionLabel(code)}
                <span>{code}</span>
              </button>
            ))}
          </div>
          <div class="row wrap">
            <label>地区代码<input list="node-regions" size={5} maxLength={2} placeholder="HK" value={region} onInput={e=>changeRegion(e.currentTarget.value.toUpperCase())}/></label>
            <datalist id="node-regions">{['HK','TW','JP','SG','US','KR','GB','DE','CA','AU','FR','NL','IN','CN'].map(code=><option key={code} value={code}>{regionLabel(code)}</option>)}</datalist>
            <Button disabled={!batch.length || !/^[A-Z]{2}$/.test(region) || action.busy} onClick={()=>changeNodes({region})}>设为{/^[A-Z]{2}$/.test(region) ? regionLabel(region) : '指定地区'}</Button>
            <Button disabled={!batch.length || action.busy} onClick={()=>changeNodes({region:''})}>恢复识别</Button>
            <Button disabled={!batch.length || action.busy} onClick={()=>changeNodes({disabled:false})}>启用</Button>
            <Button disabled={!batch.length || action.busy} onClick={()=>changeNodes({disabled:true})}>停用</Button>
          </div>
          <div class="row wrap">
            <label>下载量<Select aria-label="下载量" value={String(size)} options={[{ value: '2', label: '快速 · 2 MiB' }, { value: '8', label: '标准 · 8 MiB' }]} onChange={next => setSize(Number(next))} /></label>
            <Button disabled={!!testing || action.busy || speed?.running || !canTest.length || canTest.length>5} onClick={()=>download()}>测网速</Button>
            <small>{canTest.length>5 ? '每轮最多 5 个节点' : `预计下载 ${size*canTest.length} MiB · Cloudflare / Fastly 自动回退`}{canTest.length !== batch.length && ' · 跳过已停用节点'}</small>
          </div>
        </div>}
        {speed?.running && <div class="row wrap"><small>正在测速 · {title(speed.current || '')}</small><Button disabled={action.busy} onClick={()=>download(true)}>停止测速</Button></div>}
        {!!speed?.results?.length && (
          <div class="inset stack tight">
            <small>最近测速结果（{speed.results.length} 个节点）</small>
            {speed.results.map(r=><small key={r.name}>{title(r.name)} · {r.error || `${(r.bps*8/1e6).toFixed(1)} Mbps · 首字节 ${r.first_ms} ms · ${bytes(r.bytes)} / ${(r.total_ms/1000).toFixed(2)} 秒`}</small>)}
          </div>
        )}
      </>}
      {group === 'PROXY' && automatic && !editing && (
        <div class="hint">当前处于自动选点模式，手动选择节点后将关闭自动选点并固定该出口。</div>
      )}
      {!manual && <small>{t.noManual}</small>}
      {!visible.length && <p class="empty">{t.nodeNotFound}</p>}
      <Failure error={action.error || probeError} />
      <div class="choices">
        {shown.map((name) => {
          const node = nodes[name]
          const q = quality?.[name]
          const delay = getDelay(name)
          const current = selected?.now === name
          return (
            <div class="row node" key={name}>
              {editing && quality?.[name] && <input type="checkbox" aria-label={`选择 ${title(name)}`} checked={batch.includes(name)} onChange={()=>toggleNode(name)}/>}
              <button
                class="choice"
                aria-pressed={editing ? batch.includes(name) : current}
                disabled={action.busy || (editing ? !quality?.[name] : quality?.[name]?.disabled || !manual || (current && group !== 'PROXY'))}
                onClick={() => editing ? toggleNode(name) : action.run(
                  () => choose(name),
                  group === 'PROXY' && automatic ? '已切换并固定节点（已关闭自动选点）' : t.nodeSaved,
                  close,
                )}
              >
                <div>
                  <b>{title(name)}</b>
                  <small>
                    {name === 'DIRECT' ? '代理流量也将直连' : nodeInfo(name,q,policy,editing) || node?.type}
                    {node?.alive === false && ` · ${t.offline}`}
                  </small>
                </div>
                {current && !editing && <Check class="blue" />}
              </button>
              {name !== 'REJECT' && name !== 'DIRECT' && !node?.all?.length && (
                <Button
                  class={`delay-btn ${typeof delay === 'number' ? (delay === 0 || delay >= 500 ? 'red' : delay >= 200 ? 'amber' : 'green') : typeof delay === 'string' ? 'red' : ''}`}
                  icon={<Timer />}
                  aria-label={`${t.testDelay} · ${name}`}
                  busy={testing === name}
                  disabled={action.busy || !!testing || speed?.running || quality?.[name]?.disabled}
                  onClick={() => measure([name])}
                >
                  {typeof delay === 'string' ? delay : delay ? `${delay} ms` : delay === 0 ? t.failed : t.testDelay}
                </Button>
              )}
            </div>
          )
        })}
      </div>
      {!!notices.length && <details>
        <summary>订阅提示 · {notices.length} 条</summary>
        {notices.map(name => <small key={name} class="row">{sourceLabel(name)} {title(name)}</small>)}
      </details>}
    </Modal>
  )
}

function domainList(value: string) {
  return value.trim().split(/\s+/).filter(Boolean)
}

const strategies = {
  smart: { label: '智能分流', detail: '中国大陆与内网直连，其余站点自动代理，常见服务可按需调整。', icon: Route },
  global: { label: '全局代理', detail: '接管的外网连接全部经代理转发，包含中国大陆网站。', icon: Globe2 },
  selective: { label: '仅指定网站', detail: '仅指定网站使用代理或双跳路线，其余网站直连。', icon: Waypoints },
}

type SiteRule = { domain: string; target: string }
function siteEntries(sites: Sites): SiteRule[] {
  const entries = (text: string, target: string) => domainList(text).map(domain => ({domain, target}))
  return [
    ...entries(sites.proxy, 'proxy'), ...entries(sites.direct, 'direct'),
    ...(sites.routes || []).flatMap((text, i) => entries(text, routeID(i))),
  ]
}

function siteHost(raw: string) {
  try {
    const url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`)
    const host = url.hostname.replace(/\.$/, '')
    if (url.username || url.password || !host.includes('.') || /\.\d+$/.test(host) ||
        host.length > 253 || host.split('.').some(label => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return
    return host
  } catch {
    return
  }
}

function siteMatch(host: string, plan: Outlet, proxy: string, offline = false) {
  const matches = (suffix: string) => host === suffix || host.endsWith(`.${suffix}`)
  // Priority mirrors the backend waterfall exactly.
  if (plan.local_domains?.some(matches)) return '直连 · 局域网域名'
  const custom = siteEntries(plan.sites).filter(rule => matches(rule.domain)).sort((a, b) => b.domain.length - a.domain.length)[0]
  if (custom) {
    const chain = plan.chains?.find((_,i) => routeID(i) === custom.target)
    return `${chain?.label || (custom.target === 'proxy' ? proxy : '直连')} · 网站例外 ${custom.domain}`
  }
  if (plan.sites.routing === 'selective') return '直连 · 未指定代理'
  const global = plan.sites.routing === 'global'
  const scene = !global && (plan.scene_rules || []).find(rule => rule.domains.some(matches))
  if (scene) return `${scene.target === 'DIRECT' ? '直连' : proxy} · ${scene.label}`
  const preset = !global && plan.domains.find(matches)
  if (preset) return `${proxy} · 常用海外服务规则`
  if (global) return `${proxy} · 全局代理`
  if (plan.china_ip_rules_loaded) return '按大陆 IP 自动分流 · 大陆与内网直连，海外经代理'
  return plan.china_ip_rules_ready
    ? offline
      ? '按大陆 IP 自动分流 · 大陆与内网直连，海外经代理（开启代理后生效）'
      : '暂时无法确认大陆 IP 规则'
    : '直连 · 缺少大陆 IP 规则库'
}

function SiteEditor({
  plan,
  initialTarget,
  onOpenChinaIP,
  close,
  reload,
}: Close & {
  plan: Outlet
  initialTarget?: string
  onOpenChinaIP?: () => void
  reload: () => Promise<void>
}) {
  const {status} = useConsole()
  const action = useAction()
  const previous = plan.sites
  const [routing, setRouting] = useState<Routing>(previous.routing || 'smart')
  const [rules, setRules] = useState(() => siteEntries(previous))
  const [scenes, setScenes] = useState<Scenes>(previous.scenes || {})
  const [input, setInput] = useState('')
  const [target, setTarget] = useState(initialTarget || 'proxy')
  const [error, setError] = useState('')
  const proxyOn = isProxyEnabled(status)
  const writable = canEditSites(status, plan)
  const initialScenes = previous.scenes || {}
  const changed = routing !== (previous.routing || 'smart') ||
    JSON.stringify(rules) !== JSON.stringify(siteEntries(previous)) ||
    JSON.stringify(scenes) !== JSON.stringify(initialScenes)
  const siteOptions: SelectOption[] = [
    { value: 'proxy', label: '代理' },
    { value: 'direct', label: '直连' },
    ...(plan.chains || []).flatMap((chain, i) => (chain.label ? [{ value: routeID(i), label: chain.label }] : [])),
  ]
  function mergePendingInput(base: SiteRule[]): SiteRule[] | null {
    const raw = domainList(input)
    if (!raw.length) return base
    const next = base.slice()
    for (const value of raw) {
      const domain = siteHost(value)
      if (!domain) {
        setError('请填写有效的域名或网址，例如 example.org')
        return null
      }
      if (next.some(rule => rule.domain === domain)) {
        setError(`${domain} 已存在，可在列表中直接修改出口。`)
        return null
      }
      if (next.length >= MAX_SITE_RULES) {
        setError(`最多可添加 ${MAX_SITE_RULES} 个网站例外。`)
        return null
      }
      next.push({domain, target})
      if (siteRulesByteLength(next) > MAX_SITE_RULE_BYTES) {
        setError('网站例外总长度不能超过 16 KiB。')
        return null
      }
    }
    return next
  }
  function add() {
    const next = mergePendingInput(rules)
    if (!next) return
    setRules(next)
    setError('')
    setInput('')
  }
  function save(nextRules = rules) {
    const domains = (id: string) => nextRules.filter(rule => rule.target === id).map(rule => rule.domain).join('\n')
    const sites: Sites = {proxy:domains('proxy'), direct:domains('direct'), routes:Array.from({length:4}, (_,i) => domains(routeID(i)))}
    if (routing !== 'smart') sites.routing = routing
    const active = Object.fromEntries(Object.entries(scenes).filter(([,v]) => v === 'proxy')) as Scenes
    if (Object.keys(active).length) sites.scenes = active
    void action.run(async () => {
      try {
        await api(outletPath, 'POST', {action: 'sites', previous, sites})
      } finally {
        await reload()
      }
    }, proxyOn ? '分流策略已生效' : '分流策略已保存，开启代理后自动生效', close)
  }
  return (
    <Modal title="分流策略与网站例外" close={close} busy={action.busy} wide>
      <form onSubmit={event => {
        event.preventDefault()
        if (!writable || action.busy) return
        const nextRules = mergePendingInput(rules)
        if (!nextRules) return
        if (nextRules !== rules) {
          setRules(nextRules)
          setInput('')
          setError('')
        }
        if (changed || nextRules !== rules) save(nextRules)
      }}>
        <div class="routing-options" role="group" aria-label="默认策略">
          {names(strategies).map(key => {
            const {label, icon:Icon} = strategies[key]
            return <button key={key} type="button" aria-pressed={key === routing} disabled={!writable || action.busy} onClick={() => setRouting(key)}>
              <Icon />{label}
            </button>
          })}
        </div>
        <small>{strategies[routing].detail}</small>
        {routing === 'smart' && !plan.china_ip_rules_ready && (
          <div class="hint amber row wrap between">
            <span>未安装大陆 IP 规则库，请先在下方「分流规则库」一键安装后再启用完整智能分流。</span>
            {onOpenChinaIP && (
              <Button kind="ghost" class="inline-btn" onClick={() => { close(); onOpenChinaIP() }}>
                去安装规则库
              </Button>
            )}
          </div>
        )}
        {routing === 'smart' && <div class="stack tight inset scene-settings">
          <b>{t.sceneTitle}</b>
          {names(t.scenes).map(key => (
            <label key={key} class="scene-row">
              {t.scenes[key]}
              <Select
                aria-label={t.scenes[key]}
                value={scenes[key] || ''}
                disabled={!writable || action.busy}
                options={[
                  { value: '', label: t.sceneOptions[key].default },
                  { value: 'proxy', label: t.sceneOptions[key].proxy },
                ]}
                onChange={value => {
                  setScenes(prev => {
                    const next = {...prev}
                    if (value === 'proxy') next[key] = 'proxy'
                    else delete next[key]
                    return next
                  })
                }}
              />
            </label>
          ))}
          <small class="muted">{t.sceneHint}</small>
        </div>}
        <div class="stack tight">
          <div class="row between"><b>网站例外</b><small>{rules.length} / {MAX_SITE_RULES}</small></div>
          <small>例外优先于默认策略，包含子域名。多条命中时，域名更具体的优先；若设备运行独立客户端 VPN，也可将其服务器域名加入直连例外。</small>
          {writable && <div class="site-entry">
            <input aria-label="添加网站" placeholder="域名或网址，多个用空格隔开" autoCapitalize="off" autoComplete="off" spellcheck={false} value={input} disabled={action.busy}
              onKeyDown={e => {
                if (e.key === 'Enter' && !e.isComposing) {
                  e.preventDefault()
                  add()
                }
              }}
              onInput={e => {setInput(e.currentTarget.value); setError('')}} />
            <Select aria-label="网站出口" value={target} disabled={action.busy} options={siteOptions} onChange={setTarget} />
            <Button disabled={!input.trim() || action.busy} onClick={add}>添加</Button>
          </div>}
          <Failure error={error} />
          {!!rules.length && <div class="site-list">{rules.map((rule,i) => <div class="site-entry" key={rule.domain}>
            <span>{rule.domain}</span>
            <Select aria-label={`${rule.domain} 出口`} disabled={!writable || action.busy} value={rule.target} options={siteOptions} onChange={nextTarget => {
              const next = rules.slice()
              next[i] = {...rule, target: nextTarget}
              setRules(next)
            }} />
            {writable && <Button aria-label={`删除 ${rule.domain}`} kind="ghost" disabled={action.busy} icon={<Trash2 />} onClick={() => {setRules(rules.filter(r => r !== rule)); setError('')}} />}
          </div>)}</div>}
        </div>
        {writable ? <>
          <small role="status">
            {action.busy
              ? proxyOn
                ? '正在校验并应用策略…'
                : '正在保存分流策略…'
              : input.trim()
                ? proxyOn
                  ? '点击「添加」可继续录入，或直接点击「保存并应用」自动加入并生效。'
                  : '点击「添加」可继续录入，或直接点击「保存配置」自动加入并保存。'
                : proxyOn
                  ? '保存后会快速重载代理，后台持续 90 秒健康确认（异常时自动回滚）。'
                  : '当前代理已关闭，修改将直接保存至配置，开启代理后自动生效。'}
          </small>
          <Failure error={action.error} />
          <div class="actions">
            <Button disabled={action.busy} onClick={close}>取消</Button>
            <Button type="submit" kind="primary" busy={action.busy} disabled={!changed && !input.trim()}>
              {proxyOn ? '保存并应用' : '保存配置'}
            </Button>
          </div>
        </> : <small>{!plan.daily ? '请先启用智能分流后再编辑网站例外。' : '切换到智能代理后可编辑。'}</small>}
      </form>
    </Modal>
  )
}

type Diagnosis = {
  connections: (Connection & {metadata?:{host?:string;sourceIP?:string}})[]
  filter:{decision:string;matches?:number[]}
  dns_answers?: string[]
  dns_error?: string
}
function LivePaths({query}:{query:string}) {
  const action = useAction()
  const [result,setResult] = useState<Diagnosis>()
  return <>
    <div class="actions left">
      <Button busy={action.busy} onClick={()=>action.run(async()=>{
        setResult(undefined)
        setResult(await api<Diagnosis>(outletPath,'POST',{action:'diagnose',name:query,resolve:true}))
      })}>检查解析与出口</Button>
    </div>
    <Failure error={action.error}/>
    {result && <>
      <small>广告过滤 · {['blocked','blacklisted'].includes(result.filter.decision)?'拦截':result.filter.decision==='paused'?'已暂停':'允许解析'}{result.filter.matches && ` · 列表 ${result.filter.matches.join('、')}`}</small>
      {result.dns_error && <small class="amber">路由器解析 · {result.dns_error}</small>}
      {result.dns_answers && <small>路由器解析参考 · {result.dns_answers.join('、')}。代理出口可能解析到其他地址。</small>}
      {!result.connections.length ? <small>暂无活动连接。打开网站后再检查，可查看实际出口。</small> : <>
        <b>实际连接 · {result.connections.length} 条</b>
        <div class="manual-rules">{result.connections.map((c,i) => <div key={i} class="item">
          <div><b class={c.chains?.includes('DIRECT') ? 'green' : 'blue'}>{connectionPath(c)}</b> · {connectionRule(c)}
            <small>{c.metadata?.host} · {c.metadata?.sourceIP}</small>
          </div>
        </div>)}</div>
        <small>仅显示经过代理核心的连接，最多 50 条。</small>
      </>}
    </>}
  </>
}

function RoutingPlan({plan, current, offline = false, edit}: {plan: Outlet; current?: string; offline?: boolean; edit: () => void}) {
  const [query, search] = useState('')
  const host = siteHost(query.trim())
  const routing = plan.sites.routing || 'smart'
  const count = siteEntries(plan.sites).length
  const loaded = plan.china_ip_rules_loaded
  const smart = routing === 'smart'
  const ready = smart && (offline ? plan.china_ip_rules_ready : !!loaded)
  const proxy = current === 'DIRECT' ? '当前直连' : current === 'REJECT' ? '代理已暂停' : '代理'
  const preview = host && siteMatch(host, plan, proxy, offline)
  const scenes = plan.sites.scenes || {}
  const sceneBadges = names(t.scenes).filter(key => scenes[key] === 'proxy').map(key => `${t.scenes[key]} 全部代理`)
  const description = !smart
    ? strategies[routing].detail
    : offline
      ? plan.china_ip_rules_ready
        ? '大陆 IP 规则库已就绪，开启代理后自动加载。'
        : '缺少大陆 IP 规则库，开启代理前建议先在下方一键安装。'
      : ready
        ? `已加载 ${loaded!.toLocaleString()} 条大陆 IP 规则`
        : plan.china_ip_rules_ready
          ? '无法确认大陆 IP 规则是否生效，请刷新检查。'
          : '缺少大陆 IP 规则库，未命中域名规则的网站暂时直连。'
  return (
    <div class="outlet-plan">
      <div class="row between wrap">
        <b>{smart ? t.proxyMainTitle : strategies[routing].label}</b>
        <button class="subtle-link" onClick={edit}>调整策略与例外{count > 0 && ` · ${count}`}<ChevronRight /></button>
      </div>
      {smart && <div class="route-paths">
        <div><small>{t.routeDirect}</small><b class="green"><ArrowUpRight />直连</b></div>
        <div><small>{t.routeProxy}</small><b class={proxy === '代理' ? 'blue' : 'amber'}><Waypoints />{proxy}</b></div>
      </div>}
      {smart && (sceneBadges.length > 0 || count > 0) && <div class="row wrap">
        {sceneBadges.map(label => <Badge key={label} tone="violet">{label}</Badge>)}
        {count > 0 && <Badge>{`网站例外 · ${count}`}</Badge>}
      </div>}
      <small class={smart && !ready ? 'amber' : ''}>{description}</small>
      {current === 'DIRECT' && <small class="amber">默认出口已设为直连，选择节点后恢复代理。</small>}
      <div class="search">
        <Search />
        <input type="search" aria-label="查询网站分流" placeholder="输入域名或网址，检查分流" autoCapitalize="off"
          autoComplete="off" spellcheck={false} value={query} onInput={e => search(e.currentTarget.value)} />
      </div>
      {query.trim() && <div class="inset stack tight" role="status">
        {host ? <>
          <small>分流预览</small>
          <b>{preview}</b>
          {offline ? (
            <small class="muted">以上为开启代理后的预期分流结果。</small>
          ) : (
            <LivePaths key={`${host}-${current}-${routing}-${preview}`} query={host}/>
          )}
        </> : <small>请填写有效域名，例如 github.com。</small>}
      </div>}
    </div>
  )
}

function RegionEditor({ plan, reload, close }: Close & { plan: Outlet; reload: () => Promise<void> }) {
  const [priority, setPriority] = useState(plan.policy.regions.split(' ').filter(Boolean))
  const [strict, setStrict] = useState(plan.policy.strict)
  const action = useAction()
  const counts = new Map<string, number>()
  for (const [name, q] of Object.entries(plan.nodes || {})) {
    if (!q.region || q.disabled || !automaticSource(name, plan.policy)) continue
    counts.set(q.region, (counts.get(q.region) || 0) + 1)
  }
  const regions = [...new Set([...priority, ...counts.keys()])]
  return <Modal title="自动选点" close={close} busy={action.busy}>
    <form onSubmit={e => {
      e.preventDefault()
      void action.run(async () => {
        await api(outletPath, 'POST', {action: 'auto', policy: { regions: priority.join(' '), strict: !!priority.length && strict }})
        await reload()
      }, '已应用自动选点', close)
    }}>
      <b>{priority.length ? priority.map(regionLabel).join(' → ') : '全部地区'}</b>
      <small>按优先顺序选最多三个地区，再点一次取消。数字为参与自动选点的节点数。</small>
      <div class="region-options">
        <button type="button" class="choice" aria-pressed={!priority.length} onClick={() => setPriority([])}>全部地区</button>
        {regions.map(code => {
          const chosen = priority.includes(code)
          return <button type="button" key={code} class="choice" aria-pressed={chosen} disabled={!chosen && priority.length >= 3}
            onClick={() => setPriority(chosen ? priority.filter(item => item !== code) : [...priority, code])}>
            {chosen && <Check class="blue" />}{regionLabel(code)} · {counts.get(code) || 0}
          </button>
        })}
      </div>
      {!!priority.length && <Toggle label="所选地区都不可用时，尝试其他地区" checked={!strict} onChange={e => setStrict(!e.currentTarget.checked)} />}
      <details><summary>如何选择和切换节点？</summary>
        <p>依次按地区与订阅优先级、检测成功率、延迟及波动综合评估；表现接近时，优先参考最近 30 分钟内的实测速度。</p>
        <p>常用节点都不可用时尝试应急备用节点。备用出口使用满 10 分钟后，优先地区的同一节点连续通过三次检测才回切。</p>
      </details>
      <Save action={action} label="检测并应用" />
    </form>
  </Modal>
}

const emptyChain: Chain = {label:'', front:'', exit:'', backup:'', region:'', source:''}
function ChainSection({
  plan,
  current,
  customRules,
  reload,
  sites,
}: {
  plan: Outlet
  current?: string
  customRules: CustomRuleSetStatus[]
  reload: () => Promise<void>
  sites: (initialTarget?: string) => void
}) {
  const chains = plan.chains || Array<Chain>(4).fill(emptyChain)
  const free = chains.findIndex((c) => !c.label)
  const [editor, setEditor] = useState<{ slot: number; previous: Chain }>()
  const [confirmDelete, askDelete] = useState(false)
  const [draft, update] = useState(emptyChain)
  const [delay, tested] = useState(0)
  const action = useAction()
  const testAction = useAction()
  const available = Object.keys(plan.nodes || {}).filter((name) => !plan.nodes?.[name].disabled)
  const automatic = available.filter((name) => automaticSource(name, plan.policy) && name !== draft.exit && name !== draft.backup)
  const sources = Object.entries(sourceNames).filter((_, i) => automatic.some((name) => sourceIndex(name) === i))
  const regions = new Set(
    automatic
      .filter((name) => !draft.source || Object.keys(sourceNames)[sourceIndex(name)] === draft.source)
      .map((name) => plan.nodes?.[name].region),
  )
  const bound = (i: number) => Object.hasOwn(plan.device_routes || {}, routeID(i))
  const boundRule = (i: number) => customRules.some((r) => r.action === routeID(i))
  const inUse = (i: number) => bound(i) || boundRule(i) || current === routeID(i) || !!plan.sites.routes?.[i]
  const label = (name: string) => `${plan.nodes?.[name]?.source || sourceLabel(name) || ''} ${title(name)}`.trim()
  const nodeConflict =
    !!(draft.front && (draft.front === draft.exit || draft.front === draft.backup)) ||
    !!(draft.exit && draft.exit === draft.backup)
  function edit(slot: number) {
    action.clear()
    testAction.clear()
    tested(0)
    update(chains[slot])
    setEditor({ slot, previous: chains[slot] })
  }
  function change(patch: Partial<Chain>) {
    tested(0)
    action.clear()
    testAction.clear()
    update({ ...draft, ...patch })
  }
  function save(chain: Chain) {
    if (!editor || nodeConflict) return
    void action.run(
      async () => {
        await api('/proxy/chains', 'POST', { slot: editor.slot, previous_chain: editor.previous, chain })
        await reload()
      },
      chain.label ? '路线已保存' : '路线已删除',
      () => setEditor(undefined),
    )
  }
  function nodeSelect(key: 'front' | 'exit' | 'backup', empty: string) {
    const excluded = new Set(
      key === 'front'
        ? [draft.exit, draft.backup]
        : key === 'exit'
          ? [draft.front, draft.backup]
          : [draft.front, draft.exit],
    )
    const nodeOpts: SelectOption[] = [
      { value: '', label: empty },
      ...(draft[key] && !available.includes(draft[key]) ? [{ value: draft[key], label: `已失效 · ${label(draft[key])}`, disabled: true }] : []),
      ...available.map((name) => {
        const conflict = name !== draft[key] && excluded.has(name)
        return { value: name, label: `${label(name)}${conflict ? '（已被其他跳选中）' : ''}`, disabled: conflict }
      }),
    ]
    return <Select required={key === 'exit'} value={draft[key]} options={nodeOpts} onChange={(next) => change({ [key]: next })} />
  }
  const activeChains = chains.map((chain, i) => ({ chain, i })).filter(({ chain }) => !!chain.label)
  const newButton = free >= 0 && (
    <Button class="compact-btn" disabled={action.busy || available.length < 2} onClick={() => edit(free)}>
      新建路线
    </Button>
  )
  return (
    <div class="chain-fold divider">
      <div class="row wrap between">
        <div class="row wrap" style={{ gap: '6px' }}>
          <Route class="blue" size={16} />
          <b>双跳代理链</b>
          <Badge tone={activeChains.length ? 'blue' : 'muted'}>
            {activeChains.length ? `${activeChains.length} 条` : '未配置'}
          </Badge>
        </div>
        {newButton}
      </div>
      {!activeChains.length ? (
        <small class="muted">
          通过中转访问固定出口（仅 TCP）。{available.length < 2 ? '需至少两个可用节点。' : '可用于默认出口、场景规则库、网站例外或独立设备。'}
        </small>
      ) : (
        <div class="stack tight">
          {activeChains.map(({ chain, i }) => {
            const active = current === routeID(i)
            const assigned = !!plan.sites.routes?.[i]
            const state = plan.routes?.[i]
            const used = inUse(i)
            return (
              <div key={i} class="chain-row inset">
                <div class="stack tight shrink">
                  <div class="row wrap" style={{ gap: '6px' }}>
                    <b>{chain.label}</b>
                    {active && <Badge>默认出口</Badge>}
                    {boundRule(i) && <Badge tone="blue">规则库</Badge>}
                    {assigned && <Badge>网站例外</Badge>}
                    {bound(i) && <Badge>设备出口</Badge>}
                  </div>
                  <small class="muted">
                    {used ? state?.state || '正在检测' : '未使用'}
                    {state?.delay_ms && used ? ` · ${state.delay_ms} ms` : ''} ·{' '}
                    {used && state?.exit
                      ? `${state.front ? label(state.front) : '直连'} → ${label(state.exit)}`
                      : `${chain.front ? label(chain.front) : '自动中转'} → ${label(chain.exit)}`}
                  </small>
                </div>
                <div class="actions">
                  {!active && (
                    <Button
                      class="compact-btn"
                      disabled={action.busy}
                      onClick={() =>
                        action.run(async () => {
                          await api(outletPath, 'POST', { action: 'select', name: routeID(i) })
                          await reload()
                        }, '已切换默认出口')
                      }
                    >
                      设为默认
                    </Button>
                  )}
                  <Button class="compact-btn" kind="ghost" onClick={() => sites(routeID(i))}>
                    网站例外
                  </Button>
                  <Button class="compact-btn" disabled={action.busy} onClick={() => edit(i)}>
                    编辑
                  </Button>
                </div>
              </div>
            )
          })}
        </div>
      )}
      {!editor && <Failure error={action.error} />}
      {editor && (
        <Modal title={editor.previous.label ? '编辑路线' : '新建路线'} close={() => setEditor(undefined)} busy={action.busy || testAction.busy}>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              save(draft)
            }}
          >
            <label>
              路线名称
              <input required maxLength={32} value={draft.label} onInput={(e) => change({ label: e.currentTarget.value })} />
            </label>
            <label>中转节点{nodeSelect('front', '自动选择')}</label>
            {!draft.front && (
              <div class="columns">
                <label>
                  中转地区
                  <Select
                    aria-label="中转地区"
                    value={draft.region}
                    options={[
                      { value: '', label: '不限地区' },
                      ...[...regions].filter((code): code is string => !!code).map((code) => ({ value: code, label: regionLabel(code) })),
                      ...(draft.region && !regions.has(draft.region)
                        ? [{ value: draft.region, label: `${regionLabel(draft.region)} · 暂不可用`, disabled: true }]
                        : []),
                    ]}
                    onChange={(next) => change({ region: next })}
                  />
                </label>
                <label>
                  中转来源
                  <Select
                    aria-label="中转来源"
                    value={draft.source}
                    options={[
                      { value: '', label: '自动选择' },
                      ...sources.map(([id, lbl]) => ({
                        value: id,
                        label: plan.policy.sources?.[Object.keys(sourceNames).indexOf(id)]?.label || lbl,
                      })),
                      ...(draft.source && !sources.some(([id]) => id === draft.source)
                        ? [{ value: draft.source, label: '原订阅来源暂不可用', disabled: true }]
                        : []),
                    ]}
                    onChange={(next) => change({ source: next, region: '' })}
                  />
                </label>
              </div>
            )}
            <label>固定出口{nodeSelect('exit', '请选择出口')}</label>
            <label>备用出口{nodeSelect('backup', '不设备用（失效时暂停连接）')}</label>
            {nodeConflict && <small class="red">中转节点、固定出口与备用出口不能选择同一个节点。</small>}
            <small>中转失效时直连固定出口。出口恢复后，连续三次检测通过才回切。新建或删除路线会重载代理。</small>
            {inUse(editor.slot) && <small>解除默认出口、规则库、网站例外和设备绑定后可删除。</small>}
            {!!delay && <Badge>双跳通过 · {delay} ms</Badge>}
            <Failure error={action.error || testAction.error} />
            <div class="actions">
              {!!editor.previous.label && (
                <Button class="red" disabled={action.busy || testAction.busy || inUse(editor.slot)} onClick={() => askDelete(true)}>
                  删除
                </Button>
              )}
              <Button
                busy={testAction.busy}
                disabled={action.busy || testAction.busy || !draft.exit || nodeConflict}
                onClick={() =>
                  testAction.run(async () =>
                    tested((await api<Outlet>('/proxy/chains', 'POST', { action: 'test-chain', chain: draft })).delay_ms),
                  )
                }
              >
                测试整条路线
              </Button>
              <Button type="submit" kind="primary" busy={action.busy} disabled={action.busy || testAction.busy || nodeConflict}>
                {editor.previous.label ? '保存路线' : '保存并重载代理'}
              </Button>
            </div>
          </form>
          {confirmDelete && (
            <Confirm
              title={`删除路线 · ${editor.previous.label}`}
              danger
              close={() => askDelete(false)}
              success="路线已删除"
              task={async () => {
                await api('/proxy/chains', 'POST', { slot: editor.slot, previous_chain: editor.previous, chain: emptyChain })
                await reload()
                setEditor(undefined)
              }}
            >
              确认删除「{editor.previous.label}」并重载代理？删除过程中代理连接会短暂中断。
            </Confirm>
          )}
        </Modal>
      )}
    </div>
  )
}

function buildRulesetExitGroups(plan?: Outlet): SelectGroup[] {
  const groups: SelectGroup[] = [
    {
      label: '基础出口',
      options: [
        { value: 'proxy', label: '跟随默认代理' },
        { value: 'direct', label: '直连（不走代理）' },
      ],
    },
  ]
  const chains = (plan?.chains || []).map((c, i) => ({ c, i })).filter(({ c }) => !!c.label)
  if (chains.length) {
    groups.push({
      label: '双跳代理链',
      options: chains.map(({ c, i }) => ({ value: routeID(i), label: `代理链 · ${c.label}` })),
    })
  }
  const regionCounts = new Map<string, number>()
  const nodeOpts: SelectOption[] = []
  for (const [name, q] of Object.entries(plan?.nodes || {})) {
    if (q.disabled) continue
    if (q.region) regionCounts.set(q.region, (regionCounts.get(q.region) || 0) + 1)
    nodeOpts.push({ value: name, label: `${q.source || sourceLabel(name) || ''} ${title(name)}`.trim() })
  }
  if (regionCounts.size) {
    groups.push({
      label: '按地区自动选点',
      options: [...regionCounts.entries()].map(([code, n]) => ({
        value: `region:${code}`,
        label: `地区 · ${regionLabel(code)}（${n} 节点）`,
      })),
    })
  }
  if (nodeOpts.length) {
    groups.push({ label: '固定节点', options: nodeOpts })
  }
  return groups
}

function formatRulesetExit(plan: Outlet | undefined, act: string): string {
  if (!act || act === 'proxy') return '默认代理'
  if (act === 'direct') return '直连'
  if (act.startsWith('region:')) return regionLabel(act.slice(7))
  if (act.startsWith('ZTEPLUS-R')) {
    const idx = Number(act.slice(9)) - 1
    return plan?.chains?.[idx]?.label || act
  }
  return title(act)
}

function StandbyOutlet({
  outlet,
  preferred,
  customRules,
  onEditSites,
}: {
  outlet: ReturnType<typeof useRemote<Outlet>>
  preferred: ReturnType<typeof preferredProxyMode>
  customRules: CustomRuleSetStatus[]
  onEditSites?: (plan: Outlet, initialTarget?: string) => void
}) {
  const [showChains, setShowChains] = useState(false)
  const plan = outlet.data
  const summary = summarizeStandbyOutlet(plan)
  const activeChains = (plan?.chains || []).map((chain, i) => ({ chain, i })).filter(({ chain }) => !!chain.label)
  const regionPref =
    plan?.automatic && plan.policy?.regions?.trim()
      ? plan.policy.regions
          .trim()
          .split(/\s+/)
          .map(regionLabel)
          .join(' → ') + (plan.policy.strict ? '' : ' → 其他地区')
      : ''
  const boundDevice = (i: number) => Object.hasOwn(plan?.device_routes || {}, routeID(i))
  const boundRule = (i: number) => customRules.some((r) => r.action === routeID(i))
  return (
    <div class="standby-outlet stack">
      <div class="inset standby-summary stack tight">
        <div class="row wrap between standby-head">
          <Badge tone="teal">{t.proxyStandbyBadge}</Badge>
          <Badge tone="muted">下次开启：{t.modeShort[preferred]}</Badge>
        </div>
        <small>{t.proxyStandbyExplain}</small>
        {outlet.error && !plan ? (
          <Failure error={outlet.error} retry={outlet.reload} />
        ) : !plan ? (
          <Loader />
        ) : (
          <Facts
            rows={[
              ['选点方式', regionPref ? `${summary.selectionLabel} · ${regionPref}` : summary.selectionLabel],
              ['双跳代理链', summary.chainLabel],
              ['策略模式', summary.strategyLabel],
              ...(summary.siteExceptionCount > 0
                ? [['网站例外', `${summary.siteExceptionCount} 条`] as [string, string]]
                : []),
            ]}
          />
        )}
      </div>
      {plan && activeChains.length > 0 && (
        <div class="standby-chains stack tight">
          <div class="row wrap between">
            <div class="row wrap" style={{ gap: '6px' }}>
              <Route class="blue" size={16} />
              <b>已保存的双跳代理链</b>
              <Badge tone="blue">{activeChains.length} 条</Badge>
            </div>
            <Button
              kind="ghost"
              class="compact-btn"
              icon={showChains ? <ChevronDown /> : <ChevronRight />}
              onClick={() => setShowChains((v) => !v)}
            >
              {showChains ? '收起路线' : '查看已配置路线'}
            </Button>
          </div>
          {showChains && (
            <div class="stack tight">
              {activeChains.map(({ chain, i }) => {
                const assigned = !!plan.sites?.routes?.[i]
                return (
                  <div key={i} class="chain-row inset">
                    <div class="stack tight shrink">
                      <div class="row wrap" style={{ gap: '6px' }}>
                        <b>{chain.label}</b>
                        {boundRule(i) && <Badge tone="blue">规则库</Badge>}
                        {assigned && <Badge>网站例外</Badge>}
                        {boundDevice(i) && <Badge>设备出口</Badge>}
                      </div>
                      <small class="muted">
                        {chain.front ? title(chain.front) : '自动中转'} → {title(chain.exit)}
                      </small>
                    </div>
                    {plan.daily && !plan.custom && onEditSites && (
                      <Button class="compact-btn" kind="ghost" onClick={() => onEditSites(plan, routeID(i))}>
                        网站例外
                      </Button>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}
      <div class="standby-foot row wrap between">
        <small class="muted">
          开启代理后可切换或测速出口节点、按地区自动选点及管理双跳代理链；当前配置已安全保存在路由器中。
        </small>
        {plan && !plan.custom && plan.daily && onEditSites && (
          <button type="button" class="subtle-link" onClick={() => onEditSites(plan)}>
            调整策略与例外
            <ChevronRight />
          </button>
        )}
      </div>
    </div>
  )
}

function NodesCard({ compact, feed, core }: { compact: boolean; feed?: Child; core?: Child }) {
  const { status, reload: reloadConsole } = useConsole()
  const safe = status.safe_mode || status.recovery.safe_mode
  const proxyOn = isProxyEnabled(status)
  const preferred = preferredProxyMode(status)
  const running = status.core.running && proxyOn && !safe
  const source = useRemote<Nodes>(running ? '/api/core/proxies' : null, 30000)
  const action = useAction()
  const toggleAction = useAction()
  const [pending, setPending] = useState('')
  const [editing, edit] = useState<{ plan: Outlet; initialTarget?: string }>()
  const [choosing, configure] = useState<Outlet>()
  const [confirmReset, askReset] = useState(false)
  const [show, open] = useState(false)
  const [rulesModalSignal, setRulesModalSignal] = useState(0)
  const [customRules, setCustomRules] = useState<CustomRuleSetStatus[]>([])
  const outlet = useRemote<Outlet>(!safe && (!compact || show) ? outletPath : null, 30000)
  const nodes = source.data?.proxies || {}
  const plan = !safe ? outlet.data : undefined
  // The controller synthesizes GLOBAL even when every generated rule targets PROXY.
  const groups = names(nodes)
    .filter((key) => nodes[key]?.all?.length && !key.startsWith('ZTEPLUS-'))
    .filter(key => key !== 'GLOBAL' || !nodes.PROXY?.all?.length || plan?.custom)
    .sort((a, b) => Number(b === 'PROXY') - Number(a === 'PROXY') || Number(a === 'GLOBAL') - Number(b === 'GLOBAL'))
  const current = nodes[groups[0]]?.now
  const currentTitle = plan?.chains?.find((_,i)=>routeID(i)===current)?.label || (current ? title(current) : '')
  const markers = plan?.notice_markers || []
  const available = nodes.PROXY?.all?.some(name => !name.startsWith('ZTEPLUS-') && name !== 'DIRECT' && name !== 'REJECT' && !isNotice(name, markers))
  const delay = plan?.automatic ? plan.delay_ms : current && nodes[current]?.history?.at(-1)?.delay
  const inactive = safe
    ? '安全模式中，已暂停代理'
    : !proxyOn
      ? '代理分流已关闭，当前走原厂硬件直连；开启代理后可选择或测速出口节点。'
      : '代理核心未运行，请在下方检查服务。'
  async function reload() {
    await Promise.all([source.reload(), outlet.reload()])
  }
  function enableProxy() {
    void toggleAction.run(async () => {
      await api('/proxy/mode', 'POST', { mode: preferred })
      await reload()
    }, t.proxyOnToast(t.modes[preferred]))
  }
  function apply(op: 'daily' | 'auto' | 'select') {
    setPending(op)
    void action.run(async () => {
      try {
        await api(outletPath, 'POST', { action: op, name: op === 'select' ? current : undefined })
      } finally {
        await reload()
      }
    }, op === 'daily' ? (proxyOn ? '已启用智能分流' : '已保存智能分流设置，开启代理后自动生效') : op === 'auto' ? '已开启自动选点' : '已固定当前出口')
  }
  const picker = !running ? <small>{inactive}</small> : (
    <Read source={source}>
      {() => !groups.length ? <small>{t.noGroups}</small> : <>
        <button class="node-select" disabled={action.busy} onClick={() => open(true)}
          aria-label={`${t.choose} · ${currentTitle || groups[0]}`}>
          {compact ? <span class="node-label">{t.node}</span> : <Waypoints class="blue" />}
          <span class="truncate">{currentTitle || t.choose}</span>
          {!!delay && <small class="green push">{delay} ms</small>}
          <ChevronRight class={!delay ? 'push' : ''} />
        </button>
        {show && (plan || outlet.error
          ? <NodePicker nodes={nodes} groups={groups} markers={markers} quality={plan?.nodes} policy={plan?.policy} automatic={plan?.automatic} reload={reload} close={() => open(false)} />
          : <Modal title={t.choose} close={() => open(false)} wide><Loader /></Modal>)}
      </>}
    </Read>
  )
  const openRulesModal = () => setRulesModalSignal((n) => n + 1)
  if (compact) return picker
  const exitGroups = buildRulesetExitGroups(plan)
  return <>
    <Card
      title={<><Route class="blue" />分流方案</>}
      side={
        <div class="dns-card-side">
          <ProxyMasterToggle status={status} action={toggleAction} onDone={reload} />
          {proxyOn && !safe && <ModeButton />}
        </div>
      }
    >
      <Failure error={toggleAction.error} />
      {running ? <>
        <Read source={outlet}>{data => {
          if (data.custom) return (
            <div class="outlet-plan">
              <p>已使用自定义核心配置，可视化分流、自动选点与代理链已暂停。可在「维护工具 → 核心配置」查看或编辑。</p>
              <div class="actions">
                <Button kind="primary" disabled={action.busy} onClick={() => askReset(true)}>
                  恢复内置托管配置
                </Button>
              </div>
            </div>
          )
          if (data.daily && data.sites && data.domains) return <RoutingPlan plan={data} current={current} edit={() => edit({ plan: data })} />
          if (data.daily || typeof data.daily !== 'boolean') return <Failure error="分流信息不完整，请刷新页面" retry={outlet.reload} />
          return <div class="outlet-plan">
            <b>沿用原有规则</b>
            <small>默认按目标 IP 自动分流，大陆地址直连，其余站点默认代理。</small>
            {status.mode === 'hybrid' ? <>
              <div class="actions"><Button busy={action.busy && pending === 'daily'} disabled={action.busy} kind="primary" onClick={() => apply('daily')}>启用智能分流</Button></div>
              <small>启用后会快速重载代理，后台持续 90 秒健康确认（异常时自动回滚）。</small>
            </> : <small>请先切换到智能代理。</small>}
          </div>
        }}</Read>
        {pending === 'daily' && <Failure error={action.error} />}
        <small>{t.modeSummary[status.mode]}</small>
      </> : !proxyOn && !safe ? (
        <>
          <div class="inset dns-off-card">
            <div class="stack tight">
              <div class="row wrap">
                <b>代理分流已关闭</b>
                <Badge tone="teal">{t.stockDirect}</Badge>
              </div>
              <small>
                当前所有 TCP/UDP 流量均走中兴原厂硬件直连，完整保留硬件加速且零手机/电脑 VPN 冲突；广告过滤、DNS 优选与内网域名均保持独立生效。
              </small>
            </div>
            <Button
              kind="primary"
              busy={toggleAction.busy}
              disabled={!!status.update_pending || toggleAction.busy}
              onClick={enableProxy}
            >
              开启代理（{t.modeShort[preferred]}）
            </Button>
          </div>
          {outlet.error && !plan && <Failure error={outlet.error} retry={outlet.reload} />}
          {plan && !plan.custom && (
            <div class="outlet-plan-saved divider">
              {plan.daily && plan.sites && plan.domains ? (
                <RoutingPlan plan={plan} offline edit={() => edit({ plan })} />
              ) : (
                <div class="outlet-plan">
                  <div class="row between wrap">
                    <b>沿用原有规则</b>
                    <Badge tone="muted">已保存</Badge>
                  </div>
                  <small>默认按目标 IP 自动分流；启用智能分流后即可预先调整常用服务策略与网站例外。</small>
                  <div class="actions">
                    <Button busy={action.busy && pending === 'daily'} disabled={action.busy} onClick={() => apply('daily')}>
                      启用智能分流
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}
          {pending === 'daily' && <Failure error={action.error} />}
        </>
      ) : (
        <p>{inactive}</p>
      )}
      <RulesetPanel
        exitGroups={exitGroups}
        exitLabel={(act) => formatRulesetExit(plan, act)}
        openSignal={rulesModalSignal}
        onCustomChange={setCustomRules}
        changed={() => {
          void reload()
        }}
      />
      <Link page="devices" class="settings-link">{t.devicePolicy}</Link>
    </Card>
    {confirmReset && (
      <Confirm
        title="恢复内置托管配置"
        close={() => askReset(false)}
        success="已恢复内置托管配置"
        task={async () => {
          await api('/proxy/config/reset', 'POST')
          await Promise.all([reload(), reloadConsole()])
        }}
      >
        将按当前订阅与规则重新生成内置托管核心配置并重载代理，恢复可视化分流策略、自动选点、双跳代理链与设备独立出口。手动编辑的自定义 YAML 会被覆盖。
      </Confirm>
    )}
    {editing && (
      <SiteEditor
        plan={editing.plan}
        initialTarget={editing.initialTarget}
        onOpenChinaIP={openRulesModal}
        reload={reload}
        close={() => edit(undefined)}
      />
    )}
    {choosing && <RegionEditor plan={choosing} reload={reload} close={() => configure(undefined)} />}
    <Card title={<><Waypoints class="blue" />当前出口</>} side={running && current && <Badge>{current === 'DIRECT' ? '当前直连' : plan?.automatic ? '自动选点' : plan ? '手动选择' : t.node}</Badge>}>
      {!proxyOn && !safe ? (
        <StandbyOutlet
          outlet={outlet}
          preferred={preferred}
          customRules={customRules}
          onEditSites={(p, initialTarget) => edit({ plan: p, initialTarget })}
        />
      ) : (
        <>
          {picker}
          <div class="stack tight">
            {current === 'REJECT' && <small class="amber">{plan?.automatic ? '正在等待可用节点，直连流量正常放行。' : '固定节点已失效，请重新选择出口。'}</small>}
            {running && current && plan?.nodes?.[current] && <small>{nodeInfo(current,plan.nodes[current],plan.policy)}</small>}
            {running && current && plan?.nodes?.[current]?.traffic_ready && <small>近期平均下载 {bytes(plan.nodes[current].down_bps ?? 0)}/s · 上传 {bytes(plan.nodes[current].up_bps ?? 0)}/s</small>}
            {running && plan?.issue && <small class="amber">{plan.issue}</small>}
            {running && plan?.busy && <small class="amber">路由器负载较高，已暂缓订阅刷新和额外检测。</small>}
            {running && source.data && (
              <small>
                {available || !nodes.PROXY
                  ? '点击节点可测速或手动固定出口。'
                  : '尚未导入代理节点，请先在下方「节点订阅」导入订阅链接或粘贴节点（去广告与 DNS 优选可不依赖节点独立运行）。'}
              </small>
            )}
          </div>
          {running && !!plan?.recent?.length && <details><summary>最近切换 · {plan.recent[0].reason}</summary>
            {plan.recent.map((item,i)=><p key={i}><small>{time(new Date(item.time*1000).toISOString(),false)} · {item.reason}</small><br/>{title(item.from)} → {title(item.to)}</p>)}
          </details>}
          {running && plan && !plan.daily && !plan.custom && available && (
            <div class="outlet-plan">
              <small>需先启用智能分流才能使用自动选点与地区偏好。</small>
              {status.mode === 'hybrid' && (
                <div class="actions">
                  <Button busy={action.busy && pending === 'daily'} disabled={action.busy} kind="primary" onClick={() => apply('daily')}>
                    立即启用智能分流
                  </Button>
                </div>
              )}
            </div>
          )}
          {running && plan?.daily && available && <div class="outlet-plan">
            {plan.automatic && <b>{plan.policy?.regions ? plan.policy.regions.split(' ').map(regionLabel).join(' → ') + (plan.policy.strict ? '' : ' → 其他地区') : '全部地区'}</b>}
            {!plan.automatic && <small>开启自动选点后，可按地区偏好切换节点。</small>}
            {plan.automatic && !!plan.checked && (
              <small class={plan.failures ? 'amber' : ''}>
                {time(new Date(plan.checked * 1000).toISOString(), false)} · {plan.failures ? `连续失败 ${plan.failures} 次` : '检测通过'} · 已切换 {plan.switches} 次
              </small>
            )}
            <div class="actions">
              <Button busy={action.busy && pending === 'auto'} disabled={action.busy} kind="primary" onClick={() => plan.policy ? configure(plan) : apply('auto')}>{plan.automatic ? '调整地区与选点' : '自动选点'}</Button>
              {plan.automatic && current && current !== 'REJECT' && <Button busy={action.busy && pending === 'select'} disabled={action.busy} onClick={() => apply('select')}>固定当前出口</Button>}
            </div>
          </div>}
          {running && plan?.daily && !plan.custom && status.mode === 'hybrid' && (
            <ChainSection
              plan={plan}
              current={current}
              customRules={customRules}
              reload={reload}
              sites={(initialTarget) => edit({ plan, initialTarget })}
            />
          )}
          {pending !== 'daily' && <Failure error={action.error} />}
        </>
      )}
    </Card>
    {feed}
    {core}
  </>
}

export function ProxyQuick() {
  const { status } = useConsole()
  const toggleAction = useAction()
  const safe = status.safe_mode || status.recovery.safe_mode
  const proxyOn = isProxyEnabled(status)
  const preferred = preferredProxyMode(status)
  function enableProxy() {
    void toggleAction.run(
      () => api('/proxy/mode', 'POST', { mode: preferred }),
      t.proxyOnToast(t.modes[preferred]),
    )
  }
  return (
    <Card
      title={
        <>
          <Globe2 class="blue" />
          <Link class="section-link" page="proxy">{t.pages.proxy}</Link>
        </>
      }
      side={
        <div class="dns-card-side">
          <State on={proxyOn && status.core.running} yes={t.running} no={!proxyOn ? t.off : t.stopped} />
          <ProxyMasterToggle status={status} compact action={toggleAction} />
        </div>
      }
      class="quick proxy-quick"
    >
      {proxyOn ? (
        <>
          <div class="row between">
            <span class="control-label">{t.mode}</span>
            <ModeButton />
          </div>
          <NodesCard compact />
        </>
      ) : (
        <div class="proxy-off-summary stack tight">
          <small>原厂硬件直连 · 零流量劫持（不影响去广告、DNS 优选与内网域名）</small>
          <div class="row between wrap">
            <Badge tone="muted">下次开启：{t.modeShort[preferred]}</Badge>
            <Button
              class="compact-btn"
              kind="primary"
              busy={toggleAction.busy}
              disabled={safe || !!status.update_pending || toggleAction.busy}
              onClick={enableProxy}
            >
              开启代理
            </Button>
          </div>
        </div>
      )}
      <Failure error={toggleAction.error} />
    </Card>
  )
}

function ConfigEditor({ close, changed }: Close & { changed?: () => void }) {
  const { status, reload } = useConsole()
  const source = useRemote<{ yaml: string }>('/proxy/core/config')
  const action = useAction()
  const readOnly = status.mode === 'bypass' || status.mode === 'explicit'
  return (
    <Modal title={t.coreConfig} close={close} busy={action.busy} wide>
      <Read source={source}>
        {(config) => {
          const editor = coreEditor(config.yaml)
          return (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                if (readOnly) return
                const yaml = editor.restore(String(new FormData(e.currentTarget).get('yaml')))
                void action.run(
                  async () => {
                    await api('/proxy/core/config', 'PUT', { yaml })
                    changed?.()
                    await reload()
                  },
                  t.submitted,
                  close,
                )
              }}
            >
              <p>{readOnly ? t.readonly : t.configHint}</p>
              {!readOnly && (
                <div class="hint amber">
                  注意：保存自定义核心配置后，将停用可视化分流策略、自动选点、双跳代理链与设备独立出口；后续可在「分流方案」卡片一键恢复内置托管配置。
                </div>
              )}
              {editor.hidden && <small>{t.coreSecret}</small>}
              <textarea
                class="code"
                aria-label="YAML"
                name="yaml"
                readOnly={readOnly}
                required
                autoComplete="off"
                spellcheck={false}
                defaultValue={editor.text}
              />
              {!readOnly && <Save action={action} label={t.applyConfig} />}
            </form>
          )
        }}
      </Read>
    </Modal>
  )
}

function Maintenance({close, show}: Close & {show: (next: 'config' | 'restart') => void}) {
  const {status, panel} = useConsole()
  const core = status.core
  return (
    <Modal title="维护工具" close={close}>
      <Facts rows={[
        [t.version, `${core.driver} ${core.version || ''}`],
        [t.process, core.running && core.pid ? `PID ${core.pid} · ${bytes(core.rss_bytes)}` : core.state],
        [t.lkg, core.lkg_available ? time(core.lkg_updated_at) : '—'],
        ['SHA-256', <code>{core.config_sha256 || '—'}</code>],
      ]} />
      <div class="actions">
        <Button icon={<FileCode2 />} onClick={() => show('config')}>{t.coreConfig}</Button>
        <Button icon={<RefreshCw />} disabled={status.mode === 'bypass'} onClick={() => show('restart')}>{t.restart}</Button>
      </div>
      {panel && core.running && <a class="settings-link" href={panelURL()} target="_blank" rel="noopener">
        查看实时连接与日志（zashboard）<ArrowUpRight />
      </a>}
    </Modal>
  )
}

export function Proxy() {
  const [revision, refresh] = useState(0)
  const { status } = useConsole()
  const [modal, show] = useState<'tools' | 'config' | 'restart'>()
  const close = () => show(undefined)
  const core = status.core
  const coreCard = (
    <Card
      class="span"
      title={<><Radio class={core.running ? 'green' : 'amber'} />{t.core}<State on={core.running} /></>}
      side={<Button onClick={() => show('tools')}>维护工具<ChevronRight /></Button>}
    >
      <small>
        {[
          `${core.driver}${core.version ? ` ${core.version}` : ''}`,
          core.running && core.pid
            ? `PID ${core.pid} · 内存 ${bytes(core.rss_bytes)}`
            : t.recoveryStates[core.state] || core.state,
          core.lkg_available ? `${t.lkg} ${time(core.lkg_updated_at)}` : '',
        ]
          .filter(Boolean)
          .join(' · ')}
      </small>
      <Failure error={core.last_error} />
    </Card>
  )
  return (
    <div class="columns">
      <NodesCard
        key={revision}
        compact={false}
        feed={<FeedCard kind="proxy" changed={() => refresh((n) => n + 1)} />}
        core={coreCard}
      />
      {modal === 'tools' && <Maintenance close={close} show={show} />}
      {modal === 'config' && <ConfigEditor close={close} changed={() => refresh((n) => n + 1)} />}
      {modal === 'restart' && (
        <Confirm close={close} title={t.restart} task={() => api('/proxy/core/restart', 'POST')} success={t.submitted}>
          {t.restartText}
        </Confirm>
      )}
    </div>
  )
}
