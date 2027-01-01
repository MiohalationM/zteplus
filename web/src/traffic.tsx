import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks'
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Box,
  Cable,
  ChevronRight,
  Clock3,
  Cpu,
  Download,
  HardDrive,
  MemoryStick,
  Network,
  Router,
  Trash2,
  TrendingUp,
} from 'lucide-preact'
import { api, exportFile, useRemote } from './api'
import { chartScale } from './chart'
import { chartAxisMeta, SPEED_UNITS, type SpeedUnit } from './speed-unit'
import { DeviceList } from './devices'
import {
  deviceTrafficBytes,
  formatScopeUploadRatio,
  sortDeviceTrafficItems,
  trafficSourceLabel,
  type DeviceTrafficSort,
} from './device-traffic'
import { ExtensionStrip } from './ext-strip'
import { GuardQuick } from './adblock'
import { t } from './i18n'
import {
  dualWanModeLabel,
  projectLiveWanPoints,
  wanRoleLabel,
  wanSharePercent,
  wanTrafficBytes,
  wanTrafficShares,
  wanUploadRatio,
  type WANStatsScope,
} from './dualwan'
import { computeMiniDeviceLimit, formatMeshBackhaul, formatMeshSummary } from './mesh'
import { MeshNodeModal } from './mesh-modal'
import type { DeviceTrafficItem, DeviceTrafficReport, Rate, WANInterface } from './model'
import {
  formatCoverageNote,
  formatHistoryTick,
  summarizeHistoryWindow,
  type HistoryPoint,
  type TrafficDirection as Direction,
  type TrafficRange as Range,
} from './traffic-stats'
import {
  Badge,
  Button,
  bytes,
  Card,
  Confirm,
  count,
  Failure,
  Link,
  Meter,
  Metric,
  names,
  percent,
  Read,
  Select,
  Selection,
  speed,
  State,
  time,
  Toggle,
  uptime,
  useAction,
  useConsole,
  useMinimalView,
  useSpeedUnit,
} from './ui'

type History = { bucket_seconds: number; points: HistoryPoint[] | null }
const directions: Direction[] = ['rx_bps', 'tx_bps']
export const ifaceLabel = (iface: string) =>
  iface === 'br0' || iface === 'br-lan' || iface.startsWith('br-')
    ? `${t.bridgeIface} · ${iface}`
    : `WAN · ${iface || '—'}`

type Sample = { x: number; rx_bps: number; tx_bps: number }
type View = { samples: Sample[]; span: number; scale: number; end: number }

function chartView(points: Rate[], unit: SpeedUnit): View {
  const end = Date.parse(points[points.length - 1].time)
  const samples = points.map(p => ({ ...p, x: (Date.parse(p.time) - end) / 1000 }))
  const peak = points.reduce((max, p) => Math.max(max, p.rx_bps, p.tx_bps), 0)
  return { samples, span: Math.max(1, -samples[0].x), scale: chartScale(peak, unit), end }
}

function interpolate(a: Sample, b: Sample, t: number): Sample {
  return {
    x: a.x + (b.x - a.x) * t,
    rx_bps: a.rx_bps + (b.rx_bps - a.rx_bps) * t,
    tx_bps: a.tx_bps + (b.tx_bps - a.tx_bps) * t,
  }
}

// The minute buckets usually match exactly. Only live samples and revised buckets
// need interpolation, and only at the same distance from the newest reading.
function zoomSeries(from: View, to: View) {
  const wider = from.span > to.span ? from : to
  const start = -Math.min(from.span, to.span)
  const older = wider.samples.filter(p => p.x < start)
  const recent = [...from.samples, ...to.samples].filter(p => p.x >= start)
  const times = [...new Set(recent.map(p => p.x))].sort((a, b) => a - b)
  function align(samples: Sample[]) {
    let i = 0
    return times.map(x => {
      while (i < samples.length - 1 && samples[i].x < x) i++
      const right = samples[i]
      if (!i || right.x === x) return right
      const left = samples[i - 1]
      return interpolate(left, right, (x - left.x) / (right.x - left.x))
    })
  }
  const a = align(from.samples)
  const b = align(to.samples)
  if (a.every((p, i) => p.rx_bps === b[i].rx_bps && p.tx_bps === b[i].tx_bps)) {
    return () => wider.samples
  }
  return (t: number) => older.concat(a.map((p, i) => interpolate(p, b[i], t)))
}

// Keep previous readings at their actual timestamps. Only the new segment grows in.
function liveSeries(from: View, to: View, step: number) {
  const latest = to.samples[to.samples.length - 1]
  const previous = to.samples[to.samples.length - 2]
  return (t: number) => {
    const samples = from.samples.map(p => ({ ...p, x: p.x - step * t }))
    samples.push({ ...interpolate(previous, latest, t), x: 0 })
    return samples
  }
}

function useChartView(target: View, range: Range, inspecting: boolean) {
  const previous = useRef(range)
  const visible = useRef(target)
  const frame = useRef(0)
  const zooming = useRef(false)
  const [animation, setAnimation] = useState<View | null>(null)
  const view = animation ?? target
  useLayoutEffect(() => () => cancelAnimationFrame(frame.current), [])
  useLayoutEffect(() => {
    const changed = previous.current !== range
    previous.current = range
    // A live sample can arrive mid-zoom. Finish the gesture, then show the latest view.
    if (!changed && zooming.current && !inspecting) return
    cancelAnimationFrame(frame.current)
    zooming.current = false
    const motion = matchMedia('(prefers-reduced-motion: reduce)')
    const from = visible.current
    const step = (target.end - from.end) / 1000
    // Skip gaps on reconnect, background tabs, and the initial history load.
    const consecutive = range === 'live' && step > 0 && step <= from.span * 0.05 &&
      target.samples.at(-2)?.x === -step
    if (inspecting || document.hidden || motion.matches || (!changed && !consecutive)) {
      setAnimation(null)
      return
    }
    const start = performance.now()
    const series = changed ? zoomSeries(from, target) : liveSeries(from, target, step)
    const ratio = target.span / from.span
    const duration = changed ? Math.min(385, 260 + 16 * Math.abs(Math.log2(ratio))) : 160
    zooming.current = changed
    setAnimation(from)
    function draw(now: number) {
      const progress = Math.max(0, (now - start) / duration)
      if (progress >= 1 || motion.matches || document.hidden) {
        zooming.current = false
        setAnimation(null)
        return
      }
      const t = 1 - (1 - progress) ** 2.35
      // A logarithmic zoom keeps the right edge fixed and the apparent speed even.
      setAnimation({
        samples: series(t),
        span: from.span * ratio ** t,
        scale: from.scale + (target.scale - from.scale) * t,
        end: target.end,
      })
      frame.current = requestAnimationFrame(draw)
    }
    frame.current = requestAnimationFrame(draw)
  }, [range, inspecting, target])
  useLayoutEffect(() => {
    visible.current = view
  }, [view])
  return view
}

// A monotone Hermite segment keeps each control point within the two readings.
// At a local extremum the tangent is horizontal, so even isolated peaks stay round.
function curve(data: Sample[], key: Direction, gap: number) {
  const slope = (a: Sample, b: Sample) => b.x > a.x ? (b[key] - a[key]) / (b.x - a.x) : 0
  const tangent = (i: number) => {
    if (!i || i === data.length - 1) return 0
    const left = slope(data[i - 1], data[i])
    const right = slope(data[i], data[i + 1])
    return left * right > 0 ? 2 * left * right / (left + right) : 0
  }
  let path = '', area = '', start = data[0].x
  for (let i = 0; i < data.length; i++) {
    const p = data[i], a = data[i - 1]
    if (!a || p.x - a.x > gap) {
      if (a) area += `L${a.x} 0 L${start} 0 Z`
      start = p.x
      const move = `M${p.x} ${-p[key]}`
      path += move
      area += move
    } else {
      const h = (p.x - a.x) / 3
      const segment = `C${a.x + h} ${-a[key] - h * tangent(i - 1)} ${p.x - h} ${-p[key] + h * tangent(i)} ${p.x} ${-p[key]}`
      path += segment
      area += segment
    }
  }
  return { path, area: `${area}L0 0 L${start} 0 Z` }
}

function RateChart({
  points,
  range,
  unit,
  spansCalendarDay = false,
  seriesClasses = ['blue', 'upload'],
  seriesLabels,
}: {
  points: Rate[]
  range: Range
  unit: SpeedUnit
  spansCalendarDay?: boolean
  seriesClasses?: [string, string]
  seriesLabels?: [string, string]
}) {
  const [cursor, highlight] = useState<string | null>(null)
  const index = cursor === null ? -1 : points.findIndex(p => p.time === cursor)
  const target = useMemo(() => chartView(points, unit), [points, unit])
  const { samples, span, scale } = useChartView(target, range, index >= 0)
  useLayoutEffect(() => highlight(null), [range])
  const paths = useMemo(() => directions.map(key => curve(samples, key, range === 'live' ? 8 : 90)), [samples, range])
  const position = index < 0 ? points.length - 1 : index
  const focus = points[position]
  const marker = index < 0 ? samples[samples.length - 1] : target.samples[position]
  const left = (1 + marker.x / span) * 100
  // Tick labels change once per reading, independently of the animated viewport.
  const { unitLabel, levels, ticks } = useMemo(() => {
    const { scale, end, span } = target
    const { divisor, unitLabel } = chartAxisMeta(scale, unit)
    const stops = [0, 1, 2, 3, 4]
    const levels = stops.map(n => Number(((n * scale) / divisor / 4).toFixed(2)))
    const ticks = stops.map(n => {
      const tick = new Date(end - span * 1000 * (1 - n / 4))
      return formatHistoryTick(tick, range, spansCalendarDay)
    })
    return { unitLabel, levels, ticks }
  }, [target, range, spansCalendarDay, unit])
  function inspect(clientX: number, chart: HTMLElement) {
    const rect = chart.getBoundingClientRect()
    const x = ((clientX - rect.right) / rect.width) * target.span
    const nearest = target.samples.reduce((best, p, i, data) =>
      Math.abs(p.x - x) < Math.abs(data[best].x - x) ? i : best, 0)
    if (nearest !== index) highlight(points[nearest].time)
  }
  const gradPrefix = seriesLabels ? 'compare-grad' : 'gradient'
  return (
    <div
      class="chart"
      tabIndex={0}
      aria-label={`${t.speed} (${unitLabel}) · ${t.chartHelp}`}
      onPointerDown={(e) => inspect(e.clientX, e.currentTarget)}
      onPointerMove={(e) => inspect(e.clientX, e.currentTarget)}
      onPointerCancel={() => highlight(null)}
      onPointerLeave={(e) => {
        if (e.pointerType !== 'touch') highlight(null)
      }}
      onBlur={() => highlight(null)}
      onKeyDown={(e) => {
        if (e.key === 'Escape') highlight(null)
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault()
          const next = position + (e.key === 'ArrowRight' ? 1 : -1)
          highlight(points[Math.max(0, Math.min(points.length - 1, next))].time)
        }
      }}
    >
      {levels.map((level, n) => (
        <div key={n} class="grid-line" style={{ bottom: `${25 * n}%` }}>
          <small>
            {level}
            {n === 4 && <span>{unitLabel}</span>}
          </small>
        </div>
      ))}
      <svg viewBox={`${-span} ${-scale} ${span} ${scale}`} preserveAspectRatio="none" aria-hidden="true">
        {paths.map(({ path, area }, i) => (
          <g key={i} class={seriesClasses[i]}>
            <linearGradient id={`${gradPrefix}-${i}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stop-color="currentColor" stop-opacity=".29" />
              <stop offset="1" stop-color="currentColor" stop-opacity=".015" />
            </linearGradient>
            <path d={area} fill={`url(#${gradPrefix}-${i})`} />
            <path d={path} fill="none" stroke="currentColor" stroke-linejoin="round"
              vector-effect="non-scaling-stroke" stroke-width={points.length > 240 ? 1.4 : 2.6} />
          </g>
        ))}
      </svg>
      {directions.map((key, i) => (
        <i key={key} class={`dot ${seriesClasses[i]}`}
          style={{ left: `${left}%`, bottom: `${(marker[key] / scale) * 100}%` }} />
      ))}
      {index >= 0 && (
        <div class="cursor" style={{ left: `${left}%` }}>
          <div role="status" class={`tooltip ${left > 50 ? 'flip' : ''}`}>
            {range === '24h' || range === 'all' || spansCalendarDay ? formatHistoryTick(new Date(focus.time), range, spansCalendarDay) : time(focus.time, false)}
            <span class={seriesClasses[0]}>
              {seriesLabels ? <b>{seriesLabels[0]}</b> : <ArrowDown />}
              {speed(focus.rx_bps, unit)}
            </span>
            <span class={seriesClasses[1]}>
              {seriesLabels ? <b>{seriesLabels[1]}</b> : <ArrowUp />}
              {speed(focus.tx_bps, unit)}
            </span>
          </div>
        </div>
      )}
      <div class="axis">
        {ticks.map((tick, i) => <small key={i}>{tick}</small>)}
      </div>
    </div>
  )
}

function Plot({ compact = false }: { compact?: boolean }) {
  const { status, history, sample, live, connecting } = useConsole()
  const [speedUnit, setSpeedUnit] = useSpeedUnit()
  const [range, setRange] = useState<Range>(compact ? 'live' : '24h')
  const [wanView, setWanView] = useState<string>('all')
  const [compareDir, setCompareDir] = useState<Direction>('rx_bps')
  const wanList = status.wan.interfaces ?? []
  const multiWAN = wanList.length > 1
  const activeWanView =
    !multiWAN
      ? 'all'
      : wanView === 'all' || wanView === 'compare' || wanList.some((w) => w.id === wanView)
        ? wanView
        : 'all'
  const isCompare = multiWAN && activeWanView === 'compare'
  const selectedWan: WANInterface | undefined =
    multiWAN && activeWanView !== 'all' && activeWanView !== 'compare'
      ? wanList.find((w) => w.id === activeWanView)
      : undefined

  // Merge live 2 s SSE per-WAN rates over polled status.wan.interfaces so the
  // dual-WAN strip updates seamlessly on every sample.
  const liveWans = useMemo(() => {
    const liveMap = new Map(((live || connecting) && sample?.wans ? sample.wans : []).map((w) => [w.id, w]))
    return wanList.map((w) => {
      const lw = liveMap.get(w.id)
      return lw ? { ...w, up: lw.up, rx_bps: lw.rx_bps, tx_bps: lw.tx_bps } : w
    })
  }, [wanList, live, connecting, sample])

  const path = range === 'live' ? null : `/telemetry/history?range=${range}`
  const source = useRemote<History>(path, 60000, { reuseWithinPoll: true })

  const wanIDs = useMemo(() => wanList.map((w) => w.id), [wanList])

  const livePoints = useMemo<Rate[]>(
    () => projectLiveWanPoints(history, activeWanView, wanIDs, compareDir),
    [history, activeWanView, wanIDs, compareDir],
  )

  const historySummary = useMemo(
    () => summarizeHistoryWindow(source.data?.points, source.data?.bucket_seconds, activeWanView, wanIDs, compareDir),
    [source.data, activeWanView, wanIDs, compareDir],
  )

  const liveRates = useMemo(() => {
    const base = ((live || connecting) && sample) || status.wan
    if (!multiWAN || activeWanView === 'all') return base
    if (isCompare) {
      const w0 = liveWans[0]
      const w1 = liveWans[1]
      return { rx_bps: w0 ? w0[compareDir] : 0, tx_bps: w1 ? w1[compareDir] : 0 }
    }
    const w = liveWans.find((x) => x.id === activeWanView)
    return w ? { rx_bps: w.rx_bps, tx_bps: w.tx_bps } : { rx_bps: 0, tx_bps: 0 }
  }, [live, connecting, sample, status.wan, multiWAN, activeWanView, isCompare, liveWans, compareDir])

  // Keep the title, rates and graph on the same time range until its replacement arrives.
  const pending = range !== 'live' && !source.data && !source.error
  const current = range === 'live'
    ? { range, points: livePoints, rates: liveRates, summary: undefined }
    : { range, points: historySummary.points, rates: historySummary.avg, summary: historySummary }
  const last = useRef(current)
  useLayoutEffect(() => {
    if (!pending) last.current = current
  })
  const { range: displayed, points, rates, summary } = pending ? last.current : current
  const coverageNote = summary && formatCoverageNote(displayed, summary.sampledSeconds)
  const title = displayed === 'live' ? t.burst : `${t.ranges[displayed]}均速`
  const ranges: Range[] = compact ? ['live', '1h', '24h'] : names(t.ranges)
  const modeTag = dualWanModeLabel(status.wan.dual_wan)
  const totalLiveBps = liveWans.reduce((sum, w) => sum + w.rx_bps + w.tx_bps, 0)
  const dailyDown = selectedWan ? selectedWan.daily_rx_bytes : status.wan.daily_rx_bytes
  const dailyUp = selectedWan ? selectedWan.daily_tx_bytes : status.wan.daily_tx_bytes
  const footerIface = selectedWan
    ? `${selectedWan.label} · ${selectedWan.iface}`
    : multiWAN
      ? liveWans.map((w) => w.iface).join(' + ')
      : status.wan.iface
  const compareLabels: [string, string] | undefined = isCompare
    ? [liveWans[0]?.label || 'WAN1', liveWans[1]?.label || 'WAN2']
    : undefined
  const chartClasses: [string, string] = isCompare ? ['blue', 'wan2'] : ['blue', 'upload']
  return (
    <Card
      class="plot"
      title={
        <>
          <Activity class="blue" />
          {compact ? (
            <Link class="section-link" page="traffic">{title}</Link>
          ) : title}
        </>
      }
      side={
        <div class="plot-controls">
          <Select
            class="speed-unit-select"
            aria-label="网速单位"
            menuMinWidth={104}
            value={speedUnit}
            options={[...SPEED_UNITS]}
            onChange={(v) => setSpeedUnit(v as SpeedUnit)}
          />
          <div class="tabs">
            <Selection value={range} />
            {ranges.map((key) => (
              <button key={key} onClick={() => setRange(key)} aria-pressed={range === key}>
                {t.ranges[key]}
              </button>
            ))}
          </div>
        </div>
      }
    >
      {multiWAN && (
        <div class="wan-bar">
          <div class="wan-pills" role="group" aria-label="双 WAN 视图切换">
            <button type="button" class="wan-pill" aria-pressed={activeWanView === 'all'} onClick={() => setWanView('all')}>
              聚合总计
            </button>
            <button type="button" class="wan-pill" aria-pressed={isCompare} onClick={() => setWanView('compare')}>
              分线对比
            </button>
            {liveWans.map((w) => (
              <button
                key={w.id}
                type="button"
                class="wan-pill"
                aria-pressed={activeWanView === w.id}
                onClick={() => setWanView(w.id)}
              >
                <i class={`wan-dot ${w.up ? 'up' : 'down'}`} />
                {w.label}
              </button>
            ))}
          </div>
          <div class="wan-bar-right">
            {isCompare && (
              <div class="wan-pills" role="group" aria-label="对比方向">
                <button type="button" class="wan-pill" aria-pressed={compareDir === 'rx_bps'} onClick={() => setCompareDir('rx_bps')}>
                  下载
                </button>
                <button type="button" class="wan-pill" aria-pressed={compareDir === 'tx_bps'} onClick={() => setCompareDir('tx_bps')}>
                  上传
                </button>
              </div>
            )}
            {modeTag && <small class="wan-mode-tag">{modeTag}</small>}
          </div>
        </div>
      )}
      <div class="speeds">
        {directions.map((key, i) => {
          const [value, unit] = rates ? speed(rates[key], speedUnit).split(' ') : ['—', '']
          const cls = isCompare ? (i ? 'wan2' : 'blue') : i ? 'upload' : 'blue'
          const w = isCompare ? liveWans[i] : undefined
          const label = isCompare
            ? `${w?.label || (i ? 'WAN2' : 'WAN1')} ${compareDir === 'rx_bps' ? '下载' : '上传'}${displayed === 'live' ? '' : '均速'}`
            : selectedWan
              ? `${selectedWan.label} ${displayed === 'live' ? (i ? t.upload : t.download) : i ? '上传均速' : '下载均速'}`
              : displayed === 'live'
                ? (i ? t.upload : t.download)
                : i ? '上传均速' : '下载均速'
          return (
            <div key={key} class={cls}>
              <span>
                {isCompare ? (compareDir === 'rx_bps' ? <ArrowDown /> : <ArrowUp />) : i ? <ArrowUp /> : <ArrowDown />}
                <span class="speed-label">{label}</span>
              </span>
              <strong>{value}</strong> <small>{unit}</small>
              {summary?.peak && <small class="speed-peak">峰值 {speed(summary.peak[key], speedUnit)}</small>}
            </div>
          )
        })}
      </div>
      <div class="chart-wrap" aria-busy={pending}>
        {points.length > 1 && (
          <RateChart
            points={points}
            range={displayed}
            unit={speedUnit}
            spansCalendarDay={summary?.spansCalendarDay}
            seriesClasses={chartClasses}
            seriesLabels={compareLabels}
          />
        )}
        {source.error ? (
          <Failure error={source.error} retry={source.reload} />
        ) : pending ? (
          <small class="chart-loading" role="status">{t.ranges[range]} · {t.loading}</small>
        ) : points.length < 2 && <small class="chart-empty">正在收集流量样本…</small>}
      </div>
      {multiWAN && (
        <div class="wan-strip" aria-label="多 WAN 分线实时状态">
          {liveWans.map((w, idx) => {
            const share = wanSharePercent(w, totalLiveBps)
            const active = activeWanView === w.id
            return (
              <button
                key={w.id}
                type="button"
                class={`wan-row ${active ? 'active' : ''} ${w.up ? '' : 'offline'}`}
                onClick={() => setWanView(active ? 'all' : w.id)}
                title={`点击查看 ${w.label}（${w.iface}）独立流量`}
              >
                <div class="wan-row-head">
                  <span class="wan-row-name">
                    <i class={`wan-dot ${w.up ? 'up' : 'down'}`} />
                    <b>{w.label}</b>
                    <small>{[w.proto, w.iface].filter(Boolean).join(' · ')}</small>
                    {!w.up && <span class="wan-off-tag">未连接</span>}
                  </span>
                  <span class="wan-row-rates">
                    <span class={idx === 1 ? 'wan2' : 'blue'}>↓ {speed(w.rx_bps, speedUnit)}</span>
                    <span class="upload">↑ {speed(w.tx_bps, speedUnit)}</span>
                    <small class="wan-row-daily">今日 {bytes(w.daily_rx_bytes + w.daily_tx_bytes)}</small>
                  </span>
                </div>
                <div class="wan-share-track" aria-hidden="true">
                  <span class={`wan-share-fill ${idx === 1 ? 'wan2' : 'blue'}`} style={{ width: `${share}%` }} />
                </div>
              </button>
            )
          })}
        </div>
      )}
      <div class="summary">
        {directions.map((key, i) => {
          const wan = summary && isCompare ? compareLabels?.[i] : selectedWan?.label
          const direction = (isCompare ? compareDir : key) === 'rx_bps' ? t.download : t.upload
          const label = summary ? t.ranges[displayed] + direction : i ? t.dailyUp : t.dailyDown
          const total = summary ? (i ? summary.totalBytes.tx_bytes : summary.totalBytes.rx_bytes) : i ? dailyUp : dailyDown
          return (
            <span key={key}>
              {wan && `${wan} `}{label} <b>{summary && !points.length ? '—' : bytes(total)}</b>
            </span>
          )
        })}
        {coverageNote && <small class="muted">{coverageNote}</small>}
        {compact ? (
          <Link page="traffic" class="subtle-link push">{t.transferDetails}</Link>
        ) : (
          <small class="push">{multiWAN ? `WAN · ${footerIface}` : ifaceLabel(footerIface)}</small>
        )}
      </div>
    </Card>
  )
}

function PluginsQuick() {
  const { status } = useConsole()
  const { plugins } = status
  const activeHooks = plugins.active_hooks ?? []
  const dnsHooks = activeHooks.filter((h) => h.dns).length
  const redirectHooks = activeHooks.filter((h) => h.redirect).length
  const hookSummary =
    status.update_pending && plugins.installed > 0 && plugins.running === 0
      ? '升级确认后自动启动'
      : dnsHooks || redirectHooks
        ? [dnsHooks ? `DNS ${dnsHooks}` : '', redirectHooks ? `转发 ${redirectHooks}` : ''].filter(Boolean).join(' · ')
        : '未改动网络'
  return (
    <Card
      class="quick plugins-quick"
      title={
        <>
          <Box class="violet" />
          <Link class="section-link" page="plugins">扩展插件</Link>
        </>
      }
      side={
        plugins.running > 0 ? (
          <State on yes="运行中" no="已停止" />
        ) : plugins.installed > 0 ? (
          status.update_pending ? (
            <Badge tone="amber">待确认</Badge>
          ) : (
            <State on={false} yes="运行中" no="已停止" />
          )
        ) : (
          <Badge tone="muted">未安装</Badge>
        )
      }
    >
      {plugins.installed > 0 ? (
        <>
          <div class="plugins-quick-stats">
            <Metric label="运行中 / 已安装" value={`${count(plugins.running)} / ${count(plugins.installed)}`} />
            <div class="plugins-quick-meta">
              <small class="muted">网络增强</small>
              <b class={dnsHooks || redirectHooks ? 'violet' : undefined}>{hookSummary}</b>
            </div>
          </div>
          <div class="plugins-quick-links">
            <a href="/plugins" class="subtle-link">管理插件<ChevronRight /></a>
            <a href="/ai" class="subtle-link">AI 与 MCP<ChevronRight /></a>
          </div>
        </>
      ) : (
        <>
          <small class="plugins-quick-desc">按需安装扩展插件，支持在线更新与免重启启用</small>
          <div class="plugins-quick-links">
            <a href="/plugins" class="subtle-link">进入插件中心<ChevronRight /></a>
            <a href="/ai" class="subtle-link">AI 与 MCP<ChevronRight /></a>
          </div>
        </>
      )}
    </Card>
  )
}

function RouterCard() {
  const { status, sample, live } = useConsole()
  const { storage, mesh } = status
  const [activeNodeId, setActiveNodeId] = useState('')
  const meshNodes = mesh?.nodes ?? []
  const activeNode = activeNodeId ? meshNodes.find((n) => n.id === activeNodeId) : undefined
  useEffect(() => {
    if (activeNodeId && !activeNode) setActiveNodeId('')
  }, [activeNodeId, activeNode])
  const meshSummary = formatMeshSummary(mesh)
  const cpu = sample?.cpu_percent
  const totalMemory = sample?.mem_total_bytes || 0
  const usedMemory = sample && totalMemory ? Math.max(0, totalMemory - sample.mem_available_bytes) : undefined
  const memoryRatio = usedMemory != null && totalMemory ? usedMemory / totalMemory : undefined
  const flashTotal = storage.plugin_total_bytes
  const flashFree = storage.plugin_free_bytes
  const flashUsed = flashTotal ? Math.max(0, flashTotal - flashFree) : 0
  const flashTone = !flashTotal
    ? 'muted'
    : flashFree <= storage.plugin_floor_bytes
      ? 'red'
      : flashFree <= storage.plugin_floor_bytes * 2
        ? 'amber'
        : 'green'
  const cpuTone = cpu == null ? 'muted' : cpu >= 85 ? 'red' : cpu >= 60 ? 'amber' : 'green'
  const memoryTone =
    memoryRatio == null ? 'muted' : memoryRatio >= 0.9 ? 'red' : memoryRatio >= 0.72 ? 'amber' : 'violet'
  const connections = (live && sample ? sample.conntrack_entries : status.wan.conntrack_entries) || 0
  const model = status.model.replace(' (dev-mock)', '')
  return (
    <Card
      class="router"
      title={
        <>
          <Router class="teal" />
          <Link class="section-link" page="system">{t.router}</Link>
        </>
      }
    >
      <div class="gateway-id">
        <div class="gateway-meta">
          <b>{model}</b>
          <small>
            <Clock3 />
            {t.uptime} {uptime(status.uptime_seconds)}
          </small>
        </div>
      </div>
      <div class="gauges">
        <div class="gauge">
          <div class="gauge-head">
            <span>
              <Cpu />
              {t.cpuLoad}
            </span>
            <b class={cpuTone}>{cpu == null ? '—' : percent(cpu / 100)}</b>
          </div>
          <Meter value={cpu || 0} max={100} label={t.cpuLoad} tone={cpuTone} />
        </div>
        <div class="gauge">
          <div class="gauge-head">
            <span>
              <MemoryStick />
              {t.memoryUse}
            </span>
            <b class={memoryTone}>{memoryRatio == null ? '—' : percent(memoryRatio)}</b>
          </div>
          <Meter value={memoryRatio || 0} max={1} label={t.memoryUse} tone={memoryTone} />
          <small class="gauge-note">
            {t.used} {bytes(usedMemory)} / {bytes(totalMemory || undefined)}
          </small>
        </div>
        <div class="gauge">
          <div class="gauge-head">
            <span>
              <HardDrive />
              {t.pluginFlash}
            </span>
            <b class={flashTone}>
              {t.available} {bytes(flashFree)}
            </b>
          </div>
          <Meter value={flashUsed} max={flashTotal || 1} label={t.pluginFlash} tone={flashTone} />
          <small class="gauge-note">
            {t.used} {bytes(flashTotal ? flashUsed : undefined)} / {bytes(flashTotal || undefined)} · {t.pluginUsage}{' '}
            {bytes(storage.plugin_installed_bytes ?? 0)}
          </small>
        </div>
      </div>
      {meshNodes.length > 0 && (
        <div class="mesh-section" aria-label="Mesh 子路由状态">
          <div class="mesh-head">
            <span>
              <Network />
              Mesh 子路由
            </span>
            <b class={meshSummary.tone === 'warn' ? 'amber' : 'muted'}>{meshSummary.text}</b>
          </div>
          <div class="mesh-nodes">
            {meshNodes.map((node) => (
              <div key={node.id} class={`mesh-node ${node.online ? '' : 'offline'}`}>
                <button
                  type="button"
                  class="mesh-node-btn"
                  onClick={() => setActiveNodeId(node.id)}
                >
                  <i class={`mesh-dot ${node.online ? (node.stock_offline ? 'warn' : 'on') : 'off'}`} />
                  <span class="mesh-node-main">
                    <b class="truncate">{node.name}</b>
                    <small class="truncate">{formatMeshBackhaul(node)}</small>
                  </span>
                  <span class="mesh-node-right">
                    {node.online ? (
                      node.stock_offline ? (
                        <span class="mesh-off-pill">原厂离线</span>
                      ) : (
                        <span class="mesh-clients">{count(node.client_count)} 台</span>
                      )
                    ) : (
                      <span class="mesh-off-pill">离线</span>
                    )}
                    <ChevronRight class="mesh-chevron" />
                  </span>
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
      {activeNode && <MeshNodeModal node={activeNode} close={() => setActiveNodeId('')} />}
      <div class="router-links">
        <div class="router-stat">
          <Cable />
          <span>当前连接数</span>
          <b>{count(connections)}</b>
        </div>
        <a href="/system#health-center" class="settings-link">
          <Activity /> 系统健康与体检
          <b>查看状态</b>
          <ChevronRight />
        </a>
      </div>
    </Card>
  )
}

function formatUploadRatio(rxBytes: number, txBytes: number): { text: string; high: boolean } {
  const r = wanUploadRatio(rxBytes, txBytes)
  if (r === null) return { text: '—', high: false }
  if (!Number.isFinite(r)) return { text: '∞', high: true }
  return { text: percent(r), high: false }
}

function WANStats() {
  const { status, live, sample } = useConsole()
  const wan = status.wan
  const ifaces = wan.interfaces ?? []
  const multiWAN = ifaces.length >= 2
  const [scope, setScope] = useState<WANStatsScope>('total')
  const ratio = formatUploadRatio(wan.daily_rx_bytes, wan.daily_tx_bytes).text
  const connections = count(live && sample ? sample.conntrack_entries : wan.conntrack_entries)

  if (!multiWAN) {
    return (
      <Card
        title={
          <>
            <TrendingUp class="blue" />
            {ifaceLabel(wan.iface)}
          </>
        }
      >
        <div class="wan-grid">
          <Metric label={t.totalDown} value={bytes(wan.rx_bytes_total)} />
          <Metric label={t.totalUp} value={bytes(wan.tx_bytes_total)} />
          <Metric label={t.dailyRatio} value={ratio} />
          <Metric label={t.activeLinks} value={connections} />
        </div>
        <small class="muted wan-scope-note">{t.wanScopeNote}</small>
      </Card>
    )
  }

  const modeTag = dualWanModeLabel(wan.dual_wan)
  const shares = wanTrafficShares(ifaces, scope)
  const aggDown = scope === 'daily' ? wan.daily_rx_bytes : wan.rx_bytes_total
  const aggUp = scope === 'daily' ? wan.daily_tx_bytes : wan.tx_bytes_total
  const hasSplitTraffic = ifaces.some((w) => wanTrafficBytes(w, scope).total > 0)
  const ratioThreshold = wan.pcdn_ratio_threshold > 0 ? wan.pcdn_ratio_threshold : 1.5
  const wanColors = ['blue', 'wan2', 'teal']

  return (
    <Card
      title={
        <>
          <TrendingUp class="blue" />
          <span>{t.dualWanTraffic}</span>
          <small class="wan-stats-ifaces">{ifaces.map((w) => w.iface || w.label).join(' + ')}</small>
        </>
      }
      side={
        <div class="wan-stats-side">
          {modeTag && <span class="wan-mode-tag">{modeTag}</span>}
          <div class="wan-pills" role="group" aria-label="统计口径">
            <button type="button" class="wan-pill" aria-pressed={scope === 'total'} onClick={() => setScope('total')}>
              累计
            </button>
            <button type="button" class="wan-pill" aria-pressed={scope === 'daily'} onClick={() => setScope('daily')}>
              今日
            </button>
          </div>
        </div>
      }
    >
      <div class="wan-grid">
        <Metric label={scope === 'daily' ? t.wanDailyDown : t.wanTotalDown} value={bytes(aggDown)} />
        <Metric label={scope === 'daily' ? t.wanDailyUp : t.wanTotalUp} value={bytes(aggUp)} />
        <Metric label={t.dailyRatio} value={ratio} />
        <Metric label={t.activeLinks} value={connections} />
      </div>

      <div class="wan-split" aria-label="双 WAN 流量分担比例">
        <div class="wan-split-head">
          {ifaces.map((w, idx) => (
            <span key={w.id} class={`wan-split-legend ${wanColors[idx % wanColors.length]}`}>
              <i class="wan-split-swatch" />
              <b>{w.label}</b>
              <span>{hasSplitTraffic ? `${shares[w.id] ?? 0}%` : '0%'}</span>
            </span>
          ))}
          <small class="wan-split-note push">
            {scope === 'daily' ? '今日总流量分担' : '累计总流量分担'}
          </small>
        </div>
        <div class="wan-split-track">
          {hasSplitTraffic &&
            ifaces.map((w, idx) => {
              const pct = shares[w.id] ?? 0
              if (pct <= 0) return null
              return (
                <span
                  key={w.id}
                  class={`wan-split-seg ${wanColors[idx % wanColors.length]}`}
                  style={{ width: `${pct}%` }}
                />
              )
            })}
        </div>
      </div>

      <div class="wan-stats-cards">
        {ifaces.map((w, idx) => {
          const share = shares[w.id] ?? 0
          const roleText = wanRoleLabel(w.role, wan.dual_wan?.mode)
          const rInfo = formatUploadRatio(w.daily_rx_bytes, w.daily_tx_bytes)
          const numericRatio = wanUploadRatio(w.daily_rx_bytes, w.daily_tx_bytes)
          const ratioHigh = rInfo.high || (numericRatio !== null && numericRatio >= ratioThreshold)
          const colorCls = wanColors[idx % wanColors.length]
          return (
            <div key={w.id} class={`wan-stat-card ${w.up ? '' : 'offline'}`}>
              <div class="wan-stat-head">
                <span class="wan-stat-title">
                  <i class={`wan-dot ${w.up ? 'up' : 'down'}`} />
                  <b>{w.label}</b>
                  <small>{[w.iface, w.proto].filter(Boolean).join(' · ')}</small>
                  {roleText && <span class="wan-role-tag">{roleText}</span>}
                  {!w.up && <span class="wan-off-tag">未连接</span>}
                </span>
                <span class={`wan-stat-share ${colorCls}`}>{share}%</span>
              </div>
              <div class="wan-stat-grid">
                <div class={`wan-stat-cell ${scope === 'total' ? 'active' : ''}`}>
                  <small>{t.totalDown}</small>
                  <b>{bytes(w.rx_bytes_total)}</b>
                </div>
                <div class={`wan-stat-cell ${scope === 'total' ? 'active' : ''}`}>
                  <small>{t.totalUp}</small>
                  <b>{bytes(w.tx_bytes_total)}</b>
                </div>
                <div class={`wan-stat-cell ${scope === 'daily' ? 'active' : ''}`}>
                  <small>今日下载</small>
                  <b>{bytes(w.daily_rx_bytes)}</b>
                </div>
                <div class={`wan-stat-cell ${scope === 'daily' ? 'active' : ''}`}>
                  <small>今日上传</small>
                  <b>{bytes(w.daily_tx_bytes)}</b>
                </div>
              </div>
              <div class="wan-stat-foot">
                <small>{t.dailyRatio}</small>
                <b class={ratioHigh ? 'amber' : undefined}>{rInfo.text}</b>
              </div>
            </div>
          )
        })}
      </div>
      <small class="muted wan-scope-note">{t.wanScopeNote}</small>
    </Card>
  )
}

export function Overview() {
  const { status } = useConsole()
  const [minimalView] = useMinimalView()
  const overviewRef = useRef<HTMLDivElement>(null)
  const [miniLimit, setMiniLimit] = useState(5)
  const meshCount = status.mesh?.nodes?.length ?? 0

  useEffect(() => {
    const root = overviewRef.current
    if (!root) return
    const measure = () => {
      const router = root.querySelector<HTMLElement>('.router')
      const list = root.querySelector<HTMLElement>('.list-mini')
      if (!router || !list) return
      // Only adapt row count when side-by-side in 2-column desktop layout.
      if (router.getBoundingClientRect().left <= list.getBoundingClientRect().left + 20) {
        setMiniLimit(5)
        return
      }
      const rStyle = getComputedStyle(router)
      const rPad = (parseFloat(rStyle.paddingTop) || 0) + (parseFloat(rStyle.paddingBottom) || 0)
      const rGap = parseFloat(rStyle.rowGap) || 0
      const rChildren = Array.from(router.children) as HTMLElement[]
      const rNatural =
        rPad +
        rChildren.reduce((sum, el) => sum + el.getBoundingClientRect().height, 0) +
        rGap * Math.max(0, rChildren.length - 1)

      const lStyle = getComputedStyle(list)
      const lPad = (parseFloat(lStyle.paddingTop) || 0) + (parseFloat(lStyle.paddingBottom) || 0)
      const lGap = parseFloat(lStyle.rowGap) || 0
      const headH = list.querySelector<HTMLElement>('.card-head')?.getBoundingClientRect().height ?? 32
      const labelH = list.querySelector<HTMLElement>('.row-label')?.getBoundingClientRect().height ?? 26
      const footH = list.querySelector<HTMLElement>('.device-foot')?.getBoundingClientRect().height ?? 32
      const firstRow = list.querySelector<HTMLElement>('.device-row:not(.row-label)')
      const rowH = firstRow?.getBoundingClientRect().height || 65
      const fixedChrome = lPad + headH + lGap + labelH + footH
      setMiniLimit(computeMiniDeviceLimit(rNatural, fixedChrome, rowH))
    }
    const ro = new ResizeObserver(measure)
    ro.observe(root)
    const router = root.querySelector<HTMLElement>('.router')
    if (router) ro.observe(router)
    const list = root.querySelector<HTMLElement>('.list-mini')
    if (list) ro.observe(list)
    measure()
    return () => ro.disconnect()
  }, [meshCount, minimalView])

  return (
    <div class="stack">
      <div class={minimalView ? 'overview minimal-view' : 'overview'} ref={overviewRef}>
        <Plot compact />
        {!minimalView && <GuardQuick />}
        {!minimalView && <PluginsQuick />}
        <DeviceList view="mini" maxRows={miniLimit} />
        <RouterCard />
      </div>
    </div>
  )
}

const deviceTrafficWindows: readonly [1 | 7 | 30, string][] = [
  [1, '今日'],
  [7, '近 7 天'],
  [30, '近 30 天'],
]

const deviceTrafficSortLabels: Record<DeviceTrafficSort, string> = {
  total: '总流量',
  up: '上传',
  down: '下载',
  ratio: '上下行比',
}

function DeviceTrafficCard() {
  const [days, setDays] = useState<1 | 7 | 30>(7)
  const [sortBy, setSortBy] = useState<DeviceTrafficSort>('up')
  const [togglingMac, setTogglingMac] = useState('')
  const [togglingWAN, setTogglingWAN] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const [clearScope, setClearScope] = useState<'wan' | 'all'>('wan')
  const source = useRemote<DeviceTrafficReport>(`/traffic/devices?days=${days}`, 30000)
  const exportAction = useAction()
  const { notify } = useConsole()
  const report = source.data
  const wb = report?.wan_breakdown
  const wanMode = !!wb?.enabled
  const scope = wanMode ? 'wan' : 'total'
  const items = useMemo(
    () => sortDeviceTrafficItems(report?.devices ?? [], sortBy, scope),
    [report?.devices, sortBy, scope],
  )
  const wanTotals = useMemo(() => {
    let rx = 0
    let tx = 0
    for (const it of report?.devices ?? []) {
      rx += it.wan_rx_bytes ?? 0
      tx += it.wan_tx_bytes ?? 0
    }
    return { rx, tx }
  }, [report?.devices])
  const totalRx = wanMode ? wanTotals.rx : (report?.total_rx_bytes ?? 0)
  const totalTx = wanMode ? wanTotals.tx : (report?.total_tx_bytes ?? 0)
  const wanCoverage = useMemo(() => {
    if (!wanMode || !report?.wan_total_complete) return null
    const wanRx = report.wan_total_rx_bytes ?? 0
    const wanTx = report.wan_total_tx_bytes ?? 0
    if (wanRx + wanTx <= 0) return null
    const splitAll = wanTotals.rx + wanTotals.tx
    // The WAN total comes from the WAN port sampler while the per-device WAN
    // bytes come from conntrack accounting; on FFE platforms the two sources
    // can disagree (hardware counters are sampled with estimates). Hide the
    // coverage line when the split clearly exceeds the WAN total.
    if (splitAll > (wanRx + wanTx) * 1.05) return null
    const unattributed = Math.max(0, wanRx + wanTx - splitAll)
    const coverage = Math.min(1, splitAll / (wanRx + wanTx))
    return {
      low: coverage < 0.85,
      text: `外网拆分覆盖 ${percent(coverage)}，未归属 ${bytes(unattributed)}（硬件加速旁路与路由器本机流量，大流量长连接可能被少计）`,
      title: '覆盖率 = 各设备外网拆分合计 ÷ WAN 口实际字节；未归属包含 FFE/NPU 硬件加速旁路的大流量与路由器本机流量',
    }
  }, [report, wanMode, wanTotals])
  const wanToggleTitle = !wb?.supported
    ? '当前内核不支持 nf_conntrack_acct，无法开启外网流量拆分'
    : '开启后按连接逐条统计各设备外网流量（估算级，5 秒采样，大流量长连接可能被硬件加速少计）；关闭即停止统计并恢复，不影响路由器设置'
  const toggleWAN = async (next: boolean) => {
    if (togglingWAN) return
    setTogglingWAN(true)
    try {
      await api('/traffic/wan-breakdown', 'POST', { enabled: next })
      await source.reload()
      notify(next ? '已开启外网流量拆分，约 5 秒后开始累计外网流量' : '已关闭外网流量拆分')
    } catch (e) {
      notify(e instanceof Error ? e.message : '操作失败', 'warn')
    } finally {
      setTogglingWAN(false)
    }
  }
  const toggleIgnoreHighUpload = async (item: DeviceTrafficItem, ignore: boolean) => {
    if (togglingMac) return
    setTogglingMac(item.mac)
    try {
      await api(`/devices/${encodeURIComponent(item.mac)}`, 'PATCH', { ignore_high_upload: ignore })
      await source.reload()
      notify(ignore ? `已忽略 ${item.name} 的高上传提示` : `已恢复 ${item.name} 的高上传提示`)
    } catch (e) {
      notify(e instanceof Error ? e.message : '操作失败', 'warn')
    } finally {
      setTogglingMac('')
    }
  }
  const runExport = (format: 'csv' | 'json') => {
    void exportAction.run(async () => {
      const name = await exportFile(
        `/traffic/devices/export?days=${days}&format=${format}`,
        `zteplus-device-traffic-${days}d.${format}`,
        'POST',
      )
      await source.reload()
      notify(`已导出 ${name}`)
    })
  }
  return (
    <Card
      class="dev-traffic"
      title={
        <>
          <HardDrive class="blue" />
          按设备累计流量
          {report && <span class="device-count">{items.length}</span>}
          {wanMode && (
            <Badge tone="muted" title="当前按外网口径显示：仅统计经过 WAN 的流量（估算级）">
              外网口径
            </Badge>
          )}
        </>
      }
      side={
        <div class="row wrap dev-traffic-side">
          <span class="dev-traffic-toggle" title={wanToggleTitle}>
            <Toggle
              label="外网流量拆分"
              checked={wanMode}
              disabled={!wb?.supported || togglingWAN}
              onChange={(e) => void toggleWAN(e.currentTarget.checked)}
            />
          </span>
          <div class="tabs" role="group" aria-label="统计周期">
            <Selection value={String(days)} />
            {deviceTrafficWindows.map(([val, label]) => (
              <button key={val} type="button" aria-pressed={days === val} onClick={() => setDays(val)}>
                {label}
              </button>
            ))}
          </div>
          <Button
            kind="ghost"
            icon={<Download />}
            busy={exportAction.busy}
            disabled={exportAction.busy || !items.length}
            onClick={() => runExport('csv')}
          >
            导出 CSV
          </Button>
          <Button
            kind="ghost"
            busy={exportAction.busy}
            disabled={exportAction.busy || !items.length}
            onClick={() => runExport('json')}
          >
            JSON
          </Button>
          <Button
            kind="ghost"
            icon={<Trash2 />}
            disabled={!items.length}
            onClick={() => {
              setClearScope(wanMode || wanTotals.rx + wanTotals.tx > 0 ? 'wan' : 'all')
              setConfirmClear(true)
            }}
          >
            清空
          </Button>
        </div>
      }
    >
      {report?.export_overdue && (
        <div class="notice amber" role="status">
          <AlertTriangle />
          <span>
            距离上次导出已过 {report.days_since_export ?? 7} 天（本地滚动保留 {report.retention_days} 天），建议导出 CSV 留存备份。
          </span>
          <Button kind="ghost" busy={exportAction.busy} onClick={() => runExport('csv')}>
            立即导出 CSV
          </Button>
        </div>
      )}
      <Failure error={exportAction.error} />
      <div class="dev-traffic-bar">
        <div class="wan-pills" role="group" aria-label="排序方式">
          {names(deviceTrafficSortLabels).map((key) => (
            <button key={key} type="button" class="wan-pill" aria-pressed={sortBy === key} onClick={() => setSortBy(key)}>
              按{deviceTrafficSortLabels[key]}
            </button>
          ))}
        </div>
        {report && (
          <small class="muted">
            {report.since_date} ~ {report.until_date} · {wanMode ? '外网合计' : '合计'}下载 {bytes(totalRx)} · 上传 {bytes(totalTx)}
          </small>
        )}
        {wanCoverage && (
          <small class={wanCoverage.low ? 'muted amber' : 'muted'} title={wanCoverage.title}>
            {wanCoverage.text}
          </small>
        )}
      </div>
      <Read source={source}>
        {() =>
          !items.length ? (
            <div class="empty">
              暂无设备累计流量记录，设备产生流量后将按 MAC 跨 Wi-Fi 重连自动累计。
            </div>
          ) : (
            <div class="dev-traffic-list">
              <div class="dev-traffic-row row-label">
                <span>设备</span>
                <span>{wanMode ? '外网下载' : '下载'}</span>
                <span>{wanMode ? '外网上传' : '上传'}</span>
                <span>{wanMode ? '外网上行比' : '上下行比'}</span>
              </div>
              {items.map((item) => {
                const { rx, tx } = deviceTrafficBytes(item, scope)
                const ratioText = formatScopeUploadRatio(item, scope)
                const srcLabel = trafficSourceLabel(item.source)
                const minUploadMiB = report?.pcdn_min_upload_mib ?? 512
                const ratioThreshold = report?.pcdn_ratio_threshold ?? 0.8
                const minUploadBytes = minUploadMiB * 1024 * 1024
                const ratioInf = rx === 0 && tx > 0
                const highUpload =
                  !item.ignore_high_upload &&
                  (wanMode ? tx >= minUploadBytes && (rx === 0 || tx / rx >= ratioThreshold) : !!item.pcdn_suspect)
                const lanBytes = Math.max(0, item.total_bytes - (item.wan_rx_bytes ?? 0) - (item.wan_tx_bytes ?? 0))
                const pcdnTitle = wanMode
                  ? `外网上传 ≥ ${minUploadMiB} MiB 且外网上行比 ≥ ${Math.round(ratioThreshold * 100)}%，常见于 NAS 同步、网盘备份、BT/PT 或后台共享`
                  : `上传 ≥ ${minUploadMiB} MiB 且上下行比 ≥ ${Math.round(ratioThreshold * 100)}%，常见于 NAS 同步、网盘备份、BT/PT 或后台共享`
                return (
                  <div key={item.mac} class="dev-traffic-row">
                    <div class="shrink">
                      <div class="row tight">
                        <i class={`dot ${item.online ? 'green' : 'muted'}`} />
                        <b class="truncate">{item.name}</b>
                        {highUpload ? (
                          <>
                            <Badge tone="amber" title={pcdnTitle}>
                              高上传
                            </Badge>
                            <button
                              type="button"
                              class="inline-btn"
                              disabled={togglingMac === item.mac}
                              title="忽略此设备的高上传提示（可在设备详情恢复）"
                              onClick={() => void toggleIgnoreHighUpload(item, true)}
                            >
                              忽略
                            </button>
                          </>
                        ) : item.ignore_high_upload ? (
                          <button
                            type="button"
                            class="inline-btn"
                            disabled={togglingMac === item.mac}
                            title="已忽略此设备的高上传提示，点击恢复"
                            onClick={() => void toggleIgnoreHighUpload(item, false)}
                          >
                            已忽略高上传
                          </button>
                        ) : !wanMode && item.possible_local_transfer ? (
                          <Badge tone="muted" title="单设备流量明显高于整机 WAN 上传，多为局域网内传输（如 NAS 拷贝）">
                            含内网互传
                          </Badge>
                        ) : null}
                      </div>
                      <small class="truncate">
                        {[
                          item.mac,
                          item.ip,
                          srcLabel,
                          item.days_active > 1 ? `活跃 ${item.days_active} 天` : '',
                          wanMode ? `内网约 ${bytes(lanBytes)}` : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </small>
                    </div>
                    <span class="blue"><ArrowDown />{bytes(rx)}</span>
                    <span class="upload"><ArrowUp />{bytes(tx)}</span>
                    <b class={highUpload || ratioInf ? 'amber' : undefined}>{ratioText}</b>
                  </div>
                )
              })}
            </div>
          )
        }
      </Read>
      <small class="muted">
        {wanMode ? (
          <>
            外网下载/上传来自系统逐连接字节统计（nf_conntrack，5 秒采样，估算级，与上方 WAN 总量可能存在少量偏差）；内网流量 ≈ 设备总量 − 外网；本地滚动保留 {report?.retention_days ?? 30} 天，按天自动保存。
          </>
        ) : (
          <>
            按 MAC 跨 Wi-Fi 重连持续累计，数据基于无线驱动与单设备有线口计数（含局域网互传；需要区分外网与内网时，可打开右上角「外网流量拆分」；NAS 等常驻上传设备可点「忽略」或在设备详情中关闭提示）；本地滚动保留 {report?.retention_days ?? 30} 天，按天自动保存。
          </>
        )}
      </small>
      {confirmClear && (
        <Confirm
          title="清空按设备累计流量"
          danger
          close={() => setConfirmClear(false)}
          task={async () => {
            await api('/traffic/devices/clear', 'POST', { scope: clearScope, days: 0 })
            await source.reload()
          }}
          success={clearScope === 'wan' ? '已清空外网拆分口径的累计数据' : '已清空全部按设备累计流量'}
        >
          <div class="stack tight">
            <p>手动清空本地滚动窗口（最长 {report?.retention_days ?? 30} 天）内的按设备累计流量，用于计数异常或误统计后重新开始；不影响路由器设置，不可撤销。</p>
            <div class="wan-pills" role="group" aria-label="清空范围">
              <button type="button" class="wan-pill" aria-pressed={clearScope === 'wan'} onClick={() => setClearScope('wan')}>
                仅外网拆分口径（保留总流量）
              </button>
              <button type="button" class="wan-pill" aria-pressed={clearScope === 'all'} onClick={() => setClearScope('all')}>
                全部累计（含总流量）
              </button>
            </div>
          </div>
        </Confirm>
      )}
    </Card>
  )
}
export function Traffic() {
  const [minimalView] = useMinimalView()
  return (
    <div class="stack">
      <Plot />
      <WANStats />
      <DeviceTrafficCard />
      <DeviceList view="rank" />
      {!minimalView && (
        <ExtensionStrip
          title="流量与诊断扩展"
          items={[
            {
              id: 'smart-qos',
              repo: 'MiohalationM/zteplus-plugin-smart-qos',
              name: '智能 QoS 流控',
              desc: '大流量下载时保障游戏与音视频通话低延迟。',
            },
            {
              id: 'lan-speed',
              repo: 'MiohalationM/zteplus-plugin-lan-speed',
              name: '内网测速',
              desc: '实测手机、电脑到路由器的无线与有线速率。',
            },
            {
              id: 'net-capture',
              repo: 'MiohalationM/zteplus-plugin-net-capture',
              name: '抓包诊断',
              desc: '按设备抓包排查断流、慢加载与协议异常。',
            },
          ]}
        />
      )}
    </div>
  )
}
