import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Box,
  Cable,
  Clock3,
  ChevronRight,
  Cpu,
  HardDrive,
  MemoryStick,
  Network,
  Router,
  TrendingUp,
} from 'lucide-preact'
import { useRemote } from './api'
import { chartScale } from './chart'
import { DeviceList } from './devices'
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
import type { Rate, WANInterface } from './model'
import {
  Badge,
  bytes,
  Card,
  count,
  Failure,
  Link,
  Meter,
  Metric,
  names,
  percent,
  Selection,
  speed,
  State,
  time,
  uptime,
  useConsole,
} from './ui'

type Direction = 'rx_bps' | 'tx_bps'
type Range = keyof typeof t.ranges
type HistoryPoint = {
  time: string
  rx_bytes: number
  tx_bytes: number
  sampled_seconds?: number
  wans?: Record<string, { rx_bytes: number; tx_bytes: number }>
}
type History = { bucket_seconds: number; points: HistoryPoint[] | null }
const directions: Direction[] = ['rx_bps', 'tx_bps']
export const ifaceLabel = (iface: string) =>
  iface === 'br0' || iface === 'br-lan' || iface.startsWith('br-')
    ? `${t.bridgeIface} · ${iface}`
    : `WAN · ${iface || '—'}`

type Sample = { x: number; rx_bps: number; tx_bps: number }
type View = { samples: Sample[]; span: number; scale: number; end: number }

function chartView(points: Rate[]): View {
  const end = Date.parse(points[points.length - 1].time)
  const samples = points.map(p => ({ ...p, x: (Date.parse(p.time) - end) / 1000 }))
  const peak = points.reduce((max, p) => Math.max(max, p.rx_bps, p.tx_bps), 0)
  return { samples, span: Math.max(1, -samples[0].x), scale: chartScale(peak), end }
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

function formatTick(d: Date, range: Range) {
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  if (range === 'live') {
    const ss = String(d.getSeconds()).padStart(2, '0')
    return `${hh}:${mm}:${ss}`
  }
  if (range === '24h' || range === 'all') {
    const mo = String(d.getMonth() + 1).padStart(2, '0')
    const da = String(d.getDate()).padStart(2, '0')
    return `${mo}/${da} ${hh}:${mm}`
  }
  return `${hh}:${mm}`
}

function RateChart({
  points,
  range,
  seriesClasses = ['blue', 'upload'],
  seriesLabels,
}: {
  points: Rate[]
  range: Range
  seriesClasses?: [string, string]
  seriesLabels?: [string, string]
}) {
  const [cursor, highlight] = useState<string | null>(null)
  const index = cursor === null ? -1 : points.findIndex(p => p.time === cursor)
  const target = useMemo(() => chartView(points), [points])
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
    const unit = scale >= 1e9 ? 1e9 : scale >= 1e6 ? 1e6 : scale >= 1000 ? 1000 : 1
    const stops = [0, 1, 2, 3, 4]
    const levels = stops.map(n => Number(((n * scale) / unit / 4).toFixed(2)))
    const ticks = stops.map(n => {
      const tick = new Date(end - span * 1000 * (1 - n / 4))
      return formatTick(tick, range)
    })
    return { unitLabel: speed(unit).split(' ')[1], levels, ticks }
  }, [target, range])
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
            {range === '24h' || range === 'all' ? formatTick(new Date(focus.time), range) : time(focus.time, false)}
            <span class={seriesClasses[0]}>
              {seriesLabels ? <b>{seriesLabels[0]}</b> : <ArrowDown />}
              {speed(focus.rx_bps)}
            </span>
            <span class={seriesClasses[1]}>
              {seriesLabels ? <b>{seriesLabels[1]}</b> : <ArrowUp />}
              {speed(focus.tx_bps)}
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

  const livePoints = useMemo<Rate[]>(
    () => projectLiveWanPoints(history, activeWanView, wanList.map((w) => w.id), compareDir),
    [history, activeWanView, wanList, compareDir],
  )

  const archived = useMemo<Rate[]>(() => {
    const bucket = source.data?.bucket_seconds || 60
    const pts = source.data?.points || []
    if (!multiWAN || activeWanView === 'all') {
      return pts.map((p) => ({
        time: p.time,
        rx_bps: (p.rx_bytes * 8) / (p.sampled_seconds || bucket),
        tx_bps: (p.tx_bytes * 8) / (p.sampled_seconds || bucket),
      }))
    }
    if (isCompare) {
      const id0 = wanList[0]?.id
      const id1 = wanList[1]?.id
      const byteKey = compareDir === 'rx_bps' ? 'rx_bytes' : 'tx_bytes'
      return pts.map((p) => {
        const sec = p.sampled_seconds || bucket
        const b0 = p.wans?.[id0]?.[byteKey] ?? 0
        const b1 = p.wans?.[id1]?.[byteKey] ?? 0
        return { time: p.time, rx_bps: (b0 * 8) / sec, tx_bps: (b1 * 8) / sec }
      })
    }
    return pts.map((p) => {
      const sec = p.sampled_seconds || bucket
      const wb = p.wans?.[activeWanView]
      return {
        time: p.time,
        rx_bps: ((wb?.rx_bytes ?? 0) * 8) / sec,
        tx_bps: ((wb?.tx_bytes ?? 0) * 8) / sec,
      }
    })
  }, [source.data, multiWAN, activeWanView, isCompare, wanList, compareDir])

  const windowStats = useMemo(() => {
    if (!archived.length) return undefined
    let rxSum = 0
    let txSum = 0
    let rxPeak = 0
    let txPeak = 0
    for (const p of archived) {
      rxSum += p.rx_bps
      txSum += p.tx_bps
      if (p.rx_bps > rxPeak) rxPeak = p.rx_bps
      if (p.tx_bps > txPeak) txPeak = p.tx_bps
    }
    return {
      avg: { rx_bps: rxSum / archived.length, tx_bps: txSum / archived.length },
      peak: { rx_bps: rxPeak, tx_bps: txPeak },
    }
  }, [archived])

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
    ? { range, points: livePoints, rates: liveRates, peak: undefined }
    : { range, points: archived, rates: windowStats?.avg, peak: windowStats?.peak }
  const last = useRef(current)
  useLayoutEffect(() => {
    if (!pending) last.current = current
  })
  const { range: displayed, points, rates, peak } = pending ? last.current : current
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
        <div class="tabs">
          <Selection value={range} />
          {ranges.map((key) => (
            <button key={key} onClick={() => setRange(key)} aria-pressed={range === key}>
              {t.ranges[key]}
            </button>
          ))}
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
          const [value, unit] = rates ? speed(rates[key]).split(' ') : ['—', '']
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
              {peak && <small class="speed-peak">峰值 {speed(peak[key])}</small>}
            </div>
          )
        })}
      </div>
      <div class="chart-wrap" aria-busy={pending}>
        {points.length > 1 && (
          <RateChart
            points={points}
            range={displayed}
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
                    <span class={idx === 1 ? 'wan2' : 'blue'}>↓ {speed(w.rx_bps)}</span>
                    <span class="upload">↑ {speed(w.tx_bps)}</span>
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
        <span>
          {selectedWan ? `${selectedWan.label} ` : ''}{t.dailyDown} <b>{bytes(dailyDown)}</b>
        </span>
        <span>
          {selectedWan ? `${selectedWan.label} ` : ''}{t.dailyUp} <b>{bytes(dailyUp)}</b>
        </span>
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
                  <i class={`mesh-dot ${node.online ? 'on' : 'off'}`} />
                  <span class="mesh-node-main">
                    <b class="truncate">{node.name}</b>
                    <small class="truncate">{formatMeshBackhaul(node)}</small>
                  </span>
                  <span class="mesh-node-right">
                    {node.online ? (
                      <span class="mesh-clients">{count(node.client_count)} 台</span>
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
  const ratio = wan.daily_rx_bytes ? percent(wan.daily_tx_bytes / wan.daily_rx_bytes) : '—'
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
    </Card>
  )
}

export function Overview() {
  const { status } = useConsole()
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
  }, [meshCount])

  return (
    <div class="stack">
      <div class="overview" ref={overviewRef}>
        <Plot compact />
        <GuardQuick />
        <PluginsQuick />
        <DeviceList view="mini" maxRows={miniLimit} />
        <RouterCard />
      </div>
    </div>
  )
}

export function Traffic() {
  return (
    <div class="stack">
      <Plot />
      <WANStats />
      <DeviceList view="rank" />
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
    </div>
  )
}
