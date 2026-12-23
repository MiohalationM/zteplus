export interface TimelineEvent {
  epoch: string
  seq: number
  elapsed_ms: number
  wall_time?: string
  clock_state: 'unset' | 'wall' | 'regressed'
  actor: string
  origin: string
  kind: string
  result: string
  operation_id?: string
  parent_seq?: number
  parent_unavailable?: boolean
  prev_digest: string
  digest: string
}

export interface TimelinePage {
  epoch: string
  events: TimelineEvent[]
  oldest_seq: number
  newest_seq: number
  dropped: number
  gap: boolean
  gap_reason?: 'epoch_changed' | 'cursor_expired'
  next_cursor?: string
}

export function timelinePath(cursor?: string) {
  return '/timeline?limit=50' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '')
}

// Older pages are appended only while they are part of the same continuous
// run. A stale cursor returns a fresh first page and a gap indication.
export function updateTimeline(previous: TimelinePage | undefined, incoming: TimelinePage, append: boolean): TimelinePage {
  const page = { ...incoming, events: incoming.events ?? [] }
  if (!previous || page.gap) return page
  if (previous.epoch !== page.epoch) return { ...page, gap: true, gap_reason: 'epoch_changed' }
  if (!append) return page
  const oldest = previous.events.at(-1)?.seq ?? Infinity
  return {
    ...page,
    events: [...previous.events, ...page.events.filter(e => e.seq < oldest)],
    gap: previous.gap,
    gap_reason: previous.gap_reason,
  }
}

export function operationGroups(events: TimelineEvent[]) {
  const groups: TimelineEvent[][] = []
  for (const event of events) {
    const last = groups.at(-1)
    if (event.operation_id && last && last[0].epoch === event.epoch && last[0].operation_id === event.operation_id)
      last.push(event)
    else groups.push([event])
  }
  return groups
}

export function elapsed(ms: number) {
  const seconds = Math.floor(ms / 1000)
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(part => String(part).padStart(2, '0')).join(':')
}

const kinds: Record<string, string> = {
  'automation.save': '更新自动化规则', 'automation.sample': '留存健康样本', 'automation.alert': '创建自动化告警', 'automation.deliver': '投递插件事件',
  'clock.corrected': '系统时钟已校准', 'system.start': '宿主启动',
  'plugin.install': '安装插件', 'plugin.update': '更新插件', 'plugin.enable': '启用插件',
  'plugin.disable': '停用插件', 'plugin.start': '启动插件', 'plugin.stop': '停止插件',
  'plugin.exit': '插件异常退出或失去就绪状态',
  'plugin.uninstall': '移除插件', 'plugin.rollback': '回退插件', 'plugin.disable_all': '停用全部插件',
  'plugin.recover': '恢复插件', 'plugin.configure': '配置插件', 'plugin.authorize': '授权插件',
  'plugin.revoke': '撤销插件授权', 'plugin.trial': '插件试运行', 'plugin.confirm': '确认试运行',
  'plugin.discard': '放弃升级', 'plugin.mcp': '更改插件 MCP 授权',
  'ota.preview': '检查宿主更新', 'ota.apply': '应用宿主更新', 'ota.confirm': '确认宿主更新',
  'ota.rollback': '回退宿主更新', 'dns.update': '更新 DNS', 'dns.switch': '切换 DNS',
  'dns.apply': '应用 DNS 配置', 'dns.rollback': '回退 DNS 配置',
  'snapshot.create': '创建快照', 'snapshot.restore': '恢复快照',
  'snapshot.rollback': '回退快照', 'snapshot.delete': '删除快照',
}

const outcomes: Record<string, [string, string]> = {
  partial: ['已写入，需核对', 'amber'], success: ['成功', 'green'], failed: ['失败', 'red'], pending: ['处理中', 'blue'],
  skipped: ['已跳过', 'muted'], rejected: ['已拒绝', 'amber'], rolled_back: ['已回退', 'amber'],
}

export function eventLabel(event: TimelineEvent) {
  const kind = Object.prototype.hasOwnProperty.call(kinds, event.kind) ? kinds[event.kind] : '其他操作'
  const [result, tone] = Object.prototype.hasOwnProperty.call(outcomes, event.result)
    ? outcomes[event.result] : ['结果未知', 'muted']
  const clock = event.clock_state === 'regressed' ? '时钟回拨' : '未校时'
  const wall = event.clock_state === 'wall' && event.wall_time && Number.isFinite(Date.parse(event.wall_time))
    ? event.wall_time : undefined
  const origins: Record<string, string> = {
    host: '宿主', panel: '管理面板', mcp: 'AI 操作', rescue: '救援管理', update: '升级管理', automatic: '自动确认', automation: '自动化',
  }
  const origin = Object.hasOwn(origins, event.origin) ? origins[event.origin] : '未知'
  return { kind, result: event.kind === 'automation.deliver' && event.result === 'success' ? '已写入最新事件' : result, tone, clock, wall, origin }
}

// Validate completeness without reserializing the export. The downloaded
// bytes must retain the original record encodings and integrity metadata.
export async function timelineExport() {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 30000)
  try {
    const response = await fetch('/api/v1/timeline/export', {
      credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal,
    })
    if (!response.ok) throw new Error()
    const bytes = await response.arrayBuffer()
    const archive = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
    if (archive?.format !== 'zteplus.timeline.v1' || !Array.isArray(archive.entries) ||
        archive.count !== archive.entries.length || !Number.isSafeInteger(archive.dropped) || archive.dropped < 0)
      throw new Error()
    return {
      file: new Blob([bytes], { type: 'application/json' }),
      count: archive.entries.length, dropped: Number(archive.dropped),
    }
  } catch {
    throw new Error('导出未完成，请确认连接和登录状态后重试。')
  } finally {
    clearTimeout(timeout)
  }
}
