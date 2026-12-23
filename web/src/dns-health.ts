import type { DNSAutoApplyStatus } from './model'

type Health = {
  queries: number; errors: number; tripped: boolean; consecutive_fails: number
  last_error?: string; cooldown_until?: string; last_ok?: string; stock?: boolean
}
type Decision = {
  config: { auto_probe_hours: number; auto_apply: boolean; upstreams: unknown[] }
  last_auto_apply_status?: DNSAutoApplyStatus
  last_auto_apply_summary?: string
  next_auto_probe_at?: string
  auto_probe_running?: boolean
}

export function upstreamStatus(enabled: boolean, h?: Health, probeOK?: boolean) {
  if (!enabled) return { tone: 'muted', label: '已停用' }
  if (h?.tripped) return { tone: 'amber', label: '异常冷却' }
  if (h && h.queries > 0 && h.errors >= h.queries) return { tone: 'red', label: '持续失败' }
  if (h && h.consecutive_fails > 0) return { tone: 'amber', label: '近期失败' }
  if (!h?.queries) return probeOK ? { tone: 'teal', label: '已测通' } : { tone: 'muted', label: '等待查询' }
  return { tone: 'green', label: '正常' }
}

// Raw resolver errors can include query names, URL parameters or addresses.
// Show only the class of failure and the timing reported by this resolver.
export function upstreamIssue(h?: Health) {
  if (!h || (!h.tripped && h.consecutive_fails <= 0 && (!h.queries || h.errors < h.queries))) return
  const error = h.last_error || ''
  const kind = /x509|certificate|tls|证书/i.test(error) ? '加密连接异常'
    : /deadline|timeout|timed out|超时/i.test(error) ? '响应超时'
      : /refused|拒绝/i.test(error) ? '连接被拒绝'
        : /unreachable|no route|不可达/i.test(error) ? '网络不可达' : '查询失败'
  return {
    message: kind + (h.consecutive_fails > 0 ? ' · 连续 ' + h.consecutive_fails + ' 次' : ''),
    until: h.tripped ? h.cooldown_until : undefined,
    lastOK: h.last_ok,
  }
}

const outcomes: Record<DNSAutoApplyStatus, string> = {
  applied: '已切换上游', probed: '仅完成测速', kept: '保留原配置', skipped: '已跳过', failed: '本轮失败',
}

export function autoDecision(view: Decision) {
  const status = view.last_auto_apply_status
  const live = view.config
  const label = status && Object.prototype.hasOwnProperty.call(outcomes, status) ? outcomes[status] : '暂无记录'
  const tone = status === 'applied' ? 'green' : status === 'failed' || status === 'skipped' ? 'amber' : 'muted'
  const mode = !live.auto_probe_hours ? '未开启定时检测'
    : !live.upstreams.length ? '原厂默认模式会跳过自动优选'
      : live.auto_apply ? '启用自动切换' : '只测速，保留当前配置'
  const next = live.auto_probe_hours > 0 && !view.auto_probe_running ? view.next_auto_probe_at : undefined
  // Avoid turning an application error containing raw service text into a public diagnostic.
  const raw = view.last_auto_apply_summary || ''
  const summary = status === 'failed' && raw.startsWith('自动应用失败') ? '自动应用失败，请复核当前配置和上游状态。' : raw
  return { label, tone, mode, next, summary }
}
