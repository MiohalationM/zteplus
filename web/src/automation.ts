export type Sample = {
  epoch: string; sequence: number; time: number; uptime: number
  cpu?: number; memory?: number; flash?: number; floor: number
  checked: number; conditions: string[]; safe: boolean; pending: boolean
  dns_state?: string; recent_queries?: number; recent_failures?: number; recent_retries?: number
  plugin_boot_failed?: boolean; automation_pause?: string; skipped?: number; last_skip?: string
  host_network?: number; task_delay?: string; last_feed_update?: number
  access_ipv4?: string; access_ipv6?: string
  dns: boolean; domains: number; errors: number; installed: number; running: number
  rollback_file: boolean; shared_access: number; issues?: number; snapshots?: number; baseline: boolean; admin_set: boolean; ai_write: boolean
}

export const triggers: Record<string, string> = {
  startup: '主程序启动', daily: '每天定时', dns_down: '本机 DNS 监听异常', dns_recovered: '本机 DNS 监听恢复',
  dns_switch: 'DNS 上游已切换', plugin_exit: '插件异常退出', snapshot_restore: '已恢复快照',
  cpu_high: 'CPU 持续高负载', memory_low: '可用内存过低', plugin_low_space: '扩展区空间不足',
}
export const actions: Record<string, string> = { sample: '留存健康样本', alert: '加入告警中心', deliver: '投递给插件' }

export function formatAutomationTargetLabel(target: { target: string; id: string; name?: string; revision?: number; publisher?: string }): string {
  return target.name ? `${target.name} (${target.id})` : target.id
}

export function deliveryLabel(action: string, result: string) {
  if (result === 'skipped') return '已跳过'
  if (result !== 'success') return '未执行成功'
  return action === 'deliver' ? '已写入最新事件' : '已执行'
}

export function nextDaily(at: string, now: number) {
  const date = new Date(now * 1000)
  const [hour, minute] = at.split(':').map(Number)
  date.setUTCHours(hour, minute, 0, 0)
  if (date.getTime() <= now * 1000) date.setUTCDate(date.getUTCDate() + 1)
  return date
}
