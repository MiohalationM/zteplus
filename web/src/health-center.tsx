import { useEffect, useState } from 'preact/hooks'
import { Activity } from 'lucide-preact'
import { api } from './api'
import { Badge, Button, Card, Failure, Loader, Select, time, useAction } from './ui'
import { actions, deliveryLabel, formatAutomationTargetLabel, nextDaily, triggers, type Sample } from './automation'

type Rule = { trigger: string; action: string; at?: string; target?: string }
type View = {
  current: Sample; previous?: Sample; revision: string; rules: Rule[]
  history?: (Rule & { time: number; result: string })[]
  targets?: { target: string; id: string; name?: string; revision?: number; publisher?: string }[]
}
const path = '/system/automation'
const stamp = (n: number) => time(new Date(n * 1000).toISOString())
const formatHHMM = (h: number, m: number) => `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`
export function utcHHMMToLocal(utc: string, refDate = new Date()): string {
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(utc.trim())
  if (!match) return utc
  const d = new Date(refDate.getTime())
  d.setUTCHours(Number(match[1]), Number(match[2]), 0, 0)
  return formatHHMM(d.getHours(), d.getMinutes())
}
export function localHHMMToUTC(local: string, refDate = new Date()): string {
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(local.trim())
  if (!match) return local
  const d = new Date(refDate.getTime())
  d.setHours(Number(match[1]), Number(match[2]), 0, 0)
  return formatHHMM(d.getUTCHours(), d.getUTCMinutes())
}
const options = (values: Record<string, string>) => Object.entries(values).map(([value, label]) => ({ value, label }))
const pauseReasons: Record<string, string> = {
  maintenance: '维护或全局停用', update: '版本待确认', safe_mode: '安全模式', edit: '规则已修改', expired: '插件已失效',
}
const advice: Record<string, string> = {
  dns_down: '本机 DNS 异常，请运行网络体检', cpu_high: 'CPU 持续高负载，请检查插件用量',
  memory_low: '可用运行内存偏低，请停用非必要插件', plugin_low_space: '扩展空间不足，请清理旧备份或闲置插件',
  clock_unsynced: '系统时间异常，请同步时钟',
}
export function HealthCenter() {
  const request = useAction()
  const [view, setView] = useState<View>()
  const [trigger, setTrigger] = useState('dns_switch')
  const [action, setAction] = useState('sample')
  const [at, setAt] = useState('08:00')
  const [target, setTarget] = useState('')
  const s = view?.current
  const dest = view?.targets?.find(t => t.target === target)
  const startupDeliverBlocked = action === 'deliver' && trigger === 'startup'
  function load(rules?: Rule[]) {
    void request.run(async () => {
      const result = rules ? await api<View>(path, 'PUT', { revision: view?.revision, rules }) : await api<View>(path)
      setView(result)
    }, rules ? '自动化规则已更新' : undefined)
  }
  useEffect(() => {
    load()
  }, [])
  return <div id="health-center" class="span health-center-anchor"><Card title={<><Activity class="teal" />自动化规则</>} side={<div class="row wrap">{s?.automation_pause && <Badge tone="amber">规则暂停 · {pauseReasons[s.automation_pause]}</Badge>}<Button busy={request.busy} onClick={() => load()}>{s ? '刷新' : '读取规则'}</Button></div>}>
    <small class="muted">按事件或每日定时自动留存记录、发送告警或通知支持订阅的插件。</small>
    <Failure error={request.error} />
    {!s && request.busy && !request.error && <Loader />}
    {s && view && <div class="stack">
      {s.plugin_boot_failed && <small class="amber">启动检查未通过，插件已暂停。请查看系统告警，排除问题后再重启主程序。</small>}
      {s.task_delay && <small class="amber">紧凑机型暂缓过滤更新和 DNS 优选 · {s.task_delay}</small>}
      {s.conditions.map(key => <small class="amber" key={key}>{advice[key] || '请检查过滤列表更新状态'}</small>)}
      <div class="row wrap between">
        <b>已启用规则 · {view.rules.length}/16</b>
        {!!s.skipped && <small class="muted">本轮运行跳过 {s.skipped} 次事件，最近原因为{pauseReasons[s.last_skip ?? ''] || '未知'}。已跳过事件不会补发。</small>}
      </div>
      {view.rules.map((r, i) => <div class="row wrap between" key={i}>
        <span>{triggers[r.trigger]} {r.at && `${utcHHMMToLocal(r.at)} 本地时间 · 下次计划 ${time(nextDaily(r.at, s.time).toISOString())}`} → {actions[r.action]} {view.targets?.find(t => t.target === r.target)?.id}</span>
        <Button disabled={request.busy} onClick={() => load(view.rules.filter((_, n) => n !== i))}>移除</Button>
      </div>)}
      <div class="row wrap">
        <Select aria-label="触发条件" options={options(triggers)} value={trigger} onChange={setTrigger} />
        {trigger === 'daily' && <label>本地时间 <input type="time" value={at} onInput={e => setAt(e.currentTarget.value)} /></label>}
        <Select aria-label="自动化动作" options={options(actions)} value={action} onChange={setAction} />
        {action === 'deliver' && <Select aria-label="接收插件" placeholder="选择已确认的运行实例" options={(view.targets || []).map(t => ({ value: t.target, label: formatAutomationTargetLabel(t) }))} value={target} onChange={setTarget} />}
        <Button disabled={request.busy || view.rules.length >= 16 || (trigger === 'daily' && !at) || (action === 'deliver' && (!dest || startupDeliverBlocked))}
          onClick={() => load([...view.rules, { trigger, action, at: trigger === 'daily' ? localHHMMToUTC(at) : undefined, target: action === 'deliver' ? target : undefined }])}>
          {action === 'deliver' ? '授权本次订阅' : '添加并启用'}
        </Button>
        {startupDeliverBlocked && <small class="amber">「主程序启动」事件不支持投递给插件</small>}
      </div>
      <small class="muted">同一规则每分钟最多触发一次。告警沿用已配置的通知渠道。每日任务按浏览器本地时间填写和显示，保存时自动换算。订阅事件会写入对应插件的事件记录（不保证插件已处理），无法订阅启动事件。</small>
      {action === 'deliver' && <small class="amber">仅向支持订阅的插件提供事件类型。插件可能通过其网络权限转发事件。{dest?.publisher ? ` 发布者 ${dest.publisher}` : ''}</small>}
      {view.history?.length ? <details><summary>近期执行 · {view.history.length}</summary>
        {view.history.map((r, i) => <p key={i}>{stamp(r.time)} · {triggers[r.trigger]} → {actions[r.action]} · {deliveryLabel(r.action, r.result)}</p>)}
      </details> : null}
    </div>}
  </Card></div>
}
