import { useEffect, useState } from 'preact/hooks'
import { Download, RefreshCw } from 'lucide-preact'
import { api } from './api'
import { Badge, Button, Failure, time, useAction } from './ui'
import { elapsed, eventLabel, operationGroups, timelineExport, timelinePath, updateTimeline, type TimelineEvent, type TimelinePage } from './timeline'

function Operation({ records }: { records: TimelineEvent[] }) {
  const head = records[0]
  const label = eventLabel(head)
  return <details class="event-group">
    <summary>
      <span class="event-number">#{head.seq}</span>
      <div>
        <b>{label.kind}</b>
        {records.length > 1 && <small> · {records.length} 条关联记录</small>}
        <small class="event-time">{label.wall ? time(label.wall) : label.clock + ' · 运行 ' + elapsed(head.elapsed_ms)}</small>
      </div>
      <Badge tone={label.tone}>{label.result}</Badge>
    </summary>
    {records.map(event => {
      const row = eventLabel(event)
      return <div key={event.seq} class="inset stack tight">
        <b>#{event.seq} · {row.kind} · {row.result}</b>
        <small>{row.wall ? time(row.wall) : row.clock} · 运行 {elapsed(event.elapsed_ms)}</small>
        <small>来源 · {row.origin} · {event.actor === 'system' ? '系统' : event.actor}</small>
        {event.operation_id && <small>操作编号 · {event.operation_id}</small>}
        {!!event.parent_seq && <small>关联记录 #{event.parent_seq}{event.parent_unavailable && ' · 已超出保留范围'}</small>}
        <small>前一条摘要</small>
        <code class="hash">{event.prev_digest}</code>
        <small>本条摘要</small>
        <code class="hash">{event.digest}</code>
      </div>
    })}
  </details>
}

export default function Timeline() {
  const [page, setPage] = useState<TimelinePage>()
  const [exported, setExported] = useState('')
  const read = useAction()
  const download = useAction()
  function load(cursor?: string) {
    void read.run(async () => {
      const incoming = await api<TimelinePage>(timelinePath(cursor))
      setPage(old => updateTimeline(old, incoming, !!cursor))
    })
  }
  useEffect(() => { load() }, [])
  async function save() {
    setExported('')
    const { file, count, dropped } = await timelineExport()
    const link = document.createElement('a')
    link.href = URL.createObjectURL(file)
    link.download = 'zteplus-timeline.json'
    link.click()
    setExported(`已准备 ${count} 条保留记录。` + (dropped ? `有 ${dropped} 条较早记录已移出保留范围。` : ''))
    window.setTimeout(() => URL.revokeObjectURL(link.href), 5000)
  }
  return <div class="stack">
    <div class="row wrap">
      <Button busy={read.busy} icon={<RefreshCw />} onClick={() => load()}>刷新最新记录</Button>
      <Button class="push" busy={download.busy} icon={<Download />} onClick={() => void download.run(save)}>导出脱敏记录</Button>
    </div>
    <small>时间线只保留本次宿主运行期间的近期操作。导出包含当前保留的全部记录与摘要。</small>
    {exported && <small role="status">{exported}</small>}
    <Failure error={download.error} />
    <Failure error={read.error} retry={() => load()} />
    {page && <>
      {page.gap && <div class="hint amber" role="status">
        {page.gap_reason === 'epoch_changed' ? '宿主已重新启动。' : '此前的分页位置已过期。'}
        记录可能不连续，已切换到最新一页。
      </div>}
      {page.dropped > 0 && <div class="hint amber">受内存限制，本轮已有 {page.dropped} 条较早记录移出保留范围。</div>}
      {page.events.length ? <div>
        <small>已显示 {page.events.length} 条，最新在前</small>
        {operationGroups(page.events).map(records =>
          <Operation key={page.epoch + '-' + records[0].seq} records={records} />)}
      </div> : <div class="empty">尚无操作记录</div>}
      {page.next_cursor && <Button busy={read.busy} onClick={() => load(page.next_cursor)}>加载更早记录</Button>}
    </>}
  </div>
}
