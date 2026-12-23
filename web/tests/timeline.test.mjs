import assert from 'node:assert/strict'
import test from 'node:test'
import {
  elapsed, eventLabel, operationGroups, timelineExport, timelinePath, updateTimeline,
} from '../src/timeline.ts'

function page(numbers, extra = {}) {
  const epoch = extra.epoch || 'run1'
  return {
    epoch, events: numbers.map(seq => ({ epoch, seq })), oldest_seq: 1,
    newest_seq: numbers[0], gap: false, dropped: 0, ...extra,
  }
}

test('timeline treats next_cursor as opaque and merges older pages without duplicates', () => {
  assert.equal(timelinePath(), '/timeline?limit=50')
  assert.equal(timelinePath('x=?&/'), '/timeline?limit=50&cursor=x%3D%3F%26%2F')
  const latest = page([5, 4], { next_cursor: 'first' })
  const older = page([4, 3, 2], { newest_seq: 6, next_cursor: 'second', dropped: 1 })
  const merged = updateTimeline(latest, older, true)
  assert.deepEqual(merged.events.map(e => e.seq), [5, 4, 3, 2])
  assert.equal(merged.dropped, 1)
  assert.equal(merged.gap, false)
  assert.equal(merged.next_cursor, 'second')
  assert.deepEqual(updateTimeline(merged, latest, false), latest)
  assert.deepEqual(updateTimeline(undefined, page([]), false).events, [])
})

test('stale cursors and changed epochs return to the newest page with a visible gap', () => {
  const old = page([3, 2])
  const expired = page([9, 8], { gap: true, gap_reason: 'cursor_expired', dropped: 5 })
  assert.deepEqual(updateTimeline(old, expired, true), expired)
  const more = updateTimeline(expired, page([7, 6], { dropped: 5 }), true)
  assert.equal(more.gap_reason, 'cursor_expired')
  assert.equal(more.dropped, 5)
  const started = page([1], { epoch: 'run2' })
  const current = { ...started, gap: true, gap_reason: 'epoch_changed' }
  assert.deepEqual(updateTimeline(old, current, true), current)
  assert.deepEqual(updateTimeline(old, started, false), current)
})

test('only contiguous events of one operation and epoch form a group', () => {
  const records = ['a', 'a', 'b', 'a', 'a', '', ''].map((operation_id, i) =>
    ({ operation_id, epoch: i === 4 ? 'other' : 'same', seq: 10 - i }))
  const groups = operationGroups(records)
  assert.deepEqual(groups.map(group => group.map(e => e.seq)), [[10, 9], [8], [7], [6], [5], [4]])
})

test('clock fallback respects monotonic time through clock adjustment', () => {
  assert.equal(elapsed(49 * 3600000 + 62500), '49:01:02')
  const event = { kind: 'plugin.trial', result: 'rolled_back', wall_time: '2026-03-01T04:03:00Z' }
  const label = eventLabel({ ...event, clock_state: 'wall' })
  assert.equal(label.wall, event.wall_time)
  assert.equal(label.result, '已回退')
  assert.equal(label.kind, '插件试运行')
  for (const clock_state of ['unset', 'regressed']) {
    const row = eventLabel({ ...event, clock_state })
    assert.equal(row.wall, undefined)
    assert.equal(row.clock, clock_state === 'unset' ? '未校时' : '时钟回拨')
  }
  assert.equal(eventLabel({ kind: '__proto__', result: 'toString' }).result, '结果未知')
})

test('timeline export keeps the exact server bytes including whitespace and raw record order', async t => {
  const source = '{\n  "format":"zteplus.timeline.v1", "count":2, "dropped":16, "entries":[{"raw":"MQ=="},{"raw":"Mg=="}]\n}\n'
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    assert.equal(url, '/api/v1/timeline/export')
    assert.equal(opts.credentials, 'same-origin')
    assert.equal(opts.redirect, 'error')
    assert.equal(opts.cache, 'no-store')
    assert.ok(opts.signal instanceof AbortSignal)
    return new Response(source)
  })
  const { file, count, dropped } = await timelineExport()
  assert.equal(count, 2)
  assert.equal(dropped, 16)
  assert.equal(file.type, 'application/json')
  assert.equal(await file.text(), source)
})

test('timeline export never downloads authentication errors or incomplete data', async t => {
  const fetch = t.mock.method(globalThis, 'fetch')
  for (const response of [
    () => new Response('denied', { status: 401 }),
    () => new Response('{"format":"zteplus.timeline.v1","count":1,"dropped":0,"entries":[]}'),
    () => new Response('{"truncated":'),
    () => { throw new Error('dropped') },
  ]) {
    fetch.mock.mockImplementation(response)
    await assert.rejects(timelineExport(), /导出未完成/)
  }
})

test('timeline reports partial snapshot and event file write with source', () => {
  assert.equal(eventLabel({ kind: 'snapshot.restore', result: 'partial', origin: 'mcp' }).tone, 'amber')
  assert.equal(eventLabel({ kind: 'snapshot.restore', result: 'partial', origin: 'mcp' }).origin, 'AI 操作')
  assert.equal(eventLabel({ kind: 'automation.deliver', result: 'success' }).result, '已写入最新事件')
  assert.equal(eventLabel({ origin: 'unknown-input' }).origin, '未知')
})
