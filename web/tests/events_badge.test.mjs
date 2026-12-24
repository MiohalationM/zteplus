import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveUnreadAlerts } from '../src/model.ts'

test('resolveUnreadAlerts handles empty, undefined, and info-only alert lists', () => {
  assert.deepEqual(resolveUnreadAlerts(undefined), {
    count: 0,
    severity: '',
    latest: {},
  })
  assert.deepEqual(resolveUnreadAlerts([]), {
    count: 0,
    severity: '',
    latest: {},
  })

  const infoOnly = [
    { id: 'a1', time: '2026-12-25T00:01:00Z', code: 'adblock_refreshed', message: '规则已更新', level: 'info' },
    { id: 'a2', time: '2026-12-25T00:02:00Z', code: 'dns_probe_ok', message: 'DNS 探测正常', level: 'info' },
  ]
  assert.deepEqual(resolveUnreadAlerts(infoOnly), {
    count: 0,
    severity: '',
    latest: { id: 'a2', time: '2026-12-25T00:02:00Z' },
  })
})

test('resolveUnreadAlerts auto-cancels recovered alerts', () => {
  const recovered = [
    {
      id: 'a1',
      time: '2026-12-25T00:01:00Z',
      code: 'adblock3_feed_error',
      message: '规则源 3 下载失败',
      level: 'warn',
    },
    {
      id: 'a2',
      time: '2026-12-25T00:05:00Z',
      code: 'adblock3_feed_error_recovered',
      message: '规则源 3 已恢复',
      level: 'info',
    },
  ]
  assert.deepEqual(resolveUnreadAlerts(recovered), {
    count: 0,
    severity: '',
    latest: { id: 'a2', time: '2026-12-25T00:05:00Z' },
  })
})

test('resolveUnreadAlerts counts re-occurring alert after recovery', () => {
  const alerts = [
    { id: 'a1', time: '2026-12-25T00:01:00Z', code: 'adblock3_feed_error', message: '首次失败', level: 'warn' },
    { id: 'a2', time: '2026-12-25T00:02:00Z', code: 'adblock3_feed_error_recovered', message: '已恢复', level: 'info' },
    { id: 'a3', time: '2026-12-25T00:03:00Z', code: 'adblock3_feed_error', message: '再次失败', level: 'warn' },
  ]
  assert.deepEqual(resolveUnreadAlerts(alerts), {
    count: 1,
    severity: 'amber',
    latest: { id: 'a3', time: '2026-12-25T00:03:00Z' },
  })
})

test('resolveUnreadAlerts clears unread count when latest is seen and raises on subsequent error', () => {
  const firstBatch = [
    { id: 'a1', time: '2026-12-25T00:01:00Z', code: 'feed_err', message: '警告', level: 'warn' },
    { id: 'a2', time: '2026-12-25T00:02:00Z', code: 'dns_timeout', message: 'DNS 超时', level: 'warn' },
  ]
  const initial = resolveUnreadAlerts(firstBatch)
  assert.equal(initial.count, 2)
  assert.equal(initial.severity, 'amber')

  const afterSeen = resolveUnreadAlerts(firstBatch, initial.latest)
  assert.deepEqual(afterSeen, {
    count: 0,
    severity: '',
    latest: { id: 'a2', time: '2026-12-25T00:02:00Z' },
  })

  const withNewError = [
    ...firstBatch,
    { id: 'a3', time: '2026-12-25T00:03:00Z', code: 'core_crash', message: '核心异常重启', level: 'error' },
  ]
  assert.deepEqual(resolveUnreadAlerts(withNewError, initial.latest), {
    count: 1,
    severity: 'red',
    latest: { id: 'a3', time: '2026-12-25T00:03:00Z' },
  })
})

test('resolveUnreadAlerts falls back to seen.time when seen.id rotates out of ring buffer', () => {
  const rotated = [
    { id: 'a11', time: '2026-12-25T00:11:00Z', code: 'old_warn', message: '已读时间内', level: 'warn' },
    { id: 'a12', time: '2026-12-25T00:12:00Z', code: 'same_time_warn', message: '边界时间', level: 'warn' },
    { id: 'a13', time: '2026-12-25T00:13:00Z', code: 'new_warn', message: '新警告', level: 'warn' },
    { id: 'a14', time: 'not-a-valid-date', code: 'bad_ts_err', message: '时间未知', level: 'error' },
  ]
  const res = resolveUnreadAlerts(rotated, { id: 'a1', time: '2026-12-25T00:12:00Z' })
  assert.deepEqual(res, {
    count: 2,
    severity: 'red',
    latest: { id: 'a14', time: 'not-a-valid-date' },
  })
})

test('resolveUnreadAlerts prefers matching seen.id over seen.time and ignores empty seen.id', () => {
  // Simulate NTP clock jumping backward after a2 was recorded
  const alerts = [
    { id: 'a1', time: '2026-12-25T10:00:00Z', code: 'old_err', message: '旧错误', level: 'error' },
    { id: 'a2', time: '2026-12-25T10:05:00Z', code: 'old_warn', message: '旧警告', level: 'warn' },
    { id: 'a3', time: '2026-12-25T09:00:00Z', code: 'new_warn', message: '校时后新警告', level: 'warn' },
  ]
  assert.deepEqual(
    resolveUnreadAlerts(alerts, { id: 'a2', time: '2026-12-25T10:05:00Z' }),
    {
      count: 1,
      severity: 'amber',
      latest: { id: 'a3', time: '2026-12-25T09:00:00Z' },
    },
  )

  const emptyIdAlerts = [
    { id: '', time: '2026-12-25T00:01:00Z', code: 'w1', message: '警告', level: 'warn' },
  ]
  assert.deepEqual(resolveUnreadAlerts(emptyIdAlerts, { id: '' }), {
    count: 1,
    severity: 'amber',
    latest: { time: '2026-12-25T00:01:00Z' },
  })
})
