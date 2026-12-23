import assert from 'node:assert/strict'
import test from 'node:test'
import { cpuAllowance, cpuList } from '../src/cpu.ts'
import { autoDecision, upstreamIssue, upstreamStatus } from '../src/dns-health.ts'

test('CPU projection distinguishes the online set from each allowed thread mask', () => {
  assert.deepEqual(cpuList('0-1'), { count: 2, text: '2 核 · CPU 0-1' })
  assert.equal(cpuList('0,2-3,6').count, 4)
  assert.deepEqual(cpuAllowance('0', '0-1'), { text: '1 核 · CPU 0', limited: true })
  assert.equal(cpuAllowance('0-1', '0-1').limited, false)
  assert.equal(cpuAllowance('2', undefined).limited, false)
  assert.deepEqual(cpuAllowance(undefined, '0-1'), { text: '未读取到', limited: false })
  for (const raw of ['', '01', '-1', '+0', '0-4096', '1,0', '2-2', '1,1', '3-2', '0-2,2', '1foo']) {
    assert.equal(cpuList(raw), undefined)
  }
})

test('DNS recent failures and manual samples cannot be mislabeled as healthy live queries', () => {
  const quiet = { queries: 0, errors: 0, consecutive_fails: 0, tripped: false }
  assert.equal(upstreamStatus(false, quiet, true).label, '已停用')
  assert.equal(upstreamStatus(true, quiet).label, '等待查询')
  assert.equal(upstreamStatus(true, quiet, true).label, '已测通')
  assert.equal(upstreamStatus(true, { ...quiet, queries: 5 }).label, '正常')
  const flaky = { ...quiet, queries: 5, errors: 2, consecutive_fails: 1 }
  assert.equal(upstreamStatus(true, flaky, true).label, '近期失败')
  assert.equal(upstreamStatus(true, { ...flaky, errors: 5 }).label, '持续失败')
  assert.equal(upstreamStatus(true, { ...flaky, tripped: true }).label, '异常冷却')
})

test('upstream diagnostics keep server cooldown and never echo raw resolver error text', () => {
  const h = {
    queries: 8, errors: 3, consecutive_fails: 3, tripped: true,
    cooldown_until: '2026-03-01T04:05:00Z', last_ok: '2026-03-01T04:04:00Z',
  }
  for (const [error, label] of [
    ['TLS certificate', '加密连接异常'], ['context deadline exceeded', '响应超时'],
    ['connection refused', '连接被拒绝'], ['no route to host', '网络不可达'], ['other', '查询失败'],
  ]) {
    const issue = upstreamIssue({ ...h, last_error: error + ' /fixture?x=sample' })
    assert.deepEqual(issue, { message: label + ' · 连续 3 次', lastOK: h.last_ok, until: h.cooldown_until })
  }
  assert.equal(upstreamIssue({ ...h, tripped: false }).until, undefined)
  assert.equal(upstreamIssue({ ...h, tripped: false, consecutive_fails: 0 }), undefined)
})

test('automatic selection shows the host decision and next run, including skips without a new probe', () => {
  const base = {
    config: { auto_probe_hours: 6, auto_apply: true, upstreams: [{}] },
    next_auto_probe_at: '2026-03-01T04:05:00Z',
    last_auto_apply_status: 'skipped',
    last_auto_apply_summary: '当前处于安全模式或配置恢复中，已跳过检测',
  }
  const decision = autoDecision(base)
  assert.equal(decision.summary, base.last_auto_apply_summary)
  assert.equal(decision.label, '已跳过')
  assert.equal(decision.next, base.next_auto_probe_at)
  assert.equal(autoDecision({ ...base, config: { ...base.config, auto_probe_hours: 0 } }).next, undefined)
  assert.equal(autoDecision({ ...base, auto_probe_running: true }).next, undefined)
  assert.match(autoDecision({ ...base, config: { ...base.config, upstreams: [] } }).mode, /原厂/)
  assert.match(autoDecision({ ...base, config: { ...base.config, auto_apply: false } }).mode, /只测速/)
  assert.equal(autoDecision({ ...base, last_auto_apply_status: 'applied' }).label, '已切换上游')
  assert.equal(autoDecision({ ...base, last_auto_apply_status: 'kept' }).label, '保留原配置')
  const failed = autoDecision({ ...base, last_auto_apply_status: 'failed', last_auto_apply_summary: '自动应用失败，已回滚原配置：sensitive-context' })
  assert.doesNotMatch(failed.summary, /sensitive-context/)
})
