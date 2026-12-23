import test from 'node:test'
import assert from 'node:assert/strict'
import { deliveryLabel, formatAutomationTargetLabel, nextDaily } from '../src/automation.ts'
import { accessResult } from '../src/model.ts'

test('show actual delivery and schedule instead of assuming plugin consumption', () => {
  assert.equal(deliveryLabel('deliver', 'success'), '已写入最新事件')
  assert.equal(deliveryLabel('deliver', 'skipped'), '已跳过')
  assert.equal(deliveryLabel('deliver', 'failed'), '未执行成功')
  assert.equal(nextDaily('00:10', Date.parse('2032-12-31T23:59:00Z') / 1000).toISOString(), '2033-01-01T00:10:00.000Z')
})

test('formatAutomationTargetLabel handles optional name and missing publisher safely', () => {
  assert.equal(formatAutomationTargetLabel({ target: 't1', id: 'demo' }), 'demo')
  assert.equal(formatAutomationTargetLabel({ target: 't2', id: 'demo', name: '演示插件' }), '演示插件 (demo)')
  assert.equal(
    formatAutomationTargetLabel({ target: 't3', id: 'demo', name: '已签名插件', revision: 2, publisher: undefined }),
    '已签名插件 (demo)',
  )
})

test('report partial dual stack access results accurately', () => {
  const d = { internet_paused: true, access_ipv4: 'applied' }
  assert.match(accessResult({ ...d, access_ipv6: 'failed' }), /IPv6 同步失败/)
  assert.match(accessResult(d), /未知/)
  assert.equal(accessResult({ ...d, access_ipv6: 'applied' }), '已暂停上网')
  assert.match(accessResult({ ...d, internet_paused: false, access_ipv6: 'unavailable' }), /IPv4 已恢复，IPv6 工具不可用/)
})
