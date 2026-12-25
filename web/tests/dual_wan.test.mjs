import assert from 'node:assert/strict'
import test from 'node:test'
import { dualWanModeLabel, projectLiveWanPoints, wanSharePercent } from '../src/dualwan.ts'

test('dualWanModeLabel formats stock dual-WAN modes clearly', () => {
  assert.equal(dualWanModeLabel(undefined), '')
  assert.equal(dualWanModeLabel({ enabled: false, mode: 'failover' }), '')
  assert.equal(dualWanModeLabel({ enabled: true, mode: 'load_balance', ratio: '2:1' }), '双 WAN · 负载均衡 2:1')
  assert.equal(
    dualWanModeLabel({ enabled: true, mode: 'policy_bind', bound_ips: ['192.0.2.10', '192.0.2.11'] }),
    '双 WAN · 策略分流（2 设备）',
  )
  assert.equal(dualWanModeLabel({ enabled: true, mode: 'failover' }), '双 WAN · 主备')
})

test('wanSharePercent clamps safely for idle and active links', () => {
  assert.equal(wanSharePercent({ rx_bps: 0, tx_bps: 0 }, 0), 0)
  assert.equal(wanSharePercent({ rx_bps: 750, tx_bps: 0 }, 1000), 75)
  assert.equal(wanSharePercent({ rx_bps: 1500, tx_bps: 0 }, 1000), 100)
})

test('projectLiveWanPoints supports aggregate, compare, and single-WAN views', () => {
  const history = [
    {
      time: '2026-12-25T12:00:00Z',
      rx_bps: 1200,
      tx_bps: 300,
      wans: [
        { id: 'wan1', iface: 'ppp0', up: true, rx_bps: 800, tx_bps: 200 },
        { id: 'wan2', iface: 'nbif1', up: true, rx_bps: 400, tx_bps: 100 },
      ],
    },
  ]
  assert.deepEqual(projectLiveWanPoints(history, 'all', ['wan1', 'wan2'], 'rx_bps'), history)
  assert.deepEqual(projectLiveWanPoints(history, 'compare', ['wan1', 'wan2'], 'rx_bps'), [
    { time: '2026-12-25T12:00:00Z', rx_bps: 800, tx_bps: 400 },
  ])
  assert.deepEqual(projectLiveWanPoints(history, 'compare', ['wan1', 'wan2'], 'tx_bps'), [
    { time: '2026-12-25T12:00:00Z', rx_bps: 200, tx_bps: 100 },
  ])
  assert.deepEqual(projectLiveWanPoints(history, 'wan2', ['wan1', 'wan2'], 'rx_bps'), [
    { time: '2026-12-25T12:00:00Z', rx_bps: 400, tx_bps: 100 },
  ])
})
