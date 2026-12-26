import assert from 'node:assert/strict'
import test from 'node:test'
import {
  dualWanModeLabel,
  projectLiveWanPoints,
  wanRoleLabel,
  wanSharePercent,
  wanTrafficBytes,
  wanTrafficShares,
  wanUploadRatio,
} from '../src/dualwan.ts'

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

test('wanTrafficBytes and wanTrafficShares split total and daily bytes cleanly', () => {
  const ifaces = [
    {
      id: 'wan1',
      rx_bytes_total: 600,
      tx_bytes_total: 400,
      daily_rx_bytes: 100,
      daily_tx_bytes: 200,
    },
    {
      id: 'wan2',
      rx_bytes_total: 300,
      tx_bytes_total: 200,
      daily_rx_bytes: 50,
      daily_tx_bytes: 50,
    },
  ]
  assert.deepEqual(wanTrafficBytes(ifaces[0], 'total'), { rx: 600, tx: 400, total: 1000 })
  assert.deepEqual(wanTrafficBytes(ifaces[0], 'daily'), { rx: 100, tx: 200, total: 300 })

  const totalShares = wanTrafficShares(ifaces, 'total')
  assert.equal(totalShares.wan1, 67)
  assert.equal(totalShares.wan2, 33)
  assert.equal(totalShares.wan1 + totalShares.wan2, 100)

  const dailyShares = wanTrafficShares(ifaces, 'daily')
  assert.equal(dailyShares.wan1, 75)
  assert.equal(dailyShares.wan2, 25)

  const idle = wanTrafficShares(
    [
      { id: 'wan1', rx_bytes_total: 0, tx_bytes_total: 0, daily_rx_bytes: 0, daily_tx_bytes: 0 },
      { id: 'wan2', rx_bytes_total: 0, tx_bytes_total: 0, daily_rx_bytes: 0, daily_tx_bytes: 0 },
    ],
    'total',
  )
  assert.deepEqual(idle, { wan1: 0, wan2: 0 })
})

test('wanRoleLabel and wanUploadRatio handle edge cases', () => {
  assert.equal(wanRoleLabel('primary', 'load_balance'), '主线')
  assert.equal(wanRoleLabel('secondary', 'load_balance'), '副线')
  assert.equal(wanRoleLabel('secondary', 'policy_bind'), '分流')
  assert.equal(wanRoleLabel('secondary', 'failover'), '备线')
  assert.equal(wanRoleLabel(undefined, 'failover'), '')

  assert.equal(wanUploadRatio(0, 0), null)
  assert.equal(wanUploadRatio(0, 1024), Infinity)
  assert.equal(wanUploadRatio(1000, 2250), 2.25)
})
