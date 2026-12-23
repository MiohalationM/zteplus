import assert from 'node:assert/strict'
import test from 'node:test'
import { networkRows } from '../src/network-summary.ts'

test('network summary separates absent sources, negative readings and triage signals', () => {
  const unknown = networkRows({}).flat().join(' ')
  assert.match(unknown, /IPv4 未知 · IPv6 未知/)
  assert.doesNotMatch(unknown, /建议核对|离线|耗尽|已通过/)
  const rows = networkRows({
    ipv4_default_route: true, ipv6_default_route: false, ipv6: { global: true },
    dhcp: {configured_ranges: 1, range_addresses: 8, observed_in_ranges: 0},
    station_links: {sampled: 2, carrier: 0}, clock: {clamped: true, sntp_applied: false},
  }).flat().join(' ')
  for (const s of ['IPv4 有 · IPv6 未见', '建议核对', '主机表地址 0 个', '有链路 0/2', '尚未确认同步'])
    assert.ok(rows.includes(s))
  assert.doesNotMatch(rows, /剩余|离线|耗尽/)
})

test('clipboard projection never serializes extra keys, unknown bands or invalid numbers', () => {
  const text = networkRows({ extra: 'private', clock: {error:'private'},
    band_quality:[{band:'private', stations:1, weak_rssi: 1, rssi_samples:1, snr_samples:0, min_rx_mbps:12, min_tx_mbps:'private'}],
  }).flat().join(' ')
  assert.match(text, /频段未知.*弱信号 1\/1.*低信噪比 未知.*12.0\/—/)
  assert.doesNotMatch(text,/private|undefined|NaN/)
})
