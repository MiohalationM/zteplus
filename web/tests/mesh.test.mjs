import assert from 'node:assert/strict'
import test from 'node:test'
import { computeMiniDeviceLimit, formatMeshBackhaul, formatMeshSpeed, formatMeshSummary, meshAdminURL } from '../src/mesh.ts'

test('formatMeshSpeed formats Mbps and Gbps cleanly', () => {
  assert.equal(formatMeshSpeed(0), '')
  assert.equal(formatMeshSpeed(1000), '1G')
  assert.equal(formatMeshSpeed(2500), '2.5G')
  assert.equal(formatMeshSpeed(1201), '1.2G')
  assert.equal(formatMeshSpeed(866), '866M')
})

test('formatMeshBackhaul describes wired, wireless, and offline sub-routers', () => {
  assert.equal(
    formatMeshBackhaul({ online: true, backhaul: 'wired', port_label: 'LAN4', link_mbps: 2500, name: 'BE6800' }),
    '有线 · LAN4 · 2.5G',
  )
  assert.equal(
    formatMeshBackhaul({ online: true, backhaul: 'wireless', band: '5G', rssi_dbm: -58, link_mbps: 1201, name: 'BE3600' }),
    '无线 5G · -58 dBm · 1.2G',
  )
  assert.equal(
    formatMeshBackhaul({ online: false, backhaul: 'wired', model: 'ZXSLC SR7100', name: '书房路由' }),
    '已离线 · ZXSLC SR7100',
  )
})

test('formatMeshSummary reflects all-online and partial-offline states', () => {
  assert.deepEqual(formatMeshSummary({ enabled: true, online_count: 2, total_count: 2 }), { text: '2 台在线', tone: 'ok' })
  assert.deepEqual(formatMeshSummary({ enabled: true, online_count: 1, total_count: 2 }), { text: '1/2 在线', tone: 'warn' })
  assert.deepEqual(formatMeshSummary(undefined), { text: '', tone: 'muted' })
})

test('meshAdminURL only allows valid non-loopback IPv4 addresses', () => {
  assert.equal(meshAdminURL('192.0.2.12'), 'http://192.0.2.12/')
  assert.equal(meshAdminURL('127.0.0.1'), '')
  assert.equal(meshAdminURL('0.0.0.0'), '')
  assert.equal(meshAdminURL('javascript:alert(1)'), '')
  assert.equal(meshAdminURL('192.0.2.999'), '')
})

test('computeMiniDeviceLimit adapts row count to right-column natural height without exceeding bounds', () => {
  assert.equal(computeMiniDeviceLimit(410, 158, 65), 5)
  assert.equal(computeMiniDeviceLimit(565, 158, 65), 6)
  assert.equal(computeMiniDeviceLimit(630, 158, 65), 7)
  assert.equal(computeMiniDeviceLimit(1200, 158, 65), 10)
  assert.equal(computeMiniDeviceLimit(0, 158, 65), 5)
})
