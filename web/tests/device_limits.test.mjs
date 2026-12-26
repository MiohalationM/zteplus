import test from 'node:test'
import assert from 'node:assert/strict'
import { deviceFrame, hasLimits, rateRule } from '../src/deviceLimits.ts'

const mac = '02:00:00:00:00:ab'
const rule = { mac: mac.toUpperCase(), ip: '192.168.1.10', tcp_limit: 128 }

test('links device limits only to the same MAC, even after a lease changes owner', () => {
  const state = { devices: [rule] }
  assert.equal(rateRule(state, mac), rule)
  assert.equal(rateRule(state, '02:00:00:00:00:cd'), undefined)
  assert.equal(hasLimits(rateRule(undefined, mac)), false)
  assert.equal(hasLimits(rateRule({ devices: null }, mac)), false)
  assert.equal(hasLimits(rule), true)
  assert.equal(hasLimits({ down_limit_mbps: 12 }), true)
  assert.equal(hasLimits({ up_limit_mbps: 4 }), true)
  assert.equal(hasLimits({ tcp_limit: 0, up_limit_mbps: 0, down_limit_mbps: 0 }), false)
})

test('passes a single client to the local plugin without putting its MAC in a request path', () => {
  const frame = new URL(deviceFrame(mac), 'http://localhost')
  assert.equal(frame.pathname + frame.search, '/api/v1/rpkg-ui/smart-qos/')
  assert.equal(new URLSearchParams(frame.hash.slice(1)).get('mac'), mac)
})
