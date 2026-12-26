import test from 'node:test'
import assert from 'node:assert/strict'
import { collectDeviceActions, deviceActionURL, deviceFrame, hasLimits, rateRule } from '../src/deviceLimits.ts'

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

test('collectDeviceActions exposes declarative web_ui.device_action slots only for running plugins', () => {
  const items = [
    {
      id: 'smart-qos',
      running: true,
      web_ui_path: '/api/v1/rpkg-ui/smart-qos/',
      manifest: { name: '智能流控', web_ui: { device_action: { label: '限速与连接' } } },
    },
    {
      id: 'home-dns',
      running: false,
      web_ui_path: '/api/v1/rpkg-ui/home-dns/',
      manifest: { name: '内网域名', web_ui: { device_action: { label: '分配域名' } } },
    },
    {
      id: 'custom-ctrl',
      running: true,
      web_ui_path: '/api/v1/rpkg-ui/custom-ctrl/',
      manifest: { name: '自定义插件', web_ui: { device_action: { label: '设备规则', path: '#mac={mac}&ip={ip}' } } },
    },
    {
      id: 'bad-path',
      running: true,
      web_ui_path: '/api/v1/rpkg-ui/bad-path/',
      manifest: { name: 'Bad', web_ui: { device_action: { label: 'Bad', path: '//evil.test/x' } } },
    },
  ]
  const actions = collectDeviceActions(items)
  assert.equal(actions.length, 1)
  assert.equal(actions[0].id, 'custom-ctrl')
  assert.equal(actions[0].label, '设备规则')

  const url = deviceActionURL(actions[0], { mac, ip: '192.168.5.42', alias: '客厅电视', hostname: 'tv' })
  assert.equal(url, `/api/v1/rpkg-ui/custom-ctrl/#mac=${encodeURIComponent(mac)}&ip=192.168.5.42`)
  assert.equal(deviceActionURL({ webUIPath: '/other/path/', path: '/#mac={mac}' }, { mac, ip: '', alias: '', hostname: '' }), '')
})

test('installed static pages expose device actions without a service process', () => {
  const item = { id: 'notes', running: false, web_ui_path: '/api/v1/rpkg-ui/notes/',
    manifest: { kind: 'page', web_ui: { device_action: { label: '备注' } } } }
  assert.equal(collectDeviceActions([item])[0].label, '备注')
  assert.deepEqual(collectDeviceActions([{ ...item, web_ui_path: '' }]), [])
})
