import type { Device } from './model'
import type { PluginItem } from './rpkg'

export type DeviceLimit = {
  mac: string
  enabled: boolean
  up_limit_mbps: number
  down_limit_mbps: number
  tcp_limit?: number
  tcp_limit_state: 'watching' | 'limited' | 'waiting' | 'inactive' | 'unavailable' | 'unlimited'
}

export type QoSState = {
  active: boolean
  paused: boolean
  mode: 'upload_only' | 'both' | 'tcp_only'
  devices: DeviceLimit[]
  wan?: string
}

export type DevicePluginAction = {
  id: string
  name: string
  label: string
  path: string
  webUIPath: string
}

// MAC only. An offline device can share its last lease with a new client.
export function rateRule(state: QoSState | undefined, mac: string) {
  return Array.isArray(state?.devices)
    ? state.devices.find((r) => typeof r?.mac === 'string' && r.mac.toLowerCase() === mac.toLowerCase())
    : undefined
}

export const hasLimits = (r?: DeviceLimit) => !!(r?.up_limit_mbps || r?.down_limit_mbps || r?.tcp_limit)

// Keep client identifiers out of request URLs and access logs.
export const deviceFrame = (mac: string) => '/api/v1/rpkg-ui/smart-qos/#mac=' + encodeURIComponent(mac)

// Collect declarative `web_ui.device_action` slots from running services and installed static pages.
// Excludes `smart-qos` because the Devices page already renders its richer QoS entry when installed.
export function collectDeviceActions(items: readonly PluginItem[] | undefined): DevicePluginAction[] {
  if (!Array.isArray(items)) return []
  const out: DevicePluginAction[] = []
  for (const item of items) {
    if (!item || (!item.running && item.manifest?.kind !== 'page') || item.id === 'smart-qos' || !item.web_ui_path) continue
    const spec = item.manifest?.web_ui?.device_action
    const label = spec?.label?.trim()
    if (!label) continue
    const rawPath = (spec?.path || '/#mac={mac}').trim()
    if (
      !rawPath ||
      (!rawPath.startsWith('/') && !rawPath.startsWith('#')) ||
      rawPath.startsWith('//') ||
      rawPath.includes('..') ||
      rawPath.includes('://') ||
      rawPath.includes('\\') ||
      /\s/.test(rawPath)
    ) {
      continue
    }
    out.push({
      id: item.id,
      name: item.manifest.name || item.id,
      label,
      path: rawPath,
      webUIPath: item.web_ui_path,
    })
  }
  return out
}

export function deviceActionURL(
  action: Pick<DevicePluginAction, 'webUIPath' | 'path'>,
  device: Pick<Device, 'mac' | 'ip' | 'alias' | 'hostname'>,
): string {
  const base = action.webUIPath.replace(/\/+$/, '')
  if (!base.startsWith('/api/v1/rpkg-ui/')) return ''
  const rendered = action.path
    .replaceAll('{mac}', encodeURIComponent(device.mac || ''))
    .replaceAll('{ip}', encodeURIComponent(device.ip || ''))
    .replaceAll('{name}', encodeURIComponent(device.alias || device.hostname || device.mac || ''))
  return rendered.startsWith('#') ? `${base}/${rendered}` : `${base}${rendered}`
}
