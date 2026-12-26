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

// MAC only. An offline device can share its last lease with a new client.
export function rateRule(state: QoSState | undefined, mac: string) {
  return Array.isArray(state?.devices)
    ? state.devices.find((r) => typeof r?.mac === 'string' && r.mac.toLowerCase() === mac.toLowerCase())
    : undefined
}

export const hasLimits = (r?: DeviceLimit) => !!(r?.up_limit_mbps || r?.down_limit_mbps || r?.tcp_limit)

// Keep client identifiers out of request URLs and access logs.
export const deviceFrame = (mac: string) => '/api/v1/rpkg-ui/smart-qos/#mac=' + encodeURIComponent(mac)
