// Client-side console view preferences stored in browser localStorage.
// Kept free of Preact imports so pure helpers can be unit-tested directly
// with `node --test`.

import type { Status } from './model'

export const MINIMAL_VIEW_STORAGE_KEY = 'zteplus-minimal-view'

export const ENHANCEMENT_PAGES: readonly string[] = ['adblock', 'remote', 'network', 'plugins']
const ENHANCEMENT_SET = new Set<string>(ENHANCEMENT_PAGES)

export const MINIMAL_MOBILE_PAGES: readonly string[] = ['home', 'devices', 'traffic', 'system']

const listeners = new Set<() => void>()

function readStoredMinimalView(): boolean {
  if (typeof localStorage === 'undefined') return false
  try {
    return localStorage.getItem(MINIMAL_VIEW_STORAGE_KEY) === '1'
  } catch {
    /* storage can be unavailable in private browsing contexts */
  }
  return false
}

let currentMinimalView: boolean = readStoredMinimalView()

export function getMinimalView(): boolean {
  return currentMinimalView
}

export function setMinimalView(next: boolean) {
  const normalized = Boolean(next)
  if (normalized === currentMinimalView) return
  currentMinimalView = normalized
  if (typeof localStorage !== 'undefined') {
    try {
      if (normalized) localStorage.setItem(MINIMAL_VIEW_STORAGE_KEY, '1')
      else localStorage.removeItem(MINIMAL_VIEW_STORAGE_KEY)
    } catch {
      /* in-memory preference still applies when storage is disabled */
    }
  }
  listeners.forEach((listener) => listener())
}

export function subscribeMinimalView(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('storage', (event) => {
    if (event.key === MINIMAL_VIEW_STORAGE_KEY || event.key === null) {
      const next = readStoredMinimalView()
      if (next !== currentMinimalView) {
        currentMinimalView = next
        listeners.forEach((listener) => listener())
      }
    }
  })
}

export function isHiddenInMinimalView(page: string): boolean {
  return page !== 'system' && ENHANCEMENT_SET.has(page)
}

export function resolveNavGroups<T extends string>(
  groups: readonly (readonly T[])[],
  minimal: boolean,
): { index: number; items: T[] }[] {
  const out: { index: number; items: T[] }[] = []
  for (let i = 0; i < groups.length; i++) {
    const items = minimal ? groups[i].filter((p) => !isHiddenInMinimalView(p)) : [...groups[i]]
    if (items.length > 0) out.push({ index: i, items })
  }
  return out
}

export function resolveMobilePages<T extends string>(defaultPages: readonly T[], minimal: boolean): readonly T[] {
  if (!minimal) return defaultPages
  return MINIMAL_MOBILE_PAGES as unknown as readonly T[]
}

export function resolveMorePages<T extends string>(
  moreOrder: readonly T[],
  visibleMobilePages: readonly T[],
  minimal: boolean,
): T[] {
  const inDock = new Set<string>(visibleMobilePages)
  return moreOrder.filter((p) => !inDock.has(p) && (!minimal || !isHiddenInMinimalView(p)))
}

export interface ActiveHiddenFeature {
  id: string
  label: string
  href: string
}

export function detectActiveHiddenFeatures(
  status?: Pick<Status, 'dns_capture_active' | 'adblock' | 'plugins' | 'stewards' | 'safe_mode'> | null,
): ActiveHiddenFeature[] {
  if (!status) return []
  const items: ActiveHiddenFeature[] = []

  const dnsCapture = !status.safe_mode && Boolean(
    status.dns_capture_active || status.adblock?.capture_active || status.adblock?.real_running,
  )
  const adblockEnabled = Boolean(status.adblock?.enabled)
  if (dnsCapture && adblockEnabled) {
    items.push({ id: 'dns-adblock', label: '本地 DNS 接管与域名过滤', href: '/adblock' })
  } else if (dnsCapture) {
    items.push({ id: 'dns', label: '本地 DNS 接管', href: '/adblock?tab=dns' })
  } else if (adblockEnabled) {
    items.push({ id: 'adblock', label: '域名过滤', href: '/adblock' })
  }

  const runningPlugins = status.plugins?.running ?? 0
  if (runningPlugins > 0) {
    items.push({ id: 'plugins', label: `扩展插件（${runningPlugins} 个运行中）`, href: '/plugins' })
  }

  const ipv6Active = status.stewards?.some((s) => s.id === 'ipv6-guard' && s.enabled && s.state === 'active')
  if (ipv6Active) {
    items.push({ id: 'ipv6-guard', label: 'IPv6 防火墙放行', href: '/network' })
  }

  return items
}
