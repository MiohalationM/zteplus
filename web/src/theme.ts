import { useEffect, useState } from 'preact/hooks'
import { applyAppearanceToDocument, getAppearance } from './appearance'

export type ThemeMode = 'system' | 'light' | 'dark'

const storageKey = 'zteplus-theme'
const colors = { light: '#f1f2f4', dark: '#111214' } as const
const scheme = window.matchMedia('(prefers-color-scheme: dark)')

function stored(): ThemeMode {
  try {
    const value = localStorage.getItem(storageKey)
    if (value === 'light' || value === 'dark') return value
  } catch (error) {
    /* storage can be unavailable in private contexts */
  }
  return 'system'
}

let mode = stored()
const listeners = new Set<() => void>()

function resolvedTheme(value: ThemeMode = mode): keyof typeof colors {
  return value === 'system' ? (scheme.matches ? 'dark' : 'light') : value
}

function syncColorMeta() {
  const dark = resolvedTheme() === 'dark'
  document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]').forEach((meta) => {
    if (mode === 'system') {
      const own = meta.dataset.scheme === 'dark' ? 'dark' : 'light'
      meta.setAttribute('media', `(prefers-color-scheme: ${own})`)
      meta.setAttribute('content', colors[own])
    } else {
      meta.removeAttribute('media')
      meta.setAttribute('content', colors[dark ? 'dark' : 'light'])
    }
  })
}

function applyTheme(value: ThemeMode) {
  mode = value
  const resolved = resolvedTheme()
  document.documentElement.dataset.theme = resolved
  applyAppearanceToDocument(getAppearance(), resolved)
  syncColorMeta()
  listeners.forEach((listener) => listener())
}

let transition: ViewTransition | undefined
let pendingButton: HTMLElement | undefined
let fadeTimer = 0

function themeState() {
  const system = resolvedTheme('system')
  // From automatic mode, the first tap should always change the visible theme.
  let next: ThemeMode = system
  if (mode === 'system') next = system === 'dark' ? 'light' : 'dark'
  else if (mode === system) next = 'system'
  return { mode, current: resolvedTheme(), next }
}

export function setThemeMode(next: ThemeMode) {
  if (next !== 'system' && next !== 'light' && next !== 'dark') return
  mode = next
  try {
    if (mode === 'system') localStorage.removeItem(storageKey)
    else localStorage.setItem(storageKey, mode)
  } catch {
    /* ignore storage restrictions */
  }
  applyTheme(mode)
}

export function cycleTheme(button: HTMLElement) {
  mode = themeState().next
  try {
    localStorage.setItem(storageKey, mode)
  } catch {
    // The in-memory preference still works when storage is disabled.
  }
  if (transition) {
    // Let the reveal finish instead of exposing its entire destination in one frame.
    const rerender = document.documentElement.dataset.theme !== resolvedTheme()
    pendingButton = rerender ? button : undefined
    if (rerender) {
      void transition.ready.then(() => {
        const reveal = document.getAnimations().find(a => a instanceof CSSAnimation && a.animationName === 'reveal')
        reveal?.updatePlaybackRate(3)
      }, () => {})
    }
    return
  }
  renderTheme(button)
}

function renderTheme(button: HTMLElement) {
  const root = document.documentElement
  const animate = root.dataset.theme !== resolvedTheme() && !matchMedia('(prefers-reduced-motion: reduce)').matches
  if (animate && document.startViewTransition) {
    const rect = button.getBoundingClientRect()
    const x = rect.left + rect.width / 2
    const y = rect.top + rect.height / 2
    const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))
    root.style.setProperty('--origin', `${x}px ${y}px`)
    root.style.setProperty('--reveal-radius', `${Math.ceil(radius)}px`)
    transition = document.startViewTransition(() => {
      // Taps before capture already contribute to this snapshot.
      pendingButton = undefined
      applyTheme(mode)
    })
    void transition.ready.catch(() => {})
    void transition.finished.then(() => {
      transition = undefined
      const pending = pendingButton
      pendingButton = undefined
      if (pending) {
        if (root.dataset.theme !== resolvedTheme()) renderTheme(pending)
        else applyTheme(mode)
      }
    })
    return
  }
  if (animate) {
    clearTimeout(fadeTimer)
    root.classList.add('theme-fade')
    fadeTimer = window.setTimeout(() => root.classList.remove('theme-fade'), 320)
  }
  applyTheme(mode)
}

export function useTheme() {
  const [current, update] = useState(themeState)
  useEffect(() => {
    const sync = () => update(themeState())
    listeners.add(sync)
    return () => {
      listeners.delete(sync)
    }
  }, [])
  return current
}

applyTheme(mode)
scheme.addEventListener('change', () => applyTheme(mode))
window.addEventListener('storage', (event) => {
  if (event.key === storageKey || event.key === null) applyTheme(stored())
})
