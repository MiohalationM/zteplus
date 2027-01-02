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

function persistMode(value: ThemeMode) {
  try {
    if (value === 'system') localStorage.removeItem(storageKey)
    else localStorage.setItem(storageKey, value)
  } catch {
    /* The in-memory preference still works when storage is disabled. */
  }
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
let transitionTimer = 0
let fadeTimer = 0

function clearTransition(active?: ViewTransition) {
  if (active && transition !== active) return
  clearTimeout(transitionTimer)
  transitionTimer = 0
  transition = undefined
}

function cancelActiveTransition() {
  if (!transition) return
  const active = transition
  clearTransition(active)
  try {
    active.skipTransition?.()
  } catch {
    /* ignore */
  }
}

function finishTransition(active: ViewTransition) {
  if (transition !== active) return
  clearTransition(active)
  if (document.documentElement.dataset.theme !== resolvedTheme()) {
    applyTheme(mode)
  }
}

function themeState() {
  const current = resolvedTheme()
  const system = resolvedTheme('system')
  // Every click on the quick toggle visibly flips between light and dark;
  // matching the OS preference returns cleanly to automatic system tracking.
  const target: keyof typeof colors = current === 'dark' ? 'light' : 'dark'
  const next: ThemeMode = target === system ? 'system' : target
  return { mode, current, next, target }
}

export function setThemeMode(next: ThemeMode) {
  if (next !== 'system' && next !== 'light' && next !== 'dark') return
  cancelActiveTransition()
  mode = next
  persistMode(mode)
  applyTheme(mode)
}

export function cycleTheme(button: HTMLElement) {
  mode = themeState().next
  persistMode(mode)
  if (transition) {
    // Immediately cancel any still-running reveal so rapid clicks always switch right away.
    cancelActiveTransition()
    applyTheme(mode)
    return
  }
  renderTheme(button)
}

function renderTheme(button: HTMLElement) {
  const root = document.documentElement
  const animate = root.dataset.theme !== resolvedTheme() && !matchMedia('(prefers-reduced-motion: reduce)').matches
  if (animate && typeof document.startViewTransition === 'function') {
    const rect = button.getBoundingClientRect()
    const x = rect.left + rect.width / 2
    const y = rect.top + rect.height / 2
    const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))
    root.style.setProperty('--origin', `${x}px ${y}px`)
    root.style.setProperty('--reveal-radius', `${Math.ceil(radius)}px`)
    let active: ViewTransition
    try {
      active = document.startViewTransition(() => {
        applyTheme(mode)
      })
    } catch {
      applyTheme(mode)
      return
    }
    transition = active
    transitionTimer = window.setTimeout(() => {
      if (transition !== active) return
      try {
        active.skipTransition?.()
      } catch {
        /* ignore */
      }
      finishTransition(active)
    }, 900)
    void active.ready.catch(() => {})
    void active.finished.then(
      () => finishTransition(active),
      () => finishTransition(active),
    )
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
