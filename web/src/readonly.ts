export const ALLOW_UPDATE_ATTR = 'data-allow-during-update'

export interface ElementLike {
  closest?: (selector: string) => ElementLike | null
  parentElement?: ElementLike | null
}

const MUTATING_SELECTOR =
  'button, input, select, textarea, .toggle, .drop, [role="button"], label:has(> input[type="checkbox"]:not([role="switch"]))'

const NAV_KEYS = new Set([
  'Tab',
  'Escape',
  'ArrowUp',
  'ArrowDown',
  'ArrowLeft',
  'ArrowRight',
  'Home',
  'End',
  'PageUp',
  'PageDown',
  'Shift',
  'Control',
  'Alt',
  'Meta',
])

/**
 * Reports whether an event target inside `.update-readonly` belongs to a
 * view-only / navigation / explicitly-allowed control during upgrade trial.
 */
export function isAllowedDuringUpdate(target: ElementLike | null | undefined): boolean {
  const el = target && typeof target.closest === 'function' ? target : target?.parentElement
  if (!el || typeof el.closest !== 'function') return true
  if (el.closest(`[${ALLOW_UPDATE_ATTR}="true"]`)) return true
  if (el.closest('a[href]')) return true
  if (el.closest('summary')) return true
  if (el.closest('.copy-btn')) return true
  if (el.closest('.tabs:not([role="radiogroup"]) > button')) return true
  if (el.closest('.filter-chips:not([role="radiogroup"]) > .filter-chip')) return true
  return !el.closest(MUTATING_SELECTOR)
}

export interface ReadonlyEventLike {
  target: EventTarget | ElementLike | null
  type?: string
  key?: string
  ctrlKey?: boolean
  metaKey?: boolean
  preventDefault: () => void
  stopPropagation: () => void
}

/**
 * Capture-phase guard for the `.update-readonly` workspace container.
 * Returns true if the event was intercepted and blocked.
 */
export function guardUpdateReadonlyEvent(event: ReadonlyEventLike): boolean {
  const target = event.target as ElementLike | null
  if (isAllowedDuringUpdate(target)) return false
  if (event.type === 'keydown') {
    const key = event.key || ''
    if (NAV_KEYS.has(key)) return false
    if ((event.ctrlKey || event.metaKey) && (key.toLowerCase() === 'c' || key.toLowerCase() === 'a')) {
      return false
    }
  }
  event.preventDefault()
  event.stopPropagation()
  return true
}

/**
 * Parses an HTTP error response body from `/api/v1/*`, supporting both
 * `{ error: code, message }` and `{ error, code, message? }` payloads.
 */
export function parseApiFailure(
  status: number,
  raw: string,
  errorMap: Record<string, string> = {},
): { code: string; message: string } {
  let failure: { error?: string; code?: string; message?: string } = {}
  try {
    failure = JSON.parse(raw)
  } catch {
    /* upstream can send plain text */
  }
  const code = failure?.code || failure?.error || `HTTP ${status}`
  const fallback = failure?.message || (failure?.code && failure?.error ? failure.error : code)
  return { code, message: errorMap[code] || fallback }
}
