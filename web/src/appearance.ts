// Minimal runtime appearance state & DOM token applier (ztheme v1).
// Heavy color derivation & file import/export live in appearance-codec.ts so
// the main entry chunk stays lean.

export const APPEARANCE_STORAGE_KEY = 'zteplus-appearance-v1'
export const WALLPAPER_META_KEY = 'zteplus-wallpaper-v1'
export const ZTHEME_MAX_BYTES = 2048

export type ResolvedTheme = 'light' | 'dark'
export type SkinId = 'default' | 'jade' | 'indigo' | 'amber' | 'graphite' | 'custom'
export type RadiusScale = 'sharp' | 'normal' | 'round'
export type DensityScale = 'normal' | 'compact'
export type SurfaceStyle = 'solid' | 'glass'

export interface AccentPair {
  light: string
  dark: string
}

export interface AppearanceConfig {
  v: 1
  skin: SkinId
  accent?: AccentPair
  radius: RadiusScale
  density: DensityScale
  surface: SurfaceStyle
}

export interface WallpaperMeta {
  enabled: boolean
  dim: number
  blur: number
  rev: number
}

export interface SkinPreset {
  id: Exclude<SkinId, 'custom'>
  label: string
  swatchLight: string
  swatchDark: string
}

export const SKIN_PRESETS: readonly SkinPreset[] = [
  { id: 'default', label: '默认蓝', swatchLight: '#1663ED', swatchDark: '#409CFF' },
  { id: 'jade', label: '青绿', swatchLight: '#0B7A62', swatchDark: '#3BD4AE' },
  { id: 'indigo', label: '靛紫', swatchLight: '#4F46E5', swatchDark: '#8B85FF' },
  { id: 'amber', label: '暖橙', swatchLight: '#B85600', swatchDark: '#F2A94B' },
  { id: 'graphite', label: '石墨', swatchLight: '#2D3648', swatchDark: '#B9C4D6' },
]

export const DEFAULT_APPEARANCE: AppearanceConfig = {
  v: 1,
  skin: 'default',
  radius: 'normal',
  density: 'normal',
  surface: 'solid',
}

export const DEFAULT_WALLPAPER_META: WallpaperMeta = {
  enabled: false,
  dim: 35,
  blur: 6,
  rev: 0,
}

const VALID_SKINS = new Set<string>(['default', 'jade', 'indigo', 'amber', 'graphite', 'custom'])
const VALID_RADII = new Set<string>(['sharp', 'normal', 'round'])
const VALID_DENSITIES = new Set<string>(['normal', 'compact'])
const VALID_SURFACES = new Set<string>(['solid', 'glass'])
const HEX_RE = /^#[0-9a-fA-F]{6}$/
const ALLOWED_KEYS = new Set(['v', 'skin', 'accent', 'radius', 'density', 'surface'])

export const CUSTOM_ACCENT_PROPS = ['--primary', '--on-primary'] as const

export function isValidHexColor(value: unknown): value is string {
  return typeof value === 'string' && HEX_RE.test(value)
}

export function normalizeHex(hex: string): string {
  return hex.toUpperCase()
}

export function relativeLuminance(hex: string): number {
  const ch = (s: number) => {
    const v = parseInt(hex.slice(s, s + 2), 16) / 255
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5)
}

export function pickOnPrimary(bgHex: string): string {
  const lum = relativeLuminance(bgHex)
  return 1.05 / (lum + 0.05) >= (lum + 0.05) / 0.056 ? '#FFFFFF' : '#061526'
}

export function computeCustomAccentVars(accent: AccentPair, theme: ResolvedTheme): Record<string, string> {
  const raw = theme === 'dark' ? accent.dark : accent.light
  const primary = isValidHexColor(raw) ? normalizeHex(raw) : theme === 'dark' ? '#409CFF' : '#1663ED'
  return {
    '--primary': primary,
    '--on-primary': pickOnPrimary(primary),
  }
}

export function sanitizeAppearance(input: unknown): AppearanceConfig | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const obj = input as Record<string, unknown>
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(key)) return null
  }
  if (obj.v !== 1) return null
  if (typeof obj.skin !== 'string' || !VALID_SKINS.has(obj.skin)) return null
  if (typeof obj.radius !== 'string' || !VALID_RADII.has(obj.radius)) return null
  if (typeof obj.density !== 'string' || !VALID_DENSITIES.has(obj.density)) return null
  if (typeof obj.surface !== 'string' || !VALID_SURFACES.has(obj.surface)) return null

  const out: AppearanceConfig = {
    v: 1,
    skin: obj.skin as SkinId,
    radius: obj.radius as RadiusScale,
    density: obj.density as DensityScale,
    surface: obj.surface as SurfaceStyle,
  }
  if (out.skin === 'custom') {
    if (!obj.accent || typeof obj.accent !== 'object' || Array.isArray(obj.accent)) return null
    const acc = obj.accent as Record<string, unknown>
    for (const key of Object.keys(acc)) {
      if (key !== 'light' && key !== 'dark') return null
    }
    if (!isValidHexColor(acc.light) || !isValidHexColor(acc.dark)) return null
    out.accent = { light: normalizeHex(acc.light), dark: normalizeHex(acc.dark) }
  } else if (obj.accent !== undefined) {
    return null
  }
  return out
}

export function isDefaultAppearance(cfg: AppearanceConfig): boolean {
  return cfg.skin === 'default' && cfg.radius === 'normal' && cfg.density === 'normal' && cfg.surface === 'solid'
}

export function sanitizeWallpaperMeta(input: unknown): WallpaperMeta {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { ...DEFAULT_WALLPAPER_META }
  const obj = input as Record<string, unknown>
  const clamp = (v: unknown, lo: number, hi: number, fb: number) =>
    Math.max(lo, Math.min(hi, typeof v === 'number' && Number.isFinite(v) ? Math.round(v) : fb))
  return {
    enabled: obj.enabled === true,
    dim: clamp(obj.dim, 0, 75, DEFAULT_WALLPAPER_META.dim),
    blur: clamp(obj.blur, 0, 20, DEFAULT_WALLPAPER_META.blur),
    rev: clamp(obj.rev, 0, 1_000_000_000, 0),
  }
}

export function readStoredAppearance(): AppearanceConfig {
  if (typeof localStorage === 'undefined') return { ...DEFAULT_APPEARANCE }
  try {
    const raw = localStorage.getItem(APPEARANCE_STORAGE_KEY)
    if (!raw || raw.length > ZTHEME_MAX_BYTES) return { ...DEFAULT_APPEARANCE }
    return sanitizeAppearance(JSON.parse(raw)) ?? { ...DEFAULT_APPEARANCE }
  } catch {
    return { ...DEFAULT_APPEARANCE }
  }
}

export function readStoredWallpaperMeta(): WallpaperMeta {
  if (typeof localStorage === 'undefined') return { ...DEFAULT_WALLPAPER_META }
  try {
    const raw = localStorage.getItem(WALLPAPER_META_KEY)
    return raw ? sanitizeWallpaperMeta(JSON.parse(raw)) : { ...DEFAULT_WALLPAPER_META }
  } catch {
    return { ...DEFAULT_WALLPAPER_META }
  }
}

let currentAppearance: AppearanceConfig = readStoredAppearance()
let currentWallpaperMeta: WallpaperMeta = readStoredWallpaperMeta()
const appearanceListeners = new Set<() => void>()
const wallpaperMetaListeners = new Set<(remote: boolean) => void>()

export function getAppearance(): AppearanceConfig {
  return currentAppearance
}

export function getWallpaperMeta(): WallpaperMeta {
  return currentWallpaperMeta
}

export function applyAppearanceToDocument(cfg: AppearanceConfig = currentAppearance, theme?: ResolvedTheme) {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  const resolved: ResolvedTheme = theme ?? (root.dataset.theme === 'dark' ? 'dark' : 'light')
  if (cfg.skin === 'default') delete root.dataset.skin
  else root.dataset.skin = cfg.skin
  if (cfg.radius === 'normal') delete root.dataset.radius
  else root.dataset.radius = cfg.radius
  if (cfg.density === 'normal') delete root.dataset.density
  else root.dataset.density = cfg.density
  if (cfg.surface === 'solid') delete root.dataset.surface
  else root.dataset.surface = cfg.surface

  if (cfg.skin === 'custom' && cfg.accent) {
    const vars = computeCustomAccentVars(cfg.accent, resolved)
    for (const key of CUSTOM_ACCENT_PROPS) root.style.setProperty(key, vars[key])
    root.dataset.accent = vars['--primary']
  } else {
    delete root.dataset.accent
    for (const key of CUSTOM_ACCENT_PROPS) root.style.removeProperty(key)
  }
}

export function setAppearance(next: AppearanceConfig) {
  const clean = sanitizeAppearance(next) ?? { ...DEFAULT_APPEARANCE }
  currentAppearance = clean
  if (typeof localStorage !== 'undefined') {
    try {
      if (isDefaultAppearance(clean)) localStorage.removeItem(APPEARANCE_STORAGE_KEY)
      else localStorage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(clean))
    } catch {
      /* ignore */
    }
  }
  applyAppearanceToDocument(clean)
  appearanceListeners.forEach((fn) => fn())
}

export function setWallpaperMeta(next: WallpaperMeta, persist = true) {
  const clean = sanitizeWallpaperMeta(next)
  currentWallpaperMeta = clean
  if (persist && typeof localStorage !== 'undefined') {
    try {
      if (!clean.enabled) localStorage.removeItem(WALLPAPER_META_KEY)
      else localStorage.setItem(WALLPAPER_META_KEY, JSON.stringify(clean))
    } catch {
      /* ignore */
    }
  }
  wallpaperMetaListeners.forEach((fn) => fn(false))
}

export function subscribeAppearance(listener: () => void): () => void {
  appearanceListeners.add(listener)
  return () => {
    appearanceListeners.delete(listener)
  }
}

export function subscribeWallpaperMeta(listener: (remote: boolean) => void): () => void {
  wallpaperMetaListeners.add(listener)
  return () => {
    wallpaperMetaListeners.delete(listener)
  }
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('storage', (event) => {
    if (event.key === APPEARANCE_STORAGE_KEY || event.key === null) {
      currentAppearance = readStoredAppearance()
      applyAppearanceToDocument(currentAppearance)
      appearanceListeners.forEach((fn) => fn())
    }
    if (event.key === WALLPAPER_META_KEY || event.key === null) {
      currentWallpaperMeta = readStoredWallpaperMeta()
      wallpaperMetaListeners.forEach((fn) => fn(true))
    }
  })
}
