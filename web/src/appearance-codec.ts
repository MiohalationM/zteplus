// Pure ztheme v1 codec and WCAG contrast color derivation.
// Kept free of runtime relative imports so both Node native TS tests and
// Vite lazy chunking (via appearance-modal.tsx) load it cleanly.

import type { AccentPair, AppearanceConfig, DensityScale, RadiusScale, SkinId, SurfaceStyle } from './appearance'

const MAX_BYTES = 2048
const HEX_RE = /^#[0-9a-fA-F]{6}$/
const SKINS = new Set<string>(['default', 'jade', 'indigo', 'amber', 'graphite', 'custom'])
const RADII = new Set<string>(['sharp', 'normal', 'round'])
const DENSITIES = new Set<string>(['normal', 'compact'])
const SURFACES = new Set<string>(['solid', 'glass'])
const KEYS = new Set(['v', 'skin', 'accent', 'radius', 'density', 'surface'])

function hexToRgb(hex: string): [number, number, number] {
  return [parseInt(hex.slice(1, 3), 16), parseInt(hex.slice(3, 5), 16), parseInt(hex.slice(5, 7), 16)]
}

function rgbToHex(r: number, g: number, b: number): string {
  const c = (n: number) => Math.max(0, Math.min(255, Math.round(n)))
  return '#' + [c(r), c(g), c(b)].map((n) => n.toString(16).padStart(2, '0')).join('').toUpperCase()
}

function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  const rn = r / 255
  const gn = g / 255
  const bn = b / 255
  const hi = Math.max(rn, gn, bn)
  const lo = Math.min(rn, gn, bn)
  const l = (hi + lo) / 2
  if (hi === lo) return [0, 0, l]
  const d = hi - lo
  const s = l > 0.5 ? d / (2 - hi - lo) : d / (hi + lo)
  const h = hi === rn ? (gn - bn) / d + (gn < bn ? 6 : 0) : hi === gn ? (bn - rn) / d + 2 : (rn - gn) / d + 4
  return [h / 6, s, l]
}

function hslToRgb(h: number, s: number, l: number): [number, number, number] {
  if (s === 0) return [l * 255, l * 255, l * 255]
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s
  const p = 2 * l - q
  const hue = (t: number) => {
    const x = t < 0 ? t + 1 : t > 1 ? t - 1 : t
    if (x < 1 / 6) return p + (q - p) * 6 * x
    if (x < 1 / 2) return q
    if (x < 2 / 3) return p + (q - p) * (2 / 3 - x) * 6
    return p
  }
  return [hue(h + 1 / 3) * 255, hue(h) * 255, hue(h - 1 / 3) * 255]
}

function luminance(hex: string): number {
  const ch = (i: number) => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5)
}

export function contrastRatio(hexA: string, hexB: string): number {
  const la = luminance(hexA)
  const lb = luminance(hexB)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

function fitContrast(hex: string, bgHex: string, darken: boolean, minRatio: number): string {
  if (contrastRatio(hex, bgHex) >= minRatio) return hex.toUpperCase()
  const [h, s, l] = rgbToHsl(...hexToRgb(hex))
  let lo = darken ? 0.06 : l
  let hi = darken ? l : 0.94
  let best = darken ? '#191B21' : '#EEF1F5'
  for (let i = 0; i < 16; i++) {
    const mid = (lo + hi) / 2
    const cand = rgbToHex(...hslToRgb(h, s, mid))
    if (contrastRatio(cand, bgHex) >= minRatio) {
      best = cand
      if (darken) lo = mid
      else hi = mid
    } else if (darken) hi = mid
    else lo = mid
  }
  return best
}

// Derive WCAG-readable (>= 4.6:1) light and dark accents from any base hex.
export function deriveAccentPair(baseHex: string): AccentPair {
  const safe = typeof baseHex === 'string' && HEX_RE.test(baseHex) ? baseHex.toUpperCase() : '#1663ED'
  return {
    light: fitContrast(safe, '#FFFFFF', true, 4.6),
    dark: fitContrast(safe, '#1C1D20', false, 4.6),
  }
}

export function parseZThemeJSON(raw: string): { ok: true; config: AppearanceConfig } | { ok: false; error: string } {
  if (typeof raw !== 'string') return { ok: false, error: '主题文件内容无效' }
  const byteLen = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(raw).length : raw.length
  if (byteLen === 0) return { ok: false, error: '主题文件为空' }
  if (byteLen > MAX_BYTES) return { ok: false, error: '主题文件超过 2 KiB 上限，仅支持纯外观配置 JSON' }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { ok: false, error: '主题文件不是合法的 JSON 格式' }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: '主题配置版本、字段或色值不合规（仅支持 ztheme v1 白名单字段）' }
  }
  const obj = parsed as Record<string, unknown>
  for (const key of Object.keys(obj)) {
    if (!KEYS.has(key)) return { ok: false, error: '主题配置包含未允许的字段' }
  }
  if (obj.v !== 1 || typeof obj.skin !== 'string' || !SKINS.has(obj.skin) ||
      typeof obj.radius !== 'string' || !RADII.has(obj.radius) ||
      typeof obj.density !== 'string' || !DENSITIES.has(obj.density) ||
      typeof obj.surface !== 'string' || !SURFACES.has(obj.surface)) {
    return { ok: false, error: '主题配置版本、字段或色值不合规（仅支持 ztheme v1 白名单字段）' }
  }
  const clean: AppearanceConfig = {
    v: 1,
    skin: obj.skin as SkinId,
    radius: obj.radius as RadiusScale,
    density: obj.density as DensityScale,
    surface: obj.surface as SurfaceStyle,
  }
  if (clean.skin === 'custom') {
    if (!obj.accent || typeof obj.accent !== 'object' || Array.isArray(obj.accent)) {
      return { ok: false, error: '自定义主题缺少亮暗配色 accent 字段' }
    }
    const acc = obj.accent as Record<string, unknown>
    for (const key of Object.keys(acc)) {
      if (key !== 'light' && key !== 'dark') return { ok: false, error: '自定义配色包含非法字段' }
    }
    if (typeof acc.light !== 'string' || !HEX_RE.test(acc.light) || typeof acc.dark !== 'string' || !HEX_RE.test(acc.dark)) {
      return { ok: false, error: '主题色仅支持 6 位十六进制色值（#RRGGBB）' }
    }
    clean.accent = {
      light: fitContrast(acc.light, '#FFFFFF', true, 4.5),
      dark: fitContrast(acc.dark, '#1C1D20', false, 4.5),
    }
  } else if (obj.accent !== undefined) {
    return { ok: false, error: '预设皮肤不能附带 custom accent 字段' }
  }
  return { ok: true, config: clean }
}

export function serializeZThemeJSON(cfg: AppearanceConfig): string {
  const clean: AppearanceConfig = {
    v: 1,
    skin: cfg.skin,
    ...(cfg.skin === 'custom' && cfg.accent
      ? { accent: { light: cfg.accent.light.toUpperCase(), dark: cfg.accent.dark.toUpperCase() } }
      : {}),
    radius: cfg.radius,
    density: cfg.density,
    surface: cfg.surface,
  }
  return JSON.stringify(clean, null, 2) + '\n'
}
