import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import vm from 'node:vm'
import {
  APPEARANCE_STORAGE_KEY,
  CUSTOM_ACCENT_PROPS,
  DEFAULT_APPEARANCE,
  ZTHEME_MAX_BYTES,
  applyAppearanceToDocument,
  computeCustomAccentVars,
  getAppearance,
  isDefaultAppearance,
  sanitizeWallpaperMeta,
  setAppearance,
  subscribeAppearance,
} from '../src/appearance.ts'
import {
  contrastRatio,
  deriveAccentPair,
  parseZThemeJSON,
  serializeZThemeJSON,
} from '../src/appearance-codec.ts'

test('ztheme v1 parses valid presets and custom accents while rejecting malformed or hostile input', () => {
  const preset = parseZThemeJSON(
    JSON.stringify({ v: 1, skin: 'jade', radius: 'round', density: 'compact', surface: 'glass' }),
  )
  assert.equal(preset.ok, true)
  if (preset.ok) {
    assert.deepEqual(preset.config, {
      v: 1,
      skin: 'jade',
      radius: 'round',
      density: 'compact',
      surface: 'glass',
    })
  }

  const custom = parseZThemeJSON(
    JSON.stringify({
      v: 1,
      skin: 'custom',
      accent: { light: '#0b7a62', dark: '#3bd4ae' },
      radius: 'sharp',
      density: 'normal',
      surface: 'solid',
    }),
  )
  assert.equal(custom.ok, true)
  if (custom.ok) {
    assert.deepEqual(custom.config.accent, { light: '#0B7A62', dark: '#3BD4AE' })
    const exported = serializeZThemeJSON(custom.config)
    assert.equal(parseZThemeJSON(exported).ok, true)
  }

  // Hostile / invalid payloads must all be rejected cleanly.
  const badPayloads = [
    '',
    '{bad json',
    '[]',
    JSON.stringify({ v: 2, skin: 'jade', radius: 'normal', density: 'normal', surface: 'solid' }),
    JSON.stringify({ v: 1, skin: 'jade', radius: 'normal', density: 'normal', surface: 'solid', extra: 'x' }),
    JSON.stringify({ v: 1, skin: 'jade', accent: { light: '#112233', dark: '#445566' }, radius: 'normal', density: 'normal', surface: 'solid' }),
    JSON.stringify({ v: 1, skin: 'custom', radius: 'normal', density: 'normal', surface: 'solid' }),
    JSON.stringify({
      v: 1,
      skin: 'custom',
      accent: { light: '#112233;background:url(http://evil)', dark: '#445566' },
      radius: 'normal',
      density: 'normal',
      surface: 'solid',
    }),
    JSON.stringify({
      v: 1,
      skin: 'custom',
      accent: { light: '#112233', dark: '#445566', extra: '#000000' },
      radius: 'normal',
      density: 'normal',
      surface: 'solid',
    }),
    ' '.repeat(ZTHEME_MAX_BYTES + 10),
  ]
  for (const raw of badPayloads) {
    assert.equal(parseZThemeJSON(raw).ok, false, `expected reject: ${raw.slice(0, 60)}`)
  }
})

test('deriveAccentPair and computeCustomAccentVars keep WCAG >= 4.5:1 contrast across extreme colors', () => {
  for (const seed of ['#FFFF00', '#00FF00', '#111111', '#FFFFFF', '#F472B6', '#1663ED', '#E11D48']) {
    const pair = deriveAccentPair(seed)
    assert.match(pair.light, /^#[0-9A-F]{6}$/)
    assert.match(pair.dark, /^#[0-9A-F]{6}$/)
    assert.ok(contrastRatio(pair.light, '#FFFFFF') >= 4.5, `${seed} light ${pair.light} contrast < 4.5`)
    assert.ok(contrastRatio(pair.dark, '#1C1D20') >= 4.5, `${seed} dark ${pair.dark} contrast < 4.5`)

    for (const theme of ['light', 'dark']) {
      const vars = computeCustomAccentVars(pair, theme)
      const bg = theme === 'dark' ? '#1C1D20' : '#FFFFFF'
      assert.ok(contrastRatio(vars['--primary'], bg) >= 4.5)
      assert.ok(contrastRatio(vars['--primary'], vars['--on-primary']) >= 4.5)
      for (const k of CUSTOM_ACCENT_PROPS) {
        assert.equal(typeof vars[k], 'string')
        assert.ok(!vars[k].includes('url(') && !vars[k].includes(';'))
      }
    }
  }
})

test('setAppearance notifies subscribers and resets cleanly to defaults', () => {
  let calls = 0
  const unsub = subscribeAppearance(() => {
    calls++
  })
  try {
    assert.equal(APPEARANCE_STORAGE_KEY, 'zteplus-appearance-v1')
    setAppearance({ v: 1, skin: 'indigo', radius: 'round', density: 'compact', surface: 'glass' })
    assert.equal(getAppearance().skin, 'indigo')
    assert.equal(isDefaultAppearance(getAppearance()), false)
    assert.equal(calls, 1)

    setAppearance({ ...DEFAULT_APPEARANCE })
    assert.equal(isDefaultAppearance(getAppearance()), true)
    assert.equal(calls, 2)
  } finally {
    unsub()
    setAppearance({ ...DEFAULT_APPEARANCE })
  }
})

test('sanitizeWallpaperMeta clamps bounds and handles corrupt input', () => {
  assert.deepEqual(sanitizeWallpaperMeta(null), { enabled: false, dim: 35, blur: 6, rev: 0 })
  assert.deepEqual(sanitizeWallpaperMeta({ enabled: true, dim: 999, blur: -5, rev: 42 }), {
    enabled: true,
    dim: 75,
    blur: 0,
    rev: 42,
  })
  assert.deepEqual(sanitizeWallpaperMeta({ enabled: 'yes', dim: Number.NaN, blur: 12.4, rev: 1 }), {
    enabled: false,
    dim: 35,
    blur: 12,
    rev: 1,
  })
})

test('applyAppearanceToDocument and first-paint public/theme.js apply clean tokens and reject injection', () => {
  const themeJs = fs.readFileSync(path.resolve(import.meta.dirname, '../public/theme.js'), 'utf8')
  const makeRoot = () => {
    const props = new Map()
    return {
      dataset: {},
      style: {
        setProperty: (k, v) => props.set(k, v),
        removeProperty: (k) => props.delete(k),
      },
      props,
    }
  }

  // Run public/theme.js with valid custom skin in dark mode.
  const root1 = makeRoot()
  const store1 = new Map([
    ['zteplus-theme', 'dark'],
    [
      'zteplus-appearance-v1',
      JSON.stringify({
        v: 1,
        skin: 'custom',
        accent: { light: '#0B7A62', dark: '#3BD4AE' },
        radius: 'round',
        density: 'compact',
        surface: 'glass',
      }),
    ],
  ])
  vm.runInNewContext(themeJs, {
    localStorage: { getItem: (k) => store1.get(k) ?? null },
    matchMedia: () => ({ matches: false }),
    document: { documentElement: root1, querySelectorAll: () => [] },
  })
  assert.equal(root1.dataset.theme, 'dark')
  assert.equal(root1.dataset.skin, 'custom')
  assert.equal(root1.dataset.radius, 'round')
  assert.equal(root1.dataset.density, 'compact')
  assert.equal(root1.dataset.surface, 'glass')
  assert.equal(root1.dataset.accent, '#3BD4AE')
  assert.equal(root1.props.get('--primary'), '#3BD4AE')
  assert.equal(root1.props.get('--on-primary'), '#061526')

  // Hostile storage value must not inject CSS properties.
  const root2 = makeRoot()
  const store2 = new Map([
    ['zteplus-theme', 'light'],
    [
      'zteplus-appearance-v1',
      JSON.stringify({
        v: 1,
        skin: 'custom',
        accent: { light: 'red;background:url(evil)', dark: '#3BD4AE' },
        radius: 'evil',
        density: 'evil',
        surface: 'evil',
      }),
    ],
  ])
  vm.runInNewContext(themeJs, {
    localStorage: { getItem: (k) => store2.get(k) ?? null },
    matchMedia: () => ({ matches: false }),
    document: { documentElement: root2, querySelectorAll: () => [] },
  })
  assert.equal(root2.dataset.radius, undefined)
  assert.equal(root2.dataset.density, undefined)
  assert.equal(root2.dataset.surface, undefined)
  assert.equal(root2.props.size, 0)

  // Verify applyAppearanceToDocument clears custom properties when returning to preset.
  const prevDoc = globalThis.document
  globalThis.document = { documentElement: root1 }
  try {
    applyAppearanceToDocument({ v: 1, skin: 'jade', radius: 'normal', density: 'normal', surface: 'solid' }, 'dark')
    assert.equal(root1.dataset.skin, 'jade')
    assert.equal(root1.dataset.accent, undefined)
    assert.equal(root1.props.size, 0)
  } finally {
    globalThis.document = prevDoc
  }
})
