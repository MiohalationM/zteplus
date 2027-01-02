import assert from 'node:assert/strict'
import path from 'node:path'
import test from 'node:test'
import vm from 'node:vm'
import esbuild from 'esbuild'

const webRoot = path.resolve(import.meta.dirname, '..')

const bundledThemeCode = (await esbuild.build({
  entryPoints: [path.join(webRoot, 'src/theme.ts')],
  bundle: true,
  format: 'cjs',
  write: false,
  plugins: [
    {
      name: 'stub-preact',
      setup(build) {
        build.onResolve({ filter: /^preact\/hooks$/ }, () => ({ path: 'preact/hooks', namespace: 'stub' }))
        build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
          contents: 'exports.useState = (init) => [typeof init === "function" ? init() : init, () => {}]; exports.useEffect = () => {};',
          loader: 'js',
        }))
      },
    },
  ],
})).outputFiles[0].text

function loadThemeHarness({ osDark = false, initialStored = null, startViewTransition } = {}) {
  const store = new Map()
  if (initialStored !== null) store.set('zteplus-theme', initialStored)
  const styleProps = new Map()
  const classSet = new Set()
  const root = {
    dataset: {},
    style: {
      setProperty(k, v) {
        styleProps.set(k, String(v))
      },
      removeProperty(k) {
        styleProps.delete(k)
      },
    },
    classList: {
      add(c) {
        classSet.add(c)
      },
      remove(c) {
        classSet.delete(c)
      },
    },
  }
  const mqListeners = new Set()
  let darkMatches = osDark
  const matchMedia = (q) => {
    if (q === '(prefers-reduced-motion: reduce)') return { matches: false, addEventListener() {} }
    return {
      get matches() {
        return darkMatches
      },
      addEventListener(_ev, fn) {
        mqListeners.add(fn)
      },
    }
  }
  const windowListeners = new Map()
  const timers = new Map()
  let nextTimerId = 1
  const win = {
    matchMedia,
    innerWidth: 1280,
    innerHeight: 800,
    setTimeout(fn, ms) {
      const id = nextTimerId++
      timers.set(id, { fn, ms })
      return id
    },
    clearTimeout(id) {
      timers.delete(id)
    },
    addEventListener(ev, fn) {
      if (!windowListeners.has(ev)) windowListeners.set(ev, new Set())
      windowListeners.get(ev).add(fn)
    },
  }
  const doc = {
    documentElement: root,
    querySelectorAll() {
      return []
    },
    getAnimations() {
      return []
    },
    startViewTransition,
  }
  const localStorage = {
    getItem(k) {
      return store.has(k) ? store.get(k) : null
    },
    setItem(k, v) {
      store.set(k, String(v))
    },
    removeItem(k) {
      store.delete(k)
    },
  }
  const module = { exports: {} }
  const ctx = vm.createContext({
    module,
    exports: module.exports,
    window: win,
    document: doc,
    localStorage,
    matchMedia,
    innerWidth: 1280,
    innerHeight: 800,
    setTimeout: win.setTimeout,
    clearTimeout: win.clearTimeout,
    CSSAnimation: class CSSAnimation {},
  })
  vm.runInContext(bundledThemeCode, ctx)
  const button = {
    getBoundingClientRect() {
      return { left: 20, top: 700, width: 180, height: 40 }
    },
  }
  return {
    mod: module.exports,
    root,
    store,
    button,
    styleProps,
    timers,
    flushTimers() {
      for (const [id, entry] of [...timers.entries()]) {
        timers.delete(id)
        entry.fn()
      }
    },
    setOSDark(v) {
      darkMatches = v
      mqListeners.forEach((fn) => fn({ matches: v }))
    },
  }
}

test('cycleTheme visibly flips light and dark on every click in both OS schemes', () => {
  // Light OS: system(light) -> dark -> system(light) -> dark
  const lightEnv = loadThemeHarness({ osDark: false })
  assert.equal(lightEnv.root.dataset.theme, 'light')
  lightEnv.mod.cycleTheme(lightEnv.button)
  assert.equal(lightEnv.root.dataset.theme, 'dark')
  assert.equal(lightEnv.store.get('zteplus-theme'), 'dark')
  lightEnv.mod.cycleTheme(lightEnv.button)
  assert.equal(lightEnv.root.dataset.theme, 'light')
  assert.equal(lightEnv.store.has('zteplus-theme'), false)

  // Dark OS: even after explicit dark mode, clicking once flips straight to light (no dead click).
  const darkEnv = loadThemeHarness({ osDark: true, initialStored: 'dark' })
  assert.equal(darkEnv.root.dataset.theme, 'dark')
  darkEnv.mod.cycleTheme(darkEnv.button)
  assert.equal(darkEnv.root.dataset.theme, 'light')
  assert.equal(darkEnv.store.get('zteplus-theme'), 'light')
  darkEnv.mod.cycleTheme(darkEnv.button)
  assert.equal(darkEnv.root.dataset.theme, 'dark')
  assert.equal(darkEnv.store.has('zteplus-theme'), false)
  darkEnv.mod.cycleTheme(darkEnv.button)
  assert.equal(darkEnv.root.dataset.theme, 'light')
})

test('rejected or stalled ViewTransition never wedges subsequent dark-to-light toggles', async () => {
  let rejectFinished
  let skipped = 0
  const env = loadThemeHarness({
    osDark: false,
    startViewTransition(cb) {
      cb()
      const finished = new Promise((_res, rej) => {
        rejectFinished = rej
      })
      return {
        ready: Promise.reject(new Error('skipped')),
        finished,
        skipTransition() {
          skipped++
        },
      }
    },
  })
  // Click 1: light -> dark (transition 1 stays pending).
  env.mod.cycleTheme(env.button)
  assert.equal(env.root.dataset.theme, 'dark')

  // Click 2 while transition 1 is still active immediately skips it and switches to light.
  env.mod.cycleTheme(env.button)
  assert.ok(skipped >= 1)
  assert.equal(env.root.dataset.theme, 'light')

  // Click 3 starts a new transition whose finished rejects: must still clean up cleanly.
  env.mod.cycleTheme(env.button)
  assert.equal(env.root.dataset.theme, 'dark')
  rejectFinished(new Error('AbortError'))
  await new Promise((r) => setImmediate(r))
  env.mod.cycleTheme(env.button)
  assert.equal(env.root.dataset.theme, 'light')

  // If finished hangs completely, the safety timeout clears the lock cleanly.
  env.flushTimers()
  assert.equal(env.root.dataset.theme, 'light')

  // setThemeMode immediately skips any active transition and updates theme.
  env.mod.setThemeMode('dark')
  assert.equal(env.root.dataset.theme, 'dark')
  env.mod.setThemeMode('light')
  assert.equal(env.root.dataset.theme, 'light')
})

test('synchronous startViewTransition throw falls back cleanly to direct applyTheme', () => {
  const env = loadThemeHarness({
    osDark: false,
    startViewTransition() {
      throw new Error('InvalidStateError')
    },
  })
  env.mod.cycleTheme(env.button)
  assert.equal(env.root.dataset.theme, 'dark')
  env.mod.cycleTheme(env.button)
  assert.equal(env.root.dataset.theme, 'light')
})
