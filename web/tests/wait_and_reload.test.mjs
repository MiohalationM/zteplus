import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

async function loadApiHelpers() {
  const entry = fileURLToPath(new URL('../src/api.ts', import.meta.url))
  const stubPlugin = {
    name: 'stub-api-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|\.\/i18n)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn, useEffect = () => {}, useRef = () => ({}), useState = () => [null, () => {}]
          export const t = { errors: {}, timedOut: 'timeout', invalid: 'invalid', disconnected: 'disc' }
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

const apiModPromise = loadApiHelpers()

function createFakeTimers() {
  let time = 0
  let nextId = 1
  const queue = new Map()
  const setTimeoutFn = (fn, ms) => {
    const id = nextId++
    queue.set(id, { at: time + Math.max(0, ms), fn })
    return id
  }
  const clearTimeoutFn = (id) => {
    queue.delete(id)
  }
  const flushMicrotasks = async () => {
    for (let i = 0; i < 6; i++) await Promise.resolve()
  }
  const advanceTo = async (targetMs) => {
    while (true) {
      let earliestId = null
      let earliest = null
      for (const [id, item] of queue.entries()) {
        if (item.at <= targetMs && (earliest === null || item.at < earliest.at || (item.at === earliest.at && id < earliestId))) {
          earliestId = id
          earliest = item
        }
      }
      if (!earliest) break
      queue.delete(earliestId)
      time = earliest.at
      earliest.fn()
      await flushMicrotasks()
    }
    time = Math.max(time, targetMs)
    await flushMicrotasks()
  }
  return {
    now: () => time,
    setTimeoutFn,
    clearTimeoutFn,
    advanceTo,
    pendingCount: () => queue.size,
  }
}

test('waitForServerAndReload reloads exactly once on immediate 200 OK', async () => {
  const { waitForServerAndReload } = await apiModPromise
  const clock = createFakeTimers()
  let probes = 0
  let reloads = 0

  waitForServerAndReload({
    initialDelayMs: 2500,
    timeoutMs: 45000,
    probeTimeoutMs: 4000,
    retryDelayMs: 1500,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
    reload: () => {
      reloads++
    },
    fetchFn: async () => {
      probes++
      return { ok: true }
    },
  })

  await clock.advanceTo(2499)
  assert.equal(probes, 0)
  assert.equal(reloads, 0)

  await clock.advanceTo(2500)
  assert.equal(probes, 1)
  assert.equal(reloads, 1)
  assert.equal(clock.pendingCount(), 0)

  // Advancing past deadline must never reload again.
  await clock.advanceTo(60000)
  assert.equal(probes, 1)
  assert.equal(reloads, 1)
})

test('waitForServerAndReload retries sustained 503 responses and reloads once at deadline', async () => {
  const { waitForServerAndReload } = await apiModPromise
  const clock = createFakeTimers()
  let probes = 0
  let reloads = 0

  waitForServerAndReload({
    initialDelayMs: 2500,
    timeoutMs: 45000,
    probeTimeoutMs: 4000,
    retryDelayMs: 1500,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
    reload: () => {
      reloads++
    },
    fetchFn: async () => {
      probes++
      return { ok: false, status: 503 }
    },
  })

  await clock.advanceTo(44999)
  assert.equal(reloads, 0)
  assert.ok(probes >= 25, `expected repeated retries on 503, got ${probes}`)

  await clock.advanceTo(45000)
  assert.equal(reloads, 1)
  assert.equal(clock.pendingCount(), 0)

  const probesAtDeadline = probes
  await clock.advanceTo(60000)
  assert.equal(probes, probesAtDeadline)
  assert.equal(reloads, 1)
})

test('waitForServerAndReload aborts hung probes after probeTimeoutMs, re-probes, and ignores late resolutions', async () => {
  const { waitForServerAndReload } = await apiModPromise
  const clock = createFakeTimers()
  let probes = 0
  let aborted = 0
  let reloads = 0
  const pendingResolvers = []

  waitForServerAndReload({
    initialDelayMs: 2500,
    timeoutMs: 45000,
    probeTimeoutMs: 4000,
    retryDelayMs: 1500,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
    reload: () => {
      reloads++
    },
    fetchFn: (_url, init) => {
      probes++
      return new Promise((resolve, reject) => {
        pendingResolvers.push(resolve)
        init?.signal?.addEventListener('abort', () => {
          aborted++
          reject(new DOMException('aborted', 'AbortError'))
        })
      })
    },
  })

  // First probe hangs at t=2500, aborts at t=6500, retries at t=8000, etc.
  await clock.advanceTo(6500)
  assert.equal(probes, 1)
  assert.equal(aborted, 1)
  assert.equal(reloads, 0)

  await clock.advanceTo(8000)
  assert.equal(probes, 2)
  assert.equal(reloads, 0)

  await clock.advanceTo(45000)
  assert.ok(probes >= 7, `expected multiple fresh probes within 45s despite hung fetches, got ${probes}`)
  assert.equal(aborted, probes, 'every hung probe including the last in-flight one must be aborted by deadline')
  assert.equal(reloads, 1)
  assert.equal(clock.pendingCount(), 0)

  // Even if an earlier probe later resolves ok after the deadline, reload MUST NOT fire again.
  for (const resolve of pendingResolvers) resolve({ ok: true })
  await clock.advanceTo(60000)
  assert.equal(reloads, 1)
})

test('waitForServerAndReload fires deadline even when fetch completely ignores AbortSignal', async () => {
  const { waitForServerAndReload } = await apiModPromise
  const clock = createFakeTimers()
  let probes = 0
  let reloads = 0
  const resolvers = []

  waitForServerAndReload({
    initialDelayMs: 2500,
    timeoutMs: 45000,
    probeTimeoutMs: 4000,
    retryDelayMs: 1500,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
    reload: () => {
      reloads++
    },
    fetchFn: () => {
      probes++
      return new Promise((resolve) => {
        resolvers.push(resolve)
      })
    },
  })

  await clock.advanceTo(45000)
  assert.ok(probes >= 7, `expected re-probing every 5.5s even if fetch ignores abort, got ${probes}`)
  assert.equal(reloads, 1)

  // Late resolution at t=60000 must not trigger a second reload.
  await clock.advanceTo(60000)
  for (const resolve of resolvers) resolve({ ok: true })
  await clock.advanceTo(65000)
  assert.equal(reloads, 1)
})
