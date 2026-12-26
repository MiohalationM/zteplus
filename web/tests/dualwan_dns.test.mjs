import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

test('dns normalizeDualWANMode defaults cleanly to auto and honors custom/stock', async () => {
  const entry = fileURLToPath(new URL('../src/dns.tsx', import.meta.url))
  const stub = {
    name: 'stub-dns',
    setup(build) {
      build.onResolve({ filter: /^(preact|preact\/.*|lucide-preact|\.\/api|\.\/ui|\.\/i18n|\.\/dns-health|\.\/model)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export default noop
          export const useRef = () => ({ current: [] }), useState = () => [null, noop]
          export const jsx = noop, jsxs = noop, Fragment = Symbol.for('preact.fragment')
          export const Activity = noop, Check = noop, ListFilter = noop, Pencil = noop, Plus = noop, RefreshCw = noop, Search = noop, ShieldCheck = noop, Trash2 = noop, X = noop, Zap = noop
          export const api = noop, useRemote = noop
          export const autoDecision = noop, upstreamIssue = noop, upstreamStatus = noop
          export const t = {}
          export const DNS_AUTOPROBE_PRESET_HOURS = [0, 6, 12, 24]
          export const isDNSCaptureActive = noop, resolveDNSActiveScope = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, Failure = noop, Metric = noop, Modal = noop, Read = noop, Select = noop, Selection = noop, Toggle = noop, count = noop, percent = noop, time = noop, useAction = noop, useConsole = noop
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
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stub],
  })
  const mod = await import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`)
  assert.equal(mod.normalizeDualWANMode(undefined), 'auto')
  assert.equal(mod.normalizeDualWANMode(''), 'auto')
  assert.equal(mod.normalizeDualWANMode('auto'), 'auto')
  assert.equal(mod.normalizeDualWANMode('custom'), 'custom')
  assert.equal(mod.normalizeDualWANMode('stock'), 'stock')
  assert.equal(mod.normalizeDualWANMode('unknown'), 'auto')
})
