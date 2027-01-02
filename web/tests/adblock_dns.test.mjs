import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import { t } from '../src/i18n.ts'
import { dnsLogQuery, selectDNSLogEntries } from '../src/dns-log.ts'
import {
  AD_REFRESH_PRESET_HOURS,
  DEFAULT_AD_FLASH_BUDGET_BYTES,
  DEFAULT_AD_MAX_LIST_BYTES,
  DEFAULT_AD_MAX_LISTS,
  DEFAULT_AD_MAX_RULES,
  DNS_AUTOPROBE_PRESET_HOURS,
  adSlotIndex,
  adSlotKinds,
  formatRuleHint,
  isAdSlotConfigured,
  isAdSlotOnline,
} from '../src/model.ts'

test('DNS search filters the full window before pagination without sending search text', () => {
  const rows = Array.from({ length: 250 }, (_, i) => ({
    time: new Date(i * 1000).toISOString(),
    domain: i === 22 ? 'needle.example' : 'ordinary.example',
    client: '192.0.2.20',
    action: 'allowed',
    rcode: 0,
    device_mac: i === 22 ? '02:00:00:00:00:AB' : '',
  }))
  const labels = new Map([['02:00:00:00:00:ab', 'Office']])
  for (const search of [' NEEDLE ', 'office']) {
    const query = dnsLogQuery('', search, 100)
    assert.equal(query.path, '/adblock/logs?limit=500')
    const page = selectDNSLogEntries(rows, labels, query)
    assert.deepEqual(page.entries, [rows[22]])
    assert.equal(page.canLoadMore, false)
  }
  const next = selectDNSLogEntries(rows, labels, dnsLogQuery('allowed', '192.0.2.20', 100))
  assert.equal(next.entries.length, 100)
  assert.equal(next.entries[0], rows[249])
  assert.equal(next.canLoadMore, true)
  assert.equal(dnsLogQuery('', '  ', 100).path, '/adblock/logs?limit=100&action=')
  assert.equal(dnsLogQuery('blocked', 'ad', 100).path, '/adblock/logs?limit=500&action=blocked')
})

test('adSlotKinds generates dynamic adblock slots up to maxLists and preserves extra keys', () => {
  const slots = adSlotKinds()
  assert.equal(slots.length, DEFAULT_AD_MAX_LISTS)
  assert.equal(slots[0], 'adblock')
  assert.equal(slots[1], 'adblock2')
  assert.equal(slots[15], 'adblock16')
  assert.equal(adSlotIndex('adblock'), 0)
  assert.equal(adSlotIndex('adblock16'), 15)
  assert.equal(adSlotIndex('adblock1'), -1)
  assert.equal(adSlotIndex('proxy'), -1)

  const expanded = adSlotKinds(4, ['adblock', 'adblock7', 'adblock5', 'proxy'])
  assert.deepEqual(expanded, ['adblock', 'adblock2', 'adblock3', 'adblock4', 'adblock5', 'adblock7'])
})

test('online and configured detection handles global manual-only adblock mode gracefully', () => {
  assert.equal(isAdSlotOnline({ online: true, hours: 0 }), true)
  assert.equal(isAdSlotConfigured({ online: true, hours: 0, count: 0 }), true)
  assert.equal(isAdSlotOnline({ online: false, hours: 0 }), false)
  assert.equal(isAdSlotConfigured({ online: false, count: 500 }), true)
  assert.equal(isAdSlotOnline({ hours: 24 }), true)
  assert.equal(isAdSlotOnline({ hours: 0 }), false)
  assert.equal(isAdSlotConfigured({}), false)
})

test('formatRuleHint formats small and large rule counts cleanly', () => {
  assert.equal(formatRuleHint(undefined), '')
  assert.equal(formatRuleHint(0), '')
  assert.equal(formatRuleHint(977), '约 977 条')
  assert.equal(formatRuleHint(8500), '约 8,500 条')
  assert.equal(formatRuleHint(101300), '约 10.1 万条')
  assert.equal(formatRuleHint(200000), '约 20 万条')
  assert.equal(formatRuleHint(351500), '约 35.2 万条')
})

test('default adblock budgets, refresh options, and feed presets cover all 17 built-in lists', async () => {
  const entry = fileURLToPath(new URL('../src/feed.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-feed-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact|lucide-preact|\.\/api|\.\/ui)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onResolve({ filter: /^preact\// }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export const useEffect = noop, useState = () => [null, noop]
          export const jsx = noop, jsxs = noop, Fragment = noop
          export const api = noop, useRemote = noop
          export const AlertTriangle = noop, Check = noop, Layers = noop, Link2 = noop, ListFilter = noop, LoaderCircle = noop, RefreshCw = noop, Rss = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, CopyButton = noop, Failure = noop, Meter = noop, Modal = noop, Read = noop, Select = noop, Selection = noop
          export const bytes = String, count = String, time = String, useAction = noop, useConsole = noop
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
    plugins: [stubPlugin],
  })
  const { adPresets } = await import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`)

  assert.equal(DEFAULT_AD_MAX_LISTS, 16)
  assert.equal(DEFAULT_AD_MAX_RULES, 800000)
  assert.equal(DEFAULT_AD_MAX_LIST_BYTES, 8 * 1024 * 1024)
  assert.equal(DEFAULT_AD_FLASH_BUDGET_BYTES, 8 * 1024 * 1024)

  for (const h of AD_REFRESH_PRESET_HOURS) {
    assert.ok(t.adblockRefreshOptions[String(h)], `missing adblock refresh label for ${h}h`)
  }
  for (const h of DNS_AUTOPROBE_PRESET_HOURS) {
    assert.ok(t.dnsAutoProbeOptions[String(h)], `missing DNS auto-probe label for ${h}h`)
  }

  const allPresets = [
    'awavenue',
    'anti_ad',
    'adguard_dns',
    'oisd_small',
    'oisd_big',
    'hagezi_normal',
    'hagezi_pro',
    'hagezi_tif_mini',
    'adrules_dns',
    'adblockdnslite',
    'easylistchina',
    'easyprivacy',
    'peterlowe',
    'hagezi_xiaomi',
    'hagezi_huawei',
    'hagezi_winoffice',
    'hagezi_apple',
  ]
  for (const id of allPresets) {
    const entry = adPresets[id]
    assert.ok(entry, `missing preset entry for ${id}`)
    assert.ok(entry.name.length > 0)
    assert.ok(entry.en.length > 0)
    assert.ok(entry.description.length > 0)
  }

  for (const warned of ['adblockdnslite', 'peterlowe', 'hagezi_normal', 'hagezi_pro', 'adrules_dns']) {
    assert.ok(adPresets[warned].warning, `expected FP warning for preset ${warned}`)
  }
})

test('DNS log hover pause hint stays mounted with fixed single-line height to prevent #98 jitter loop', () => {
  const adblockSrc = readFileSync(new URL('../src/adblock.tsx', import.meta.url), 'utf8')
  const styleSrc = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')

  assert.equal(adblockSrc.includes('class={`dns-log-hint '), true)
  assert.equal(adblockSrc.includes(') : interacting ? (\n        <small class="muted">'), false)
  assert.match(styleSrc, /\.dns-log-hint\s*\{[^}]*min-height:\s*18px;[^}]*white-space:\s*nowrap;/)
})
