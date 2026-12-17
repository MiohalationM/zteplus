import assert from 'node:assert/strict'
import test from 'node:test'
import { t } from '../src/i18n.ts'
import {
  AD_REFRESH_PRESET_HOURS,
  DEFAULT_AD_FLASH_BUDGET_BYTES,
  DEFAULT_AD_MAX_LIST_BYTES,
  DEFAULT_AD_MAX_LISTS,
  DEFAULT_AD_MAX_RULES,
  DNS_AUTOPROBE_PRESET_HOURS,
  MAX_SITE_RULE_BYTES,
  MAX_SITE_RULES,
  adSlotIndex,
  adSlotKinds,
  formatRuleHint,
  isAdSlotConfigured,
  isAdSlotOnline,
  siteRulesByteLength,
} from '../src/model.ts'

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
  // Online slot with global auto-refresh OFF (hours=0, online=true) stays online and configured.
  assert.equal(isAdSlotOnline({ online: true, hours: 0 }), true)
  assert.equal(isAdSlotConfigured({ online: true, hours: 0, count: 0 }), true)

  // Local import explicitly has online=false even if count > 0.
  assert.equal(isAdSlotOnline({ online: false, hours: 0 }), false)
  assert.equal(isAdSlotConfigured({ online: false, count: 500 }), true)

  // Legacy server response without online field falls back to hours > 0.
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

test('siteRulesByteLength mirrors backend SiteRules 256-domain / 16 KiB limits', () => {
  assert.equal(MAX_SITE_RULES, 256)
  assert.equal(MAX_SITE_RULE_BYTES, 16384)
  const rules = [
    { domain: 'a.example.com', target: 'proxy' },
    { domain: 'b.example.com', target: 'proxy' },
    { domain: 'c.example.com', target: 'direct' },
    { domain: 'd.example.com', target: 'route1' },
  ]
  // "a.example.com\nb.example.com" (27) + "c.example.com" (13) + "d.example.com" (13) = 53 bytes
  assert.equal(siteRulesByteLength(rules), 53)
})

test('default adblock budgets, refresh options, and i18n presets cover all 17 built-in lists', () => {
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
    const entry = t.adPresets[id]
    assert.ok(entry, `missing i18n entry for preset ${id}`)
    assert.ok(entry.name.length > 0)
    assert.ok(entry.en.length > 0)
    assert.ok(entry.description.length > 0)
  }

  for (const warned of ['adblockdnslite', 'peterlowe', 'hagezi_normal', 'hagezi_pro', 'adrules_dns']) {
    assert.ok(t.adPresets[warned].warning, `expected FP warning for preset ${warned}`)
  }
})
