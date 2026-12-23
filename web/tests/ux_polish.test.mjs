import assert from 'node:assert/strict'
import test from 'node:test'
import { t } from '../src/i18n.ts'
import {
  DEFAULT_AD_PROGRESS_TEXT,
  formatAdProgressText,
  isAdSlotConfigured,
  isAdSlotOnline,
  maskFeedURL,
} from '../src/model.ts'

test('maskFeedURL returns concise host preview while hiding paths, tokens, and credentials', () => {
  assert.equal(maskFeedURL(''), '')
  assert.equal(maskFeedURL('   '), '')
  assert.equal(maskFeedURL(undefined), '')
  assert.equal(
    maskFeedURL('https://sub.example.com/api/v1/client/subscribe?token=abcdef1234567890'),
    'sub.example.com/•••',
  )
  assert.equal(
    maskFeedURL('https://sub.example.com:8443/sub?key=secret#frag'),
    'sub.example.com:8443/•••',
  )
  assert.equal(
    maskFeedURL('https://user:pass@private.example.net/list.yaml'),
    'private.example.net/•••',
  )
  assert.equal(maskFeedURL('https://rules.example.org/'), 'rules.example.org')
  assert.equal(maskFeedURL('https://rules.example.org'), 'rules.example.org')
  assert.equal(maskFeedURL('sub.example.org/path/to/sub'), 'sub.example.org/•••')
})

test('formatAdProgressText formats live progress and elapsed seconds cleanly', () => {
  assert.equal(formatAdProgressText('正在并发下载规则 (2/4)…', 5), '正在并发下载规则 (2/4)… · 已用 5s')
  assert.equal(formatAdProgressText('', 0), `${DEFAULT_AD_PROGRESS_TEXT} · 已用 0s`)
  assert.equal(formatAdProgressText('   ', 12.9), `${DEFAULT_AD_PROGRESS_TEXT} · 已用 12s`)
  assert.equal(formatAdProgressText('正在写入闪存缓存…', -3), '正在写入闪存缓存… · 已用 0s')
  assert.equal(formatAdProgressText(undefined, 8, t.adblockProgressDefault), `${t.adblockProgressDefault} · 已用 8s`)
})

test('isAdSlotOnline and isAdSlotConfigured handle URL-bearing slots cleanly', () => {
  assert.equal(isAdSlotOnline({ url: 'https://example.com/ads.txt', hours: 0 }), true)
  assert.equal(isAdSlotConfigured({ url: 'https://example.com/ads.txt', hours: 0, count: 0 }), true)
})
