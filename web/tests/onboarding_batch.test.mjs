import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  PROXY_SUBSCRIPTION_SLOTS,
  parseSubscriptionURLs,
  planProxySubscriptionSlots,
} from '../src/model.ts'

test('parseSubscriptionURLs parses single, multi-line, dedupes, ignores comments, and flags invalid URLs', () => {
  const res = parseSubscriptionURLs(`
    # 机场主订阅
    https://sub1.example.com/clash?token=abc
    https://sub2.example.com/sub

    https://sub1.example.com/clash?token=abc
    http://insecure.example.com/sub
    not-a-url
  `)
  assert.deepEqual(res.urls, [
    'https://sub1.example.com/clash?token=abc',
    'https://sub2.example.com/sub',
  ])
  assert.equal(res.duplicates, 1)
  assert.deepEqual(res.invalid, ['http://insecure.example.com/sub', 'not-a-url'])
})

test('planProxySubscriptionSlots fills empty slots first and never silently overwrites in batch mode', () => {
  // Fresh router: 3 URLs -> proxy, proxy2, proxy3
  const fresh = planProxySubscriptionSlots(
    ['https://a.example/1', 'https://b.example/2', 'https://c.example/3'],
    new Set(),
  )
  assert.equal(fresh.overflow, 0)
  assert.deepEqual(
    fresh.assignments.map((a) => [a.slot, a.replaces]),
    [
      ['proxy', false],
      ['proxy2', false],
      ['proxy3', false],
    ],
  )

  // Reopened wizard with proxy already configured: 2 URLs -> proxy2, proxy3 (never overwrites proxy)
  const append = planProxySubscriptionSlots(
    ['https://b.example/2', 'https://c.example/3'],
    new Set(['proxy']),
  )
  assert.equal(append.overflow, 0)
  assert.deepEqual(
    append.assignments.map((a) => [a.slot, a.replaces]),
    [
      ['proxy2', false],
      ['proxy3', false],
    ],
  )

  // Overflow when more URLs than free slots
  const over = planProxySubscriptionSlots(
    ['https://b.example/2', 'https://c.example/3', 'https://d.example/4'],
    new Set(['proxy']),
  )
  assert.equal(over.overflow, 1)
  assert.equal(over.assignments.length, 2)

  // All 3 slots occupied: single URL replaces preferred slot explicitly; batch reports overflow
  const allFull = new Set(PROXY_SUBSCRIPTION_SLOTS)
  const singleReplace = planProxySubscriptionSlots(['https://x.example/1'], allFull, 'proxy2')
  assert.equal(singleReplace.overflow, 0)
  assert.deepEqual(singleReplace.assignments, [{ slot: 'proxy2', url: 'https://x.example/1', replaces: true }])

  const batchFull = planProxySubscriptionSlots(['https://x.example/1', 'https://y.example/2'], allFull)
  assert.equal(batchFull.overflow, 2)
  assert.equal(batchFull.assignments.length, 0)

  // Preferred empty slot comes first in batch mode
  const pref = planProxySubscriptionSlots(['https://x.example/1', 'https://y.example/2'], new Set(), 'proxy3')
  assert.deepEqual(
    pref.assignments.map((a) => a.slot),
    ['proxy3', 'proxy'],
  )
})

test('onboarding wizard and feed modal wire batch subscription import and step navigation', () => {
  const onboarding = readFileSync(new URL('../src/onboarding.tsx', import.meta.url), 'utf8')
  assert.ok(onboarding.includes('parseSubscriptionURLs'), 'onboarding should parse multi-line subscription URLs')
  assert.ok(onboarding.includes('planProxySubscriptionSlots'), 'onboarding should plan target subscription slots')
  assert.ok(onboarding.includes('sourceNames'), 'onboarding should display slot names')
  assert.ok(onboarding.includes('regionsTouched'), 'onboarding step 2 should hydrate existing policy regions without clobbering')

  const feed = readFileSync(new URL('../src/feed.tsx', import.meta.url), 'utf8')
  assert.ok(feed.includes('parseSubscriptionURLs'), 'feed modal should support multi-line batch HTTPS URLs')
  assert.ok(feed.includes('planProxySubscriptionSlots'), 'feed modal should plan batch empty slots safely')
})
