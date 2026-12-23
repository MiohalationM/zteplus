import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'

test('web/index.html contains zero external scripts, fonts, or CDN URLs', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8')
  assert.equal(/https?:\/\//i.test(html), false, 'index.html must not contain external http(s) URLs')
  assert.equal(/fonts\.googleapis|cdn\./i.test(html), false, 'index.html must not reference external font/CDN hosts')
})

test('web/src contains zero removed legacy API routes or deprecated branding', () => {
  const srcDir = new URL('../src/', import.meta.url)
  const files = readdirSync(srcDir).filter((f) => f.endsWith('.ts') || f.endsWith('.tsx') || f.endsWith('.css'))
  assert.ok(files.length >= 10)

  const forbidden = [
    '/api/v1/proxy',
    '/api/v1/rules',
    '/api/core/',
    '/panel/',
    '伴侣',
  ]
  for (const name of files) {
    const content = readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8')
    for (const needle of forbidden) {
      assert.equal(content.includes(needle), false, `forbidden reference "${needle}" found in src/${name}`)
    }
  }
})
