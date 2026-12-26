import type { SearchItem } from './shared.ts'

const one = <T extends HTMLElement = HTMLElement>(selector: string, root: ParentNode = document) =>
  root.querySelector<T>(selector)!
const all = (selector: string, root: ParentNode = document) => [
  ...root.querySelectorAll<HTMLElement>(selector),
]
const pressed = (el: HTMLElement, on: boolean) => el.setAttribute('aria-pressed', String(on))
const theme = document.documentElement

function announce(msg: string) {
  const box = document.getElementById('live-announcer')
  if (!box) return
  box.textContent = ''
  requestAnimationFrame(() => {
    box.textContent = msg
  })
}

const darkMQ = matchMedia('(prefers-color-scheme: dark)')

function applySiteTheme(value: 'light' | 'dark', fromUser: boolean) {
  theme.dataset.theme = value
  try {
    const sys = darkMQ.matches ? 'dark' : 'light'
    if (!fromUser || value === sys) {
      localStorage.removeItem('site-theme')
      localStorage.removeItem('zteplus-theme')
    } else {
      localStorage.setItem('site-theme', value)
      localStorage.setItem('zteplus-theme', value)
    }
  } catch {}
}

one('#theme').onclick = () => {
  applySiteTheme(theme.dataset.theme === 'dark' ? 'light' : 'dark', true)
}

darkMQ.addEventListener('change', (e) => {
  applySiteTheme(e.matches ? 'dark' : 'light', false)
})

for (const button of all('[data-open]'))
  button.onclick = () => {
    const parentDialog = button.closest('dialog')
    const target = one('#' + button.dataset.open)
    if (parentDialog && parentDialog !== target) parentDialog.close()
    if (target instanceof HTMLDialogElement) return target.showModal()
    const drawer = one<HTMLDialogElement>('#doc-drawer')
    const titleEl = drawer.querySelector('.drawer-title')
    if (titleEl && button.dataset.drawerTitle) {
      titleEl.textContent = button.dataset.drawerTitle
    }
    drawer.dataset.side = button.dataset.drawerSide || 'right'
    const prev = drawer.querySelector('nav')
    prev?.remove()
    const nav = target.cloneNode(true) as HTMLElement
    nav.removeAttribute('id')
    drawer.append(nav)
    drawer.showModal()
    nav.querySelector('[aria-current]')?.scrollIntoView({ block: 'center' })
  }

for (const dialog of document.querySelectorAll('dialog')) {
  dialog.onclick = (event) => {
    const target = event.target as Element
    if (target === dialog || target.closest('a, [data-close]')) dialog.close()
  }
}

const zoom = one<HTMLDialogElement>('#zoom')
for (const button of all('[data-zoom]'))
  button.onclick = () => {
    const pickVisible = (root: ParentNode | null) =>
      root
        ? [...root.querySelectorAll<HTMLImageElement>('img')].find(
            (i) => getComputedStyle(i).display !== 'none',
          )
        : undefined
    const shot =
      pickVisible(button) ||
      pickVisible(document.querySelector('.gallery-panel:not([hidden]) .screen:not([hidden])'))
    if (!shot) return
    const img = one<HTMLImageElement>('img', zoom)
    img.src = shot.src
    img.alt = shot.alt
    zoom.showModal()
  }
one('img', zoom).onclick = () => zoom.close()

// Homepage preview gallery: always show full 8-tab desktop gallery on desktop (never trap dark mode in 1 image).
const panels = all('.gallery-panel')
const modes = all('[data-mode]')
function mode(index: number) {
  modes.forEach((button, i) => {
    pressed(button, index === i)
    panels[i].hidden = index !== i
  })
}
if (modes.length) {
  mode(matchMedia('(max-width:740px)').matches ? 1 : 0)
  modes.forEach((button, i) => (button.onclick = () => mode(i)))
  for (const panel of panels) {
    const tabs = all('.shot-tabs button', panel)
    const screens = all('.screen', panel)
    tabs.forEach(
      (tab, i) =>
        (tab.onclick = () => {
          tabs.forEach((button, j) => {
            pressed(button, i === j)
            screens[j].hidden = i !== j
          })
          tab.scrollIntoView({ block: 'nearest', inline: 'nearest' })
        }),
    )
  }
}

// Devices page filter: truthfully track both total matching models and fully-verified count.
const filter = one<HTMLInputElement>('.filter input')
if (filter) {
  const models = all('[data-model]')
  const buttons = all('[data-tier]')
  const normalize = (s: string) => s.toLowerCase().replace(/\s+/g, '')
  const statusEl = one('.results [role=status]')
  const summary = statusEl.textContent
  let selected = ''
  function update() {
    let n = 0
    let verified = 0
    for (const item of models) {
      item.hidden =
        (!!selected && item.dataset.grade !== selected) ||
        !normalize(item.dataset.model!).includes(normalize(filter.value))
      if (!item.hidden) {
        n++
        if (item.dataset.verified !== 'false') verified++
      }
    }
    buttons.forEach((b) => pressed(b, b.dataset.tier === selected))
    statusEl.textContent = !selected && !normalize(filter.value)
      ? summary
      : verified < n ? `共 ${n} 款支持机型（${verified} 款真机实测）` : `共 ${n} 款真机实测机型`
    one('#empty').hidden = n > 0
  }
  filter.oninput = update
  buttons.forEach(
    (b) =>
      (b.onclick = () => {
        selected = b.dataset.tier!
        update()
      }),
  )
  one('#empty button').onclick = () => {
    filter.value = selected = ''
    update()
    filter.focus()
  }
  update()
}

// Download page: detect current OS, promote matching card CTA, demote secondary OS buttons.
const osCards = all('.platforms section[data-os]')
if (osCards.length) {
  const ua = navigator.userAgent || ''
  let detected = ''
  if (/Android/i.test(ua)) detected = 'android'
  else if (/Macintosh|Mac OS X/i.test(ua) && !/iPhone|iPad|iPod/i.test(ua)) detected = 'macos'
  else if (/Windows/i.test(ua)) detected = 'windows'
  else if (/Linux/i.test(ua)) detected = 'linux'

  if (detected) {
    for (const card of osCards) {
      const match = card.dataset.os === detected
      card.classList.toggle('is-recommended', match)
      const badge = card.querySelector<HTMLElement>('.os-badge')
      if (badge) badge.hidden = !match
      for (const btn of all('.asset-list .btn', card)) {
        btn.classList.toggle('primary', match)
      }
    }
  }
}

const version = one('#version')
if (version) {
  // Prefer dl.zteplus.org (China-friendly Cloudflare edge cache), falling back to GitHub API.
  const repo = 'MiohalationM/zteplus'
  const dlOrigin = 'https://dl.zteplus.org'
  const fetchLatest = () =>
    fetch(`${dlOrigin}/latest.json`, { signal: AbortSignal.timeout?.(5000) })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('mirror_status'))))
      .catch(() =>
        fetch(`https://api.github.com/repos/${repo}/releases/latest`, { signal: AbortSignal.timeout?.(5000) }).then(
          (r) => (r.ok ? r.json() : null),
        ),
      )

  fetchLatest()
    .then((data) => {
      if (!data || !/^v\d+\.\d+\.\d+$/.test(data.tag_name) || !Array.isArray(data.assets)) return
      const assets = all('[data-asset]')
      const names = new Set(data.assets.map((a: { name?: string }) => a.name).filter(Boolean))
      if (!assets.every((el) => names.has(el.dataset.asset))) return
      const dlBase = `${dlOrigin}/${data.tag_name}/`
      const ghBase = `https://github.com/${repo}/releases/download/${data.tag_name}/`
      for (const el of assets) el.setAttribute('href', dlBase + el.dataset.asset)
      for (const el of all('[data-github-asset]')) el.setAttribute('href', ghBase + el.dataset.githubAsset)
      version.textContent = `${data.tag_name} · 官方加速分流（dl.zteplus.org）`
    })
    .catch(() => {
      /* Keep links to the pinned release when offline or rate limited. */
    })
}

// Tactile copy buttons (code blocks & Skill raw copy) with race-free timers & aria-live announcements.
const copyTimers = new WeakMap<HTMLElement, number>()
async function handleCopyClick(button: HTMLElement, text: string, fallbackNode: HTMLElement | null, idleLabel: string) {
  const label = one('span', button)
  const prevTimer = copyTimers.get(button)
  if (prevTimer) window.clearTimeout(prevTimer)
  let delay = 2000
  try {
    await navigator.clipboard.writeText(text)
    label.textContent = '已复制'
    button.classList.add('is-copied')
    announce('已复制到剪贴板')
  } catch {
    if (fallbackNode) {
      const range = document.createRange()
      range.selectNodeContents(fallbackNode)
      getSelection()?.removeAllRanges()
      getSelection()?.addRange(range)
    }
    label.textContent = '已选中，请手动复制'
    delay = 4000
    announce('请按快捷键手动复制已选中内容')
  }
  const timer = window.setTimeout(() => {
    label.textContent = idleLabel
    button.classList.remove('is-copied')
    copyTimers.delete(button)
  }, delay)
  copyTimers.set(button, timer)
}

for (const button of all('[data-copy]')) {
  button.onclick = () => {
    const code = one('code', button.closest('.code-block')!)
    void handleCopyClick(button, code.textContent || '', code, '复制')
  }
}

for (const button of all('[data-copy-raw]')) {
  button.onclick = () => {
    const ta = button.closest('.skill-guide')?.querySelector<HTMLTextAreaElement>('textarea')
    if (!ta) return
    void handleCopyClick(button, ta.value, null, '复制 Skill 原文')
  }
}

for (const button of all('[data-copy-text]')) {
  const idleLabel = button.querySelector('span')?.textContent || '复制'
  button.onclick = () => {
    const value = button.dataset.copyText || ''
    if (!value) return
    void handleCopyClick(button, value, null, idleLabel)
  }
}

// Docs sidebar viewport scroll (only when hidden), outline scrollspy (including bottom-of-page), and mobile back-to-top.
if (one('.side')) {
  const side = one('.side')
  const current = side.querySelector<HTMLElement>('[aria-current]')
  if (current) {
    const top = current.offsetTop
    if (top < side.scrollTop + 40 || top + current.offsetHeight > side.scrollTop + side.clientHeight - 40) {
      side.scrollTop = Math.max(0, top - side.clientHeight / 2)
    }
  }
  const toc = all('.outline .h2, .outline .h3')
  const headings = toc.map((a) => document.getElementById(a.getAttribute('href')!.slice(1))!).filter(Boolean)
  const mobileTop = document.querySelector<HTMLElement>('.mobile-top')
  let previous = -1
  function track() {
    if (mobileTop) {
      mobileTop.classList.toggle('is-visible', window.scrollY > 420)
    }
    if (!headings.length) return
    const atBottom = window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 24
    const index = atBottom
      ? headings.length - 1
      : headings.findLastIndex((h) => h.getBoundingClientRect().top <= 150)
    if (index === previous) return
    toc[previous]?.removeAttribute('aria-current')
    if (index >= 0) {
      const active = toc[index]
      active.setAttribute('aria-current', 'location')
      const outline = active.parentElement!
      if (
        active.offsetTop < outline.scrollTop ||
        active.offsetTop + active.offsetHeight > outline.scrollTop + outline.clientHeight
      )
        outline.scrollTop = active.offsetTop - outline.clientHeight / 2
    }
    previous = index
  }
  addEventListener('scroll', track, { passive: true })
  track()
}

// Local document search with CJK/ASCII boundary tokenization, group labels, clear button & retry recovery.
const search = one<HTMLDialogElement>('#search')
const query = one<HTMLInputElement>('input', search)
const clearBtn = search.querySelector<HTMLButtonElement>('.search-clear')
const results = one('#results')
const status = one('[role=status]', search)
const suggested = [
  '/docs/install-and-restore/',
  '/docs/compatibility/',
  '/docs/plugin-beta/',
  '/docs/skills/zteplus-router/',
]
let items: SearchItem[] = []
let cursor = -1

function tokenizeQuery(raw: string): string[] {
  const spaced = raw
    .trim()
    .toLowerCase()
    .replace(/([\u4e00-\u9fff])([a-z0-9])/g, '$1 $2')
    .replace(/([a-z0-9])([\u4e00-\u9fff])/g, '$1 $2')
  return spaced.split(/\s+/).filter(Boolean)
}

function renderResultRow(item: SearchItem, terms: string[]) {
  const link = document.createElement('a')
  link.href = item.path
  const head = document.createElement('div')
  head.className = 'res-head'
  const name = document.createElement('strong')
  name.textContent = item.title + (item.section ? ' / ' + item.section : '')
  head.append(name)
  if (item.group) {
    const tag = document.createElement('em')
    tag.className = 'res-group'
    tag.textContent = item.group
    head.append(tag)
  }
  const p = document.createElement('span')
  const firstTerm = terms[0] || ''
  const pos = firstTerm ? Math.max(0, item.body.toLowerCase().indexOf(firstTerm) - 30) : 0
  p.textContent = (pos ? '…' : '') + item.body.slice(pos, pos + 115)
  if (terms.length) {
    for (const node of [name, p]) {
      const value = node.textContent!
      const term = terms.find((t) => value.toLowerCase().includes(t))
      if (!term) continue
      const start = value.toLowerCase().indexOf(term)
      const mark = document.createElement('mark')
      mark.textContent = value.slice(start, start + term.length)
      node.replaceChildren(value.slice(0, start), mark, value.slice(start + term.length))
    }
  }
  link.append(head, p)
  return link
}

function showMatches() {
  if (clearBtn) clearBtn.hidden = !query.value.trim()
  if (!items.length) return
  const terms = tokenizeQuery(query.value)
  const matches = items
    .map((item) => {
      if (!terms.length) return { item, score: suggested.includes(item.path) ? 1 : 0 }
      const [title, section, group, body] = [item.title, item.section, item.group || '', item.body].map(
        (text) => text.toLowerCase(),
      )
      let score = 0
      for (const t of terms) {
        const points = section.includes(t)
          ? 10
          : title.includes(t)
            ? 6
            : group.includes(t)
              ? 3
              : body.includes(t)
                ? 1
                : 0
        if (!points) return { item, score: 0 }
        score += points
      }
      return { item, score: score + Number(!section) }
    })
    .filter((m) => m.score)
    .sort((a, b) => b.score - a.score)

  cursor = -1
  results.replaceChildren()

  if (terms.length && !matches.length) {
    status.textContent = '没有找到相关内容，试试缩短关键词或浏览常用文档：'
    for (const item of items.filter((it) => suggested.includes(it.path))) {
      results.append(renderResultRow(item, []))
    }
    return
  }

  status.textContent = !terms.length
    ? '常用文档'
    : `找到 ${matches.length} 个段落${matches.length > 35 ? '，显示前 35 个' : ''}`

  for (const { item } of matches.slice(0, 35)) {
    results.append(renderResultRow(item, terms))
  }
  results.parentElement!.scrollTop = 0
}

async function loadIndex() {
  status.textContent = '正在加载本地索引…'
  results.replaceChildren()
  try {
    const res = await fetch('/assets/search.json')
    if (!res.ok) throw new Error('HTTP ' + res.status)
    items = await res.json()
    showMatches()
  } catch {
    status.textContent = '未能读取索引，请检查网络后重试。'
    const retry = document.createElement('button')
    retry.type = 'button'
    retry.className = 'search-retry'
    retry.textContent = '重新加载索引'
    retry.onclick = () => void loadIndex()
    results.replaceChildren(retry)
  }
}

async function openSearch() {
  search.showModal()
  query.focus()
  query.select()
  if (items.length) return showMatches()
  await loadIndex()
}

if (clearBtn) {
  clearBtn.onclick = () => {
    query.value = ''
    showMatches()
    query.focus()
  }
}

all('[data-search]').forEach((button) => (button.onclick = openSearch))
query.oninput = showMatches
query.onkeydown = (event) => {
  const list = all('a', results)
  if (event.isComposing || !list.length) return
  if (event.key === 'Enter') list[Math.max(0, cursor)].click()
  if (!['ArrowUp', 'ArrowDown'].includes(event.key)) return
  event.preventDefault()
  const next = event.key === 'ArrowDown' ? cursor + 1 : cursor < 0 ? list.length - 1 : cursor - 1
  cursor = (next + list.length) % list.length
  list.forEach((el, i) => el.classList.toggle('active', i === cursor))
  list[cursor].scrollIntoView({ block: 'nearest' })
}
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault()
    document.querySelector<HTMLDialogElement>('dialog[open]')?.close()
    openSearch()
  }
})
if (!/Mac|iPhone|iPad/i.test(navigator.userAgent || '')) {
  for (const kbd of all('kbd')) {
    if (kbd.textContent?.includes('⌘')) kbd.textContent = 'Ctrl K'
  }
}
