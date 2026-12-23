import type { SearchItem } from './shared.ts'

const one = <T extends HTMLElement = HTMLElement>(selector: string, root: ParentNode = document) =>
  root.querySelector<T>(selector)!
const all = (selector: string, root: ParentNode = document) => [
  ...root.querySelectorAll<HTMLElement>(selector),
]
const pressed = (el: HTMLElement, on: boolean) => el.setAttribute('aria-pressed', String(on))
const theme = document.documentElement
one('#theme').onclick = () => {
  const value = theme.dataset.theme === 'dark' ? 'light' : 'dark'
  theme.dataset.theme = value
  try {
    localStorage.setItem('site-theme', value)
  } catch {}
}

for (const button of all('[data-open]'))
  button.onclick = () => {
    const target = one('#' + button.dataset.open)
    if (target instanceof HTMLDialogElement) return target.showModal()
    const drawer = one<HTMLDialogElement>('#doc-drawer')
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
    const shot =
      one<HTMLImageElement>('img', button) ||
      one<HTMLImageElement>('.gallery-panel:not([hidden]) .screen:not([hidden]) img')
    const img = one<HTMLImageElement>('img', zoom)
    img.src = shot.src
    img.alt = shot.alt
    zoom.showModal()
  }
one('img', zoom).onclick = () => zoom.close()

const panels = all('.gallery-panel')
const modes = all('[data-mode]')
function mode(index: number) {
  modes.forEach((button, i) => {
    pressed(button, index === i)
    panels[i].hidden = index !== i
  })
}
if (modes.length) {
  mode(matchMedia('(max-width:740px)').matches ? 1 : theme.dataset.theme === 'dark' ? 2 : 0)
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

const filter = one<HTMLInputElement>('.filter input')
if (filter) {
  const models = all('[data-model]')
  const buttons = all('[data-tier]')
  const normalize = (s: string) => s.toLowerCase().replace(/\s+/g, '')
  let selected = ''
  function update() {
    let n = 0
    for (const item of models) {
      item.hidden =
        (!!selected && item.dataset.grade !== selected) ||
        !normalize(item.dataset.model!).includes(normalize(filter.value))
      if (!item.hidden) n++
    }
    buttons.forEach((b) => pressed(b, b.dataset.tier === selected))
    one('.results [role=status]').textContent = `共 ${n} 款真机验证`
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

const version = one('#version')
if (version) {
  // Only upgrade the static release links when the complete matching set is available.
  const repo = 'MiohalationM/zteplus'
  fetch(`https://api.github.com/repos/${repo}/releases/latest`, { signal: AbortSignal.timeout?.(5000) })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data || !/^v\d+\.\d+\.\d+$/.test(data.tag_name)) return
      const assets = all('[data-asset]')
      const base = `https://github.com/${repo}/releases/download/${data.tag_name}/`
      if (
        !assets.every((el) =>
          data.assets.some(
            (asset: { browser_download_url: string }) =>
              asset.browser_download_url === base + el.dataset.asset,
          ),
        )
      )
        return
      for (const el of assets) el.setAttribute('href', base + el.dataset.asset)
      version.textContent = `${data.tag_name} · GitHub 最新发布`
    })
    .catch(() => {
      /* Keep links to the pinned release when offline or rate limited. */
    })
}

for (const button of all('[data-copy]'))
  button.onclick = async () => {
    const code = one('code', button.closest('.code-block')!)
    const label = one('span', button)
    try {
      await navigator.clipboard.writeText(code.textContent || '')
      label.textContent = '已复制'
    } catch {
      const range = document.createRange()
      range.selectNodeContents(code)
      getSelection()?.removeAllRanges()
      getSelection()?.addRange(range)
      label.textContent = '已选中，请手动复制'
    }
    setTimeout(() => (label.textContent = '复制'), 2000)
  }

if (one('.side')) {
  const side = one('.side')
  const current = one('[aria-current]', side)
  side.scrollTop = current.offsetTop - side.clientHeight / 2
  const toc = all('.outline .h2, .outline .h3')
  const headings = toc.map((a) => document.getElementById(a.getAttribute('href')!.slice(1))!)
  let previous = -1
  function track() {
    const index = headings.findLastIndex((h) => h.getBoundingClientRect().top <= 150)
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

const search = one<HTMLDialogElement>('#search')
const query = one<HTMLInputElement>('input', search)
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

function showMatches() {
  if (!items.length) return
  const terms = query.value.trim().toLowerCase().split(/\s+/).filter(Boolean)
  const matches = items
    .map((item) => {
      if (!terms.length) return { item, score: suggested.includes(item.path) ? 1 : 0 }
      const [title, section, body] = [item.title, item.section, item.body].map((text) => text.toLowerCase())
      let score = 0
      for (const t of terms) {
        const points = section.includes(t) ? 10 : title.includes(t) ? 6 : body.includes(t) ? 1 : 0
        if (!points) return { item, score: 0 }
        score += points
      }
      return { item, score: score + Number(!section) }
    })
    .filter((m) => m.score)
    .sort((a, b) => b.score - a.score)
  status.textContent = !terms.length
    ? '常用文档'
    : !matches.length
      ? '没有找到相关内容，试试缩短关键词。'
      : `找到 ${matches.length} 个段落${matches.length > 35 ? '，显示前 35 个' : ''}`
  cursor = -1
  results.replaceChildren()
  for (const { item } of matches.slice(0, 35)) {
    const link = document.createElement('a')
    link.href = item.path
    const name = document.createElement('strong')
    name.textContent = item.title + (item.section ? ' / ' + item.section : '')
    const p = document.createElement('span')
    const pos = Math.max(0, item.body.toLowerCase().indexOf(terms[0]) - 30)
    p.textContent = (pos ? '…' : '') + item.body.slice(pos, pos + 115)
    for (const node of [name, p]) {
      const value = node.textContent!
      const term = terms.find((t) => value.toLowerCase().includes(t))
      if (!term) continue
      const start = value.toLowerCase().indexOf(term)
      const mark = document.createElement('mark')
      mark.textContent = value.slice(start, start + term.length)
      node.replaceChildren(value.slice(0, start), mark, value.slice(start + term.length))
    }
    link.append(name, p)
    results.append(link)
  }
  results.parentElement!.scrollTop = 0
}
async function openSearch() {
  search.showModal()
  query.focus()
  query.select()
  if (items.length) return showMatches()
  status.textContent = '正在加载本地索引…'
  try {
    const res = await fetch('/assets/search.json')
    items = await res.json()
    showMatches()
  } catch {
    status.textContent = '未能读取索引，请检查网络后重新打开搜索。'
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
if (!/Mac|iPhone|iPad/.test(navigator.platform)) one('kbd').textContent = 'Ctrl K'
