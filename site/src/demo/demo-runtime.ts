import { household, devices, type RequestData } from './household.ts'
import { dns } from './dns.ts'
import { changed, system } from './system.ts'
import { plugins, items, getPlugin } from './plugins.ts'
import { framesSetup } from './frames.ts'
declare const DEMO_SKILL: string

const nativeFetch = window.fetch.bind(window)
// Force uploadForm() onto the mocked window.fetch path so locally selected
// .rpkg or OTA files are inspected purely in-browser and never hit /api/v1/.
Object.defineProperty(window, 'XMLHttpRequest', {
  value: undefined,
  configurable: true,
  writable: true,
})
window.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input.toString(), location.href)
  if (url.origin !== location.origin) return Response.error()
  if (url.pathname === '/') return new Response(document.documentElement.outerHTML)
  if (url.pathname === '/licenses.txt') return nativeFetch('/demo/licenses.txt')
  if (url.pathname.startsWith('/assets/')) return nativeFetch(input, init)
  if (!url.pathname.startsWith('/api/v1/')) return Response.error()
  const path = url.pathname.slice(7)
  if (path === '/ai/skill')
    return new Response(DEMO_SKILL, { headers: { 'Content-Type': 'text/plain;charset=utf-8' } })
  try {
    const method = init?.method || 'GET'
    const raw = init?.body
    const body =
      raw instanceof FormData
        ? Object.fromEntries(raw.entries())
        : typeof raw === 'string'
          ? JSON.parse(raw)
          : {}
    const req: RequestData = { method, body, path, query: url.searchParams }
    const data = path.startsWith('/rpkg') ? await plugins(req) : (household(req) ?? dns(req) ?? system(req))
    changed(req)
    return Response.json(data)
  } catch (e) {
    return Response.json(
      { error: 'demo', message: e instanceof Error ? e.message : '演示操作失败' },
      { status: 400 },
    )
  }
}
class LocalStream extends EventTarget {
  private emit = (e: Event) =>
    this.dispatchEvent(new MessageEvent('sample', { data: JSON.stringify((e as CustomEvent).detail) }))
  constructor() {
    super()
    addEventListener('demo-sample', this.emit)
  }
  close() {
    removeEventListener('demo-sample', this.emit)
  }
}
window.EventSource = LocalStream as unknown as typeof EventSource
// Keep the console's own route reader intact without adding a parent history entry.
const replace = history.replaceState.bind(history)
history.pushState = history.replaceState = (state, title, url) => replace(state, title, url)
framesSetup()
document.addEventListener(
  'click',
  (e) => {
    const a = (e.target as Element).closest<HTMLAnchorElement>('a[href]')
    if (!a) return
    if (a.href === `http://${location.hostname}/`) {
      e.preventDefault()
      alert('演示未连接真实路由器，无法打开原厂管理页面。')
    } else if (a.origin === location.origin && a.pathname.startsWith('/api/')) {
      e.preventDefault()
      void fetch(a.href)
        .then((r) => r.blob())
        .then((data) => {
          const blob = URL.createObjectURL(data)
          const link = document.createElement('a')
          link.href = blob
          link.download = 'demo-snapshot.json'
          link.click()
          setTimeout(() => URL.revokeObjectURL(blob), 1000)
        })
    } else if (a.origin === location.origin && a.target === '_blank' && a.pathname === '/plugins') {
      e.preventDefault()
      replace(null, '', a.href)
      dispatchEvent(new PopStateEvent('popstate'))
    }
  },
  true,
)

async function patch(path: string, values: unknown, method = 'POST') {
  const result = await fetch('/api/v1' + path, { method, body: JSON.stringify(values) })
  if (!result.ok) throw Error((await result.json()).message)
  dispatchEvent(new Event('update-pending-readonly'))
}
function scripts() {
  const dialog = document.createElement('dialog')
  dialog.className = 'demo-editor'
  dialog.innerHTML = `<form class="stack"><h2>脚本插件</h2><small>脚本只保存在本次演示内存里。启停改变模拟状态，不会执行命令。请勿填入凭据。</small>
 <select aria-label="选择脚本"><option value="">新建脚本</option></select>
 <label>插件 ID<input name="id" required maxlength="48" pattern="[a-z0-9][a-z0-9_\\-]*" placeholder="my-task"></label>
 <label>名称<input name="title" required maxlength="48" placeholder="我的脚本"></label>
 <label>启动脚本<textarea name="run" rows="4" required spellcheck="false"></textarea></label>
 <label>停止脚本<textarea name="stop" rows="2" spellcheck="false"></textarea></label>
 <small role="alert"></small><div class="row"><button class="btn primary">保存并模拟启动</button><button class="btn" type="button">取消</button></div></form>`
  const form = dialog.querySelector('form')!
  const select = dialog.querySelector('select')!
  const [id, name] = dialog.querySelectorAll('input')
  const [run, stop] = dialog.querySelectorAll('textarea')
  for (const p of items()) if (getPlugin(p.id)?.script) select.add(new Option(p.manifest.name, p.id))
  const fill = () => {
    const p = getPlugin(select.value)
    id.value = select.value
    id.readOnly = !!p
    name.value = p?.item.manifest.name || ''
    run.value = p?.script?.run_script || '#!/bin/sh\necho "Demo"'
    stop.value = p?.script?.stop_script || '#!/bin/sh\n'
  }
  fill()
  select.onchange = fill
  dialog.querySelector<HTMLButtonElement>('[type=button]')!.onclick = () => dialog.close()
  dialog.onclose = () => dialog.remove()
  form.onsubmit = async (e) => {
    e.preventDefault()
    try {
      await patch('/rpkg/script', {
        id: id.value,
        name: name.value,
        run_script: run.value,
        stop_script: stop.value,
      })
      dialog.close()
    } catch (e) {
      dialog.querySelector('[role=alert]')!.textContent = (e as Error).message
    }
  }
  document.body.append(dialog)
  dialog.showModal()
}
// These two optional controls exist only in the demonstration.
function controls() {
  const top = document.querySelector('.rpkg-topbar-actions')
  if (top && !top.querySelector('[data-scripts]')) {
    const button = document.createElement('button')
    button.className = 'btn'
    button.dataset.scripts = ''
    button.textContent = '脚本演示'
    button.onclick = scripts
    top.prepend(button)
  }
  const row = document.querySelector('.device-identity')
  if (row && !row.parentElement?.querySelector('.demo-limit')) {
    const device = devices.find((d) => row.textContent?.includes(d.mac))
    if (!device) return
    const controls = document.createElement('div')
    controls.className = 'demo-limit row wrap'
    controls.innerHTML = `<label>模拟限速　<input aria-label="模拟限速" type="number" min="0" max="2500" placeholder="0" style="width:6em"> Mbps</label><button type="button" class="btn">应用</button><small>0 表示不限速</small>`
    const input = controls.querySelector('input')!
    input.value = String(device.limit || 0)
    controls.querySelector('button')!.onclick = async () => {
      if (!input.reportValidity()) return
      await patch('/devices/' + encodeURIComponent(device.mac), { limit: Number(input.value) }, 'PATCH')
      controls.querySelector('small')!.textContent = Number(input.value) ? '限速已生效' : '已取消限速'
    }
    row.after(controls)
  }
}
addEventListener('DOMContentLoaded', () => {
  const css = document.createElement('style')
  css.textContent = `.demo-editor{margin:auto;padding:24px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:18px;width:min(480px,94vw);max-height:92dvh;overflow:auto}.demo-editor label{display:grid;gap:5px}.demo-editor textarea{font-family:monospace}.demo-editor::backdrop{background:#0d172955}.rpkg-topbar-actions{display:flex;gap:6px;flex-wrap:wrap}.demo-limit{margin:8px 0}@media(max-width:720px){.demo-editor{padding:16px}.demo-editor .stack{gap:10px}.demo-editor textarea{min-height:64px}}`
  document.head.append(css)
  new MutationObserver(controls).observe(document.body, { childList: true, subtree: true })
  controls()
})
