const frame = document.querySelector('iframe')!
const root = document.documentElement
const darkMQ = matchMedia('(prefers-color-scheme: dark)')

function pushThemeToFrame(value: 'light' | 'dark', clearSaved: boolean) {
  root.dataset.theme = value
  try {
    if (clearSaved) {
      localStorage.removeItem('site-theme')
      localStorage.removeItem('zteplus-theme')
    } else {
      localStorage.setItem('site-theme', value)
      localStorage.setItem('zteplus-theme', value)
    }
  } catch {}
  frame.contentWindow?.postMessage({ hostTheme: value, followSystem: clearSaved }, location.origin)
}

darkMQ.addEventListener('change', (e) => {
  pushThemeToFrame(e.matches ? 'dark' : 'light', true)
})

const switches = document.querySelectorAll<HTMLButtonElement>('[data-size]')
for (const btn of switches)
  btn.onclick = () => {
    root.classList.toggle('demo-phone', btn.dataset.size === 'phone')
    switches.forEach((b) => b.setAttribute('aria-pressed', String(btn === b)))
  }
const message = document.querySelector<HTMLElement>('[role=status]')!
let timeout = 0
document.querySelector<HTMLButtonElement>('#reset')!.onclick = () => {
  frame.contentWindow!.location.replace('/demo/console.html')
  message.hidden = false
  clearTimeout(timeout)
  timeout = window.setTimeout(() => (message.hidden = true), 1600)
}
addEventListener('message', (e) => {
  if (
    e.source === frame.contentWindow &&
    e.origin === location.origin &&
    ['dark', 'light'].includes(e.data?.demoTheme)
  ) {
    const next = e.data.demoTheme as 'dark' | 'light'
    root.dataset.theme = next
    try {
      const sys = darkMQ.matches ? 'dark' : 'light'
      if (next === sys) {
        localStorage.removeItem('site-theme')
        localStorage.removeItem('zteplus-theme')
      } else {
        localStorage.setItem('site-theme', next)
        localStorage.setItem('zteplus-theme', next)
      }
    } catch {}
  }
})

export {}
