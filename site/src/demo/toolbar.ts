const frame = document.querySelector('iframe')!
const root = document.documentElement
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
    root.dataset.theme = e.data.demoTheme
  }
})

export {}
