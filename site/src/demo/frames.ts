import { getPlugin } from './plugins.ts'
import { official } from './market.ts'
import { dnsConfig } from './dns.ts'
import { record } from './system.ts'

const esc = (s: unknown) =>
  String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
const theme = () => document.documentElement.dataset.theme || 'light'
function wrap(title: string, main: string, script = '') {
  return `<!doctype html><html lang="zh-CN" data-theme="${theme()}"><head><meta charset="utf-8">
 <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
 <style>
 *{box-sizing:border-box}body{margin:0;font:14px/1.6 system-ui;color:var(--fg);overflow-wrap:anywhere}
 :root{--fg:#192329;--muted:#66747d;--accent:#08786c;--panel:#fff;--line:#e3e6e9;--wash:#ebf7f3}
 [data-theme=dark]{color-scheme:dark;--fg:#f2f4f5;--panel:#1b1d21;--muted:#a2a9b6;--accent:#55d8bb;--line:#34383f;--wash:#17352e}
 main{padding:clamp(16px,4vw,34px);border:1px solid var(--line);border-radius:18px;background:var(--panel);max-width:860px;margin:auto}
 h1{font-size:22px;letter-spacing:-.03em;margin:8px 0 20px}
 small,p{color:var(--muted)}small{font-size:12px}
 b,a{color:var(--accent)}section,form{padding:14px 0;border-top:1px solid var(--line);display:flex;align-items:center;gap:12px;flex-wrap:wrap;justify-content:space-between}
 button,input{color:inherit;background:none;border:1px solid var(--line);border-radius:10px;font:inherit;padding:8px 13px}
 button{cursor:pointer;background:var(--wash);color:var(--accent);font-weight:600;border-color:transparent}
 input{min-width:110px;width:100px;flex:1}button:hover{filter:brightness(.95)}
 output{font-weight:650;letter-spacing:-.04em;font-size:48px;display:block;font-variant-numeric:tabular-nums}
 .meter{height:9px;border-radius:8px;background:var(--line);margin:12px 0 28px;overflow:hidden}
 .meter div{height:100%;background:var(--accent);transition:width .08s;width:0}
 </style></head><body><main><small>ZTEPlus　/　插件交互演示</small><h1>${esc(title)}</h1>${main}</main>
 <script>
 const el=id=>document.getElementById(id)
 onmessage=e=>{if(e.source===parent&&e.data.theme)document.documentElement.dataset.theme=e.data.theme}
 const change=data=>parent.postMessage({action:'demo-action',data},'*')
 ${script}
 </script></body></html>`
}
function pluginPage(id: string) {
  const p = getPlugin(id)!
  const m = p.item.manifest
  const genericPreview = () => {
    const repo = p.item.market_repo
    return wrap(
      m.name,
      `<section>${esc(id)} · v${esc(m.version)}<b>${esc(m.arch)} / ${esc(m.kind)}</b></section><p>${esc(m.description)}</p>
 <p>在线演示不运行 Linux ARM64 二进制或本地脚本。真机安装并启动带有 Web 界面的插件后，这里会显示原生后台。</p>
 ${repo ? `<a href="https://github.com/${esc(repo)}" rel="noreferrer" target="_blank">${esc(repo)} ↗</a>` : ''}`,
    )
  }
  if (!official.some((i) => i.repo === p.item.market_repo)) {
    return genericPreview()
  }
  switch (id) {
    case 'lan-speed':
      return wrap(
        '内网测速',
        `<small>模拟局域网下载 · Mbps</small><output id="speed">0.0</output><div class="meter"><div id="bar"></div></div><section><span id="latency">等待开始</span><button id="go">开始测速</button></section>`,
        `el('go').onclick=()=>{change();let n=0;el('go').disabled=true;el('latency').textContent='正在模拟传输…';const timer=setInterval(()=>{
 const v=(1-Math.exp(-n/7))*(837+19*Math.sin(n/3));el('speed').textContent=v.toFixed(1);el('bar').style.width=v/10+'%';
 if(++n===55){clearInterval(timer);el('go').disabled=false;el('go').textContent='重新测速';el('latency').textContent='上传 632 Mbps · 延迟 3 ms · 抖动 1 ms'}},65)}`,
      )
    case 'ddns':
      return wrap(
        '动态域名 · DDNS',
        `<section><strong>home.example</strong><b>已同步</b></section>
 <section>AAAA　2001:db8::24 <small>动态前缀 + 设备后缀</small></section>
 <section><span id="time">上次同步 · 5 分钟前</span><button id="go">立即同步</button></section>`,
        `el('go').onclick=()=>{change();el('time').textContent='模拟同步成功 · '+new Date().toLocaleTimeString()}`,
      )
    case 'wireguard':
      return wrap(
        '回家组网 · WireGuard',
        `<section>家庭网关 · 10.8.0.1<b>运行中</b></section><section>随身手机 · 10.8.0.2<button id="go">扫码配置预览</button></section>
 <div hidden id="preview"><canvas width="126" height="126" id="code"></canvas><p>仅展示配对流程，示意码不含密钥，无法扫码连接。</p></div>`,
        `el('go').onclick=()=>{change();el('preview').hidden=!el('preview').hidden;const g=el('code').getContext('2d');g.fillStyle='white';g.fillRect(0,0,126,126);g.fillStyle='#143e3d';for(let i=0;i<441;i++)if(Math.sin(i*73)>0)g.fillRect(i%21*6,Math.floor(i/21)*6,6,6)}`,
      )
    case 'tailscale':
      return wrap(
        '异地组网 · Tailscale',
        `<section>家庭路由器<b>在线</b></section><section>随身手机<b>在线</b></section><section>子网路由 · 192.168.5.0/24<button id="go">启用子网路由</button></section>`,
        `el('go').onclick=()=>{change();el('go').textContent=el('go').textContent.startsWith('启用')?'停用子网路由':'启用子网路由'}`,
      )
    case 'home-dns':
      return wrap(
        '家庭内网域名',
        `<div id="hosts">${dnsConfig.hosts.map((h) => `<section>${esc(h.domain)}<b>${esc(h.ip)}</b></section>`).join('')}</div>
 <form id="add"><input id="name" required placeholder="域名" aria-label="域名"><input id="ip" required placeholder="内网 IP" aria-label="内网 IP"><button id="save" type="button">添加记录</button></form><small>修改同步到演示控制台的内网域名。</small>`,
        `el('save').onclick=()=>{if(!el('add').reportValidity())return;const domain=el('name').value,ip=el('ip').value;const row=document.createElement('section');row.textContent=domain+'　'+ip;el('hosts').append(row);change({domain,ip});el('add').reset()}`,
      )
    case 'ssh-tunnel':
      return wrap(
        'SSH 内网穿透 · v1.1.0',
        `<section><strong>第 1 步 · 连接 VPS</strong><span id="fp">ED25519 优先 · 待探测</span><button id="probe" type="button">探测并锁定指纹</button></section>
 <section><strong>第 2 步 · 写入 VPS 授权</strong><small>含单端口泛域名监听与受限 authorized_keys</small></section>
 <section><strong>第 3 步 · 保存并一键连通</strong><span id="door">未连接（演示）</span><button id="go" type="button">保存并连接</button></section>
 <section><strong>全屋插件泛域名入口</strong><small>*.home.example · 仅放行已勾选服务</small></section>
 <section><label><input type="checkbox" id="p-dns" checked> 内网域名 home-dns.home.example</label><label><input type="checkbox" id="p-speed"> 内网测速 lan-speed.home.example</label></section>`,
        `el('probe').onclick=()=>{change();el('fp').textContent='SHA256:DEMO…ED25519（已锁定）'}
 el('go').onclick=()=>{change();const open=el('go').textContent==='保存并连接';el('go').textContent=open?'断开连接':'保存并连接';el('door').textContent=open?'已连接（模拟 RTT 28 ms）· 泛域名就绪':'未连接（演示）'}`,
      )
    default:
      return genericPreview()
  }
}
const frames = new WeakMap<HTMLIFrameElement, string>()
function mount(frame: HTMLIFrameElement, url: string) {
  const id = url.match(/^\/api\/v1\/rpkg-ui\/([^/?]+)/)?.[1]
  if (!id) return false
  const p = getPlugin(id)
  if (!p) return true
  frames.set(frame, id)
  // Never give an imported document script, navigation, storage or same-origin access.
  frame.setAttribute(
    'sandbox',
    p.page !== undefined ? '' : 'allow-scripts allow-popups allow-popups-to-escape-sandbox',
  )
  frame.srcdoc =
    p.page !== undefined
      ? `<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><style>body{font-family:system-ui;background:white;color:#192329}</style>${p.page}`
      : pluginPage(id)
  return true
}
export function framesSetup() {
  // Preact normally sets the property. Cover attribute-based renderers before
  // insertion too, since a mutation observer alone can race the network loader.
  const proto = HTMLIFrameElement.prototype
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'src')!
  Object.defineProperty(proto, 'src', {
    ...descriptor,
    set(this: HTMLIFrameElement, v: string) {
      if (!mount(this, v)) descriptor.set!.call(this, v)
    },
  })
  const attr = proto.setAttribute
  proto.setAttribute = function (key, value) {
    if (key !== 'src' || !mount(this, value)) attr.call(this, key, value)
  }
  function sync() {
    parent.postMessage({ demoTheme: theme() }, location.origin)
    for (const el of document.querySelectorAll('iframe'))
      if (frames.has(el)) el.contentWindow?.postMessage({ theme: theme() }, '*')
  }
  new MutationObserver(sync).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['data-theme'],
  })
  addEventListener('DOMContentLoaded', sync)
  const darkMQ = matchMedia('(prefers-color-scheme: dark)')
  darkMQ.addEventListener('change', (e) => {
    try {
      localStorage.removeItem('zteplus-theme')
    } catch {}
    document.documentElement.dataset.theme = e.matches ? 'dark' : 'light'
    sync()
  })
  addEventListener('message', (e) => {
    if (e.origin === location.origin && ['dark', 'light'].includes(e.data?.hostTheme)) {
      if (e.data.followSystem) {
        try {
          localStorage.removeItem('zteplus-theme')
        } catch {}
      }
      document.documentElement.dataset.theme = e.data.hostTheme
      sync()
      return
    }
    if (e.data?.action !== 'demo-action') return
    const frame = [...document.querySelectorAll('iframe')].find((f) => f.contentWindow === e.source)
    const id = frame && frames.get(frame)
    if (!id || !getPlugin(id)?.item.market_repo) return
    if (id === 'home-dns' && e.data.data) {
      const { domain, ip } = e.data.data
      dnsConfig.hosts.push({ domain, ip, note: '家庭内网域名', enabled: true })
    }
    record('plugin.configure', id)
  })
}
