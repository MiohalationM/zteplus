import DOMPurify from 'dompurify'
import type { RpkgManifest, RpkgReport, UISchema } from '../../../web/src/rpkg.ts'
import { MiB } from './household.ts'

const decode = (bytes?: Uint8Array) => new TextDecoder().decode(bytes)
type Files = Map<string, Uint8Array>
const maxArchive = 64 * MiB
async function unpack(file: File) {
  if (!file || !file.size || file.size > 32 * MiB) throw Error('请选择 32 MiB 以内的插件包')
  const bytes = await file.arrayBuffer()
  let tar = new Uint8Array(bytes)
  if (tar[0] === 31 && tar[1] === 139) {
    const reader = file.stream().pipeThrough(new DecompressionStream('gzip')).getReader()
    const chunks: Uint8Array[] = []
    let length = 0
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      length += value.byteLength
      if (length > maxArchive) {
        await reader.cancel()
        throw Error('解包超过 64 MiB')
      }
      chunks.push(value)
    }
    tar = new Uint8Array(length)
    let offset = 0
    for (const part of chunks) {
      tar.set(part, offset)
      offset += part.length
    }
  }
  const files: Files = new Map()
  for (let start = 0; start + 512 <= tar.length;) {
    const header = tar.subarray(start, start + 512)
    if (header.every((b) => !b)) break
    const read = (i: number, n: number) => decode(header.subarray(i, i + n)).split('\0')[0]
    const type = read(156, 1)
    const prefix = read(345, 155)
    const name = ((prefix ? prefix + '/' : '') + read(0, 100)).replace(/^(\.\/)+/, '')
    const octal = read(124, 12).trim()
    const size = parseInt(octal, 8)
    const check = header.reduce((n, b, i) => n + (i >= 148 && i < 156 ? 32 : b), 0)
    if (!/^[0-7]+$/.test(octal) || check !== parseInt(read(148, 8), 8) || start + size + 512 > tar.length)
      throw Error('tar 文件损坏')
    start += 512
    if (type === '0' || !type) {
      if (
        !name ||
        name.startsWith('/') ||
        name.includes('\\') ||
        name.split('/').includes('..') ||
        files.has(name) ||
        files.size >= 1024
      )
        throw Error('包内文件路径或数量异常')
      files.set(name, tar.subarray(start, start + size))
    } else if (!['5', 'g', 'x'].includes(type)) throw Error('演示仅接受普通文件与目录')
    start += Math.ceil(size / 512) * 512
  }
  const sha = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('')
  return { files, sha }
}
function image(name: string, data?: Uint8Array) {
  const ext = name.split('.').at(-1)?.toLowerCase()
  if (!data || data.length > MiB || !ext || !/^(png|webp|jpe?g|svg)$/.test(ext)) return ''
  let raw = ''
  for (let i = 0; i < data.length; i += 8192) raw += String.fromCharCode(...data.subarray(i, i + 8192))
  return 'data:image/' + (ext === 'svg' ? 'svg+xml' : ext === 'jpg' ? 'jpeg' : ext) + ';base64,' + btoa(raw)
}
export async function customIcon(file: File) {
  if (!file || file.size > 65536) throw Error('请选择不超过 64 KiB 的图片')
  const data = image(file.name, new Uint8Array(await file.arrayBuffer()))
  if (!data) throw Error('无效图标')
  return data
}
// Parse in an inert template. Never mount uploaded code in the console's origin.
// Only packaged images and styles are inlined, inside an opaque, scriptless frame.
function staticPage(m: RpkgManifest, files: Files) {
  const root = (m.web_ui?.static_dir || '').replace(/\/$/, '')
  const entry = (m.web_ui?.path || '/index.html').replace(/\/$/, '/index.html')
  const path = [root, entry.replace(/^\/+/, '')].filter(Boolean).join('/')
  const data = files.get(path) ?? files.get('index.html')
  if (!data || data.length > 2 * MiB) throw Error('未找到有效的静态入口页面')
  const template = document.createElement('template')
  template.innerHTML = decode(data)
  const doc = template.content
  function resolve(url: string) {
    if (!url || url.startsWith('//') || url.includes(':')) return ''
    const base = 'https://package.invalid/' + (url.startsWith('/') ? root + '/' : path)
    try {
      return new URL(url.replace(/^\/+/, ''), base).pathname.slice(1)
    } catch {
      return ''
    }
  }
  let inlineBytes = 0
  function reserve(size: number) {
    inlineBytes += size
    if (inlineBytes > 3 * MiB) throw Error('静态预览资源过大')
  }
  for (const link of doc.querySelectorAll('link[rel=stylesheet]')) {
    const css = files.get(resolve(link.getAttribute('href') || ''))
    if (css && css.length < MiB) {
      reserve(css.length)
      const style = document.createElement('style')
      style.textContent = decode(css)
      link.replaceWith(style)
    }
  }
  for (const img of doc.querySelectorAll('img')) {
    const name = resolve(img.getAttribute('src') || '')
    reserve(files.get(name)?.length || 0)
    const src = image(name, files.get(name))
    if (src) img.setAttribute('src', src)
    else img.removeAttribute('src')
  }
  if (template.innerHTML.length > 4 * MiB) throw Error('静态预览内容过大')
  return DOMPurify.sanitize(template.innerHTML, {
    USE_PROFILES: { html: true },
    WHOLE_DOCUMENT: true,
    FORBID_TAGS: [
      'script',
      'frame',
      'iframe',
      'object',
      'base',
      'form',
      'meta',
      'link',
      'video',
      'audio',
      'source',
      'embed',
      'template',
    ],
    FORBID_ATTR: [
      'href',
      'srcset',
      'action',
      'formaction',
      'ping',
      'background',
      'autofocus',
      'target',
      'srcdoc',
    ],
  })
}
export async function inspect(file: File) {
  const { files, sha } = await unpack(file)
  function json<T>(name: string): T {
    const data = files.get(name)
    if (!data || data.length > 256 * 1024) throw Error('无效的 ' + name)
    return JSON.parse(decode(data))
  }
  const m = json<RpkgManifest>('manifest.json')
  if (
    !m ||
    m.format !== 1 ||
    typeof m.id !== 'string' ||
    !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(m.id) ||
    !m.name ||
    typeof m.name !== 'string' ||
    typeof m.version !== 'string' ||
    !['service', 'task', 'page'].includes(m.kind)
  )
    throw Error('请检查 RPKG v1 清单')
  const schema = files.has('ui-schema.json') ? json<UISchema>('ui-schema.json') : undefined
  if (
    schema &&
    ((schema.fields && !Array.isArray(schema.fields)) ||
      (schema.sections && !Array.isArray(schema.sections)))
  )
    throw Error('无效的配置表单')
  const fields = [...(schema?.fields || []), ...(schema?.sections || []).flatMap((s) => s.fields)]
  if (
    fields.length > 256 ||
    fields.some(
      (f) =>
        !f ||
        typeof f.key !== 'string' ||
        typeof f.label !== 'string' ||
        (f.options && !Array.isArray(f.options)),
    )
  )
    throw Error('无效的配置表单')
  const permissions = [
    m.privileged ? '特权模式' : '普通权限',
    m.network ? '网络声明 ' + JSON.stringify(m.network) : '无网络钩子',
    m.memory_mb && '内存 ' + m.memory_mb + ' MiB',
  ]
  const report: RpkgReport = {
    manifest: m,
    schema,
    files: Array.from(files, ([path, b]) => ({ path, size: b.length })),
    package_bytes: file.size,
    expanded_bytes: [...files.values()].reduce((n, b) => n + b.length, 0),
    package_sha256: sha,
    signature_status: files.has('signature.sig') ? 'signed_unverified' : 'unsigned',
    publisher: m.publisher,
    warnings: [
      permissions.filter(Boolean).join(' · '),
      '仅在浏览器内存中预览，不执行包内程序、脚本或网络请求。',
    ],
  }
  if (m.icon && (files.get(m.icon)?.byteLength || 0) > 64 * 1024) throw Error('图标不能超过 64 KiB')
  const icon = m.icon ? image(m.icon, files.get(m.icon)) : undefined
  const page = m.kind === 'page' ? staticPage(m, files) : undefined
  const config_files = Object.fromEntries(
    (m.config_files || []).map((f) => [f.name, decode(files.get(f.default || 'defaults/' + f.name))]),
  )
  return { report, icon, page, config_files }
}
