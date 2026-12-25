import type { PluginItem, RpkgManifest, UISchema, ConfigPatch } from '../../../web/src/rpkg.ts'
import { MiB, iso, type RequestData } from './household.ts'
import { identify, official, release, search } from './market.ts'
import { inspect, customIcon } from './archive.ts'

export type Script = { run_script: string; stop_script: string }
type Installed = {
  item: PluginItem
  bytes: number
  original?: string
  page?: string
  script?: Script
  logs: string[]
}
const installed = new Map<string, Installed>()
export const getPlugin = (id: string) => installed.get(id)
export const items = () => [...installed.values()].map((p) => p.item)
export function storage() {
  const used = [...installed.values()].reduce((n, p) => n + p.bytes, 0)
  const free = 17 * MiB - used
  return {
    plugin_free_bytes: free,
    plugin_total_bytes: 30 * MiB,
    plugin_floor_bytes: 2.5 * MiB,
    plugin_installed_bytes: used,
    plugin_installable_bytes: free - 2.5 * MiB,
    runtime_free_bytes: 212 * MiB,
  }
}
function log(p: Installed, msg: string) {
  p.logs.push(new Date().toLocaleTimeString() + '  ' + msg)
  if (p.logs.length > 60) p.logs.shift()
}
function network(p: PluginItem) {
  const n = p.manifest.network,
    c = p.network_config
  p.network_status.dns_active = !!(p.running && n?.dns_port && c.dns_scope !== 'off')
  p.network_status.redirect_active = !!(
    p.running &&
    (n?.redirect_tcp_port || n?.redirect_udp_port) &&
    c.redirect_scope !== 'off'
  )
}
function start(p: Installed, running = true) {
  const item = p.item
  item.state = running ? 'running' : 'stopped'
  item.running = running
  item.rss_bytes = running ? Math.round(3.6 * MiB) : 0
  item.pid = running ? Math.round(1000 + Math.random() * 7000) : undefined
  item.started_at = running ? iso() : undefined
  network(item)
  log(p, running ? '模拟服务启动，配置已应用' : '模拟服务已停止')
}
function install(
  manifest: RpkgManifest,
  bytes: number,
  options: {
    schema?: UISchema
    repo?: string
    icon?: string
    page?: string
    script?: Script
    hash?: string
    signature?: PluginItem['signature_status']
    files?: Record<string, string>
    autoStart?: boolean
  } = {},
) {
  const id = manifest.id,
    previous = installed.get(id)
  if (
    !Number.isSafeInteger(bytes) ||
    bytes <= 0 ||
    bytes > storage().plugin_installable_bytes + (previous?.bytes || 0)
  )
    throw Error('可用空间不足，安装后须保留 2.5 MiB')
  const schema = options.schema
  const fields = [...(schema?.fields || []), ...(schema?.sections?.flatMap((s) => s.fields) || [])]
  const item: PluginItem = {
    id,
    manifest,
    schema,
    signature_status: options.signature || 'unsigned',
    publisher: manifest.publisher,
    package_sha256: options.hash || 'demo',
    state: 'stopped',
    running: false,
    autostart: true,
    config: Object.fromEntries(fields.map((f) => [f.key, f.default ?? ''])),
    config_file_names: Object.keys(options.files || {}),
    config_files: options.files || {},
    can_auto_update: !!options.repo,
    network_config: {
      dns_scope: manifest.network?.dns_port ? 'lan' : 'off',
      redirect_scope: 'off',
      devices: [],
    },
    network_status: {
      dns_active: false,
      dns_answered: 0,
      dns_fallback: 0,
      redirect_active: false,
      ipv6_nat: false,
    },
    web_ui_path:
      options.script || manifest.kind === 'runtime' ? undefined : '/api/v1/rpkg-ui/' + encodeURIComponent(id) + '/',
    icon_url: options.icon,
    mcp_enabled: true,
    market_repo: options.repo,
    auto_update: false,
    rollback_available: false,
    installed_at: iso(),
    etag: crypto.randomUUID(),
  }
  const plugin: Installed = {
    item,
    bytes,
    original: options.icon,
    page: options.page,
    script: options.script,
    logs: [],
  }
  log(plugin, manifest.name + ' · ' + manifest.version + ' 已加载到浏览器内存')
  if (previous) {
    item.config = { ...item.config, ...previous.item.config }
    item.network_config = previous.item.network_config
    item.mcp_enabled = previous.item.mcp_enabled
    item.autostart = previous.item.autostart
    if (previous.item.custom_icon) {
      item.custom_icon = true
      item.icon_url = previous.item.icon_url
    }
  }
  if (manifest.kind !== 'page' && manifest.kind !== 'runtime') start(plugin, options.autoStart !== false)
  installed.set(id, plugin)
  return item
}
function marketInstall(repo: string, version: string, bytes: number) {
  const { id, name, description, item } = identify(repo)
  const isRuntime = id === 'zteplus-box'
  const icon = item
    ? 'data:image/svg+xml;charset=utf-8,' +
      encodeURIComponent(item.svg.replaceAll('currentColor', '#129587'))
    : undefined
  const manifest: RpkgManifest = {
    id,
    name,
    description,
    version: version.replace(/^v/, ''),
    format: 1,
    kind: isRuntime ? 'runtime' : 'service',
    arch: 'arm64',
    author: repo.split('/')[0],
    homepage: 'https://github.com/' + repo,
    memory_mb: isRuntime ? 0 : 16,
    revision: isRuntime ? 1 : 2,
    entry: isRuntime ? 'bin/zteplus-box' : 'bin/run.sh',
    entry_mode: isRuntime ? 'xz_runtime' : undefined,
    web_ui: isRuntime ? undefined : { title: name, mount: 'menu', path: '/' },
    network: item?.id === 'home-dns' ? { dns_port: 1056 } : undefined,
  }
  const schema: UISchema | undefined = isRuntime
    ? undefined
    : {
        version: 1,
        fields: [
          { label: '实例名称', key: 'name', type: 'text', default: name },
          { key: 'interval', label: '状态检查间隔（秒）', type: 'integer', default: 60, min: 5, max: 3600 },
          { key: 'verbose', label: '详细日志', type: 'bool', default: false },
        ],
      }
  return install(manifest, bytes, { schema, repo, icon })
}
for (const item of official.filter((p) => ['lan-speed', 'ddns', 'home-dns'].includes(p.id)))
  marketInstall(item.repo, item.id === 'home-dns' ? '1.1.0' : '1.1.1', Math.round(item.sizes[0] * MiB))

function configure(p: Installed, patch: ConfigPatch) {
  const item = p.item
  for (const key of ['autostart', 'auto_update', 'mcp_enabled'] as const)
    if (typeof patch[key] === 'boolean') item[key] = patch[key]
  if (patch.values) item.config = { ...item.config, ...patch.values }
  if (patch.files) item.config_files = { ...item.config_files, ...patch.files }
  if (patch.network) item.network_config = patch.network
  network(item)
  log(p, '已保存模拟配置')
  if (patch.restart) start(p)
  return item
}
export function saveScript(id: string, name: string, script: Script) {
  if (installed.has(id) && !installed.get(id)?.script) throw Error('插件 ID 已存在')
  const bytes = new TextEncoder().encode(JSON.stringify(script)).length
  if (bytes > 64 * 1024) throw Error('脚本请控制在 64 KiB 以内')
  return install(
    {
      id,
      name,
      format: 1,
      arch: 'all',
      version: '1.0.0',
      kind: 'service',
      description: '脚本演示 · 仅保存文本与模拟状态，不执行命令。',
      entry: 'run.sh',
      stop: 'stop.sh',
    },
    bytes,
    { script },
  )
}

export async function plugins({ path, method, body }: RequestData) {
  if (path === '/rpkg') return { items: items(), available: true, quarantined: 0 }
  if (path === '/rpkg/usb') return { bound_volume_id: '', volumes: [], beta: true }
  if (path.startsWith('/rpkg/usb/')) throw Error('演示环境未接入真实 USB 设备')
  if (path === '/rpkg/placements')
    return items()
      .filter((i) => i.web_ui_path)
      .map((i) => ({
        id: i.id,
        title: i.manifest.web_ui?.title || i.manifest.name,
        mount: 'menu',
        web_ui_path: i.web_ui_path,
        icon_url: i.icon_url,
        running: i.running,
        kind: i.manifest.kind,
      }))
  if (path === '/rpkg/market/progress')
    return { active: false, downloaded_bytes: 0, total_bytes: 0 }
  if (path === '/rpkg/market/cancel')
    return { ok: true, canceled: false, status: 'idle', op_id: typeof body?.op_id === 'string' ? body.op_id : undefined }
  if (path === '/rpkg/market') {
    if (!body.repo) return search(body)
    const { id } = identify(body.repo)
    const s = storage()
    const installedRuntimes = items()
      .filter((it) => it.manifest.kind === 'runtime')
      .map((it) => it.id)
    const runtimeVersions = Object.fromEntries(
      items()
        .filter((it) => it.manifest.kind === 'runtime')
        .map((it) => [it.id, it.manifest.version]),
    )
    const rel = await release(
      body.repo,
      s.plugin_free_bytes,
      s.plugin_installable_bytes + (getPlugin(id)?.bytes || 0),
      Boolean(body.include_repo),
      installedRuntimes,
      runtimeVersions,
    )
    if (!body.install) return rel
    const pkg = rel.assets.find(
      (a) => a.id === body.package && a.arch_match && a.fits_storage && a.name.endsWith('.rpkg'),
    )
    if (!pkg) throw Error('当前版本的架构或空间不匹配')
    return marketInstall(body.repo, rel.tag_name, pkg.size)
  }
  if (path === '/rpkg/inspect' || path === '/rpkg/install') {
    const { report, icon, page, config_files } = await inspect(body.package)
    if (path.endsWith('/inspect')) return report
    if (
      !['arm64', 'aarch64', 'all', 'any', 'noarch', ''].includes((report.manifest.arch || '').toLowerCase())
    )
      throw Error('此安装包不匹配模拟设备的 ARM64 架构')
    return install(report.manifest, Math.max(report.expanded_bytes, report.package_bytes), {
      icon,
      page,
      files: config_files,
      hash: report.package_sha256,
      schema: report.schema,
      signature: report.signature_status,
      autoStart: false,
    })
  }
  if (path === '/rpkg/script')
    return saveScript(body.id, body.name, { run_script: body.run_script, stop_script: body.stop_script })
  const [, , id, action, command] = path.split('/')
  const p = installed.get(decodeURIComponent(id))
  if (!p) throw Error('未安装此插件')
  const i = p.item
  switch (action) {
    case 'start':
    case 'restart':
    case 'stop':
      start(p, action !== 'stop')
      break
    case 'remove':
      installed.delete(i.id)
      return { ok: true }
    case 'rollback':
      i.rollback_available = false
      return { ok: true, id: i.id, freed_bytes: 0, item: i }
    case 'config':
      if (method === 'GET') return { config_files: i.config_files, ...p.script }
      return configure(p, body)
    case 'action':
      log(p, '模拟操作 ' + command)
      return { ok: true, exit_code: 0, output: '已模拟完成 ' + command }
    case 'logs':
      if (i.running) log(p, '运行正常 · ' + (i.mcp_enabled ? 'MCP 只读已启用' : 'MCP 已关闭'))
      return { logs: p.logs.join('\n') }
    case 'icon':
      i.icon_url = method === 'DELETE' ? p.original : await customIcon(body.icon)
      i.custom_icon = method !== 'DELETE'
      break
    default:
      throw Error('此操作在演示中不可用')
  }
  return i
}
