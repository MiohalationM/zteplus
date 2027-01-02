import type { Status, HardwareProfile } from '../../../web/src/model.ts'
import {
  iso,
  now,
  boot,
  version,
  model,
  devices,
  MiB,
  wan,
  type Body,
  type RequestData,
} from './household.ts'
import { adblock, dnsConfig } from './dns.ts'
import { items, storage } from './plugins.ts'
declare const DEMO_CPU: string
declare const DEMO_TOOLS: {
  name: string
  label: string
  category: string
  description: string
  write: boolean
  stock_tuning: boolean
  stock_web?: boolean
}[]
const updateNotes = '### 新功能\n\n- 新增晴天 BE5100 Pro+ 完整版与巡天 AX3000 E2633 轻量增强支持，已验证机型增至 13 款\n- 面板新增外观自定义与浏览器本地壁纸，支持多套皮肤、主题色、毛玻璃与配置导入导出\n- 系统与维护新增精简视图开关，可隐藏用不到的网络增强菜单与总览快捷卡片\n- 手机版工具箱新增单私钥导出及外置备份目录绑定，备份或固化 SSH 后可自动同步留底\n- 插件市场新增内嵌下架过滤清单，可屏蔽问题仓库搜索且不影响本地已安装插件\n\n### 问题修复\n\n- 修复桥接或 AP 模式下关闭本地 DNS 优选后，系统体检误报 DNS 解析失败的问题\n- 修复鼠标移到 DNS 查询日志顶部域名时，列表反复上下跳动的问题'
const epoch = 'demo-session'
const events: Body[] = []
const automation: { rules: Body[]; history: Body[]; revision: number } = {
  rules: [{ trigger: 'dns_switch', action: 'sample' }],
  history: [],
  revision: 1,
}
export function record(kind: string, actor = 'system') {
  const seq = (events[0]?.seq || 0) + 1
  events.unshift({
    kind,
    actor,
    seq,
    epoch,
    origin: actor === 'system' ? 'host' : 'panel',
    result: 'success',
    clock_state: 'wall',
    wall_time: iso(),
    elapsed_ms: (now() - boot) * 1000,
    prev_digest: events[0]?.digest || '',
    digest: 'demo-' + seq,
  })
  if (events.length > 250) events.pop()
  const trigger = (
    {
      'dns.apply': 'dns_switch',
      'snapshot.restore': 'snapshot_restore',
      'plugin.stop': 'plugin_exit',
    } as Body
  )[kind]
  if (trigger)
    for (const rule of automation.rules.filter((r) => r.trigger === trigger)) {
      automation.history.unshift({ ...rule, time: now(), result: 'success' })
      record('automation.' + rule.action)
    }
}
record('system.start')
record('dns.apply')
record('plugin.start', '内网测速')

export function changed({ path, method, body }: RequestData) {
  if (
    method === 'GET' ||
    path === '/system/update/check' ||
    path === '/system/update/cancel' ||
    path.endsWith('/inspect') ||
    path === '/rpkg/market/cancel' ||
    (path === '/rpkg/market' && !body.install) ||
    ['preview', 'lookup'].includes(body.action)
  )
    return
  const [_, module, id, op] = path.split('/')
  const actions: Record<string, string> = {
    stop: 'stop',
    start: 'start',
    restart: 'start',
    remove: 'uninstall',
    config: 'configure',
    icon: 'configure',
  }
  const label: Record<string, string> = {
    rpkg: '插件中心',
    dns: 'DNS 优选',
    adblock: '域名过滤',
    feeds: '过滤规则',
    ai: 'AI 与 MCP',
    devices: '联网设备',
    notifications: '通知',
    system: '系统与维护',
    wol: '网络唤醒',
    ipv6: 'IPv6 规则',
    auth: '账户',
    sidestore: '实用工具',
  }
  let kind = module + '.update'
  if (module === 'rpkg') kind = 'plugin.' + ('mcp_enabled' in body ? 'mcp' : actions[op] || 'install')
  if (['dns', 'adblock', 'feeds'].includes(module)) kind = module === 'dns' ? 'dns.apply' : 'dns.update'
  if (id === 'snapshots' && path.endsWith('/preview')) return
  if (id === 'snapshots')
    kind =
      method === 'DELETE'
        ? 'snapshot.delete'
        : path.endsWith('/restore')
          ? 'snapshot.restore'
          : 'snapshot.create'
  if (id === 'automation') kind = 'automation.save'
  if (id === 'clock') kind = 'clock.corrected'
  if (id === 'update') kind = 'ota.' + op
  record(
    kind,
    module === 'rpkg'
      ? body.repo || body.name || items().find((i) => i.id === id)?.manifest.name || label[module]
      : label[module] || '控制台',
  )
}
const limits = {
  resource_tier: 'standard',
  core_memory_limit_mb: 96,
  go_memory_limit_mb: 64,
  plugin_memory_cap_mb: 96,
  dns_cache_ceiling: 32768,
  dns_cache_max_bytes: 8 * MiB,
  max_snapshots: 6,
  max_snapshots_bytes: MiB,
  adblock_max_rules: 800000,
  adblock_flash_budget_bytes: 8 * MiB,
  conntrack_max: 65536,
}
const hardware: HardwareProfile = {
  board_type: 'ZXSLC SR7100',
  cpu_name: DEMO_CPU,
  cpu_cores: 2,
  ram_mb: 512,
  mem_total_bytes: 512 * MiB,
  tier: 'standard',
  conntrack_max: 65536,
  ffe_max_flows: 16384,
  wifi_vendor: 'mediatek',
  has_mlo: true,
  usb: { present: false, connected_devices: 0 },
  capabilities: ['wifi7', 'mlo', 'ffe'],
  limits,
  ports: ['WAN', 'LAN1', 'LAN2', 'LAN3'].map((name, i) => ({
    name,
    role: i ? 'lan' : 'wan',
    max_speed_mbps: i === 0 ? 2500 : 1000,
    link_up: true,
  })),
  radios: [
    { iface: 'wlan0', band: '2.4G', channel: 6, width_mhz: 20, client_count: 1 },
    { iface: 'wlan1', band: '5G', channel: 44, width_mhz: 160, client_count: 3, mlo: true },
  ],
}
const recovery = { state: 'normal', crashes_in_120s: 0, safe_mode: false }
const clock = () => ({
  time: iso(),
  build_epoch: iso(-864000),
  clamped: false,
  sntp_ok: true,
  suspect: false,
})
const build = 'online-demo'
const update = {
  version,
  build,
  package_path: '/Plugin/zteplus',
  package_exists: true,
  package_size: 6 * MiB,
  state: { pending: false, boot_attempts: 0 },
  pending: false,
  online_enabled: true,
  auto_check: false,
  auto_update: false,
  auto_update_time: '04:00',
  auto_update_interval_days: 1,
  auto_update_weekday: 0,
  prefer_direct: false,
  manifest_url: 'https://github.com/MiohalationM/zteplus/releases/latest',
  reclaimable_bytes: 0,
}
let onboarding = false
export function status(): Status {
  const running = items().filter((p) => p.running)
  return {
    mode: 'bypass',
    ipv6_stock_direct: true,
    dns_capture_active: true,
    version,
    model,
    build,
    kernel: 'Linux 5.4',
    recovery,
    safe_mode: recovery.safe_mode,
    uptime_seconds: now() - boot,
    time: iso(),
    wan: wan(),
    adblock: adblock(),
    clock: clock(),
    cpu: { max_procs: 2, online: '0-1' },
    update_pending: update.pending,
    devices: { total: devices.length, online: devices.filter((d) => d.online).length, unknown: 0 },
    storage: storage(),
    plugins: {
      installed: items().length,
      running: running.length,
      memory_cap_mb: 96,
      memory_used_mb: Math.round(running.length * 3.6),
      active_hooks: running
        .filter((i) => i.network_status.dns_active || i.network_status.redirect_active)
        .map((i) => ({
          id: i.id,
          name: i.manifest.name,
          dns: i.network_status.dns_active,
          redirect: i.network_status.redirect_active,
          devices: i.network_config.devices,
          dns_scope: i.network_config.dns_scope === 'off' ? undefined : i.network_config.dns_scope,
          redirect_scope:
            i.network_config.redirect_scope === 'off' ? undefined : i.network_config.redirect_scope,
        })),
    },
    onboarding: { needed: onboarding, completed: !onboarding, has_adblock: true },
  }
}
const ai = {
  enabled: true,
  allow_write: false,
  allow_stock_tuning: false,
  allow_stock_web: false,
  stock_web_saved: false,
  stock_web_verified_at: '',
  configured: true,
  disabled_tools: [] as string[],
  token: 'DEMO_ONLY_NO_ACCESS',
}
const calls = ['router_status', 'traffic_stats', 'dns_status'].map((tool, i) => ({
  time: iso(-130 * i),
  tool,
  write: false,
  client_ip: devices[1].ip,
  ok: true,
  summary: '演示 · 已读取状态',
  duration_ms: 8 + i,
}))
function aiView({ method, path, body }: RequestData) {
  if (method === 'PATCH') {
    Object.assign(ai, body)
    if (ai.enabled && !ai.configured) {
      ai.configured = true
      ai.token = 'DEMO_ONLY_' + crypto.randomUUID()
    }
    if (!ai.allow_write) ai.allow_stock_tuning = false
  }
  if (path === '/ai/token') {
    ai.configured = method !== 'DELETE'
    ai.token = ai.configured ? 'DEMO_ONLY_' + crypto.randomUUID() : ''
    if (!ai.configured) {
      ai.enabled = false
      ai.allow_stock_tuning = false
      ai.allow_stock_web = false
    }
  }
  if (path === '/ai/stock-web/verify' && method === 'POST') {
    ai.stock_web_saved = true
    ai.stock_web_verified_at = iso()
    if (body.enable !== false) ai.allow_stock_web = true
  }
  if (path === '/ai/stock-web/credential' && method === 'DELETE') {
    ai.stock_web_saved = false
    ai.stock_web_verified_at = ''
    ai.allow_stock_web = false
  }
  if (path.startsWith('/ai/stock-tuning/')) return { ok: true, summary: '模拟操作完成' }
  const allowStockWeb = ai.allow_stock_web && ai.stock_web_saved
  const tools = DEMO_TOOLS.map((t) => ({
    ...t,
    enabled:
      !ai.disabled_tools.includes(t.name) &&
      (!t.write || ai.allow_write) &&
      (!t.stock_tuning || ai.allow_stock_tuning) &&
      (!t.stock_web || allowStockWeb),
  }))
  const filtered = tools.filter((t) => t.enabled)
  const writes = tools.filter((t) => t.write).length
  const writeEnabled = filtered.filter((t) => t.write).length
  return {
    ...ai,
    allow_stock_web: allowStockWeb,
    endpoint_path: '/api/v1/mcp',
    tools,
    tool_count: tools.length,
    read_tools: tools.length - writes,
    write_tools: writes,
    stock_tools: tools.filter((t) => t.stock_tuning).length,
    stock_web_tools: tools.filter((t) => t.stock_web).length,
    enabled_tool_count: filtered.length,
    enabled_read_tools: filtered.length - writeEnabled,
    enabled_write_tools: writeEnabled,
    stock_tuning: { baseline_count: 0 },
    stock_web: {
      supported: true,
      enabled: allowStockWeb,
      credential_saved: ai.stock_web_saved,
      verified_at: ai.stock_web_verified_at || undefined,
      model: 'ZXSLC SR7100',
      firmware: 'V1.0.0.4B8.8000',
    },
    last_used_at: calls[0].time,
    last_client_ip: calls[0].client_ip,
    total_calls: calls.length,
    write_calls: 0,
    recent_calls: calls,
    plugin_tools: items().map((p) => ({
      id: p.id,
      name: p.manifest.name,
      enabled: p.mcp_enabled,
      available: p.running,
      publisher: p.manifest.author || '本地',
      revision: p.manifest.revision || 1,
      state: p.state,
      tool: 'plugin_' + p.id.replaceAll('-', '_') + '_status',
    })),
  }
}
const wol: Body[] = [
  { id: 'office', name: '书房电脑', mac: devices[1].mac, broadcast: '192.168.5.255', port: 9 },
]
const ipv6: Body[] = [
  { id: 'storage', name: '家庭 NAS', suffix: '::24', proto: 'tcp', ports: [443], enabled: false },
]
const side = {
  last_active: '',
  enabled: false,
  running: false,
  supported: true,
  iface: 'br0',
  target_ip: '192.168.5.1',
  packets_reflected: 0,
  bytes_reflected: 0,
}
const notifications = {
  cooldown_minutes: 30,
  preferences: {},
  channels: ['pushplus', 'serverchan', 'wecom', 'bark', 'telegram', 'webhook'].map((id) => ({
    id,
    enabled: false,
  })),
  history: [] as Body[],
}
let ha = false
const snapshots: Body[] = []
const saved = new Map<string, ReturnType<typeof capture>>()
function capture() {
  return structuredClone({ dnsConfig, devices, wol, ipv6, side })
}
function snapshot(name: string, note = '') {
  const id = crypto.randomUUID()
  if (snapshots.length >= 6) throw Error('请先删除旧快照')
  saved.set(id, capture())
  snapshots.unshift({
    id,
    name,
    note,
    pinned: false,
    created_at: iso(),
    size_bytes: 4096,
    source: 'manual',
    summary: plan(),
  })
}
function plan() {
  return {
    created: iso(),
    devices: devices.length,
    paused: devices.filter((d) => d.internet_paused).length,
    lists: adblock().lists.length,
    rules: adblock().blocklist_domains,
    wol: wol.length,
    hosts: dnsConfig.hosts.length,
    dns_enabled: true,
    adblock_enabled: adblock().enabled,
    ipv6_rules: ipv6.length,
    sidestore_enabled: side.enabled,
  }
}
snapshot('体验初始配置')
function snapshotRoute({ body, method, path }: RequestData) {
  const [, , , id, op] = path.split('/')
  if (!id && method === 'POST') snapshot(body.name, body.note)
  if (id) {
    const snap = snapshots.find((s) => s.id === id)
    const config = saved.get(id)
    if (!snap || !config) throw Error('未找到快照')
    if (method === 'DELETE') {
      snapshots.splice(snapshots.indexOf(snap), 1)
      saved.delete(id)
    } else if (op === 'pin') snap.pinned = body.pinned
    else if (op === 'download') return { demo: true, snapshot: snap }
    else {
      if (op === 'restore') {
        const state = structuredClone(config)
        Object.assign(dnsConfig, state.dnsConfig)
        Object.assign(side, state.side)
        for (const [target, values] of [
          [devices, state.devices],
          [wol, state.wol],
          [ipv6, state.ipv6],
        ])
          target.splice(0, target.length, ...values)
      }
      return {
        snapshot: snap,
        plan: snap.summary,
        changes: ['恢复模拟设备、DNS 与网络工具设置'],
        restored: op === 'restore',
        restarted: false,
      }
    }
  }
  return {
    snapshots,
    count: snapshots.length,
    max_count: 6,
    total_bytes: 4096 * snapshots.length,
    max_bytes: MiB,
  }
}
const doctor = () => ({
  checked_at: iso(),
  overall: 'ok',
  duration_ms: 116,
  checks: ['默认路由', 'DNS 解析', '时钟同步', '扩展空间'].map((label, i) => ({
    id: String(i),
    label,
    status: 'ok',
    summary: '模拟检查正常',
    latency_ms: 10 + i,
  })),
})
export function system(req: RequestData) {
  const { path, method, body, query } = req
  const [, module, id, op] = path.split('/')
  if (module === 'auth')
    return {
      authenticated: true,
      csrf_token: 'demo-only',
      version,
      model,
      username: 'admin',
      remember: 'session',
    }
  if (module === 'ai') return aiView(req)
  if (module === 'timeline') {
    const dropped = events.at(-1)!.seq - 1
    if (id === 'export')
      return { format: 'zteplus.timeline.v1', entries: events, count: events.length, dropped }
    const cursor = Number(query.get('cursor')) || Infinity
    const filtered = events.filter((e) => e.seq < cursor)
    return {
      epoch,
      events: filtered.slice(0, 50),
      newest_seq: events[0].seq,
      oldest_seq: events.at(-1)!.seq,
      dropped,
      gap: false,
      next_cursor: filtered.length > 50 ? String(filtered[49].seq) : undefined,
    }
  }
  if (module === 'wol' || module === 'ipv6') {
    const list = module === 'wol' ? wol : ipv6
    if (!id && method === 'POST') list.push({ ...body, id: crypto.randomUUID() })
    const i = list.findIndex((x) => x.id === id)
    if (i >= 0 && method === 'PATCH') Object.assign(list[i], body)
    if (i >= 0 && method === 'DELETE') list.splice(i, 1)
    if (op === 'wake') {
      const device = devices.find((d) => d.mac === list[i]?.mac)
      if (device) device.online = true
      return { ok: true }
    }
    return module === 'wol' ? { devices: wol } : { rules: ipv6 }
  }
  if (module === 'sidestore') {
    if (method === 'PATCH') side.running = side.enabled = body.enabled
    if (side.running) {
      side.last_active = iso()
      side.packets_reflected += 5
      side.bytes_reflected += 1200
    }
    return side
  }
  if (module === 'notifications') {
    if (id === 'test')
      notifications.history.unshift({ time: iso(), event: 'test', channel: body.channel, ok: true })
    if (body.channels)
      for (const c of notifications.channels) {
        const values = body.channels[c.id]
        if (values)
          Object.assign(c, {
            enabled: values.enabled,
            target: '模拟渠道',
            group: values.group,
            topic: values.topic,
          })
      }
    Object.assign(notifications.preferences, body.preferences)
    notifications.cooldown_minutes = body.cooldown_minutes ?? notifications.cooldown_minutes
    return notifications
  }
  if (module === 'recovery') {
    if (id) recovery.safe_mode = id === 'simulate-crash'
    return recovery
  }
  if (module === 'system' && id === 'snapshots') return snapshotRoute(req)
  switch (path) {
    case '/status':
      return status()
    case '/storage':
      return storage()
    case '/vendors':
      return { conflict: false }
    case '/security':
      return {
        sec_guard: true,
        lan_cidr: '192.168.5.0/24',
        last_check: iso(),
        silent_upgrade: {
          known: true,
          all_locked: true,
          auto_upgrade: 0,
          scheduled_upgrade: 0,
          timer_switch: 0,
          upgrade_user_cfg_en: 0,
        },
      }
    case '/system/info':
      return {
        api_version: 'v1',
        firmware: 'V1.0.0.4B8.8000',
        firmware_baseline: 'V1.0.0.4B8.8000',
        dev_mock: true,
        limits,
        hardware,
      }
    case '/system/health':
      return { status: 'ok' }
    case '/system/ha-token':
      if (method !== 'GET') ha = method === 'POST'
      return { configured: ha, masked: ha ? 'DEMO…' : '', token: ha ? 'DEMO_ONLY_NO_ACCESS' : '' }
    case '/system/clock/sync':
      return clock()
    case '/system/network-summary':
      return {
        collected_at: iso(),
        ipv4_default_route: true,
        ipv6_default_route: true,
        ipv6: { global: true, br0_global: true, ula: false, link_local: true },
        station_links: { carrier: 4, sampled: 4 },
        dhcp: { configured_ranges: 1, range_addresses: 200, observed_in_ranges: 8 },
        clock: { sntp_applied: true },
      }
    case '/system/doctor':
      return doctor()
    case '/system/diagnostics/export': {
      const content = JSON.stringify(doctor(), null, 2)
      return {
        filename: 'demo.json',
        generated_at: iso(),
        size_bytes: content.length,
        content,
        redacted_fields: [],
      }
    }
    case '/system/automation': {
      if (body.rules) {
        automation.rules = body.rules
        automation.revision++
      }
      const { plugins, storage, uptime_seconds } = status()
      return {
        ...automation,
        revision: String(automation.revision),
        targets: items()
          .filter((i) => i.running)
          .map((i) => ({ target: i.id, id: i.id, name: i.manifest.name })),
        current: {
          epoch,
          time: now(),
          sequence: events[0].seq,
          uptime: uptime_seconds,
          conditions: [],
          checked: now(),
          safe: false,
          pending: false,
          cpu: 24,
          memory: 219 * MiB,
          flash: storage.plugin_free_bytes,
          floor: storage.plugin_floor_bytes,
          dns: true,
          domains: adblock().blocklist_domains,
          errors: 0,
          installed: plugins.installed,
          running: plugins.running,
          rollback_file: false,
          shared_access: 0,
          snapshots: snapshots.length,
          baseline: true,
          admin_set: true,
          ai_write: ai.allow_write,
        },
      }
    }
    case '/system/onboarding':
      onboarding = body.action === 'reopen'
      return { ok: true }
    case '/system/backup':
      return body.action === 'export'
        ? { data: JSON.stringify({ demo: true, summary: plan() }) }
        : { ...plan(), confirm: 'demo' }
    case '/system/backup/usb':
      if (method === 'GET') return { available: false, items: [] }
      break
    case '/system/backup/plugin-recipes':
      return method === 'DELETE' ? { ok: true } : { recipes: [] }
    case '/system/update':
      if (method === 'PATCH') {
        if (body.online_enabled === false) {
          update.online_enabled = false
          update.auto_check = false
          update.auto_update = false
        } else if (body.online_enabled === true) {
          update.online_enabled = true
        }
        if (body.auto_check === false) {
          update.auto_check = false
          update.auto_update = false
        } else if (body.auto_check === true) {
          update.online_enabled = true
          update.auto_check = true
        }
        if (body.auto_update === true) {
          update.online_enabled = true
          update.auto_check = true
          update.auto_update = true
        } else if (body.auto_update === false) {
          update.auto_update = false
        }
        if (typeof body.auto_update_time === 'string' && body.auto_update_time) {
          update.auto_update_time = body.auto_update_time
        }
        if (body.auto_update_interval_days === 1 || body.auto_update_interval_days === 3 || body.auto_update_interval_days === 7) {
          update.auto_update_interval_days = body.auto_update_interval_days
        }
        if (typeof body.auto_update_weekday === 'number' && Number.isInteger(body.auto_update_weekday) && body.auto_update_weekday >= 0 && body.auto_update_weekday <= 6) {
          update.auto_update_weekday = body.auto_update_weekday
        }
        if (typeof body.prefer_direct === 'boolean') {
          update.prefer_direct = body.prefer_direct
        }
        if (typeof body.manifest_url === 'string') {
          update.manifest_url = body.manifest_url
        }
      }
      return update
    case '/system/update/progress':
      return { active: false, downloaded_bytes: 0, total_bytes: 0 }
    case '/system/update/cancel':
      return { ok: true, canceled: false, status: 'idle', op_id: typeof body?.op_id === 'string' ? body.op_id : undefined }
    case '/system/update/check':
      return {
        current_version: version,
        latest_version: version,
        manifest_url: update.manifest_url,
        notes: updateNotes,
        comparison: 0,
        has_update: false,
        checked_at: iso(),
      }
    case '/system/update/preview':
      return {
        ...storage(),
        source: 'demo',
        confirm: 'demo',
        version,
        notes: updateNotes,
        package_size: update.package_size,
        binary_size: update.package_size,
        plugin_free_after_bytes: storage().plugin_free_bytes,
        package_sha256: 'demo',
        binary_sha256: 'demo',
        signed: false,
        signature_state: 'unsigned',
        expires_at: iso(300),
      }
    case '/system/update/apply':
    case '/system/update/confirm':
    case '/system/update/rollback':
    case '/system/update/backup':
      update.state.pending = update.pending = op === 'apply'
      return { ok: true }
  }
  throw Error('当前演示未提供此接口')
}
