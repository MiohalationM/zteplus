import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import { t } from '../src/i18n.ts'

async function loadAIHelpers() {
  const entry = fileURLToPath(new URL('../src/ai.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-ui-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact|lucide-preact|\.\/api|\.\/ui)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onResolve({ filter: /^preact\// }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export const useEffect = noop, useRef = () => ({ current: 0 }), useState = () => [null, noop]
          export const jsx = noop, jsxs = noop, Fragment = noop
          export const api = noop, useRemote = noop
          export const AlertTriangle = noop, Bot = noop, Check = noop, ChevronDown = noop, ChevronRight = noop, Copy = noop, Eye = noop, EyeOff = noop, RefreshCw = noop, Trash2 = noop
          export const Badge = noop, Button = noop, Card = noop, CopyButton = noop, Failure = noop, Loader = noop, Selection = noop, Toggle = noop
          export const count = (n) => String(n), time = (v) => v || '—', useAction = noop, useConsole = noop
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  const url = `data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`
  return import(url)
}

const aiModPromise = loadAIHelpers()

test('buildEndpointURL normalizes origins and endpoint paths cleanly', async () => {
  const { buildEndpointURL, DEFAULT_AI_ENDPOINT_PATH, DEFAULT_AI_ORIGIN } = await aiModPromise
  assert.equal(buildEndpointURL('http://192.168.5.1:9099', '/api/v1/mcp'), 'http://192.168.5.1:9099/api/v1/mcp')
  assert.equal(buildEndpointURL('http://192.168.5.1:9099///', 'api/v1/mcp'), 'http://192.168.5.1:9099/api/v1/mcp')
  assert.equal(buildEndpointURL('https://router.lan:9443/', '/api/v1/mcp'), 'https://router.lan:9443/api/v1/mcp')
  assert.equal(buildEndpointURL('', ''), `${DEFAULT_AI_ORIGIN}${DEFAULT_AI_ENDPOINT_PATH}`)
  assert.equal(buildEndpointURL(undefined, undefined), `${DEFAULT_AI_ORIGIN}${DEFAULT_AI_ENDPOINT_PATH}`)
})

test('maskAIToken prefers backend masked_token, falls back to 4…4 or placeholder', async () => {
  const { maskAIToken, AI_TOKEN_PLACEHOLDER } = await aiModPromise
  assert.equal(maskAIToken('abcd1234567890wxyz', 'abcd…wxyz'), 'abcd…wxyz')
  assert.equal(maskAIToken('abcd1234567890wxyz', ''), 'abcd…wxyz')
  assert.equal(maskAIToken('short88'), '••••••••')
  assert.equal(maskAIToken('', ''), AI_TOKEN_PLACEHOLDER)
  assert.equal(maskAIToken(undefined, undefined), AI_TOKEN_PLACEHOLDER)
})

test('resolveAIStatusBadge maps disabled, read-only, and full-tune states accurately', async () => {
  const { resolveAIStatusBadge } = await aiModPromise
  assert.deepEqual(resolveAIStatusBadge(undefined), { tone: 'muted', label: '未启用' })
  assert.deepEqual(resolveAIStatusBadge({ enabled: false, allow_write: true }), { tone: 'muted', label: '未启用' })
  assert.deepEqual(resolveAIStatusBadge({ enabled: true, allow_write: false }), {
    tone: 'blue',
    label: '已启用 · 只读诊断',
  })
  assert.deepEqual(resolveAIStatusBadge({ enabled: true, allow_write: true }), {
    tone: 'green',
    label: '已启用 · 完整调优',
  })
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      tool_count: 25,
      read_tools: 15,
      enabled_tool_count: 16,
      enabled_read_tools: 15,
      enabled_write_tools: 1,
    }),
    { tone: 'green', label: '已启用 · 自定义 (16/25)' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: false,
      tool_count: 25,
      read_tools: 15,
      enabled_tool_count: 0,
      enabled_read_tools: 0,
      enabled_write_tools: 0,
    }),
    { tone: 'amber', label: '已启用 · 未开放工具' },
  )
})

test('per-tool, category, write-master, and preset patch builders compute exact disabled_tools', async () => {
  const {
    groupAITools,
    buildToolTogglePatch,
    buildCategoryTogglePatch,
    buildAllowWriteTogglePatch,
    buildToolPresetPatch,
  } = await aiModPromise

  const sampleTools = [
    { name: 'router_status', category: 'system', label: '状态', description: '', write: false, enabled: true },
    { name: 'net_capture', category: 'network', label: '抓包', description: '', write: false, enabled: true },
    { name: 'dns_logs', category: 'dns_adblock', label: 'DNS日志', description: '', write: false, enabled: true },
    { name: 'dns_update', category: 'dns_adblock', label: '改DNS', description: '', write: true, enabled: false },
    { name: 'config_push', category: 'devices_config', label: '推送', description: '', write: true, enabled: false },
  ]

  const groups = groupAITools(sampleTools)
  assert.equal(groups.length, 4)
  const dnsGroup = groups.find((g) => g.id === 'dns_adblock')
  assert.equal(dnsGroup.enabledCount, 1)
  assert.equal(dnsGroup.totalCount, 2)
  assert.equal(dnsGroup.partial, true)

  // Enabling a single write tool from read-only mode turns allow_write=true and keeps other write tools disabled!
  assert.deepEqual(buildToolTogglePatch(sampleTools, 'dns_update', true), {
    allow_write: true,
    disabled_tools: ['config_push'],
  })

  // Disabling a single read tool keeps read-only state clean.
  assert.deepEqual(buildToolTogglePatch(sampleTools, 'net_capture', false), {
    allow_write: false,
    disabled_tools: ['config_push', 'dns_update', 'net_capture'],
  })

  // Toggling a whole category on enables both read & write in that category without touching other categories.
  assert.deepEqual(buildCategoryTogglePatch(sampleTools, 'dns_adblock', true), {
    allow_write: true,
    disabled_tools: ['config_push'],
  })

  // Toggling write master ON enables all write tools while keeping existing disabled read tools off.
  const oneReadOff = sampleTools.map((x) => (x.name === 'net_capture' ? { ...x, enabled: false } : x))
  assert.deepEqual(buildAllowWriteTogglePatch(oneReadOff, true), {
    allow_write: true,
    disabled_tools: ['net_capture'],
  })

  // Presets.
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'all'), { allow_write: true, disabled_tools: [] })
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'readonly'), { allow_write: false, disabled_tools: [] })
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'none'), {
    allow_write: false,
    disabled_tools: ['config_push', 'dns_logs', 'dns_update', 'net_capture', 'router_status'],
  })
})

test('buildAIClientGuide generates all 5 client snippets with screenshot-safe masking and real-token copy', async () => {
  const { AI_CLIENT_TABS, AI_TOKEN_PLACEHOLDER, buildAIClientGuide } = await aiModPromise
  assert.deepEqual(
    AI_CLIENT_TABS.map((x) => x.id),
    ['generic', 'claude', 'codex', 'antigravity', 'cli'],
  )
  assert.deepEqual(
    AI_CLIENT_TABS.map((x) => x.label),
    ['通用 mcp.json', 'Claude Code', 'Codex', 'Antigravity', 'CLI / Stdio'],
  )

  const origin = 'http://192.168.5.1:9099'
  const endpointPath = '/api/v1/mcp'
  const fullURL = `${origin}${endpointPath}`
  const secret = 'tok_0123456789abcdef_secret_9876'
  const masked = 'tok_…9876'

  // 1. Generic mcp.json (masked preview vs real copy)
  const genericMasked = buildAIClientGuide('generic', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: false,
    configured: true,
  })
  assert.equal(genericMasked.blocks.length, 1)
  assert.equal(genericMasked.blocks[0].preview.includes(secret), false)
  assert.equal(genericMasked.blocks[0].preview.includes(masked), true)
  const parsedGeneric = JSON.parse(genericMasked.blocks[0].copyText)
  assert.deepEqual(parsedGeneric, {
    mcpServers: {
      zteplus: {
        type: 'http',
        url: fullURL,
        headers: { Authorization: `Bearer ${secret}` },
      },
    },
  })

  // Revealed mode shows full token in preview too
  const genericRevealed = buildAIClientGuide('generic', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: true,
    configured: true,
  })
  assert.equal(genericRevealed.blocks[0].preview, genericRevealed.blocks[0].copyText)

  // 2. Claude Code CLI
  const claude = buildAIClientGuide('claude', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: false,
    configured: true,
  })
  assert.equal(
    claude.blocks[0].copyText,
    `claude mcp add --transport http zteplus ${fullURL} --header "Authorization: Bearer ${secret}"`,
  )
  assert.equal(claude.blocks[0].preview.includes(secret), false)
  assert.equal(claude.blocks[0].preview.includes(masked), true)

  // 3. Codex TOML + CLI env-var command
  const codex = buildAIClientGuide('codex', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: false,
    configured: true,
  })
  assert.equal(codex.blocks.length, 2)
  assert.ok(codex.blocks[0].copyText.includes('[mcp_servers.zteplus]'))
  assert.ok(codex.blocks[0].copyText.includes(`url = "${fullURL}"`))
  assert.ok(codex.blocks[0].copyText.includes('[mcp_servers.zteplus.http_headers]'))
  assert.ok(codex.blocks[0].copyText.includes(`Authorization = "Bearer ${secret}"`))
  assert.equal(codex.blocks[0].preview.includes(secret), false)
  assert.ok(codex.blocks[1].copyText.includes(`export ZTEPLUS_AI_TOKEN="${secret}"`))
  assert.ok(codex.blocks[1].copyText.includes(`codex mcp add zteplus --url ${fullURL} --bearer-token-env-var ZTEPLUS_AI_TOKEN`))
  assert.equal(codex.blocks[1].preview.includes(secret), false)

  // 4. Antigravity mcp_config.json (serverUrl + headers)
  const agy = buildAIClientGuide('antigravity', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: false,
    configured: true,
  })
  assert.equal(agy.blocks[0].preview.includes(secret), false)
  const parsedAgy = JSON.parse(agy.blocks[0].copyText)
  assert.deepEqual(parsedAgy, {
    mcpServers: {
      zteplus: {
        serverUrl: fullURL,
        headers: { Authorization: `Bearer ${secret}` },
      },
    },
  })

  // 5. CLI / Stdio JSON + zteplus-tool ctl quick commands
  const cli = buildAIClientGuide('cli', {
    origin,
    endpointPath,
    token: secret,
    maskedToken: masked,
    revealed: false,
    configured: true,
  })
  assert.equal(cli.blocks.length, 2)
  const parsedStdio = JSON.parse(cli.blocks[0].copyText)
  assert.deepEqual(parsedStdio, {
    mcpServers: {
      zteplus: {
        command: 'zteplus-tool',
        args: ['mcp', '--url', fullURL],
        env: { ZTEPLUS_AI_TOKEN: secret },
      },
    },
  })
  assert.equal(cli.blocks[0].preview.includes(secret), false)
  assert.ok(cli.blocks[1].copyText.includes(`zteplus-tool ctl login --url ${fullURL} --token "${secret}"`))
  assert.ok(cli.blocks[1].copyText.includes('zteplus-tool ctl status'))
  assert.ok(cli.blocks[1].copyText.includes('zteplus-tool ctl doctor'))
  assert.equal(cli.blocks[1].preview.includes(secret), false)

  // Unconfigured / disabled state uses clear placeholder across all 5 tabs
  for (const tab of AI_CLIENT_TABS) {
    const emptyGuide = buildAIClientGuide(tab.id, {
      origin,
      endpointPath,
      token: '',
      configured: false,
      revealed: false,
    })
    for (const block of emptyGuide.blocks) {
      assert.equal(block.preview.includes(AI_TOKEN_PLACEHOLDER), true, `expected placeholder in ${tab.id}/${block.id}`)
      assert.equal(block.copyText.includes(AI_TOKEN_PLACEHOLDER), true, `expected placeholder in ${tab.id}/${block.id} copy`)
    }
  }
})

test('AICard lives in its own AI & MCP tab before Notifications in system.tsx, respects updatePending, and ships scoped responsive CSS', () => {
  const systemSrc = readFileSync(new URL('../src/system.tsx', import.meta.url), 'utf8')
  const statusTabIdx = systemSrc.indexOf("id: 'status'")
  const aiTabIdx = systemSrc.indexOf("id: 'ai'")
  const notifyTabIdx = systemSrc.indexOf("id: 'notifications'")
  assert.ok(statusTabIdx > 0 && aiTabIdx > statusTabIdx && notifyTabIdx > aiTabIdx, 'expected system tabs order: status -> ai -> notifications')
  assert.equal(systemSrc.includes("local === 'ai'"), true)
  assert.equal(systemSrc.includes('<AICard'), true)
  assert.equal(systemSrc.includes("lazy(() => import('./ai'))"), true)
  assert.equal(systemSrc.includes('updatePending={!!status.update_pending}'), true)

  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  assert.equal(mainSrc.includes("ai: { page: 'system', tab: 'ai' }"), true)
  assert.equal(mainSrc.includes("mcp: { page: 'system', tab: 'ai' }"), true)

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes("useRemote<AIStatus>('/ai'"), true)
  assert.equal(aiSrc.includes("api<AIStatus>('/ai', 'PATCH'"), true)
  assert.equal(aiSrc.includes("api<AIStatus>('/ai/token', 'POST')"), true)
  assert.equal(aiSrc.includes("api<AIStatus>('/ai/token', 'DELETE')"), true)
  assert.equal(aiSrc.includes('data-allow-during-update="true"'), true)
  assert.equal(aiSrc.includes('<details class="disclosure ai-audit">'), true)
  assert.equal(aiSrc.includes('<select'), false, 'must not use native <select>')

  const cssSrc = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')
  assert.equal(cssSrc.includes('.ai-code'), true)
  assert.equal(cssSrc.includes('overflow-x: auto'), true)
  assert.equal(cssSrc.includes('[data-theme="dark"] .ai-code'), true)
  assert.equal(cssSrc.includes('.ai-tabs-scroll'), true)
  assert.equal(cssSrc.includes('.ai-confirm'), true)

  assert.equal(t.aiTitle, 'AI 调试与 MCP')
  assert.equal(t.aiStatusOff, '未启用')
  assert.equal(t.aiStatusReadOnly, '已启用 · 只读诊断')
  assert.equal(t.aiStatusFull, '已启用 · 完整调优')
  assert.ok(t.errors.ai_disabled)
  assert.ok(t.errors.ai_write_disabled)
})

test('ai.tsx defaults to 38 MCP tools (21 read + 17 write, 6 stock_tuning) and supports Level-3 stock tuning helpers', async () => {
  const {
    AI_TOOL_CATEGORIES,
    AI_TOOL_META,
    DEFAULT_AI_READ_TOOLS,
    DEFAULT_AI_STOCK_TOOLS,
    DEFAULT_AI_TOOL_COUNT,
    DEFAULT_AI_WRITE_TOOLS,
    buildCategoryTogglePatch,
    buildToolTogglePatch,
    groupAITools,
    resolveAIStatusBadge,
    resolveStockTuningBadge,
  } = await aiModPromise

  assert.equal(DEFAULT_AI_READ_TOOLS, 21)
  assert.equal(DEFAULT_AI_WRITE_TOOLS, 17)
  assert.equal(DEFAULT_AI_STOCK_TOOLS, 6)
  assert.equal(DEFAULT_AI_TOOL_COUNT, 38)
  assert.ok(AI_TOOL_CATEGORIES.some((c) => c.id === 'stock_tuning'))

  assert.deepEqual(AI_TOOL_META.config_backups_list, {
    category: 'devices_config',
    label: '快照列表',
    description: '查看路由器内置配置快照与打底状态',
    write: false,
  })
  assert.deepEqual(AI_TOOL_META.config_backup, {
    category: 'devices_config',
    label: '快照备份与恢复',
    description: '创建/锁定打底快照、预览差异或一键回滚配置',
    write: true,
  })

  // Default badge denominators use 38 total / 21 read / 6 stock_tuning when backend omits explicit counts.
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: false,
      enabled_tool_count: 20,
      enabled_read_tools: 20,
      enabled_write_tools: 0,
    }),
    { tone: 'blue', label: '已启用 · 只读 (20/21)' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      allow_stock_tuning: false,
      enabled_tool_count: 32,
      enabled_read_tools: 21,
      enabled_write_tools: 11,
    }),
    { tone: 'green', label: '已启用 · 完整调优' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      allow_stock_tuning: true,
      enabled_tool_count: 38,
      enabled_read_tools: 21,
      enabled_write_tools: 17,
    }),
    { tone: 'amber', label: '已启用 · 含原厂设置' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      allow_stock_tuning: false,
      enabled_tool_count: 30,
      enabled_read_tools: 20,
      enabled_write_tools: 10,
    }),
    { tone: 'green', label: '已启用 · 自定义 (30/38)' },
  )

  // Stock tuning badge states.
  assert.deepEqual(resolveStockTuningBadge(undefined), { tone: 'muted', label: '需工具箱核验' })
  assert.deepEqual(
    resolveStockTuningBadge({
      allow_stock_tuning: false,
      stock_tuning: {
        attestation: { present: true, valid: false, firmware_match: false, attested_firmware: 'V1.0.0.7B4.8000', clean_stock: true, external_exported: true, ssh_verified: true },
        baseline_count: 0,
      },
    }),
    { tone: 'red', label: '固件变更 · 需重验' },
  )
  assert.deepEqual(
    resolveStockTuningBadge({
      allow_stock_tuning: false,
      stock_tuning: {
        attestation: { present: true, valid: false, firmware_match: true, attested_firmware: 'V1.0.0.7B4.8000', clean_stock: true, external_exported: true, ssh_verified: false },
        baseline_count: 0,
      },
    }),
    { tone: 'amber', label: '需重新核验' },
  )
  assert.deepEqual(
    resolveStockTuningBadge({
      allow_stock_tuning: false,
      stock_tuning: {
        attestation: { present: true, valid: true, firmware_match: true, attested_firmware: 'V1.0.0.7B4.8000', clean_stock: true, external_exported: true, ssh_verified: true },
        baseline_count: 0,
      },
    }),
    { tone: 'blue', label: '已核验 · 未开启' },
  )
  assert.deepEqual(
    resolveStockTuningBadge({
      allow_stock_tuning: true,
      stock_tuning: {
        attestation: { present: true, valid: true, firmware_match: true, attested_firmware: 'V1.0.0.7B4.8000', clean_stock: true, external_exported: true, ssh_verified: true },
        baseline_count: 2,
      },
    }),
    { tone: 'green', label: '已开启' },
  )

  // Toggling standard tools when allow_stock_tuning=false MUST NOT pollute disabled_tools with locked Level-3 tools.
  const mixedTools = [
    { name: 'router_status', category: 'system', label: '状态', description: '', write: false, enabled: true },
    { name: 'stock_wifi_status', category: 'stock_tuning', label: 'Wi-Fi遥测', description: '', write: false, enabled: true },
    { name: 'stock_wifi_tune', category: 'stock_tuning', label: 'Wi-Fi调优', description: '', write: true, stock_tuning: true, enabled: false },
  ]
  assert.deepEqual(buildToolTogglePatch(mixedTools, 'router_status', false, false), {
    allow_write: false,
    disabled_tools: ['router_status'],
  })

  // Grouping resolves snapshot tools into devices_config even if label/desc are blank or category alias is 'config'.
  const snapshotTools = [
    { name: 'config_backups_list', category: 'config', label: '', description: '', write: false, enabled: true },
    { name: 'config_backup', category: 'devices_config', label: '', description: '', write: true, enabled: false },
  ]
  const groups = groupAITools(snapshotTools)
  assert.equal(groups.length, 1)
  assert.equal(groups[0].id, 'devices_config')
  assert.equal(groups[0].items[0].label, '快照列表')
  assert.equal(groups[0].items[0].description, '查看路由器内置配置快照与打底状态')
  assert.equal(groups[0].items[1].label, '快照备份与恢复')
  assert.equal(groups[0].items[1].description, '创建/锁定打底快照、预览差异或一键回滚配置')
  assert.deepEqual(buildCategoryTogglePatch(snapshotTools, 'devices_config', true), {
    allow_write: true,
    disabled_tools: [],
  })

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes('config_backups_list'), true)
  assert.equal(aiSrc.includes('config_backup'), true)
  assert.equal(aiSrc.includes('ai-stock-advanced'), true)
  assert.equal(aiSrc.includes('/ai/stock-tuning/confirm'), true)
  assert.equal(aiSrc.includes('/ai/stock-tuning/cancel'), true)
  assert.equal(aiSrc.includes('/ai/stock-tuning/rollback-all'), true)
  // Zero user timeout configuration inputs!
  assert.equal(aiSrc.includes('type="range"'), false)
  assert.equal(aiSrc.includes('?? 27'), false)
  assert.equal(aiSrc.includes('?? 17'), false)
  assert.equal(aiSrc.includes('?? 10'), false)
  assert.equal(aiSrc.includes('伴侣'), false)
})

test('stock_tuning group switch works cleanly when Level-3 is locked (can turn 3 read-only telemetry tools off & on)', async () => {
  const { groupAITools, buildCategoryTogglePatch, buildToolPresetPatch } = await aiModPromise

  const stockGroupTools = [
    { name: 'router_status', category: 'system', label: '状态', description: '', write: false, enabled: true },
    { name: 'stock_wifi_status', category: 'stock_tuning', label: 'Wi-Fi 遥测', description: '', write: false, enabled: true },
    { name: 'stock_hardware_perf', category: 'stock_tuning', label: '硬件性能', description: '', write: false, enabled: true },
    { name: 'stock_csp_inspect', category: 'stock_tuning', label: 'CSP 检查', description: '', write: false, enabled: true },
    { name: 'stock_wifi_tune', category: 'stock_tuning', label: 'Wi-Fi 调优', description: '', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_dhcp_leases', category: 'stock_tuning', label: '静态 DHCP', description: '', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_port_forward', category: 'stock_tuning', label: '端口转发', description: '', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_system_prefs', category: 'stock_tuning', label: '系统偏好', description: '', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_runtime_tune', category: 'stock_tuning', label: '内核调优', description: '', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_tuning_control', category: 'stock_tuning', label: '事务控制', description: '', write: true, stock_tuning: true, enabled: false },
  ]

  // Locked: 3 unlockable read-only tools are all ON -> group switch MUST render ON (allEnabled=true) so user can toggle them OFF!
  const lockedGroups = groupAITools(stockGroupTools, false)
  const lockedStock = lockedGroups.find((g) => g.id === 'stock_tuning')
  assert.equal(lockedStock.totalCount, 9)
  assert.equal(lockedStock.unlockableCount, 3)
  assert.equal(lockedStock.enabledCount, 3)
  assert.equal(lockedStock.enabledUnlockableCount, 3)
  assert.equal(lockedStock.allEnabled, true)
  assert.equal(lockedStock.partial, false)

  // Clicking group switch OFF disables the 3 read-only telemetry tools without polluting disabled_tools with the 6 locked Level-3 tools.
  assert.deepEqual(buildCategoryTogglePatch(stockGroupTools, 'stock_tuning', false, false), {
    allow_write: false,
    disabled_tools: ['stock_csp_inspect', 'stock_hardware_perf', 'stock_wifi_status'],
  })

  // Partial state when 1 of 3 unlockable telemetry tools is OFF while locked.
  const partialTools = stockGroupTools.map((x) => (x.name === 'stock_csp_inspect' ? { ...x, enabled: false } : x))
  const partialStock = groupAITools(partialTools, false).find((g) => g.id === 'stock_tuning')
  assert.equal(partialStock.allEnabled, false)
  assert.equal(partialStock.partial, true)
  assert.deepEqual(buildCategoryTogglePatch(partialTools, 'stock_tuning', true, false), {
    allow_write: false,
    disabled_tools: [],
  })

  // Unlocked: all 9 tools are controllable -> 3/9 enabled is partial & NOT allEnabled.
  const unlockedStock = groupAITools(stockGroupTools, true).find((g) => g.id === 'stock_tuning')
  assert.equal(unlockedStock.unlockableCount, 9)
  assert.equal(unlockedStock.allEnabled, false)
  assert.equal(unlockedStock.partial, true)

  // All 9 enabled while unlocked -> allEnabled=true.
  const allOnTools = stockGroupTools.map((x) => ({ ...x, enabled: true }))
  const allOnStock = groupAITools(allOnTools, true).find((g) => g.id === 'stock_tuning')
  assert.equal(allOnStock.allEnabled, true)
  assert.equal(allOnStock.partial, false)

  // Category with only locked tools has unlockableCount=0 and allEnabled=false.
  const onlyLocked = stockGroupTools.filter((x) => x.stock_tuning)
  const onlyLockedStock = groupAITools(onlyLocked, false).find((g) => g.id === 'stock_tuning')
  assert.equal(onlyLockedStock.unlockableCount, 0)
  assert.equal(onlyLockedStock.allEnabled, false)
  assert.equal(onlyLockedStock.partial, false)

  // Preset 'none' while locked excludes locked Level-3 tools from disabled_tools.
  assert.deepEqual(buildToolPresetPatch(stockGroupTools, 'none', false), {
    allow_write: false,
    disabled_tools: ['router_status', 'stock_csp_inspect', 'stock_hardware_perf', 'stock_wifi_status'],
  })
})

test('resolveUnlockableToolCount keeps "全部开放" preset disabled when all unlockable tools are enabled', async () => {
  const { resolveUnlockableToolCount } = await aiModPromise

  const tools = [
    ...Array.from({ length: 21 }, (_, i) => ({
      name: `r_${i}`,
      category: 'system',
      label: `R${i}`,
      description: '',
      write: false,
      enabled: true,
    })),
    ...Array.from({ length: 11 }, (_, i) => ({
      name: `w_${i}`,
      category: 'proxy',
      label: `W${i}`,
      description: '',
      write: true,
      enabled: true,
    })),
    ...Array.from({ length: 6 }, (_, i) => ({
      name: `s_${i}`,
      category: 'stock_tuning',
      label: `S${i}`,
      description: '',
      write: true,
      stock_tuning: true,
      enabled: false,
    })),
  ]

  assert.equal(resolveUnlockableToolCount({ allow_stock_tuning: false, tools }), 32)
  assert.equal(resolveUnlockableToolCount({ allow_stock_tuning: true, tools }), 38)
  assert.equal(resolveUnlockableToolCount({ allow_stock_tuning: false, tool_count: 38, stock_tools: 6 }), 32)
  assert.equal(resolveUnlockableToolCount({ allow_stock_tuning: true, tool_count: 38, stock_tools: 6 }), 38)
  assert.equal(resolveUnlockableToolCount({ allow_stock_tuning: false, tool_count: 25 }), 25)
  assert.equal(resolveUnlockableToolCount(undefined), 32)

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes('enabledToolCount >= unlockableToolCount'), true)
  assert.equal(aiSrc.includes('enabledToolCount === toolCount'), false)
})

test('selectRecentStockEntries shows newest-5 without double-reversing backend newest-first payloads', async () => {
  const { selectRecentStockEntries } = await aiModPromise

  const chronological = [1, 2, 3, 4, 5, 6, 7].map((n) => ({
    time: `2026-12-18T10:00:0${n}Z`,
    tx_id: `tx-${n}`,
    tool: 'stock_runtime_tune',
    domain: 'runtime',
    summary: `entry-${n}`,
    status: 'committed',
  }))
  const newestFirst = [...chronological].reverse()

  // Backend already newest-first -> must NOT double-reverse!
  assert.deepEqual(
    selectRecentStockEntries(newestFirst, 5).map((e) => e.tx_id),
    ['tx-7', 'tx-6', 'tx-5', 'tx-4', 'tx-3'],
  )

  // Legacy chronological oldest-first -> reverses cleanly to newest-5 newest-first!
  assert.deepEqual(
    selectRecentStockEntries(chronological, 5).map((e) => e.tx_id),
    ['tx-7', 'tx-6', 'tx-5', 'tx-4', 'tx-3'],
  )

  // Equal timestamps in newest-first order stay in backend order (no spurious flip).
  const sameSecond = [
    { time: '2026-12-18T10:00:00Z', tx_id: 'tx-c', tool: 'stock_wifi_tune', domain: 'wifi', summary: 'c', status: 'committed' },
    { time: '2026-12-18T10:00:00Z', tx_id: 'tx-b', tool: 'stock_wifi_tune', domain: 'wifi', summary: 'b', status: 'committed' },
    { time: '2026-12-18T10:00:00Z', tx_id: 'tx-a', tool: 'stock_wifi_tune', domain: 'wifi', summary: 'a', status: 'committed' },
  ]
  assert.deepEqual(
    selectRecentStockEntries(sameSecond, 5).map((e) => e.tx_id),
    ['tx-c', 'tx-b', 'tx-a'],
  )

  assert.deepEqual(selectRecentStockEntries(null), [])
  assert.deepEqual(selectRecentStockEntries([]), [])
})

test('dynamic useRemote polling replaces raw setInterval and runStockAction avoids double GET /ai while surfacing warnings', async () => {
  const { AI_IDLE_POLL_MS, AI_PENDING_POLL_MS, resolveAIPollMs, formatStockActionToast } = await aiModPromise

  assert.equal(AI_IDLE_POLL_MS, 15000)
  assert.equal(AI_PENDING_POLL_MS, 2000)
  assert.equal(resolveAIPollMs(false), 15000)
  assert.equal(resolveAIPollMs(true), 2000)

  assert.equal(
    formatStockActionToast({ summary: '已确认保留并落盘：Wi-Fi 信道' }, 'fallback'),
    '已确认保留并落盘：Wi-Fi 信道',
  )
  assert.equal(
    formatStockActionToast({ summary: '已还原 2 项基线', warnings: ['DB save 失败: timeout', '  '] }, 'fallback'),
    '已还原 2 项基线（警告：DB save 失败: timeout）',
  )
  assert.equal(
    formatStockActionToast({ summary: '', warnings: ['w1', 'w2'] }, '已撤回改动'),
    '已撤回改动（警告：w1；w2）',
  )

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes('setInterval('), false, 'ai.tsx must use useRemote dynamic polling instead of raw setInterval')
  assert.equal(aiSrc.includes("useRemote<AIStatus>('/ai', resolveAIPollMs("), true)
  assert.equal(aiSrc.includes("await api<AIStatus>('/ai')"), false, 'runStockAction must not double-fetch GET /ai')
  assert.equal(aiSrc.includes('notify(formatStockActionToast(res, fallbackMsg))'), true)

  const apiSrc = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
  assert.equal(apiSrc.includes('!document.hidden && !loading.current'), true)
  assert.equal(apiSrc.includes('[path, pollMs, reload, reuseWithinPoll]'), true)
})

test('v1.1 stock tuning UX: enable disclaimer gate, GUI-first locked guidance, quiet saved state, recovery guide, and zero jargon', async () => {
  const {
    resolveStockTuningToggleIntent,
    formatStockBackupSummary,
    formatStockAttestationReason,
  } = await aiModPromise

  // Toggle gate: OFF -> ON requires disclaimer confirmation; ON -> OFF is immediate.
  assert.equal(resolveStockTuningToggleIntent(false, true), 'confirm_enable')
  assert.equal(resolveStockTuningToggleIntent(true, false), 'disable_now')
  assert.equal(resolveStockTuningToggleIntent(false, false), 'noop')
  assert.equal(resolveStockTuningToggleIntent(true, true), 'noop')

  // Quiet 1-line verified backup summary (supports clean stock and current-state fallback via backup_clean_stock or clean_stock).
  assert.equal(formatStockBackupSummary(undefined), '')
  assert.equal(
    formatStockBackupSummary({ valid: false, clean_stock: true, attested_firmware: 'V1.0.0.7B4.8000', backup_sha256_short: 'abcd1234' }),
    '',
  )
  assert.equal(
    formatStockBackupSummary({
      valid: true,
      clean_stock: true,
      attested_firmware: 'V1.0.0.7B4.8000',
      backup_sha256_short: 'abcd1234ef56',
    }),
    '已通过 ZTEPlus 工具箱核验原厂备份 · 固件 V1.0.0.7B4.8000 · 摘要 abcd1234ef56',
  )
  assert.equal(
    formatStockBackupSummary({
      valid: true,
      clean_stock: true,
      backup_clean_stock: false,
      attested_firmware: 'V1.0.0.7B4.8000',
      backup_sha256_short: 'abcd1234ef56',
    }),
    '已通过 ZTEPlus 工具箱核验当前态配置备份 · 固件 V1.0.0.7B4.8000 · 摘要 abcd1234ef56',
  )
  assert.equal(
    formatStockBackupSummary({
      valid: true,
      clean_stock: false,
      attested_firmware: 'V1.0.0.7B4.8000',
      backup_sha256_short: 'abcd1234ef56',
    }),
    '已通过 ZTEPlus 工具箱核验当前态配置备份 · 固件 V1.0.0.7B4.8000 · 摘要 abcd1234ef56',
  )

  // Attestation failure reasons are always translated into plain Chinese without leaking backend jargon.
  assert.equal(formatStockAttestationReason({ present: true, valid: true, firmware_match: true }), '')
  const missingReason = formatStockAttestationReason(undefined)
  assert.ok(missingReason.includes('ZTEPlus 工具箱'))
  const fwReason = formatStockAttestationReason({
    present: true,
    valid: false,
    firmware_match: false,
    attested_firmware: 'V1.0.0.7B4.8000',
    current_firmware: 'V1.0.0.8B1.8000',
    reason: '检测到固件版本已变更（凭证绑定 V1.0.0.7B4.8000）',
  })
  assert.ok(fwReason.includes('V1.0.0.7B4.8000'))
  assert.ok(fwReason.includes('V1.0.0.8B1.8000'))
  const androidReason = formatStockAttestationReason({
    present: true,
    valid: false,
    firmware_match: true,
    reason: 'Android 端解锁前必须先将原厂冷备导出至外部存储',
  })
  assert.ok(androidReason.includes('手机端'))
  const genericReason = formatStockAttestationReason({
    present: true,
    valid: false,
    firmware_match: true,
    reason: '解锁凭证缺少有效的 64 位冷备 SHA-256 校验值',
  })
  assert.ok(genericReason.includes('检查原厂备份并授权'))
  for (const text of [missingReason, fwReason, androidReason, genericReason]) {
    for (const jargon of ['凭证', '冷备', '基线', '预演', '伴侣']) {
      assert.equal(text.includes(jargon), false, `reason must not contain jargon "${jargon}": ${text}`)
    }
  }

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')

  // 1. Plain-Chinese copy & zero engineer jargon.
  for (const forbidden of ['签发冷备', '调优基线', '未还原', 'SSH 救援回滚', 'CSP 数据库', '出厂基线', '凭证', '冷备', '预演', '伴侣']) {
    assert.equal(aiSrc.includes(forbidden), false, `ai.tsx must not contain jargon "${forbidden}"`)
  }
  assert.equal(aiSrc.includes('允许 AI 调整路由器原厂设置（进阶）'), true)
  assert.equal(aiSrc.includes('允许 AI 调整路由器原厂设置（6 项进阶工具）'), true)
  assert.equal(aiSrc.includes('原厂备份核验'), true)
  assert.equal(aiSrc.includes('撤销 AI 做过的原厂修改'), true)
  assert.equal(aiSrc.includes('保留改动'), true)
  assert.equal(aiSrc.includes('立即撤销'), true)

  // 2. Locked state is GUI-first (3-step guide) with CLI tucked into a collapsible fold.
  assert.equal(aiSrc.includes('打开电脑或手机上的 ZTEPlus 工具箱并连接路由器'), true)
  assert.equal(aiSrc.includes('展开「高级工具 → AI 调整原厂设置」'), true)
  assert.equal(aiSrc.includes('点击「检查原厂备份并授权」'), true)
  assert.equal(aiSrc.includes('<details class="ai-stock-cli-fold">'), true)
  assert.equal(aiSrc.includes('<summary>命令行方式</summary>'), true)
  assert.equal(aiSrc.includes('zteplus-tool --cli unlock-stock-tuning'), true)

  // 3. Risk warning & disclaimer gate before enabling allow_stock_tuning.
  assert.equal(aiSrc.includes("pendingConfirm === 'enable_stock_tuning'"), true)
  assert.equal(aiSrc.includes("setPendingConfirm('enable_stock_tuning')"), true)
  assert.equal(aiSrc.includes('我已确认备好备份，了解风险并开启'), true)
  assert.equal(aiSrc.includes("pendingConfirm === 'rotate' || pendingConfirm === 'revoke'"), true)

  // 4. Quiet saved state + compact 3-step recovery guide.
  assert.equal(aiSrc.includes('ai-stock-verified-line'), true)
  assert.equal(aiSrc.includes('已记录 ${'), false, 'must not show nagging recorded-baseline banner')
  assert.equal(aiSrc.includes('<details class="ai-stock-recovery">'), true)
  assert.equal(aiSrc.includes('<summary>遇到异常怎么恢复？</summary>'), true)
  assert.equal(aiSrc.includes('刚改完断网先等 1～2 分钟自动恢复'), true)
  assert.equal(aiSrc.includes('连本页都打不开时，打开 ZTEPlus 工具箱，首页会自动弹出恢复入口，也可随时彻底还原原厂'), true)

  const cssSrc = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')
  assert.equal(cssSrc.includes('.ai-stock-steps'), true)
  assert.equal(cssSrc.includes('.ai-stock-cli-fold'), true)
  assert.equal(cssSrc.includes('.ai-stock-disclaimer'), true)
  assert.equal(cssSrc.includes('.ai-stock-recovery'), true)
})
