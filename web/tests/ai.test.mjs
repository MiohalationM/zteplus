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

test('ai.tsx defaults to 29 MCP tools (18 read + 11 write) and registers snapshot tool metadata', async () => {
  const {
    AI_TOOL_META,
    DEFAULT_AI_READ_TOOLS,
    DEFAULT_AI_TOOL_COUNT,
    DEFAULT_AI_WRITE_TOOLS,
    buildCategoryTogglePatch,
    groupAITools,
    resolveAIStatusBadge,
  } = await aiModPromise

  assert.equal(DEFAULT_AI_READ_TOOLS, 18)
  assert.equal(DEFAULT_AI_WRITE_TOOLS, 11)
  assert.equal(DEFAULT_AI_TOOL_COUNT, 29)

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

  // Default badge denominators use 29 total / 18 read when backend omits explicit counts.
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: false,
      enabled_tool_count: 17,
      enabled_read_tools: 17,
      enabled_write_tools: 0,
    }),
    { tone: 'blue', label: '已启用 · 只读 (17/18)' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      enabled_tool_count: 29,
      enabled_read_tools: 18,
      enabled_write_tools: 11,
    }),
    { tone: 'green', label: '已启用 · 完整调优' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      enabled_tool_count: 28,
      enabled_read_tools: 18,
      enabled_write_tools: 10,
    }),
    { tone: 'green', label: '已启用 · 自定义 (28/29)' },
  )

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
  assert.equal(aiSrc.includes('?? 27'), false)
  assert.equal(aiSrc.includes('?? 17'), false)
  assert.equal(aiSrc.includes('?? 10'), false)
})
