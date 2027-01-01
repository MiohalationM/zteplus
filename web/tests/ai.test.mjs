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
          export const AlertTriangle = noop, Bot = noop, Check = noop, ChevronDown = noop, ChevronRight = noop, Copy = noop, Download = noop, Eye = noop, EyeOff = noop, RefreshCw = noop, Trash2 = noop
          export const Badge = noop, Button = noop, Card = noop, CopyButton = noop, Failure = noop, Loader = noop, Selection = noop, Toggle = noop
          export const copyText = noop, count = (n) => String(n), time = (v) => v || '—', useAction = noop, useConsole = noop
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
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

const aiModPromise = loadAIHelpers()

test('buildEndpointURL normalizes origins and endpoint paths cleanly', async () => {
  const { buildEndpointURL, DEFAULT_AI_ENDPOINT_PATH, DEFAULT_AI_ORIGIN } = await aiModPromise
  assert.equal(buildEndpointURL('http://192.168.5.1:9099', '/api/v1/mcp'), 'http://192.168.5.1:9099/api/v1/mcp')
  assert.equal(buildEndpointURL('http://192.168.5.1:9099///', 'api/v1/mcp'), 'http://192.168.5.1:9099/api/v1/mcp')
  assert.equal(buildEndpointURL('', ''), `${DEFAULT_AI_ORIGIN}${DEFAULT_AI_ENDPOINT_PATH}`)
  assert.equal(buildEndpointURL(undefined, undefined), `${DEFAULT_AI_ORIGIN}${DEFAULT_AI_ENDPOINT_PATH}`)
})

test('maskAIToken prefers backend masked_token, falls back to 4…4 or placeholder', async () => {
  const { maskAIToken, AI_TOKEN_PLACEHOLDER } = await aiModPromise
  assert.equal(maskAIToken('abcd1234567890wxyz', 'abcd…wxyz'), 'abcd…wxyz')
  assert.equal(maskAIToken('abcd1234567890wxyz', ''), 'abcd…wxyz')
  assert.equal(maskAIToken('short88'), '••••••••')
  assert.equal(maskAIToken('', ''), AI_TOKEN_PLACEHOLDER)
})

test('ai.tsx defaults to 32 non-proxy MCP tools (19 read + 13 write, 6 stock_tuning + 2 stock_web) with zero proxy category', async () => {
  const {
    AI_TOOL_CATEGORIES,
    DEFAULT_AI_READ_TOOLS,
    DEFAULT_AI_STOCK_TOOLS,
    DEFAULT_AI_STOCK_WEB_TOOLS,
    DEFAULT_AI_TOOL_COUNT,
    DEFAULT_AI_WRITE_TOOLS,
    resolveAIStatusBadge,
    resolveStockWebBadge,
    resolveUnlockableToolCount,
  } = await aiModPromise

  assert.equal(DEFAULT_AI_READ_TOOLS, 19)
  assert.equal(DEFAULT_AI_WRITE_TOOLS, 13)
  assert.equal(DEFAULT_AI_STOCK_TOOLS, 6)
  assert.equal(DEFAULT_AI_STOCK_WEB_TOOLS, 2)
  assert.equal(DEFAULT_AI_TOOL_COUNT, 32)
  assert.equal(AI_TOOL_CATEGORIES.some((c) => c.id === 'proxy'), false)
  assert.deepEqual(
    AI_TOOL_CATEGORIES.map((c) => c.id),
    ['system', 'stock_diagnostics', 'network', 'dns_adblock', 'devices_config', 'stock_tuning', 'stock_web'],
  )

  assert.equal(resolveUnlockableToolCount(undefined), 24)
  assert.equal(
    resolveUnlockableToolCount({
      allow_stock_tuning: false,
      allow_stock_web: false,
      tool_count: 32,
      stock_tools: 6,
      stock_web_tools: 2,
    }),
    24,
  )
  assert.equal(
    resolveUnlockableToolCount({
      allow_stock_tuning: true,
      allow_stock_web: false,
      tool_count: 32,
      stock_tools: 6,
      stock_web_tools: 2,
    }),
    30,
  )
  assert.equal(
    resolveUnlockableToolCount({
      allow_stock_tuning: true,
      allow_stock_web: true,
      tool_count: 32,
      stock_tools: 6,
      stock_web_tools: 2,
    }),
    32,
  )

  assert.deepEqual(resolveStockWebBadge({ allow_stock_web: false, stock_web: { supported: true, enabled: false, credential_saved: false } }), {
    tone: 'muted',
    label: '未开启',
  })
  assert.deepEqual(resolveStockWebBadge({ allow_stock_web: false, stock_web: { supported: true, enabled: false, credential_saved: true } }), {
    tone: 'blue',
    label: '已存密码 · 未开启',
  })
  assert.deepEqual(resolveStockWebBadge({ allow_stock_web: true, stock_web: { supported: true, enabled: true, credential_saved: true } }), {
    tone: 'green',
    label: '已验证开启',
  })

  assert.deepEqual(resolveAIStatusBadge({ enabled: true, allow_write: false }), {
    tone: 'blue',
    label: '已启用 · 只读诊断',
  })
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
      allow_stock_tuning: false,
      allow_stock_web: false,
      enabled_tool_count: 24,
      enabled_read_tools: 18,
      enabled_write_tools: 6,
    }),
    { tone: 'green', label: '已启用 · 完整调优' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      allow_stock_tuning: true,
      allow_stock_web: false,
      enabled_tool_count: 30,
      enabled_read_tools: 18,
      enabled_write_tools: 12,
    }),
    { tone: 'amber', label: '已启用 · 含原厂设置' },
  )
  assert.deepEqual(
    resolveAIStatusBadge({
      enabled: true,
      allow_write: true,
      allow_stock_tuning: true,
      allow_stock_web: true,
      enabled_tool_count: 32,
      enabled_read_tools: 19,
      enabled_write_tools: 13,
    }),
    { tone: 'amber', label: '已启用 · 含原厂设置' },
  )
})

test('P0·02 stock tuning phase guard disables confirm during waiting_ready and sends exact { tx_id } body', async () => {
  const { resolveStockPendingTxId, resolveStockPendingControls, submitStockTuningAction } = await aiModPromise

  // Prefer tx_id, fall back to transaction_id, trim whitespace.
  assert.equal(resolveStockPendingTxId({ tx_id: ' tx-1 ', transaction_id: 'legacy' }), 'tx-1')
  assert.equal(resolveStockPendingTxId({ transaction_id: ' tx-legacy ' }), 'tx-legacy')
  assert.equal(resolveStockPendingTxId(null), '')

  // waiting_ready: Confirm disabled, Cancel enabled, txBody carries { tx_id }.
  const waitingReady = { tx_id: 'stx-101', stage: 'waiting_ready' }
  assert.deepEqual(resolveStockPendingControls(waitingReady, false, false), {
    txId: 'stx-101',
    stage: 'waiting_ready',
    isWaitingReady: true,
    canConfirm: false,
    canCancel: true,
    txBody: { tx_id: 'stx-101' },
  })

  // waiting_confirm: both Confirm and Cancel enabled.
  const waitingConfirm = { transaction_id: 'stx-202', stage: 'waiting_confirm' }
  assert.deepEqual(resolveStockPendingControls(waitingConfirm, false, false), {
    txId: 'stx-202',
    stage: 'waiting_confirm',
    isWaitingReady: false,
    canConfirm: true,
    canCancel: true,
    txBody: { tx_id: 'stx-202' },
  })

  // Missing tx_id disables both actions.
  assert.deepEqual(resolveStockPendingControls({ stage: 'waiting_confirm' }, false, false), {
    txId: '',
    stage: 'waiting_confirm',
    isWaitingReady: false,
    canConfirm: false,
    canCancel: false,
    txBody: { tx_id: '' },
  })

  // busy or readonly disables both actions.
  assert.equal(resolveStockPendingControls(waitingConfirm, true, false).canConfirm, false)
  assert.equal(resolveStockPendingControls(waitingConfirm, true, false).canCancel, false)
  assert.equal(resolveStockPendingControls(waitingConfirm, false, true).canConfirm, false)
  assert.equal(resolveStockPendingControls(waitingConfirm, false, true).canCancel, false)

  // Behavioral action dispatch:
  const calls = []
  const fakePost = async (path, method, body) => {
    calls.push({ path, method, body })
    return { ok: true, summary: 'ok' }
  }

  // Confirm during waiting_ready MUST reject before making any network request.
  await assert.rejects(() => submitStockTuningAction('confirm', waitingReady, fakePost))
  assert.equal(calls.length, 0)

  // Missing tx_id MUST reject before making any network request.
  await assert.rejects(() => submitStockTuningAction('cancel', { stage: 'waiting_ready' }, fakePost))
  assert.equal(calls.length, 0)

  // Cancel during waiting_ready sends exact { tx_id }.
  await submitStockTuningAction('cancel', waitingReady, fakePost)
  assert.deepEqual(calls[0], {
    path: '/ai/stock-tuning/cancel',
    method: 'POST',
    body: { tx_id: 'stx-101' },
  })

  // Confirm during waiting_confirm sends exact { tx_id }.
  await submitStockTuningAction('confirm', waitingConfirm, fakePost)
  assert.deepEqual(calls[1], {
    path: '/ai/stock-tuning/confirm',
    method: 'POST',
    body: { tx_id: 'stx-202' },
  })

  // Cancel during waiting_confirm sends exact { tx_id }.
  await submitStockTuningAction('cancel', waitingConfirm, fakePost)
  assert.deepEqual(calls[2], {
    path: '/ai/stock-tuning/cancel',
    method: 'POST',
    body: { tx_id: 'stx-202' },
  })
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

  assert.deepEqual(buildToolTogglePatch(sampleTools, 'dns_update', true), {
    allow_write: true,
    disabled_tools: ['config_push'],
  })
  assert.deepEqual(buildToolTogglePatch(sampleTools, 'net_capture', false), {
    disabled_tools: ['config_push', 'dns_update', 'net_capture'],
  })
  assert.deepEqual(buildCategoryTogglePatch(sampleTools, 'dns_adblock', true), {
    allow_write: true,
    disabled_tools: ['config_push'],
  })
  const oneReadOff = sampleTools.map((x) => (x.name === 'net_capture' ? { ...x, enabled: false } : x))
  assert.deepEqual(buildAllowWriteTogglePatch(oneReadOff, true), {
    allow_write: true,
    disabled_tools: ['net_capture'],
  })
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'all'), { allow_write: true, disabled_tools: [] })
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'readonly'), { allow_write: false, disabled_tools: [] })
  assert.deepEqual(buildToolPresetPatch(sampleTools, 'none'), {
    allow_write: false,
    disabled_tools: ['config_push', 'dns_logs', 'dns_update', 'net_capture', 'router_status'],
  })
})

test('stock diagnostics never toggle Level-3 tools, including legacy mixed catalogs', async () => {
  const { groupAITools, buildCategoryTogglePatch, buildToolTogglePatch, buildToolPresetPatch } = await aiModPromise

  const stockGroupTools = [
    { name: 'router_status', category: 'system', label: '状态', description: '', write: false, enabled: true },
    { name: 'stock_wifi_status', category: 'stock_tuning', label: 'Wi-Fi 遥测', description: '', write: false, enabled: true },
    { name: 'stock_hardware_perf', category: 'stock_diagnostics', label: '硬件性能', description: '', write: false, enabled: true },
    { name: 'stock_csp_inspect', category: 'stock_tuning', label: 'CSP 检查', description: '', write: false, enabled: true },
    { name: 'stock_wifi_tune', category: 'stock_tuning', label: 'Wi-Fi 调优', description: '', write: true, stock_tuning: true, enabled: false },
  ]

  const lockedStock = groupAITools(stockGroupTools, false).find((g) => g.id === 'stock_tuning')
  assert.equal(lockedStock.unlockableCount, 0)
  assert.equal(lockedStock.allEnabled, false)
  const diagnostics = groupAITools(stockGroupTools, false).find((g) => g.id === 'stock_diagnostics')
  assert.equal(diagnostics.unlockableCount, 3)
  assert.equal(diagnostics.writeCount, 0)
  assert.equal(diagnostics.allEnabled, true)
  const saved = ['stock_wifi_tune', 'stock_csp_inspect']
  assert.deepEqual(buildCategoryTogglePatch(stockGroupTools, 'stock_diagnostics', true, true, saved), {
    disabled_tools: ['stock_wifi_tune'],
  })
  assert.deepEqual(buildToolTogglePatch(stockGroupTools, 'stock_csp_inspect', true, false, saved), {
    disabled_tools: ['stock_wifi_tune'],
  })
  assert.deepEqual(buildCategoryTogglePatch(stockGroupTools, 'stock_diagnostics', false, false, []), {
    disabled_tools: ['stock_csp_inspect', 'stock_hardware_perf', 'stock_wifi_status'],
  })
  assert.deepEqual(buildToolPresetPatch(stockGroupTools, 'none', false), {
    allow_write: false,
    disabled_tools: ['router_status', 'stock_csp_inspect', 'stock_hardware_perf', 'stock_wifi_status'],
  })
})

test('ordinary diagnostic toggles preserve saved exclusions while stock tuning is locked', async () => {
  const { buildToolTogglePatch, buildCategoryTogglePatch } = await aiModPromise
  const tools = [
    { name: 'router_status', category: 'system', write: false, enabled: true },
    { name: 'dns_logs', category: 'dns_adblock', write: false, enabled: true },
    { name: 'dns_update', category: 'dns_adblock', write: true, enabled: true },
    { name: 'stock_wifi_tune', category: 'stock_tuning', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_system_prefs', category: 'stock_tuning', write: true, stock_tuning: true, enabled: false },
  ]
  const saved = ['stock_wifi_tune']
  assert.deepEqual(buildToolTogglePatch(tools, 'dns_logs', false, false, saved), {
    disabled_tools: ['dns_logs', 'stock_wifi_tune'],
  })
  assert.deepEqual(buildCategoryTogglePatch(tools, 'system', false, false, saved), {
    disabled_tools: ['router_status', 'stock_wifi_tune'],
  })
  // A disabled master is not a per-tool opt-out. Keep those two states distinct.
  const readOnly = tools.map((item) => ({ ...item, enabled: !item.write }))
  assert.deepEqual(buildToolTogglePatch(readOnly, 'router_status', false, false, saved), {
    disabled_tools: ['router_status', 'stock_wifi_tune'],
  })
  assert.deepEqual(buildToolTogglePatch(readOnly, 'dns_update', true, false, saved), {
    allow_write: true, disabled_tools: ['stock_wifi_tune'],
  })
  assert.deepEqual(buildCategoryTogglePatch(readOnly, 'dns_adblock', true, false, saved), {
    allow_write: true, disabled_tools: ['stock_wifi_tune'],
  })
})

test('write master and presets cannot clear an explicit exclusion on a locked stock tool', async () => {
  const { buildAllowWriteTogglePatch, buildToolPresetPatch } = await aiModPromise
  const tools = [
    { name: 'router_status', category: 'system', write: false, enabled: false },
    { name: 'dns_update', category: 'dns_adblock', write: true, enabled: true },
    { name: 'stock_wifi_tune', category: 'stock_tuning', write: true, stock_tuning: true, enabled: false },
    { name: 'stock_system_prefs', category: 'stock_tuning', write: true, stock_tuning: true, enabled: false },
  ]
  const saved = ['router_status', 'stock_wifi_tune']
  for (const enabled of [false, true]) {
    assert.deepEqual(buildAllowWriteTogglePatch(tools, enabled, saved), {
      allow_write: enabled, disabled_tools: saved,
    })
  }
  for (const preset of ['all', 'readonly']) {
    assert.deepEqual(buildToolPresetPatch(tools, preset, false, saved), {
      allow_write: preset === 'all', disabled_tools: ['stock_wifi_tune'],
    })
  }
  assert.deepEqual(buildToolPresetPatch(tools, 'none', false, saved), {
    allow_write: false, disabled_tools: ['dns_update', 'router_status', 'stock_wifi_tune'],
  })
  assert.deepEqual(buildToolPresetPatch(tools, 'all', true, saved), {
    allow_write: true, disabled_tools: [],
  })

  // Explicit exclusion on stock_web_manage must be preserved across write-master toggles
  // whether Stock Web is currently locked OR already verified/enabled.
  const webTools = [
    { name: 'router_status', category: 'system', write: false, enabled: true },
    { name: 'dns_update', category: 'dns_adblock', write: true, enabled: true },
    { name: 'stock_web_status', category: 'stock_web', write: false, stock_web: true, enabled: true },
    { name: 'stock_web_manage', category: 'stock_web', write: true, stock_web: true, enabled: false },
  ]
  for (const allowStockWeb of [false, true]) {
    for (const nextWrite of [false, true]) {
      assert.deepEqual(
        buildAllowWriteTogglePatch(webTools, nextWrite, ['stock_web_manage'], allowStockWeb),
        { allow_write: nextWrite, disabled_tools: ['stock_web_manage'] },
      )
    }
  }
})

test('buildAIClientGuide masks tokens in preview while copying real tokens across all 5 clients', async () => {
  const { AI_CLIENT_TABS, AI_TOKEN_PLACEHOLDER, buildAIClientGuide } = await aiModPromise
  const origin = 'http://192.168.5.1:9099'
  const endpointPath = '/api/v1/mcp'
  const secret = 'tok_0123456789abcdef_secret_9876'
  const masked = 'tok_…9876'

  for (const tab of AI_CLIENT_TABS) {
    const guide = buildAIClientGuide(tab.id, {
      origin,
      endpointPath,
      token: secret,
      maskedToken: masked,
      revealed: false,
      configured: true,
    })
    for (const block of guide.blocks) {
      assert.equal(block.preview.includes(secret), false, `${tab.id}/${block.id} preview must be masked`)
      assert.equal(block.copyText.includes(secret), true, `${tab.id}/${block.id} copyText must include real token`)
    }
    const emptyGuide = buildAIClientGuide(tab.id, {
      origin,
      endpointPath,
      token: '',
      configured: false,
      revealed: false,
    })
    for (const block of emptyGuide.blocks) {
      assert.equal(block.preview.includes(AI_TOKEN_PLACEHOLDER), true)
    }
  }
  assert.equal(t.aiTitle, 'AI 调试与 MCP')
  assert.ok(t.errors.ai_disabled)
  assert.ok(t.errors.ai_write_disabled)
})

test('polling interval, stock action toast, and disclaimer toggle intent helpers behave accurately', async () => {
  const {
    AI_IDLE_POLL_MS,
    AI_PENDING_POLL_MS,
    resolveAIPollMs,
    formatStockActionToast,
    resolveStockTuningToggleIntent,
  } = await aiModPromise

  assert.equal(resolveAIPollMs(false), AI_IDLE_POLL_MS)
  assert.equal(resolveAIPollMs(true), AI_PENDING_POLL_MS)
  assert.equal(
    formatStockActionToast({ summary: '已还原 2 项', warnings: ['w1', '  '] }, 'fallback'),
    '已还原 2 项（警告：w1）',
  )
  assert.equal(resolveStockTuningToggleIntent(false, true), 'confirm_enable')
  assert.equal(resolveStockTuningToggleIntent(true, false), 'disable_now')
})

test('resolvePluginMCPBadge reflects unauthorized, paused, running, faulted, and stopped-diagnosable states', async () => {
  const { resolvePluginMCPBadge } = await aiModPromise
  assert.deepEqual(resolvePluginMCPBadge({ enabled: false, available: false }, true), { tone: 'muted', label: '未授权' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: false, available: true }, true), { tone: 'muted', label: '未授权' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: true }, false), { tone: 'muted', label: '待开启 AI 总开关' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: true }, true), { tone: 'blue', label: '已开放（运行中）' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: false, state: 'failed' }, true), { tone: 'amber', label: '已开放（异常可诊断）' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: false, state: 'backoff' }, true), { tone: 'amber', label: '已开放（异常可诊断）' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: false, state: 'stopped' }, true), { tone: 'teal', label: '已开放（停机可诊断）' })
  assert.deepEqual(resolvePluginMCPBadge({ enabled: true, available: false }, true), { tone: 'teal', label: '已开放（停机可诊断）' })
})

test('direct 1-switch stock tuning UX removes attestation signing wall and keeps 60s rollback protection', async () => {
  const { resolveStockTuningBadge } = await aiModPromise
  assert.deepEqual(resolveStockTuningBadge({ allow_stock_tuning: true, allow_write: true }), {
    tone: 'green',
    label: '已开启',
  })
  assert.deepEqual(resolveStockTuningBadge({ allow_stock_tuning: false, allow_write: true }), {
    tone: 'muted',
    label: '未开启',
  })
  assert.deepEqual(resolveStockTuningBadge({ allow_stock_tuning: false, allow_write: false }), {
    tone: 'muted',
    label: '需先允许修改',
  })

  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes('unlock-stock-tuning'), false)
  assert.equal(aiSrc.includes('ai-stock-advanced'), false)
  assert.equal(aiSrc.includes('ai-stock-steps'), false)
  assert.equal(aiSrc.includes('Level-1'), false)
  assert.equal(aiSrc.includes('Level-3'), false)
  assert.equal(aiSrc.includes('Streamable HTTP'), false)
  assert.equal(aiSrc.includes('允许 AI 调整路由器原厂设置'), true)
  assert.equal(aiSrc.includes('请先开启上方的「允许 AI 修改配置」'), true)
  assert.equal(aiSrc.includes('60 秒回滚保护'), true)
  assert.equal(aiSrc.includes('确认保留'), true)
  assert.equal(aiSrc.includes('立即撤销'), true)
  assert.equal(aiSrc.includes('一键恢复全部原厂调优'), true)
})

test('AI & MCP is promoted to a standalone nav entry under 管理 above 系统与维护, and mounted plugins sit above 管理', () => {
  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  const systemSrc = readFileSync(new URL('../src/system.tsx', import.meta.url), 'utf8')
  const i18nSrc = readFileSync(new URL('../src/i18n.ts', import.meta.url), 'utf8')

  assert.equal(i18nSrc.includes("ai: 'AI 与 MCP'"), true)
  assert.equal(mainSrc.includes("['ai', 'system']"), true)
  assert.equal(mainSrc.includes("i === pluginAfterGroupIndex && menu.length > 0 ? [section, pluginNav(false)] : [section]"), true)
  assert.equal(mainSrc.includes("if (page === 'system' && queryTab === 'ai') return { page: 'ai' }"), true)
  assert.equal(systemSrc.includes("id: 'ai'"), false)
})

test('buildStockWebVerifyRequest supports enable=false save-only mode and enable=true mode with distinct toasts', async () => {
  const { buildStockWebVerifyRequest } = await aiModPromise

  assert.deepEqual(buildStockWebVerifyRequest('router-pass', false), {
    path: '/ai/stock-web/verify',
    method: 'POST',
    body: { password: 'router-pass', enable: false },
    op: 'stock_web_save_only',
    toast: '原厂后台密码已验证保存，未开启 AI 原厂网页接口',
  })

  assert.deepEqual(buildStockWebVerifyRequest('router-pass', true), {
    path: '/ai/stock-web/verify',
    method: 'POST',
    body: { password: 'router-pass', enable: true },
    op: 'stock_web_verify',
    toast: '原厂密码验证通过并已开启原厂网页接口',
  })

  assert.deepEqual(buildStockWebVerifyRequest('router-pass', true, true), {
    path: '/ai/stock-web/verify',
    method: 'POST',
    body: { password: 'router-pass', enable: true },
    op: 'stock_web_verify',
    toast: '原厂后台密码已验证更新',
  })
})

test('AICard stock web verify prevents autofill, hides stock-web.cred, and supports save-only credential flow', async () => {
  const aiSrc = readFileSync(new URL('../src/ai.tsx', import.meta.url), 'utf8')
  assert.equal(aiSrc.includes('stock-web.cred'), false)
  assert.equal(aiSrc.includes('清除已存密码'), false)
  assert.equal(aiSrc.includes('autoComplete="current-password"'), false)

  const entry = fileURLToPath(new URL('../src/ai.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-ai-card-render',
    setup(build) {
      build.onResolve({ filter: /^(preact|preact\/.*|lucide-preact|\.\/api|\.\/ui)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
        contents: `
          export const useState = (init) => {
            const h = globalThis.__aiHarness
            const i = h.idx++
            if (!(i in h.states)) h.states[i] = typeof init === 'function' ? init() : init
            return [h.states[i], (v) => { h.states[i] = typeof v === 'function' ? v(h.states[i]) : v }]
          }
          export const useEffect = () => {}
          export const useRef = (v) => ({ current: v })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
        contents: `
          export const Fragment = Symbol.for('preact.fragment')
          export const jsx = (type, props) => ({ type, props: props ?? {} })
          export const jsxs = jsx
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
        contents: `
          const icon = (name) => () => ({ type: name, props: {} })
          export const AlertTriangle = icon('AlertTriangle'), Bot = icon('Bot'), Check = icon('Check'),
            ChevronDown = icon('ChevronDown'), ChevronRight = icon('ChevronRight'), Copy = icon('Copy'),
            Download = icon('Download'), Eye = icon('Eye'), EyeOff = icon('EyeOff'),
            RefreshCw = icon('RefreshCw'), Trash2 = icon('Trash2')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/api$/, namespace: 'stub' }, () => ({
        contents: `
          export const api = (...args) => globalThis.__aiApi.api(...args)
          export const useRemote = (path) => globalThis.__aiApi.useRemote(path)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Badge = comp('Badge'), Button = comp('Button'), Card = comp('Card'),
            CopyButton = comp('CopyButton'), Failure = comp('Failure'), Loader = comp('Loader'),
            Selection = comp('Selection'), Toggle = comp('Toggle')
          export const copyText = async () => {}
          export const count = (n) => String(n ?? 0)
          export const time = (v) => v ? 'T(' + v + ')' : '—'
          export const useAction = () => ({
            busy: false,
            error: '',
            clear: () => {},
            run: async (fn, msg) => {
              try {
                await fn()
                if (msg) globalThis.__aiApi.notify(msg)
              } catch {}
            },
          })
          export const useConsole = () => ({
            notify: (msg) => globalThis.__aiApi.notify(msg),
            reload: async () => {},
            setStockPending: () => {},
          })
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
  const { AICard } = await import(
    `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`
  )

  const flattenText = (node) => {
    if (node == null || typeof node === 'boolean') return ''
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (Array.isArray(node)) return node.map(flattenText).join('')
    if (typeof node === 'object') {
      if (typeof node.type === 'function') return flattenText(node.type(node.props ?? {}))
      return flattenText(node.props?.children)
    }
    return ''
  }
  const collectNodes = (node, pred, out = []) => {
    if (node == null || typeof node !== 'object') return out
    if (Array.isArray(node)) {
      for (const child of node) collectNodes(child, pred, out)
      return out
    }
    if (pred(node)) out.push(node)
    if (typeof node.type === 'function') {
      collectNodes(node.type(node.props ?? {}), pred, out)
    } else if (node.props?.children !== undefined) {
      collectNodes(node.props.children, pred, out)
    }
    return out
  }

  let aiData = {
    enabled: false,
    allow_write: false,
    allow_stock_tuning: false,
    allow_stock_web: false,
    configured: false,
    endpoint_path: '/api/v1/mcp',
    tool_count: 32,
    read_tools: 19,
    write_tools: 13,
    stock_tools: 6,
    stock_web_tools: 2,
    total_calls: 0,
    write_calls: 0,
    stock_web: { supported: true, enabled: false, credential_saved: false },
  }
  const apiCalls = []
  const toasts = []

  globalThis.__aiApi = {
    api: async (...args) => {
      apiCalls.push(args)
      const [, , body] = args
      return {
        ...aiData,
        allow_stock_web: !!body?.enable,
        stock_web: { supported: true, enabled: !!body?.enable, credential_saved: true },
      }
    },
    useRemote: (path) => {
      if (path === '/system/info') return { data: { features: { stock_tuning: true } }, error: '', reload: async () => {} }
      return { data: aiData, error: '', reload: async () => {} }
    },
    notify: (msg) => toasts.push(msg),
  }

  const prevLocation = globalThis.location
  globalThis.location = { hostname: '192.168.5.1', origin: 'http://192.168.5.1:9099', protocol: 'http:' }

  try {
    // 1. Initial unconfigured state: no stock-web.cred, clear why-reenter copy, lightweight save-only entry button.
    globalThis.__aiHarness = { idx: 0, states: [] }
    const tree1 = AICard()
    const text1 = flattenText(tree1)
    assert.equal(text1.includes('stock-web.cred'), false)
    assert.equal(
      text1.includes('首次启用时生成 MCP Bearer 令牌。路由器原厂后台密码单独隔离保存在本机，关闭 AI / MCP 后如需移除请单独清除。'),
      true,
    )
    assert.equal(
      text1.includes('工具箱记住的原厂密码仅存在你的电脑或手机上，路由器本机不持有；验证保存后可用于同步设备备注回原厂，或在开启上方开关后供 AI 按需调用 :80 接口'),
      true,
    )

    const openSaveOnlyBtn = collectNodes(
      tree1,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '仅验证保存原厂密码（供设备备注同步）',
    )[0]
    assert.ok(openSaveOnlyBtn, 'expected lightweight save-only trigger button when credential is not saved')
    // Open via the AI stock-web Toggle so stockWebVerifyEnable starts as true, then click save-only and retry via Enter.
    const stockWebToggle = collectNodes(
      tree1,
      (n) => n.type === 'Toggle' && n.props?.['aria-label'] === '允许 AI 调用原厂网页接口',
    )[0]
    assert.ok(stockWebToggle, 'expected stock web toggle')
    stockWebToggle.props.onChange({ currentTarget: { checked: true } })

    // 2. Verify box opens: password input uses autoComplete="off" and clarifies it is NOT ZTEPlus panel password.
    globalThis.__aiHarness.idx = 0
    const tree2 = AICard()
    const pwdInput = collectNodes(tree2, (n) => n.type === 'input' && n.props?.type === 'password')[0]
    assert.ok(pwdInput, 'expected stock web password input')
    assert.equal(pwdInput.props.autoComplete, 'off')
    assert.equal(pwdInput.props.placeholder, '路由器原厂后台密码（不是 ZTEPlus 面板密码）')

    // Simulate opening from toggle (stockWebVerifyEnable=true), clicking save-only, failing once, then pressing Enter:
    // Enter retry must stay enable:false instead of reverting to enable:true.
    let failNextApi = true
    const origApi = globalThis.__aiApi.api
    globalThis.__aiApi.api = async (...args) => {
      if (failNextApi) {
        failNextApi = false
        apiCalls.push(args)
        throw new Error('原厂密码错误')
      }
      return origApi(...args)
    }
    pwdInput.props.onInput({ currentTarget: { value: 'wrong-pass' } })
    globalThis.__aiHarness.idx = 0
    const tree2b = AICard()
    const saveOnlyBtnFail = collectNodes(
      tree2b,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '仅保存密码（不开 AI 接口）',
    )[0]
    assert.ok(saveOnlyBtnFail)
    saveOnlyBtnFail.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(apiCalls[0], ['/ai/stock-web/verify', 'POST', { password: 'wrong-pass', enable: false }])

    globalThis.__aiHarness.idx = 0
    const tree2c = AICard()
    const pwdInputRetry = collectNodes(tree2c, (n) => n.type === 'input' && n.props?.type === 'password')[0]
    pwdInputRetry.props.onInput({ currentTarget: { value: 'stock-only-secret' } })
    globalThis.__aiHarness.idx = 0
    const tree3 = AICard()
    const pwdInputEnter = collectNodes(tree3, (n) => n.type === 'input' && n.props?.type === 'password')[0]
    pwdInputEnter.props.onKeyDown({ key: 'Enter', preventDefault() {} })
    await new Promise((r) => setImmediate(r))

    assert.deepEqual(apiCalls[1], ['/ai/stock-web/verify', 'POST', { password: 'stock-only-secret', enable: false }])
    assert.equal(toasts[0], '原厂后台密码已验证保存，未开启 AI 原厂网页接口')

    // 3. After saving credential: clear button is labeled 「清除原厂后台密码」, and verify-and-enable still works.
    globalThis.__aiHarness.idx = 0
    const tree4 = AICard()
    const text4 = flattenText(tree4)
    assert.equal(text4.includes('清除原厂后台密码'), true)
    assert.equal(text4.includes('清除已存密码'), false)
    assert.equal(text4.includes('仅验证保存原厂密码（供设备备注同步）'), false)

    // Re-open via 更新原厂密码 and verify 「验证并开启」 sends enable: true.
    const updateBtn = collectNodes(
      tree4,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '更新原厂密码',
    )[0]
    assert.ok(updateBtn)
    updateBtn.props.onClick()
    globalThis.__aiHarness.idx = 0
    const tree5 = AICard()
    const pwdInput2 = collectNodes(tree5, (n) => n.type === 'input' && n.props?.type === 'password')[0]
    pwdInput2.props.onInput({ currentTarget: { value: 'stock-enable-secret' } })
    globalThis.__aiHarness.idx = 0
    const tree6 = AICard()
    const enableBtn = collectNodes(
      tree6,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '验证并开启',
    )[0]
    assert.ok(enableBtn)
    enableBtn.props.onClick()
    await new Promise((r) => setImmediate(r))

    assert.deepEqual(apiCalls[2], ['/ai/stock-web/verify', 'POST', { password: 'stock-enable-secret', enable: true }])
    assert.equal(toasts[1], '原厂密码验证通过并已开启原厂网页接口')

    // 4. When allow_stock_web is already true, updating password hides 「仅保存密码（不开 AI 接口）」
    //    so the UI never misleads the user into thinking AI :80 access was disabled.
    globalThis.__aiHarness.idx = 0
    const tree7 = AICard()
    const updateBtn2 = collectNodes(
      tree7,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '更新原厂密码',
    )[0]
    assert.ok(updateBtn2)
    updateBtn2.props.onClick()
    globalThis.__aiHarness.idx = 0
    const tree8 = AICard()
    const hiddenSaveOnly = collectNodes(
      tree8,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '仅保存密码（不开 AI 接口）',
    )
    assert.equal(hiddenSaveOnly.length, 0, 'save-only button must be hidden when allow_stock_web is already enabled')
    const pwdInput3 = collectNodes(tree8, (n) => n.type === 'input' && n.props?.type === 'password')[0]
    pwdInput3.props.onInput({ currentTarget: { value: 'stock-updated-secret' } })
    globalThis.__aiHarness.idx = 0
    const tree9 = AICard()
    const updateSaveBtn = collectNodes(
      tree9,
      (n) => typeof n.type === 'function' && flattenText(n.props?.children) === '验证并更新',
    )[0]
    assert.ok(updateSaveBtn, 'expected 验证并更新 button when allow_stock_web is already true')
    updateSaveBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(apiCalls[3], ['/ai/stock-web/verify', 'POST', { password: 'stock-updated-secret', enable: true }])
    assert.equal(toasts[2], '原厂后台密码已验证更新')
  } finally {
    if (prevLocation === undefined) delete globalThis.location
    else globalThis.location = prevLocation
    delete globalThis.__aiApi
    delete globalThis.__aiHarness
  }
})
