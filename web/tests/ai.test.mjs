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
  assert.equal(mainSrc.includes("i === 1 && menu.length > 0 ? [section, pluginNav(false)] : [section]"), true)
  assert.equal(mainSrc.includes("if (page === 'system' && queryTab === 'ai') return { page: 'ai' }"), true)
  assert.equal(systemSrc.includes("id: 'ai'"), false)
})
