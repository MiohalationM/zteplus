import type { JSX } from 'preact'
import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Bot, Check, ChevronDown, ChevronRight, Copy, Download, Eye, EyeOff, RefreshCw, Trash2 } from 'lucide-preact'
import { api, useRemote } from './api'
import { t } from './i18n'
import {
  Badge,
  Button,
  Card,
  CopyButton,
  Failure,
  Loader,
  Selection,
  Toggle,
  copyText,
  count,
  time,
  useAction,
  useConsole,
} from './ui'

export type AIAuditEvent = {
  time: string
  tool: string
  write: boolean
  client_ip?: string
  ok: boolean
  summary?: string
  error?: string
  duration_ms?: number
}

export type AIToolCategory =
  | 'system'
  | 'network'
  | 'dns_adblock'
  | 'devices_config'
  | 'stock_diagnostics'
  | 'stock_tuning'
  | 'stock_web'

export type AIToolItem = {
  name: string
  category: AIToolCategory
  label: string
  description: string
  write: boolean
  stock_tuning?: boolean
  stock_web?: boolean
  enabled: boolean
}

export type StockWebStatus = {
  supported: boolean
  enabled: boolean
  credential_saved: boolean
  verified_at?: string
  model?: string
  firmware?: string
  last_error?: string
}

export type StockTuningPendingTx = {
  tx_id?: string
  transaction_id?: string
  tool: string
  domain: string
  summary: string
  stage: 'waiting_ready' | 'waiting_confirm' | string
  started_at: string
  ready_at?: string
  confirm_deadline?: string
  remaining_seconds: number
  needs_db_save: boolean
}

export type StockTuningStatus = {
  pending?: StockTuningPendingTx | null
  baseline_count: number
}

export type StockTuningActionResult = {
  ok: boolean
  committed?: boolean
  rolled_back?: boolean
  summary: string
  warnings?: string[]
}

export type AIStatus = {
  enabled: boolean
  allow_write: boolean
  allow_stock_tuning?: boolean
  allow_stock_web?: boolean
  configured: boolean
  token?: string
  masked_token?: string
  endpoint_path: string
  tool_count: number
  read_tools: number
  write_tools: number
  stock_tools?: number
  stock_web_tools?: number
  enabled_tool_count?: number
  enabled_read_tools?: number
  enabled_write_tools?: number
  disabled_tools?: string[]
  plugin_tools?: {
    id: string
    name?: string
    publisher: string
    revision: number
    enabled: boolean
    available: boolean
    state?: string
    tool?: string
  }[]
  tools?: AIToolItem[]
  stock_tuning?: StockTuningStatus
  stock_web?: StockWebStatus
  last_used_at?: string
  last_client_ip?: string
  total_calls: number
  write_calls: number
  recent_calls?: AIAuditEvent[] | null
}

export type AIPatch = {
  enabled?: boolean
  allow_write?: boolean
  allow_stock_tuning?: boolean
  allow_stock_web?: boolean
  disabled_tools?: string[]
}

export type AIClientTab = 'generic' | 'claude' | 'codex' | 'antigravity' | 'cli'

export type AISnippetBlock = {
  id: string
  label: string
  preview: string
  copyText: string
}

export type AIClientGuide = {
  id: AIClientTab
  label: string
  hint: string
  blocks: AISnippetBlock[]
}

export const AI_TOKEN_PLACEHOLDER = '<YOUR_AI_TOKEN>'
export const DEFAULT_AI_ENDPOINT_PATH = '/api/v1/mcp'
export const DEFAULT_AI_ORIGIN = 'http://192.168.5.1:9099'
export const DEFAULT_AI_READ_TOOLS = 19
export const DEFAULT_AI_STD_READ_TOOLS = 18
export const DEFAULT_AI_WRITE_TOOLS = 13
export const DEFAULT_AI_STOCK_TOOLS = 6
export const DEFAULT_AI_STOCK_WEB_TOOLS = 2
export const DEFAULT_AI_TOOL_COUNT = DEFAULT_AI_READ_TOOLS + DEFAULT_AI_WRITE_TOOLS
export const AI_IDLE_POLL_MS = 15000
export const AI_PENDING_POLL_MS = 2000

export function resolvePluginMCPBadge(
  plugin: { enabled: boolean; available: boolean; state?: string },
  mcpEnabled: boolean,
): { tone: 'muted' | 'blue' | 'teal' | 'amber'; label: string } {
  if (!plugin.enabled) return { tone: 'muted', label: '未授权' }
  if (!mcpEnabled) return { tone: 'muted', label: '待开启 AI 总开关' }
  if (plugin.available) return { tone: 'blue', label: '已开放（运行中）' }
  if (plugin.state === 'failed' || plugin.state === 'backoff') {
    return { tone: 'amber', label: '已开放（异常可诊断）' }
  }
  return { tone: 'teal', label: '已开放（停机可诊断）' }
}

export function resolveStockPendingTxId(pending?: Pick<StockTuningPendingTx, 'tx_id' | 'transaction_id'> | null): string {
  return (pending?.tx_id || pending?.transaction_id || '').trim()
}

export function resolveStockPendingControls(
  pending: Pick<StockTuningPendingTx, 'tx_id' | 'transaction_id' | 'stage'> | null | undefined,
  busy = false,
  readonly = false,
) {
  const txId = resolveStockPendingTxId(pending)
  const stage = (pending?.stage || '').trim()
  const isWaitingReady = stage === 'waiting_ready'
  const canConfirm = !busy && !readonly && !!txId && stage === 'waiting_confirm'
  const canCancel = !busy && !readonly && !!txId
  return {
    txId,
    stage,
    isWaitingReady,
    canConfirm,
    canCancel,
    txBody: { tx_id: txId },
  }
}

export async function submitStockTuningAction(
  actionKind: 'confirm' | 'cancel',
  pending: Pick<StockTuningPendingTx, 'tx_id' | 'transaction_id' | 'stage'> | null | undefined,
  post: (path: string, method: 'POST', body: { tx_id: string }) => Promise<StockTuningActionResult>,
): Promise<StockTuningActionResult> {
  const controls = resolveStockPendingControls(pending, false, false)
  if (!controls.txId) {
    throw new Error('缺少待确认的事务编号，请刷新页面后重试')
  }
  if (actionKind === 'confirm' && !controls.canConfirm) {
    throw new Error('无线射频尚未恢复就绪，当前阶段暂不可确认保留改动')
  }
  const path = actionKind === 'confirm' ? '/ai/stock-tuning/confirm' : '/ai/stock-tuning/cancel'
  return post(path, 'POST', controls.txBody)
}

export function resolveAIPollMs(hasPending: boolean): number {
  return hasPending ? AI_PENDING_POLL_MS : AI_IDLE_POLL_MS
}

export function resolveUnlockableToolCount(
  status?: Pick<
    AIStatus,
    | 'allow_stock_tuning'
    | 'allow_stock_web'
    | 'tool_count'
    | 'read_tools'
    | 'write_tools'
    | 'stock_tools'
    | 'stock_web_tools'
    | 'tools'
  >,
): number {
  const allowStock = !!status?.allow_stock_tuning
  const allowStockWeb = !!status?.allow_stock_web
  if (status?.tools && status.tools.length > 0) {
    return status.tools.filter((item) => (!item.stock_tuning || allowStock) && (!item.stock_web || allowStockWeb)).length
  }
  const readTools = status?.read_tools ?? DEFAULT_AI_READ_TOOLS
  const writeTools = status?.write_tools ?? DEFAULT_AI_WRITE_TOOLS
  const total = status?.tool_count ?? readTools + writeTools
  const stockTools = status?.stock_tools ?? (status?.tool_count == null ? DEFAULT_AI_STOCK_TOOLS : 0)
  const stockWebTools = status?.stock_web_tools ?? (status?.tool_count == null ? DEFAULT_AI_STOCK_WEB_TOOLS : 0)
  let locked = 0
  if (!allowStock) locked += stockTools
  if (!allowStockWeb) locked += stockWebTools
  return Math.max(0, total - locked)
}

export function formatStockActionToast(
  res: Pick<StockTuningActionResult, 'summary' | 'warnings'> | undefined,
  fallbackMsg: string,
): string {
  const base = res?.summary?.trim() || fallbackMsg
  const warnings = (res?.warnings ?? []).map((w) => w.trim()).filter(Boolean)
  if (warnings.length === 0) return base
  return `${base}（警告：${warnings.join('；')}）`
}

export function resolveStockTuningToggleIntent(
  currentEnabled: boolean,
  nextEnabled: boolean,
): 'confirm_enable' | 'disable_now' | 'noop' {
  if (!currentEnabled && nextEnabled) return 'confirm_enable'
  if (currentEnabled && !nextEnabled) return 'disable_now'
  return 'noop'
}

export function buildStockWebVerifyRequest(
  password: string,
  enable: boolean,
  alreadyEnabled = false,
): {
  path: '/ai/stock-web/verify'
  method: 'POST'
  body: { password: string; enable: boolean }
  op: 'stock_web_verify' | 'stock_web_save_only'
  toast: string
} {
  return {
    path: '/ai/stock-web/verify',
    method: 'POST',
    body: { password, enable },
    op: enable ? 'stock_web_verify' : 'stock_web_save_only',
    toast: enable
      ? alreadyEnabled
        ? '原厂后台密码已验证更新'
        : '原厂密码验证通过并已开启原厂网页接口'
      : '原厂后台密码已验证保存，未开启 AI 原厂网页接口',
  }
}

export const AI_TOOL_CATEGORIES: readonly {
  id: AIToolCategory
  label: string
  hint: string
}[] = [
  { id: 'system', label: '系统状态与日志', hint: '运行概览、健康体检、脱敏日志与防火墙计数' },
  {
    id: 'stock_diagnostics',
    label: '原厂只读诊断',
    hint: '查看 Wi-Fi、WAN、IPv6、DHCP、校时和指示灯状态，无需开放修改权限',
  },
  { id: 'network', label: '抓包与主动探测', hint: '局域网轻量抓包与 DNS / 连通性探测' },
  { id: 'dns_adblock', label: 'DNS 与去广告', hint: '解析日志、测速、上游优选、内网 Hosts 与去广告规则' },
  { id: 'devices_config', label: '设备、快照与批量配置', hint: '单设备策略、实用工具、配置快照备份与 dry_run 批量下发' },
  {
    id: 'stock_tuning',
    label: '原厂设置调优',
    hint: '调整 Wi-Fi 信道、静态 IP、端口转发与网络参数，高风险修改自带 60 秒回滚保护',
  },
  {
    id: 'stock_web',
    label: '原厂网页接口（:80）',
    hint: '按需登录原厂后台管理 NAT 类型、防火墙、定时重启、Mesh 漫游、DMZ、按 MAC 限速与 Samba 开关',
  },
]

export const AI_TOOL_META: Record<
  string,
  { category: AIToolCategory; label: string; description: string; write: boolean }
> = {
  config_backups_list: {
    category: 'devices_config',
    label: '快照列表',
    description: '查看路由器内置配置快照与打底状态',
    write: false,
  },
  config_backup: {
    category: 'devices_config',
    label: '快照备份与恢复',
    description: '创建/锁定打底快照、预览差异或一键回滚配置',
    write: true,
  },
}

const KNOWN_AI_CATEGORIES = new Set<string>(AI_TOOL_CATEGORIES.map((c) => c.id))

function resolveAIToolCategory(item: Pick<AIToolItem, 'name' | 'category' | 'write' | 'stock_tuning'>): AIToolCategory {
  // Older hosts grouped telemetry and tuning together. Never put a write in the read-only switch.
  if (item.category === 'stock_tuning' || item.category === 'stock_diagnostics') {
    return item.write || item.stock_tuning ? 'stock_tuning' : 'stock_diagnostics'
  }
  if (KNOWN_AI_CATEGORIES.has(item.category)) return item.category
  return AI_TOOL_META[item.name]?.category ?? 'devices_config'
}

export function resolveAIToolItem(item: AIToolItem): AIToolItem {
  const meta = AI_TOOL_META[item.name]
  const category = resolveAIToolCategory(item)
  if (!meta && category === item.category) return item
  return {
    ...item,
    category,
    label: item.label || meta?.label || item.name,
    description: item.description || meta?.description || '',
  }
}

export const AI_CLIENT_TABS: readonly { id: AIClientTab; label: string }[] = [
  { id: 'generic', label: '通用 mcp.json' },
  { id: 'claude', label: 'Claude Code' },
  { id: 'codex', label: 'Codex' },
  { id: 'antigravity', label: 'Antigravity' },
  { id: 'cli', label: 'CLI / Stdio' },
]

export function buildEndpointURL(origin?: string, endpointPath?: string): string {
  const base = (origin || DEFAULT_AI_ORIGIN).trim().replace(/\/+$/, '') || DEFAULT_AI_ORIGIN
  const rawPath = (endpointPath || DEFAULT_AI_ENDPOINT_PATH).trim()
  const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  return `${base}${path}`
}

export function maskAIToken(token?: string, maskedFromServer?: string): string {
  const preset = (maskedFromServer || '').trim()
  if (preset) return preset
  const raw = (token || '').trim()
  if (!raw) return AI_TOKEN_PLACEHOLDER
  if (raw.length <= 8) return '••••••••'
  return `${raw.slice(0, 4)}…${raw.slice(-4)}`
}

export function resolveAIStatusBadge(
  status?: Pick<
    AIStatus,
    | 'enabled'
    | 'allow_write'
    | 'allow_stock_tuning'
    | 'allow_stock_web'
    | 'tool_count'
    | 'read_tools'
    | 'stock_tools'
    | 'stock_web_tools'
    | 'enabled_tool_count'
    | 'enabled_read_tools'
    | 'enabled_write_tools'
  >,
): {
  tone: 'muted' | 'blue' | 'green' | 'amber'
  label: string
} {
  if (!status?.enabled) return { tone: 'muted', label: t.aiStatusOff }
  const total = status.tool_count ?? DEFAULT_AI_TOOL_COUNT
  const readTotal = status.read_tools ?? DEFAULT_AI_READ_TOOLS
  const stockTotal = status.stock_tools ?? (status.tool_count == null ? DEFAULT_AI_STOCK_TOOLS : 0)
  const stockWebTotal = status.stock_web_tools ?? (status.tool_count == null ? DEFAULT_AI_STOCK_WEB_TOOLS : 0)
  const lockedStock = status.allow_stock_tuning ? 0 : stockTotal
  const lockedWeb = status.allow_stock_web ? 0 : stockWebTotal
  const unlockableTotal = Math.max(0, total - lockedStock - lockedWeb)
  const effectiveReadTotal = status.allow_stock_web ? readTotal : Math.max(0, readTotal - (stockWebTotal > 0 ? 1 : 0))
  if (typeof status.enabled_tool_count === 'number') {
    const enabledTotal = status.enabled_tool_count
    const enabledRead = status.enabled_read_tools ?? 0
    const enabledWrite = status.enabled_write_tools ?? 0
    if (enabledTotal === 0) return { tone: 'amber', label: t.aiStatusEmpty }
    if (enabledWrite === 0) {
      return {
        tone: 'blue',
        label: enabledRead === effectiveReadTotal ? t.aiStatusReadOnly : `已启用 · 只读 (${enabledRead}/${effectiveReadTotal})`,
      }
    }
    if ((status.allow_stock_tuning || status.allow_stock_web) && enabledTotal === unlockableTotal) {
      return { tone: 'amber', label: '已启用 · 含原厂设置' }
    }
    if (enabledTotal === unlockableTotal) {
      return { tone: 'green', label: t.aiStatusFull }
    }
    return { tone: 'green', label: `已启用 · 自定义 (${enabledTotal}/${total})` }
  }
  if (status.allow_stock_tuning || status.allow_stock_web) return { tone: 'amber', label: '已启用 · 含原厂设置' }
  if (status.allow_write) return { tone: 'green', label: t.aiStatusFull }
  return { tone: 'blue', label: t.aiStatusReadOnly }
}

export function resolveStockTuningBadge(status?: Pick<AIStatus, 'allow_stock_tuning' | 'allow_write'>): {
  tone: 'muted' | 'blue' | 'green' | 'amber' | 'red'
  label: string
} {
  if (status?.allow_stock_tuning) {
    return { tone: 'green', label: '已开启' }
  }
  if (!status?.allow_write) {
    return { tone: 'muted', label: '需先允许修改' }
  }
  return { tone: 'muted', label: '未开启' }
}

export function resolveStockWebBadge(status?: Pick<AIStatus, 'allow_stock_web' | 'stock_web'>): {
  tone: 'muted' | 'blue' | 'green' | 'amber'
  label: string
} {
  if (status?.allow_stock_web && status.stock_web?.credential_saved) {
    return status.stock_web.last_error ? { tone: 'amber', label: '密码需重验' } : { tone: 'green', label: '已验证开启' }
  }
  if (status?.stock_web?.credential_saved) {
    return { tone: 'blue', label: '已存密码 · 未开启' }
  }
  return { tone: 'muted', label: '未开启' }
}

export function groupAITools(
  tools: readonly AIToolItem[],
  allowStockTuning = true,
  stockTuningSupported = true,
  allowStockWeb = false,
  stockWebSupported = true,
) {
  const normalized = tools.map(resolveAIToolItem)
  return AI_TOOL_CATEGORIES.filter(
    (cat) => (stockTuningSupported || cat.id !== 'stock_tuning') && (stockWebSupported || cat.id !== 'stock_web'),
  )
    .map((cat) => {
      const items = normalized.filter((item) => item.category === cat.id)
      const unlockableItems = items.filter(
        (item) => (!item.stock_tuning || allowStockTuning) && (!item.stock_web || allowStockWeb),
      )
      const enabledCount = items.filter((item) => item.enabled).length
      const enabledUnlockableCount = unlockableItems.filter((item) => item.enabled).length
      const unlockableCount = unlockableItems.length
      const readCount = items.filter((item) => !item.write).length
      const writeCount = items.filter((item) => item.write).length
      return {
        ...cat,
        items,
        enabledCount,
        totalCount: items.length,
        unlockableCount,
        enabledUnlockableCount,
        readCount,
        writeCount,
        allEnabled: unlockableCount > 0 && enabledUnlockableCount === unlockableCount,
        partial: enabledUnlockableCount > 0 && enabledUnlockableCount < unlockableCount,
      }
    })
    .filter((group) => group.totalCount > 0)
}

// A locked tool's effective state does not tell us whether the owner
// explicitly disabled it. Start with the saved selection when available.
function selectionPatch(
  tools: readonly AIToolItem[],
  matches: (item: AIToolItem) => boolean,
  nextEnabled: boolean,
  allowStockTuning: boolean,
  disabled?: readonly string[],
  allowStockWeb = false,
): AIPatch {
  const available = tools.filter(
    (item) => (!item.stock_tuning || allowStockTuning) && (!item.stock_web || allowStockWeb),
  )
  const targets = available.filter(matches)
  const off = new Set(disabled ?? available.filter((item) => !item.enabled).map((item) => item.name))
  const changesWrite = targets.some((item) => item.write)
  if (changesWrite && nextEnabled) {
    // Enabling just one write from read-only mode must not enable its siblings.
    for (const item of available) {
      if (item.write && !item.enabled) off.add(item.name)
    }
  }
  for (const item of targets) {
    if (nextEnabled) off.delete(item.name)
    else off.add(item.name)
  }
  const patch: AIPatch = { disabled_tools: [...off].sort() }
  if (changesWrite) {
    patch.allow_write = available.some((item) => item.write && !off.has(item.name))
  }
  return patch
}

export function buildToolTogglePatch(
  tools: readonly AIToolItem[],
  targetName: string,
  nextEnabled: boolean,
  allowStockTuning = true,
  disabled?: readonly string[],
  allowStockWeb = false,
): AIPatch {
  return selectionPatch(tools, (item) => item.name === targetName, nextEnabled, allowStockTuning, disabled, allowStockWeb)
}

export function buildCategoryTogglePatch(
  tools: readonly AIToolItem[],
  category: AIToolCategory,
  nextEnabled: boolean,
  allowStockTuning = true,
  disabled?: readonly string[],
  allowStockWeb = false,
): AIPatch {
  return selectionPatch(
    tools,
    (item) => resolveAIToolCategory(item) === category,
    nextEnabled,
    allowStockTuning,
    disabled,
    allowStockWeb,
  )
}

export function buildAllowWriteTogglePatch(
  tools: readonly AIToolItem[],
  nextAllowWrite: boolean,
  disabled: readonly string[] = [],
  _allowStockWeb = false,
): AIPatch {
  if (tools.length === 0) return { allow_write: nextAllowWrite }
  // The general write switch preserves explicit exclusions on stock tuning and stock web tools.
  const off = tools.filter((item) =>
    item.stock_tuning || item.stock_web
      ? disabled.includes(item.name)
      : !item.write && !item.enabled,
  )
  return { allow_write: nextAllowWrite, disabled_tools: off.map((item) => item.name).sort() }
}

export function buildToolPresetPatch(
  tools: readonly AIToolItem[],
  preset: 'all' | 'readonly' | 'none',
  allowStockTuning = true,
  disabled: readonly string[] = [],
  allowStockWeb = false,
): AIPatch {
  const off = tools.filter((item) => {
    if ((item.stock_tuning && !allowStockTuning) || (item.stock_web && !allowStockWeb)) {
      return disabled.includes(item.name)
    }
    return (
      preset === 'none' ||
      (preset === 'readonly' && (item.stock_tuning || (item.stock_web && item.write)) && disabled.includes(item.name))
    )
  })
  return { allow_write: preset === 'all', disabled_tools: off.map((item) => item.name).sort() }
}

function shellDoubleQuote(value: string): string {
  return value.replace(/([\\"$`])/g, '\\$1')
}

function buildGenericMCPJSON(endpointURL: string, token: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        zteplus: {
          type: 'http',
          url: endpointURL,
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
      },
    },
    null,
    2,
  )
}

function buildClaudeCodeCmd(endpointURL: string, token: string): string {
  return `claude mcp add --transport http zteplus ${endpointURL} --header "Authorization: Bearer ${shellDoubleQuote(token)}"`
}

function buildCodexTOML(endpointURL: string, token: string): string {
  return [
    '[mcp_servers.zteplus]',
    `url = ${JSON.stringify(endpointURL)}`,
    '',
    '[mcp_servers.zteplus.http_headers]',
    `Authorization = ${JSON.stringify(`Bearer ${token}`)}`,
  ].join('\n')
}

function buildCodexCLICmd(endpointURL: string, token: string): string {
  return [
    `export ZTEPLUS_AI_TOKEN="${shellDoubleQuote(token)}"`,
    `codex mcp add zteplus --url ${endpointURL} --bearer-token-env-var ZTEPLUS_AI_TOKEN`,
  ].join('\n')
}

function buildAntigravityJSON(endpointURL: string, token: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        zteplus: {
          serverUrl: endpointURL,
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
      },
    },
    null,
    2,
  )
}

function buildStdioJSON(endpointURL: string, token: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        zteplus: {
          command: 'zteplus-tool',
          args: ['mcp', '--url', endpointURL],
          env: {
            ZTEPLUS_AI_TOKEN: token,
          },
        },
      },
    },
    null,
    2,
  )
}

function buildCLIQuickCommands(endpointURL: string, token: string): string {
  return [
    `zteplus-tool ctl login --url ${endpointURL} --token "${shellDoubleQuote(token)}"`,
    'zteplus-tool ctl status',
    'zteplus-tool ctl doctor',
  ].join('\n')
}

export function buildAIClientGuide(
  tab: AIClientTab,
  opts: {
    origin?: string
    endpointPath?: string
    token?: string
    maskedToken?: string
    revealed?: boolean
    configured?: boolean
  },
): AIClientGuide {
  const endpointURL = buildEndpointURL(opts.origin, opts.endpointPath)
  const rawToken = (opts.token || '').trim()
  const hasRealToken = !!opts.configured && rawToken.length > 0
  const copyToken = hasRealToken ? rawToken : AI_TOKEN_PLACEHOLDER
  const previewToken = hasRealToken
    ? opts.revealed
      ? rawToken
      : maskAIToken(rawToken, opts.maskedToken)
    : AI_TOKEN_PLACEHOLDER

  switch (tab) {
    case 'generic':
      return {
        id: 'generic',
        label: '通用 mcp.json',
        hint: '适用于 Cursor、Claude Code（.mcp.json）、VS Code 等支持局域网 AI 接口 (MCP) 的标准客户端。',
        blocks: [
          {
            id: 'generic-json',
            label: 'mcp.json',
            preview: buildGenericMCPJSON(endpointURL, previewToken),
            copyText: buildGenericMCPJSON(endpointURL, copyToken),
          },
        ],
      }
    case 'claude':
      return {
        id: 'claude',
        label: 'Claude Code',
        hint: '在终端执行以下命令，即可将路由器注册为 Claude Code 的远程 HTTP MCP 工具。',
        blocks: [
          {
            id: 'claude-cli',
            label: '终端一键添加',
            preview: buildClaudeCodeCmd(endpointURL, previewToken),
            copyText: buildClaudeCodeCmd(endpointURL, copyToken),
          },
        ],
      }
    case 'codex':
      return {
        id: 'codex',
        label: 'Codex',
        hint: '直接写入 ~/.codex/config.toml 立即生效，或使用下方环境变量 + CLI 命令添加。',
        blocks: [
          {
            id: 'codex-toml',
            label: '~/.codex/config.toml',
            preview: buildCodexTOML(endpointURL, previewToken),
            copyText: buildCodexTOML(endpointURL, copyToken),
          },
          {
            id: 'codex-cli',
            label: 'CLI + 环境变量',
            preview: buildCodexCLICmd(endpointURL, previewToken),
            copyText: buildCodexCLICmd(endpointURL, copyToken),
          },
        ],
      }
    case 'antigravity':
      return {
        id: 'antigravity',
        label: 'Antigravity',
        hint: '写入 ~/.gemini/config/mcp_config.json（兼容各版本 Antigravity 与 Windsurf；新版亦接受 url 字段）。',
        blocks: [
          {
            id: 'antigravity-json',
            label: '~/.gemini/config/mcp_config.json',
            preview: buildAntigravityJSON(endpointURL, previewToken),
            copyText: buildAntigravityJSON(endpointURL, copyToken),
          },
        ],
      }
    case 'cli':
      return {
        id: 'cli',
        label: 'CLI / Stdio',
        hint: '适用于仅支持 Stdio 的 MCP 客户端，或在终端通过 zteplus-tool ctl 直接排查路由器。',
        blocks: [
          {
            id: 'stdio-json',
            label: 'Stdio MCP 配置（zteplus-tool mcp）',
            preview: buildStdioJSON(endpointURL, previewToken),
            copyText: buildStdioJSON(endpointURL, copyToken),
          },
          {
            id: 'ctl-commands',
            label: 'ZTEPlus 工具箱 CLI 快速诊断命令',
            preview: buildCLIQuickCommands(endpointURL, previewToken),
            copyText: buildCLIQuickCommands(endpointURL, copyToken),
          },
        ],
      }
  }
}

function SnippetCopyButton({ value, ariaLabel }: { value: string; ariaLabel: string }) {
  const { notify } = useConsole()
  const [done, setDone] = useState(false)
  const timer = useRef<number>(0)
  const isTemplate = value.includes(AI_TOKEN_PLACEHOLDER)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  async function onCopy() {
    try {
      await copyText(value)
    } catch {
      return
    }
    setDone(true)
    if (isTemplate) {
      notify('已复制模板（尚未生成 AI 令牌，请先启用并复制真实令牌替换）', 'warn')
    } else {
      notify(t.copied)
    }
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setDone(false), 1600)
  }

  return (
    <Button
      kind="ghost"
      class={`ai-copy-action ${done ? (isTemplate ? 'amber' : 'green') : ''}`}
      icon={done ? <Check /> : <Copy />}
      aria-label={ariaLabel}
      onClick={() => void onCopy()}
    >
      {done ? (isTemplate ? '已复制模板' : t.copied) : t.aiCopyAction}
    </Button>
  )
}

function AISkillActions({ stockTuningSupported = true }: { stockTuningSupported?: boolean }) {
  const { notify } = useConsole()
  const [copying, setCopying] = useState(false)
  const [copied, setCopied] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [err, setErr] = useState<string>()
  const timer = useRef<number>(0)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  async function fetchSkillText(download: boolean): Promise<string> {
    const res = await fetch(download ? '/api/v1/ai/skill?download=1' : '/api/v1/ai/skill', {
      credentials: 'same-origin',
    })
    if (!res.ok) throw new Error(`读取 SKILL.md 失败（HTTP ${res.status}）`)
    return res.text()
  }

  async function onCopy() {
    setCopying(true)
    setErr(undefined)
    try {
      const text = await fetchSkillText(false)
      try {
        await copyText(text)
      } catch {
        throw new Error('浏览器未允许写入剪贴板，请改用「下载 SKILL.md」')
      }
      setCopied(true)
      notify(t.copied)
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(false), 1600)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setCopying(false)
    }
  }

  async function onDownload() {
    setDownloading(true)
    setErr(undefined)
    try {
      const text = await fetchSkillText(true)
      const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = 'SKILL.md'
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      notify('已下载 SKILL.md')
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div class="inset stack tight ai-skill-box">
      <div class="row wrap between ai-skill-head">
        <div class="stack tight ai-skill-copy">
          <b>配套 AI 运维技能（SKILL.md）</b>
          <small class="muted">
            {stockTuningSupported
              ? '导入支持 Skills 的 AI 助手或技能管理器后，AI 会更懂中兴路由器的硬件红线、排障流程与安全调优规则；不装也可直接通过 MCP 读取内置的 '
              : '导入支持 Skills 的 AI 助手或技能管理器后，AI 会更懂当前路由器的硬件红线、排障流程与安全规则；不装也可直接通过 MCP 读取内置的 '}
            <code>zteplus://guide</code>。
          </small>
        </div>
        <div class="row wrap ai-skill-btns">
          <Button
            kind="ghost"
            class="inline-btn"
            icon={<Download />}
            busy={downloading}
            disabled={copying || downloading}
            onClick={() => void onDownload()}
          >
            下载 SKILL.md
          </Button>
          <Button
            kind="ghost"
            class={`inline-btn ${copied ? 'green' : ''}`}
            icon={copied ? <Check /> : <Copy />}
            busy={copying}
            disabled={copying || downloading}
            onClick={() => void onCopy()}
          >
            {copied ? t.copied : '一键复制'}
          </Button>
        </div>
      </div>
      {err && <small class="red">{err}</small>}
    </div>
  )
}

export function AICard() {
  const { notify, reload: reloadConsole, setStockPending } = useConsole() as ReturnType<typeof useConsole> & {
    setStockPending?: (pending?: { remaining: number; count: number }) => void
  }
  const [hasStockPending, setHasStockPending] = useState(false)
  const remote = useRemote<AIStatus>('/ai', resolveAIPollMs(hasStockPending))
  const sysInfo = useRemote<{ features?: { stock_tuning?: boolean } }>('/system/info')
  const action = useAction()
  const [latest, setLatest] = useState<AIStatus>()
  const [busyOp, setBusyOp] = useState('')
  const [revealed, setRevealed] = useState(false)
  const [clientTab, setClientTab] = useState<AIClientTab>('generic')
  const [pendingConfirm, setPendingConfirm] = useState<
    'rotate' | 'revoke' | 'enable_stock_tuning' | 'rollback_all' | 'verify_stock_web' | 'clear_stock_web'
  >()
  const [stockWebPassword, setStockWebPassword] = useState('')
  const [stockWebErr, setStockWebErr] = useState<string>()
  const [stockWebVerifyEnable, setStockWebVerifyEnable] = useState(true)
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({})
  const [stockWarnings, setStockWarnings] = useState<string[]>([])
  const [liveRemaining, setLiveRemaining] = useState(0)

  useEffect(() => {
    setLatest(undefined)
  }, [remote.data])

  useEffect(() => {
    if (pendingConfirm !== 'verify_stock_web') {
      setStockWebPassword('')
      setStockWebErr(undefined)
    }
  }, [pendingConfirm])

  const data = latest ?? remote.data
  useEffect(() => {
    if (data && !data.allow_write && pendingConfirm === 'enable_stock_tuning') {
      setPendingConfirm(undefined)
    }
  }, [data?.allow_write, pendingConfirm])
  const stockStatus = data?.stock_tuning
  const stockPending = stockStatus?.pending ?? null
  const stockTuningSupported = sysInfo.data?.features?.stock_tuning !== false
  const allowStockTuning = stockTuningSupported && !!data?.allow_stock_tuning
  const stockWebStatus = data?.stock_web
  const stockWebSupported = stockWebStatus ? stockWebStatus.supported : stockTuningSupported
  const allowStockWeb = stockWebSupported && !!data?.allow_stock_web && !!stockWebStatus?.credential_saved
  const pendingActive = !!stockPending
  const pendingTxId = resolveStockPendingTxId(stockPending)
  const pendingStage = (stockPending?.stage || '').trim()
  const pendingServerSec = stockPending ? Math.max(0, Math.ceil(stockPending.remaining_seconds)) : 0
  const pendingCount = (stockPending as (StockTuningPendingTx & { count?: number }) | null)?.count ?? 1

  // Dynamically speed up useRemote polling to 2s while a stock-tuning auto-rollback transaction is live.
  useEffect(() => {
    setHasStockPending(pendingActive)
  }, [pendingActive])

  // Sync local 1-second countdown whenever a fresh server sample arrives.
  useEffect(() => {
    if (!pendingActive) {
      setLiveRemaining(0)
      return
    }
    setLiveRemaining(pendingServerSec)
    if (pendingStage === 'waiting_ready') return
    const timer = window.setInterval(() => {
      setLiveRemaining((prev) => (prev > 0 ? prev - 1 : 0))
    }, 1000)
    return () => window.clearInterval(timer)
  }, [pendingActive, pendingTxId, pendingStage, pendingServerSec])

  // Publish live pending status to the global console banner without clearing it on tab switch.
  useEffect(() => {
    if (!data) return
    setStockPending?.(pendingActive ? { remaining: liveRemaining, count: pendingCount } : undefined)
  }, [data, pendingActive, liveRemaining, pendingCount, setStockPending])

  const busy = action.busy
  const pendingControls = resolveStockPendingControls(stockPending, busy)
  const badge = resolveAIStatusBadge(data)
  const stockBadge = resolveStockTuningBadge(data)
  const stockWebBadge = resolveStockWebBadge(data)
  const origin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : DEFAULT_AI_ORIGIN
  const endpointURL = buildEndpointURL(origin, data?.endpoint_path)
  const readTools = data?.read_tools ?? DEFAULT_AI_READ_TOOLS
  const writeTools = data?.write_tools ?? DEFAULT_AI_WRITE_TOOLS
  const stockTools = data?.stock_tools ?? DEFAULT_AI_STOCK_TOOLS
  const toolCount = data?.tool_count ?? readTools + writeTools
  const tools = data?.tools ?? []
  const toolGroups = groupAITools(tools, allowStockTuning, stockTuningSupported, allowStockWeb, stockWebSupported)
  const visibleToolCount = toolGroups.reduce((sum, group) => sum + group.totalCount, 0) || toolCount
  const unlockableToolCount = resolveUnlockableToolCount(data)
  const enabledReadTools = data?.enabled_read_tools ?? readTools
  const enabledWriteTools =
    data?.enabled_write_tools ?? (data?.allow_write ? (allowStockTuning ? writeTools : Math.max(0, writeTools - stockTools)) : 0)
  const enabledToolCount = data?.enabled_tool_count ?? enabledReadTools + enabledWriteTools
  const recentCalls = data?.recent_calls ?? []
  const hasRealToken = !!data?.configured && !!(data.token || '').trim()
  const allGroupsExpanded = toolGroups.length > 0 && toolGroups.every((g) => !!expandedGroups[g.id])

  const guide = buildAIClientGuide(clientTab, {
    origin,
    endpointPath: data?.endpoint_path,
    token: data?.token,
    maskedToken: data?.masked_token,
    revealed,
    configured: data?.configured,
  })

  function runOp(op: string, task: () => Promise<AIStatus>, message: string, onDone?: () => void) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        const next = await task()
        setLatest(next)
        onDone?.()
        void remote.reload()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  function toggleEnabled(nextEnabled: boolean) {
    setPendingConfirm(undefined)
    runOp(
      'enabled',
      () => api<AIStatus>('/ai', 'PATCH', { enabled: nextEnabled } satisfies AIPatch),
      nextEnabled ? t.aiEnabledToast : t.aiDisabledToast,
    )
  }

  function toggleAllowWrite(nextAllowWrite: boolean) {
    const patch = buildAllowWriteTogglePatch(tools, nextAllowWrite, data?.disabled_tools, allowStockWeb)
    runOp(
      'allow_write',
      () => api<AIStatus>('/ai', 'PATCH', patch),
      nextAllowWrite ? t.aiWriteOnToast : t.aiWriteOffToast,
    )
  }

  function toggleSingleTool(tool: AIToolItem, nextEnabled: boolean) {
    const patch = buildToolTogglePatch(tools, tool.name, nextEnabled, allowStockTuning, data?.disabled_tools, allowStockWeb)
    runOp(
      `tool:${tool.name}`,
      () => api<AIStatus>('/ai', 'PATCH', patch),
      `${nextEnabled ? '已开启' : '已关闭'}「${tool.label}」`,
    )
  }

  function toggleCategory(category: AIToolCategory, label: string, nextEnabled: boolean, hasLocked = false) {
    const patch = buildCategoryTogglePatch(
      tools,
      category,
      nextEnabled,
      allowStockTuning,
      data?.disabled_tools,
      allowStockWeb,
    )
    runOp(
      `cat:${category}`,
      () => api<AIStatus>('/ai', 'PATCH', patch),
      `${nextEnabled ? '已开启' : '已关闭'}「${label}」${hasLocked ? '可用工具' : '全部工具'}`,
    )
  }

  function togglePluginMCP(plugin: NonNullable<AIStatus['plugin_tools']>[number], nextEnabled: boolean) {
    setBusyOp(`plugin_mcp:${plugin.id}`)
    void action.run(async () => {
      try {
        await api('/rpkg/' + encodeURIComponent(plugin.id) + '/config', 'PUT', { mcp_enabled: nextEnabled })
        await remote.reload()
        notify(`${nextEnabled ? '已授权' : '已关闭'}「${plugin.name || plugin.id}」只读 MCP`)
      } finally {
        setBusyOp('')
      }
    })
  }

  function toggleStockTuning(nextEnabled: boolean) {
    runOp(
      'stock_tuning',
      () => api<AIStatus>('/ai', 'PATCH', { allow_stock_tuning: nextEnabled } satisfies AIPatch),
      nextEnabled ? '已开启「允许 AI 调整路由器原厂设置」' : '已关闭「允许 AI 调整路由器原厂设置」',
      () => setPendingConfirm(undefined),
    )
  }

  function handleStockTuningToggle(e: JSX.TargetedEvent<HTMLInputElement, Event>) {
    const intent = resolveStockTuningToggleIntent(allowStockTuning, e.currentTarget.checked)
    if (intent === 'confirm_enable') {
      // Keep the switch visually OFF until the user explicitly confirms the disclaimer.
      e.currentTarget.checked = false
      setPendingConfirm('enable_stock_tuning')
      return
    }
    if (intent === 'disable_now') {
      setPendingConfirm(undefined)
      toggleStockTuning(false)
    }
  }

  function handleStockWebToggle(e: JSX.TargetedEvent<HTMLInputElement, Event>) {
    const next = e.currentTarget.checked
    if (next && !allowStockWeb) {
      if (stockWebStatus?.credential_saved) {
        setBusyOp('stock_web_verify')
        setStockWebErr(undefined)
        void action.run(async () => {
          try {
            const updated = await api<AIStatus>('/ai/stock-web/verify', 'POST', { use_saved: true, enable: true })
            setLatest(updated)
            setPendingConfirm(undefined)
            void remote.reload()
          } catch (err) {
            setStockWebPassword('')
            setStockWebErr(err instanceof Error ? err.message : String(err))
            setStockWebVerifyEnable(true)
            setPendingConfirm('verify_stock_web')
            throw err
          } finally {
            setBusyOp('')
          }
        }, '原厂密码验证通过，已开启原厂网页接口')
        return
      }
      e.currentTarget.checked = false
      setStockWebPassword('')
      setStockWebErr(undefined)
      setStockWebVerifyEnable(true)
      setPendingConfirm('verify_stock_web')
      return
    }
    if (!next && allowStockWeb) {
      setPendingConfirm(undefined)
      runOp(
        'stock_web_off',
        () => api<AIStatus>('/ai', 'PATCH', { allow_stock_web: false } satisfies AIPatch),
        '已关闭「允许 AI 调用原厂网页接口（:80）」',
      )
    }
  }

  function submitStockWebVerify(enable = true) {
    setStockWebVerifyEnable(enable)
    const password = stockWebPassword
    if (!password.trim()) {
      setStockWebErr('请输入路由器原厂后台密码')
      return
    }
    const req = buildStockWebVerifyRequest(password, enable, allowStockWeb)
    setBusyOp(req.op)
    setStockWebErr(undefined)
    void action.run(async () => {
      try {
        const next = await api<AIStatus>(req.path, req.method, req.body)
        setLatest(next)
        setStockWebPassword('')
        setStockWebErr(undefined)
        setPendingConfirm(undefined)
        void remote.reload()
      } catch (err) {
        setStockWebPassword('')
        setStockWebErr(err instanceof Error ? err.message : String(err))
        throw err
      } finally {
        setBusyOp('')
      }
    }, req.toast)
  }

  function confirmClearStockWebCred() {
    runOp(
      'stock_web_clear',
      () => api<AIStatus>('/ai/stock-web/credential', 'DELETE'),
      '已清除原厂后台密码并关闭原厂网页接口',
      () => {
        setStockWebPassword('')
        setPendingConfirm(undefined)
      },
    )
  }

  function runStockAction(op: string, path: string, body: unknown, fallbackMsg: string) {
    setBusyOp(op)
    setStockWarnings([])
    void action.run(async () => {
      try {
        const res = await api<StockTuningActionResult>(path, 'POST', body)
        setPendingConfirm(undefined)
        setLatest(undefined)
        const warnings = (res?.warnings ?? []).map((w) => w.trim()).filter(Boolean)
        setStockWarnings(warnings)
        await remote.reload()
        notify(formatStockActionToast(res, fallbackMsg))
        void reloadConsole()
      } finally {
        setBusyOp('')
      }
    })
  }

  function runStockTxAction(actionKind: 'confirm' | 'cancel', fallbackMsg: string) {
    const op = actionKind === 'confirm' ? 'stock_confirm' : 'stock_cancel'
    setBusyOp(op)
    setStockWarnings([])
    void action.run(async () => {
      try {
        const res = await submitStockTuningAction(actionKind, stockPending, (path, method, body) =>
          api<StockTuningActionResult>(path, method, body),
        )
        setPendingConfirm(undefined)
        setLatest(undefined)
        const warnings = (res?.warnings ?? []).map((w) => w.trim()).filter(Boolean)
        setStockWarnings(warnings)
        await remote.reload()
        notify(formatStockActionToast(res, fallbackMsg))
        void reloadConsole()
      } finally {
        setBusyOp('')
      }
    })
  }

  function applyPreset(preset: 'all' | 'readonly' | 'none') {
    const patch = buildToolPresetPatch(tools, preset, allowStockTuning, data?.disabled_tools, allowStockWeb)
    const msg =
      preset === 'all'
        ? '已开放可用的内置工具'
        : preset === 'readonly'
          ? '已切换为仅诊断只读工具'
          : '已关闭全部内置工具'
    runOp(`preset:${preset}`, () => api<AIStatus>('/ai', 'PATCH', patch), msg)
  }

  function toggleGroupExpanded(id: AIToolCategory) {
    setExpandedGroups((prev) => ({ ...prev, [id]: !prev[id] }))
  }

  function toggleAllGroupsExpanded() {
    if (allGroupsExpanded) {
      setExpandedGroups({})
      return
    }
    const next: Record<string, boolean> = {}
    for (const group of toolGroups) next[group.id] = true
    setExpandedGroups(next)
  }

  function confirmRotate() {
    runOp(
      'rotate',
      () => api<AIStatus>('/ai/token', 'POST'),
      t.aiRotateDone,
      () => setPendingConfirm(undefined),
    )
  }

  function confirmRevoke() {
    runOp(
      'revoke',
      () => api<AIStatus>('/ai/token', 'DELETE'),
      t.aiRevokeDone,
      () => {
        setPendingConfirm(undefined)
        setRevealed(false)
      },
    )
  }

  return (
    <Card
      class="span ai-card"
      title={
        <>
          <Bot class="violet" />
          局域网 AI 接口 (MCP)
        </>
      }
      side={
        <div class="ai-card-side">
          <Badge tone={badge.tone}>{badge.label}</Badge>
          {data && (
            <Toggle
              label=""
              aria-label={t.aiEnableToggle}
              checked={data.enabled}
              disabled={busy}
              onChange={(e) => toggleEnabled(e.currentTarget.checked)}
            />
          )}
        </div>
      }
    >
      <small class="muted">
        在局域网内通过局域网 AI 接口 (MCP) 或 ZTEPlus 工具箱接入 AI 助手，支持实时排查网络、查看域名过滤与调整设置。默认只读（仅开放{' '}
        {data?.tools ? data.tools.filter((tool) => !tool.write && !tool.stock_web).length : DEFAULT_AI_STD_READ_TOOLS}{' '}
        项只读诊断工具，配置修改默认关闭），仅限局域网访问并受访问令牌保护。
      </small>

      <Failure error={remote.error} retry={remote.reload} />
      {!data && !remote.error && <Loader />}

      {data && (
        <>
          {!data.enabled && (
            <div class={`hint row wrap between ${data.configured ? 'amber' : ''}`} role="status">
              <small class="shrink">
                {data.configured
                  ? 'AI / MCP 接入已暂停，当前客户端请求将返回 403；原有令牌与工具勾选已保留，点击右侧按钮可直接恢复。'
                  : '首次启用时生成 MCP Bearer 令牌。路由器原厂后台密码单独隔离保存在本机，关闭 AI / MCP 后如需移除请单独清除。'}
              </small>
              <Button
                kind="primary"
                busy={busyOp === 'enabled'}
                disabled={busy}
                onClick={() => toggleEnabled(true)}
              >
                立即启用 AI / MCP
              </Button>
            </div>
          )}

          <div class="stack tight inset ai-creds">
            <div class="ai-cred-row">
              <span class="ai-cred-label">MCP 地址</span>
              <div class="ai-cred-value">
                <code class="ai-mono-val selectable">{endpointURL}</code>
                <CopyButton value={endpointURL} label="复制 MCP 地址" />
              </div>
            </div>

            {data.configured && (
              <div class="ai-cred-row ai-token-row">
                <span class="ai-cred-label">访问令牌</span>
                <div class="ai-token-main">
                  <code class="ai-mono-val selectable" title={revealed ? undefined : '点击右侧眼睛图标显示完整令牌'}>
                    {revealed ? data.token || AI_TOKEN_PLACEHOLDER : maskAIToken(data.token, data.masked_token)}
                  </code>
                  <div class="ai-token-actions">
                    <Button
                      kind="ghost"
                      class="square ai-icon-btn"
                      aria-label={revealed ? '隐藏令牌' : '显示令牌'}
                      title={revealed ? '隐藏令牌' : '显示令牌'}
                      icon={revealed ? <EyeOff /> : <Eye />}
                      onClick={() => setRevealed((v) => !v)}
                    />
                    <CopyButton value={data.token} label="复制访问令牌" />
                    <Button
                      kind="ghost"
                      class="inline-btn ai-text-btn"
                      icon={<RefreshCw />}
                      busy={busyOp === 'rotate'}
                      disabled={busy}
                      onClick={() => setPendingConfirm(pendingConfirm === 'rotate' ? undefined : 'rotate')}
                    >
                      重置令牌
                    </Button>
                    <Button
                      kind="ghost"
                      class="inline-btn red ai-text-btn"
                      icon={<Trash2 />}
                      busy={busyOp === 'revoke'}
                      disabled={busy}
                      onClick={() => setPendingConfirm(pendingConfirm === 'revoke' ? undefined : 'revoke')}
                    >
                      撤销
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {(pendingConfirm === 'rotate' || pendingConfirm === 'revoke') && (
              <div class={`ai-confirm ${pendingConfirm === 'revoke' ? 'danger' : ''}`} role="alert">
                <div class="ai-confirm-copy">
                  <AlertTriangle />
                  <small>
                    {pendingConfirm === 'rotate'
                      ? '确认重置令牌？旧令牌将立即失效，所有已接入的 AI 客户端需更新为新令牌。'
                      : '确认撤销令牌？将清除当前令牌并立即关闭 AI / MCP 接入，已配置的客户端将无法连接。'}
                  </small>
                </div>
                <div class="actions">
                  <Button disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                    {t.cancel}
                  </Button>
                  {pendingConfirm === 'rotate' ? (
                    <Button kind="primary" busy={busyOp === 'rotate'} disabled={busy} onClick={confirmRotate}>
                      确认重置
                    </Button>
                  ) : (
                    <Button kind="danger" busy={busyOp === 'revoke'} disabled={busy} onClick={confirmRevoke}>
                      确认撤销
                    </Button>
                  )}
                </div>
              </div>
            )}
          </div>

          {stockPending && (
            <div class="ai-confirm ai-stock-pending" role="alert">
              <div class="ai-confirm-copy">
                <AlertTriangle />
                <div class="stack tight">
                  <b>
                    {pendingControls.isWaitingReady
                      ? 'AI 修改了原厂设置 · 正在等待 Wi-Fi 恢复'
                      : `AI 修改了原厂设置 · ${liveRemaining} 秒内未确认将自动恢复`}
                  </b>
                  <small>
                    {stockPending.summary}
                    {pendingControls.isWaitingReady
                      ? '（Wi-Fi 重新启动期间暂不可点击「确认保留」，待恢复就绪后再开始倒计时；随时可点击「立即撤销」）'
                      : '（请确认上网和 Wi-Fi 正常后点击「确认保留」，超时未操作会自动恢复原样）'}
                  </small>
                </div>
              </div>
              <div class="actions">
                <Button
                  kind="danger"
                  busy={busyOp === 'stock_cancel'}
                  disabled={!pendingControls.canCancel}
                  onClick={() => runStockTxAction('cancel', '已立即撤销这次原厂设置改动')}
                >
                  立即撤销
                </Button>
                <Button
                  kind="primary"
                  busy={busyOp === 'stock_confirm'}
                  disabled={!pendingControls.canConfirm}
                  title={pendingControls.isWaitingReady ? '等待无线恢复就绪后才可确认保留' : undefined}
                  onClick={() => runStockTxAction('confirm', '已保留这次原厂设置改动')}
                >
                  确认保留
                </Button>
              </div>
            </div>
          )}

          <div class="stack tight inset ai-perms">
            <div class="row wrap between ai-perms-head">
              <div class="row wrap ai-perms-title">
                <b>内置工具权限</b>
                <Badge tone={enabledToolCount === 0 ? 'amber' : enabledWriteTools > 0 ? 'green' : 'blue'}>
                  内置 {enabledToolCount} / {toolCount}
                </Badge>
              </div>
              <div class="row wrap ai-perms-presets">
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || (enabledWriteTools === 0 && enabledReadTools === readTools)}
                  onClick={() => applyPreset('readonly')}
                >
                  仅只读诊断
                </Button>
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || enabledToolCount >= unlockableToolCount}
                  onClick={() => applyPreset('all')}
                >
                  开放内置工具
                </Button>
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || enabledToolCount === 0}
                  onClick={() => applyPreset('none')}
                >
                  关闭内置工具
                </Button>
                {toolGroups.length > 0 && (
                  <Button
                    kind="ghost"
                    class="ai-preset-btn ai-expand-all"
                    onClick={toggleAllGroupsExpanded}
                  >
                    {allGroupsExpanded ? '收起全部' : `展开逐项 (${visibleToolCount})`}
                  </Button>
                )}
              </div>
            </div>

            <div class="row wrap between">
              <small class="muted">只排查问题时，选择「仅只读诊断」。根据 AI 的建议，你可以自行到原厂页面调整。</small>
              <a class="btn" href={`http://${location.hostname}/`} target="_blank" rel="noopener noreferrer">
                {t.openNative}
              </a>
            </div>

            <div class="ai-write-master">
              <Toggle
                label={t.aiAllowWrite}
                checked={enabledWriteTools > 0}
                disabled={busy}
                onChange={(e) => toggleAllowWrite(e.currentTarget.checked)}
              />
              <small class="muted">
                展开分组可逐项授权。关闭的工具对 AI 不可见，也无法调用。
              </small>
            </div>

            {stockTuningSupported && (
              <div class="ai-stock-inline">
                <div class="ai-stock-inline-head">
                  <span class="ai-stock-inline-label">
                    <span>允许 AI 调整路由器原厂设置</span>
                    <Badge tone={stockBadge.tone}>{stockBadge.label}</Badge>
                  </span>
                  <Toggle
                    label=""
                    aria-label="允许 AI 调整路由器原厂设置"
                    checked={allowStockTuning}
                    disabled={busy || (!allowStockTuning && !data.allow_write)}
                    onChange={handleStockTuningToggle}
                  />
                </div>
                <small class="muted">
                  {allowStockTuning
                    ? '可随时关闭；高风险修改会自动开启 60 秒回滚保护。'
                    : !data.allow_write
                      ? '请先开启上方的「允许 AI 修改配置」'
                      : '默认关闭；开启后 AI 可调整 Wi-Fi 信道、静态 IP、端口转发与网络参数，高风险修改自带 60 秒回滚保护。'}
                </small>

                {pendingConfirm === 'enable_stock_tuning' && !allowStockTuning && data.allow_write && (
                  <div class="ai-confirm ai-stock-disclaimer" role="alert">
                    <div class="ai-confirm-copy">
                      <AlertTriangle />
                      <small>
                        开启后，AI 可调整 Wi-Fi 信道、静态 IP、端口转发与网络参数（绝不修改密码和 Wi-Fi 名称）。高风险修改会自动开启 60 秒回滚保护，超时未确认将自动还原。
                      </small>
                    </div>
                    <div class="actions">
                      <Button kind="ghost" disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                        {t.cancel}
                      </Button>
                      <Button
                        kind="primary"
                        busy={busyOp === 'stock_tuning'}
                        disabled={busy}
                        onClick={() => toggleStockTuning(true)}
                      >
                        确认开启
                      </Button>
                    </div>
                  </div>
                )}

                {stockStatus && stockStatus.baseline_count > 0 && (
                  <div class="ai-stock-actions">
                    <Button
                      kind="ghost"
                      class="inline-btn red"
                      disabled={busy}
                      onClick={() => setPendingConfirm(pendingConfirm === 'rollback_all' ? undefined : 'rollback_all')}
                    >
                      一键恢复全部原厂调优
                    </Button>
                  </div>
                )}

                {pendingConfirm === 'rollback_all' && (
                  <div class="ai-confirm danger" role="alert">
                    <div class="ai-confirm-copy">
                      <AlertTriangle />
                      <small>
                        确认撤销 AI 做过的全部原厂设置修改，恢复为修改前的原样？涉及 Wi-Fi 时无线会短暂重连数秒。
                      </small>
                    </div>
                    <div class="actions">
                      <Button kind="ghost" disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                        {t.cancel}
                      </Button>
                      <Button
                        kind="danger"
                        busy={busyOp === 'stock_rollback_all'}
                        disabled={busy}
                        onClick={() =>
                          runStockAction(
                            'stock_rollback_all',
                            '/ai/stock-tuning/rollback-all',
                            {},
                            '已恢复全部原厂调优',
                          )
                        }
                      >
                        确认恢复
                      </Button>
                    </div>
                  </div>
                )}

                {stockWarnings.length > 0 && (
                  <div class="hint amber" role="status">
                    操作已完成，但有提醒：{stockWarnings.join('；')}
                  </div>
                )}
              </div>
            )}

            {stockWebSupported && (
              <div class="ai-stock-inline">
                <div class="ai-stock-inline-head">
                  <span class="ai-stock-inline-label">
                    <span>允许 AI 调用原厂网页接口（:80）</span>
                    <Badge tone={stockWebBadge.tone}>{stockWebBadge.label}</Badge>
                  </span>
                  <Toggle
                    label=""
                    aria-label="允许 AI 调用原厂网页接口"
                    checked={allowStockWeb}
                    disabled={busy}
                    onChange={handleStockWebToggle}
                  />
                </div>
                <small class="muted">
                  {allowStockWeb
                    ? '开启后长期有效；AI 可按需登录本机原厂后台查询/调整 NAT 类型、防火墙、定时重启、Mesh 漫游、DMZ、按 MAC 限速与 Samba 开关，用完即退（写操作需同时开启「允许 AI 修改配置」）。'
                    : '默认关闭。工具箱记住的原厂密码仅存在你的电脑或手机上，路由器本机不持有；验证保存后可用于同步设备备注回原厂，或在开启上方开关后供 AI 按需调用 :80 接口（隔离保存在本机，不进备份/快照，也不暴露给 AI）。'}
                </small>
                {stockWebStatus?.credential_saved && (stockWebStatus.model || stockWebStatus.verified_at) && (
                  <small class="muted">
                    {[stockWebStatus.model, stockWebStatus.firmware, stockWebStatus.verified_at ? `已验证 ${time(stockWebStatus.verified_at)}` : '']
                      .filter(Boolean)
                      .join(' · ')}
                  </small>
                )}
                {stockWebStatus?.last_error && (
                  <div class="hint amber" role="status">
                    {stockWebStatus.last_error}
                  </div>
                )}

                {pendingConfirm === 'verify_stock_web' && (
                  <div class="ai-confirm" role="region" aria-label="验证原厂后台密码">
                    <div class="stack tight" style={{ flex: '1 1 240px' }}>
                      <small class="muted">
                        {typeof window !== 'undefined' && window.location.protocol !== 'https:'
                          ? '当前为局域网 HTTP 访问，原厂密码将以明文提交至本机路由器，建议仅在可信局域网或加密隧道下操作。系统将现场登录本机 :80 验证有效并立即登出后再保存：'
                          : '请输入原厂后台密码，系统将现场登录本机 :80 验证有效并立即登出后再保存：'}
                      </small>
                      <input
                        type="password"
                        value={stockWebPassword}
                        placeholder="路由器原厂后台密码（不是 ZTEPlus 面板密码）"
                        autoComplete="off"
                        disabled={busy}
                        onInput={(e) => setStockWebPassword(e.currentTarget.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault()
                            submitStockWebVerify(allowStockWeb ? true : stockWebVerifyEnable)
                          }
                        }}
                      />
                      {stockWebErr && <small class="red" role="alert">{stockWebErr}</small>}
                    </div>
                    <div class="actions">
                      <Button
                        kind="ghost"
                        disabled={busy}
                        onClick={() => {
                          setStockWebPassword('')
                          setPendingConfirm(undefined)
                        }}
                      >
                        {t.cancel}
                      </Button>
                      {!allowStockWeb && (
                        <Button
                          busy={busyOp === 'stock_web_save_only'}
                          disabled={busy || !stockWebPassword.trim()}
                          onClick={() => submitStockWebVerify(false)}
                        >
                          仅保存密码（不开 AI 接口）
                        </Button>
                      )}
                      <Button
                        kind="primary"
                        busy={busyOp === 'stock_web_verify'}
                        disabled={busy || !stockWebPassword.trim()}
                        onClick={() => submitStockWebVerify(true)}
                      >
                        {allowStockWeb ? '验证并更新' : '验证并开启'}
                      </Button>
                    </div>
                  </div>
                )}

                {!stockWebStatus?.credential_saved && pendingConfirm !== 'verify_stock_web' && (
                  <div class="row wrap ai-stock-actions">
                    <Button
                      kind="ghost"
                      class="inline-btn"
                      disabled={busy}
                      onClick={() => {
                        setStockWebPassword('')
                        setStockWebErr(undefined)
                        setStockWebVerifyEnable(false)
                        setPendingConfirm('verify_stock_web')
                      }}
                    >
                      仅验证保存原厂密码（供设备备注同步）
                    </Button>
                  </div>
                )}

                {stockWebStatus?.credential_saved && pendingConfirm !== 'verify_stock_web' && (
                  <div class="row wrap ai-stock-actions">
                    <Button
                      kind="ghost"
                      class="inline-btn"
                      disabled={busy}
                      onClick={() => {
                        setStockWebPassword('')
                        setStockWebErr(undefined)
                        setStockWebVerifyEnable(allowStockWeb)
                        setPendingConfirm('verify_stock_web')
                      }}
                    >
                      更新原厂密码
                    </Button>
                    <Button
                      kind="ghost"
                      class="inline-btn red"
                      disabled={busy}
                      onClick={() => setPendingConfirm(pendingConfirm === 'clear_stock_web' ? undefined : 'clear_stock_web')}
                    >
                      清除原厂后台密码
                    </Button>
                  </div>
                )}

                {pendingConfirm === 'clear_stock_web' && (
                  <div class="ai-confirm danger" role="alert">
                    <div class="ai-confirm-copy">
                      <AlertTriangle />
                      <small>确认删除本机保存的原厂后台密码并立即关闭原厂网页接口？</small>
                    </div>
                    <div class="actions">
                      <Button kind="ghost" disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                        {t.cancel}
                      </Button>
                      <Button
                        kind="danger"
                        busy={busyOp === 'stock_web_clear'}
                        disabled={busy}
                        onClick={confirmClearStockWebCred}
                      >
                        确认清除
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {toolGroups.length > 0 && (
              <div class="ai-tool-groups">
                {toolGroups.map((group) => {
                  const open = !!expandedGroups[group.id]
                  return (
                    <div class={`ai-tool-group ${open ? 'open' : ''}`} key={group.id}>
                      <div class="ai-tool-group-head">
                        <button
                          type="button"
                          class="ai-tool-group-trigger"
                          aria-expanded={open}
                          onClick={() => toggleGroupExpanded(group.id)}
                        >
                          <span class="ai-tool-chevron">{open ? <ChevronDown /> : <ChevronRight />}</span>
                          <span class="ai-tool-group-copy">
                            <span class="ai-tool-group-title-row">
                              <b>{group.label}</b>
                              <span class={`ai-tool-count ${group.partial ? 'partial' : group.allEnabled ? 'on' : ''}`}>
                                {group.enabledCount}/{group.totalCount}
                              </span>
                            </span>
                            <small class="muted">{group.hint}</small>
                          </span>
                        </button>
                        <div class="ai-tool-group-switch">
                          <Toggle
                            label=""
                            aria-label={`开关分组 ${group.label}`}
                            checked={group.allEnabled}
                            disabled={busy || group.unlockableCount === 0}
                            onChange={(e) =>
                              toggleCategory(
                                group.id,
                                group.label,
                                e.currentTarget.checked,
                                group.unlockableCount < group.totalCount,
                              )
                            }
                          />
                        </div>
                      </div>

                      {open && (
                        <div class="ai-tool-list">
                          {group.items.map((tool) => (
                            <div class={`ai-tool-item ${tool.enabled ? '' : 'off'}`} key={tool.name}>
                              <div class="ai-tool-item-copy">
                                <div class="row wrap ai-tool-item-top">
                                  <span class="ai-tool-label">{tool.label}</span>
                                  <code class="ai-tool-id">{tool.name}</code>
                                  <Badge
                                    tone={
                                      tool.stock_tuning
                                        ? allowStockTuning
                                          ? 'amber'
                                          : 'muted'
                                        : tool.stock_web
                                          ? allowStockWeb
                                            ? tool.write
                                              ? 'amber'
                                              : 'blue'
                                            : 'muted'
                                          : tool.write
                                            ? 'amber'
                                            : 'blue'
                                    }
                                  >
                                    {tool.stock_tuning
                                      ? allowStockTuning
                                        ? '原厂设置'
                                        : '未开启'
                                      : tool.stock_web
                                        ? allowStockWeb
                                          ? tool.write
                                            ? '原厂网页写'
                                            : '原厂网页读'
                                          : '未验证'
                                        : tool.write
                                          ? '配置修改'
                                          : '只读诊断'}
                                  </Badge>
                                </div>
                                <small class="muted">{tool.description}</small>
                              </div>
                              <div class="ai-tool-item-switch">
                                <Toggle
                                  label=""
                                  aria-label={`启用工具 ${tool.label}`}
                                  checked={tool.enabled}
                                  disabled={
                                    busy ||
                                    (!!tool.stock_tuning && !allowStockTuning) ||
                                    (!!tool.stock_web && !allowStockWeb)
                                  }
                                  onChange={(e) => toggleSingleTool(tool, e.currentTarget.checked)}
                                />
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          {!!data.plugin_tools?.length && <div class="stack tight inset ai-perms">
            <div class="row wrap between">
              <b>插件 MCP · 只读</b>
              <a class="btn" href="/plugins">管理插件</a>
            </div>
            <small class="muted">声明支持 MCP 的插件首次安装默认开启，AI 仅可只读查看运行状态与脱敏日志；需先开启上方 AI 接口总开关。</small>
            {data.plugin_tools.map((p) => {
              const pluginBadge = resolvePluginMCPBadge(p, data.enabled)
              const displayName = p.name || p.id
              return (
                <div class="row wrap between" style={{ gap: '8px 12px', alignItems: 'center' }} key={p.publisher + ':' + p.id}>
                  <div class="stack tight" style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
                    <b>{displayName}</b>
                    {p.publisher && <small class="muted">已验证</small>}
                  </div>
                  <div class="row wrap" style={{ gap: '8px', alignItems: 'center', flexShrink: 0 }}>
                    <Badge tone={pluginBadge.tone}>{pluginBadge.label}</Badge>
                    <Toggle
                      label=""
                      aria-label={`授权插件 ${displayName} 只读 MCP`}
                      checked={p.enabled}
                      disabled={busy}
                      onChange={(e) => togglePluginMCP(p, e.currentTarget.checked)}
                    />
                  </div>
                </div>
              )
            })}
          </div>}
          <Failure error={action.error} />

          <div class="stack tight ai-panel">
            <div class="row wrap between ai-panel-head">
              <b>一键接入配置</b>
              <small class="muted">
                {!hasRealToken
                  ? `未配置令牌，示例使用占位符 ${AI_TOKEN_PLACEHOLDER}`
                  : revealed
                    ? '当前预览含完整令牌，截图前请先隐藏'
                    : '预览已脱敏；点击「一键复制」将复制含完整令牌的可运行配置'}
              </small>
            </div>

            <div class="ai-tabs-scroll">
              <div class="tabs ai-tabs">
                <Selection value={clientTab} />
                {AI_CLIENT_TABS.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={clientTab === item.id}
                    onClick={() => setClientTab(item.id)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <small class="muted">{guide.hint}</small>

            <div class="stack tight ai-snippets">
              {guide.blocks.map((block) => (
                <div class="ai-snippet" key={block.id}>
                  <div class="ai-snippet-head">
                    <span class="ai-snippet-label">{block.label}</span>
                    <SnippetCopyButton value={block.copyText} ariaLabel={`复制 ${block.label}`} />
                  </div>
                  <pre class="ai-code selectable">
                    <code>{block.preview}</code>
                  </pre>
                </div>
              ))}
            </div>

            <div class="inset stack tight">
              <b>常用诊断指令与问法</b>
              <small class="muted">
                连接后可直接问：「帮我查一下 example.com 为什么打不开」「按游戏低延迟目标体检当前 DNS 和设备策略」「检查一下我的插件最近为什么重启」
              </small>
            </div>

            <AISkillActions stockTuningSupported={stockTuningSupported} />
          </div>

          <div class="ai-stats">
            <div class="inset ai-stat">
              <small class="muted">工具能力</small>
              <b>{`${enabledReadTools} 诊断 / ${enabledWriteTools} 调优`}</b>
              <small class="muted">
                {!data.enabled
                  ? `已勾选 ${enabledToolCount} / ${toolCount}（接入未启用）`
                  : `共 ${toolCount} 项，当前已开放 ${enabledToolCount} 项`}
              </small>
            </div>
            <div class="inset ai-stat">
              <small class="muted">累计调用</small>
              <b>{count(data.total_calls)}</b>
              <small class="muted">
                {data.write_calls > 0 ? `其中 ${count(data.write_calls)} 次配置修改` : '内存计数，重启归零'}
              </small>
            </div>
            <div class="inset ai-stat">
              <small class="muted">最近调用</small>
              <b>{time(data.last_used_at)}</b>
              <small class="muted">{data.last_client_ip ? `来源 ${data.last_client_ip}` : '尚无客户端调用'}</small>
            </div>
          </div>

          <details class="disclosure ai-audit">
            <summary>
              最近调用记录 <span class="muted">（{recentCalls.length}）</span>
            </summary>
            {recentCalls.length === 0 ? (
              <small class="muted">
                暂无 AI 调用记录。客户端连接并调用诊断或调优工具后，最近 20 条记录将在此展示（仅存于内存，不写闪存）。
              </small>
            ) : (
              <div class="ai-audit-list">
                {recentCalls.map((ev, idx) => (
                  <div class="ai-audit-row" key={`${ev.time}-${ev.tool}-${idx}`}>
                    <div class="ai-audit-top">
                      <div class="row wrap ai-audit-tags">
                        <code class="ai-audit-tool">{ev.tool}</code>
                        <Badge tone={ev.write ? 'amber' : 'blue'}>{ev.write ? '调优' : '诊断'}</Badge>
                        <Badge tone={ev.ok ? 'green' : 'red'}>{ev.ok ? '成功' : '失败'}</Badge>
                      </div>
                      <div class="ai-audit-meta">
                        {ev.duration_ms != null && <small class="muted">{ev.duration_ms} ms</small>}
                        {ev.client_ip && <small class="muted">{ev.client_ip}</small>}
                        <small class="muted" title={time(ev.time)}>
                          {time(ev.time, false)}
                        </small>
                      </div>
                    </div>
                    {ev.summary && <small class="muted ai-audit-summary">{ev.summary}</small>}
                    {ev.error && <small class="red ai-audit-summary">{ev.error}</small>}
                  </div>
                ))}
              </div>
            )}
          </details>
        </>
      )}
    </Card>
  )
}

export function AIPage() {
  return (
    <div class="columns">
      <AICard />
    </div>
  )
}

export default AICard
