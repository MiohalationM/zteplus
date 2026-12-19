import type { JSX } from 'preact'
import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Bot, Check, ChevronDown, ChevronRight, Copy, Eye, EyeOff, RefreshCw, Trash2 } from 'lucide-preact'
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

export type AIToolCategory = 'system' | 'network' | 'dns_adblock' | 'proxy' | 'devices_config' | 'stock_tuning'

export type AIToolItem = {
  name: string
  category: AIToolCategory
  label: string
  description: string
  write: boolean
  stock_tuning?: boolean
  enabled: boolean
}

export type StockTuningAttestation = {
  present: boolean
  valid: boolean
  reason?: string
  attested_by?: string
  attested_at?: string
  profile_id?: string
  attested_firmware?: string
  current_firmware?: string
  firmware_match: boolean
  backup_sha256_short?: string
  clean_stock: boolean
  backup_clean_stock?: boolean
  external_exported: boolean
  ssh_verified: boolean
}

export type StockTuningPendingTx = {
  transaction_id: string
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

export type StockTuningJournalEntry = {
  time: string
  tx_id: string
  tool: string
  domain: string
  summary: string
  status: string
}

export type StockTuningStatus = {
  attestation: StockTuningAttestation
  pending?: StockTuningPendingTx | null
  baseline_count: number
  recent_entries?: StockTuningJournalEntry[] | null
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
  configured: boolean
  token?: string
  masked_token?: string
  endpoint_path: string
  tool_count: number
  read_tools: number
  write_tools: number
  stock_tools?: number
  enabled_tool_count?: number
  enabled_read_tools?: number
  enabled_write_tools?: number
  disabled_tools?: string[]
  tools?: AIToolItem[]
  stock_tuning?: StockTuningStatus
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
export const DEFAULT_AI_READ_TOOLS = 21
export const DEFAULT_AI_WRITE_TOOLS = 17
export const DEFAULT_AI_STOCK_TOOLS = 6
export const DEFAULT_AI_TOOL_COUNT = DEFAULT_AI_READ_TOOLS + DEFAULT_AI_WRITE_TOOLS
export const AI_IDLE_POLL_MS = 15000
export const AI_PENDING_POLL_MS = 2000

export function resolveAIPollMs(hasPending: boolean): number {
  return hasPending ? AI_PENDING_POLL_MS : AI_IDLE_POLL_MS
}

export function resolveUnlockableToolCount(
  status?: Pick<AIStatus, 'allow_stock_tuning' | 'tool_count' | 'read_tools' | 'write_tools' | 'stock_tools' | 'tools'>,
): number {
  const allowStock = !!status?.allow_stock_tuning
  if (status?.tools && status.tools.length > 0) {
    return status.tools.filter((item) => !item.stock_tuning || allowStock).length
  }
  const readTools = status?.read_tools ?? DEFAULT_AI_READ_TOOLS
  const writeTools = status?.write_tools ?? DEFAULT_AI_WRITE_TOOLS
  const total = status?.tool_count ?? readTools + writeTools
  if (allowStock) return total
  const stockTools = status?.stock_tools ?? (status?.tool_count == null ? DEFAULT_AI_STOCK_TOOLS : 0)
  return Math.max(0, total - stockTools)
}

export function selectRecentStockEntries(
  entries?: readonly StockTuningJournalEntry[] | null,
  limit = 5,
): StockTuningJournalEntry[] {
  if (!entries || entries.length === 0 || limit <= 0) return []
  const list = entries.slice()
  if (list.length > 1) {
    const first = Date.parse(list[0].time)
    const last = Date.parse(list[list.length - 1].time)
    if (Number.isFinite(first) && Number.isFinite(last) && first < last) {
      list.reverse()
    }
  }
  return list.slice(0, limit)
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

export function formatStockBackupSummary(
  att?: Pick<
    StockTuningAttestation,
    'valid' | 'attested_firmware' | 'backup_sha256_short' | 'clean_stock' | 'backup_clean_stock'
  >,
): string {
  if (!att?.valid) return ''
  const isCleanStock = (att.backup_clean_stock ?? att.clean_stock) !== false
  const parts = [
    isCleanStock ? '已通过 ZTEPlus 工具箱核验原厂备份' : '已通过 ZTEPlus 工具箱核验当前态配置备份',
  ]
  if (att.attested_firmware) parts.push(`固件 ${att.attested_firmware}`)
  if (att.backup_sha256_short) parts.push(`摘要 ${att.backup_sha256_short}`)
  return parts.join(' · ')
}

export function formatStockAttestationReason(
  att?: Pick<
    StockTuningAttestation,
    'present' | 'valid' | 'reason' | 'firmware_match' | 'attested_firmware' | 'current_firmware'
  >,
): string {
  if (att?.valid) return ''
  if (!att?.present) {
    return '开启前需要先通过 ZTEPlus 工具箱确认原厂配置备份，并核验紧急恢复通道。'
  }
  if (!att.firmware_match && att.attested_firmware) {
    const cur = att.current_firmware ? `，当前 ${att.current_firmware}` : ''
    return `检测到路由器固件已更新（已核验版本 ${att.attested_firmware}${cur}），已自动暂停授权，请打开 ZTEPlus 工具箱重新核验新版本备份。`
  }
  const raw = att.reason || ''
  if (raw.includes('Android') || raw.includes('外部存储')) {
    return '手机端需要先将原厂配置备份导出到手机文件保存，再重新点击「检查原厂备份并授权」。'
  }
  if (raw.includes('SSH')) {
    return '未检测到可用的紧急恢复通道，请先在 ZTEPlus 工具箱连接路由器后再重新核验。'
  }
  if (raw.includes('无法读取当前') || raw.includes('版本号')) {
    return '暂未读取到当前固件版本，请刷新页面或通过 ZTEPlus 工具箱重新核验。'
  }
  return '原厂备份核验已失效，请打开 ZTEPlus 工具箱重新点击「检查原厂备份并授权」。'
}

export const AI_TOOL_CATEGORIES: readonly {
  id: AIToolCategory
  label: string
  hint: string
}[] = [
  { id: 'system', label: '系统状态与日志', hint: '运行概览、健康体检、脱敏日志与防火墙计数' },
  { id: 'network', label: '抓包与主动探测', hint: '局域网轻量抓包与 DNS / 直连 / 代理对比探测' },
  { id: 'dns_adblock', label: 'DNS 与去广告', hint: '解析日志、测速、上游优选、内网 Hosts 与去广告规则' },
  { id: 'proxy', label: '代理分流与订阅', hint: '活动连接、规则命中、出口节点、规则集与订阅源' },
  { id: 'devices_config', label: '设备、快照与批量配置', hint: '单设备分流策略、实用工具、配置快照备份与 dry_run 批量下发' },
  {
    id: 'stock_tuning',
    label: '原厂状态查看与设置调整',
    hint: '3 项只读状态查看（零风险）+ 6 项原厂设置调整（开启进阶开关后可用，异常自动恢复）',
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

function resolveAIToolCategory(item: Pick<AIToolItem, 'name' | 'category'>): AIToolCategory {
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
    | 'tool_count'
    | 'read_tools'
    | 'stock_tools'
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
  if (typeof status.enabled_tool_count === 'number') {
    const enabledTotal = status.enabled_tool_count
    const enabledRead = status.enabled_read_tools ?? 0
    const enabledWrite = status.enabled_write_tools ?? 0
    if (enabledTotal === 0) return { tone: 'amber', label: t.aiStatusEmpty }
    if (enabledWrite === 0) {
      return {
        tone: 'blue',
        label: enabledRead === readTotal ? t.aiStatusReadOnly : `已启用 · 只读 (${enabledRead}/${readTotal})`,
      }
    }
    if (status.allow_stock_tuning && enabledTotal === total) {
      return { tone: 'amber', label: '已启用 · 含原厂设置' }
    }
    if (enabledTotal === total || (!status.allow_stock_tuning && stockTotal > 0 && enabledTotal === total - stockTotal)) {
      return { tone: 'green', label: t.aiStatusFull }
    }
    return { tone: 'green', label: `已启用 · 自定义 (${enabledTotal}/${total})` }
  }
  if (status.allow_stock_tuning) return { tone: 'amber', label: '已启用 · 含原厂设置' }
  if (status.allow_write) return { tone: 'green', label: t.aiStatusFull }
  return { tone: 'blue', label: t.aiStatusReadOnly }
}

export function resolveStockTuningBadge(status?: Pick<AIStatus, 'allow_stock_tuning' | 'stock_tuning'>): {
  tone: 'muted' | 'blue' | 'green' | 'amber' | 'red'
  label: string
} {
  const att = status?.stock_tuning?.attestation
  if (status?.allow_stock_tuning && att?.valid) {
    return { tone: 'green', label: '已开启' }
  }
  if (!att?.present) {
    return { tone: 'muted', label: '需工具箱核验' }
  }
  if (!att.firmware_match && att.attested_firmware) {
    return { tone: 'red', label: '固件变更 · 需重验' }
  }
  if (!att.valid) {
    return { tone: 'amber', label: '需重新核验' }
  }
  return { tone: 'blue', label: '已核验 · 未开启' }
}

export function groupAITools(tools: readonly AIToolItem[], allowStockTuning = true) {
  const normalized = tools.map(resolveAIToolItem)
  return AI_TOOL_CATEGORIES.map((cat) => {
    const items = normalized.filter((item) => item.category === cat.id)
    const unlockableItems = items.filter((item) => !item.stock_tuning || allowStockTuning)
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
  }).filter((group) => group.totalCount > 0)
}

function buildPatchFromDesiredMap(
  tools: readonly AIToolItem[],
  desired: Map<string, boolean>,
  allowStockTuning = true,
): AIPatch {
  let anyWriteEnabled = false
  const disabled: string[] = []
  for (const item of tools) {
    if (item.stock_tuning && !allowStockTuning) {
      // Do not pollute disabled_tools with locked Level-3 tools when Level-3 is disabled.
      continue
    }
    const on = desired.get(item.name) ?? item.enabled
    if (on) {
      if (item.write) anyWriteEnabled = true
    } else {
      disabled.push(item.name)
    }
  }
  disabled.sort()
  return {
    allow_write: anyWriteEnabled,
    disabled_tools: disabled,
  }
}

export function buildToolTogglePatch(
  tools: readonly AIToolItem[],
  targetName: string,
  nextEnabled: boolean,
  allowStockTuning = true,
): AIPatch {
  const desired = new Map<string, boolean>()
  for (const item of tools) {
    desired.set(item.name, item.name === targetName ? nextEnabled : item.enabled)
  }
  return buildPatchFromDesiredMap(tools, desired, allowStockTuning)
}

export function buildCategoryTogglePatch(
  tools: readonly AIToolItem[],
  category: AIToolCategory,
  nextEnabled: boolean,
  allowStockTuning = true,
): AIPatch {
  const desired = new Map<string, boolean>()
  for (const item of tools) {
    desired.set(item.name, resolveAIToolCategory(item) === category ? nextEnabled : item.enabled)
  }
  return buildPatchFromDesiredMap(tools, desired, allowStockTuning)
}

export function buildAllowWriteTogglePatch(tools: readonly AIToolItem[], nextAllowWrite: boolean): AIPatch {
  if (tools.length === 0) {
    return { allow_write: nextAllowWrite }
  }
  const desired = new Map<string, boolean>()
  for (const item of tools) {
    desired.set(item.name, item.write ? nextAllowWrite : item.enabled)
  }
  const disabled: string[] = []
  for (const item of tools) {
    if (!desired.get(item.name)) {
      // Keep disabled read tools persisted; when disabling all writes, keep disabled_tools minimal so allow_write handles writes cleanly.
      if (!item.write) disabled.push(item.name)
    }
  }
  disabled.sort()
  return {
    allow_write: nextAllowWrite,
    disabled_tools: disabled,
  }
}

export function buildToolPresetPatch(
  tools: readonly AIToolItem[],
  preset: 'all' | 'readonly' | 'none',
  allowStockTuning = true,
): AIPatch {
  if (preset === 'all') {
    return { allow_write: true, disabled_tools: [] }
  }
  if (preset === 'readonly') {
    return { allow_write: false, disabled_tools: [] }
  }
  return {
    allow_write: false,
    disabled_tools: tools
      .filter((item) => !item.stock_tuning || allowStockTuning)
      .map((item) => item.name)
      .sort(),
  }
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
        hint: '适用于 Cursor、Claude Code（.mcp.json）、VS Code 等支持 Streamable HTTP 的标准 MCP 客户端。',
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

async function writeClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      /* HTTP LAN origins may disallow navigator.clipboard; fall back below */
    }
  }
  if (typeof document === 'undefined') return false
  try {
    const area = document.createElement('textarea')
    area.value = text
    area.setAttribute('readonly', 'true')
    area.style.position = 'fixed'
    area.style.opacity = '0'
    area.style.pointerEvents = 'none'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    area.remove()
    return ok
  } catch {
    return false
  }
}

function SnippetCopyButton({ value, ariaLabel }: { value: string; ariaLabel: string }) {
  const { notify } = useConsole()
  const [done, setDone] = useState(false)
  const timer = useRef<number>(0)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  async function onCopy() {
    const ok = await writeClipboard(value)
    if (!ok) return
    setDone(true)
    notify(t.copied)
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setDone(false), 1600)
  }

  return (
    <Button
      data-allow-during-update="true"
      kind="ghost"
      class={`ai-copy-action ${done ? 'green' : ''}`}
      icon={done ? <Check /> : <Copy />}
      aria-label={ariaLabel}
      onClick={() => void onCopy()}
    >
      {done ? t.copied : t.aiCopyAction}
    </Button>
  )
}

export function AICard({ updatePending }: { updatePending?: boolean }) {
  const { status, notify, reload: reloadConsole } = useConsole()
  const readonly = updatePending ?? !!status.update_pending
  const [hasStockPending, setHasStockPending] = useState(false)
  const remote = useRemote<AIStatus>('/ai', resolveAIPollMs(hasStockPending))
  const action = useAction()
  const [latest, setLatest] = useState<AIStatus>()
  const [busyOp, setBusyOp] = useState('')
  const [revealed, setRevealed] = useState(false)
  const [clientTab, setClientTab] = useState<AIClientTab>('generic')
  const [pendingConfirm, setPendingConfirm] = useState<'rotate' | 'revoke' | 'enable_stock_tuning' | 'rollback_all'>()
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({})
  const [stockWarnings, setStockWarnings] = useState<string[]>([])

  useEffect(() => {
    setLatest(undefined)
  }, [remote.data])

  useEffect(() => {
    if (readonly && pendingConfirm) setPendingConfirm(undefined)
  }, [readonly, pendingConfirm])

  const data = latest ?? remote.data
  const stockStatus = data?.stock_tuning
  const stockPending = stockStatus?.pending ?? null
  const stockAtt = stockStatus?.attestation
  const allowStockTuning = !!data?.allow_stock_tuning
  const pendingActive = !!stockPending

  // Dynamically speed up useRemote polling to 2s while a Level-3 auto-rollback transaction is live.
  useEffect(() => {
    setHasStockPending(pendingActive)
  }, [pendingActive])

  const busy = action.busy
  const badge = resolveAIStatusBadge(data)
  const stockBadge = resolveStockTuningBadge(data)
  const origin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : DEFAULT_AI_ORIGIN
  const endpointURL = buildEndpointURL(origin, data?.endpoint_path)
  const readTools = data?.read_tools ?? DEFAULT_AI_READ_TOOLS
  const writeTools = data?.write_tools ?? DEFAULT_AI_WRITE_TOOLS
  const stockTools = data?.stock_tools ?? DEFAULT_AI_STOCK_TOOLS
  const toolCount = data?.tool_count ?? readTools + writeTools
  const tools = data?.tools ?? []
  const toolGroups = groupAITools(tools, allowStockTuning)
  const unlockableToolCount = resolveUnlockableToolCount(data)
  const enabledReadTools = data?.enabled_read_tools ?? readTools
  const enabledWriteTools =
    data?.enabled_write_tools ?? (data?.allow_write ? (allowStockTuning ? writeTools : Math.max(0, writeTools - stockTools)) : 0)
  const enabledToolCount = data?.enabled_tool_count ?? enabledReadTools + enabledWriteTools
  const recentCalls = data?.recent_calls ?? []
  const hasRealToken = !!data?.configured && !!(data.token || '').trim()
  const allGroupsExpanded = toolGroups.length > 0 && toolGroups.every((g) => !!expandedGroups[g.id])
  const unlockCmd = 'zteplus-tool --cli unlock-stock-tuning'
  const stockBackupSummary = formatStockBackupSummary(stockAtt)

  const guide = buildAIClientGuide(clientTab, {
    origin,
    endpointPath: data?.endpoint_path,
    token: data?.token,
    maskedToken: data?.masked_token,
    revealed,
    configured: data?.configured,
  })

  function runOp(op: string, task: () => Promise<AIStatus>, message: string, onDone?: () => void) {
    if (readonly) return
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
    const patch = buildAllowWriteTogglePatch(tools, nextAllowWrite)
    runOp(
      'allow_write',
      () => api<AIStatus>('/ai', 'PATCH', patch),
      nextAllowWrite ? t.aiWriteOnToast : t.aiWriteOffToast,
    )
  }

  function toggleSingleTool(tool: AIToolItem, nextEnabled: boolean) {
    const patch = buildToolTogglePatch(tools, tool.name, nextEnabled, allowStockTuning)
    runOp(
      `tool:${tool.name}`,
      () => api<AIStatus>('/ai', 'PATCH', patch),
      `${nextEnabled ? '已开启' : '已关闭'}「${tool.label}」`,
    )
  }

  function toggleCategory(category: AIToolCategory, label: string, nextEnabled: boolean, hasLocked = false) {
    const patch = buildCategoryTogglePatch(tools, category, nextEnabled, allowStockTuning)
    runOp(
      `cat:${category}`,
      () => api<AIStatus>('/ai', 'PATCH', patch),
      `${nextEnabled ? '已开启' : '已关闭'}「${label}」${hasLocked ? '可用工具' : '全部工具'}`,
    )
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

  function runStockAction(op: string, path: string, body: unknown, fallbackMsg: string) {
    if (readonly) return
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

  function applyPreset(preset: 'all' | 'readonly' | 'none') {
    const patch = buildToolPresetPatch(tools, preset, allowStockTuning)
    const msg =
      preset === 'all'
        ? '已开放全部 MCP 工具'
        : preset === 'readonly'
          ? '已切换为仅诊断只读工具'
          : '已关闭全部 MCP 工具'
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
          {t.aiTitle}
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
              disabled={busy || readonly}
              onChange={(e) => toggleEnabled(e.currentTarget.checked)}
            />
          )}
        </div>
      }
    >
      <small class="muted">
        局域网内通过 Streamable HTTP MCP 协议或 ZTEPlus 工具箱 CLI 接入 AI 客户端，支持实时抓包、DNS/代理诊断与安全调优；仅限局域网访问并受 Bearer 令牌保护。
      </small>

      <Failure error={remote.error} retry={remote.reload} />
      {!data && !remote.error && <Loader />}

      {data && (
        <>
          {!data.enabled && (
            <div class={`hint ${data.configured ? 'amber' : ''}`} role="status">
              {data.configured
                ? 'AI / MCP 接入已暂停，当前客户端请求将返回 403；原有令牌与工具勾选已保留，重新开启开关后可直接恢复。'
                : '开启右上角开关后将自动生成 32 字节 Bearer 令牌并启用 /api/v1/mcp 接入点；未启用时零密钥落盘、零后台开销。'}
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
                      data-allow-during-update="true"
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
                      disabled={busy || readonly}
                      onClick={() => setPendingConfirm(pendingConfirm === 'rotate' ? undefined : 'rotate')}
                    >
                      重置令牌
                    </Button>
                    <Button
                      kind="ghost"
                      class="inline-btn red ai-text-btn"
                      icon={<Trash2 />}
                      busy={busyOp === 'revoke'}
                      disabled={busy || readonly}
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
                    <Button kind="primary" busy={busyOp === 'rotate'} disabled={busy || readonly} onClick={confirmRotate}>
                      确认重置
                    </Button>
                  ) : (
                    <Button kind="danger" busy={busyOp === 'revoke'} disabled={busy || readonly} onClick={confirmRevoke}>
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
                    {stockPending.stage === 'waiting_ready'
                      ? 'AI 修改了原厂设置 · 正在等待 Wi-Fi 恢复'
                      : `AI 修改了原厂设置 · ${stockPending.remaining_seconds} 秒内未确认将自动恢复`}
                  </b>
                  <small>
                    {stockPending.summary}
                    {stockPending.stage === 'waiting_ready'
                      ? '（Wi-Fi 重新启动期间不会倒计时，恢复连接后再开始计时；未确认不会永久保存）'
                      : '（请确认上网和 Wi-Fi 正常后点击「保留改动」，超时未操作会自动恢复原样）'}
                  </small>
                </div>
              </div>
              <div class="actions">
                <Button
                  kind="danger"
                  busy={busyOp === 'stock_cancel'}
                  disabled={busy || readonly}
                  onClick={() =>
                    runStockAction(
                      'stock_cancel',
                      '/ai/stock-tuning/cancel',
                      { transaction_id: stockPending.transaction_id },
                      '已立即撤销这次原厂设置改动',
                    )
                  }
                >
                  立即撤销
                </Button>
                <Button
                  kind="primary"
                  busy={busyOp === 'stock_confirm'}
                  disabled={busy || readonly}
                  onClick={() =>
                    runStockAction(
                      'stock_confirm',
                      '/ai/stock-tuning/confirm',
                      { transaction_id: stockPending.transaction_id },
                      '已保留这次原厂设置改动',
                    )
                  }
                >
                  保留改动
                </Button>
              </div>
            </div>
          )}

          <div class="stack tight inset ai-perms">
            <div class="row wrap between ai-perms-head">
              <div class="row wrap ai-perms-title">
                <b>功能权限</b>
                <Badge tone={enabledToolCount === 0 ? 'amber' : enabledWriteTools > 0 ? 'green' : 'blue'}>
                  已开放 {enabledToolCount} / {toolCount}
                </Badge>
              </div>
              <div class="row wrap ai-perms-presets">
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || readonly || enabledToolCount >= unlockableToolCount}
                  onClick={() => applyPreset('all')}
                >
                  全部开放
                </Button>
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || readonly || (enabledWriteTools === 0 && enabledReadTools === readTools)}
                  onClick={() => applyPreset('readonly')}
                >
                  仅只读诊断
                </Button>
                <Button
                  kind="ghost"
                  class="ai-preset-btn"
                  disabled={busy || readonly || enabledToolCount === 0}
                  onClick={() => applyPreset('none')}
                >
                  全部关闭
                </Button>
                {toolGroups.length > 0 && (
                  <Button
                    data-allow-during-update="true"
                    kind="ghost"
                    class="ai-preset-btn ai-expand-all"
                    onClick={toggleAllGroupsExpanded}
                  >
                    {allGroupsExpanded ? '收起全部' : `展开逐项 (${toolCount})`}
                  </Button>
                )}
              </div>
            </div>

            <div class="ai-write-master">
              <Toggle
                label={t.aiAllowWrite}
                checked={enabledWriteTools > 0}
                disabled={busy || readonly}
                onChange={(e) => toggleAllowWrite(e.currentTarget.checked)}
              />
              <small class="muted">
                按分组一键开关，或点击任意分组展开逐项勾选单个 MCP 工具；未勾选的工具不会出现在客户端的 tools/list 中，直接调用也会被拦截。
              </small>
            </div>

            {toolGroups.length > 0 && (
              <div class="ai-tool-groups">
                {toolGroups.map((group) => {
                  const open = !!expandedGroups[group.id]
                  return (
                    <div class={`ai-tool-group ${open ? 'open' : ''}`} key={group.id}>
                      <div class="ai-tool-group-head">
                        <button
                          type="button"
                          data-allow-during-update="true"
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
                            disabled={busy || readonly || group.unlockableCount === 0}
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
                                  <Badge tone={tool.stock_tuning ? (allowStockTuning ? 'amber' : 'muted') : tool.write ? 'amber' : 'blue'}>
                                    {tool.stock_tuning ? (allowStockTuning ? '原厂设置' : '需开启进阶') : tool.write ? '修改' : '只读'}
                                  </Badge>
                                </div>
                                <small class="muted">{tool.description}</small>
                              </div>
                              <div class="ai-tool-item-switch">
                                <Toggle
                                  label=""
                                  aria-label={`启用工具 ${tool.label}`}
                                  checked={tool.enabled}
                                  disabled={busy || readonly || (!!tool.stock_tuning && !allowStockTuning)}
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

          <details class="disclosure ai-stock-advanced">
            <summary>
              <span class="row wrap ai-stock-summary">
                <span>允许 AI 调整路由器原厂设置（进阶）</span>
                <Badge tone={stockBadge.tone}>{stockBadge.label}</Badge>
              </span>
            </summary>
            <div class="stack tight ai-stock-body">
              <div class="stack tight ai-stock-toggle-row">
                <Toggle
                  label="允许 AI 调整路由器原厂设置（6 项进阶工具）"
                  checked={allowStockTuning}
                  disabled={busy || readonly || (!allowStockTuning && (!stockAtt?.valid || !data.allow_write))}
                  onChange={handleStockTuningToggle}
                />
                <small class="muted">
                  {allowStockTuning
                    ? '可随时关闭；路由器升级固件后会自动暂停，重新核验备份后即可继续使用。'
                    : !data.allow_write && !stockAtt?.valid
                      ? '请先在上方开启「允许 AI 修改配置」，并按下方步骤完成原厂备份核验。'
                      : !data.allow_write
                        ? '请先在上方开启「允许 AI 修改配置」。'
                        : !stockAtt?.valid
                          ? '请先按下方步骤在 ZTEPlus 工具箱完成原厂备份核验，再回到本页刷新开启。'
                          : '默认关闭；开启后 AI 可调整 Wi-Fi、端口转发、静态 IP、指示灯等原厂设置，每次修改自带自动恢复保护。'}
                </small>
              </div>

              {pendingConfirm === 'enable_stock_tuning' && !allowStockTuning && stockAtt?.valid && (
                <div class="ai-confirm ai-stock-disclaimer" role="alert">
                  <div class="ai-confirm-copy">
                    <AlertTriangle />
                    <div class="stack tight">
                      <b>开启前风险提示与免责确认</b>
                      <small>
                        开启后，AI 可调整路由器原厂的 Wi-Fi 信道/频宽/功率、端口转发、静态 IP、指示灯和网络性能参数；系统已永久禁止修改 Wi-Fi 密码、宽带拨号账号、管理端口转发和只读系统固件。
                      </small>
                      <small>
                        调整原厂设置期间可能出现短暂断网（未确认会自动恢复）。确认开启即表示你已核实本机存有可用的原厂配置备份，并愿意自行承担调整原厂参数的风险。
                      </small>
                    </div>
                  </div>
                  <div class="actions">
                    <Button disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                      {t.cancel}
                    </Button>
                    <Button
                      kind="primary"
                      busy={busyOp === 'stock_tuning'}
                      disabled={busy || readonly}
                      onClick={() => toggleStockTuning(true)}
                    >
                      我已确认备好备份，了解风险并开启
                    </Button>
                  </div>
                </div>
              )}

              {stockAtt?.valid ? (
                <small class="muted ai-stock-verified-line">原厂备份核验：{stockBackupSummary}</small>
              ) : (
                <div class="inset stack tight ai-stock-att">
                  <div class="row wrap between">
                    <b>原厂备份核验</b>
                    <Badge tone={stockAtt?.present ? 'red' : 'muted'}>
                      {stockAtt?.present ? '需重新核验' : '尚未核验'}
                    </Badge>
                  </div>
                  <small class={stockAtt?.present ? 'amber' : 'muted'}>
                    {formatStockAttestationReason(stockAtt)}
                  </small>
                  <ol class="ai-stock-steps">
                    <li>打开电脑或手机上的 ZTEPlus 工具箱并连接路由器</li>
                    <li>展开「高级工具 → AI 调整原厂设置」</li>
                    <li>点击「检查原厂备份并授权」（工具箱会确认本机存有可用的原厂配置备份，并核验紧急恢复通道），完成后回到本页刷新即可开启。</li>
                  </ol>
                  <details class="ai-stock-cli-fold">
                    <summary>命令行方式</summary>
                    <div class="ai-cred-value ai-stock-cli-cmd">
                      <code class="ai-mono-val selectable">{unlockCmd}</code>
                      <CopyButton value={unlockCmd} label="复制授权命令" />
                    </div>
                  </details>
                </div>
              )}

              <div class="ai-stock-actions">
                <Button
                  kind="ghost"
                  class="inline-btn red"
                  disabled={busy || readonly || !stockStatus || stockStatus.baseline_count === 0}
                  onClick={() => setPendingConfirm(pendingConfirm === 'rollback_all' ? undefined : 'rollback_all')}
                >
                  撤销 AI 做过的原厂修改
                </Button>
              </div>

              {pendingConfirm === 'rollback_all' && (
                <div class="ai-confirm danger" role="alert">
                  <div class="ai-confirm-copy">
                    <AlertTriangle />
                    <small>
                      确认撤销 AI 做过的全部原厂设置修改，恢复为修改前的原样？涉及 Wi-Fi 时无线会短暂重连数秒。
                    </small>
                  </div>
                  <div class="actions">
                    <Button disabled={busy} onClick={() => setPendingConfirm(undefined)}>
                      {t.cancel}
                    </Button>
                    <Button
                      kind="danger"
                      busy={busyOp === 'stock_rollback_all'}
                      disabled={busy || readonly}
                      onClick={() =>
                        runStockAction(
                          'stock_rollback_all',
                          '/ai/stock-tuning/rollback-all',
                          {},
                          '已撤销 AI 做过的全部原厂修改',
                        )
                      }
                    >
                      确认撤销
                    </Button>
                  </div>
                </div>
              )}

              {stockWarnings.length > 0 && (
                <div class="hint amber" role="status">
                  操作已完成，但有提醒：{stockWarnings.join('；')}
                </div>
              )}

              <details class="ai-stock-recovery">
                <summary>遇到异常怎么恢复？</summary>
                <ol class="ai-stock-steps">
                  <li>刚改完断网先等 1～2 分钟自动恢复</li>
                  <li>能打开本页直接点上方「撤销 AI 做过的原厂修改」</li>
                  <li>连本页都打不开时，打开 ZTEPlus 工具箱，首页会自动弹出恢复入口，也可随时彻底还原原厂</li>
                </ol>
              </details>
            </div>
          </details>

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

export default AICard
