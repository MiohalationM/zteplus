import { TransferProgress } from './update-ui'
import { useEffect, useRef, useState } from 'preact/hooks'
import {
  ArrowLeft, ArrowUpRight, FileUp, HardDrive, LoaderCircle, MoreHorizontal, Package, Play, RefreshCw, RotateCcw,
  Settings, Square, Store, Terminal, Trash2, Unplug, Zap,
} from 'lucide-preact'
import { api, useRemote } from './api'
import type { Device, HardwareProfile, USBInfo } from './model'
import { Marketplace, ReleaseModal } from './plugin-market'
import {
  allSchemaFields, canSwitchToLightVariant, describeUploadProgress, formatCpuAffinity, formatDynamicPorts,
  hasNetworkHook, hasPluginUpdate, isSpaceShortageError, mergeReleaseStats, OFFICIAL_RUNTIME_ID, parseRuntimeOutdatedError,
  recommendedStorageTarget, resolveUSBShareInfo, sigLabel,
  type ActionResult, type BackupPluginRecipe, type MarketRelease, type MarketReleaseStat, type NetworkScope,
  type PluginInventory, type PluginItem, type RpkgReport, type RuntimeOutdatedInfo, type StorageTarget,
  type UIField, type USBStorageStatus,
} from './rpkg'
import {
  applyBackupPluginRecipe, bindUSBVolume, checkPluginUpdates, clearBackupPluginRecipes, configurePlugin, deletePluginIcon,
  ejectUSBVolume, fetchPluginConfig, fetchPluginLogs, inspectPackage, installPackage,
  pluginControl, runCustomAction, unbindUSBVolume, uploadPluginIcon, type UploadProgress,
} from './rpkg-api'
import { PluginFrame } from './rpkg-frame'
import { SpaceCleanupPanel } from './space-cleanup'
import { Badge, Button, bytes, Card, Confirm, CopyButton, Failure, Loader, Modal, Password, Select, Selection, Toggle, useAction, useConsole, useModalClose, type Close } from './ui'

function writableUSB(usb?: USBStorageStatus) {
  const active = usb?.active_volume
  return !!(usb?.bound_volume_id && active && !active.read_only && !usb.ejected && active.volume_id === usb.bound_volume_id)
}

const dnsScopeOptions = [
  { value: 'off', label: '关闭' },
  { value: 'lan', label: '全屋局域网（默认，自动跳过豁免设备）' },
  { value: 'devices', label: '仅下方选定设备' },
]
const redirectScopeOptions = [
  { value: 'off', label: '关闭' },
  { value: 'lan', label: '全屋局域网（默认，自动跳过豁免与直连设备）' },
  { value: 'devices', label: '仅下方选定设备' },
]

function BindDismiss({ target, fallback }: { target: { current: () => void }; fallback: () => void }) {
  target.current = useModalClose(fallback)
  return null
}

function PluginAvatar({ iconUrl, isPage }: { iconUrl?: string; isPage?: boolean }) {
  const [broken, setBroken] = useState(false)
  useEffect(() => {
    setBroken(false)
  }, [iconUrl])
  const showImg = !!iconUrl && !broken
  return (
    <span class={`rpkg-icon ${isPage ? 'page' : ''} ${showImg ? 'has-img' : ''}`} aria-hidden="true">
      {showImg ? (
        <img class="rpkg-icon-img" src={iconUrl} alt="" onError={() => setBroken(true)} />
      ) : (
        <Package size={19} />
      )}
    </span>
  )
}

type Dialog =
  | { kind: 'import'; file?: File }
  | { kind: 'config'; item: PluginItem }
  | { kind: 'logs'; item: PluginItem }
  | { kind: 'usb' }
  | { kind: 'market-release'; repo: string; preferredVariant?: 'shared'; forceRefresh?: boolean }

const sameRec = (a: Record<string, unknown>, b: Record<string, unknown>) => {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)])
  for (const k of keys) {
    if ((a[k] ?? '') !== (b[k] ?? '')) return false
  }
  return true
}

const sameStrArr = (a: string[], b: string[]) => {
  if (a.length !== b.length) return false
  const sa = [...a].sort()
  const sb = [...b].sort()
  return sa.every((v, i) => v === sb[i])
}

export function ImportModal({
  close,
  items,
  reload,
  initialFile,
  usbStatus,
  onOpenMarketRepo,
}: Close & {
  items: PluginItem[]
  reload: (installed?: PluginItem) => Promise<void>
  initialFile?: File
  usbStatus?: USBStorageStatus
  onOpenMarketRepo?: (repo: string, preferredVariant?: 'shared') => void
}) {
  const { notify } = useConsole()
  const action = useAction()
  const dismissRef = useRef(close)
  dismissRef.current = close
  const reqIdRef = useRef(0)
  const manualStorageRef = useRef(false)
  const usbActive = writableUSB(usbStatus)
  const [storage, setStorage] = useState<StorageTarget>('internal')
  const effectiveStorage: StorageTarget = usbActive ? storage : 'internal'
  const requestStorage: StorageTarget | undefined = usbActive ? effectiveStorage : undefined
  const [pkgFile, setPkgFile] = useState<File | null>(null)
  const [dragging, setDragging] = useState(false)
  const [report, setReport] = useState<RpkgReport>()
  const [inspecting, setInspecting] = useState(false)
  const [inspectError, setInspectError] = useState('')
  const [runtimeOutdated, setRuntimeOutdated] = useState<RuntimeOutdatedInfo>()
  const [failedOp, setFailedOp] = useState<'' | 'inspect' | 'install_only' | 'install_start'>('')
  const [busyOp, setBusyOp] = useState<'' | 'install' | 'install_start'>('')
  const [transferStage, setTransferStage] = useState<'' | 'inspect' | 'install' | 'start'>('')
  const [uploadState, setUploadState] = useState<UploadProgress>({ loaded: 0, total: 0, speedBps: 0 })
  const [elapsedSec, setElapsedSec] = useState(0)

  const existing = report ? items.find((i) => i.id === report.manifest.id) : undefined
  const isUpgrade = !!existing
  const sameVersion = !!existing && existing.manifest.version === report?.manifest.version
  const wasRunning = !!existing?.running

  useEffect(() => () => {
    reqIdRef.current += 1
  }, [])

  useEffect(() => {
    if (!transferStage) {
      setElapsedSec(0)
      return
    }
    const started = Date.now()
    const timer = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000))
    }, 500)
    return () => clearInterval(timer)
  }, [transferStage])

  useEffect(() => {
    if (!initialFile) return
    setPkgFile(initialFile)
    action.clear()
    void runInspect(initialFile, requestStorage)
  }, [initialFile])

  async function runInspect(file: File | null, target?: StorageTarget) {
    const reqId = ++reqIdRef.current
    setReport(undefined)
    setInspectError('')
    setRuntimeOutdated(undefined)
    setFailedOp('')
    if (!file) {
      setInspecting(false)
      setTransferStage('')
      return
    }
    setInspecting(true)
    setTransferStage('inspect')
    setUploadState({ loaded: 0, total: file.size, speedBps: 0 })
    try {
      const next = await inspectPackage(
        file,
        (p) => {
          if (reqIdRef.current === reqId) setUploadState(p)
        },
        target,
      )
      if (reqIdRef.current === reqId) {
        setReport(next)
        if (!manualStorageRef.current && usbActive && recommendedStorageTarget(next.manifest.requires?.storage, true) === 'usb') {
          setStorage('usb')
        }
      }
    } catch (e) {
      if (reqIdRef.current === reqId) {
        setFailedOp('inspect')
        setInspectError(e instanceof Error ? e.message : String(e))
      }
    } finally {
      if (reqIdRef.current === reqId) {
        setInspecting(false)
        setTransferStage('')
      }
    }
  }

  function selectPkg(file: File | null) {
    setPkgFile(file)
    setFailedOp('')
    action.clear()
    void runInspect(file, requestStorage)
  }

  function handleStorageChange(next: StorageTarget) {
    if (next === effectiveStorage) return
    manualStorageRef.current = true
    setStorage(next)
    setFailedOp('')
    action.clear()
    if (pkgFile) void runInspect(pkgFile, next)
  }

  const isNonRunnable = report?.manifest.kind === 'page' || report?.manifest.kind === 'runtime'
  const usbRequiredBlocked = report?.manifest.requires?.storage === 'usb_required' && effectiveStorage !== 'usb'
  const canInstall = !!pkgFile && !inspecting && !inspectError && !action.busy && !usbRequiredBlocked

  async function doInstall(startNow: boolean) {
    if (!pkgFile || usbRequiredBlocked) return
    setBusyOp(startNow ? 'install_start' : 'install')
    setTransferStage('install')
    setRuntimeOutdated(undefined)
    setFailedOp('')
    setUploadState({ loaded: 0, total: pkgFile.size, speedBps: 0 })
    try {
      const installed = await installPackage(pkgFile, (p) => setUploadState(p), requestStorage)
      const shouldStart = startNow && installed.manifest.kind !== 'page' && installed.manifest.kind !== 'runtime'
      let startErr = ''
      if (shouldStart && !installed.running) {
        setTransferStage('start')
        try {
          await pluginControl(installed.id, 'start')
        } catch (e) {
          startErr = e instanceof Error ? e.message : String(e)
        }
      }
      await reload(installed)
      dismissRef.current()
      const verb = isUpgrade ? '更新' : '安装'
      notify(
        startErr
          ? `插件已${verb}，但启动失败：${startErr}`
          : shouldStart
            ? isUpgrade && wasRunning
              ? '插件已更新并重启'
              : `插件已${verb}并启动`
            : `插件已${verb}`,
        startErr ? 'warn' : 'ok',
      )
    } catch (e) {
      setFailedOp(startNow ? 'install_start' : 'install_only')
      const outdated = parseRuntimeOutdatedError(e)
      if (outdated) setRuntimeOutdated(outdated)
      throw e
    } finally {
      setBusyOp('')
      setTransferStage('')
    }
  }

  const progressView =
    transferStage && pkgFile
      ? describeUploadProgress(
          transferStage,
          pkgFile.name,
          uploadState.loaded,
          uploadState.total || pkgFile.size,
          uploadState.speedBps,
          elapsedSec,
        )
      : undefined

  return (
    <Modal title={isUpgrade ? '更新插件' : '导入插件'} close={close} busy={action.busy} wide>
      <BindDismiss target={dismissRef} fallback={close} />
      <div class="stack">
        {usbActive && usbStatus?.active_volume && (
          <div class="field-group">
            <span class="field-label">安装位置</span>
            <div class="tabs rpkg-tabs" role="group" aria-label="安装位置">
              <Selection value={effectiveStorage} />
              <button
                type="button"
                aria-pressed={effectiveStorage === 'internal'}
                disabled={action.busy}
                onClick={() => handleStorageChange('internal')}
              >
                内置闪存
              </button>
              <button
                type="button"
                aria-pressed={effectiveStorage === 'usb'}
                disabled={action.busy}
                onClick={() => handleStorageChange('usb')}
              >
                USB 扩展存储 · 剩余 {bytes(usbStatus.active_volume.free_bytes)}
              </button>
            </div>
          </div>
        )}

        <div
          class={`drop rpkg-drop ${dragging ? 'over' : ''}`}
          onDragOver={(e) => {
            e.preventDefault()
            if (!action.busy) setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            if (action.busy) return
            const file = e.dataTransfer?.files?.[0] ?? null
            if (file) selectPkg(file)
          }}
        >
          <FileUp />
          {pkgFile ? (
            <>
              <b>{pkgFile.name}</b>
              <small>{bytes(pkgFile.size)} · 点击或拖拽更换</small>
            </>
          ) : (
            <>
              <b>点击或拖拽 .rpkg 插件包到这里</b>
              <small>{effectiveStorage === 'usb' ? '单个插件包不超过 128 MB（USB）' : '单个插件包不超过 32 MB'}</small>
            </>
          )}
          <input
            type="file"
            aria-label="选择插件包"
            disabled={action.busy}
            onChange={(e) => {
              selectPkg(e.currentTarget.files?.[0] ?? null)
              e.currentTarget.value = ''
            }}
          />
        </div>

        {progressView && transferStage === 'inspect' && (
          <TransferProgress view={progressView} />
        )}

        {report && !inspecting && (
          <div class="inset stack tight rpkg-preview">
            <div class="row wrap between rpkg-gap-sm">
              <div class="row wrap rpkg-gap-xs">
                <b>{report.manifest.name}</b>
                <span class="rpkg-ver">v{report.manifest.version}</span>
              </div>
              <div class="row wrap rpkg-gap-xs">
                {existing && (
                  <Badge tone="blue">
                    {sameVersion
                      ? `覆盖 v${existing.manifest.version}`
                      : `更新 v${existing.manifest.version} → v${report.manifest.version}`}
                  </Badge>
                )}
                <Badge tone={report.signature_status === 'verified' ? 'green' : 'muted'}>
                  {sigLabel(report.signature_status)}
                </Badge>
              </div>
            </div>
            {existing && (
              <div class="rpkg-upgrade-note">
                <small>检测到已安装同名插件，将保留现有配置与网络接入设置。</small>
              </div>
            )}
            {report.manifest.description && <small class="muted">{report.manifest.description}</small>}
            <small class="muted">
              体积 {bytes(report.package_bytes)}
              {report.signature_status !== 'verified' && ' · 未通过签名校验，仍允许安装，请确认来源可信'}
            </small>
            {usbRequiredBlocked && (
              <div class="hint amber">
                <small>
                  {usbActive
                    ? '该插件要求安装到 USB 扩展存储，请切换目标位置为 USB'
                    : '该插件需要绑定 USB 扩展存储后安装'}
                </small>
              </div>
            )}
            {!!report.warnings?.length && (
              <div class="hint amber stack tight">
                {report.warnings.map((w) => <small key={w}>{w}</small>)}
              </div>
            )}
          </div>
        )}

        {progressView && transferStage !== 'inspect' && (
          <TransferProgress view={progressView} />
        )}

        <Failure error={inspectError || action.error}>
          {runtimeOutdated?.canAutoChainOfficial && runtimeOutdated.requiredRepo && onOpenMarketRepo && !action.busy && (
            <div class="market-err-actions">
              <button
                type="button"
                class="market-err-action"
                onClick={() => onOpenMarketRepo(runtimeOutdated.requiredRepo!)}
              >
                安装或升级官方公共组件
              </button>
            </div>
          )}
          {runtimeOutdated && !runtimeOutdated.canAutoChainOfficial && runtimeOutdated.kind === 'unavailable' && (
            <small class="amber">
              {runtimeOutdated.reason === 'usb_detached'
                ? '请先插回绑定了该公共组件的 U 盘后再重试。'
                : `依赖组件 ${runtimeOutdated.requiredId || ''} 当前不可用，请检查其状态。`}
            </small>
          )}
        </Failure>
        {(isSpaceShortageError(inspectError || action.error) || !!report?.warnings?.some(isSpaceShortageError)) && !action.busy && (
          <SpaceCleanupPanel
            targetStorage={effectiveStorage}
            onFreed={() => reload()}
            onRetry={() => {
              if (failedOp === 'inspect' || (inspectError && !report)) {
                if (pkgFile) void runInspect(pkgFile, requestStorage)
                return
              }
              if (!canInstall) return
              if (failedOp === 'install_only') {
                void action.run(() => doInstall(false))
              } else if (failedOp === 'install_start') {
                void action.run(() => doInstall(true))
              } else {
                void action.run(() => doInstall(!isNonRunnable))
              }
            }}
            onSwitchLight={onOpenMarketRepo ? (repo) => onOpenMarketRepo(repo, 'shared') : undefined}
          />
        )}
        <div class="modal-foot">
          <Button disabled={action.busy} onClick={() => dismissRef.current()}>取消</Button>
          {isNonRunnable ? (
            <Button
              kind="primary"
              disabled={!canInstall}
              busy={busyOp === 'install'}
              onClick={() => void action.run(() => doInstall(false))}
            >
              {isUpgrade ? '立即更新' : '立即安装'}
            </Button>
          ) : (
            <>
              <Button
                disabled={!canInstall}
                busy={busyOp === 'install'}
                onClick={() => void action.run(() => doInstall(false))}
              >
                {isUpgrade ? '仅更新' : '仅安装'}
              </Button>
              <Button
                kind="primary"
                icon={<Play />}
                disabled={!canInstall}
                busy={busyOp === 'install_start'}
                onClick={() => void action.run(() => doInstall(true))}
              >
                {isUpgrade ? (wasRunning ? '更新并重启' : '更新并启动') : '安装并启动'}
              </Button>
            </>
          )}
        </div>
      </div>
    </Modal>
  )
}

export function ConfigModal({ item, close, reload }: Close & { item: PluginItem; reload: () => Promise<void> }) {
  const { notify } = useConsole()
  const action = useAction()
  const dismissRef = useRef(close)
  dismissRef.current = close
  const iconInputRef = useRef<HTMLInputElement>(null)
  const devicesRes = useRemote<{ devices: Device[] }>('/devices', 0)
  const devices = (devicesRes.data?.devices ?? []).filter((d) => d.mac && !d.internal)

  const topFields = item.schema?.fields ?? []
  const sections = (item.schema?.sections ?? []).filter((s) => (s.fields?.length ?? 0) > 0)
  const fields = allSchemaFields(item.schema)
  const needsIfaceInfo = fields.some((f) => f.type === 'interface')
  const sysRes = useRemote<{ hardware?: { ports?: { name: string; role?: string }[]; radios?: { iface: string; band?: string }[] } }>(
    needsIfaceInfo ? '/system/info' : '',
    0,
  )
  const ifaceOptions = (() => {
    const out: { value: string; label: string }[] = []
    const seen = new Set<string>()
    const add = (value: string, label: string) => {
      if (!value || seen.has(value)) return
      seen.add(value)
      out.push({ value, label })
    }
    for (const p of sysRes.data?.hardware?.ports ?? []) {
      add(p.name, p.role ? `${p.name} (${p.role.toUpperCase()})` : p.name)
    }
    for (const r of sysRes.data?.hardware?.radios ?? []) {
      add(r.iface, r.band ? `${r.iface} (${r.band})` : r.iface)
    }
    if (out.length === 0) {
      add('br0', 'br0 (LAN)')
      add('br-lan', 'br-lan (LAN)')
    }
    return out
  })()
  const initialValues = useRef<Record<string, unknown>>({ ...(item.config ?? {}) })
  const initialFiles = useRef<Record<string, string>>({ ...(item.config_files ?? {}) })
  const initialDevices = useRef<string[]>(item.network_config?.devices ?? [])
  const [values, setValues] = useState<Record<string, unknown>>(() => ({ ...(item.config ?? {}) }))
  const [files, setFiles] = useState<Record<string, string>>(() => ({ ...(item.config_files ?? {}) }))
  const fileNames = item.config_file_names ?? (item.manifest.config_files ?? []).map((f) => f.name)
  const [activeFile, setActiveFile] = useState(fileNames[0] ?? '')

  const [autostart, setAutostart] = useState(item.autostart)
  const [isRunning, setIsRunning] = useState(!!item.running)
  const [mcpEnabled, setMcpEnabled] = useState(item.mcp_enabled)
  const [autoUpdate, setAutoUpdate] = useState(!!item.auto_update)
  const [iconUrl, setIconUrl] = useState(item.icon_url)
  const [customIcon, setCustomIcon] = useState(!!item.custom_icon)
  const [iconBusy, setIconBusy] = useState(false)
  const [dnsScope, setDnsScope] = useState<NetworkScope>(item.network_config?.dns_scope || 'off')
  const [redirectScope, setRedirectScope] = useState<NetworkScope>(item.network_config?.redirect_scope || 'off')
  const [selectedDevices, setSelectedDevices] = useState<string[]>(item.network_config?.devices ?? [])
  const isDirty =
    !sameRec(values, initialValues.current) ||
    !sameRec(files, initialFiles.current) ||
    autostart !== item.autostart ||
    mcpEnabled !== item.mcp_enabled ||
    autoUpdate !== !!item.auto_update ||
    dnsScope !== (item.network_config?.dns_scope || 'off') ||
    redirectScope !== (item.network_config?.redirect_scope || 'off') ||
    !sameStrArr(selectedDevices, initialDevices.current)

  const netSpec = item.manifest.network
  const hasDNS = (netSpec?.dns_port ?? 0) > 0 || !!netSpec?.auto_dns_port
  const hasRedirect =
    (netSpec?.redirect_tcp_port ?? 0) > 0 ||
    !!netSpec?.auto_redirect_tcp ||
    (netSpec?.redirect_udp_port ?? 0) > 0 ||
    !!netSpec?.auto_redirect_udp
  const dynamicDnsPort = isRunning && netSpec?.auto_dns_port && (item.active_dns_port ?? 0) > 0 ? item.active_dns_port : undefined
  const dynamicTcpPort = isRunning && netSpec?.auto_redirect_tcp && (item.active_redirect_tcp ?? 0) > 0 ? item.active_redirect_tcp : undefined
  const dynamicUdpPort = isRunning && netSpec?.auto_redirect_udp && (item.active_redirect_udp ?? 0) > 0 ? item.active_redirect_udp : undefined
  const displayDnsPort = dynamicDnsPort ?? ((netSpec?.dns_port ?? 0) > 0 ? netSpec?.dns_port : undefined)
  const displayTcpPort = dynamicTcpPort ?? ((netSpec?.redirect_tcp_port ?? 0) > 0 ? netSpec?.redirect_tcp_port : undefined)
  const displayUdpPort = dynamicUdpPort ?? ((netSpec?.redirect_udp_port ?? 0) > 0 ? netSpec?.redirect_udp_port : undefined)
  const dnsPortHint = displayDnsPort
    ? `端口 127.0.0.1:${displayDnsPort}${dynamicDnsPort ? '（动态分配）' : ''} · 异常时自动回落默认 DNS`
    : '动态分配本机端口 · 异常时自动回落默认 DNS'
  const redirectPortHint = [
    displayTcpPort ? `TCP :${displayTcpPort}${dynamicTcpPort ? '（动态）' : ''}` : netSpec?.auto_redirect_tcp ? 'TCP 动态分配' : '',
    displayUdpPort ? `UDP :${displayUdpPort}${dynamicUdpPort ? '（动态）' : ''}` : netSpec?.auto_redirect_udp ? 'UDP 动态分配' : '',
  ].filter(Boolean).join(' / ')
  const needDevicePicker = dnsScope === 'devices' || redirectScope === 'devices'

  function toggleMac(mac: string) {
    setSelectedDevices((prev) => (prev.includes(mac) ? prev.filter((x) => x !== mac) : [...prev, mac]))
  }

  async function onPickIcon(file: File | null) {
    if (!file) return
    setIconBusy(true)
    try {
      await action.run(async () => {
        const updated = await uploadPluginIcon(item.id, file)
        setIconUrl(updated.icon_url)
        setCustomIcon(!!updated.custom_icon)
        await reload()
        notify('插件图标已更新')
      })
    } finally {
      setIconBusy(false)
    }
  }

  async function onResetIcon() {
    setIconBusy(true)
    try {
      await action.run(async () => {
        const updated = await deletePluginIcon(item.id)
        setIconUrl(updated.icon_url)
        setCustomIcon(!!updated.custom_icon)
        await reload()
        notify('已恢复默认图标')
      })
    } finally {
      setIconBusy(false)
    }
  }

  async function syncRunningState(fallback: boolean) {
    try {
      const inv = await api<PluginInventory>('/rpkg')
      const fresh = inv.items.find((x) => x.id === item.id)
      setIsRunning(fresh ? fresh.running : fallback)
    } catch {
      setIsRunning(fallback)
    }
  }

  async function save(restart: boolean) {
    let updated: PluginItem
    try {
      updated = await configurePlugin(item.id, {
        values: fields.length > 0 ? values : undefined,
        files: fileNames.length > 0 ? files : undefined,
        autostart,
        mcp_enabled: mcpEnabled,
        auto_update: item.can_auto_update ? autoUpdate : undefined,
        network: hasNetworkHook(item.manifest)
          ? { dns_scope: dnsScope, redirect_scope: redirectScope, devices: selectedDevices }
          : undefined,
        restart,
      })
    } catch (e) {
      await reload()
      if (restart) await syncRunningState(false)
      throw e
    }
    setIsRunning(updated.running)
    if (restart && !updated.running && item.manifest.kind !== 'page') {
      await reload()
      throw new Error('配置已保存，但插件未能恢复运行，请查看日志')
    }
    await reload()
    dismissRef.current()
  }

  function renderField(f: UIField) {
    const isSecret = f.secret || f.type === 'secret' || f.type === 'password'
    const hasStored = item.secret_set?.includes(f.key)
    const val = values[f.key]
    if (f.type === 'bool' || f.type === 'boolean') {
      return (
        <Toggle
          key={f.key}
          label={f.label}
          checked={val === true}
          onChange={(e) => setValues({ ...values, [f.key]: e.currentTarget.checked })}
        />
      )
    }
    if (f.type === 'select' && f.options?.length) {
      return (
        <div class="field-group" key={f.key}>
          <span class="field-label">{f.label}</span>
          <Select
            aria-label={f.label}
            value={String(val ?? f.default ?? '')}
            options={f.options}
            onChange={(next) => setValues({ ...values, [f.key]: next })}
          />
          {f.help && <small class="muted">{f.help}</small>}
        </div>
      )
    }
    if (f.type === 'device') {
      const cur = String(val ?? f.default ?? '')
      const opts = [
        { value: '', label: '未选择' },
        ...devices.map((d) => ({
          value: d.mac,
          label: `${d.alias || d.hostname || d.ip || d.mac} (${d.ip || d.mac})`,
        })),
      ]
      if (cur && !opts.some((o) => o.value === cur)) {
        opts.push({ value: cur, label: cur })
      }
      return (
        <div class="field-group" key={f.key}>
          <span class="field-label">{f.label}</span>
          <Select
            aria-label={f.label}
            value={cur}
            options={opts}
            onChange={(next) => setValues({ ...values, [f.key]: next })}
          />
          {f.help && <small class="muted">{f.help}</small>}
        </div>
      )
    }
    if (f.type === 'devices') {
      const curList = Array.isArray(val) ? val.map(String) : typeof val === 'string' && val ? val.split(',').map((s) => s.trim()).filter(Boolean) : []
      const toggleFieldMac = (mac: string) => {
        const next = curList.includes(mac) ? curList.filter((x) => x !== mac) : [...curList, mac]
        setValues({ ...values, [f.key]: next })
      }
      return (
        <div class="field-group" key={f.key}>
          <span class="field-label">{f.label}</span>
          <div class="row wrap rpkg-gap-xs">
            {devices.length === 0 ? (
              <small class="muted">暂无在线局域网设备</small>
            ) : (
              devices.map((d) => {
                const picked = curList.includes(d.mac)
                return (
                  <Button
                    key={d.mac}
                    kind={picked ? 'primary' : undefined}
                    class="inline-btn"
                    onClick={() => toggleFieldMac(d.mac)}
                  >
                    {d.alias || d.hostname || d.ip || d.mac}
                  </Button>
                )
              })
            )}
          </div>
          {f.help && <small class="muted">{f.help}</small>}
        </div>
      )
    }
    if (f.type === 'interface') {
      const cur = String(val ?? f.default ?? '')
      const opts = [...ifaceOptions]
      if (cur && !opts.some((o) => o.value === cur)) {
        opts.unshift({ value: cur, label: cur })
      }
      return (
        <div class="field-group" key={f.key}>
          <span class="field-label">{f.label}</span>
          <Select
            aria-label={f.label}
            value={cur || opts[0]?.value || ''}
            options={opts}
            onChange={(next) => setValues({ ...values, [f.key]: next })}
          />
          {f.help && <small class="muted">{f.help}</small>}
        </div>
      )
    }
    if (f.type === 'usb_path') {
      return (
        <label key={f.key}>
          {f.label}
          <input
            type="text"
            value={val == null ? '' : String(val)}
            placeholder={f.placeholder || '/mnt/usb1_1/...'}
            onInput={(e) => setValues({ ...values, [f.key]: e.currentTarget.value })}
          />
          {f.help && <small class="muted">{f.help}</small>}
        </label>
      )
    }
    if (f.type === 'textarea') {
      return (
        <label key={f.key}>{f.label}
          <textarea
            rows={5}
            value={String(val ?? '')}
            placeholder={f.placeholder}
            onInput={(e) => setValues({ ...values, [f.key]: e.currentTarget.value })}
          />
        </label>
      )
    }
    if (isSecret) {
      return (
        <div class="field-group" key={f.key}>
          <Password
            label={hasStored ? `${f.label}（已保存，留空则保持不变）` : f.label}
            icon={null}
            required={false}
            autoComplete="off"
            value={val == null ? '' : String(val)}
            placeholder={f.placeholder}
            onInput={(e) => setValues({ ...values, [f.key]: e.currentTarget.value })}
          />
          {f.help && <small class="muted">{f.help}</small>}
        </div>
      )
    }
    return (
      <label key={f.key}>
        {f.label}
        <input
          type={f.type === 'number' || f.type === 'integer' || f.type === 'port' ? 'number' : 'text'}
          value={val == null ? '' : String(val)}
          placeholder={f.placeholder}
          onInput={(e) => {
            const raw = e.currentTarget.value
            setValues({
              ...values,
              [f.key]: f.type === 'number' || f.type === 'integer' || f.type === 'port' ? (raw === '' ? '' : Number(raw)) : raw,
            })
          }}
        />
        {f.help && <small class="muted">{f.help}</small>}
      </label>
    )
  }

  return (
    <Modal title={`配置 · ${item.manifest.name}`} close={close} busy={action.busy} dirty={isDirty} wide>
      <BindDismiss target={dismissRef} fallback={close} />
      <div class="stack">
        {topFields.length > 0 && (
          <div class="stack tight">
            <b>参数设置</b>
            {topFields.map(renderField)}
          </div>
        )}
        {sections.map((sec) => (
          <div class="stack tight" key={sec.id}>
            <b>{sec.title}</b>
            {sec.fields.map(renderField)}
          </div>
        ))}

        {fileNames.length > 0 && (
          <div class="stack tight">
            <b>配置文件</b>
            {fileNames.length > 1 && (
              <div class="row wrap rpkg-gap-xs">
                {fileNames.map((name) => (
                  <Button key={name} kind={activeFile === name ? 'primary' : undefined} onClick={() => setActiveFile(name)}>
                    {name}
                  </Button>
                ))}
              </div>
            )}
            <textarea
              class="code-area"
              rows={12}
              spellcheck={false}
              value={files[activeFile] ?? ''}
              onInput={(e) => setFiles({ ...files, [activeFile]: e.currentTarget.value })}
            />
          </div>
        )}

        {hasNetworkHook(item.manifest) && (
          <div class="inset stack tight">
            <b>网络接入</b>
            {hasDNS && (
              <div class="field-group">
                <span class="field-label">DNS 接管</span>
                <Select
                  aria-label="DNS 接管"
                  value={dnsScope}
                  options={dnsScopeOptions}
                  onChange={(next) => setDnsScope(next as NetworkScope)}
                />
                <small class="muted">{dnsPortHint}</small>
              </div>
            )}
            {hasRedirect && (
              <div class="field-group">
                <span class="field-label">透明流量转发</span>
                <Select
                  aria-label="透明流量转发"
                  value={redirectScope}
                  options={redirectScopeOptions}
                  onChange={(next) => setRedirectScope(next as NetworkScope)}
                />
                {redirectPortHint && <small class="muted">{redirectPortHint}</small>}
              </div>
            )}
            {needDevicePicker && (
              <div class="stack tight">
                <small class="muted">选择要接管的设备：</small>
                <div class="row wrap rpkg-gap-sm">
                  {devices.map((d) => {
                    const hints = [
                      (d.role === 'direct_clean' || d.uu_coexist) && '直连豁免',
                      dnsScope !== 'off' && d.adblock_bypass && '过滤豁免',
                      d.internet_paused && '已暂停',
                    ].filter(Boolean)
                    return (
                      <label class="row rpkg-gap-xs" key={d.mac}>
                        <input
                          type="checkbox"
                          checked={selectedDevices.includes(d.mac)}
                          onChange={() => toggleMac(d.mac)}
                        />
                        <small>
                          {d.alias || d.hostname || d.ip}
                          {hints.length > 0 && <span class="muted"> · {hints.join(' / ')}</span>}
                        </small>
                      </label>
                    )
                  })}
                  {devices.length === 0 && <small class="muted">暂无在线设备记录</small>}
                </div>
              </div>
            )}
          </div>
        )}

        <div class="inset rpkg-icon-row">
          <div class="row rpkg-gap-sm" style={{ minWidth: 0 }}>
            <PluginAvatar iconUrl={iconUrl} isPage={item.manifest.kind === 'page'} />
            <div class="rpkg-icon-copy">
              <b>插件图标</b>
              <small class="muted">支持 PNG / WebP / JPG / SVG，不超过 64 KiB</small>
            </div>
          </div>
          <div class="row rpkg-gap-xs">
            <input
              ref={iconInputRef}
              type="file"
              accept="image/png,image/webp,image/jpeg,image/svg+xml,.png,.webp,.jpg,.jpeg,.svg"
              style={{ display: 'none' }}
              disabled={action.busy || iconBusy}
              onChange={(e) => {
                void onPickIcon(e.currentTarget.files?.[0] ?? null)
                e.currentTarget.value = ''
              }}
            />
            <Button
              icon={<FileUp />}
              busy={iconBusy}
              disabled={action.busy || iconBusy}
              onClick={() => iconInputRef.current?.click()}
            >
              {customIcon ? '更换图标' : '上传图标'}
            </Button>
            {customIcon && (
              <Button
                kind="ghost"
                disabled={action.busy || iconBusy}
                onClick={() => void onResetIcon()}
              >
                恢复默认
              </Button>
            )}
          </div>
        </div>

        {(item.manifest.kind !== 'page' || item.can_auto_update) && (
          <div class="inset stack tight">
            {item.manifest.kind !== 'page' && (
              <>
                <Toggle
                  label="随路由器开机自启"
                  checked={autostart}
                  onChange={(e) => setAutostart(e.currentTarget.checked)}
                />
                <Toggle
                  label="允许 AI 读取插件状态"
                  checked={mcpEnabled}
                  onChange={(e) => setMcpEnabled(e.currentTarget.checked)}
                />
              </>
            )}
            {item.can_auto_update && (
              <Toggle
                label={`发现新版本时自动更新（${item.market_repo}）`}
                checked={autoUpdate}
                onChange={(e) => setAutoUpdate(e.currentTarget.checked)}
              />
            )}
          </div>
        )}

        <Failure error={action.error} />
        <div class="modal-foot">
          <Button disabled={action.busy} onClick={() => dismissRef.current()}>取消</Button>
          <Button
            disabled={action.busy}
            onClick={() => void action.run(
              () => save(false),
              isRunning && item.manifest.kind !== 'page' ? '配置已保存（重启插件后生效）' : '配置已保存',
            )}
          >
            保存配置
          </Button>
          {item.manifest.kind !== 'page' && (
            isRunning ? (
              <Button kind="primary" busy={action.busy} onClick={() => void action.run(() => save(true), '配置已保存并重启插件')}>
                保存并重启生效
              </Button>
            ) : (
              <Button kind="primary" icon={<Play />} busy={action.busy} onClick={() => void action.run(() => save(true), '配置已保存并启动插件')}>
                保存并启动
              </Button>
            )
          )}
        </div>
      </div>
    </Modal>
  )
}

function LogsModal({ item, close }: Close & { item: PluginItem }) {
  const [logs, setLogs] = useState('正在读取日志…')
  const [loading, setLoading] = useState(false)
  const [follow, setFollow] = useState(true)
  const inFlight = useRef(false)
  const mounted = useRef(true)
  const preRef = useRef<HTMLPreElement>(null)
  const stickRef = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => {
    if (!follow || !stickRef.current || !preRef.current) return
    preRef.current.scrollTop = preRef.current.scrollHeight
  }, [logs, follow])

  async function refresh(manual = false) {
    if (inFlight.current) return
    inFlight.current = true
    if (manual) setLoading(true)
    try {
      const text = await fetchPluginLogs(item.id)
      if (mounted.current) setLogs(text || '暂无输出日志')
    } catch (e) {
      if (mounted.current) setLogs('读取日志失败：' + (e instanceof Error ? e.message : String(e)))
    } finally {
      inFlight.current = false
      if (manual && mounted.current) setLoading(false)
    }
  }

  useEffect(() => {
    void refresh(true)
  }, [item.id])

  useEffect(() => {
    if (!follow) return
    const timer = window.setInterval(() => {
      if (document.hidden || inFlight.current) return
      void refresh(false)
    }, 2000)
    return () => clearInterval(timer)
  }, [item.id, follow])

  return (
    <Modal title={`运行日志 · ${item.manifest.name}`} close={close} wide>
      <div class="stack">
        <div class="row wrap between rpkg-gap-sm">
          <small class="muted">最近运行日志（仅保存在内存，不损耗闪存）</small>
          <div class="row rpkg-gap-md">
            <div class="rpkg-follow">
              <Toggle
                label="自动刷新"
                checked={follow}
                onChange={(e) => {
                  const next = e.currentTarget.checked
                  if (next) stickRef.current = true
                  setFollow(next)
                }}
              />
            </div>
            <Button icon={<RefreshCw />} busy={loading} onClick={() => void refresh(true)}>刷新</Button>
          </div>
        </div>
        <pre
          ref={preRef}
          class="log-box"
          onScroll={(e) => {
            const el = e.currentTarget
            stickRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 48
          }}
        >
          {logs}
        </pre>
      </div>
    </Modal>
  )
}

export function PluginCard({
  item,
  available,
  hasBoxInstalled = false,
  onOpenDialog,
  onRemoved,
  reload,
}: {
  item: PluginItem
  available: boolean
  hasBoxInstalled?: boolean
  onOpenDialog: (d: Dialog) => void
  onRemoved?: (item: PluginItem) => void
  reload: () => Promise<void>
}) {
  const { notify } = useConsole()
  const action = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [actionOut, setActionOut] = useState<{ label: string; res: ActionResult }>()
  const [confirmOp, setConfirmOp] = useState<'rollback' | 'remove'>()
  const [menuOpen, setMenuOpen] = useState(false)
  const moreRef = useRef<HTMLDivElement>(null)
  const closeMore = () => setMenuOpen(false)
  useEffect(() => {
    if (!menuOpen) return
    const onDown = (e: MouseEvent) => {
      if (moreRef.current && !moreRef.current.contains(e.target as Node)) {
        setMenuOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [menuOpen])
  const m = item.manifest
  const cpuLabel = formatCpuAffinity(m.cpu_affinity)
  const dynamicPorts = formatDynamicPorts(item)
  const dnsBadgePort = item.running && m.network?.auto_dns_port && (item.active_dns_port ?? 0) > 0 ? item.active_dns_port : undefined
  const redirBadgeTcp = item.running && m.network?.auto_redirect_tcp && (item.active_redirect_tcp ?? 0) > 0 ? item.active_redirect_tcp : undefined
  const redirBadgeUdp = item.running && m.network?.auto_redirect_udp && (item.active_redirect_udp ?? 0) > 0 ? item.active_redirect_udp : undefined
  const dnsBadgeTitle = [
    dnsBadgePort ? `DNS :${dnsBadgePort}` : '',
    `已应答 ${item.network_status.dns_answered}`,
    `回落 ${item.network_status.dns_fallback}`,
  ].filter(Boolean).join(' · ')
  const redirectBadgeTitle = [
    redirBadgeTcp ? `TCP :${redirBadgeTcp}` : '',
    redirBadgeUdp ? `UDP :${redirBadgeUdp}` : '',
    item.network_status.ipv6_nat ? 'IPv4 / IPv6 透明转发' : 'IPv4 透明转发',
  ].filter(Boolean).join(' · ')
  const declaresTrafficHook =
    (m.network?.dns_port ?? 0) > 0 ||
    !!m.network?.auto_dns_port ||
    (m.network?.redirect_tcp_port ?? 0) > 0 ||
    !!m.network?.auto_redirect_tcp ||
    (m.network?.redirect_udp_port ?? 0) > 0 ||
    !!m.network?.auto_redirect_udp
  const trafficDetached =
    item.running &&
    declaresTrafficHook &&
    (item.network_config?.dns_scope || 'off') === 'off' &&
    (item.network_config?.redirect_scope || 'off') === 'off'
  const isPage = m.kind === 'page'
  const isRuntime = m.kind === 'runtime'
  const isScheduledTask = m.kind === 'task' && !!m.schedule
  const stateTone = isPage || isRuntime
    ? 'teal'
    : item.running
      ? 'green'
      : item.state === 'starting'
        ? 'blue'
        : item.state === 'failed'
          ? 'red'
          : item.state === 'backoff' || item.state === 'waiting_usb' || item.state === 'usb_detached'
            ? 'amber'
            : isScheduledTask && item.autostart
              ? 'teal'
              : 'muted'
  const stateLabel = isPage
    ? '可访问'
    : isRuntime
      ? '官方公共组件'
      : item.running
        ? '运行中'
        : item.state === 'starting'
          ? '启动中'
          : item.state === 'backoff'
            ? '重试中'
            : item.state === 'waiting_usb'
              ? '等待 U 盘'
              : item.state === 'usb_detached'
                ? 'U 盘已移除'
                : item.state === 'failed'
                  ? '异常'
                  : isScheduledTask && item.autostart
                    ? '定时待命'
                    : '已停止'
  const hasWebUI = !!(item.web_ui_path && (item.running || isPage))
  const customActions = m.actions ?? []
  const canRestart = item.running && !isPage && !isRuntime
  const canLight = canSwitchToLightVariant(item, hasBoxInstalled)
  const hasTopMenuItems =
    canRestart ||
    canLight ||
    customActions.length > 0 ||
    hasWebUI ||
    !!(item.direct_ui_url && item.running) ||
    item.rollback_available
  const menuBusy = busyOp === 'restart' || busyOp.startsWith('act:')

  function runOp(op: string, task: () => Promise<void>, message?: string) {
    setBusyOp(op)
    void action.run(
      async () => {
        try {
          await task()
        } finally {
          setBusyOp('')
        }
      },
      message,
    )
  }

  async function openConfig() {
    const configFiles = item.config_file_names?.length ? await fetchPluginConfig(item.id) : undefined
    onOpenDialog({ kind: 'config', item: { ...item, config_files: configFiles ?? {} } })
  }

  const ctrlLabels = { start: '已启动', stop: '已停止', restart: '已重启' }
  function doCtrl(op: 'start' | 'stop' | 'restart') {
    runOp(
      op,
      async () => {
        await pluginControl(item.id, op)
        await reload()
      },
      `${m.name} ${ctrlLabels[op]}`,
    )
  }

  function doCustomAction(act: { id: string; label: string }) {
    runOp(`act:${act.id}`, async () => {
      const res = await runCustomAction(item.id, act.id)
      setActionOut({ label: act.label, res })
      notify(
        res.ok ? `${act.label} 已执行` : `${act.label} 执行异常（退出码 ${res.exit_code}）`,
        res.ok ? 'ok' : 'warn',
      )
    })
  }

  const updateAvailable = hasPluginUpdate(item)
  const updateDelisted = !!item.market_repo && item.update_status === 'delisted'
  const latestTag = item.latest_version?.trim()
  const updateLabel = latestTag
    ? `有更新 ${/^v/i.test(latestTag) ? latestTag : `v${latestTag}`}`
    : '有新版本'

  return (
    <section class={`card rpkg rpkg-card ${menuOpen ? 'menu-open' : ''}`}>
      <div class="rpkg-card-head">
        <PluginAvatar iconUrl={item.icon_url} isPage={isPage} />
        <div class="rpkg-title-stack">
          <div class="rpkg-title-row">
            <h2 class="rpkg-title">{m.name}</h2>
            <span class="rpkg-ver">v{m.version}</span>
            {updateAvailable && item.market_repo && (
              <button
                type="button"
                class="rpkg-update-pill"
                title={latestTag ? `发现新版本 ${latestTag}，点击查看更新` : '发现新版本，点击查看更新'}
                onClick={() => onOpenDialog({ kind: 'market-release', repo: item.market_repo!, forceRefresh: true })}
              >
                {updateLabel}
              </button>
            )}
            {updateDelisted && (
              <Badge tone="muted" title="该仓库已从插件市场下架，已跳过市场更新检查，本地管理不受影响">
                市场已下架
              </Badge>
            )}
          </div>
        </div>
        <Badge tone={stateTone}>{stateLabel}</Badge>
      </div>

      <div class="rpkg-card-body">
        {m.description && <p class="rpkg-desc">{m.description}</p>}
        {item.runtime_summary?.text && (
          <div class="hint"><small>{item.runtime_summary.text}</small></div>
        )}
        {item.missing_dependency && (
          <div class="hint amber"><small>缺少官方公共组件：{item.missing_dependency}</small></div>
        )}
        {item.last_error && (
          <div class="hint amber rpkg-err"><small>{item.last_error}</small></div>
        )}

        <div class="rpkg-meta">
          <span
            class={`rpkg-meta-item ${item.signature_status === 'verified' ? 'green' : ''}`}
            title={
              item.signature_status === 'verified'
                ? '安装时已通过发布者数字签名校验'
                : '未包含或未核验数字签名，已允许运行'
            }
          >
            {sigLabel(item.signature_status)}
          </span>
          {item.storage_location === 'usb' && (
            <Badge tone="teal">USB 存储</Badge>
          )}
          {isRuntime && (
            <span class="rpkg-meta-item">
              {item.depended_by?.length ? `被 ${item.depended_by.length} 个插件依赖` : '暂无插件依赖'}
            </span>
          )}
          {isScheduledTask && (
            <span class="rpkg-meta-item">定时 {m.schedule}</span>
          )}
          {item.running && !!item.rss_bytes && (
            <span class="rpkg-meta-item">内存 {bytes(item.rss_bytes)}</span>
          )}
          {!isPage && !isRuntime && (
            <span class="rpkg-meta-item">{item.autostart ? (isScheduledTask ? '定时已启用' : '开机自启') : '手动启动'}</span>
          )}
          {cpuLabel && <span class="rpkg-meta-item">{cpuLabel}</span>}
          {dynamicPorts.length > 0 && (
            <span class="rpkg-meta-item" title="动态分配的本机端口">
              {dynamicPorts.join(' · ')}
            </span>
          )}
          {canLight && item.market_repo && (
            <button
              type="button"
              class="rpkg-meta-btn"
              onClick={() => onOpenDialog({ kind: 'market-release', repo: item.market_repo!, preferredVariant: 'shared' })}
            >
              切轻量版
            </button>
          )}
          {item.network_status.dns_active && (
            <Badge
              tone="teal"
              title={dnsBadgeTitle}
            >
              DNS 接管
            </Badge>
          )}
          {item.network_status.redirect_active && (
            <Badge
              tone="teal"
              title={redirectBadgeTitle}
            >
              透明转发
            </Badge>
          )}
          {trafficDetached && (
            <span class="rpkg-meta-item">未接入流量</span>
          )}
        </div>

        <Failure error={action.error} />

        {actionOut && (
          <div class="inset stack tight">
            <div class="row wrap between rpkg-gap-xs">
              <small class={actionOut.res.ok ? 'green' : 'amber'}>
                {actionOut.label} · {actionOut.res.ok ? '执行完成' : `执行失败（${actionOut.res.exit_code}）`}
              </small>
              <Button kind="ghost" class="inline-btn" onClick={() => setActionOut(undefined)}>
                关闭
              </Button>
            </div>
            <pre class="log-box">{actionOut.res.output || '（无输出）'}</pre>
          </div>
        )}
      </div>

      <div class="rpkg-foot">
        <div class="rpkg-foot-actions">
          {hasWebUI && (
            <a class="btn primary" href={`/plugins?ui=${encodeURIComponent(item.id)}`}>打开界面</a>
          )}
          {!isPage && !isRuntime && (
            item.running ? (
              <Button icon={<Square />} busy={busyOp === 'stop'} disabled={action.busy} onClick={() => doCtrl('stop')}>
                停止
              </Button>
            ) : (
              <Button kind="primary" icon={<Play />} busy={busyOp === 'start'} disabled={!available || action.busy} onClick={() => doCtrl('start')}>
                {isScheduledTask ? '立即运行' : '启动'}
              </Button>
            )
          )}
          {!isRuntime && (
            <Button icon={<Settings />} busy={busyOp === 'config'} disabled={action.busy} onClick={() => runOp('config', openConfig)}>
              配置
            </Button>
          )}
          {!isPage && !isRuntime && (
            <Button icon={<Terminal />} onClick={() => onOpenDialog({ kind: 'logs', item })}>
              日志
            </Button>
          )}
        </div>

        <div ref={moreRef} class={`rpkg-menu ${menuOpen ? 'open' : ''}`}>
          <button
            type="button"
            class="rpkg-menu-btn"
            aria-label="更多操作"
            title="更多操作"
            aria-haspopup="menu"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            {menuBusy ? <LoaderCircle size={16} class="spin" /> : <MoreHorizontal size={16} />}
          </button>
          {menuOpen && (
          <div class="rpkg-menu-list" role="menu">
            {canRestart && (
              <button
                type="button"
                class="rpkg-menu-item"
                role="menuitem"
                disabled={action.busy}
                onClick={() => { closeMore(); doCtrl('restart') }}
              >
                <RefreshCw size={15} />
                <span>重启插件</span>
              </button>
            )}
            {canLight && item.market_repo && (
              <button
                type="button"
                class="rpkg-menu-item"
                role="menuitem"
                disabled={action.busy}
                onClick={() => { closeMore(); onOpenDialog({ kind: 'market-release', repo: item.market_repo!, preferredVariant: 'shared' }) }}
              >
                <Zap size={15} />
                <span>切轻量版</span>
              </button>
            )}
            {customActions.map((act) => (
              <button
                key={act.id}
                type="button"
                class="rpkg-menu-item"
                role="menuitem"
                disabled={action.busy}
                onClick={() => { closeMore(); doCustomAction(act) }}
              >
                <Zap size={15} />
                <span>{act.label}</span>
              </button>
            ))}
            {hasWebUI && (
              <a
                class="rpkg-menu-item"
                role="menuitem"
                href={`/plugins?ui=${encodeURIComponent(item.id)}&view=standalone`}
                target="_blank"
                rel="noopener noreferrer"
                onClick={closeMore}
              >
                <ArrowUpRight size={15} />
                <span>新窗口打开</span>
              </a>
            )}
            {item.direct_ui_url && item.running && (
              <a
                class="rpkg-menu-item"
                role="menuitem"
                href={item.direct_ui_url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={closeMore}
              >
                <ArrowUpRight size={15} />
                <span>局域网直连</span>
              </a>
            )}
            {item.rollback_available && (
              <button
                type="button"
                class="rpkg-menu-item"
                role="menuitem"
                disabled={action.busy}
                onClick={() => { closeMore(); setConfirmOp('rollback') }}
              >
                <RotateCcw size={15} />
                <span>回退至 v{item.previous_version}</span>
              </button>
            )}
            {hasTopMenuItems && <hr class="rpkg-menu-sep" />}
            <button
              type="button"
              class="rpkg-menu-item danger"
              role="menuitem"
              disabled={action.busy}
              onClick={() => { closeMore(); setConfirmOp('remove') }}
            >
              <Trash2 size={15} />
              <span>卸载插件</span>
            </button>
          </div>
          )}
        </div>
      </div>

      {confirmOp && (
        <Confirm
          title={confirmOp === 'remove' ? `卸载 ${m.name}` : `回退 ${m.name}`}
          danger={confirmOp === 'remove'}
          close={() => setConfirmOp(undefined)}
          success={confirmOp === 'remove' ? `已卸载 ${m.name}` : `已回退至 v${item.previous_version}`}
          task={async () => {
            await pluginControl(item.id, confirmOp)
            if (confirmOp === 'remove') onRemoved?.(item)
            await reload()
          }}
        >
          {confirmOp === 'remove'
            ? `卸载 ${m.name} 后，其运行进程与相关网络规则将被移除，插件数据也会一并清空。`
            : `将 ${m.name} 恢复至上一版本 v${item.previous_version}？`}
        </Confirm>
      )}
    </section>
  )
}

export function USBStorageModal({
  close,
  usb,
  adoptUSB,
  refreshError,
  usbInfo,
  items = [],
  reload,
}: Close & {
  usb?: USBStorageStatus
  adoptUSB: (usb: USBStorageStatus) => void
  refreshError: string
  usbInfo?: USBInfo
  items?: PluginItem[]
  reload: () => Promise<void>
}) {
  const action = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [confirmUnbind, setConfirmUnbind] = useState(false)
  const [move, setMove] = useState<{ id: string; volume: string; revision: string }>()
  const [moveError, setMoveError] = useState('')
  const target = items.find(item => item.id === move?.id)
  const active = usb?.active_volume
  const volumes = (usb?.volumes ?? []).filter((v) => v.mount_point !== active?.mount_point)
  const ready = writableUSB(usb) && !refreshError
  const validMove = move && ready && usb?.bound_volume_id === move.volume &&
    target && !target.running && ['stopped', 'failed'].includes(target.state) && target.etag === move.revision
  useEffect(() => {
    if (move && !validMove) {
      setMove(undefined)
      setMoveError('插件或卷状态已变化，请重新选择并确认迁移')
    }
  }, [move, validMove])
  const shareInfo = resolveUSBShareInfo(usbInfo)

  function toggleLog(key: 'events' | 'plugin_logs', label: string) {
    return <Toggle label={label} checked={!!usb?.[key]} disabled={action.busy || !!refreshError}
      onChange={(e) => {
        if (action.busy || refreshError) return
        const body = { volume_id: usb?.bound_volume_id, events: !!usb?.events, plugin_logs: !!usb?.plugin_logs, [key]: e.currentTarget.checked }
        runUSB(key, async () => adoptUSB(await api<USBStorageStatus>('/rpkg/usb/logs', 'PUT', body)), '日志归档设置已更新')
      }} />
  }

  function runUSB(op: string, task: () => Promise<unknown>, message?: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
        await reload()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  return (
    <Modal title="USB 扩展存储（Beta）" close={close} busy={action.busy} wide>
      <div class="stack">
        <div class="hint">
          <small>仅管理挂载卷内 .zteplus/ 隔离目录，不格式化 U 盘、不卸载原厂 Samba/FTP 共享。</small>
        </div>
        {shareInfo && (
          <div class="inset stack tight usb-share-box">
            <div class="row wrap between rpkg-gap-xs">
              <div class="row wrap rpkg-gap-xs">
                <b>原厂局域网共享（Samba）</b>
                <Badge tone={shareInfo.sambaEnabled ? 'green' : 'muted'}>{shareInfo.statusLabel}</Badge>
                {shareInfo.netbiosName && <code class="usb-share-pill selectable">{shareInfo.netbiosName}</code>}
              </div>
              {!shareInfo.sambaEnabled && <small class="muted">可在原厂管理页开启文件共享</small>}
            </div>
            {(shareInfo.uncPath || shareInfo.smbUrl) && (
              <div class="row wrap rpkg-gap-sm usb-share-addrs">
                {shareInfo.uncPath && (
                  <span class="copy-wrap">
                    <code class="usb-share-pill selectable">{shareInfo.uncPath}</code>
                    <CopyButton value={shareInfo.uncPath} label="复制 Windows 共享地址" />
                  </span>
                )}
                {shareInfo.smbUrl && (
                  <span class="copy-wrap">
                    <code class="usb-share-pill selectable">{shareInfo.smbUrl}</code>
                    <CopyButton value={shareInfo.smbUrl} label="复制 SMB 共享地址" />
                  </span>
                )}
              </div>
            )}
          </div>
        )}
        <div class="row wrap between rpkg-gap-sm">
          <small class="muted">{usb?.ejected ? '已停止使用，重新插入后恢复' : active ? '已绑定 USB 扩展卷' : usb?.bound_volume_id ? '等待原盘接入' : '尚未绑定 USB 扩展卷'} · 每 2 秒刷新</small>
          <Button
            icon={<RefreshCw />}
            busy={busyOp === 'refresh'}
            disabled={action.busy}
            onClick={() => runUSB('refresh', async () => {})}
          >
            刷新
          </Button>
        </div>

        <Failure error={refreshError && '状态刷新失败，请刷新后重试：' + refreshError} />
        <Failure error={moveError} />
        {usb?.bound_volume_id && (
          active ? (
            <div class="inset stack tight">
              <div class="row wrap between rpkg-gap-sm">
                <div class="row wrap rpkg-gap-xs">
                  <b>{active.mount_point}</b>
                  <Badge tone={active.exec_capable ? 'green' : 'amber'}>
                    {active.exec_capable ? '原生可执行' : '通过内存缓存执行'}
                  </Badge>
                  {active.read_only && <Badge tone="amber">只读</Badge>}
                </div>
                <div class="row wrap rpkg-gap-xs">
                  <Button
                    icon={<Unplug />}
                    busy={busyOp === 'eject'}
                    disabled={action.busy || usb.ejected}
                    onClick={() => runUSB('eject', ejectUSBVolume, '已停止使用 USB，请从原厂管理页安全弹出')}
                  >
                    安全弹出
                  </Button>
                  <Button
                    kind="danger"
                    disabled={action.busy}
                    onClick={() => setConfirmUnbind(true)}
                  >
                    解除绑定
                  </Button>
                </div>
              </div>
              <small class="muted">
                {active.device} · {active.fs_type} · 剩余 {bytes(active.free_bytes)} / {bytes(active.total_bytes)}
              </small>
            </div>
          ) : (
            <div class="hint amber stack tight">
              <small>已绑定的 USB 扩展卷等待重新接入（{usb.bound_volume_id}）。请插回原 U 盘，或解除绑定后重新选择。</small>
              <div class="row">
                <Button kind="danger" disabled={action.busy} onClick={() => setConfirmUnbind(true)}>
                  解除绑定
                </Button>
              </div>
            </div>
          )
        )}

        {usb?.bound_volume_id && (
          <div class="stack tight">
            <b>日志持久化</b>
            {toggleLog('events', '归档系统操作事件')}
            {toggleLog('plugin_logs', '归档插件输出')}
            <small>增量写入 .zteplus/logs，重复消息合并计数。插件输出会遮盖常见密钥，仍可能包含隐私信息，请勿公开共享。</small>
            {(usb.events || usb.plugin_logs) && <small>本次已归档 {usb.archived ?? 0} 条 · 合并 {usb.merged ?? 0} 条{usb.dropped_bytes ? ' · 缓冲溢出 ' + bytes(usb.dropped_bytes) : ''}</small>}
            <Failure error={usb.log_error} />
          </div>
        )}
        {ready && !!items.length && (
          <div class="stack tight">
            <b>迁移已有插件</b>
            <small>先在已安装列表中停止插件。包、回退版本和数据一起迁移，配置留在机内。</small>
            {items.map(item => {
              const external = item.storage_location === 'usb'
              const required = external && item.manifest.requires?.storage === 'usb_required'
              const busy = item.running || !['stopped', 'failed'].includes(item.state)
              return (
                <div class="row between wrap rpkg-gap-sm" key={item.id}>
                  <span>{item.manifest.name} <Badge>{external ? 'USB' : '机内'}</Badge></span>
                  <Button disabled={busy || required || action.busy || (external && item.usb_volume_id !== usb?.bound_volume_id)}
                    onClick={() => {
                      setMoveError('')
                      setMove({ id: item.id, revision: item.etag, volume: usb!.bound_volume_id! })
                    }}>
                    {required ? '需要 USB' : busy ? '请先停止' : external ? '迁回机内' : '移至 USB'}
                  </Button>
                </div>
              )
            })}
          </div>
        )}
        {(!active || volumes.length > 0) && <div class="stack tight">
          <b>{active ? '其他挂载卷' : '已发现的挂载卷'} ({volumes.length})</b>
          {volumes.length === 0 ? (
            <div class="hint"><small>请插入 U 盘，原厂系统挂载后将自动显示。</small></div>
          ) : (
            volumes.map((vol) => (
              <div class="inset row wrap between rpkg-gap-sm" key={vol.mount_point}>
                <div class="stack tight" style={{ gap: '2px', minWidth: 0 }}>
                  <div class="row wrap rpkg-gap-xs">
                    <b>{vol.mount_point}</b>
                    {vol.bound && <Badge>已有标记</Badge>}
                    {vol.read_only && <Badge tone="amber">只读</Badge>}
                    <Badge tone={vol.exec_capable ? 'green' : 'muted'}>
                      {vol.exec_capable ? '原生可执行' : '内存缓存执行'}
                    </Badge>
                  </div>
                  <small class="muted">
                    {vol.device} · {vol.fs_type} · 剩余 {bytes(vol.free_bytes)} / {bytes(vol.total_bytes)}
                  </small>
                  {vol.read_only && (
                    <small class="amber">该挂载卷当前为只读状态，无法作为扩展存储写入。</small>
                  )}
                </div>
                {!usb?.bound_volume_id && !vol.read_only && (
                  <Button
                    kind="primary"
                    busy={busyOp === `bind:${vol.mount_point}`}
                    disabled={action.busy}
                    onClick={() => runUSB(`bind:${vol.mount_point}`, () => bindUSBVolume(vol.mount_point), '已绑定为 USB 扩展存储')}
                  >
                    绑定为扩展盘
                  </Button>
                )}
              </div>
            ))
          )}
        </div>}

        <Failure error={action.error} />
        <div class="modal-foot">
          <Button disabled={action.busy} onClick={close}>关闭</Button>
        </div>
      </div>

      {validMove && (
        <Confirm title={target.storage_location === 'usb' ? '迁回机内' : '移至 USB'} close={() => setMove(undefined)}
          success="插件已迁移" task={async () => {
            try {
              await api('/rpkg/' + encodeURIComponent(target.id) + '/storage', 'PUT', {
                volume_id: move.volume, storage: target.storage_location === 'usb' ? 'internal' : 'usb', etag: target.etag,
              }, { timeoutMs: 600000 })
            } catch (error) {
              setMoveError((error as Error).message + '，请重新选择并确认迁移')
              throw error
            } finally {
              setMove(undefined)
              await reload()
            }
          }}>
          确认迁移 {target.manifest.name} 的插件包和可写数据？校验并切换成功后清理原件。请保持供电和 USB 连接。
        </Confirm>
      )}
      {confirmUnbind && (
        <Confirm
          title="解除 USB 扩展存储绑定"
          danger
          close={() => setConfirmUnbind(false)}
          success="已解除 USB 扩展存储绑定"
          task={async () => {
            await unbindUSBVolume()
            await reload()
          }}
        >
          解除绑定会先安全停止运行在 U 盘上的插件，但不会删除 U 盘内的 .zteplus/ 数据，也不会卸载原厂 Samba/FTP 共享。
        </Confirm>
      )}
    </Modal>
  )
}

export default function PluginsPage() {
  const { status, tab, reload: reloadConsole, notify } = useConsole()
  const [dialog, setDialog] = useState<Dialog>()
  const source = useRemote<PluginInventory>('/rpkg', 10000, { shareCache: true })
  const usbSource = useRemote<USBStorageStatus>('/rpkg/usb', dialog?.kind === 'usb' ? 2000 : 15000)
  const recipesSource = useRemote<{ recipes: BackupPluginRecipe[] }>('/system/backup/plugin-recipes', 0)
  const sysInfo = useRemote<{ hardware?: HardwareProfile }>('/system/info', 0)
  const uiAction = useAction()
  const recipeAction = useAction()
  const checkUpdateAction = useAction()
  const [recipeBusyId, setRecipeBusyId] = useState('')
  const refreshAll = async () => {
    await Promise.all([source.reload(), reloadConsole(), usbSource.reload(), recipesSource.reload()])
  }
  const syncKey = `${status.update_pending ? 1 : 0}:${status.plugins?.installed ?? 0}:${status.plugins?.running ?? 0}`
  const prevSyncKey = useRef(syncKey)
  useEffect(() => {
    if (prevSyncKey.current === syncKey) return
    prevSyncKey.current = syncKey
    void source.reload()
  }, [syncKey, source.reload])
  const [view, setView] = useState<'installed' | 'market'>('installed')
  const [orphanRuntimeHint, setOrphanRuntimeHint] = useState<boolean>(false)
  const [runtimeRestartIds, setRuntimeRestartIds] = useState<string[]>([])
  const [hintBusy, setHintBusy] = useState(false)
  const [releaseStats, setReleaseStats] = useState<Record<string, MarketReleaseStat>>({})
  const handleReleaseLoaded = (repoName: string, rel: MarketRelease) => {
    setReleaseStats((prev) => mergeReleaseStats(prev, repoName, rel))
  }
  const [pageDragging, setPageDragging] = useState(false)
  const pageDragDepth = useRef(0)
  const inv = source.data
  const items = inv?.items ?? []
  const updatableCount = items.filter(hasPluginUpdate).length
  const hasMarketPlugins = items.some((i) => !!i.market_repo)
  const boxItem = items.find((i) => i.id === OFFICIAL_RUNTIME_ID)
  const hasBoxInstalled = !!boxItem

  function handleCheckUpdates() {
    void checkUpdateAction.run(async () => {
      const res = await checkPluginUpdates()
      await source.reload()
      const delisted = (res.items ?? []).filter((x) => x.status === 'delisted').length
      const suffixParts: string[] = []
      if (res.failed > 0) suffixParts.push(`另有 ${res.failed} 个检查失败`)
      if (delisted > 0) suffixParts.push(`${delisted} 个仓库已下架跳过`)
      const suffix = suffixParts.length ? `，${suffixParts.join('，')}` : ''
      if (res.available > 0) {
        notify(`发现 ${res.available} 个插件有新版本${suffix}`)
      } else if (res.failed > 0 && res.failed >= res.checked - delisted) {
        notify(`检查插件更新失败${delisted > 0 ? `（${delisted} 个已下架跳过）` : ''}，请检查联网后重试`, 'warn')
      } else if (res.failed > 0) {
        notify(`已检查 ${Math.max(0, res.checked - res.failed - delisted)} 个插件${suffix}，暂无新版本`, 'warn')
      } else if (delisted > 0 && delisted >= res.checked) {
        notify('已安装的市场插件仓库均已下架，已跳过更新检查')
      } else if (delisted > 0) {
        notify(`其余已从市场安装的插件均为最新版本（${delisted} 个已下架跳过）`)
      } else {
        notify('已从市场安装的插件均为最新版本')
      }
    })
  }

  function handlePluginRemoved(removed: PluginItem) {
    if (removed.id === OFFICIAL_RUNTIME_ID) {
      setOrphanRuntimeHint(false)
      setRuntimeRestartIds([])
      return
    }
    const deps = boxItem?.depended_by ?? []
    if (boxItem && deps.length === 1 && deps[0] === removed.id) {
      setOrphanRuntimeHint(true)
    }
  }

  async function refreshAfterInstall(installed?: PluginItem) {
    if (installed && (installed.id === OFFICIAL_RUNTIME_ID || installed.manifest.kind === 'runtime')) {
      const prevRunningDeps = items
        .filter(
          (i) =>
            i.running &&
            i.id !== installed.id &&
            (i.manifest.requires_pkg?.id === installed.id || (boxItem?.depended_by?.includes(i.id) ?? false)),
        )
        .map((i) => i.id)
      if (prevRunningDeps.length > 0) setRuntimeRestartIds(prevRunningDeps)
    }
    await refreshAll()
  }

  async function removeOrphanBox() {
    if (hintBusy) return
    setHintBusy(true)
    try {
      await pluginControl(OFFICIAL_RUNTIME_ID, 'remove')
      setOrphanRuntimeHint(false)
      await refreshAll()
      notify('已卸载官方公共组件 zteplus-box')
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), 'warn')
    } finally {
      setHintBusy(false)
    }
  }

  async function restartDependentPlugins() {
    if (hintBusy || !runtimeRestartIds.length) return
    setHintBusy(true)
    try {
      for (const id of runtimeRestartIds) {
        await pluginControl(id, 'restart')
      }
      setRuntimeRestartIds([])
      await refreshAll()
      notify('已重启依赖插件')
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), 'warn')
    } finally {
      setHintBusy(false)
    }
  }
  const usbStatus = usbSource.data
  const usbInfo = status.hardware?.usb?.present
    ? status.hardware.usb
    : (sysInfo.data?.hardware?.usb ?? status.hardware?.usb)
  const showUSBButton = Boolean(
    usbInfo?.present ||
    usbStatus?.bound_volume_id ||
    (usbStatus?.volumes?.length ?? 0) > 0,
  )
  const recipes = recipesSource.data?.recipes ?? []

  const params = new URLSearchParams(tab ?? '')
  const uiId = params.get('ui')
  const standalone = params.get('view') === 'standalone'
  const uiTarget = uiId ? items.find((i) => i.id === uiId) : undefined
  const uiReady = !!(inv?.available && uiTarget && (uiTarget.running || uiTarget.manifest.kind === 'page') && uiTarget.web_ui_path)

  if (uiId) {
    return (
      <div class="stack rpkg rpkg-embed">
        <div class="rpkg-embed-bar">
          <div class="rpkg-embed-crumb">
            <a class="btn ghost rpkg-back" href="/plugins"><ArrowLeft size={15} /> 插件中心</a>
            {uiTarget && (
              <>
                <span class="rpkg-embed-sep">/</span>
                <strong class="rpkg-embed-title">{uiTarget.manifest.web_ui?.title || uiTarget.manifest.name || uiId}</strong>
              </>
            )}
          </div>
          <div class="rpkg-embed-actions">
            {!standalone && uiReady && uiTarget?.web_ui_path && (
              <a class="btn rpkg-embed-btn" href={`/plugins?ui=${encodeURIComponent(uiId)}&view=standalone`} target="_blank" rel="noopener noreferrer">
                全屏打开 <ArrowUpRight size={14} />
              </a>
            )}
            {uiTarget?.direct_ui_url && uiTarget.running && (
              <a class="btn rpkg-embed-btn" href={uiTarget.direct_ui_url} target="_blank" rel="noopener noreferrer">
                局域网直连 <ArrowUpRight size={14} />
              </a>
            )}
          </div>
        </div>
        {source.error && <Failure error={source.error} retry={source.reload} />}
        {!inv && !source.error ? (
          <div class="empty"><Loader /></div>
        ) : !inv?.available && uiTarget ? (
          <Card title={uiTarget.manifest.web_ui?.title || uiTarget.manifest.name}>
            <small class="muted">{inv?.reason || '插件宿主尚未就绪，请稍候自动刷新。'}</small>
          </Card>
        ) : uiReady && uiTarget?.web_ui_path ? (
          <PluginFrame
            key={`${uiTarget.id}:${uiTarget.web_ui_path}:${standalone ? '1' : '0'}`}
            src={uiTarget.web_ui_path}
            title={uiTarget.manifest.name}
            standalone={standalone}
            notify={notify}
          />
        ) : uiTarget && !uiTarget.running && uiTarget.manifest.kind !== 'page' ? (
          <Card title={uiTarget.manifest.web_ui?.title || uiTarget.manifest.name}>
            <div class="stack tight">
              <small class="muted">插件当前已停止，启动后即可打开界面。</small>
              <Failure error={uiAction.error} />
              <div class="row">
                <Button
                  kind="primary"
                  icon={<Play />}
                  busy={uiAction.busy}
                  disabled={!inv?.available}
                  onClick={() => void uiAction.run(async () => {
                    await pluginControl(uiTarget.id, 'start')
                    await refreshAll()
                  }, `${uiTarget.manifest.name} 已启动`)}
                >
                  启动
                </Button>
              </div>
            </div>
          </Card>
        ) : (
          <Card title="插件界面不可用">
            <small class="muted">未找到该插件，或该插件未提供可打开的界面。</small>
          </Card>
        )}
      </div>
    )
  }

  return (
    <div
      class={`stack rpkg ${pageDragging ? 'drop-target-over' : ''}`}
      onDragEnter={(e) => {
        if (!e.dataTransfer?.types?.includes('Files') || dialog) return
        pageDragDepth.current += 1
        setPageDragging(true)
      }}
      onDragOver={(e) => {
        if (!e.dataTransfer?.types?.includes('Files') || dialog) return
        e.preventDefault()
      }}
      onDragLeave={() => {
        if (pageDragDepth.current <= 0) return
        pageDragDepth.current -= 1
        if (pageDragDepth.current === 0) setPageDragging(false)
      }}
      onDrop={(e) => {
        if (!e.dataTransfer?.types?.includes('Files') || dialog) return
        e.preventDefault()
        pageDragDepth.current = 0
        setPageDragging(false)
        const dropped = e.dataTransfer?.files?.[0]
        if (dropped) setDialog({ kind: 'import', file: dropped })
      }}
    >
      <div class="rpkg-topbar">
        <div class="tabs rpkg-tabs" role="group" aria-label="插件视图">
          <Selection value={view} />
          <button
            type="button"
            aria-pressed={view === 'installed'}
            onClick={() => setView('installed')}
          >
            {inv ? `已安装 (${items.length})` : '已安装'}
            {updatableCount > 0 && <Badge tone="amber">{updatableCount} 可更新</Badge>}
          </button>
          <button
            type="button"
            aria-pressed={view === 'market'}
            onClick={() => setView('market')}
          >
            探索市场
          </button>
        </div>

        <div class="rpkg-topbar-actions">
          {view === 'installed' && hasMarketPlugins && (
            <Button
              icon={<RefreshCw />}
              busy={checkUpdateAction.busy}
              onClick={handleCheckUpdates}
            >
              检查更新
            </Button>
          )}
          {showUSBButton && (
            <Button icon={<HardDrive />} onClick={() => setDialog({ kind: 'usb' })}>
              USB 存储
              {usbStatus?.bound_volume_id && (
                <Badge tone={usbStatus.active_volume ? 'green' : 'amber'}>
                  {usbStatus.active_volume ? '已绑定' : '未接入'}
                </Badge>
              )}
            </Button>
          )}
          <Button kind="primary" icon={<FileUp />} onClick={() => setDialog({ kind: 'import' })}>
            导入插件
          </Button>
        </div>
      </div>

      {inv && !inv.available && (
        <div class="hint amber rpkg-slim-hint"><small>{inv.reason || '插件功能暂未就绪'}</small></div>
      )}
      {view === 'installed' && !!inv?.quarantined && (
        <div class="hint amber rpkg-slim-hint"><small>已自动隔离 {inv.quarantined} 条异常记录。</small></div>
      )}
      {view === 'installed' && checkUpdateAction.error && (
        <Failure error={checkUpdateAction.error} />
      )}

      {view === 'installed' ? (
        <>
          {orphanRuntimeHint && boxItem && (boxItem.depended_by?.length ?? 0) === 0 && (
            <div class="hint amber rpkg-banner" role="status">
              <div class="rpkg-banner-copy">
                <small>
                  官方公共组件 zteplus-box 已无依赖插件，卸载可释放{' '}
                  {boxItem.disk_bytes ? bytes(boxItem.disk_bytes) : '约 2.8 MiB'} 闪存空间。
                </small>
              </div>
              <div class="row wrap rpkg-gap-xs">
                <Button kind="danger" class="inline-btn" busy={hintBusy} onClick={() => void removeOrphanBox()}>
                  一键卸载
                </Button>
                <Button kind="ghost" class="inline-btn" disabled={hintBusy} onClick={() => setOrphanRuntimeHint(false)}>
                  暂不
                </Button>
              </div>
            </div>
          )}
          {runtimeRestartIds.length > 0 && (
            <div class="hint blue rpkg-banner" role="status">
              <div class="rpkg-banner-copy">
                <small>
                  官方公共组件已更新，建议重启{' '}
                  {runtimeRestartIds.map((id) => items.find((i) => i.id === id)?.manifest.name || id).join('、')}
                  以使用新版组件。
                </small>
              </div>
              <div class="row wrap rpkg-gap-xs">
                <Button kind="primary" class="inline-btn" busy={hintBusy} onClick={() => void restartDependentPlugins()}>
                  一键重启
                </Button>
                <Button kind="ghost" class="inline-btn" disabled={hintBusy} onClick={() => setRuntimeRestartIds([])}>
                  忽略
                </Button>
              </div>
            </div>
          )}
          {recipes.length > 0 && (
            <Card
              title={`待恢复的插件配置配方 (${recipes.length})`}
              side={
                <Button
                  kind="ghost"
                  class="inline-btn"
                  busy={recipeBusyId === '__clear__'}
                  disabled={recipeAction.busy}
                  onClick={() => {
                    setRecipeBusyId('__clear__')
                    void recipeAction.run(async () => {
                      try {
                        await clearBackupPluginRecipes()
                        await recipesSource.reload()
                      } finally {
                        setRecipeBusyId('')
                      }
                    }, '已忽略全部待恢复配方')
                  }}
                >
                  忽略全部
                </Button>
              }
            >
              <div class="stack tight">
                <small class="muted">备份恢复不会自动联网下载插件；请先安装对应插件，再一键应用配置（不会覆盖本机密钥）</small>
                <Failure error={recipeAction.error} />
                {recipes.map((r) => {
                  const installed = items.some((i) => i.id === r.id)
                  return (
                    <div class="inset row wrap between rpkg-gap-sm" key={r.id}>
                      <div class="stack tight" style={{ gap: '2px', minWidth: 0 }}>
                        <div class="row wrap rpkg-gap-xs">
                          <b>{r.name || r.id}</b>
                          <span class="rpkg-ver">v{r.version}</span>
                          <Badge tone="muted">{r.kind}</Badge>
                          {r.storage_location === 'usb' && <Badge tone="teal">USB 存储</Badge>}
                        </div>
                        {r.market_repo && <small class="muted">{r.market_repo}</small>}
                      </div>
                      {installed ? (
                        <Button
                          kind="primary"
                          busy={recipeBusyId === r.id}
                          disabled={recipeAction.busy || !inv?.available}
                          onClick={() => {
                            setRecipeBusyId(r.id)
                            void recipeAction.run(async () => {
                              try {
                                await applyBackupPluginRecipe(r.id)
                                await Promise.all([source.reload(), recipesSource.reload(), reloadConsole()])
                              } finally {
                                setRecipeBusyId('')
                              }
                            }, `已应用 ${r.name || r.id} 的配置配方`)
                          }}
                        >
                          应用配置
                        </Button>
                      ) : r.market_repo ? (
                        <Button
                          icon={<Store />}
                          disabled={recipeAction.busy}
                          onClick={() => setDialog({ kind: 'market-release', repo: r.market_repo! })}
                        >
                          市场安装
                        </Button>
                      ) : (
                        <Button
                          icon={<FileUp />}
                          disabled={recipeAction.busy}
                          onClick={() => setDialog({ kind: 'import' })}
                        >
                          导入安装包
                        </Button>
                      )}
                    </div>
                  )
                })}
              </div>
            </Card>
          )}
          {source.error && <Failure error={source.error} retry={source.reload} />}
          {!inv && !source.error ? (
            <div class="empty"><Loader /></div>
          ) : inv && items.length === 0 && !inv.available ? (
            <div class="card rpkg-empty">
              <Package />
              <b>插件暂未就绪</b>
              <small>{inv.reason || '正在等待主程序完成启动或升级确认，请稍候自动刷新。'}</small>
            </div>
          ) : inv && items.length === 0 ? (
            <div class="card rpkg-empty">
              <Package />
              <b>还没有安装插件</b>
              <small>可前往社区市场按热度浏览安装，或拖拽 / 导入本地 .rpkg 插件包。</small>
              <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
                <Button kind="primary" onClick={() => setView('market')}>探索市场</Button>
                <Button icon={<FileUp />} onClick={() => setDialog({ kind: 'import' })}>导入插件</Button>
              </div>
            </div>
          ) : (
            <div class="rpkg-grid">
              {items.map((item) => (
                <PluginCard
                  key={item.id}
                  item={item}
                  available={!!inv?.available}
                  hasBoxInstalled={hasBoxInstalled}
                  onOpenDialog={setDialog}
                  onRemoved={handlePluginRemoved}
                  reload={refreshAll}
                />
              ))}
            </div>
          )}
        </>
      ) : (
        <Marketplace
          installedItems={items}
          releaseStats={releaseStats}
          onReleaseLoaded={handleReleaseLoaded}
          onInstalled={refreshAfterInstall}
          onOpenImport={() => setDialog({ kind: 'import' })}
        />
      )}

      {dialog?.kind === 'import' && (
        <ImportModal
          close={() => setDialog(undefined)}
          items={items}
          reload={refreshAfterInstall}
          initialFile={dialog.file}
          usbStatus={usbStatus}
          onOpenMarketRepo={(repo, preferredVariant) => setDialog({ kind: 'market-release', repo, preferredVariant })}
        />
      )}
      {dialog?.kind === 'config' && <ConfigModal item={dialog.item} close={() => setDialog(undefined)} reload={refreshAll} />}
      {dialog?.kind === 'logs' && <LogsModal item={dialog.item} close={() => setDialog(undefined)} />}
      {dialog?.kind === 'usb' && (
        <USBStorageModal close={() => setDialog(undefined)} usb={usbStatus} adoptUSB={usbSource.adopt} refreshError={usbSource.error || source.error} usbInfo={usbInfo} items={items} reload={refreshAll} />
      )}
      {dialog?.kind === 'market-release' && (
        <ReleaseModal
          repo={dialog.repo}
          preferredVariant={dialog.preferredVariant}
          forceRefresh={dialog.forceRefresh}
          installed={items.find((i) => i.market_repo?.toLowerCase() === dialog.repo.toLowerCase())}
          runtimeStorage={boxItem?.storage_location}
          close={() => setDialog(undefined)}
          onInstalled={refreshAfterInstall}
          onOpenImport={() => setDialog({ kind: 'import' })}
          onReleaseLoaded={handleReleaseLoaded}
          onSwitchRepo={(nextRepo) => setDialog({ kind: 'market-release', repo: nextRepo, preferredVariant: 'shared' })}
        />
      )}
    </div>
  )
}
