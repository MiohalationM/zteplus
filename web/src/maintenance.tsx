import { useEffect, useRef, useState } from 'preact/hooks'
import {
  CheckCircle2,
  Clock,
  Download,
  FileDown,
  LoaderCircle,
  RefreshCw,
  Stethoscope,
  Trash2,
  Upload,
} from 'lucide-preact'
import { api, useRemote, waitAndReload } from './api'
import { t } from './i18n'
import type { Status } from './model'
import {
  Badge,
  Button,
  Card,
  Confirm,
  CopyButton,
  Facts,
  Failure,
  Modal,
  Toggle,
  bytes,
  time,
  useAction,
  useConsole,
} from './ui'

type UpdateState = {
  pending: boolean
  previous_sha256?: string
  previous_version?: string
  target_sha256?: string
  target_version?: string
  applied_at?: string
  boot_attempts: number
  confirmed_at?: string
  last_rollback_reason?: string
}
type UpdateBackup = { path?: string; exists: boolean; size: number; sha256?: string; version?: string; mod_time?: string }
type UpdateCheck = {
  current_version: string
  current_build?: string
  manifest_url: string
  latest_version: string
  latest_build?: string
  published_at?: string
  notes?: string
  url?: string
  sha256?: string
  size?: number
  has_update: boolean
  comparison: number
  checked_at: string
}
type UpdateStatus = {
  version: string
  build: string
  package_path: string
  package_exists: boolean
  package_sha256?: string
  package_size: number
  backup?: UpdateBackup
  state: UpdateState
  pending: boolean
  last_check?: UpdateCheck
  manifest_url: string
  default_manifest_url?: string
  online_enabled?: boolean
  auto_check?: boolean
  reclaimable_bytes: number
}
type UpdatePreview = {
  source: string
  confirm: string
  expires_at: string
  version?: string
  build?: string
  published_at?: string
  notes?: string
  package_sha256: string
  package_size: number
  binary_sha256: string
  binary_size: number
  signed: boolean
  signature_state: string
  manifest_url?: string
  plugin_free_bytes: number
  plugin_free_after_bytes: number
  plugin_floor_bytes: number
  current_package_sha256?: string
  current_package_size?: number
}

function shortHash(value?: string) {
  if (!value) return '—'
  return `${value.slice(0, 16)}…`
}

function buildCommit(version?: string, build?: string) {
  const raw = (build || '').trim()
  if (!raw) return ''
  if (version && raw === version) return ''
  const plus = raw.indexOf('+')
  if (plus >= 0 && raw.slice(plus + 1)) return raw.slice(plus + 1)
  return raw
}

function manifestLabel(custom?: string) {
  const trimmed = (custom || '').trim()
  if (!trimmed) return '官方 GitHub Releases'
  try {
    return new URL(trimmed).host
  } catch {
    return trimmed
  }
}

function ShortHash({ value, label = '复制 SHA-256' }: { value?: string; label?: string }) {
  if (!value) return <span>—</span>
  return (
    <span class="copy-wrap">
      <code class="hash-short" title={value}>{shortHash(value)}</code>
      <CopyButton value={value} label={label} />
    </span>
  )
}

type DoctorCheck = {
  id: string
  label: string
  status: 'ok' | 'warn' | 'fail'
  summary: string
  detail?: string
  suggestion?: string
  latency_ms?: number
}
type DoctorReport = {
  checked_at: string
  overall: 'ok' | 'warn' | 'fail'
  duration_ms: number
  checks: DoctorCheck[]
}
type DiagBundle = {
  filename: string
  generated_at: string
  size_bytes: number
  redacted_fields: string[]
  content: string
}

function doctorTone(status: 'ok' | 'warn' | 'fail') {
  return status === 'ok' ? 'green' : status === 'warn' ? 'amber' : 'red'
}

export function UpdateCard() {
  const { status } = useConsole()
  const remote = useRemote<UpdateStatus>('/system/update', 0)
  const action = useAction()
  const modalAction = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [sourceInput, setSourceInput] = useState('')
  const [check, setCheck] = useState<UpdateCheck>()
  const [preview, setPreview] = useState<UpdatePreview>()
  const [file, setFile] = useState<File>()
  const [bgChecking, setBgChecking] = useState(false)
  const [restarting, setRestarting] = useState(false)
  const [dialog, setDialog] = useState<'offline' | 'confirm' | 'source' | 'rollback' | 'cleanup'>()
  const mounted = useRef(true)
  const autoChecked = useRef(false)
  const prevStatusPending = useRef(status.update_pending)
  const data = remote.data

  useEffect(() => () => {
    mounted.current = false
  }, [])

  useEffect(() => {
    if (prevStatusPending.current !== status.update_pending) {
      prevStatusPending.current = status.update_pending
      void remote.reload()
    }
  }, [status.update_pending])

  function runOp(op: string, task: () => Promise<unknown>, message?: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  function closeDialog() {
    if (action.busy || modalAction.busy) return
    modalAction.clear()
    if (dialog === 'offline' || dialog === 'confirm') {
      setPreview(undefined)
      setFile(undefined)
    }
    setDialog(undefined)
  }

  function openRollback() {
    modalAction.clear()
    setDialog('rollback')
  }

  useEffect(() => {
    if (data?.last_check && !check) setCheck(data.last_check)
    if (data && data.online_enabled === false && check) setCheck(undefined)
  }, [data?.last_check, data?.online_enabled])

  useEffect(() => {
    if (!data || autoChecked.current) return
    const isPending = !!data.pending || !!data.state?.pending || !!status.update_pending
    const isOnline = data.online_enabled !== false
    if (!isOnline || isPending || data.last_check) return
    autoChecked.current = true
    setBgChecking(true)
    void api<UpdateCheck>('/system/update/check', 'POST', { manifest_url: (data.manifest_url || '').trim() })
      .then((result) => {
        if (!mounted.current) return
        setCheck(result)
        void remote.reload()
      })
      .catch(() => {
        /* non-blocking silent fallback when offline or manifest is unreachable */
      })
      .finally(() => {
        if (mounted.current) setBgChecking(false)
      })
  }, [data?.online_enabled, data?.pending, data?.state?.pending, data?.last_check, data?.manifest_url, status.update_pending])

  async function reloadAll() {
    await remote.reload()
  }

  async function saveUpdateSettings(patch: { online_enabled?: boolean; auto_check?: boolean; manifest_url?: string }) {
    const next = await api<UpdateStatus>('/system/update', 'PATCH', patch)
    if (next.online_enabled === false) {
      setCheck(undefined)
      setPreview(undefined)
    }
    await reloadAll()
  }

  async function runCheck(overrideURL?: string) {
    const targetURL = overrideURL !== undefined ? overrideURL : (data?.manifest_url || '').trim()
    const result = await api<UpdateCheck>('/system/update/check', 'POST', { manifest_url: targetURL })
    setCheck(result)
    setPreview(undefined)
    await reloadAll()
  }

  async function previewFetch() {
    const url = (data?.manifest_url || '').trim() || check?.manifest_url || ''
    const result = await api<UpdatePreview>('/system/update/preview', 'POST', { action: 'fetch', manifest_url: url })
    setPreview(result)
    modalAction.clear()
    setDialog('confirm')
  }

  async function previewUpload(picked?: File) {
    const target = picked || file
    if (!target) throw new Error('请选择 .xz 升级包')
    if (target.size > 5 * 1024 * 1024) throw new Error('升级包不能超过 5 MiB')
    const form = new FormData()
    form.append('package', target)
    const result = await api<UpdatePreview>('/system/update/preview', 'POST', form)
    setPreview(result)
  }

  async function applyUpdate() {
    if (!preview) return
    await api('/system/update/apply', 'POST', { confirm: preview.confirm })
    setPreview(undefined)
    setDialog(undefined)
    setRestarting(true)
    waitAndReload(3000)
  }

  async function rollbackUpdate() {
    await api('/system/update/rollback', 'POST', { reason: '用户手动回退' })
    setDialog(undefined)
    setRestarting(true)
    waitAndReload(3000)
  }

  async function deleteBackup() {
    await api('/system/update/backup', 'DELETE')
    await reloadAll()
  }

  const pending = !!data?.pending || !!data?.state?.pending
  const onlineEnabled = data?.online_enabled !== false
  const autoCheck = onlineEnabled && data?.auto_check !== false
  const defaultManifest = data?.default_manifest_url || 'https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json'
  const version = data?.version || status.version
  const commit = buildCommit(version, data?.build || status.build)
  const badgeTone = pending || check?.has_update ? 'amber' : 'green'
  const badgeLabel = pending
    ? '待确认'
    : check?.has_update
      ? `新版本 ${check.latest_version}`
      : `v${version}`

  return (
    <Card
      class="span"
      title={
        <>
          <RefreshCw class="blue" />
          版本更新与回退
        </>
      }
      side={<Badge tone={badgeTone}>{badgeLabel}</Badge>}
    >
      <Failure error={remote.error} retry={remote.reload} />
      {restarting && (
        <div class="hint amber" role="status">
          <b>正在重启以切换版本，请稍候…</b> 检测到服务恢复后页面会自动刷新。
        </div>
      )}
      {data && (
        <>
          {pending && (
            <div class="stack tight inset" role="status">
              <div class="row wrap between">
                <b>待确认版本详情</b>
                <Badge tone="amber">待确认</Badge>
              </div>
              <Facts
                rows={[
                  ['目标版本', data.state.target_version || '未知版本'],
                  ['目标包校验', <ShortHash value={data.state.target_sha256} />],
                  ['应用时间', time(data.state.applied_at)],
                  ['启动次数', data.state.boot_attempts],
                  ...(data.state.last_rollback_reason
                    ? ([['上次回退原因', data.state.last_rollback_reason]] as [string, string][])
                    : []),
                ]}
              />
              <small class="muted">请在页面顶部横幅中确认保留新版本或立即回退旧版。</small>
            </div>
          )}

          <div class="update-hero">
            <div class="stack tight">
              <div class="row wrap">
                <b class="update-ver">v{version}</b>
                {commit && <code class="commit-tag">{commit}</code>}
              </div>
              <small>
                {data.package_exists ? `当前安装包 ${bytes(data.package_size)}` : '未找到 zteplus.xz'}
              </small>
            </div>
            <div class="actions">
              {onlineEnabled && check?.has_update && (
                <Button
                  kind="primary"
                  icon={<Download />}
                  busy={busyOp === 'fetch'}
                  disabled={action.busy}
                  onClick={() => runOp('fetch', previewFetch)}
                >
                  下载新版本
                </Button>
              )}
              <Button
                icon={<RefreshCw />}
                busy={busyOp === 'check' || bgChecking}
                disabled={action.busy || bgChecking || !onlineEnabled}
                onClick={() => runOp('check', () => runCheck())}
              >
                检查更新
              </Button>
              <Button
                icon={<Upload />}
                disabled={action.busy}
                onClick={() => {
                  setPreview(undefined)
                  setFile(undefined)
                  modalAction.clear()
                  setDialog('offline')
                }}
              >
                离线升级包
              </Button>
              {data.backup?.exists && (
                <>
                  {!pending && (
                    <Button disabled={action.busy} onClick={openRollback}>
                      回退版本
                    </Button>
                  )}
                  <Button
                    kind="ghost"
                    class="red"
                    icon={<Trash2 />}
                    disabled={action.busy || pending}
                    onClick={() => setDialog('cleanup')}
                  >
                    清理备份
                  </Button>
                </>
              )}
            </div>
          </div>

          {onlineEnabled && check && (
            <div class="stack tight inset" role="status">
              <div class="row wrap between">
                <div class="row wrap">
                  <b>最新版本：{check.latest_version}</b>
                  <Badge tone={check.has_update ? 'amber' : 'green'}>
                    {check.has_update ? '发现新版本' : check.comparison === 0 ? '已是最新' : '当前版本较新'}
                  </Badge>
                </div>
                <small>
                  检查于 {time(check.checked_at)}
                  {check.size ? ` · ${bytes(check.size)}` : ''}
                </small>
              </div>
              {check.sha256 && <small>安装包校验：<ShortHash value={check.sha256} /></small>}
              {check.notes && <p>{check.notes}</p>}
            </div>
          )}

          <div class="update-grid">
            <div class="stack tight">
              <Toggle
                label="启用在线更新（GitHub Releases）"
                checked={onlineEnabled}
                disabled={action.busy}
                onChange={(e) =>
                  runOp(
                    'settings',
                    () => saveUpdateSettings({ online_enabled: e.currentTarget.checked }),
                    e.currentTarget.checked ? '已开启在线更新' : '已关闭在线更新，不再联网检查',
                  )
                }
              />
              <Toggle
                label="每日定时检查新版本（仅提示，永不自动安装）"
                checked={autoCheck}
                disabled={action.busy || !onlineEnabled}
                onChange={(e) =>
                  runOp(
                    'settings',
                    () => saveUpdateSettings({ auto_check: e.currentTarget.checked }),
                    e.currentTarget.checked ? '已开启每日检查新版本' : '已关闭定时检查',
                  )
                }
              />
              <small>
                {!onlineEnabled
                  ? '已彻底关闭联网检测与下载，仅保留「离线升级包」手动更新。'
                  : autoCheck
                    ? '每天仅在内存中轻量检查一次并展示提示，下载与安装始终由你手动确认。'
                    : '已关闭定时检查，仅在你点击「检查更新」时联网查询。'}
              </small>
            </div>
            <div class="update-meta">
              <Facts
                rows={[
                  [
                    '更新源',
                    <span class="update-source-val">
                      <span class="truncate">{manifestLabel(data.manifest_url)}</span>
                      <Button
                        kind="ghost"
                        class="inline-btn"
                        disabled={action.busy}
                        onClick={() => {
                          setSourceInput(data.manifest_url || '')
                          modalAction.clear()
                          setDialog('source')
                        }}
                      >
                        修改
                      </Button>
                    </span>,
                  ],
                  ['安装包校验', <ShortHash value={data.package_sha256} />],
                  [
                    '旧版备份',
                    data.backup?.exists
                      ? `${data.backup.version || '上一版本'} · ${bytes(data.backup.size)}`
                      : '暂无旧版备份',
                  ],
                ]}
              />
            </div>
          </div>

          <details class="disclosure">
            <summary>想升级中兴官方固件？</summary>
            <div class="stack tight" style="margin-top:8px">
              <small class="muted">
                这里升级的是 ZTEPlus 控制台；已关闭的后台静默更新不会影响你去原厂管理页手动升级中兴官方固件。
              </small>
              <small class="muted">
                <b>推荐做法：</b>① 先在下方导出一次 <code>.zteplus</code> 配置 → ② 在 <b>ZTEPlus 工具箱</b>点「仅卸载面板（保留 SSH）」（<b>切勿点「彻底恢复原厂」</b>，会删掉 SSH）→ ③ 去原厂管理页手动升级 → ④ 升完用工具箱补存新版冷备并装回 ZTEPlus。
              </small>
              <small class="muted">
                <b>如果已经在原厂后台直接点了升级：</b>通常不会伤网（<code>/Plugin</code> 与 SSH 独立分区保留，若新固件暂不兼容，ZTEPlus 会自动安全退出恢复原厂直连）。升级完成后打开 <b>ZTEPlus 工具箱</b>体检并补存一份新版备份即可；若曾开启 AI 调整原厂设置，固件号变化后会自动锁定，重新核验新版备份即可继续使用。
              </small>
            </div>
          </details>

          <Failure error={action.error} />

          {(dialog === 'offline' || dialog === 'confirm') && (
            <Modal
              title={preview ? `确认升级：${preview.version || '离线升级包'}` : '上传本地离线升级包'}
              close={closeDialog}
              busy={modalAction.busy}
            >
              {!preview ? (
                <div class="stack">
                  <label>
                    选择 zteplus.xz（最大 5 MiB，选定后自动上传校验）
                    <input
                      type="file"
                      accept=".xz"
                      disabled={modalAction.busy}
                      onChange={(e) => {
                        const picked = e.currentTarget.files?.[0]
                        setFile(picked)
                        modalAction.clear()
                        if (picked) void modalAction.run(() => previewUpload(picked))
                      }}
                    />
                  </label>
                  {modalAction.busy && (
                    <div class="hint dns-info" role="status">
                      <LoaderCircle class="spin blue" />
                      <span>正在上传并校验升级包…</span>
                    </div>
                  )}
                  <small>选定文件后将自动在内存临时区解压、核对完整性并校验内嵌 Ed25519 签名，确认前不会改动存储区。</small>
                  <Failure error={modalAction.error} />
                  <div class="actions">
                    <Button disabled={modalAction.busy} onClick={closeDialog}>
                      取消
                    </Button>
                    {file && !modalAction.busy && modalAction.error && (
                      <Button
                        kind="primary"
                        icon={<Upload />}
                        onClick={() => void modalAction.run(() => previewUpload())}
                      >
                        重新校验
                      </Button>
                    )}
                  </div>
                </div>
              ) : (
                <div class="stack">
                  <div class="row wrap between">
                    <b>{preview.source === 'fetch' ? '在线升级包校验通过' : '离线升级包校验通过'}</b>
                    <Badge tone={preview.signed ? 'green' : 'muted'}>
                      {preview.signed ? '已验签' : '未签名'}
                    </Badge>
                  </div>
                  <Facts
                    rows={[
                      ['目标版本', preview.version || '离线升级包'],
                      ['压缩包大小', bytes(preview.package_size)],
                      ['解压后程序', bytes(preview.binary_size)],
                      ['签名状态', preview.signature_state === 'verified' ? 'Ed25519 签名验证通过' : '未包含官方签名'],
                      ['升级后可用空间', `${bytes(preview.plugin_free_after_bytes)}（底线 ${bytes(preview.plugin_floor_bytes)}）`],
                      ['安装包校验', <ShortHash value={preview.package_sha256} label="复制安装包 SHA-256" />],
                      ['程序校验', <ShortHash value={preview.binary_sha256} label="复制程序 SHA-256" />],
                      ['确认有效至', time(preview.expires_at)],
                    ]}
                  />
                  {preview.notes && <p>{preview.notes}</p>}
                  <small class="amber">
                    确认后将先备份当前版本再重启服务（网络短暂中断数秒）；若新版本启动后 30 秒内异常退出将自动回退。
                  </small>
                  <Failure error={modalAction.error} />
                  <div class="actions">
                    {dialog === 'offline' ? (
                      <Button
                        disabled={modalAction.busy}
                        onClick={() => {
                          setPreview(undefined)
                          setFile(undefined)
                          modalAction.clear()
                        }}
                      >
                        重新选择
                      </Button>
                    ) : (
                      <Button disabled={modalAction.busy} onClick={closeDialog}>
                        取消
                      </Button>
                    )}
                    <Button
                      kind="primary"
                      icon={<CheckCircle2 />}
                      busy={modalAction.busy}
                      onClick={() => void modalAction.run(applyUpdate)}
                    >
                      确认升级并重启
                    </Button>
                  </div>
                </div>
              )}
            </Modal>
          )}

          {dialog === 'source' && (
            <Modal title="自定义更新源" close={closeDialog} busy={modalAction.busy}>
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  const nextURL = sourceInput.trim()
                  void modalAction.run(
                    () => saveUpdateSettings({ manifest_url: nextURL }),
                    '更新源地址已保存',
                    () => {
                      setDialog(undefined)
                      if (onlineEnabled) runOp('check', () => runCheck(nextURL))
                    },
                  )
                }}
              >
                <label>
                  更新地址（HTTPS，留空使用官方 GitHub Releases）
                  <input
                    value={sourceInput}
                    onInput={(e) => setSourceInput(e.currentTarget.value)}
                    placeholder={defaultManifest}
                    spellcheck={false}
                    disabled={modalAction.busy}
                  />
                </label>
                <small>仅读取版本更新地址与校验值，绝不自动安装；也可填写自建镜像地址。</small>
                <Failure error={modalAction.error} />
                <div class="actions">
                  {!!data.manifest_url && (
                    <Button
                      disabled={modalAction.busy}
                      onClick={() =>
                        void modalAction.run(
                          () => saveUpdateSettings({ manifest_url: '' }),
                          '已恢复官方 GitHub 地址',
                          () => {
                            setDialog(undefined)
                            if (onlineEnabled) runOp('check', () => runCheck(''))
                          },
                        )
                      }
                    >
                      恢复默认
                    </Button>
                  )}
                  <Button type="submit" kind="primary" busy={modalAction.busy}>
                    保存更新源
                  </Button>
                </div>
              </form>
            </Modal>
          )}

          {dialog === 'rollback' && (
            <Modal title={t.updateRollbackTitle} close={closeDialog} busy={modalAction.busy} allowDuringUpdate>
              <p>{t.updateRollbackDesc}</p>
              <Failure error={modalAction.error} />
              <div class="actions" data-allow-during-update="true">
                <Button data-allow-during-update="true" disabled={modalAction.busy} onClick={closeDialog}>
                  {t.cancel}
                </Button>
                <Button
                  data-allow-during-update="true"
                  kind="danger"
                  busy={modalAction.busy}
                  onClick={() => void modalAction.run(rollbackUpdate, t.updateRollbackDone)}
                >
                  {t.confirm}
                </Button>
              </div>
            </Modal>
          )}
          {dialog === 'cleanup' && (
            <Confirm
              title="清理旧版备份"
              close={() => setDialog(undefined)}
              success="已释放备份空间"
              task={deleteBackup}
            >
              删除旧版本备份以释放存储空间。删除后将无法一键回退到上一版本。
            </Confirm>
          )}
        </>
      )}
    </Card>
  )
}

export function DiagnosticsCard() {
  const { status, reload } = useConsole()
  const action = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [syncedClock, setSyncedClock] = useState<Status['clock']>()
  const clock =
    syncedClock && (!status.clock?.time || Date.parse(syncedClock.time) > Date.parse(status.clock.time))
      ? syncedClock
      : status.clock
  const [report, setReport] = useState<DoctorReport>()
  const [bundle, setBundle] = useState<DiagBundle>()
  const [synced, setSynced] = useState(false)
  const suspect = !!clock?.suspect
  const clockBadge = suspect
    ? { tone: 'red', label: t.clockSuspect }
    : clock?.clamped && !clock.sntp_ok
      ? { tone: 'amber', label: t.clockUnsynced }
      : { tone: 'green', label: t.clockNormal }
  const cardBadge = report
    ? { tone: doctorTone(report.overall), label: t.doctorOverall[report.overall] || report.overall }
    : { tone: 'muted', label: '待体检' }

  useEffect(() => {
    if (syncedClock && status.clock?.time && Date.parse(status.clock.time) >= Date.parse(syncedClock.time)) {
      setSyncedClock(undefined)
    }
  }, [syncedClock, status.clock?.time])

  function runOp(op: string, task: () => Promise<unknown>, message: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  async function syncClock() {
    const res = await api<NonNullable<Status['clock']>>('/system/clock/sync', 'POST')
    setSyncedClock(res)
    setSynced(true)
    try {
      await reload()
    } finally {
      setSyncedClock(undefined)
    }
  }
  async function runDoctor() {
    const result = await api<DoctorReport>('/system/doctor', 'POST')
    setReport(result)
    return result
  }
  async function exportBundle() {
    const result = await api<DiagBundle>('/system/diagnostics/export', 'POST', { include_doctor: true })
    setBundle(result)
    const link = document.createElement('a')
    link.download = result.filename
    link.href = URL.createObjectURL(new Blob([result.content], { type: 'application/json' }))
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(link.href), 30000)
    return result
  }

  return (
    <Card
      class="span"
      title={
        <>
          <Stethoscope class="teal" />
          {t.doctorTitle}
        </>
      }
      side={<Badge tone={cardBadge.tone}>{cardBadge.label}</Badge>}
    >
      <div class="diag-bar inset">
        <div class="stack tight">
          <div class="row wrap">
            <b>{t.clock}</b>
            <code class="commit-tag">{clock ? time(clock.time) : '—'}</code>
            <Badge tone={clockBadge.tone}>{clockBadge.label}</Badge>
          </div>
          <small class="muted">{t.clockHint}</small>
          <small class="muted">导出将附带最新一键网络体检（需数秒），已自动剔除密码、订阅链接与设备 MAC/IP，全程在内存中生成。</small>
        </div>
        <div class="actions">
          <Button icon={<Clock />} busy={busyOp === 'clock'} disabled={action.busy} onClick={() => runOp('clock', syncClock, t.clockSynced)}>
            {t.clockSync}
          </Button>
          <Button kind="primary" icon={<Stethoscope />} busy={busyOp === 'doctor'} disabled={action.busy} onClick={() => runOp('doctor', runDoctor, t.doctorDone)}>
            {t.doctorRun}
          </Button>
          <Button icon={<FileDown />} busy={busyOp === 'export'} disabled={action.busy} onClick={() => runOp('export', exportBundle, t.diagExported)}>
            {t.diagExport}
          </Button>
        </div>
      </div>
      {clock?.error && <small class="amber">{clock.error}</small>}
      {synced && !suspect && <small class="green">{t.clockSynced}</small>}

      {report && (
        <div class="stack tight inset" role="status">
          <div class="row wrap between">
            <b>{t.doctorTitle}</b>
            <Badge tone={doctorTone(report.overall)}>{t.doctorOverall[report.overall] || report.overall}</Badge>
          </div>
          <small class="muted">
            {t.doctorCheckedAt} {time(report.checked_at)} · {t.doctorDuration} {report.duration_ms} ms
          </small>
          <div class="doctor-list">
            {report.checks.map((check) => (
              <div class="doctor-row" key={check.id}>
                <div class="shrink">
                  <b>{check.label}</b>
                  <small class="muted">{check.summary}</small>
                  {check.detail && <small class="muted truncate">{check.detail}</small>}
                  {check.suggestion && (
                    <small class="amber">
                      {t.doctorSuggestion}：{check.suggestion}
                    </small>
                  )}
                </div>
                <div class="doctor-meta">
                  <Badge tone={doctorTone(check.status)}>{t.doctorStatus[check.status] || check.status}</Badge>
                  {check.latency_ms != null && <small class="muted">{check.latency_ms} ms</small>}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <Failure error={action.error} />
      {bundle && (
        <div class="stack tight" role="status">
          <Facts
            rows={[
              [t.diagFile, bundle.filename],
              [t.diagSize, bytes(bundle.size_bytes)],
              [t.diagRedacted, bundle.redacted_fields.length],
            ]}
          />
          <small class="muted">{t.diagHint}</small>
        </div>
      )}
    </Card>
  )
}
