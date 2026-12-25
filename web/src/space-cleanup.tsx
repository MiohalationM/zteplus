import { useCallback, useEffect, useState } from 'preact/hooks'
import { HardDrive, RefreshCw, Trash2 } from 'lucide-preact'
import { api } from './api'
import {
  canSwitchToLightVariant,
  OFFICIAL_RUNTIME_ID,
  type PluginInventory,
  type PluginItem,
  type StorageTarget,
} from './rpkg'
import { clearPluginRollback, pluginControl } from './rpkg-api'
import { Badge, Button, bytes, Failure, useConsole } from './ui'

type UpdateBackupInfo = {
  pending?: boolean
  backup?: { exists: boolean; size: number; version?: string }
}

export function SpaceCleanupPanel({
  targetStorage = 'internal',
  freeBytes,
  onFreed,
  onRetry,
  onSwitchLight,
  retryLabel = '重试安装',
}: {
  targetStorage?: StorageTarget
  freeBytes?: number
  onFreed?: () => Promise<void> | void
  onRetry?: () => void
  onSwitchLight?: (repo: string) => void
  retryLabel?: string
}) {
  const { notify, reload: reloadConsole, status } = useConsole()
  const [updateInfo, setUpdateInfo] = useState<UpdateBackupInfo>()
  const [items, setItems] = useState<PluginItem[]>([])
  const [loading, setLoading] = useState(true)
  const [busyKey, setBusyKey] = useState('')
  const [confirmRemoveId, setConfirmRemoveId] = useState('')
  const [error, setError] = useState('')
  const [freedAny, setFreedAny] = useState(false)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [upd, inv] = await Promise.all([
        api<UpdateBackupInfo>('/system/update').catch(() => undefined),
        api<PluginInventory>('/rpkg').catch(() => undefined),
      ])
      if (upd) setUpdateInfo(upd)
      if (inv?.items) setItems(inv.items)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  async function runCleanup(key: string, task: () => Promise<string>) {
    if (busyKey) return
    setBusyKey(key)
    setError('')
    try {
      const msg = await task()
      setFreedAny(true)
      setConfirmRemoveId('')
      await Promise.all([refresh(), reloadConsole?.(), Promise.resolve(onFreed?.())])
      notify(msg, 'ok')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusyKey('')
    }
  }

  const isUsb = targetStorage === 'usb'
  const hasBoxInstalled = items.some((i) => i.id === OFFICIAL_RUNTIME_ID)
  const rollbackItems = items.filter((i) => {
    const itemIsUsb = i.storage_location === 'usb'
    if (isUsb) {
      return itemIsUsb && (i.rollback_available || (i.prev_bytes ?? 0) > 0)
    }
    if (itemIsUsb) return (i.internal_prev_bytes ?? 0) > 0
    return i.rollback_available || (i.prev_bytes ?? 0) > 0
  })
  const sortedItems = items
    .filter((i) => (isUsb ? i.storage_location === 'usb' : i.storage_location !== 'usb'))
    .slice()
    .sort((a, b) => (b.disk_bytes ?? 0) - (a.disk_bytes ?? 0))
  const hasBackup = !isUsb && !!updateInfo?.backup?.exists
  const liveFree = freeBytes ?? (isUsb ? undefined : status?.storage?.plugin_free_bytes)
  const hasAnyRow = hasBackup || rollbackItems.length > 0 || sortedItems.length > 0
  const heading = isUsb ? '快速释放 USB 空间' : '快速释放闪存空间'

  return (
    <div class="inset space-cleanup" role="region" aria-label={heading}>
      <div class="row wrap between rpkg-gap-xs">
        <div class="row rpkg-gap-xs">
          <HardDrive size={15} class="amber" />
          <b>{heading}</b>
          {typeof liveFree === 'number' && liveFree >= 0 && (
            <small class="muted">当前剩余 {bytes(liveFree)}</small>
          )}
        </div>
        <div class="row rpkg-gap-xs">
          {freedAny && onRetry && (
            <Button kind="primary" class="inline-btn" disabled={!!busyKey} onClick={onRetry}>
              {retryLabel}
            </Button>
          )}
          <Button
            kind="ghost"
            class="inline-btn"
            icon={<RefreshCw size={13} />}
            disabled={loading || !!busyKey}
            onClick={() => void refresh()}
          >
            刷新
          </Button>
        </div>
      </div>

      <Failure error={error} />

      {loading && !hasAnyRow ? (
        <small class="muted">正在扫描可清理项…</small>
      ) : !hasAnyRow ? (
        <small class="muted">未找到可释放的主程序备份或已安装插件。</small>
      ) : (
        <div class="space-cleanup-list">
          {hasBackup && (
            <div class="space-cleanup-row">
              <div class="space-cleanup-info">
                <b>主程序旧版备份</b>
                <small class="muted">
                  {[
                    updateInfo?.backup?.version ? `v${updateInfo.backup.version}` : '',
                    updateInfo?.backup?.size ? bytes(updateInfo.backup.size) : '',
                    updateInfo?.pending ? '待确认升级中暂不可清理' : '',
                  ].filter(Boolean).join(' · ')}
                </small>
              </div>
              <Button
                class="inline-btn"
                busy={busyKey === 'sys-backup'}
                disabled={!!busyKey || !!updateInfo?.pending}
                onClick={() =>
                  void runCleanup('sys-backup', async () => {
                    await api('/system/update/backup', 'DELETE')
                    return updateInfo?.backup?.size
                      ? `已清理主程序旧版备份，释放 ${bytes(updateInfo.backup.size)}`
                      : '已清理主程序旧版备份'
                  })
                }
              >
                清理旧版备份
              </Button>
            </div>
          )}

          {rollbackItems.map((item) => {
            const rbBytes = !isUsb && item.storage_location === 'usb' ? (item.internal_prev_bytes ?? 0) : (item.prev_bytes ?? 0)
            return (
              <div class="space-cleanup-row" key={`rb-${item.id}`}>
                <div class="space-cleanup-info">
                  <div class="row wrap rpkg-gap-xs">
                    <b>{item.manifest.name}</b>
                    <Badge tone="muted">回滚备份</Badge>
                  </div>
                  <small class="muted">
                    {[
                      item.previous_version ? `旧版 v${item.previous_version}` : '',
                      rbBytes > 0 ? bytes(rbBytes) : '保留回滚文件',
                    ].filter(Boolean).join(' · ')}
                  </small>
                </div>
                <Button
                  class="inline-btn"
                  busy={busyKey === `rb:${item.id}`}
                  disabled={!!busyKey}
                  onClick={() =>
                    void runCleanup(`rb:${item.id}`, async () => {
                      const res = await clearPluginRollback(item.id)
                      return res.freed_bytes > 0
                        ? `已清理 ${item.manifest.name} 回滚备份，释放 ${bytes(res.freed_bytes)}`
                        : `已清理 ${item.manifest.name} 回滚备份`
                    })
                  }
                >
                  清理回滚备份
                </Button>
              </div>
            )
          })}

          {sortedItems.length > 0 && (
            <div class="space-cleanup-sub">
              <small class="muted">已安装插件</small>
              {sortedItems.map((item) => {
                const depCount = item.depended_by?.length ?? 0
                const canLight = !!onSwitchLight && canSwitchToLightVariant(item, hasBoxInstalled)
                const confirming = confirmRemoveId === item.id
                return (
                  <div class="space-cleanup-row" key={`pkg-${item.id}`}>
                    <div class="space-cleanup-info">
                      <div class="row wrap rpkg-gap-xs">
                        <b>{item.manifest.name}</b>
                        <span class="rpkg-ver">v{item.manifest.version}</span>
                        {depCount > 0 && <Badge tone="amber">被 {depCount} 个插件依赖</Badge>}
                      </div>
                      <small class="muted">
                        {[
                          (item.disk_bytes ?? 0) > 0 ? `占用 ${bytes(item.disk_bytes)}` : '占用未知',
                          item.storage_location === 'usb' ? 'USB 存储' : '内置闪存',
                        ].join(' · ')}
                      </small>
                    </div>
                    <div class="row wrap rpkg-gap-xs">
                      {canLight && item.market_repo && !confirming && (
                        <Button
                          class="inline-btn"
                          disabled={!!busyKey}
                          onClick={() => onSwitchLight(item.market_repo!)}
                        >
                          切轻量版
                        </Button>
                      )}
                      {confirming ? (
                        <>
                          <Button
                            kind="ghost"
                            class="inline-btn"
                            disabled={!!busyKey}
                            onClick={() => setConfirmRemoveId('')}
                          >
                            取消
                          </Button>
                          <Button
                            kind="danger"
                            class="inline-btn"
                            busy={busyKey === `rm:${item.id}`}
                            disabled={!!busyKey}
                            onClick={() =>
                              void runCleanup(`rm:${item.id}`, async () => {
                                await pluginControl(item.id, 'remove')
                                return `已卸载 ${item.manifest.name}`
                              })
                            }
                          >
                            确认卸载
                          </Button>
                        </>
                      ) : (
                        <Button
                          kind="ghost"
                          class="inline-btn red"
                          icon={<Trash2 size={13} />}
                          disabled={!!busyKey || depCount > 0}
                          title={depCount > 0 ? `仍被 ${item.depended_by!.join('、')} 依赖，请先卸载上层插件` : undefined}
                          onClick={() => setConfirmRemoveId(item.id)}
                        >
                          卸载
                        </Button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
