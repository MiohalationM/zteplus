import { api, uploadForm, type UploadProgress } from './api'
import {
  validateIconFile,
  validateUploadFile,
  type ActionResult,
  type BackupPluginRecipe,
  type ConfigPatch,
  type MarketAsset,
  type MarketProgress,
  type MarketRelease,
  type PluginItem,
  type RpkgReport,
  type StorageTarget,
  type USBStorageStatus,
} from './rpkg'

export type { MarketAsset, MarketProgress, MarketRelease, UploadProgress }

function makeUploadForm(pkg: File, storage: StorageTarget = 'internal'): FormData {
  validateUploadFile(pkg, storage)
  const form = new FormData()
  form.append('package', pkg, pkg.name)
  return form
}

function storageQuery(storage?: StorageTarget): string {
  if (storage === 'internal') return '?storage=internal'
  if (storage === 'usb') return '?storage=usb'
  return ''
}

export async function inspectPackage(
  pkg: File,
  onProgress?: (progress: UploadProgress) => void,
  storage?: StorageTarget,
): Promise<RpkgReport> {
  return uploadForm<RpkgReport>(`/rpkg/inspect${storageQuery(storage)}`, makeUploadForm(pkg, storage), onProgress)
}

export async function installPackage(
  pkg: File,
  onProgress?: (progress: UploadProgress) => void,
  storage?: StorageTarget,
): Promise<PluginItem> {
  return uploadForm<PluginItem>(`/rpkg/install${storageQuery(storage)}`, makeUploadForm(pkg, storage), onProgress)
}

export function fetchUSBStorage(): Promise<USBStorageStatus> {
  return api<USBStorageStatus>('/rpkg/usb')
}

export function bindUSBVolume(mountPoint: string): Promise<USBStorageStatus> {
  return api<USBStorageStatus>('/rpkg/usb/bind', 'POST', { mount_point: mountPoint })
}

export function ejectUSBVolume(): Promise<{ ok: boolean }> {
  return api<{ ok: boolean }>('/rpkg/usb/eject', 'POST', {})
}

export function unbindUSBVolume(): Promise<USBStorageStatus> {
  return api<USBStorageStatus>('/rpkg/usb/unbind', 'POST', {})
}

export function fetchBackupPluginRecipes(): Promise<{ recipes: BackupPluginRecipe[] }> {
  return api<{ recipes: BackupPluginRecipe[] }>('/system/backup/plugin-recipes')
}

export function applyBackupPluginRecipe(id: string): Promise<PluginItem> {
  return api<PluginItem>(`/system/backup/plugin-recipes/${encodeURIComponent(id)}/apply`, 'POST', {})
}

export function clearBackupPluginRecipes(): Promise<{ ok: boolean }> {
  return api<{ ok: boolean }>('/system/backup/plugin-recipes', 'DELETE')
}

export async function fetchPluginConfig(id: string): Promise<Record<string, string>> {
  const res = await api<{ config_files?: Record<string, string> }>(`/rpkg/${encodeURIComponent(id)}/config`)
  return res.config_files ?? {}
}

export async function configurePlugin(id: string, patch: ConfigPatch): Promise<PluginItem> {
  return api<PluginItem>(`/rpkg/${encodeURIComponent(id)}/config`, 'PUT', patch)
}

export async function uploadPluginIcon(id: string, file: File): Promise<PluginItem> {
  validateIconFile(file)
  const form = new FormData()
  form.append('icon', file, file.name)
  return api<PluginItem>(`/rpkg/${encodeURIComponent(id)}/icon`, 'PUT', form)
}

export async function deletePluginIcon(id: string): Promise<PluginItem> {
  return api<PluginItem>(`/rpkg/${encodeURIComponent(id)}/icon`, 'DELETE')
}

export async function pluginControl(
  id: string,
  action: 'start' | 'stop' | 'restart' | 'rollback' | 'remove',
): Promise<PluginItem | { ok: boolean }> {
  return api(`/rpkg/${encodeURIComponent(id)}/${action}`, 'POST', {})
}

export function clearPluginRollback(
  id: string,
): Promise<{ ok: boolean; id: string; freed_bytes: number; item?: PluginItem }> {
  return api(`/rpkg/${encodeURIComponent(id)}/rollback`, 'DELETE')
}

export async function fetchPluginLogs(id: string): Promise<string> {
  const res = await api<{ logs: string }>(`/rpkg/${encodeURIComponent(id)}/logs`)
  return res.logs ?? ''
}

export async function runCustomAction(id: string, actionId: string): Promise<ActionResult> {
  return api<ActionResult>(`/rpkg/${encodeURIComponent(id)}/action/${encodeURIComponent(actionId)}`, 'POST', {})
}

export type MarketSort = 'stars' | 'updated' | 'best'
export type MarketRepo = {
  full_name: string
  description: string
  stargazers_count: number
  forks_count?: number
  updated_at?: string
  pushed_at?: string
  topics?: string[]
  topics_known?: boolean
  html_url?: string
}

export function marketSearch(
  query: string,
  sort?: MarketSort,
  opts?: { signal?: AbortSignal; refresh?: boolean },
): Promise<MarketRepo[]> {
  const body: { query: string; sort?: MarketSort; refresh?: boolean } = { query }
  if (sort) body.sort = sort
  if (opts?.refresh) body.refresh = true
  return api<MarketRepo[]>('/rpkg/market', 'POST', body, opts?.signal ? { signal: opts.signal } : undefined)
}

export function marketRelease(
  repo: string,
  opts?: { signal?: AbortSignal; refresh?: boolean; includeRepo?: boolean },
): Promise<MarketRelease> {
  const body: { repo: string; refresh?: boolean; include_repo?: boolean } = { repo }
  if (opts?.refresh) body.refresh = true
  if (opts?.includeRepo) body.include_repo = true
  return api<MarketRelease>('/rpkg/market', 'POST', body, opts?.signal ? { signal: opts.signal } : undefined)
}

export function marketInstall(
  repo: string,
  pkgId: number,
  keyId = 0,
  opts?: { signal?: AbortSignal; opId?: string; storage?: StorageTarget },
): Promise<PluginItem> {
  const body: { repo: string; package: number; key: number; install: true; op_id?: string; storage?: StorageTarget } = {
    repo,
    package: pkgId,
    key: keyId,
    install: true,
  }
  if (opts?.opId) body.op_id = opts.opId
  if (opts?.storage === 'internal' || opts?.storage === 'usb') body.storage = opts.storage
  return api<PluginItem>(
    '/rpkg/market',
    'POST',
    body,
    { timeoutMs: 810_000, signal: opts?.signal },
  )
}

export type MarketCancelResult = {
  ok: boolean
  canceled: boolean
  status?: 'idle' | 'mismatch' | 'canceled' | 'installing' | 'done'
  op_id?: string
}

export function marketCancel(opId: string): Promise<MarketCancelResult> {
  const id = opId.trim()
  if (!id) {
    return Promise.reject(new Error('缺少当前下载操作标识'))
  }
  return api<MarketCancelResult>('/rpkg/market/cancel', 'POST', { op_id: id }, { timeoutMs: 5000 })
}

export function marketProgress(opts?: { signal?: AbortSignal }): Promise<MarketProgress> {
  return api<MarketProgress>(
    '/rpkg/market/progress',
    'GET',
    undefined,
    opts?.signal ? { timeoutMs: 4000, signal: opts.signal } : { timeoutMs: 4000 },
  )
}
