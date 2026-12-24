import { api, uploadForm, type UploadProgress } from './api'
import {
  validateIconFile,
  validateUploadFile,
  type ActionResult,
  type ConfigPatch,
  type MarketAsset,
  type MarketProgress,
  type MarketRelease,
  type PluginItem,
  type RpkgReport,
} from './rpkg'

export type { MarketAsset, MarketProgress, MarketRelease, UploadProgress }

function makeUploadForm(pkg: File): FormData {
  validateUploadFile(pkg)
  const form = new FormData()
  form.append('package', pkg, pkg.name)
  return form
}

export async function inspectPackage(
  pkg: File,
  onProgress?: (progress: UploadProgress) => void,
): Promise<RpkgReport> {
  return uploadForm<RpkgReport>('/rpkg/inspect', makeUploadForm(pkg), onProgress)
}

export async function installPackage(
  pkg: File,
  onProgress?: (progress: UploadProgress) => void,
): Promise<PluginItem> {
  return uploadForm<PluginItem>('/rpkg/install', makeUploadForm(pkg), onProgress)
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
  html_url?: string
}

export function marketSearch(query: string, sort?: MarketSort): Promise<MarketRepo[]> {
  return api<MarketRepo[]>('/rpkg/market', 'POST', sort ? { query, sort } : { query })
}

export function marketRelease(repo: string): Promise<MarketRelease> {
  return api<MarketRelease>('/rpkg/market', 'POST', { repo })
}

export function marketInstall(repo: string, pkgId: number, keyId = 0): Promise<PluginItem> {
  return api<PluginItem>('/rpkg/market', 'POST', { repo, package: pkgId, key: keyId, install: true })
}

export function marketProgress(): Promise<MarketProgress> {
  return api<MarketProgress>('/rpkg/market/progress')
}
