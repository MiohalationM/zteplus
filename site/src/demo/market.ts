import type { MarketRelease, MarketAsset } from '../../../web/src/rpkg.ts'
import { MiB, type Body } from './household.ts'

type CatalogItem = { id: string; name: string; description: string; svg: string }
declare const DEMO_CATALOG: CatalogItem[]
// Offline fallback sizes for simulating full GitHub Release asset selection
// (including Tailscale's slim/full variants and lightweight shared packages).
const demoStandaloneMiB: Record<string, number[]> = {
  box: [2.84],
  'lan-speed': [2.07],
  ddns: [2.11],
  wireguard: [2.29],
  tailscale: [4.31, 18.5],
  'home-dns': [2.03],
  'net-capture': [2.02],
  'smart-qos': [2.1],
  'ssh-tunnel': [2.39],
}
export const official = DEMO_CATALOG.map((p) => ({
  ...p,
  sizes: demoStandaloneMiB[p.id] ?? [2.0],
  repo: 'MiohalationM/zteplus-plugin-' + p.id,
}))
const request = window.fetch.bind(window)
type Repo = {
  full_name: string
  description: string
  stargazers_count: number
  topics: string[]
  topics_known?: boolean
  html_url: string
}
const officialCategoryTopics: Record<string, string[]> = {
  box: ['zteplus-cat-tools', 'runtime'],
  'lan-speed': ['zteplus-cat-monitor', 'speedtest'],
  ddns: ['zteplus-cat-network', 'ddns', 'ipv6'],
  wireguard: ['zteplus-cat-network', 'vpn', 'wireguard'],
  tailscale: ['zteplus-cat-network', 'mesh', 'tailscale'],
  'home-dns': ['zteplus-cat-dns', 'dns'],
  'net-capture': ['zteplus-cat-monitor', 'pcap', 'traffic'],
  'smart-qos': ['zteplus-cat-network', 'qos', 'sqm'],
  'ssh-tunnel': ['zteplus-cat-network', 'ssh', 'tunnel'],
}
const validRepo = (r: string) => /^[\w-]+\/[\w.-]+$/.test(r) && !r.endsWith('/..') && !r.endsWith('/.')
const repositories = new Map<string, Repo>(
  official.map((p) => [
    p.repo,
    {
      full_name: p.repo,
      description: p.description,
      stargazers_count: 0,
      topics: ['zteplus-plugin', ...(officialCategoryTopics[p.id] || [p.id])],
      topics_known: true,
      html_url: 'https://github.com/' + p.repo,
    },
  ]),
)
const releases = new Map<string, MarketRelease>()
let offlineUntil = 0
async function github<T>(path: string): Promise<T | undefined> {
  if (!navigator.onLine || Date.now() < offlineUntil) return
  try {
    const res = await request('https://api.github.com/' + path, {
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(3200),
    })
    if (res.ok) return await res.json()
    if (res.status !== 403 && res.status !== 429) return
  } catch {}
  offlineUntil = Date.now() + 60000
}
function fallback(plugin: CatalogItem & { sizes: number[] }): MarketRelease {
  const isBox = plugin.id === 'box'
  const releaseVersions: Record<string, string> = {
    box: '2.3.0',
    'ssh-tunnel': '1.1.0',
    ddns: '1.1.1',
    'lan-speed': '1.1.1',
  }
  const ver = releaseVersions[plugin.id] ?? '1.1.0'
  const exactStandalone: Record<string, number> = {
    box: 3003384,
    'lan-speed': 2176000,
    ddns: 2219520,
    'ssh-tunnel': 2528768,
  }
  const exactShared: Record<string, number> = {
    'lan-speed': 14848,
    ddns: 15360,
    wireguard: 30720,
    tailscale: Math.round(3.65 * MiB),
    'home-dns': 14848,
    'net-capture': 9216,
    'smart-qos': 11776,
    'ssh-tunnel': 20480,
  }
  const assets: MarketAsset[] = plugin.sizes.map((size, i) => ({
    id: i + 1,
    name: isBox
      ? `zteplus-box-${ver}-arm64.rpkg`
      : `${plugin.id}-${ver}-arm64${!i && plugin.sizes.length > 1 ? '-slim' : ''}.rpkg`,
    size: exactStandalone[plugin.id] ?? Math.round(size * MiB),
    download_count: 0,
  }))
  if (!isBox) {
    assets.push({
      id: assets.length + 1,
      name: `${plugin.id}-${ver}-arm64-shared.rpkg`,
      size: exactShared[plugin.id] ?? 15360,
      download_count: 0,
    })
  }
  assets.push({ id: assets.length + 1, name: 'zteplus-official-plugins.pub', size: 80 })
  return {
    tag_name: `v${ver}`,
    name: plugin.name,
    body: plugin.description + '（离线演示目录）',
    assets,
  }
}
export function identify(repo: string) {
  if (!validRepo(repo)) throw Error('无效仓库名')
  const item = official.find((p) => p.repo.toLowerCase() === repo.toLowerCase())
  const id =
    item?.id === 'box'
      ? 'zteplus-box'
      : item?.id || repo.toLowerCase().replace('/zteplus-plugin-', '/').replace('/', '-')
  const name = item?.name || repo.split('/')[1].replace(/^zteplus-plugin-/, '')
  const description = item?.description || repositories.get(repo)?.description || repo
  return { id, name, description, item }
}
export async function search({ query = '', sort }: Body) {
  const q = String(query).trim().slice(0, 100)
  const params = new URLSearchParams({ q: 'topic:zteplus-plugin ' + q, per_page: '50' })
  if (sort === 'stars' || sort === 'updated') params.set('sort', sort)
  const list = await github<{ items: Repo[] }>('search/repositories?' + params)
  const matches = new Map<string, Repo>()
  for (const repo of list?.items || []) {
    if (!validRepo(repo.full_name)) continue
    const normalized = {
      ...repo,
      description: repo.description || '',
      topics: Array.isArray(repo.topics) ? repo.topics : [],
      topics_known: Array.isArray(repo.topics),
      html_url: 'https://github.com/' + repo.full_name,
    }
    repositories.set(repo.full_name, normalized)
    matches.set(repo.full_name, normalized)
  }
  for (const [key, repo] of repositories) {
    const title = official.find((p) => p.repo === key)?.name || ''
    if ((key + title + repo.description).toLowerCase().includes(q.toLowerCase())) matches.set(key, repo)
  }
  return [...matches.values()]
}
function classifyVariant(name: string): 'shared' | 'slim' | 'full' {
  const tokens = name.replace(/\.rpkg$/i, '').toLowerCase().split(/[-_.]+/)
  let suffix = true
  let variant: 'shared' | 'slim' | 'full' | '' = ''
  for (let i = tokens.length - 1; i >= 0; i--) {
    const t = tokens[i]
    if (['arm64', 'aarch64', 'armv5', 'armel', 'any', 'all', 'noarch'].includes(t)) continue
    let kind: 'shared' | 'slim' | 'full' | '' = ''
    if (t === 'shared' || t === 'thin' || t === 'box') kind = 'shared'
    else if (t === 'slim' || t === 'lite' || t === 'mini' || t === 'compact' || t === 'small') kind = 'slim'
    else if (t === 'full' || t === 'complete' || t === 'plus') kind = 'full'
    if (!kind) suffix = false
    else if (suffix && i > 0 && !variant) variant = kind
  }
  return variant || 'full'
}
export async function release(
  repo: string,
  free: number,
  budget: number,
  includeRepo = false,
  installedRuntimes: string[] = [],
  runtimeVersions: Record<string, string> = {},
) {
  const { item } = identify(repo)
  let rel = releases.get(repo)
  if (!rel) {
    rel = await github<MarketRelease>('repos/' + repo + '/releases/latest')
    if (!rel?.assets?.some((a) => a.name.endsWith('.rpkg'))) rel = item ? fallback(item) : undefined
    if (!rel) throw Error('未找到公开的 .rpkg 附件，请检查仓库或稍后重试')
    releases.set(repo, rel)
  }
  const assets = rel.assets
    .filter((a) => /\.(rpkg|pub)$/i.test(a.name))
    .map((a): MarketAsset => {
      const name = a.name.toLowerCase()
      const arch_match = !/(?:^|[-_.])(amd64|x86|x64|armv[5-8]\w*|arm32|mips\w*|riscv\w*)[._-]/.test(name)
      return {
        id: a.id,
        name: a.name,
        size: a.size,
        download_count: a.download_count || 0,
        arch_match,
        fits_storage: a.size > 0 && a.size <= budget,
        variant: a.name.endsWith('.rpkg') ? classifyVariant(name) : undefined,
      }
    })
  const choices = assets.filter((a) => a.name.endsWith('.rpkg') && a.arch_match && a.fits_storage)
  const hasShared = installedRuntimes.includes('zteplus-box')
  const sharedAsset = assets.find((a) => a.name.endsWith('.rpkg') && a.arch_match && a.variant === 'shared')
  const standaloneAsset =
    assets.find((a) => a.name.endsWith('.rpkg') && a.arch_match && a.variant === 'full' && a.fits_storage) ||
    assets.find((a) => a.name.endsWith('.rpkg') && a.arch_match && a.variant === 'slim') ||
    assets.find((a) => a.name.endsWith('.rpkg') && a.arch_match && a.variant === 'full')
  const recommended =
    (hasShared && choices.find((a) => a.variant === 'shared')) ||
    choices.find((a) => a.variant === 'full') ||
    choices.find((a) => a.variant === 'slim') ||
    choices[0]
  const cachedRepo = [...repositories.values()].find((r) => r.full_name.toLowerCase() === repo.toLowerCase())
  const repoExtra = includeRepo && cachedRepo
    ? {
        repo_topics: cachedRepo.topics,
        repo_topics_known: cachedRepo.topics_known !== false,
        repo_stars: cachedRepo.stargazers_count,
        repo_html_url: cachedRepo.html_url,
      }
    : {}
  const isOfficialShared = Boolean(sharedAsset && /^miohalationm\/zteplus-plugin-/i.test(repo))
  return {
    assets,
    tag_name: rel.tag_name,
    name: rel.name,
    published_at: rel.published_at,
    html_url: 'https://github.com/' + repo + '/releases/tag/' + encodeURIComponent(rel.tag_name),
    body: rel.body || '',
    host_arch: 'arm64',
    plugin_free_bytes: free,
    plugin_budget_bytes: budget,
    installed_runtimes: installedRuntimes.length ? installedRuntimes : undefined,
    installed_runtime_versions: Object.keys(runtimeVersions).length ? runtimeVersions : undefined,
    shared_runtime_repo: isOfficialShared ? 'MiohalationM/zteplus-plugin-box' : undefined,
    shared_package_id: sharedAsset?.id,
    standalone_package_id: standaloneAsset?.id,
    total_downloads: assets.reduce((s, a) => s + (a.download_count || 0), 0),
    recommended_package_id: recommended?.id,
    recommended_reason: recommended
      ? recommended.variant === 'shared' && hasShared
        ? '已装官方公共组件，推荐轻量版（省闪存与内存）。仅模拟安装，不下载或执行程序。'
        : '按 ARM64 与可用空间匹配，保留 2.5 MiB。仅模拟安装，不下载或执行程序。'
      : '没有符合架构和空间要求的安装包',
    ...repoExtra,
  }
}
