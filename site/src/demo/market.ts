import type { MarketRelease, MarketAsset } from '../../../web/src/rpkg.ts'
import { MiB, type Body } from './household.ts'

type CatalogItem = { id: string; name: string; description: string; svg: string; sizes: number[] }
declare const DEMO_CATALOG: CatalogItem[]
export const official = DEMO_CATALOG.map((p) => ({ ...p, repo: 'MiohalationM/zteplus-plugin-' + p.id }))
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
  'lan-speed': ['zteplus-cat-monitor', 'speedtest'],
  ddns: ['zteplus-cat-network', 'ddns', 'ipv6'],
  wireguard: ['zteplus-cat-network', 'vpn', 'wireguard'],
  tailscale: ['zteplus-cat-network', 'mesh', 'tailscale'],
  'home-dns': ['zteplus-cat-dns', 'dns'],
  'net-capture': ['zteplus-cat-monitor', 'pcap', 'traffic'],
  'smart-qos': ['zteplus-cat-network', 'qos', 'sqm'],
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
function fallback(plugin: CatalogItem): MarketRelease {
  const assets: MarketAsset[] = plugin.sizes.map((size, i) => ({
    id: i + 1,
    name: plugin.id + '-arm64' + (!i && plugin.sizes.length > 1 ? '-slim' : '') + '.rpkg',
    size: Math.round(size * MiB),
    download_count: 0,
  }))
  assets.push({ id: 3, name: 'zteplus-official-plugins.pub', size: 65 })
  return { tag_name: 'v1.0.0', name: plugin.name, body: plugin.description + '（离线演示目录）', assets }
}
export function identify(repo: string) {
  if (!validRepo(repo)) throw Error('无效仓库名')
  const item = official.find((p) => p.repo.toLowerCase() === repo.toLowerCase())
  const id = item?.id || repo.toLowerCase().replace('/zteplus-plugin-', '/').replace('/', '-')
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
export async function release(repo: string, free: number, budget: number, includeRepo = false) {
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
        variant: /[-_.](slim|lite)[-.]/.test(name) ? 'slim' : 'full',
      }
    })
  const choices = assets.filter((a) => a.name.endsWith('.rpkg') && a.arch_match && a.fits_storage)
  const recommended = choices.find((a) => a.variant === 'full') || choices[0]
  const cachedRepo = [...repositories.values()].find((r) => r.full_name.toLowerCase() === repo.toLowerCase())
  const repoExtra = includeRepo && cachedRepo
    ? {
        repo_topics: cachedRepo.topics,
        repo_topics_known: cachedRepo.topics_known !== false,
        repo_stars: cachedRepo.stargazers_count,
        repo_html_url: cachedRepo.html_url,
      }
    : {}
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
    total_downloads: assets.reduce((s, a) => s + (a.download_count || 0), 0),
    recommended_package_id: recommended?.id,
    recommended_reason: recommended
      ? '按 ARM64 与可用空间匹配，保留 2.5 MiB。仅模拟安装，不下载或执行程序。'
      : '没有符合架构和空间要求的安装包',
    ...repoExtra,
  }
}
