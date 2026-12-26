const repo = 'MiohalationM/zteplus'
const mirror = 'https://dl.zteplus.org'
const releases = 'https://github.com/' + repo + '/releases'

export async function updateDownloads(doc: Document, request = fetch) {
  const links = [...doc.querySelectorAll<HTMLAnchorElement>('[data-asset]')]
  async function load(url: string) {
    const response = await request(url, { signal: AbortSignal.timeout?.(5000) })
    if (!response.ok) throw Error('release_status')
    const data = await response.json()
    const tag = data?.tag_name
    if (typeof tag !== 'string' || !/^v(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(tag) || !Array.isArray(data.assets))
      throw Error('release_invalid')
    const names = new Set(data.assets.map((a: { name?: string }) => a?.name))
    if (!names.has('SHA256SUMS.txt') || !links.some(({ dataset: { asset } }) => asset?.startsWith('ZTEPlus-Tool-') && names.has(asset)))
      throw Error('release_incomplete')
    return { tag, names }
  }
  const { tag, names } = await load(mirror + '/latest.json').catch(() =>
    load('https://api.github.com/repos/' + repo + '/releases/latest'),
  )
  for (const link of doc.querySelectorAll<HTMLAnchorElement>('[data-asset],[data-github-asset]')) {
    const name = link.dataset.asset || link.dataset.githubAsset!
    if (names.has(name)) {
      link.href = (link.dataset.asset ? mirror : releases + '/download') + '/' + tag + '/' + name
    } else {
      link.href = releases
      link.title = name + ' · ' + tag + ' 暂未包含'
      link.textContent = '前往 Releases 查看（' + tag + ' 暂未包含）'
      link.classList.remove('primary')
    }
  }
  for (const card of doc.querySelectorAll('[data-os]')) {
    if (links.some(link => card.contains(link) && names.has(link.dataset.asset))) continue
    card.classList.remove('is-recommended')
    const badge = card.querySelector<HTMLElement>('.os-badge')
    if (badge) badge.hidden = true
  }
  doc.getElementById('version')!.textContent = tag + ' · 官方加速分流（dl.zteplus.org）'
}
