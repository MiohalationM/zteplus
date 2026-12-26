type LogRow = {
  time: string
  domain: string
  client: string
  device_mac?: string
  action: string
  rcode: number
}

export function classifyEntry(entry: Pick<LogRow, 'action' | 'rcode'>): string {
  if (entry.action === 'blocked' || entry.action === 'blacklisted') return entry.action
  if (entry.rcode === 3) return 'nxdomain'
  if (entry.action === 'error' || entry.rcode > 0) return 'error'
  return entry.action
}

const clientSideFilters = new Set(['nxdomain', 'error', 'allowed'])
const ringLimit = 500

export function dnsLogQuery(filter: string, search: string, limit: number) {
  const text = search.trim().toLowerCase()
  const classify = clientSideFilters.has(filter)
  // The API understands action, not device labels or free text. Fetch the
  // whole bounded ring once when search starts, never one request per key.
  const local = classify || !!text
  const action = classify || (text && !filter) ? '' : `&action=${filter}`
  const path = `/adblock/logs?limit=${local ? ringLimit : limit}${action}`
  return { path, filter, text, limit, classify, local }
}

export function selectDNSLogEntries<T extends LogRow>(
  rows: readonly T[],
  labels: ReadonlyMap<string, string>,
  { filter, text, limit, classify, local }: ReturnType<typeof dnsLogQuery>,
) {
  const matched = rows.filter((row) => {
    if (classify && classifyEntry(row) !== filter) return false
    if (!text) return true
    const device = labels.get(row.device_mac?.toLowerCase() || '') || ''
    return `${row.domain} ${row.client} ${device}`.toLowerCase().includes(text)
  }).sort((a, b) => Date.parse(b.time) - Date.parse(a.time))
  return {
    entries: matched.slice(0, limit),
    canLoadMore: limit < ringLimit && (local ? matched.length > limit : rows.length === limit),
  }
}
