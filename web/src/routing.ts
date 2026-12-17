export const sourceNames = { proxy: '主订阅', proxy2: '备用订阅 1', proxy3: '备用订阅 2', fallback: '应急备用节点' }
export type SourcePolicy = { sources?: { usage?: string; label?: string }[] }
const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
export const regionLabel = (code: string) => ({ HK:'香港', MO:'澳门', TW:'台湾' }[code] || regions.of(code) || code)
export const sourceIndex = (name: string) => Number(name.match(/^\[S([1-4])\] /)?.[1] ?? 1) - 1
export const sourceLabel = (name: string) => /^\[S[1-4]\] /.test(name) ? Object.values(sourceNames)[sourceIndex(name)] : ''
export function automaticSource(name: string, policy?: SourcePolicy) {
  const index = sourceIndex(name)
  return index < 3 && policy?.sources?.[index]?.usage !== 'manual'
}

export function routeLabel(name: string) {
  if (name === 'DIRECT') return '直连'
  if (name === 'REJECT') return '代理连接已暂停'
  if (name.startsWith('region:')) return `${regionLabel(name.slice(7))} · 自动`
  if (/^ZTEPLUS-D\d+$/.test(name)) return '设备独立出口'
  if (/^ZTEPLUS-R\d+$/.test(name)) return `代理链 ${name.slice(9)}`
  return name.replace(/^\[S[1-4]\] /, '')
}

export type Connection = { chains?: string[]; rule?: string; rulePayload?: string }
export function connectionPath({chains}: Connection) {
  const names = chains?.filter(name => name !== 'PROXY' && !/^ZTEPLUS-R\d+-(IN|OUT|PAIR)$/.test(name)) || []
  return names.map(routeLabel).join(' · ') || '出口待确认'
}

export function connectionRule({rule, rulePayload}: Connection) {
  if (rulePayload === 'china-ip') return '大陆 IP'
  if (rule === 'Match') return '默认策略'
  if (rule === 'ListenerProxy') return '指定出口'
  if (rule === 'DomainSuffix' || rule === 'Domain') return `域名规则 ${rulePayload || ''}`
  if (rule === 'IPCIDR') return `地址范围 ${rulePayload || ''}`
  return rulePayload || rule || '规则待确认'
}
