// Keep unknown measurements distinct from a single CPU (kernel list "0").
// Parse bounded ranges directly without allocating work per CPU.
export function cpuList(list?: string) {
  if (!list || list.length > 512) return
  let count = 0
  let last = -1
  for (const range of list.split(',')) {
    const m = /^(0|[1-9]\d{0,3})(?:-([1-9]\d{0,3}))?$/.exec(range)
    if (!m) return
    const lo = Number(m[1])
    const hi = Number(m[2] ?? lo)
    if (lo <= last || (m[2] && hi <= lo) || hi > 4095) return
    count += hi - lo + 1
    last = hi
  }
  return { count, text: count + ' 核 · CPU ' + list }
}

export function cpuAllowance(allowed?: string, online?: string) {
  const mask = cpuList(allowed)
  const system = cpuList(online)
  return {
    text: mask?.text ?? '未读取到',
    limited: !!mask && !!system && mask.count < system.count,
  }
}
