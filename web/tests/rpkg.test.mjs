import test from 'node:test'
import assert from 'node:assert/strict'
import {
  allSchemaFields, canInstallMarketPackage, describeMarketProgress, describeUploadProgress,
  devicePluginBadges, formatCpuAffinity, formatHookLabel, formatPackageOptionLabel,
  formatTransferBytes, hasNetworkHook, marketPackageHint, marketVariantLabel,
  menuPlacements, pickRecommendedPackage, sigLabel, validateIconFile, validateUploadFile,
} from '../src/rpkg.ts'

test('signature labels and upload validation', () => {
  assert.equal(sigLabel('verified'), '已验证签名')
  assert.equal(sigLabel('signed_unverified'), '未核验公钥')
  assert.equal(sigLabel('unsigned'), '未签名')
  assert.doesNotThrow(() => validateUploadFile({ name: 'demo.rpkg', size: 1024 }))
  assert.throws(() => validateUploadFile({ name: 'demo.zip', size: 1024 }))
  assert.throws(() => validateUploadFile({ name: 'demo.rpkg', size: 33 * 1024 * 1024 }))
  assert.doesNotThrow(() => validateIconFile({ name: 'logo.svg', size: 1024 }))
  assert.doesNotThrow(() => validateIconFile({ name: 'logo.png', size: 64 * 1024 }))
  assert.throws(() => validateIconFile({ name: 'logo.gif', size: 1024 }))
  assert.throws(() => validateIconFile({ name: 'logo.png', size: 64 * 1024 + 1 }))
})

test('network capability and menu placements helpers', () => {
  assert.equal(hasNetworkHook({ format: 1, id: 'a', name: 'A', version: '1.0', arch: 'arm64', kind: 'service' }), false)
  assert.equal(
    hasNetworkHook({
      format: 1, id: 'p', name: 'P', version: '1.0', arch: 'arm64', kind: 'service',
      network: { dns_port: 1056, redirect_tcp_port: 7892 },
    }),
    true,
  )
  const mounted = menuPlacements([
    { id: 'a', title: 'A', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/a/', running: true, kind: 'service' },
    { id: 'b', title: 'B', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/b/', running: false, kind: 'service' },
    { id: 'c', title: 'C', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/c/', running: false, kind: 'page' },
  ])
  assert.deepEqual(mounted.map((x) => x.id), ['a', 'c'])
})

test('allSchemaFields flattens top-level and section fields', () => {
  const fields = allSchemaFields({
    fields: [{ key: 'a', label: 'A' }],
    sections: [{ id: 's', title: 'S', fields: [{ key: 'b', label: 'B' }] }],
  })
  assert.deepEqual(fields.map((f) => f.key), ['a', 'b'])
})

test('devicePluginBadges handles scopes, case-insensitive MAC/IP matching, and exemptions', () => {
  const hooks = [
    { id: 'lan-dns', name: 'DNS 插件', dns: true, scope: 'lan' },
    { id: 'dev-redir', name: '转发插件', redirect: true, scope: 'devices', devices: ['AA:BB:CC:DD:EE:01', '192.168.5.42'] },
  ]
  assert.deepEqual(
    devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', role: 'adblock_only' }, hooks).map((h) => h.id),
    ['lan-dns', 'dev-redir'],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: '11:22:33:44:55:66', ip: '192.168.5.42', role: 'adblock_only' }, hooks).map((h) => h.id),
    ['lan-dns', 'dev-redir'],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: '11:22:33:44:55:66', ip: '192.168.5.99', role: 'adblock_only' }, hooks).map((h) => h.id),
    ['lan-dns'],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.42', role: 'direct_clean' }, hooks),
    [],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.42', uu_coexist: true }, hooks),
    [],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.42', internet_paused: true }, hooks),
    [],
  )
  assert.deepEqual(devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01' }, []), [])
  assert.deepEqual(devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01' }, undefined), [])
})

test('devicePluginBadges splits dns_scope/redirect_scope and honors adblock_bypass', () => {
  const mixedHooks = [
    {
      id: 'mixed',
      name: '混合插件',
      dns: true,
      redirect: true,
      dns_scope: 'lan',
      redirect_scope: 'devices',
      devices: ['AA:BB:CC:DD:EE:01'],
    },
  ]
  assert.deepEqual(
    devicePluginBadges({ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', role: 'adblock_only' }, mixedHooks)
      .map((h) => ({ id: h.id, dns: h.dns, redirect: h.redirect })),
    [{ id: 'mixed', dns: true, redirect: true }],
  )
  assert.deepEqual(
    devicePluginBadges({ mac: '11:22:33:44:55:66', ip: '192.168.5.99', role: 'adblock_only' }, mixedHooks)
      .map((h) => ({ id: h.id, dns: h.dns, redirect: h.redirect })),
    [{ id: 'mixed', dns: true, redirect: false }],
  )
  assert.equal(
    formatHookLabel(devicePluginBadges({ mac: '11:22:33:44:55:66', ip: '192.168.5.99', role: 'adblock_only' }, mixedHooks)[0]),
    'DNS · 混合插件',
  )
  assert.deepEqual(
    devicePluginBadges(
      { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', role: 'adblock_only', adblock_bypass: true },
      mixedHooks,
    ).map((h) => ({ id: h.id, dns: h.dns, redirect: h.redirect })),
    [{ id: 'mixed', dns: false, redirect: true }],
  )
  assert.deepEqual(
    devicePluginBadges(
      { mac: '11:22:33:44:55:66', ip: '192.168.5.99', role: 'adblock_only', adblock_bypass: true },
      mixedHooks,
    ),
    [],
  )
  assert.deepEqual(
    devicePluginBadges(
      { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', role: 'direct_clean' },
      mixedHooks,
    ),
    [],
  )
  assert.deepEqual(
    devicePluginBadges(
      { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', uu_coexist: true },
      mixedHooks,
    ),
    [],
  )
  assert.deepEqual(
    devicePluginBadges(
      { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', internet_paused: true },
      mixedHooks,
    ),
    [],
  )
})

test('formatHookLabel and formatCpuAffinity', () => {
  assert.equal(formatHookLabel({ id: 'a', name: 'A', dns: true, redirect: true }), 'DNS + 转发 · A')
  assert.equal(formatHookLabel({ id: 'b', name: 'B', redirect: true }), '流量转发 · B')
  assert.equal(formatHookLabel({ id: 'c', name: 'C', dns: true }), 'DNS · C')
  assert.equal(formatCpuAffinity(undefined), undefined)
  assert.equal(formatCpuAffinity('auto'), undefined)
  assert.equal(formatCpuAffinity('non_cpu0'), '性能优先')
  assert.equal(formatCpuAffinity('1'), '核心 1')
})

test('market package recommendation, labels, and hints', () => {
  const fullAsset = { id: 10, name: 'tailscale-arm64.rpkg', size: 19 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true }
  const slimAsset = { id: 11, name: 'tailscale-arm64-slim.rpkg', size: 6 * 1024 * 1024, variant: 'slim', arch_match: true, fits_storage: true }
  const liteAsset = { id: 12, name: 'tailscale-lite.rpkg', size: 5 * 1024 * 1024, arch_match: false, fits_storage: true }
  const pubAsset = { id: 13, name: 'tailscale.pub', size: 64 }

  assert.equal(
    pickRecommendedPackage({ recommended_package_id: 11, assets: [fullAsset, slimAsset, liteAsset, pubAsset] }),
    11,
  )
  assert.equal(
    pickRecommendedPackage({ assets: [liteAsset, fullAsset, pubAsset] }),
    10,
  )
  assert.equal(marketVariantLabel('full'), '完整版')
  assert.equal(marketVariantLabel('slim'), '精简版')
  assert.equal(marketVariantLabel(''), '')

  assert.equal(
    formatPackageOptionLabel(fullAsset, 10, '19 MiB', '120 次下载'),
    '完整版 · tailscale-arm64.rpkg · 19 MiB · 120 次下载 · 推荐',
  )
  const tightFull = { ...fullAsset, fits_storage: false }
  assert.equal(
    formatPackageOptionLabel(tightFull, 11, '19 MiB'),
    '完整版 · tailscale-arm64.rpkg · 19 MiB · 空间不足',
  )
  assert.equal(
    formatPackageOptionLabel(slimAsset, 11, '6.0 MiB'),
    '精简版 · tailscale-arm64-slim.rpkg · 6.0 MiB · 推荐',
  )

  assert.deepEqual(
    marketPackageHint({ recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版' }, fullAsset),
    { tone: 'blue', text: '本机空间充裕，已自动匹配完整版' },
  )
  assert.equal(
    marketPackageHint({ recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版' }, slimAsset),
    undefined,
  )
  assert.deepEqual(
    marketPackageHint({ recommended_package_id: 11, recommended_reason: '当前可用空间 7.4 MiB，已自动匹配精简版' }, tightFull),
    { tone: 'amber', text: '该版本超出当前可用空间，建议改选推荐版本或先清理闲置插件' },
  )
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 11, recommended_reason: '当前可用空间不足（需约 6.0 MiB），请先清理闲置插件' },
      { ...slimAsset, fits_storage: false },
    ),
    { tone: 'amber', text: '当前可用空间不足（需约 6.0 MiB），请先清理闲置插件' },
  )
  assert.deepEqual(
    marketPackageHint({ recommended_package_id: 10, recommended_reason: '已自动匹配本机架构' }, liteAsset),
    { tone: 'amber', text: '该安装包与当前设备架构不匹配，可能无法正常运行' },
  )
})

test('oversized package is never recommended even with a stale recommendation ID', () => {
  const large = { id: 1, name: 'demo-arm64.rpkg', size: 8192, arch_match: true, fits_storage: false }
  const rel = { assets: [large], recommended_package_id: large.id }
  assert.equal(pickRecommendedPackage(rel), 0)
  assert.equal(canInstallMarketPackage(large), false)
  const label = formatPackageOptionLabel(large, large.id, '8 KiB')
  assert.match(label, /空间不足/)
  assert.doesNotMatch(label, /推荐/)
  assert.match(marketPackageHint(rel)?.text ?? '', /空间不足/)
  const slim = { ...large, id: 2, name: 'demo-arm64-slim.rpkg', size: 1024, fits_storage: true }
  assert.equal(pickRecommendedPackage({ ...rel, assets: [large, slim] }), slim.id)
})

test('no explicit architecture match leaves selection empty and installation disabled', () => {
  const arm5 = { id: 1, name: 'demo-arm5.rpkg', size: 1024, arch_match: false, fits_storage: true }
  const unknown = { id: 2, name: 'demo-arm64.rpkg', size: 1024 }
  const key = { id: 3, name: 'demo.pub', size: 32, arch_match: true }
  for (const assets of [[arm5], [arm5, unknown, key]]) {
    const rel = { assets, recommended_package_id: 1 }
    assert.equal(pickRecommendedPackage(rel), 0)
    assert.equal(assets.some(canInstallMarketPackage), false)
    assert.equal(canInstallMarketPackage(undefined), false)
    assert.doesNotMatch(formatPackageOptionLabel(arm5, 1, '1 KiB'), /推荐/)
    assert.match(marketPackageHint(rel)?.text ?? '', /暂无适配本机架构/)
  }
})

test('market and local upload transfer progress formatting', () => {
  assert.equal(formatTransferBytes(0), '0 B')
  assert.equal(formatTransferBytes(1536), '1.5 KiB')
  assert.equal(formatTransferBytes(2 * 1024 * 1024), '2 MiB')

  const meta = describeMarketProgress(undefined, 'net-capture-arm64.rpkg', 3)
  assert.equal(meta.indeterminate, true)
  assert.match(meta.label, /核对 GitHub/)
  assert.match(meta.detail, /已耗时 3s/)

  const pub = describeMarketProgress({ active: true, phase: 'pubkey', downloaded_bytes: 0, total_bytes: 2048 }, 'net-capture-arm64.rpkg', 1)
  assert.equal(pub.indeterminate, true)
  assert.match(pub.label, /公钥/)

  const dl = describeMarketProgress(
    { active: true, phase: 'downloading', file_name: 'net-capture-arm64.rpkg', downloaded_bytes: 1024 * 1024, total_bytes: 2 * 1024 * 1024, speed_bps: 512 * 1024 },
    '',
    4,
  )
  assert.equal(dl.indeterminate, false)
  assert.equal(dl.ratio, 0.5)
  assert.match(dl.label, /正在下载 net-capture-arm64\.rpkg/)
  assert.match(dl.detail, /1 MiB \/ 2 MiB/)
  assert.match(dl.detail, /50%/)
  assert.match(dl.detail, /512 KiB\/s/)
  assert.match(dl.detail, /已耗时 4s/)

  const inst = describeMarketProgress({ active: true, phase: 'installing', file_name: 'net-capture-arm64.rpkg', downloaded_bytes: 2048, total_bytes: 2048 }, '', 6)
  assert.equal(inst.ratio, 1)
  assert.equal(inst.indeterminate, true)
  assert.match(inst.label, /验签并安装/)

  const upMid = describeUploadProgress('install', 'demo.rpkg', 512 * 1024, 1024 * 1024, 256 * 1024, 2)
  assert.equal(upMid.indeterminate, false)
  assert.equal(upMid.ratio, 0.5)
  assert.match(upMid.label, /正在上传 demo\.rpkg/)
  assert.match(upMid.detail, /50%/)
  assert.match(upMid.detail, /256 KiB\/s/)

  const upDone = describeUploadProgress('install', 'demo.rpkg', 1024 * 1024, 1024 * 1024, 256 * 1024, 3)
  assert.equal(upDone.indeterminate, true)
  assert.match(upDone.label, /写入 \/Plugin/)

  const inspectDone = describeUploadProgress('inspect', 'demo.rpkg', 1024, 1024, 0, 1)
  assert.match(inspectDone.label, /解析清单与签名/)

  const starting = describeUploadProgress('start', 'demo.rpkg', 1024, 1024, 0, 5)
  assert.match(starting.label, /启动插件/)
})
