import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'
import {
  allSchemaFields, canInstallMarketPackage, canSwitchToLightVariant,
  classifyMarketRepo, describeMarketProgress,
  describeUploadProgress, devicePluginBadges, formatCpuAffinity, formatDynamicPorts,
  formatPackageOptionLabel, formatTransferBytes, hasNetworkHook, hasPluginUpdate, isOfficialMarketRepo,
  isSpaceShortageError,
  MARKET_CATEGORIES, marketCategoryLabel, marketHardwareTags, marketHotScore,
  marketPackageHint, marketReleasePageUrl, marketVariantLabel, MAX_INTERNAL_PACKAGE_BYTES,
  MAX_USB_PACKAGE_BYTES,
  mergeMarketProgress, mergeReleaseStats, newMarketOpId, normalizePluginVersion,
  OFFICIAL_RUNTIME_ID, OFFICIAL_RUNTIME_REPO,
  parseMarketRepoInput, parseRuntimeOutdatedError, pickRecommendedPackage, recommendedStorageTarget,
  reconcileAmbiguousInstallError, resolveSmartInstallPlan, resolveUSBShareInfo,
  sigLabel, sortMarketRepos,
  validateIconFile, validateUploadFile, visibleMarketTopics,
} from '../src/rpkg.ts'
import { CATEGORY_OWNED_PLUGINS, formatHookLabel, menuPlacements } from '../src/rpkg-nav.ts'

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
  assert.equal(
    hasNetworkHook({
      format: 1, id: 'auto-dns', name: 'Auto DNS', version: '1.0', arch: 'any', kind: 'service',
      network: { auto_dns_port: true },
    }),
    true,
  )
  assert.equal(
    hasNetworkHook({
      format: 1, id: 'auto-redir', name: 'Auto Redir', version: '1.0', arch: 'any', kind: 'service',
      network: { auto_redirect_tcp: true },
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
  assert.equal(marketVariantLabel('full'), '独立版')
  assert.equal(marketVariantLabel('slim'), '精简版')
  assert.equal(marketVariantLabel('shared'), '轻量版')
  assert.equal(marketVariantLabel(''), '')

  assert.equal(
    formatPackageOptionLabel(fullAsset, 10, '19 MiB', '120 次下载'),
    '独立版 · tailscale-arm64.rpkg · 19 MiB · 120 次下载 · 推荐',
  )
  const tightFull = { ...fullAsset, fits_storage: false }
  assert.equal(
    formatPackageOptionLabel(tightFull, 11, '19 MiB'),
    '独立版 · tailscale-arm64.rpkg · 19 MiB · 空间不足',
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

test('shared thin-shell variant labels, recommendation, and runtime dependency hints', () => {
  const fullAsset = { id: 10, name: 'ddns-arm64.rpkg', size: 12 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true }
  const slimAsset = { id: 11, name: 'ddns-arm64-slim.rpkg', size: 5 * 1024 * 1024, variant: 'slim', arch_match: true, fits_storage: true }
  const sharedAsset = { id: 12, name: 'ddns-any-shared.rpkg', size: 2048, variant: 'shared', arch_match: true, fits_storage: true }

  assert.equal(marketVariantLabel('shared'), '轻量版')
  assert.equal(
    formatPackageOptionLabel(sharedAsset, 12, '2 KiB'),
    '轻量版 · ddns-any-shared.rpkg · 2 KiB · 推荐',
  )

  // Honors backend recommendation when present
  assert.equal(
    pickRecommendedPackage({ recommended_package_id: 12, assets: [fullAsset, slimAsset, sharedAsset] }),
    12,
  )
  // Without backend recommendation: prefer shared only when a shared runtime is installed
  assert.equal(
    pickRecommendedPackage({ installed_runtimes: ['zteplus-box'], assets: [fullAsset, slimAsset, sharedAsset] }),
    12,
  )
  assert.equal(
    pickRecommendedPackage({ assets: [sharedAsset, fullAsset, slimAsset] }),
    10,
  )
  assert.equal(
    pickRecommendedPackage({ assets: [sharedAsset] }),
    12,
  )

  // Hints with runtime installed
  assert.deepEqual(
    marketPackageHint(
      {
        recommended_package_id: 12,
        recommended_reason: '已安装共享运行时，优先推荐薄壳变体（零重复闪存与内存）',
        installed_runtimes: ['zteplus-box'],
      },
      sharedAsset,
    ),
    { tone: 'blue', text: '已安装共享运行时，优先推荐薄壳变体（零重复闪存与内存）' },
  )
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版', installed_runtimes: ['zteplus-box'] },
      sharedAsset,
    ),
    { tone: 'blue', text: '轻量版需配合官方公共组件：已安装 zteplus-box' },
  )

  // Hints without runtime installed
  assert.deepEqual(
    marketPackageHint(
      {
        recommended_package_id: 12,
        recommended_reason: '内置空间紧凑，推荐薄壳变体（需配合共享运行时如 zteplus-box 使用）',
      },
      sharedAsset,
    ),
    { tone: 'amber', text: '内置空间紧凑，推荐薄壳变体（需配合共享运行时如 zteplus-box 使用）' },
  )
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版' },
      sharedAsset,
    ),
    { tone: 'amber', text: '轻量版需配合官方公共组件 zteplus-box 使用' },
  )

  // Storage and arch errors still take precedence over shared runtime hints
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版' },
      { ...sharedAsset, fits_storage: false },
    ),
    { tone: 'amber', text: '该版本超出当前可用空间，建议改选推荐版本或先清理闲置插件' },
  )
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 10, recommended_reason: '本机空间充裕，已自动匹配完整版' },
      { ...sharedAsset, arch_match: false },
    ),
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

test('classifyMarketRepo handles explicit category precedence, all 7 categories, and official plugins', () => {
  assert.equal(MARKET_CATEGORIES.length, 7)
  assert.deepEqual(
    MARKET_CATEGORIES.map((c) => c.id),
    ['network', 'dns', 'security', 'monitor', 'smarthome', 'storage', 'tools'],
  )
  assert.equal(marketCategoryLabel('all'), '全部分类')
  assert.equal(marketCategoryLabel('network'), '网络与互联')
  assert.equal(marketCategoryLabel('dns'), 'DNS 与过滤')
  assert.equal(marketCategoryLabel('security'), '安全与管控')
  assert.equal(marketCategoryLabel('monitor'), '监控与诊断')
  assert.equal(marketCategoryLabel('smarthome'), '智能家居与通知')
  assert.equal(marketCategoryLabel('storage'), '存储与下载')
  assert.equal(marketCategoryLabel('tools'), '实用工具')

  // Explicit zteplus-cat-* topic always wins, including zteplus-cat-tools
  assert.equal(
    classifyMarketRepo({ full_name: 'demo/zteplus-plugin-dns-guard', topics: ['dns', 'zteplus-cat-tools'] }),
    'tools',
  )
  assert.equal(
    classifyMarketRepo({ full_name: 'demo/zteplus-plugin-tailscale', topics: ['tailscale', 'zteplus-cat-security'] }),
    'security',
  )

  // Precedence prevents network from swallowing home-dns or net-capture
  assert.equal(
    classifyMarketRepo({ full_name: 'demo/net-tool', topics: ['networking', 'home-dns'] }),
    'dns',
  )
  assert.equal(
    classifyMarketRepo({ full_name: 'demo/net-tool', topics: ['networking', 'net-capture'] }),
    'monitor',
  )

  // Fallback by repo topics & names for all 7 categories
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-wireguard' }), 'network')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-adguard' }), 'dns')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-acme-cert' }), 'security')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-iperf3' }), 'monitor')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-mqtt-notify' }), 'smarthome')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-webdav-sync' }), 'storage')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-hello-world' }), 'tools')

  // Official 7 plugins (exact public repositories from plugins/README.md)
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-lan-speed' }), 'monitor')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-ddns' }), 'network')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-wireguard' }), 'network')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-tailscale' }), 'network')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-home-dns' }), 'dns')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-net-capture' }), 'monitor')
  assert.equal(classifyMarketRepo({ full_name: 'MiohalationM/zteplus-plugin-smart-qos' }), 'network')

  // Synthetic community plugins covering smarthome and security fallback
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-mihome-bridge' }), 'smarthome')
  assert.equal(classifyMarketRepo({ full_name: 'community/zteplus-plugin-parental-control' }), 'security')

  // Reserved discovery/hardware topics (including zteplus-usb and zteplus-lite) must not override fallback classification
  assert.equal(
    classifyMarketRepo({
      full_name: 'community/zteplus-plugin-wireguard',
      topics: ['zteplus-plugin', 'zteplus-usb'],
    }),
    'network',
  )
  assert.equal(
    classifyMarketRepo({
      full_name: 'community/custom-helper',
      topics: ['zteplus-plugin', 'zteplus-usb', 'zteplus-lite'],
    }),
    'tools',
  )

  // Avoid false substring matches (e.g. notice != iot, native != nat)
  assert.equal(classifyMarketRepo({ full_name: 'demo/native-notice', topics: ['native'] }), 'tools')
})

test('isOfficialMarketRepo, marketHardwareTags, and visibleMarketTopics', () => {
  assert.equal(isOfficialMarketRepo('MiohalationM/zteplus-plugin-tailscale'), true)
  assert.equal(isOfficialMarketRepo('miohalationm/demo'), true)
  assert.equal(isOfficialMarketRepo('other-MiohalationM/demo'), false)
  assert.equal(isOfficialMarketRepo('community/demo'), false)
  assert.equal(isOfficialMarketRepo('MiohalationM'), false)

  assert.deepEqual(marketHardwareTags(['zteplus-plugin', 'ZTEPlus-Lite', 'zteplus-usb']), ['lite', 'usb'])
  assert.deepEqual(marketHardwareTags(['zteplus-usb']), ['usb'])
  assert.deepEqual(marketHardwareTags(['zteplus-plugin']), [])
  assert.deepEqual(marketHardwareTags(undefined), [])

  assert.deepEqual(
    visibleMarketTopics([
      'zteplus-plugin', 'zteplus', 'zteplus-lite', 'zteplus-usb', 'zteplus-cat-network',
      'router', 'zte', 'rpkg', 'plugin', 'plugins', 'golang', 'go', 'linux', 'arm64', 'armv5',
      'WireGuard', 'wireguard', 'mesh', 'extra-tag',
    ]),
    ['WireGuard', 'mesh'],
  )
  assert.deepEqual(visibleMarketTopics(['a', 'b', 'c'], 3), ['a', 'b', 'c'])
  assert.deepEqual(visibleMarketTopics(['a', 'b'], 0), [])
})

test('parseMarketRepoInput accepts slugs and GitHub URLs while rejecting keywords and other hosts', () => {
  assert.equal(parseMarketRepoInput('MiohalationM/zteplus-plugin-tailscale'), 'MiohalationM/zteplus-plugin-tailscale')
  assert.equal(parseMarketRepoInput('  owner/repo.git  '), 'owner/repo')
  assert.equal(parseMarketRepoInput('https://github.com/owner/repo'), 'owner/repo')
  assert.equal(parseMarketRepoInput('http://github.com/owner/repo/releases/tag/v1.2.3'), 'owner/repo')
  assert.equal(parseMarketRepoInput('https://www.github.com/owner/repo.git?tab=readme#top'), 'owner/repo')
  assert.equal(parseMarketRepoInput('github.com/owner/my-plugin/'), 'owner/my-plugin')

  assert.equal(parseMarketRepoInput(''), undefined)
  assert.equal(parseMarketRepoInput('tailscale vpn'), undefined)
  assert.equal(parseMarketRepoInput('https://gitlab.com/owner/repo'), undefined)
  assert.equal(parseMarketRepoInput('https://github.com/onlyowner'), undefined)
  assert.equal(parseMarketRepoInput('owner/repo/extra'), undefined)
  assert.equal(parseMarketRepoInput('owner/..'), undefined)
})

test('marketHotScore and sortMarketRepos balance stars and recency deterministically', () => {
  const now = Date.parse('2026-12-24T00:00:00Z')
  const repos = [
    { full_name: 'a/old-huge', stargazers_count: 100, forks_count: 10, pushed_at: '2025-01-01T00:00:00Z' },
    { full_name: 'b/fresh-mid', stargazers_count: 45, forks_count: 8, pushed_at: '2026-12-23T00:00:00Z' },
    { full_name: 'c/fresh-tiny', stargazers_count: 5, forks_count: 0, pushed_at: '2026-12-24T00:00:00Z' },
  ]
  assert.ok(marketHotScore(repos[1], now) > marketHotScore(repos[2], now))
  assert.ok(marketHotScore(repos[0], now) > marketHotScore(repos[2], now))

  const byHot = sortMarketRepos(repos, 'hot', now)
  assert.deepEqual(
    byHot.map((r) => r.full_name),
    repos.slice().sort((a, b) => marketHotScore(b, now) - marketHotScore(a, now)).map((r) => r.full_name),
  )
  // Original array must not be mutated
  assert.deepEqual(repos.map((r) => r.full_name), ['a/old-huge', 'b/fresh-mid', 'c/fresh-tiny'])

  assert.deepEqual(
    sortMarketRepos([repos[2], repos[0], repos[1]], 'stars', now).map((r) => r.full_name),
    ['a/old-huge', 'b/fresh-mid', 'c/fresh-tiny'],
  )
  assert.deepEqual(
    sortMarketRepos([repos[2], repos[1], repos[0]], 'updated', now).map((r) => r.full_name),
    ['c/fresh-tiny', 'b/fresh-mid', 'a/old-huge'],
  )
  assert.deepEqual(
    sortMarketRepos([repos[2], repos[0], repos[1]], 'best', now).map((r) => r.full_name),
    ['c/fresh-tiny', 'a/old-huge', 'b/fresh-mid'],
  )
})

test('marketReleasePageUrl validates GitHub HTTPS URLs and builds tag fallbacks', () => {
  assert.equal(
    marketReleasePageUrl(
      'owner/repo',
      { html_url: 'https://github.com/owner/repo/releases/tag/v1.0.0', tag_name: 'v1.0.0' },
      'https://github.com/owner/repo',
    ),
    'https://github.com/owner/repo/releases/tag/v1.0.0',
  )
  // Reject non-GitHub or non-HTTPS release html_url and fall back to constructed tag URL
  assert.equal(
    marketReleasePageUrl(
      'owner/repo',
      { html_url: 'https://evil.example/owner/repo/releases/tag/v1.0.0', tag_name: 'v1.0 rc1' },
      'http://github.com/owner/repo',
    ),
    'https://github.com/owner/repo/releases/tag/v1.0%20rc1',
  )
  assert.equal(
    marketReleasePageUrl('owner/repo', undefined, 'https://github.com/owner/repo'),
    'https://github.com/owner/repo',
  )
  assert.equal(
    marketReleasePageUrl('owner/repo'),
    'https://github.com/owner/repo',
  )
  assert.equal(
    marketReleasePageUrl('not a repo', { html_url: 'javascript:alert(1)' }, 'https://example.com'),
    undefined,
  )
})

test('describeMarketProgress covers resuming, stalled download, resume count, and canceled phases', () => {
  const resuming = describeMarketProgress(
    {
      active: true,
      phase: 'resuming',
      file_name: 'tailscale-arm64.rpkg',
      downloaded_bytes: 512 * 1024,
      total_bytes: 1024 * 1024,
      resumes: 2,
      max_resumes: 5,
    },
    '',
    12,
  )
  assert.equal(resuming.indeterminate, false)
  assert.equal(resuming.ratio, 0.5)
  assert.match(resuming.label, /正在自动断点续传（第 2\/5 次）…/)
  assert.match(resuming.detail, /512 KiB \/ 1 MiB/)
  assert.match(resuming.detail, /50%/)
  assert.match(resuming.detail, /已耗时 12s/)

  const resumingNoMax = describeMarketProgress(
    { active: true, phase: 'resuming', downloaded_bytes: 0, total_bytes: 0, resumes: 1 },
    'demo.rpkg',
    2,
  )
  assert.equal(resumingNoMax.indeterminate, true)
  assert.match(resumingNoMax.label, /正在自动断点续传（第 1 次）…/)

  const stalled = describeMarketProgress(
    {
      active: true,
      phase: 'downloading',
      file_name: 'demo.rpkg',
      downloaded_bytes: 256 * 1024,
      total_bytes: 1024 * 1024,
      speed_bps: 64 * 1024,
      stalled_sec: 4,
      resumes: 1,
    },
    '',
    9,
  )
  assert.match(stalled.detail, /等待数据 4s/)
  assert.doesNotMatch(stalled.detail, /64 KiB\/s/)
  assert.match(stalled.detail, /已续传 1 次/)

  const fastResumed = describeMarketProgress(
    {
      active: true,
      phase: 'downloading',
      file_name: 'demo.rpkg',
      downloaded_bytes: 512 * 1024,
      total_bytes: 1024 * 1024,
      speed_bps: 128 * 1024,
      stalled_sec: 2,
      resumes: 2,
    },
    '',
    5,
  )
  assert.match(fastResumed.detail, /128 KiB\/s/)
  assert.doesNotMatch(fastResumed.detail, /等待数据/)
  assert.match(fastResumed.detail, /已续传 2 次/)

  const canceled = describeMarketProgress(
    { active: false, phase: 'canceled', downloaded_bytes: 1024, total_bytes: 2048 },
    'demo.rpkg',
    7,
  )
  assert.equal(canceled.indeterminate, true)
  assert.match(canceled.label, /正在取消下载并清理临时文件…/)
  assert.match(canceled.detail, /demo\.rpkg/)
  assert.match(canceled.detail, /已耗时 7s/)

  const dlWithSource = describeMarketProgress(
    {
      active: true,
      phase: 'downloading',
      file_name: 'net-capture-arm64.rpkg',
      source: 'ghfast.top',
      downloaded_bytes: 512 * 1024,
      total_bytes: 1024 * 1024,
    },
    '',
    3,
  )
  assert.equal(dlWithSource.label, '正在下载 net-capture-arm64.rpkg（ghfast.top）')

  const dlBlankSource = describeMarketProgress(
    {
      active: true,
      phase: 'downloading',
      file_name: 'net-capture-arm64.rpkg',
      source: '   ',
      downloaded_bytes: 512 * 1024,
      total_bytes: 1024 * 1024,
    },
    '',
    3,
  )
  assert.equal(dlBlankSource.label, '正在下载 net-capture-arm64.rpkg')

  const dlNoNameWithSource = describeMarketProgress(
    {
      active: true,
      phase: 'downloading',
      source: 'GitHub',
      downloaded_bytes: 0,
      total_bytes: 0,
    },
    '',
    1,
  )
  assert.equal(dlNoNameWithSource.label, '正在下载插件包（GitHub）…')

  const resumingWithSource = describeMarketProgress(
    {
      active: true,
      phase: 'resuming',
      file_name: 'tailscale-arm64.rpkg',
      source: 'ghproxy.net',
      downloaded_bytes: 256 * 1024,
      total_bytes: 1024 * 1024,
      resumes: 2,
      max_resumes: 5,
    },
    '',
    8,
  )
  assert.equal(resumingWithSource.label, '正在自动断点续传（第 2/5 次 · ghproxy.net）…')
})

test('newMarketOpId generates unique valid identifiers', () => {
  const opIdRe = /^[a-zA-Z0-9._-]{1,64}$/
  const a = newMarketOpId()
  const b = newMarketOpId()
  assert.match(a, opIdRe)
  assert.match(b, opIdRe)
  assert.notEqual(a, b)
})

test('mergeMarketProgress correlates by op_id and enforces monotonic installing/done states', () => {
  const ctx = { opId: 'op-2', repo: 'owner/demo', pkgId: 42 }
  const dl = {
    active: true,
    op_id: 'op-2',
    repo: 'owner/demo',
    package_id: 42,
    phase: 'downloading',
    downloaded_bytes: 512,
    total_bytes: 1024,
  }
  const staleOp = { ...dl, op_id: 'op-1', phase: 'installing', downloaded_bytes: 1024 }
  assert.equal(mergeMarketProgress(undefined, staleOp, ctx), undefined)
  assert.deepEqual(mergeMarketProgress(undefined, dl, ctx), dl)

  const installing = { ...dl, phase: 'installing', downloaded_bytes: 1024 }
  assert.deepEqual(mergeMarketProgress(dl, installing, ctx), installing)
  // Older downloading/resuming/metadata snapshots for the same op_id must not regress installing
  assert.deepEqual(mergeMarketProgress(installing, dl, ctx), installing)
  assert.deepEqual(mergeMarketProgress(installing, { ...dl, phase: 'resuming' }, ctx), installing)
  assert.deepEqual(mergeMarketProgress(installing, { ...dl, phase: 'metadata' }, ctx), installing)
  assert.deepEqual(mergeMarketProgress(installing, { ...dl, phase: 'canceled' }, ctx), installing)

  const done = { ...installing, active: false, phase: 'done' }
  assert.deepEqual(mergeMarketProgress(installing, done, ctx), done)
  assert.deepEqual(mergeMarketProgress(done, installing, ctx), done)
  assert.deepEqual(mergeMarketProgress(done, dl, ctx), done)

  // Backward compatibility when op_id is omitted: require matching repo, pkgId, and active=true
  const legacyActive = {
    active: true,
    repo: 'OWNER/DEMO',
    package_id: 42,
    phase: 'downloading',
    downloaded_bytes: 256,
    total_bytes: 1024,
  }
  assert.deepEqual(mergeMarketProgress(undefined, legacyActive, ctx), legacyActive)
  assert.equal(mergeMarketProgress(undefined, { ...legacyActive, active: false }, ctx), undefined)
  assert.equal(mergeMarketProgress(undefined, { ...legacyActive, package_id: 99 }, ctx), undefined)
})

test('mergeReleaseStats clears prior downloads when release tag changes and preserves zero', () => {
  const initial = mergeReleaseStats({}, 'Owner/Demo', { tag_name: 'v1.0.0', total_downloads: 42 })
  assert.deepEqual(initial, { 'owner/demo': { tag: 'v1.0.0', downloads: 42 } })

  // Same tag without download field keeps prior count
  assert.equal(mergeReleaseStats(initial, 'owner/demo', { tag_name: 'v1.0.0' }), initial)

  // Tag change without downloads clears stale count instead of carrying it over
  const tagBumpUnknown = mergeReleaseStats(initial, 'owner/demo', { tag_name: 'v2.0.0' })
  assert.deepEqual(tagBumpUnknown, { 'owner/demo': { tag: 'v2.0.0', downloads: -1 } })

  // Tag change with 0 downloads records 0 accurately
  const tagBumpZero = mergeReleaseStats(initial, 'owner/demo', { tag_name: 'v2.0.0', total_downloads: 0 })
  assert.deepEqual(tagBumpZero, { 'owner/demo': { tag: 'v2.0.0', downloads: 0 } })
})

test('reconcileAmbiguousInstallError handles matched phases, mismatched op_id, and missing snapshots', () => {
  const base = { active: false, op_id: 'op-42', downloaded_bytes: 1024, total_bytes: 1024 }
  const fallback = new Error('连接已中断')

  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, phase: 'done' }, fallback),
    { kind: 'done' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, active: true, phase: 'installing' }, fallback),
    {
      kind: 'installing',
      error: '下载已完成，路由器仍在后台写入安装，请稍后刷新「已安装」列表确认，暂勿重复安装',
    },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, active: false, phase: 'installing' }, fallback),
    { kind: 'error', error: '连接已中断' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, phase: 'canceled' }, fallback),
    { kind: 'canceled' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, phase: 'error', error: '签名校验失败' }, fallback),
    { kind: 'error', error: '签名校验失败' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, phase: 'error' }, fallback),
    { kind: 'error', error: '连接已中断' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', { ...base, op_id: 'op-99', phase: 'done' }, fallback),
    { kind: 'error', error: '连接已中断' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', undefined, fallback),
    { kind: 'error', error: '连接已中断' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('op-42', undefined, '网络超时'),
    { kind: 'error', error: '网络超时' },
  )
  assert.deepEqual(
    reconcileAmbiguousInstallError('   ', { ...base, op_id: '   ', phase: 'done' }, fallback),
    { kind: 'error', error: '连接已中断' },
  )
})

async function loadRpkgApiModule() {
  const entry = fileURLToPath(new URL('../src/rpkg-api.ts', import.meta.url))
  const stubPlugin = {
    name: 'stub-rpkg-api-deps',
    setup(build) {
      build.onResolve({ filter: /^\.\/api$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          export const api = (path, method, body, opts) => {
            globalThis.__rpkgApiCalls.push({ path, method, body, opts })
            return Promise.resolve({ ok: true, canceled: true, status: 'canceled', op_id: body?.op_id })
          }
          export const uploadForm = (path, form, onProgress, opts) => {
            globalThis.__rpkgApiCalls.push({ upload: true, path, form, opts })
            return Promise.resolve({})
          }
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

test('marketCancel requires non-empty opId and marketInstall uses 810s timeout', async () => {
  const prevCalls = globalThis.__rpkgApiCalls
  const calls = []
  globalThis.__rpkgApiCalls = calls
  try {
    const rpkgApi = await loadRpkgApiModule()
    await assert.rejects(() => rpkgApi.marketCancel(''), /缺少当前下载操作标识/)
    await assert.rejects(() => rpkgApi.marketCancel('   '), /缺少当前下载操作标识/)
    assert.equal(calls.length, 0)

    await rpkgApi.marketCancel('  op-123  ')
    assert.deepEqual(calls[0], {
      path: '/rpkg/market/cancel',
      method: 'POST',
      body: { op_id: 'op-123' },
      opts: { timeoutMs: 5000 },
    })

    await rpkgApi.marketInstall('owner/demo', 7, 2, { opId: 'op-123' })
    assert.deepEqual(calls[1], {
      path: '/rpkg/market',
      method: 'POST',
      body: { repo: 'owner/demo', package: 7, key: 2, install: true, op_id: 'op-123' },
      opts: { timeoutMs: 810_000, signal: undefined },
    })
    assert.equal('storage' in calls[1].body, false)

    await rpkgApi.marketInstall('owner/demo', 7, 2, { opId: 'op-usb', storage: 'usb' })
    assert.deepEqual(calls[2], {
      path: '/rpkg/market',
      method: 'POST',
      body: { repo: 'owner/demo', package: 7, key: 2, install: true, op_id: 'op-usb', storage: 'usb' },
      opts: { timeoutMs: 810_000, signal: undefined },
    })

    await rpkgApi.marketInstall('owner/demo', 7, 2, { opId: 'op-internal', storage: 'internal' })
    assert.deepEqual(calls[3], {
      path: '/rpkg/market',
      method: 'POST',
      body: { repo: 'owner/demo', package: 7, key: 2, install: true, op_id: 'op-internal', storage: 'internal' },
      opts: { timeoutMs: 810_000, signal: undefined },
    })

    const smallFile = { name: 'small.rpkg', size: 1024 }
    const largeFile = { name: 'big.rpkg', size: 60 * 1024 * 1024 }
    const origFormData = globalThis.FormData
    globalThis.FormData = class {
      constructor() { this.entries = [] }
      append(k, v, n) { this.entries.push([k, v, n]) }
    }
    try {
      await assert.rejects(() => rpkgApi.inspectPackage(largeFile, undefined, 'internal'), /32 MiB/)
      await rpkgApi.inspectPackage(largeFile, undefined, 'usb')
      await rpkgApi.installPackage(largeFile, undefined, 'usb')
      await rpkgApi.inspectPackage(smallFile, undefined, 'internal')
      await rpkgApi.installPackage(smallFile, undefined, 'internal')
      await rpkgApi.inspectPackage(smallFile)
      await rpkgApi.installPackage(smallFile)
      assert.deepEqual(calls.slice(4, 10).map((c) => [c.upload, c.path]), [
        [true, '/rpkg/inspect?storage=usb'],
        [true, '/rpkg/install?storage=usb'],
        [true, '/rpkg/inspect?storage=internal'],
        [true, '/rpkg/install?storage=internal'],
        [true, '/rpkg/inspect'],
        [true, '/rpkg/install'],
      ])
    } finally {
      globalThis.FormData = origFormData
    }

    await rpkgApi.fetchUSBStorage()
    await rpkgApi.bindUSBVolume('/mnt/usb1_1')
    await rpkgApi.ejectUSBVolume()
    await rpkgApi.unbindUSBVolume()
    await rpkgApi.fetchBackupPluginRecipes()
    await rpkgApi.applyBackupPluginRecipe('my/plugin')
    await rpkgApi.clearBackupPluginRecipes()
    assert.deepEqual(calls.slice(10).map((c) => [c.method ?? 'GET', c.path, c.body]), [
      ['GET', '/rpkg/usb', undefined],
      ['POST', '/rpkg/usb/bind', { mount_point: '/mnt/usb1_1' }],
      ['POST', '/rpkg/usb/eject', {}],
      ['POST', '/rpkg/usb/unbind', {}],
      ['GET', '/system/backup/plugin-recipes', undefined],
      ['POST', '/system/backup/plugin-recipes/my%2Fplugin/apply', {}],
      ['DELETE', '/system/backup/plugin-recipes', undefined],
    ])
  } finally {
    globalThis.__rpkgApiCalls = prevCalls
  }
})

async function loadApiModule() {
  const entry = fileURLToPath(new URL('../src/api.ts', import.meta.url))
  const stubPlugin = {
    name: 'stub-api-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|\.\/i18n)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn, useEffect = () => {}, useRef = init => globalThis.__pmHarness.useRef(init), useState = init => globalThis.__pmHarness.useState(init)
          export const t = { errors: {}, timedOut: 'REQUEST_TIMEOUT', invalid: 'INVALID', disconnected: 'DISCONNECTED' }
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

test('api() external AbortSignal throws RequestAbortedError distinct from internal timeout', async () => {
  const apiMod = await loadApiModule()
  const origWindow = globalThis.window
  const origFetch = globalThis.fetch
  const origClearTimeout = globalThis.clearTimeout
  const timers = new Map()
  let nextTimerId = 1

  globalThis.window = {
    setTimeout: (fn, ms) => {
      const id = nextTimerId++
      timers.set(id, { fn, ms })
      return id
    },
    clearTimeout: (id) => {
      timers.delete(id)
    },
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = (id) => {
    timers.delete(id)
  }

  try {
    // 1. Pre-aborted signal rejects immediately without calling fetch
    let fetchCalls = 0
    globalThis.fetch = async () => {
      fetchCalls++
      throw new Error('should not fetch')
    }
    const preAborted = new AbortController()
    preAborted.abort()
    await assert.rejects(
      () => apiMod.api('/rpkg/market', 'POST', { query: '' }, { signal: preAborted.signal }),
      (err) => err instanceof apiMod.RequestAbortedError && apiMod.isRequestAborted(err) && err.message === '请求已取消',
    )
    assert.equal(fetchCalls, 0)

    // 2. In-flight external abort throws RequestAbortedError and removes timers/listeners
    globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => {
        const abortErr = new Error('aborted')
        abortErr.name = 'AbortError'
        reject(abortErr)
      }, { once: true })
    })
    const controller = new AbortController()
    const pending = apiMod.api('/rpkg/market', 'POST', { query: 'dns' }, { signal: controller.signal, timeoutMs: 10_000 })
    controller.abort()
    await assert.rejects(
      () => pending,
      (err) => err instanceof apiMod.RequestAbortedError && apiMod.isRequestAborted(err),
    )
    assert.equal(timers.size, 0)

    // 3. Internal timeout throws t.timedOut (NOT RequestAbortedError)
    const activeController = new AbortController()
    const timeoutPending = apiMod.api('/rpkg/market', 'POST', { query: 'slow' }, { signal: activeController.signal, timeoutMs: 500 })
    const [entry] = [...timers.values()]
    assert.equal(entry.ms, 500)
    entry.fn()
    await assert.rejects(
      () => timeoutPending,
      (err) => err instanceof Error && err.message === 'REQUEST_TIMEOUT' && !apiMod.isRequestAborted(err),
    )
    assert.equal(timers.size, 0)
  } finally {
    globalThis.window = origWindow
    globalThis.fetch = origFetch
    globalThis.clearTimeout = origClearTimeout
  }
})

async function loadPluginMarketHarness() {
  const entry = fileURLToPath(new URL('../src/plugin-market.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-plugin-market',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/rpkg-api|\.\/space-cleanup|\.\/ui)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn
          export const useState = (init) => globalThis.__pmHarness.useState(init)
          export const useRef = (init) => globalThis.__pmHarness.useRef(init)
          export const useEffect = (fn, deps) => globalThis.__pmHarness.useEffect(fn, deps)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
        contents: `
          export const Fragment = 'Fragment'
          export const jsx = (type, props) => ({ type, props })
          export const jsxs = (type, props) => ({ type, props })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
        contents: `
          const Icon = (name) => (props) => ({ type: name, props })
          export const ArrowUpRight = Icon('ArrowUpRight')
          export const Clock = Icon('Clock')
          export const Download = Icon('Download')
          export const LoaderCircle = Icon('LoaderCircle')
          export const Package = Icon('Package')
          export const RotateCw = Icon('RotateCw')
          export const Search = Icon('Search')
          export const Star = Icon('Star')
          export const Store = Icon('Store')
          export const X = Icon('X')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/rpkg-api$/, namespace: 'stub' }, () => ({
        contents: `
          export const marketSearch = (...args) => globalThis.__pmApi.marketSearch(...args)
          export const marketRelease = (...args) => globalThis.__pmApi.marketRelease(...args)
          export const marketInstall = (...args) => globalThis.__pmApi.marketInstall(...args)
          export const marketCancel = (...args) => globalThis.__pmApi.marketCancel(...args)
          export const marketProgress = (...args) => globalThis.__pmApi.marketProgress(...args)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/space-cleanup$/, namespace: 'stub' }, () => ({
        contents: `
          export const SpaceCleanupPanel = (props) => ({ type: 'SpaceCleanupPanel', props })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Badge = comp('Badge')
          export const Button = comp('Button')
          export const Failure = comp('Failure')
          export const Loader = comp('Loader')
          export const Modal = comp('Modal')
          export const Select = comp('Select')
          export const Selection = comp('Selection')
          export const bytes = (v) => String(v ?? 0) + ' B'
          export const useConsole = () => ({ notify: (...args) => globalThis.__pmApi.notify(...args) })
          export const useModalClose = (fallback) => fallback
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

function createHookRunner(Component) {
  const states = []
  const refs = []
  const effects = []
  let sIdx = 0
  let rIdx = 0
  let eIdx = 0
  let pendingEffects = []
  let tree = null
  let currentProps = null

  const harness = {
    useState(init) {
      const idx = sIdx++
      if (!(idx in states)) states[idx] = typeof init === 'function' ? init() : init
      const setState = (next) => {
        states[idx] = typeof next === 'function' ? next(states[idx]) : next
      }
      return [states[idx], setState]
    },
    useRef(init) {
      const idx = rIdx++
      if (!(idx in refs)) refs[idx] = { current: init }
      return refs[idx]
    },
    useEffect(fn, deps) {
      const idx = eIdx++
      const prev = effects[idx]
      const changed = !prev || !deps || !prev.deps || deps.length !== prev.deps.length || deps.some((d, i) => !Object.is(d, prev.deps[i]))
      if (changed) pendingEffects.push({ idx, fn, deps })
    },
  }

  function render(props = currentProps) {
    currentProps = props
    sIdx = 0
    rIdx = 0
    eIdx = 0
    pendingEffects = []
    globalThis.__pmHarness = harness
    tree = Component(props)
    for (const eff of pendingEffects) {
      effects[eff.idx]?.cleanup?.()
      const cleanup = eff.fn()
      effects[eff.idx] = { deps: eff.deps, cleanup: typeof cleanup === 'function' ? cleanup : undefined }
    }
    return tree
  }

  function unmount() {
    for (const eff of effects) eff?.cleanup?.()
  }

  return { render, unmount, getTree: () => tree }
}

function collectNodes(node, pred, out = []) {
  if (!node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const item of node) collectNodes(item, pred, out)
    return out
  }
  if (pred(node)) out.push(node)
  if (node.props?.children !== undefined) collectNodes(node.props.children, pred, out)
  return out
}

function flattenText(node) {
  if (node == null || typeof node === 'boolean') return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(flattenText).join('')
  if (typeof node === 'object' && node.props?.children !== undefined) return flattenText(node.props.children)
  return ''
}

test('ReleaseModal disables primary install during background installation and respects search topics_known', async () => {
  const { ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval
  const timers = new Map()
  let nextTimerId = 1

  globalThis.window = {
    setTimeout: (fn, ms) => {
      const id = nextTimerId++
      timers.set(id, { fn, ms })
      return id
    },
    clearTimeout: (id) => { timers.delete(id) },
    setInterval: (fn, ms) => {
      const id = nextTimerId++
      timers.set(id, { fn, ms })
      return id
    },
    clearInterval: (id) => { timers.delete(id) },
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = (id) => { timers.delete(id) }
  globalThis.clearInterval = (id) => { timers.delete(id) }

  try {
    // 1. Background installation after ambiguous transport error locks primary button against duplicate submission.
    let installCalls = 0
    let lastOpId = ''
    let progressPhase = 'installing'
    let onInstalledCalls = 0
    let closed = false
    const notices = []
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        total_downloads: 5,
        recommended_package_id: 10,
        assets: [{ id: 10, name: 'demo-arm64.rpkg', size: 4096, arch_match: true, fits_storage: true }],
      }),
      marketInstall: async (_repo, _pkgId, _keyId, opts) => {
        installCalls++
        lastOpId = opts?.opId ?? ''
        throw new Error('请求超时')
      },
      marketCancel: async () => ({ ok: true, canceled: false, status: 'installing' }),
      marketProgress: async () => ({
        active: progressPhase === 'installing',
        op_id: lastOpId,
        repo: 'community/demo',
        package_id: 10,
        phase: progressPhase,
        downloaded_bytes: 4096,
        total_bytes: 4096,
      }),
      notify: (msg, tone) => notices.push({ msg, tone }),
    }

    const runner = createHookRunner(ReleaseModal)
    const props = {
      repo: 'community/demo',
      repoMeta: { full_name: 'community/demo', description: 'demo', stargazers_count: 1, topics: [], topics_known: true },
      close: () => { closed = true },
      onInstalled: async () => { onInstalledCalls++ },
      onOpenImport: () => {},
    }
    runner.render(props)
    await Promise.resolve()
    await Promise.resolve()
    runner.render(props)

    const findPrimaryBtn = () => collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && n.props?.kind === 'primary',
    )[0]
    const findAckBox = () => collectNodes(
      runner.getTree(),
      (n) => n.type === 'input' && n.props?.type === 'checkbox',
    )[0]

    // Third-party repo starts disabled until user acknowledges disclaimer.
    const btnLocked = findPrimaryBtn()
    assert.ok(btnLocked)
    assert.equal(btnLocked.props.disabled, true)
    const ackBox = findAckBox()
    assert.ok(ackBox, 'third-party install must render disclaimer checkbox')
    ackBox.props.onChange({ currentTarget: { checked: true } })
    runner.render(props)

    const btnBefore = findPrimaryBtn()
    assert.ok(btnBefore)
    assert.equal(btnBefore.props.disabled, false)

    // Trigger install -> transport error reconciles to active background 'installing'.
    btnBefore.props.onClick()
    await new Promise((r) => setImmediate(r))
    runner.render(props)

    const btnDuringBg = findPrimaryBtn()
    assert.equal(installCalls, 1)
    assert.equal(btnDuringBg.props.disabled, true)
    assert.match(flattenText(btnDuringBg), /后台安装/)

    // Clicking disabled handler must NOT issue a duplicate installation request.
    btnDuringBg.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.equal(installCalls, 1)

    // When background poll observes phase === 'done', it refreshes inventory and closes cleanly.
    progressPhase = 'done'
    const bgTimers = [...timers.values()].filter((t) => t.ms === 1000)
    assert.equal(bgTimers.length, 1)
    bgTimers[0].fn()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    assert.equal(onInstalledCalls, 1)
    assert.equal(closed, true)
    assert.ok(notices.some((n) => n.tone === 'ok'))
    runner.unmount()

    // 2. Search repoMeta with absent topics (topics_known !== true) requests includeRepo: true and shows uncertainty notice.
    const releaseCalls = []
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async (repo, opts) => {
        releaseCalls.push({ repo, includeRepo: opts?.includeRepo })
        return {
          tag_name: 'v1.0.0',
          total_downloads: 0,
          repo_topics_known: false,
          assets: [{ id: 1, name: 'demo-arm64.rpkg', size: 1024, arch_match: true, fits_storage: true }],
        }
      },
      marketInstall: async () => ({}),
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }

    const unknownRunner = createHookRunner(ReleaseModal)
    const unknownProps = {
      repo: 'community/no-topics',
      repoMeta: { full_name: 'community/no-topics', description: 'missing topics', stargazers_count: 2 },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    unknownRunner.render(unknownProps)
    await new Promise((r) => setImmediate(r))
    unknownRunner.render(unknownProps)
    assert.deepEqual(releaseCalls, [{ repo: 'community/no-topics', includeRepo: true }])
    assert.match(flattenText(unknownRunner.getTree()), /未能读取仓库硬件标签/)
    unknownRunner.unmount()

    // 3. Search repoMeta with explicit empty topics (topics_known: true) skips includeRepo and hides uncertainty notice.
    releaseCalls.length = 0
    const knownEmptyRunner = createHookRunner(ReleaseModal)
    const knownEmptyProps = {
      repo: 'community/empty-topics',
      repoMeta: { full_name: 'community/empty-topics', description: 'empty', stargazers_count: 2, topics: [], topics_known: true },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    knownEmptyRunner.render(knownEmptyProps)
    await new Promise((r) => setImmediate(r))
    knownEmptyRunner.render(knownEmptyProps)
    assert.deepEqual(releaseCalls, [{ repo: 'community/empty-topics', includeRepo: false }])
    assert.doesNotMatch(flattenText(knownEmptyRunner.getTree()), /未能读取仓库硬件标签/)
    knownEmptyRunner.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

test('ReleaseModal renders structured release notes and Marketplace cards expose clean GitHub links', async () => {
  const { Marketplace, ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = () => {}
  globalThis.clearInterval = () => {}

  try {
    globalThis.__pmApi = {
      marketSearch: async () => [
        {
          full_name: 'MiohalationM/zteplus-plugin-net-capture',
          description: '轻量抓包诊断工具',
          stargazers_count: 12,
          html_url: 'https://github.com/MiohalationM/zteplus-plugin-net-capture',
          topics: ['zteplus-plugin', 'zteplus-cat-monitor'],
          topics_known: true,
        },
        {
          full_name: 'community/no-url-plugin',
          description: '无外部链接测试',
          stargazers_count: 3,
          html_url: 'javascript:alert(1)',
          topics: ['zteplus-plugin'],
          topics_known: true,
        },
      ],
      marketRelease: async () => ({
        tag_name: 'v1.2.0',
        body: '## 功能亮点\n\n- **抓包引擎**：支持 `AF_PACKET` 零拷贝模式\n- 兼容精简版插件包\n\n升级后自动保留配置。',
        total_downloads: 8,
        recommended_package_id: 1,
        assets: [{ id: 1, name: 'net-capture-arm64.rpkg', size: 2048, arch_match: true, fits_storage: true }],
      }),
      marketInstall: async () => ({}),
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }

    const releaseRunner = createHookRunner(ReleaseModal)
    const releaseProps = {
      repo: 'MiohalationM/zteplus-plugin-net-capture',
      repoMeta: {
        full_name: 'MiohalationM/zteplus-plugin-net-capture',
        description: '轻量抓包诊断工具',
        stargazers_count: 12,
        html_url: 'https://github.com/MiohalationM/zteplus-plugin-net-capture',
        topics: ['zteplus-plugin'],
        topics_known: true,
      },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    releaseRunner.render(releaseProps)
    await new Promise((r) => setImmediate(r))
    releaseRunner.render(releaseProps)

    const notesNode = collectNodes(
      releaseRunner.getTree(),
      (n) => typeof n.type === 'function' && n.type.name === 'ReleaseNotes',
    )[0]
    assert.ok(notesNode)
    const notesTree = notesNode.type(notesNode.props)
    const notesContainer = collectNodes(
      notesTree,
      (n) => n.type === 'div' && n.props?.class === 'rpkg-release-body update-notes',
    )[0]
    assert.ok(notesContainer)
    assert.equal(collectNodes(notesContainer, (n) => n.props?.dangerouslySetInnerHTML !== undefined).length, 0)
    const headings = collectNodes(notesContainer, (n) => n.type === 'h4')
    const listItems = collectNodes(notesContainer, (n) => n.type === 'li')
    const boldLeads = collectNodes(notesContainer, (n) => n.type === 'strong')
    const paragraphs = collectNodes(notesContainer, (n) => n.type === 'p')
    assert.deepEqual(headings.map(flattenText), ['功能亮点'])
    assert.deepEqual(boldLeads.map(flattenText), ['抓包引擎'])
    assert.equal(listItems.length, 2)
    assert.match(flattenText(listItems[0]), /抓包引擎：支持 AF_PACKET 零拷贝模式/)
    assert.doesNotMatch(flattenText(notesContainer), /##|\*\*|`/)
    assert.deepEqual(paragraphs.map(flattenText), ['升级后自动保留配置。'])
    releaseRunner.unmount()

    const marketRunner = createHookRunner(Marketplace)
    const marketProps = {
      installedItems: [],
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    marketRunner.render(marketProps)
    await new Promise((r) => setImmediate(r))
    marketRunner.render(marketProps)

    const tree = marketRunner.getTree()
    const titleLinks = collectNodes(tree, (n) => n.type === 'a' && n.props?.class === 'market-title-link')
    assert.equal(titleLinks.length, 1)
    assert.equal(titleLinks[0].props.href, 'https://github.com/MiohalationM/zteplus-plugin-net-capture')
    assert.equal(titleLinks[0].props.target, '_blank')
    assert.equal(titleLinks[0].props.rel, 'noopener noreferrer')
    assert.equal(flattenText(titleLinks[0]), 'zteplus-plugin-net-capture')

    assert.equal(collectNodes(tree, (n) => n.props?.class === 'market-ext').length, 0)
    const statsBlocks = collectNodes(tree, (n) => n.props?.class === 'market-stats')
    assert.equal(statsBlocks.length, 2)
    assert.equal(collectNodes(statsBlocks[0], (n) => n.type === 'a').length, 0)

    const repoBtns = collectNodes(tree, (n) => n.type === 'a' && n.props?.class === 'btn ghost market-repo-btn')
    assert.equal(repoBtns.length, 1)
    assert.equal(repoBtns[0].props.href, 'https://github.com/MiohalationM/zteplus-plugin-net-capture')
    assert.equal(repoBtns[0].props['aria-label'], '在 GitHub 查看 MiohalationM/zteplus-plugin-net-capture')
    assert.match(flattenText(repoBtns[0]), /仓库/)

    const actionWrappers = collectNodes(tree, (n) => n.props?.class === 'market-card-actions')
    assert.equal(actionWrappers.length, 2)
    marketRunner.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

test('ReleaseModal displays shared thin-shell badge and runtime hint for single and multi-asset releases', async () => {
  const { ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = () => {}
  globalThis.clearInterval = () => {}

  try {
    // 1. Multi-asset release with installed runtime picks shared and shows green badge + blue hint
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async () => ({
        tag_name: 'v2.1.0',
        recommended_package_id: 3,
        recommended_reason: '已安装共享运行时，优先推荐薄壳变体（零重复闪存与内存）',
        installed_runtimes: ['zteplus-box'],
        assets: [
          { id: 1, name: 'ddns-arm64.rpkg', size: 12 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true },
          { id: 3, name: 'ddns-any-shared.rpkg', size: 2048, variant: 'shared', arch_match: true, fits_storage: true },
        ],
      }),
      marketInstall: async () => ({}),
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }
    const multiRunner = createHookRunner(ReleaseModal)
    const props = {
      repo: 'community/ddns',
      repoMeta: { full_name: 'community/ddns', description: 'ddns', stargazers_count: 5, topics: [], topics_known: true },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    multiRunner.render(props)
    await new Promise((r) => setImmediate(r))
    multiRunner.render(props)
    const multiBadges = collectNodes(multiRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.tone === 'green')
    assert.ok(multiBadges.some((b) => flattenText(b) === '轻量版'))
    assert.match(flattenText(multiRunner.getTree()), /已安装共享运行时，优先推荐薄壳变体/)
    multiRunner.unmount()

    // 2. Single shared asset without runtime shows green badge + amber runtime dependency hint
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v2.1.0',
        recommended_package_id: 9,
        recommended_reason: '内置空间紧凑，推荐薄壳变体（需配合共享运行时如 zteplus-box 使用）',
        assets: [
          { id: 9, name: 'ddns-any-shared.rpkg', size: 2048, variant: 'shared', arch_match: true, fits_storage: true },
        ],
      }),
    }
    const singleRunner = createHookRunner(ReleaseModal)
    singleRunner.render(props)
    await new Promise((r) => setImmediate(r))
    singleRunner.render(props)
    const singleBadges = collectNodes(singleRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.tone === 'green')
    assert.ok(singleBadges.some((b) => flattenText(b) === '轻量版'))
    const amberHints = collectNodes(singleRunner.getTree(), (n) => n.type === 'div' && n.props?.class === 'hint amber')
    assert.ok(amberHints.some((h) => /需配合共享运行时如 zteplus-box 使用/.test(flattenText(h))))
    singleRunner.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

test('validateUploadFile, recommendedStorageTarget, and USB market helpers handle internal vs usb', () => {
  assert.equal(MAX_INTERNAL_PACKAGE_BYTES, 32 * 1024 * 1024)
  assert.equal(MAX_USB_PACKAGE_BYTES, 128 * 1024 * 1024)

  assert.doesNotThrow(() => validateUploadFile({ name: 'ok.rpkg', size: MAX_INTERNAL_PACKAGE_BYTES }))
  assert.doesNotThrow(() => validateUploadFile({ name: 'ok.rpkg', size: MAX_INTERNAL_PACKAGE_BYTES }, 'internal'))
  assert.throws(() => validateUploadFile({ name: 'too-big.rpkg', size: MAX_INTERNAL_PACKAGE_BYTES + 1 }), /32 MiB/)
  assert.throws(() => validateUploadFile({ name: 'too-big.rpkg', size: MAX_INTERNAL_PACKAGE_BYTES + 1 }, 'internal'), /32 MiB/)
  assert.doesNotThrow(() => validateUploadFile({ name: 'usb.rpkg', size: 64 * 1024 * 1024 }, 'usb'))
  assert.doesNotThrow(() => validateUploadFile({ name: 'usb.rpkg', size: MAX_USB_PACKAGE_BYTES }, 'usb'))
  assert.throws(() => validateUploadFile({ name: 'usb.rpkg', size: MAX_USB_PACKAGE_BYTES + 1 }, 'usb'), /128 MiB/)
  assert.throws(() => validateUploadFile({ name: 'bad.zip', size: 1024 }, 'usb'), /128 MiB/)

  assert.equal(recommendedStorageTarget(undefined, true), 'internal')
  assert.equal(recommendedStorageTarget('any', true), 'internal')
  assert.equal(recommendedStorageTarget('usb_preferred', false), 'internal')
  assert.equal(recommendedStorageTarget('usb_preferred', true), 'usb')
  assert.equal(recommendedStorageTarget('usb_required', false), 'internal')
  assert.equal(recommendedStorageTarget('usb_required', true), 'usb')

  const bigUSBOnly = {
    id: 20,
    name: 'media-arm64.rpkg',
    size: 48 * 1024 * 1024,
    arch_match: true,
    fits_storage: false,
    fits_usb: true,
  }
  const hugeNoFit = {
    id: 21,
    name: 'huge-arm64.rpkg',
    size: 120 * 1024 * 1024,
    arch_match: true,
    fits_storage: false,
    fits_usb: false,
  }
  const archUnknown = { id: 22, name: 'unknown.rpkg', size: 1024, fits_usb: true }
  const archWrong = { id: 23, name: 'arm5.rpkg', size: 1024, arch_match: false, fits_usb: true }

  assert.equal(canInstallMarketPackage(bigUSBOnly), false)
  assert.equal(canInstallMarketPackage(bigUSBOnly, 'internal'), false)
  assert.equal(canInstallMarketPackage(bigUSBOnly, 'usb'), true)
  assert.equal(canInstallMarketPackage(hugeNoFit, 'usb'), false)
  assert.equal(canInstallMarketPackage(archUnknown, 'internal'), false)
  assert.equal(canInstallMarketPackage(archUnknown, 'usb'), true)
  assert.equal(canInstallMarketPackage(archWrong, 'usb'), false)
  assert.equal(canInstallMarketPackage({ id: 24, name: 'key.pub', size: 64, arch_match: true, fits_usb: true }, 'usb'), false)

  assert.equal(pickRecommendedPackage({ assets: [bigUSBOnly] }, 'internal'), 0)
  assert.equal(pickRecommendedPackage({ assets: [bigUSBOnly] }, 'usb'), 20)
  assert.equal(formatPackageOptionLabel(bigUSBOnly, 20, '48 MiB', '', 'internal'), 'media-arm64.rpkg · 48 MiB · 空间不足')
  assert.equal(formatPackageOptionLabel(bigUSBOnly, 20, '48 MiB', '', 'usb'), 'media-arm64.rpkg · 48 MiB · 推荐')

  const relWithUSB = {
    usb_bound: true,
    usb_free_bytes: 512 * 1024 * 1024,
    usb_budget_bytes: 80 * 1024 * 1024,
    assets: [bigUSBOnly],
  }
  assert.deepEqual(
    marketPackageHint(relWithUSB, bigUSBOnly, 'internal'),
    { tone: 'amber', text: '内置闪存空间不足，可切换安装目标为 USB 扩展存储' },
  )
  assert.deepEqual(
    marketPackageHint(relWithUSB, undefined, 'internal'),
    { tone: 'amber', text: '内置闪存空间不足，可切换安装目标为 USB 扩展存储' },
  )
  assert.equal(marketPackageHint(relWithUSB, bigUSBOnly, 'usb'), undefined)
  assert.deepEqual(
    marketPackageHint(relWithUSB, hugeNoFit, 'usb'),
    { tone: 'amber', text: '当前 USB 扩展盘剩余空间不足（约 80 MiB）' },
  )
  assert.deepEqual(
    marketPackageHint({ ...relWithUSB, assets: [hugeNoFit] }, undefined, 'usb'),
    { tone: 'amber', text: '当前 USB 扩展盘剩余空间不足（约 80 MiB）' },
  )
  assert.deepEqual(
    marketPackageHint(relWithUSB, { ...archWrong, fits_storage: false }, 'internal'),
    { tone: 'amber', text: '该版本超出当前可用空间，请先清理闲置插件' },
  )

  const sharedAsset = { id: 30, name: 'tool-shared.rpkg', size: 2048, variant: 'shared', arch_match: true, fits_storage: true }
  assert.deepEqual(
    marketPackageHint({ builtin_applets: ['curl', 'jq'] }, sharedAsset),
    { tone: 'blue', text: '轻量版需配合官方公共组件：内置支持 curl、jq' },
  )
  assert.deepEqual(
    marketPackageHint({ installed_runtimes: ['zteplus-box'], builtin_applets: ['curl'] }, sharedAsset),
    { tone: 'blue', text: '轻量版需配合官方公共组件：已安装 zteplus-box，内置支持 curl' },
  )
  assert.deepEqual(
    marketPackageHint(
      { recommended_package_id: 30, recommended_reason: '优先推荐薄壳变体', builtin_applets: ['curl'] },
      sharedAsset,
    ),
    { tone: 'blue', text: '优先推荐薄壳变体 · 宿主已内置支持 curl' },
  )

  // M25: unrelated installed_runtimes with shared_runtime_matched: false must NOT prefer -shared.rpkg on USB.
  const fullUsbAsset = { id: 31, name: 'tool-arm64.rpkg', size: 4096, variant: 'full', arch_match: true, fits_storage: false, fits_usb: true }
  const sharedUsbAsset = { id: 32, name: 'tool-shared.rpkg', size: 2048, variant: 'shared', arch_match: true, fits_storage: false, fits_usb: true }
  assert.equal(
    pickRecommendedPackage(
      { assets: [sharedUsbAsset, fullUsbAsset], installed_runtimes: ['other-rt'], shared_runtime_matched: false },
      'usb',
    ),
    31,
  )
  assert.equal(
    pickRecommendedPackage(
      { assets: [fullUsbAsset, sharedUsbAsset], installed_runtimes: ['other-rt'], shared_runtime_matched: true },
      'usb',
    ),
    32,
  )
  // Legacy fallback when shared_runtime_matched is undefined still works.
  assert.equal(
    pickRecommendedPackage(
      { assets: [fullUsbAsset, sharedUsbAsset], installed_runtimes: ['zteplus-box'] },
      'usb',
    ),
    32,
  )
  assert.deepEqual(
    marketPackageHint({ installed_runtimes: ['other-rt'], shared_runtime_matched: false }, sharedUsbAsset, 'usb'),
    { tone: 'amber', text: '轻量版需配合官方公共组件 zteplus-box 使用' },
  )
  assert.deepEqual(
    marketPackageHint({ installed_runtimes: ['zteplus-box'], shared_runtime_matched: true }, sharedUsbAsset, 'usb'),
    { tone: 'blue', text: '轻量版需配合官方公共组件：已安装 zteplus-box' },
  )
})

test('ReleaseModal renders USB storage selector when usb_bound and auto-selects USB for USB-only packages', async () => {
  const { ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = () => {}
  globalThis.clearInterval = () => {}

  try {
    const installCalls = []
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        usb_bound: true,
        usb_free_bytes: 2 * 1024 * 1024 * 1024,
        assets: [
          {
            id: 55,
            name: 'big-plugin-arm64.rpkg',
            size: 48 * 1024 * 1024,
            arch_match: true,
            fits_storage: false,
            fits_usb: true,
          },
        ],
      }),
      marketInstall: async (repo, pkgId, keyId, opts) => {
        installCalls.push({ repo, pkgId, keyId, storage: opts?.storage })
        return {}
      },
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }

    const runner = createHookRunner(ReleaseModal)
    const props = {
      repo: 'community/big-plugin',
      repoMeta: { full_name: 'community/big-plugin', description: 'big', stargazers_count: 1, topics: ['zteplus-usb'], topics_known: true },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)

    const targetGroup = collectNodes(
      runner.getTree(),
      (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置',
    )[0]
    assert.ok(targetGroup, 'USB storage selector should render when usb_bound is true')
    const targetBtns = collectNodes(targetGroup, (n) => n.type === 'button')
    assert.equal(targetBtns.length, 2)
    assert.equal(targetBtns[0].props['aria-pressed'], false)
    assert.equal(targetBtns[1].props['aria-pressed'], true)
    assert.match(flattenText(targetBtns[1]), /USB 扩展存储/)

    const ackBox = collectNodes(runner.getTree(), (n) => n.type === 'input' && n.props?.type === 'checkbox')[0]
    assert.ok(ackBox)
    ackBox.props.onChange({ currentTarget: { checked: true } })
    runner.render(props)

    const primaryBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && n.props?.kind === 'primary',
    )[0]
    assert.equal(primaryBtn.props.disabled, false)
    primaryBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(installCalls, [{ repo: 'community/big-plugin', pkgId: 55, keyId: 0, storage: 'usb' }])

    // Switching back to internal disables install and shows hint to switch to USB
    targetBtns[0].props.onClick()
    runner.render(props)
    assert.match(flattenText(runner.getTree()), /可切换安装目标为 USB 扩展存储/)
    const primaryInternal = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && n.props?.kind === 'primary',
    )[0]
    assert.equal(primaryInternal.props.disabled, true)
    runner.unmount()

    // Non-USB release hides storage selector completely
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        assets: [{ id: 1, name: 'small-arm64.rpkg', size: 1024, arch_match: true, fits_storage: true }],
      }),
    }
    const nonUsbRunner = createHookRunner(ReleaseModal)
    nonUsbRunner.render(props)
    await new Promise((r) => setImmediate(r))
    nonUsbRunner.render(props)
    assert.equal(
      collectNodes(nonUsbRunner.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置').length,
      0,
    )
    nonUsbRunner.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

async function loadPluginsHarness() {
  const entry = fileURLToPath(new URL('../src/plugins.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-plugins',
    setup(build) {
      build.onResolve(
        { filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/api|\.\/plugin-market|\.\/rpkg-api|\.\/space-cleanup|\.\/ui)$/ },
        (args) => ({ path: args.path, namespace: 'stub' }),
      )
      build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn
          export const useState = (init) => globalThis.__pmHarness.useState(init)
          export const useRef = (init) => globalThis.__pmHarness.useRef(init)
          export const useEffect = (fn, deps) => globalThis.__pmHarness.useEffect(fn, deps)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
        contents: `
          export const Fragment = 'Fragment'
          export const jsx = (type, props) => ({ type, props })
          export const jsxs = (type, props) => ({ type, props })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
        contents: `
          const Icon = (name) => (props) => ({ type: name, props })
          export const ArrowLeft = Icon('ArrowLeft')
          export const ArrowUpRight = Icon('ArrowUpRight')
          export const FileUp = Icon('FileUp')
          export const HardDrive = Icon('HardDrive')
          export const LoaderCircle = Icon('LoaderCircle')
          export const MoreHorizontal = Icon('MoreHorizontal')
          export const Package = Icon('Package')
          export const Play = Icon('Play')
          export const RefreshCw = Icon('RefreshCw')
          export const RotateCcw = Icon('RotateCcw')
          export const Settings = Icon('Settings')
          export const Square = Icon('Square')
          export const Store = Icon('Store')
          export const Terminal = Icon('Terminal')
          export const Trash2 = Icon('Trash2')
          export const Unplug = Icon('Unplug')
          export const Zap = Icon('Zap')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/api$/, namespace: 'stub' }, () => ({
        contents: `
          export const api = (...args) => globalThis.__pluginsApi.api(...args)
          export const useRemote = () => ({ data: undefined, error: '', reload: async () => {} })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/plugin-market$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Marketplace = comp('Marketplace')
          export const ReleaseModal = comp('ReleaseModal')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/space-cleanup$/, namespace: 'stub' }, () => ({
        contents: `
          export const SpaceCleanupPanel = (props) => ({ type: 'SpaceCleanupPanel', props })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/rpkg-api$/, namespace: 'stub' }, () => ({
        contents: `
          export const applyBackupPluginRecipe = (...args) => globalThis.__pluginsApi.applyBackupPluginRecipe?.(...args)
          export const bindUSBVolume = (...args) => globalThis.__pluginsApi.bindUSBVolume?.(...args)
          export const checkPluginUpdates = (...args) => globalThis.__pluginsApi.checkPluginUpdates?.(...args)
          export const clearBackupPluginRecipes = (...args) => globalThis.__pluginsApi.clearBackupPluginRecipes?.(...args)
          export const configurePlugin = (...args) => globalThis.__pluginsApi.configurePlugin?.(...args)
          export const deletePluginIcon = (...args) => globalThis.__pluginsApi.deletePluginIcon?.(...args)
          export const ejectUSBVolume = (...args) => globalThis.__pluginsApi.ejectUSBVolume?.(...args)
          export const fetchPluginConfig = (...args) => globalThis.__pluginsApi.fetchPluginConfig?.(...args)
          export const fetchPluginLogs = (...args) => globalThis.__pluginsApi.fetchPluginLogs?.(...args)
          export const inspectPackage = (...args) => globalThis.__pluginsApi.inspectPackage(...args)
          export const installPackage = (...args) => globalThis.__pluginsApi.installPackage(...args)
          export const pluginControl = (...args) => globalThis.__pluginsApi.pluginControl(...args)
          export const runCustomAction = (...args) => globalThis.__pluginsApi.runCustomAction?.(...args)
          export const unbindUSBVolume = (...args) => globalThis.__pluginsApi.unbindUSBVolume?.(...args)
          export const uploadPluginIcon = (...args) => globalThis.__pluginsApi.uploadPluginIcon?.(...args)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Badge = comp('Badge')
          export const Button = comp('Button')
          export const Card = comp('Card')
          export const Confirm = comp('Confirm')
          export const CopyButton = comp('CopyButton')
          export const Failure = comp('Failure')
          export const Loader = comp('Loader')
          export const Modal = comp('Modal')
          export const Password = comp('Password')
          export const Select = comp('Select')
          export const Selection = comp('Selection')
          export const Toggle = comp('Toggle')
          export const bytes = (v) => String(v ?? 0) + ' B'
          export const useAction = () => ({ busy: false, error: '', clear: () => {}, run: async (fn, msg) => { await fn(); if (msg) globalThis.__pluginsApi.notify(msg, 'ok') } })
          export const useConsole = () => ({ status: {}, tab: '', reload: async () => {}, notify: (...args) => globalThis.__pluginsApi.notify(...args) })
          export const useModalClose = (fallback) => fallback
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const code = built.outputFiles[0].text
  return import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`)
}

test('M23: USB market helpers require fits_usb === true strictly and ReleaseModal enforces it', async () => {
  const missingFitsUsb = {
    id: 40,
    name: 'mystery-arm64.rpkg',
    size: 48 * 1024 * 1024,
    arch_match: true,
    fits_storage: false,
  }
  const falseFitsUsb = { ...missingFitsUsb, id: 41, fits_usb: false }
  const trueFitsUsb = { ...missingFitsUsb, id: 42, fits_usb: true }
  const unknownArchFitsUsb = { id: 43, name: 'unmatched.rpkg', size: 1024, fits_usb: true }

  assert.equal(canInstallMarketPackage(missingFitsUsb, 'usb'), false)
  assert.equal(canInstallMarketPackage(falseFitsUsb, 'usb'), false)
  assert.equal(canInstallMarketPackage(trueFitsUsb, 'usb'), true)
  assert.equal(pickRecommendedPackage({ assets: [missingFitsUsb, falseFitsUsb] }, 'usb'), 0)
  assert.equal(pickRecommendedPackage({ assets: [missingFitsUsb, trueFitsUsb] }, 'usb'), 42)

  assert.equal(
    formatPackageOptionLabel(missingFitsUsb, 40, '48 MiB', '', 'usb'),
    'mystery-arm64.rpkg · 48 MiB · USB 空间不足',
  )
  assert.equal(
    formatPackageOptionLabel(falseFitsUsb, 41, '48 MiB', '', 'usb'),
    'mystery-arm64.rpkg · 48 MiB · USB 空间不足',
  )

  const relWithUSB = {
    usb_bound: true,
    usb_free_bytes: 512 * 1024 * 1024,
    usb_budget_bytes: 80 * 1024 * 1024,
    assets: [missingFitsUsb],
  }
  assert.deepEqual(
    marketPackageHint(relWithUSB, missingFitsUsb, 'usb'),
    { tone: 'amber', text: '当前 USB 扩展盘剩余空间不足（约 80 MiB）' },
  )
  assert.deepEqual(
    marketPackageHint(relWithUSB, missingFitsUsb, 'internal'),
    { tone: 'amber', text: '该版本超出当前可用空间，请先清理闲置插件' },
  )
  assert.deepEqual(
    marketPackageHint(relWithUSB, undefined, 'internal'),
    { tone: 'amber', text: '当前可用空间不足，请先清理闲置插件' },
  )

  const { ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = () => {}
  globalThis.clearInterval = () => {}

  try {
    // 1. Missing fits_usb: must NOT auto-select USB, badge shows USB 空间不足 on USB tab, install stays disabled
    const installCalls = []
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        usb_bound: true,
        usb_free_bytes: 2 * 1024 * 1024 * 1024,
        assets: [missingFitsUsb],
      }),
      marketInstall: async (repo, pkgId, keyId, opts) => {
        installCalls.push({ repo, pkgId, keyId, storage: opts?.storage })
        return {}
      },
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }
    const runner = createHookRunner(ReleaseModal)
    const props = {
      repo: 'community/mystery',
      repoMeta: { full_name: 'community/mystery', description: 'm', stargazers_count: 1, topics: [], topics_known: true },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    const targetGroup = collectNodes(runner.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置')[0]
    const targetBtns = collectNodes(targetGroup, (n) => n.type === 'button')
    assert.equal(targetBtns[0].props['aria-pressed'], true)
    assert.equal(targetBtns[1].props['aria-pressed'], false)
    const primaryInternal = collectNodes(runner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    assert.equal(primaryInternal.props.disabled, true)

    targetBtns[1].props.onClick()
    runner.render(props)
    const badges = collectNodes(runner.getTree(), (n) => typeof n.type === 'function' && n.props?.tone === 'amber')
    assert.ok(badges.some((b) => flattenText(b) === 'USB 空间不足'))
    assert.match(flattenText(runner.getTree()), /USB 扩展盘剩余空间不足/)
    const primaryUsb = collectNodes(runner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    assert.equal(primaryUsb.props.disabled, true)
    runner.unmount()

    // 2. fits_storage omitted (not false) + fits_usb: true must NOT auto-default to USB
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        usb_bound: true,
        assets: [unknownArchFitsUsb],
      }),
    }
    const runnerNoAuto = createHookRunner(ReleaseModal)
    runnerNoAuto.render(props)
    await new Promise((r) => setImmediate(r))
    runnerNoAuto.render(props)
    const noAutoGroup = collectNodes(runnerNoAuto.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置')[0]
    const noAutoBtns = collectNodes(noAutoGroup, (n) => n.type === 'button')
    assert.equal(noAutoBtns[0].props['aria-pressed'], true)
    assert.equal(noAutoBtns[1].props['aria-pressed'], false)
    runnerNoAuto.unmount()

    // 3. M22: ReleaseModal explicitly passes 'internal' when usb_bound, and omits storage when not usb_bound
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        usb_bound: true,
        assets: [{ id: 60, name: 'small.rpkg', size: 1024, arch_match: true, fits_storage: true, fits_usb: true }],
      }),
    }
    const runnerBound = createHookRunner(ReleaseModal)
    runnerBound.render(props)
    await new Promise((r) => setImmediate(r))
    runnerBound.render(props)
    collectNodes(runnerBound.getTree(), (n) => n.type === 'input' && n.props?.type === 'checkbox')[0].props.onChange({ currentTarget: { checked: true } })
    runnerBound.render(props)
    collectNodes(runnerBound.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    runnerBound.unmount()

    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        assets: [{ id: 61, name: 'small.rpkg', size: 1024, arch_match: true, fits_storage: true }],
      }),
    }
    const runnerUnbound = createHookRunner(ReleaseModal)
    runnerUnbound.render(props)
    await new Promise((r) => setImmediate(r))
    runnerUnbound.render(props)
    collectNodes(runnerUnbound.getTree(), (n) => n.type === 'input' && n.props?.type === 'checkbox')[0].props.onChange({ currentTarget: { checked: true } })
    runnerUnbound.render(props)
    collectNodes(runnerUnbound.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    runnerUnbound.unmount()

    assert.deepEqual(installCalls, [
      { repo: 'community/mystery', pkgId: 60, keyId: 0, storage: 'internal' },
      { repo: 'community/mystery', pkgId: 61, keyId: 0, storage: undefined },
    ])

    // 4. Non-recommended asset with fits_storage === false && fits_usb === true auto-defaults to USB
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        usb_bound: true,
        assets: [missingFitsUsb, trueFitsUsb],
      }),
    }
    const runnerAutoUsb = createHookRunner(ReleaseModal)
    runnerAutoUsb.render(props)
    await new Promise((r) => setImmediate(r))
    runnerAutoUsb.render(props)
    const autoGroup = collectNodes(runnerAutoUsb.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置')[0]
    const autoBtns = collectNodes(autoGroup, (n) => n.type === 'button')
    assert.equal(autoBtns[1].props['aria-pressed'], true)
    collectNodes(runnerAutoUsb.getTree(), (n) => n.type === 'input' && n.props?.type === 'checkbox')[0].props.onChange({ currentTarget: { checked: true } })
    runnerAutoUsb.render(props)
    assert.equal(
      collectNodes(runnerAutoUsb.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.disabled,
      false,
    )
    runnerAutoUsb.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

test('M22 + L1: ImportModal storage target preservation, usb_required gate, and runtime install-only flow', async () => {
  const { ImportModal } = await loadPluginsHarness()
  const origWindow = globalThis.window
  const origApi = globalThis.__pluginsApi
  const origHarness = globalThis.__pmHarness
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setInterval: () => 1,
    clearInterval: () => {},
  }
  globalThis.clearInterval = () => {}

  const activeUsb = {
    bound_volume_id: 'vol-1',
    beta: true,
    volumes: [],
    active_volume: {
      mount_point: '/mnt/usb1_1',
      device: '/dev/sda1',
      fs_type: 'ext4',
      total_bytes: 1024 * 1024 * 1024,
      free_bytes: 512 * 1024 * 1024,
      read_only: false,
      no_exec: false,
      exec_capable: true,
      volume_id: 'vol-1',
      bound: true,
    },
  }

  try {
    // 1. usb_required with active USB: auto-selects USB; switching back to 'internal' blocks install with amber warning
    const inspectCalls = []
    const installCalls = []
    const controlCalls = []
    const notices = []
    globalThis.__pluginsApi = {
      api: async () => ({}),
      inspectPackage: async (_file, _onProgress, storage) => {
        inspectCalls.push(storage)
        return {
          manifest: {
            format: 1,
            id: 'usb-tool',
            name: 'USB Tool',
            version: '1.0.0',
            arch: 'arm64',
            kind: 'service',
            requires: { storage: 'usb_required' },
          },
          files: [],
          package_bytes: 1024,
          expanded_bytes: 2048,
          package_sha256: 'abc',
          signature_status: 'verified',
        }
      },
      installPackage: async (_file, _onProgress, storage) => {
        installCalls.push(storage)
        return {
          id: 'usb-tool',
          manifest: { format: 1, id: 'usb-tool', name: 'USB Tool', version: '1.0.0', arch: 'arm64', kind: 'service' },
          running: false,
        }
      },
      pluginControl: async (...args) => {
        controlCalls.push(args)
        return {}
      },
      notify: (msg, tone) => notices.push({ msg, tone }),
    }

    const runner = createHookRunner(ImportModal)
    const file = { name: 'usb-tool.rpkg', size: 1024 }
    const props = { close: () => {}, items: [], reload: async () => {}, initialFile: file, usbStatus: activeUsb }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)

    runner.render({ ...props, usbStatus: { ...activeUsb, ejected: true } })
    assert.equal(collectNodes(runner.getTree(), n => n.props?.['aria-label'] === '安装位置').length, 0)
    runner.render(props)
    const targetGroup = collectNodes(runner.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置')[0]
    const targetBtns = collectNodes(targetGroup, (n) => n.type === 'button')
    assert.equal(targetBtns[1].props['aria-pressed'], true)
    assert.deepEqual(inspectCalls, ['internal'])

    // User manually switches back to internal -> blocked with exact amber warning
    targetBtns[0].props.onClick()
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    assert.deepEqual(inspectCalls, ['internal', 'internal'])
    const blockedText = flattenText(runner.getTree())
    assert.match(blockedText, /该插件要求安装到 USB 扩展存储，请切换目标位置为 USB/)
    const primaryBlocked = collectNodes(runner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    assert.equal(primaryBlocked.props.disabled, true)
    // Calling handler directly is also guarded
    await primaryBlocked.props.onClick()
    assert.equal(installCalls.length, 0)
    runner.unmount()

    // 2. Active USB with regular plugin explicitly passes 'internal' on install
    inspectCalls.length = 0
    installCalls.length = 0
    controlCalls.length = 0
    globalThis.__pluginsApi = {
      ...globalThis.__pluginsApi,
      inspectPackage: async (_file, _onProgress, storage) => {
        inspectCalls.push(storage)
        return {
          manifest: { format: 1, id: 'svc', name: 'Svc', version: '1.0.0', arch: 'arm64', kind: 'service' },
          files: [],
          package_bytes: 1024,
          expanded_bytes: 2048,
          package_sha256: 'abc',
          signature_status: 'verified',
        }
      },
      installPackage: async (_file, _onProgress, storage) => {
        installCalls.push(storage)
        return {
          id: 'svc',
          manifest: { format: 1, id: 'svc', name: 'Svc', version: '1.0.0', arch: 'arm64', kind: 'service' },
          running: false,
        }
      },
    }
    const runnerInternal = createHookRunner(ImportModal)
    runnerInternal.render(props)
    await new Promise((r) => setImmediate(r))
    runnerInternal.render(props)
    collectNodes(runnerInternal.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(inspectCalls, ['internal'])
    assert.deepEqual(installCalls, ['internal'])
    assert.deepEqual(controlCalls, [['svc', 'start']])
    runnerInternal.unmount()

    // 3. No USB bound omits storage (undefined) and kind === 'runtime' renders install-only without calling start
    inspectCalls.length = 0
    installCalls.length = 0
    controlCalls.length = 0
    globalThis.__pluginsApi = {
      ...globalThis.__pluginsApi,
      inspectPackage: async (_file, _onProgress, storage) => {
        inspectCalls.push(storage)
        return {
          manifest: { format: 1, id: 'zteplus-box', name: 'Box Runtime', version: '1.0.0', arch: 'arm64', kind: 'runtime' },
          files: [],
          package_bytes: 1024,
          expanded_bytes: 2048,
          package_sha256: 'abc',
          signature_status: 'verified',
        }
      },
      installPackage: async (_file, _onProgress, storage) => {
        installCalls.push(storage)
        return {
          id: 'zteplus-box',
          manifest: { format: 1, id: 'zteplus-box', name: 'Box Runtime', version: '1.0.0', arch: 'arm64', kind: 'runtime' },
          running: false,
        }
      },
    }
    const runnerRuntime = createHookRunner(ImportModal)
    const runtimeProps = { close: () => {}, items: [], reload: async () => {}, initialFile: file }
    runnerRuntime.render(runtimeProps)
    await new Promise((r) => setImmediate(r))
    runnerRuntime.render(runtimeProps)
    const foot = collectNodes(runnerRuntime.getTree(), (n) => n.type === 'div' && n.props?.class === 'modal-foot')[0]
    const footBtns = collectNodes(foot, (n) => typeof n.type === 'function')
    assert.deepEqual(footBtns.map(flattenText), ['取消', '立即安装'])
    footBtns[1].props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(inspectCalls, [undefined])
    assert.deepEqual(installCalls, [undefined])
    assert.deepEqual(controlCalls, [])
    runnerRuntime.unmount()
  } finally {
    globalThis.window = origWindow
    globalThis.__pluginsApi = origApi
    globalThis.__pmHarness = origHarness
    globalThis.clearInterval = origClearInterval
  }
})

test('M13: formatDynamicPorts, PluginCard, and ConfigModal surface dynamic ports cleanly', async () => {
  const baseItem = {
    id: 'dyn-dns',
    manifest: {
      format: 1,
      id: 'dyn-dns',
      name: 'Dyn DNS',
      version: '1.0.0',
      arch: 'arm64',
      kind: 'service',
      web_ui: { auto_port: true },
      network: { auto_dns_port: true, auto_redirect_tcp: true, auto_redirect_udp: true },
    },
    signature_status: 'verified',
    package_sha256: 'abc',
    state: 'running',
    running: true,
    autostart: true,
    network_config: { dns_scope: 'lan', redirect_scope: 'lan' },
    network_status: { dns_active: true, dns_answered: 12, dns_fallback: 1, redirect_active: true, ipv6_nat: false },
    active_admin_port: 18080,
    active_dns_port: 10531,
    active_redirect_tcp: 17892,
    active_redirect_udp: 17893,
    mcp_enabled: false,
    rollback_available: false,
    etag: 'e1',
  }

  assert.deepEqual(formatDynamicPorts(baseItem), ['Web :18080', 'DNS :10531', 'TCP :17892', 'UDP :17893'])
  assert.deepEqual(formatDynamicPorts({ ...baseItem, running: false }), [])
  assert.deepEqual(
    formatDynamicPorts({
      ...baseItem,
      manifest: {
        ...baseItem.manifest,
        web_ui: { port: 8080 },
        network: { dns_port: 1053, redirect_tcp_port: 7892, redirect_udp_port: 7893 },
      },
    }),
    [],
  )
  assert.deepEqual(
    formatDynamicPorts({ ...baseItem, active_admin_port: 0, active_redirect_udp: undefined }),
    ['DNS :10531', 'TCP :17892'],
  )

  const { PluginCard, ConfigModal } = await loadPluginsHarness()
  const origApi = globalThis.__pluginsApi
  const origHarness = globalThis.__pmHarness
  globalThis.__pluginsApi = { api: async () => ({}), notify: () => {} }

  try {
    const cardRunner = createHookRunner(PluginCard)
    cardRunner.render({ item: baseItem, available: true, onOpenDialog: () => {}, reload: async () => {} })
    const cardTree = cardRunner.getTree()
    const portChip = collectNodes(cardTree, (n) => n.type === 'span' && n.props?.title === '动态分配的本机端口')[0]
    assert.ok(portChip)
    assert.equal(flattenText(portChip), 'Web :18080 · DNS :10531 · TCP :17892 · UDP :17893')
    const badges = collectNodes(cardTree, (n) => typeof n.type === 'function' && n.props?.tone === 'teal')
    const dnsBadge = badges.find((b) => flattenText(b) === 'DNS 接管')
    const redirBadge = badges.find((b) => flattenText(b) === '透明转发')
    assert.equal(dnsBadge.props.title, 'DNS :10531 · 已应答 12 · 回落 1')
    assert.equal(redirBadge.props.title, 'TCP :17892 · UDP :17893 · IPv4 透明转发')
    cardRunner.unmount()

    const staticCardRunner = createHookRunner(PluginCard)
    staticCardRunner.render({
      item: {
        ...baseItem,
        manifest: {
          ...baseItem.manifest,
          web_ui: { port: 8080 },
          network: { dns_port: 1053, redirect_tcp_port: 7892 },
        },
      },
      available: true,
      onOpenDialog: () => {},
      reload: async () => {},
    })
    assert.equal(
      collectNodes(staticCardRunner.getTree(), (n) => n.type === 'span' && n.props?.title === '动态分配的本机端口').length,
      0,
    )
    const staticBadges = collectNodes(staticCardRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.tone === 'teal')
    assert.equal(staticBadges.find((b) => flattenText(b) === 'DNS 接管').props.title, '已应答 12 · 回落 1')
    assert.equal(staticBadges.find((b) => flattenText(b) === '透明转发').props.title, 'IPv4 透明转发')
    staticCardRunner.unmount()

    const cfgRunningRunner = createHookRunner(ConfigModal)
    cfgRunningRunner.render({ item: baseItem, close: () => {}, reload: async () => {} })
    const cfgRunningText = flattenText(cfgRunningRunner.getTree())
    assert.match(cfgRunningText, /端口 127\.0\.0\.1:10531（动态分配）/)
    assert.match(cfgRunningText, /TCP :17892（动态） \/ UDP :17893（动态）/)
    assert.doesNotMatch(cfgRunningText, /undefined/)
    cfgRunningRunner.unmount()

    const cfgStoppedRunner = createHookRunner(ConfigModal)
    cfgStoppedRunner.render({ item: { ...baseItem, running: false }, close: () => {}, reload: async () => {} })
    const cfgStoppedText = flattenText(cfgStoppedRunner.getTree())
    assert.match(cfgStoppedText, /动态分配本机端口/)
    assert.match(cfgStoppedText, /TCP 动态分配 \/ UDP 动态分配/)
    assert.doesNotMatch(cfgStoppedText, /undefined/)
    cfgStoppedRunner.unmount()
  } finally {
    globalThis.__pluginsApi = origApi
    globalThis.__pmHarness = origHarness
  }
})

test('A5: ReleaseModal defaults to usb when upgrading an installed USB plugin and marketPackageHint guards shared_runtime_matched=false', async () => {
  const sharedAsset = { id: 41, name: 'demo-1.0.0-arm64-shared.rpkg', size: 1024, variant: 'shared', arch_match: true, fits_storage: true, fits_usb: true }
  // Misleading recommended_reason must NOT show blue "installed" hint when shared_runtime_matched === false.
  assert.deepEqual(
    marketPackageHint(
      {
        recommended_package_id: 41,
        recommended_reason: '已安装共享运行时 other-rt',
        installed_runtimes: ['other-rt'],
        shared_runtime_matched: false,
      },
      sharedAsset,
      'usb',
    ),
    { tone: 'amber', text: '轻量版需配合官方公共组件 zteplus-box 使用' },
  )

  const { ReleaseModal } = await loadPluginMarketHarness()
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origWindow = globalThis.window
  const installCalls = []
  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.__pmApi = {
    marketSearch: async () => [],
    async marketRelease() {
      return {
        tag_name: 'v2.0.0',
        usb_bound: true,
        usb_free_bytes: 256 * 1024 * 1024,
        recommended_package_id: 51,
        assets: [
          { id: 51, name: 'demo-2.0.0-arm64.rpkg', size: 2 * 1024 * 1024, arch_match: true, fits_storage: true, fits_usb: true },
        ],
      }
    },
    async marketInstall(repo, pkgId, keyId, opts) {
      installCalls.push({ repo, pkgId, keyId, storage: opts?.storage })
    },
    async marketProgress() {
      return { active: false, downloaded_bytes: 0, total_bytes: 0 }
    },
    async marketCancel() {
      return { canceled: true }
    },
    notify: () => {},
  }
  const props = {
    repo: 'owner/demo',
    installed: {
      id: 'demo',
      storage_location: 'usb',
      manifest: { version: '1.0.0' },
    },
    close: () => {},
    onInstalled: async () => {},
    onOpenImport: () => {},
  }
  try {
    const runner = createHookRunner(ReleaseModal)
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    const installBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && n.props?.kind === 'primary',
    )[0]
    assert.ok(installBtn, 'expected upgrade button')
    const usbGroup = collectNodes(runner.getTree(), (n) => n.type === 'div' && n.props?.['aria-label'] === '安装位置')[0]
    const usbBtns = collectNodes(usbGroup, (n) => n.type === 'button')
    assert.equal(usbBtns[1].props['aria-pressed'], true)
    installBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    assert.equal(installCalls.length, 1)
    assert.equal(installCalls[0].storage, 'usb')
    runner.unmount()
  } finally {
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.window = origWindow
  }
})

test('CATEGORY_OWNED_PLUGINS deduplicates remote-access plugins from sidebar menu while keeping community plugins', () => {
  assert.deepEqual(CATEGORY_OWNED_PLUGINS, {
    'ssh-tunnel': 'remote',
    wireguard: 'remote',
    tailscale: 'remote',
  })
  const mounted = menuPlacements([
    { id: 'ssh-tunnel', title: 'SSH 内网穿透', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/ssh-tunnel/', running: true, kind: 'service' },
    { id: 'wireguard', title: 'WireGuard', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/wireguard/', running: true, kind: 'service' },
    { id: 'tailscale', title: 'Tailscale', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/tailscale/', running: true, kind: 'service' },
    { id: 'community-tool', title: '社区工具', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/community-tool/', running: true, kind: 'service' },
    { id: 'static-page', title: '静态页', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/static-page/', running: false, kind: 'page' },
    { id: 'stopped-svc', title: '已停止', mount: 'menu', web_ui_path: '/api/v1/rpkg-ui/stopped-svc/', running: false, kind: 'service' },
  ])
  assert.deepEqual(mounted.map((p) => p.id), ['community-tool', 'static-page'])
})

test('smart install plan, light-variant eligibility, space shortage detection, and runtime_outdated parsing', () => {
  const shared = { id: 101, name: 'ddns-shared.rpkg', size: 120 * 1024, variant: 'shared', arch_match: true, fits_storage: true, fits_usb: true }
  const full = { id: 102, name: 'ddns-full.rpkg', size: 3.2 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true, fits_usb: true }

  const chainPlan = resolveSmartInstallPlan({
    assets: [shared, full],
    shared_package_id: 101,
    standalone_package_id: 102,
    shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
    shared_runtime_matched: false,
    plugin_budget_bytes: 5 * 1024 * 1024,
  })
  assert.equal(chainPlan.mode, 'chain_runtime')
  assert.equal(chainPlan.sharedAsset?.id, 101)
  assert.equal(chainPlan.standaloneAsset?.id, 102)

  const tightPlan = resolveSmartInstallPlan({
    assets: [shared, full],
    shared_package_id: 101,
    standalone_package_id: 102,
    shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
    shared_runtime_matched: false,
    plugin_budget_bytes: 2 * 1024 * 1024,
  })
  assert.equal(tightPlan.mode, 'normal')

  const usbPlan = resolveSmartInstallPlan({
    assets: [shared, full],
    shared_package_id: 101,
    standalone_package_id: 102,
    shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
    shared_runtime_matched: false,
    plugin_budget_bytes: 1 * 1024 * 1024,
  }, 'usb')
  assert.equal(usbPlan.mode, 'chain_runtime')

  const readyPlan = resolveSmartInstallPlan({
    assets: [shared, full],
    shared_package_id: 101,
    standalone_package_id: 102,
    shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
    shared_runtime_matched: true,
    plugin_budget_bytes: 1 * 1024 * 1024,
  })
  assert.equal(readyPlan.mode, 'shared_ready')

  assert.equal(
    canSwitchToLightVariant({
      id: 'ddns',
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      manifest: { format: 1, id: 'ddns', name: 'DDNS', version: '1.0.0', arch: 'arm64', kind: 'service' },
      disk_bytes: 2 * 1024 * 1024,
    }, true),
    true,
  )
  assert.equal(
    canSwitchToLightVariant({
      id: 'ddns',
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      manifest: { format: 1, id: 'ddns', name: 'DDNS', version: '1.0.0', arch: 'arm64', kind: 'service' },
      disk_bytes: 2 * 1024 * 1024,
    }, false),
    false,
  )
  assert.equal(
    canSwitchToLightVariant({
      id: 'ddns',
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      manifest: { format: 1, id: 'ddns', name: 'DDNS', version: '1.0.0', arch: 'arm64', kind: 'service', requires_pkg: { id: OFFICIAL_RUNTIME_ID } },
      disk_bytes: 3729 * 1024,
    }, true),
    false,
  )
  assert.equal(
    canSwitchToLightVariant({
      id: 'ddns',
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      manifest: { format: 1, id: 'ddns', name: 'DDNS', version: '1.0.0', arch: 'arm64', kind: 'service', requires_pkg: { id: OFFICIAL_RUNTIME_ID, optional: true } },
      disk_bytes: 2 * 1024 * 1024,
    }, true),
    true,
  )
  assert.equal(
    canSwitchToLightVariant({
      id: OFFICIAL_RUNTIME_ID,
      market_repo: OFFICIAL_RUNTIME_REPO,
      manifest: { format: 1, id: OFFICIAL_RUNTIME_ID, name: 'Box', version: '2.2.0', arch: 'arm64', kind: 'runtime' },
      disk_bytes: 3 * 1024 * 1024,
    }, true),
    false,
  )
  assert.equal(
    canSwitchToLightVariant({
      id: 'community-app',
      market_repo: 'other/zteplus-plugin-app',
      manifest: { format: 1, id: 'community-app', name: 'App', version: '1.0.0', arch: 'arm64', kind: 'service' },
      disk_bytes: 3 * 1024 * 1024,
    }, true),
    false,
  )

  assert.equal(isSpaceShortageError('可用闪存空间不足，请先清理'), true)
  assert.equal(isSpaceShortageError('USB 可用空间不足，已拒绝写入（当前可用 40.0 MiB，本次需约 10.0 MiB，安全底线 64.0 MiB）'), true)
  assert.equal(isSpaceShortageError('insufficient_space'), true)
  assert.equal(isSpaceShortageError('out of space'), true)
  assert.equal(isSpaceShortageError('内存执行缓存空间不足，解压运行时入口超出预算（本次可用 12.0 MiB，缓存已用 36.0 / 48.0 MiB；请停止其他插件释放缓存）'), false)
  assert.equal(isSpaceShortageError('内存运行盘（tmpfs）剩余空间不足（当前可用 4.0 MiB，需预留 8.0 MiB 安全余量）'), false)
  assert.equal(isSpaceShortageError('network timeout'), false)

  assert.deepEqual(
    parseRuntimeOutdatedError({
      code: 'runtime_outdated',
      message: '请先升级官方公共组件',
      details: {
        error: 'runtime_outdated',
        reason: 'outdated',
        required_id: 'zteplus-box',
        required_min_version: '2.2.0',
        installed_version: '2.1.0',
        required_repo: OFFICIAL_RUNTIME_REPO,
      },
    }),
    {
      kind: 'outdated',
      reason: 'outdated',
      message: '请先升级官方公共组件',
      requiredId: 'zteplus-box',
      requiredMinVersion: '2.2.0',
      installedVersion: '2.1.0',
      requiredRepo: OFFICIAL_RUNTIME_REPO,
      canAutoChainOfficial: true,
    },
  )
  // H2: third-party dependency or runtime_unavailable must NOT allow official auto-chaining
  assert.deepEqual(
    parseRuntimeOutdatedError({
      code: 'runtime_outdated',
      message: '缺少第三方运行时',
      details: {
        error: 'runtime_outdated',
        reason: 'missing',
        required_id: 'third-party-rt',
        required_repo: 'other/runtime',
      },
    }),
    {
      kind: 'outdated',
      reason: 'missing',
      message: '缺少第三方运行时',
      requiredId: 'third-party-rt',
      requiredMinVersion: undefined,
      installedVersion: undefined,
      requiredRepo: 'other/runtime',
      canAutoChainOfficial: false,
    },
  )
  assert.deepEqual(
    parseRuntimeOutdatedError({
      code: 'runtime_unavailable',
      message: '公共组件所在 U 盘未接入',
      details: {
        error: 'runtime_unavailable',
        reason: 'usb_detached',
        required_id: OFFICIAL_RUNTIME_ID,
        required_repo: OFFICIAL_RUNTIME_REPO,
      },
    }),
    {
      kind: 'unavailable',
      reason: 'usb_detached',
      message: '公共组件所在 U 盘未接入',
      requiredId: OFFICIAL_RUNTIME_ID,
      requiredMinVersion: undefined,
      installedVersion: undefined,
      requiredRepo: OFFICIAL_RUNTIME_REPO,
      canAutoChainOfficial: false,
    },
  )
  assert.equal(parseRuntimeOutdatedError({ code: 'other', message: 'boom' }), undefined)
})

test('ReleaseModal performs 2-step chained install and shows inline SpaceCleanupPanel on flash shortage', async () => {
  const { ReleaseModal } = await loadPluginMarketHarness()
  const origWindow = globalThis.window
  const origPmApi = globalThis.__pmApi
  const origPmHarness = globalThis.__pmHarness
  const origClearTimeout = globalThis.clearTimeout
  const origClearInterval = globalThis.clearInterval

  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    dispatchEvent: () => true,
  }
  globalThis.clearTimeout = () => {}
  globalThis.clearInterval = () => {}

  try {
    // 1. Smart 2-step chained install
    const calls = []
    globalThis.__pmApi = {
      marketSearch: async () => [],
      marketRelease: async (repo) => {
        calls.push(['release', repo])
        if (repo === OFFICIAL_RUNTIME_REPO) {
          return {
            tag_name: 'v2.2.0',
            recommended_package_id: 900,
            assets: [
              { id: 900, name: 'zteplus-box-arm64.rpkg', size: 2.8 * 1024 * 1024, arch_match: true, fits_storage: true },
              { id: 901, name: 'zteplus-box.pub', size: 64 },
            ],
          }
        }
        return {
          tag_name: 'v1.0.0',
          shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
          shared_package_id: 201,
          standalone_package_id: 202,
          shared_runtime_matched: false,
          plugin_budget_bytes: 6 * 1024 * 1024,
          assets: [
            { id: 201, name: 'ssh-tunnel-shared.rpkg', size: 120 * 1024, variant: 'shared', arch_match: true, fits_storage: true },
            { id: 202, name: 'ssh-tunnel-arm64.rpkg', size: 3.1 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true },
          ],
        }
      },
      marketInstall: async (repo, pkgId, keyId) => {
        calls.push(['install', repo, pkgId, keyId])
        return { id: 'ssh-tunnel', manifest: { name: 'SSH 内网穿透', kind: 'service' } }
      },
      marketCancel: async () => ({ ok: true, canceled: true }),
      marketProgress: async () => ({ active: false, downloaded_bytes: 0, total_bytes: 0 }),
      notify: () => {},
    }

    const runner = createHookRunner(ReleaseModal)
    const props = {
      repo: 'MiohalationM/zteplus-plugin-ssh-tunnel',
      repoMeta: { full_name: 'MiohalationM/zteplus-plugin-ssh-tunnel', description: 'tunnel', stargazers_count: 1, topics: [], topics_known: true },
      close: () => {},
      onInstalled: async () => {},
      onOpenImport: () => {},
    }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    const primaryBtn = collectNodes(runner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    assert.match(flattenText(primaryBtn), /推荐安装（自动配好官方公共组件）/)
    const altBtn = collectNodes(runner.getTree(), (n) => n.type === 'button' && n.props?.class === 'market-alt-link')[0]
    assert.match(flattenText(altBtn), /仅装独立版 \(3\.1 MiB\)/)

    primaryBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(calls, [
      ['release', 'MiohalationM/zteplus-plugin-ssh-tunnel'],
      ['release', OFFICIAL_RUNTIME_REPO],
      ['install', OFFICIAL_RUNTIME_REPO, 900, 901],
      ['install', 'MiohalationM/zteplus-plugin-ssh-tunnel', 201, 0],
    ])
    runner.unmount()

    // 2. All arch-matched packages out of internal flash -> inline SpaceCleanupPanel shown immediately
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        plugin_free_bytes: 1200 * 1024,
        assets: [
          { id: 301, name: 'big-arm64.rpkg', size: 4 * 1024 * 1024, arch_match: true, fits_storage: false },
        ],
      }),
    }
    const shortageRunner = createHookRunner(ReleaseModal)
    shortageRunner.render(props)
    await new Promise((r) => setImmediate(r))
    shortageRunner.render(props)
    assert.equal(
      collectNodes(shortageRunner.getTree(), (n) => typeof n.type === 'function' && n.type.name === 'SpaceCleanupPanel').length,
      1,
    )
    shortageRunner.unmount()

    // 3. HTTP 409 runtime_outdated offers 1-click upgrade chain
    const pmAndApi = await esbuild.build({
      stdin: {
        contents: `export * from './plugin-market.tsx'; export { ApiError } from './api.ts'`,
        resolveDir: fileURLToPath(new URL('../src', import.meta.url)),
        loader: 'ts',
      },
      bundle: true,
      write: false,
      format: 'esm',
      jsx: 'automatic',
      jsxImportSource: 'preact',
      plugins: [
        {
          name: 'stub-outdated',
          setup(build) {
            build.onResolve({ filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/rpkg-api|\.\/space-cleanup|\.\/ui)$/ }, (args) => ({
              path: args.path,
              namespace: 'stub',
            }))
            build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
              contents: `
                export const useCallback = (fn) => fn
                export const useState = (init) => globalThis.__pmHarness.useState(init)
                export const useRef = (init) => globalThis.__pmHarness.useRef(init)
                export const useEffect = (fn, deps) => globalThis.__pmHarness.useEffect(fn, deps)
              `,
              loader: 'js',
            }))
            build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
              contents: `
                export const Fragment = 'Fragment'
                export const jsx = (type, props) => ({ type, props })
                export const jsxs = (type, props) => ({ type, props })
              `,
              loader: 'js',
            }))
            build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
              contents: `
                const Icon = (name) => (props) => ({ type: name, props })
                export const ArrowUpRight = Icon('ArrowUpRight')
                export const Clock = Icon('Clock')
                export const Download = Icon('Download')
                export const LoaderCircle = Icon('LoaderCircle')
                export const Package = Icon('Package')
                export const RotateCw = Icon('RotateCw')
                export const Search = Icon('Search')
                export const Star = Icon('Star')
                export const Store = Icon('Store')
                export const X = Icon('X')
              `,
              loader: 'js',
            }))
            build.onLoad({ filter: /^\.\/rpkg-api$/, namespace: 'stub' }, () => ({
              contents: `
                export const marketSearch = (...args) => globalThis.__pmApi.marketSearch(...args)
                export const marketRelease = (...args) => globalThis.__pmApi.marketRelease(...args)
                export const marketInstall = (...args) => globalThis.__pmApi.marketInstall(...args)
                export const marketCancel = (...args) => globalThis.__pmApi.marketCancel(...args)
                export const marketProgress = (...args) => globalThis.__pmApi.marketProgress(...args)
              `,
              loader: 'js',
            }))
            build.onLoad({ filter: /^\.\/space-cleanup$/, namespace: 'stub' }, () => ({
              contents: `export const SpaceCleanupPanel = (props) => ({ type: 'SpaceCleanupPanel', props })`,
              loader: 'js',
            }))
            build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
              contents: `
                const comp = (name) => (props) => ({ type: name, props })
                export const Badge = comp('Badge')
                export const Button = comp('Button')
                export const Failure = comp('Failure')
                export const Loader = comp('Loader')
                export const Modal = comp('Modal')
                export const Select = comp('Select')
                export const Selection = comp('Selection')
                export const bytes = (v) => String(v ?? 0) + ' B'
                export const useConsole = () => ({ notify: (...args) => globalThis.__pmApi.notify(...args) })
                export const useModalClose = (fallback) => fallback
              `,
              loader: 'js',
            }))
          },
        },
      ],
    })
    const { ReleaseModal: OutdatedModal, ApiError: BundledApiError } = await import(
      `data:text/javascript;base64,${Buffer.from(pmAndApi.outputFiles[0].text, 'utf8').toString('base64')}`
    )
    const outdatedCalls = []
    let outdatedAttempt = 0
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async (repo) => {
        outdatedCalls.push(['release', repo])
        if (repo === OFFICIAL_RUNTIME_REPO) {
          return {
            tag_name: 'v2.2.0',
            recommended_package_id: 910,
            assets: [{ id: 910, name: 'zteplus-box-arm64.rpkg', size: 2.8 * 1024 * 1024, arch_match: true, fits_storage: true }],
          }
        }
        return {
          tag_name: 'v1.0.0',
          shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
          shared_package_id: 401,
          shared_runtime_matched: true,
          assets: [{ id: 401, name: 'ddns-shared.rpkg', size: 120 * 1024, variant: 'shared', arch_match: true, fits_storage: true }],
        }
      },
      marketInstall: async (repo, pkgId) => {
        outdatedCalls.push(['install', repo, pkgId])
        if (repo !== OFFICIAL_RUNTIME_REPO && outdatedAttempt++ === 0) {
          throw new BundledApiError('runtime_outdated', '官方公共组件版本过低，请先升级', 0, 409, {
            error: 'runtime_outdated',
            required_id: OFFICIAL_RUNTIME_ID,
            required_repo: OFFICIAL_RUNTIME_REPO,
            required_min_version: '2.2.0',
          })
        }
        return { id: 'ddns', manifest: { name: 'DDNS', kind: 'service' } }
      },
    }
    const outdatedRunner = createHookRunner(OutdatedModal)
    outdatedRunner.render(props)
    await new Promise((r) => setImmediate(r))
    outdatedRunner.render(props)
    const firstBtn = collectNodes(outdatedRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    firstBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    outdatedRunner.render(props)
    const upgradeLink = collectNodes(
      outdatedRunner.getTree(),
      (n) => n.type === 'button' && n.props?.class === 'market-err-action' && flattenText(n) === '升级官方公共组件并继续安装',
    )[0]
    assert.ok(upgradeLink, 'expected 1-click runtime upgrade action button')
    upgradeLink.props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(outdatedCalls, [
      ['release', 'MiohalationM/zteplus-plugin-ssh-tunnel'],
      ['install', 'MiohalationM/zteplus-plugin-ssh-tunnel', 401],
      ['release', OFFICIAL_RUNTIME_REPO],
      ['install', OFFICIAL_RUNTIME_REPO, 910],
      ['install', 'MiohalationM/zteplus-plugin-ssh-tunnel', 401],
    ])
    outdatedRunner.unmount()

    // 4. Switching preferredVariant on the same repo re-applies shared selection,
    //    and a dropped response in step 1 reconciles activeOpIdRef (boxOpId), not stale plugin opId.
    let dropStep1OpId = ''
    let step1Done = false
    let fetchCount = 0
    const stepCalls = []
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async (repo) => {
        fetchCount++
        if (repo === OFFICIAL_RUNTIME_REPO) {
          return {
            tag_name: 'v2.2.0',
            recommended_package_id: 920,
            assets: [{ id: 920, name: 'zteplus-box-arm64.rpkg', size: 2.8 * 1024 * 1024, arch_match: true, fits_storage: true, fits_usb: true }],
          }
        }
        return {
          tag_name: 'v1.0.0',
          recommended_package_id: 502,
          shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
          shared_package_id: 501,
          standalone_package_id: 502,
          shared_runtime_matched: step1Done,
          plugin_budget_bytes: 6 * 1024 * 1024,
          assets: [
            { id: 501, name: 'demo-shared.rpkg', size: 120 * 1024, variant: 'shared', arch_match: true, fits_storage: true, fits_usb: true },
            { id: 502, name: 'demo-full.rpkg', size: 3 * 1024 * 1024, variant: 'full', arch_match: true, fits_storage: true, fits_usb: true },
          ],
        }
      },
      marketInstall: async (repo, pkgId, _keyId, opts) => {
        stepCalls.push([repo, pkgId, opts?.storage])
        if (repo === OFFICIAL_RUNTIME_REPO) {
          dropStep1OpId = opts?.opId ?? ''
          step1Done = true
          throw new Error('网络中断')
        }
        return { id: 'demo', manifest: { name: 'Demo', kind: 'service' } }
      },
      marketProgress: async () => ({
        active: false,
        op_id: dropStep1OpId,
        repo: OFFICIAL_RUNTIME_REPO,
        package_id: 920,
        phase: 'done',
        downloaded_bytes: 100,
        total_bytes: 100,
      }),
    }
    let closedAfterChain = false
    const chainDropRunner = createHookRunner(ReleaseModal)
    const baseProps = { ...props, close: () => { closedAfterChain = true } }
    chainDropRunner.render(baseProps)
    await new Promise((r) => setImmediate(r))
    chainDropRunner.render(baseProps)
    const fetchesBeforeSwitch = fetchCount
    chainDropRunner.render({ ...baseProps, preferredVariant: 'shared' })
    await new Promise((r) => setImmediate(r))
    chainDropRunner.render({ ...baseProps, preferredVariant: 'shared' })
    assert.ok(fetchCount > fetchesBeforeSwitch, 'switching preferredVariant on same repo should re-fetch release')

    const chainBtn = collectNodes(chainDropRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0]
    chainBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    // Step 1 drop reconciled as done MUST advance automatically into step 2 target install and then close!
    assert.deepEqual(stepCalls, [
      [OFFICIAL_RUNTIME_REPO, 920, undefined],
      ['MiohalationM/zteplus-plugin-ssh-tunnel', 501, undefined],
    ])
    assert.equal(closedAfterChain, true)
    chainDropRunner.unmount()

    // A background runtime completion must survive a render during onInstalled.
    stepCalls.length = 0
    step1Done = false
    closedAfterChain = false
    let pollRuntime
    const oldTimer = globalThis.window.setTimeout
    globalThis.window.setTimeout = (fn) => { pollRuntime = fn; return 1 }
    const doneProgress = globalThis.__pmApi.marketProgress
    globalThis.__pmApi.marketProgress = async () => {
      globalThis.__pmApi.marketProgress = doneProgress
      return { ...(await doneProgress()), active: true, phase: 'installing' }
    }
    const bgRunner = createHookRunner(ReleaseModal)
    bgRunner.render({ ...baseProps, preferredVariant: 'shared', onInstalled: async () => { bgRunner.render() } })
    await new Promise((r) => setImmediate(r))
    bgRunner.render()
    collectNodes(bgRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    bgRunner.render()
    assert.equal(stepCalls.length, 1)
    pollRuntime()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(stepCalls, [
      [OFFICIAL_RUNTIME_REPO, 920, undefined],
      [props.repo, 501, undefined],
    ])
    assert.equal(closedAfterChain, true)
    bgRunner.unmount()
    globalThis.window.setTimeout = oldTimer

    // 5. H1: step 1 failure keeps retry targeting step 1 (runtime), NOT skipping to step 2!
    //    M2: when runtimeStorage='internal' and target is USB, step 1 preserves 'internal'.
    const retryCalls = []
    let failStep1Once = true
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async (repo) => {
        if (repo === OFFICIAL_RUNTIME_REPO) {
          return {
            tag_name: 'v2.3.0',
            recommended_package_id: 930,
            assets: [{ id: 930, name: 'zteplus-box-arm64.rpkg', size: 2.8 * 1024 * 1024, arch_match: true, fits_storage: true, fits_usb: true }],
          }
        }
        return {
          tag_name: 'v1.0.0',
          usb_bound: true,
          usb_free_bytes: 128 * 1024 * 1024,
          shared_runtime_repo: OFFICIAL_RUNTIME_REPO,
          shared_package_id: 601,
          shared_runtime_matched: false,
          assets: [{ id: 601, name: 'ssh-tunnel-shared.rpkg', size: 120 * 1024, variant: 'shared', arch_match: true, fits_storage: true, fits_usb: true }],
        }
      },
      marketInstall: async (repo, pkgId, _keyId, opts) => {
        retryCalls.push([repo, pkgId, opts?.storage])
        if (repo === OFFICIAL_RUNTIME_REPO && failStep1Once) {
          failStep1Once = false
          throw new BundledApiError('insufficient_space', '可用闪存空间不足', 0, 409)
        }
        return { id: 'ssh-tunnel', manifest: { name: 'SSH 内网穿透', kind: 'service' } }
      },
    }
    const retryRunner = createHookRunner(ReleaseModal)
    const usbProps = {
      ...props,
      runtimeStorage: 'internal',
      installed: { id: 'ssh-tunnel', storage_location: 'usb', manifest: { version: '1.0.0' } },
    }
    retryRunner.render(usbProps)
    await new Promise((r) => setImmediate(r))
    retryRunner.render(usbProps)
    collectNodes(retryRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    retryRunner.render(usbProps)
    const cleanupNode = collectNodes(
      retryRunner.getTree(),
      (n) => typeof n.type === 'function' && n.type.name === 'SpaceCleanupPanel',
    )[0]
    assert.ok(cleanupNode, 'expected inline SpaceCleanupPanel on step-1 space shortage')
    cleanupNode.props.onRetry()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(retryCalls, [
      [OFFICIAL_RUNTIME_REPO, 930, 'internal'],
      [OFFICIAL_RUNTIME_REPO, 930, 'internal'],
      ['MiohalationM/zteplus-plugin-ssh-tunnel', 601, 'usb'],
    ])
    retryRunner.unmount()

    // 6. H1: background stale op_id polling stops after bounded retry cap (15 polls)
    const bgTimers = new Map()
    let bgTid = 1
    globalThis.window.setTimeout = (fn) => {
      const id = bgTid++
      bgTimers.set(id, fn)
      return id
    }
    globalThis.window.clearTimeout = (id) => { bgTimers.delete(id) }
    let capOpId = ''
    let progressCalls = 0
    globalThis.__pmApi = {
      ...globalThis.__pmApi,
      marketRelease: async () => ({
        tag_name: 'v1.0.0',
        recommended_package_id: 701,
        assets: [{ id: 701, name: 'demo.rpkg', size: 2048, arch_match: true, fits_storage: true }],
      }),
      marketInstall: async (_repo, _pkgId, _keyId, opts) => {
        capOpId = opts?.opId ?? ''
        throw new Error('请求超时')
      },
      marketProgress: async () => {
        progressCalls += 1
        return {
          active: true,
          op_id: progressCalls === 1 ? capOpId : 'unrelated-op',
          phase: 'installing',
          downloaded_bytes: 0,
          total_bytes: 0,
        }
      },
    }
    const capRunner = createHookRunner(ReleaseModal)
    capRunner.render(props)
    await new Promise((r) => setImmediate(r))
    capRunner.render(props)
    collectNodes(capRunner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
    await new Promise((r) => setImmediate(r))
    capRunner.render(props)
    // Wait until bounded poll triggers error
    for (let i = 0; i < 20 && bgTimers.size > 0; i++) {
      const entries = [...bgTimers.entries()]
      bgTimers.clear()
      for (const [, fn] of entries) await fn()
      await new Promise((r) => setImmediate(r))
      capRunner.render(props)
    }
    assert.ok(
      collectNodes(capRunner.getTree(), (n) => n.props?.error === '无法确认后台安装进度，请刷新「已安装」列表确认').length > 0,
      'stale op_id polling must stop after bounded cap',
    )
    capRunner.unmount()

    // 7. H2: third-party required_repo and runtime_unavailable never show official auto-chain button
    for (const [code, details] of [
      ['runtime_outdated', { error: 'runtime_outdated', required_id: 'third-party-rt', required_repo: 'someone/rt' }],
      ['runtime_unavailable', { error: 'runtime_unavailable', reason: 'usb_detached', required_id: OFFICIAL_RUNTIME_ID, required_repo: OFFICIAL_RUNTIME_REPO }],
    ]) {
      globalThis.__pmApi = {
        ...globalThis.__pmApi,
        marketRelease: async () => ({
          tag_name: 'v1.0.0',
          recommended_package_id: 801,
          assets: [{ id: 801, name: 'demo.rpkg', size: 2048, arch_match: true, fits_storage: true }],
        }),
        marketInstall: async () => { throw new BundledApiError(code, '依赖异常', 0, 409, details) },
      }
      const h2Runner = createHookRunner(ReleaseModal)
      h2Runner.render(props)
      await new Promise((r) => setImmediate(r))
      h2Runner.render(props)
      collectNodes(h2Runner.getTree(), (n) => typeof n.type === 'function' && n.props?.kind === 'primary')[0].props.onClick()
      await new Promise((r) => setImmediate(r))
      h2Runner.render(props)
      assert.equal(
        collectNodes(h2Runner.getTree(), (n) => n.type === 'button' && flattenText(n) === '升级官方公共组件并继续安装').length,
        0,
        `must not offer official auto-chain for ${code}`,
      )
      h2Runner.unmount()
    }
  } finally {
    globalThis.window = origWindow
    globalThis.__pmApi = origPmApi
    globalThis.__pmHarness = origPmHarness
    globalThis.clearTimeout = origClearTimeout
    globalThis.clearInterval = origClearInterval
  }
})

test('SpaceCleanupPanel cleans system backup, plugin rollback, sorts by disk_bytes, and reveals retry', async () => {
  const entry = fileURLToPath(new URL('../src/space-cleanup.tsx', import.meta.url))
  const stubPlugin = {
    name: 'stub-space-cleanup',
    setup(build) {
      build.onResolve({ filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/api|\.\/rpkg-api|\.\/ui)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
        contents: `
          export const useCallback = (fn) => fn
          export const useState = (init) => globalThis.__pmHarness.useState(init)
          export const useEffect = (fn, deps) => globalThis.__pmHarness.useEffect(fn, deps)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
        contents: `
          export const Fragment = 'Fragment'
          export const jsx = (type, props) => ({ type, props })
          export const jsxs = (type, props) => ({ type, props })
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
        contents: `
          const Icon = (name) => (props) => ({ type: name, props })
          export const HardDrive = Icon('HardDrive')
          export const RefreshCw = Icon('RefreshCw')
          export const Trash2 = Icon('Trash2')
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/api$/, namespace: 'stub' }, () => ({
        contents: `export const api = (...args) => globalThis.__scApi.api(...args)`,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/rpkg-api$/, namespace: 'stub' }, () => ({
        contents: `
          export const clearPluginRollback = (...args) => globalThis.__scApi.clearPluginRollback(...args)
          export const pluginControl = (...args) => globalThis.__scApi.pluginControl(...args)
        `,
        loader: 'js',
      }))
      build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
        contents: `
          const comp = (name) => (props) => ({ type: name, props })
          export const Badge = comp('Badge')
          export const Button = comp('Button')
          export const Failure = comp('Failure')
          export const bytes = (v) => String(v ?? 0) + ' B'
          export const useConsole = () => ({ status: { storage: { plugin_free_bytes: 1024 } }, reload: async () => {}, notify: (...args) => globalThis.__scApi.notify(...args) })
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  const { SpaceCleanupPanel } = await import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`)
  const calls = []
  let retried = false
  let hasBackup = true
  let hasRollback = true
  globalThis.__scApi = {
    api: async (path, method = 'GET') => {
      calls.push([method, path])
      if (path === '/system/update/backup' && method === 'DELETE') {
        hasBackup = false
        return {}
      }
      if (path === '/system/update') {
        return { pending: false, backup: { exists: hasBackup, size: 2 * 1024 * 1024, version: '2.1.0' } }
      }
      if (path === '/rpkg') {
        return {
          available: true,
          quarantined: 0,
          items: [
            {
              id: 'small-svc',
              manifest: { format: 1, id: 'small-svc', name: '小插件', version: '1.0.0', arch: 'arm64', kind: 'service' },
              disk_bytes: 300 * 1024,
              rollback_available: hasRollback,
              prev_bytes: hasRollback ? 200 * 1024 : 0,
            },
            {
              id: OFFICIAL_RUNTIME_ID,
              manifest: { format: 1, id: OFFICIAL_RUNTIME_ID, name: '官方公共组件', version: '2.2.0', arch: 'arm64', kind: 'runtime' },
              disk_bytes: 3 * 1024 * 1024,
              depended_by: ['small-svc'],
              rollback_available: false,
            },
            {
              id: 'usb-only',
              storage_location: 'usb',
              manifest: { format: 1, id: 'usb-only', name: 'USB 插件', version: '1.0.0', arch: 'arm64', kind: 'service' },
              disk_bytes: 10 * 1024 * 1024,
              rollback_available: true,
              prev_bytes: 5 * 1024 * 1024,
              internal_prev_bytes: 0,
            },
          ],
        }
      }
      return {}
    },
    clearPluginRollback: async (id) => {
      calls.push(['DELETE_RB', id])
      hasRollback = false
      return { ok: true, id, freed_bytes: 200 * 1024 }
    },
    pluginControl: async (id, act) => {
      calls.push(['CTRL', id, act])
      return { ok: true }
    },
    notify: () => {},
  }
  const origPmHarness = globalThis.__pmHarness
  try {
    const runner = createHookRunner(SpaceCleanupPanel)
    const props = { freeBytes: 1024, onRetry: () => { retried = true } }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)

    const text = flattenText(runner.getTree())
    assert.match(text, /主程序旧版备份/)
    assert.match(text, /清理旧版备份/)
    assert.match(text, /清理回滚备份/)
    // L3: internal flash cleanup MUST hide USB-only plugin with zero internal_prev_bytes!
    assert.doesNotMatch(text, /USB 插件/)
    // Sorted by disk_bytes descending: 官方公共组件 (3 MiB) before 小插件 (300 KiB)
    assert.ok(text.lastIndexOf('官方公共组件') < text.lastIndexOf('小插件'))

    const rmBtns = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && flattenText(n) === '卸载',
    )
    assert.equal(rmBtns[0].props.disabled, true)

    const cleanSysBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && flattenText(n) === '清理旧版备份',
    )[0]
    cleanSysBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    assert.ok(calls.some((c) => c[0] === 'DELETE' && c[1] === '/system/update/backup'))

    const cleanRbBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && flattenText(n) === '清理回滚备份',
    )[0]
    cleanRbBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    assert.ok(calls.some((c) => c[0] === 'DELETE_RB' && c[1] === 'small-svc'))

    const retryBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && flattenText(n) === '重试安装',
    )[0]
    assert.ok(retryBtn)
    retryBtn.props.onClick()
    assert.equal(retried, true)
    runner.unmount()

    // L3: USB shortage view omits internal system backup and internal plugins, showing USB plugin only
    const usbRunner = createHookRunner(SpaceCleanupPanel)
    const usbProps = { targetStorage: 'usb', freeBytes: 512 * 1024 }
    usbRunner.render(usbProps)
    await new Promise((r) => setImmediate(r))
    usbRunner.render(usbProps)
    const usbText = flattenText(usbRunner.getTree())
    assert.match(usbText, /快速释放 USB 空间/)
    assert.match(usbText, /USB 插件/)
    assert.doesNotMatch(usbText, /主程序旧版备份/)
    assert.doesNotMatch(usbText, /小插件/)
    usbRunner.unmount()
  } finally {
    delete globalThis.__scApi
    globalThis.__pmHarness = origPmHarness
  }
})

test('H7: ImportModal preserves install_only choice when retrying after space cleanup', async () => {
  const entry = fileURLToPath(new URL('../src/plugins.tsx', import.meta.url))
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [
      {
        name: 'stub-h7',
        setup(build) {
          build.onResolve(
            { filter: /^(preact\/hooks|preact\/jsx-runtime|lucide-preact|\.\/api|\.\/plugin-market|\.\/rpkg-api|\.\/space-cleanup|\.\/ui)$/ },
            (args) => ({ path: args.path, namespace: 'stub' }),
          )
          build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
            contents: `
              export const useCallback = (fn) => fn
              export const useState = (init) => globalThis.__pmHarness.useState(init)
              export const useRef = (init) => globalThis.__pmHarness.useRef(init)
              export const useEffect = (fn, deps) => globalThis.__pmHarness.useEffect(fn, deps)
            `,
            loader: 'js',
          }))
          build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
            contents: `
              export const Fragment = 'Fragment'
              export const jsx = (type, props) => ({ type, props })
              export const jsxs = (type, props) => ({ type, props })
            `,
            loader: 'js',
          }))
          build.onLoad({ filter: /^lucide-preact$/, namespace: 'stub' }, () => ({
            contents: `
              const Icon = (name) => (props) => ({ type: name, props })
              export const ArrowLeft = Icon('ArrowLeft'), ArrowUpRight = Icon('ArrowUpRight'), FileUp = Icon('FileUp'), HardDrive = Icon('HardDrive'), LoaderCircle = Icon('LoaderCircle'), MoreHorizontal = Icon('MoreHorizontal'), Package = Icon('Package'), Play = Icon('Play'), RefreshCw = Icon('RefreshCw'), RotateCcw = Icon('RotateCcw'), Settings = Icon('Settings'), Square = Icon('Square'), Store = Icon('Store'), Terminal = Icon('Terminal'), Trash2 = Icon('Trash2'), Unplug = Icon('Unplug'), Zap = Icon('Zap')
            `,
            loader: 'js',
          }))
          build.onLoad({ filter: /^\.\/api$/, namespace: 'stub' }, () => ({
            contents: `export const api = (...args) => globalThis.__h7Api.api(...args); export const useRemote = () => ({ data: undefined, error: '', reload: async () => {} })`,
            loader: 'js',
          }))
          build.onLoad({ filter: /^\.\/plugin-market$/, namespace: 'stub' }, () => ({
            contents: `export const Marketplace = (props) => ({ type: 'Marketplace', props }); export const ReleaseModal = (props) => ({ type: 'ReleaseModal', props })`,
            loader: 'js',
          }))
          build.onLoad({ filter: /^\.\/space-cleanup$/, namespace: 'stub' }, () => ({
            contents: `export const SpaceCleanupPanel = (props) => ({ type: 'SpaceCleanupPanel', props })`,
            loader: 'js',
          }))
          build.onLoad({ filter: /^\.\/rpkg-api$/, namespace: 'stub' }, () => ({
            contents: `
              export const applyBackupPluginRecipe = () => {}, bindUSBVolume = () => {}, checkPluginUpdates = () => {}, clearBackupPluginRecipes = () => {}, configurePlugin = () => {}, deletePluginIcon = () => {}, ejectUSBVolume = () => {}, fetchPluginConfig = () => {}, fetchPluginLogs = () => {}, runCustomAction = () => {}, unbindUSBVolume = () => {}, uploadPluginIcon = () => {}
              export const inspectPackage = (...args) => globalThis.__h7Api.inspectPackage(...args)
              export const installPackage = (...args) => globalThis.__h7Api.installPackage(...args)
              export const pluginControl = (...args) => globalThis.__h7Api.pluginControl(...args)
            `,
            loader: 'js',
          }))
          build.onLoad({ filter: /^\.\/ui$/, namespace: 'stub' }, () => ({
            contents: `
              const comp = (name) => (props) => ({ type: name, props })
              export const Badge = comp('Badge'), Button = comp('Button'), Card = comp('Card'), Confirm = comp('Confirm'), CopyButton = comp('CopyButton'), Failure = comp('Failure'), Loader = comp('Loader'), Modal = comp('Modal'), Password = comp('Password'), Select = comp('Select'), Selection = comp('Selection'), Toggle = comp('Toggle')
              export const bytes = (v) => String(v ?? 0) + ' B'
              export const useAction = () => ({
                busy: false,
                error: globalThis.__h7Api.actionError || '',
                clear: () => { globalThis.__h7Api.actionError = '' },
                run: async (fn) => {
                  try { globalThis.__h7Api.actionError = ''; await fn() }
                  catch (e) { globalThis.__h7Api.actionError = e?.message || String(e) }
                },
              })
              export const useConsole = () => ({ status: {}, tab: '', reload: async () => {}, notify: () => {} })
              export const useModalClose = (fallback) => fallback
            `,
            loader: 'js',
          }))
        },
      },
    ],
  })
  const { ImportModal } = await import(
    `data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`
  )
  const origHarness = globalThis.__pmHarness
  const origWindow = globalThis.window
  const ctrlCalls = []
  let failOnce = true
  globalThis.window = {
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
  }
  globalThis.__h7Api = {
    actionError: '',
    api: async () => ({}),
    inspectPackage: async () => ({
      manifest: { format: 1, id: 'demo-svc', name: 'Demo Svc', version: '1.0.0', arch: 'arm64', kind: 'service' },
      files: [],
      package_bytes: 1024,
      expanded_bytes: 2048,
      package_sha256: 'abc',
      signature_status: 'verified',
      warnings: [],
    }),
    installPackage: async () => {
      if (failOnce) {
        failOnce = false
        throw new Error('可用闪存空间不足')
      }
      return { id: 'demo-svc', running: false, manifest: { format: 1, id: 'demo-svc', name: 'Demo Svc', version: '1.0.0', arch: 'arm64', kind: 'service' } }
    },
    pluginControl: async (id, act) => {
      ctrlCalls.push([id, act])
      return { ok: true }
    },
  }
  try {
    const runner = createHookRunner(ImportModal)
    const props = {
      close: () => {},
      items: [],
      reload: async () => {},
      initialFile: { name: 'demo-svc.rpkg', size: 1024 },
    }
    runner.render(props)
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    const installOnlyBtn = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && flattenText(n) === '仅安装',
    )[0]
    assert.ok(installOnlyBtn, 'expected 仅安装 button')
    installOnlyBtn.props.onClick()
    await new Promise((r) => setImmediate(r))
    runner.render(props)
    const cleanup = collectNodes(
      runner.getTree(),
      (n) => typeof n.type === 'function' && n.type.name === 'SpaceCleanupPanel',
    )[0]
    assert.ok(cleanup, 'expected SpaceCleanupPanel in ImportModal')
    cleanup.props.onRetry()
    await new Promise((r) => setImmediate(r))
    assert.deepEqual(ctrlCalls, [], 'retrying failed 仅安装 must NOT start plugin')
    runner.unmount()
  } finally {
    delete globalThis.__h7Api
    globalThis.__pmHarness = origHarness
    globalThis.window = origWindow
  }
})

test('resolveUSBShareInfo formats stock Samba status and dynamic router IP without hardcoding', () => {
  assert.equal(resolveUSBShareInfo(undefined, '192.168.31.1'), null)
  assert.equal(resolveUSBShareInfo({ present: false, samba_enabled: true }, '192.168.31.1'), null)

  assert.deepEqual(
    resolveUSBShareInfo(
      { present: true, samba_enabled: true, netbios_name: ' ZTE-NAS ' },
      '192.168.31.1',
    ),
    {
      sambaEnabled: true,
      statusLabel: '已开启',
      netbiosName: 'ZTE-NAS',
      host: '192.168.31.1',
      uncPath: '\\\\192.168.31.1',
      smbUrl: 'smb://192.168.31.1',
    },
  )

  assert.deepEqual(
    resolveUSBShareInfo(
      { present: true, samba_enabled: false },
      '10.0.0.1',
    ),
    {
      sambaEnabled: false,
      statusLabel: '未开启',
      netbiosName: undefined,
      host: '10.0.0.1',
      uncPath: '\\\\10.0.0.1',
      smbUrl: 'smb://10.0.0.1',
    },
  )

  assert.deepEqual(
    resolveUSBShareInfo(
      { present: true, samba_enabled: true },
      '[fd00::1]',
    ),
    {
      sambaEnabled: true,
      statusLabel: '已开启',
      netbiosName: undefined,
      host: 'fd00::1',
      uncPath: undefined,
      smbUrl: 'smb://[fd00::1]',
    },
  )
})

test('USBStorageModal shows read-only Samba status & dynamic LAN share hint only when hardware.usb.present is true', async () => {
  const { USBStorageModal } = await loadPluginsHarness()
  const origHarness = globalThis.__pmHarness
  const origLocation = globalThis.location
  globalThis.__pluginsApi = { notify: () => {} }
  globalThis.location = { hostname: '192.168.88.1' }
  try {
    // Hidden when usbInfo.present is false or omitted.
    const hiddenRunner = createHookRunner(USBStorageModal)
    hiddenRunner.render({
      close: () => {},
      usb: { volumes: [], beta: true },
      usbInfo: { present: false, connected_devices: 0, samba_enabled: true },
      reload: async () => {},
    })
    assert.equal(flattenText(hiddenRunner.getTree()).includes('原厂局域网共享'), false)
    hiddenRunner.unmount()

    // Shown with dynamic host, NetBIOS name, and CopyButton values when present=true & samba_enabled=true.
    const onRunner = createHookRunner(USBStorageModal)
    onRunner.render({
      close: () => {},
      usb: { volumes: [], beta: true },
      usbInfo: { present: true, connected_devices: 1, samba_enabled: true, netbios_name: 'SR1010-USB' },
      reload: async () => {},
    })
    const onText = flattenText(onRunner.getTree())
    assert.equal(onText.includes('原厂局域网共享（Samba）'), true)
    assert.equal(onText.includes('已开启'), true)
    assert.equal(onText.includes('SR1010-USB'), true)
    assert.equal(onText.includes('\\\\192.168.88.1'), true)
    assert.equal(onText.includes('smb://192.168.88.1'), true)
    assert.equal(onText.includes('192.168.5.1'), false)
    const copyBtns = collectNodes(
      onRunner.getTree(),
      (n) => typeof n.type === 'function' && n.type(n.props)?.type === 'CopyButton',
    )
    assert.deepEqual(
      copyBtns.map((b) => b.props.value),
      ['\\\\192.168.88.1', 'smb://192.168.88.1'],
    )
    onRunner.unmount()

    // Shows 未开启 + read-only hint when samba_enabled=false.
    const offRunner = createHookRunner(USBStorageModal)
    offRunner.render({
      close: () => {},
      usb: { volumes: [], beta: true },
      usbInfo: { present: true, connected_devices: 1, samba_enabled: false },
      reload: async () => {},
    })
    const offText = flattenText(offRunner.getTree())
    assert.equal(offText.includes('未开启'), true)
    assert.equal(offText.includes('可在原厂管理页开启文件共享'), true)
    offRunner.unmount()
  } finally {
    delete globalThis.__pluginsApi
    globalThis.__pmHarness = origHarness
    if (origLocation === undefined) delete globalThis.location
    else globalThis.location = origLocation
  }
})

test('v2.3.1 UX regressions: update failure near buttons, non-flickering sidebar placements, PluginFrame lifecycle', async () => {
  const maintSrc = readFileSync(new URL('../src/maintenance.tsx', import.meta.url), 'utf8')
  const failIdx = maintSrc.indexOf('<Failure error={action.error || fetchError} />')
  const notesIdx = maintSrc.indexOf('<ReleaseNotes notes={check?.notes} />')
  assert.ok(failIdx > 0 && notesIdx > 0 && failIdx < notesIdx, 'UpdateCard <Failure> must render above release notes/settings')
  assert.ok(maintSrc.includes("notify(msg, 'warn')"), 'previewFetch errors must also surface a warning toast')
  assert.ok(maintSrc.includes("fetchProgress?.phase === 'error'"), 'terminal error phase must lock cancel button')

  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  assert.ok(!mainSrc.includes("'/rpkg/placements' : null, 15000, { clearOnRefresh: true }"), 'sidebar placements must not clear on refresh/focus')
  assert.ok(mainSrc.includes("useRef<string | null>(null)"), 'initial status hydration must not trigger duplicate /rpkg/placements fetch')
  assert.ok(mainSrc.includes("status === undefined || status.plugins?.installed"), 'placements fetch should run in parallel with initial /status')
  assert.ok(!mainSrc.includes('projected.error ? []'), 'transient placements poll errors must keep last-known sidebar menu')

  const remoteSrc = readFileSync(new URL('../src/remote.tsx', import.meta.url), 'utf8')
  assert.ok(remoteSrc.includes("{ shareCache: true }"), 'RemoteAccessPage should reuse shared /rpkg inventory cache across tab switches')
  assert.ok(remoteSrc.includes('<PluginFrame') && remoteSrc.includes('effectiveSelectedId'), 'RemoteAccessPage should use keyed PluginFrame and sync deep-link selection')

  const pluginsSrc = readFileSync(new URL('../src/plugins.tsx', import.meta.url), 'utf8')
  assert.ok(pluginsSrc.includes("{ shareCache: true }"), 'PluginsPage should reuse shared /rpkg inventory cache')
  assert.ok(pluginsSrc.includes('<PluginFrame'), 'PluginsPage should use keyed PluginFrame')

  // Behavioral test for PluginFrame: onLoad immediately clears loading overlay without race.
  const built = await esbuild.build({
    entryPoints: [fileURLToPath(new URL('../src/rpkg-frame.tsx', import.meta.url))],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [
      {
        name: 'stub-rpkg-frame-deps',
        setup(build) {
          build.onResolve({ filter: /^preact\/(hooks|jsx-runtime)$/ }, (args) => ({ path: args.path, namespace: 'stub' }))
          build.onResolve({ filter: /^\.\/ui$/ }, () => ({ path: 'ui', namespace: 'stub' }))
          build.onLoad({ filter: /^preact\/jsx-runtime$/, namespace: 'stub' }, () => ({
            contents: `export const Fragment = Symbol('Fragment'); export function jsx(type, props) { return { type, props }; } export const jsxs = jsx;`,
            loader: 'js',
          }))
          build.onLoad({ filter: /^preact\/hooks$/, namespace: 'stub' }, () => ({
            contents: `
              export function useState(init) { return globalThis.__pmHarness.useState(init); }
              export function useRef(init) { return globalThis.__pmHarness.useRef(init); }
              export function useEffect(fn, deps) { return globalThis.__pmHarness.useEffect(fn, deps); }
            `,
            loader: 'js',
          }))
          build.onLoad({ filter: /^ui$/, namespace: 'stub' }, () => ({
            contents: `export function Loader() { return { type: 'Loader', props: {} }; }`,
            loader: 'js',
          }))
        },
      },
    ],
  })
  const mod = await import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text).toString('base64')}`)
  const listeners = new Map()
  const origWin = globalThis.window
  const origHarness = globalThis.__pmHarness
  globalThis.window = {
    location: { origin: 'https://router.test' },
    addEventListener(type, fn) { listeners.set(type, fn) },
    removeEventListener(type) { listeners.delete(type) },
  }
  const runner = createHookRunner(mod.PluginFrame)
  try {
    runner.render({ src: '/api/v1/rpkg-ui/ssh-tunnel/', title: 'SSH', notify: () => {} })
    const findNode = (node, pred) => collectNodes(node, pred)[0] ?? null
    const loadingBefore = findNode(runner.getTree(), (n) => n.props?.class?.includes?.('rpkg-frame-loading'))
    const iframeBefore = findNode(runner.getTree(), (n) => n.type === 'iframe')
    assert.ok(loadingBefore, 'PluginFrame must show loading overlay before onLoad')
    assert.ok(iframeBefore.props.class.includes('loading'), 'iframe starts in loading class')
    // Simulate onLoad firing immediately (even before/without height postMessage): must stay ready!
    iframeBefore.props.onLoad()
    runner.render()
    assert.equal(findNode(runner.getTree(), (n) => n.props?.class?.includes?.('rpkg-frame-loading')), null, 'loading overlay must disappear after onLoad')
    assert.ok(findNode(runner.getTree(), (n) => n.type === 'iframe').props.class.includes('ready'), 'iframe must transition to ready')
    runner.unmount()
  } finally {
    globalThis.__pmHarness = origHarness
    if (origWin === undefined) delete globalThis.window
    else globalThis.window = origWin
  }
})


test('USB panel binds log settings and stopped migrations to the displayed disk and plugin revision', async () => {
  const { USBStorageModal } = await loadPluginsHarness()
  const runner = createHookRunner(USBStorageModal)
  const calls = []
  const before = globalThis.__pluginsApi
  const original = globalThis.__pmHarness
  globalThis.__pluginsApi = { api: async (...args) => { calls.push(args) }, notify() {} }
  const volume = { mount_point: '/mnt/demo', volume_id: 'selected', bound: true, free_bytes: 1 << 28, total_bytes: 1 << 29 }
  const item = { id: 'runner', manifest: { name: 'Runner' }, etag: 'rev', state: 'stopped', storage_location: 'internal' }
  const usb = { active_volume: volume, bound_volume_id: 'selected', volumes: [volume], events: true, plugin_logs: false }
  const props = { usb, items: [item], close() {}, adoptUSB() {}, reload: async () => {} }
  const nodes = (type) => collectNodes(runner.getTree(), n => typeof n.type === 'function' && n.type(n.props)?.type === type)
  try {
    runner.render(props)
    assert.equal(flattenText(runner.getTree()).split('/mnt/demo').length, 2)
    const logs = nodes('Toggle').find(n => n.props.label === '归档插件输出')
    logs.props.onChange({ currentTarget: { checked: true } })
    await Promise.resolve()
    assert.deepEqual(calls[0].slice(0, 3), ['/rpkg/usb/logs', 'PUT', { volume_id: 'selected', events: true, plugin_logs: true }])
    const move = () => nodes('Button').find(n => flattenText(n).includes('移至 USB'))
    move().props.onClick()
    runner.render()
    runner.render({ ...props, items: [{ ...item, etag: 'changed' }] })
    assert.equal(nodes('Confirm').length, 0)
    runner.render(props)
    move().props.onClick()
    runner.render()
    await nodes('Confirm')[0].props.task()
    assert.deepEqual(calls[1].slice(0,3), ['/rpkg/runner/storage', 'PUT', { volume_id: 'selected', storage: 'usb', etag: 'rev' }])
    let refreshed = false
    globalThis.__pluginsApi.api = async () => { throw Object.assign(Error('版本冲突'), { status: 409 }) }
    runner.render({ ...props, reload: async () => { refreshed = true } })
    move().props.onClick()
    runner.render()
    await assert.rejects(nodes('Confirm')[0].props.task(), /版本冲突/)
    runner.render()
    assert.equal(refreshed, true)
    assert.equal(nodes('Confirm').length, 0)
    assert.ok(nodes('Failure').some(n => n.props.error?.includes('重新选择')))
    for (const override of [{ active_volume: null }, { ejected: true }, { active_volume: { ...volume, read_only: true } }]) {
      runner.render({ ...props, usb: { ...usb, ...override } })
      assert.ok(!move() || move().props.disabled)
    }
  } finally {
    runner.unmount()
    globalThis.__pluginsApi = before
    globalThis.__pmHarness = original
  }
})

test('USB log PUT survives a failed refresh and blocks stale sibling writes until resynced', async () => {
  const { USBStorageModal } = await loadPluginsHarness()
  const { useRemote, api } = await loadApiModule()
  const before = [globalThis.__pmHarness, globalThis.__pluginsApi, globalThis.fetch, globalThis.window]
  const writes = []
  let disk = { bound_volume_id: 'disk', volumes: [], events: false, plugin_logs: false }
  let fail = false
  globalThis.window = { setTimeout }
  globalThis.__pluginsApi = { api, notify() {} }
  globalThis.fetch = async (path, { method, body }) => {
    if (method === 'PUT') {
      assert.equal(path, '/api/v1/rpkg/usb/logs')
      const data = JSON.parse(body)
      writes.push(data)
      disk = { ...disk, events: data.events, plugin_logs: data.plugin_logs, archived: 7 }
    } else if (fail) {
      return Response.json({ message: 'offline' }, { status: 500 })
    }
    return Response.json(disk)
  }
  let source
  const runner = createHookRunner(() => {
    source = useRemote('/rpkg/usb')
    return USBStorageModal({ usb: source.data, adoptUSB: source.adopt, refreshError: source.error, reload: source.reload, close() {} })
  })
  const toggle = i => collectNodes(runner.getTree(), n => n.props?.onChange && n.props.label)[i].props
  const check = () => ({ currentTarget: { checked: true } })
  try {
    runner.render()
    await source.reload()
    runner.render()
    fail = true
    toggle(0).onChange(check())
    await new Promise(resolve => setImmediate(resolve))
    runner.render()
    assert.ok(source.error)
    assert.equal(source.data.archived, 7)
    assert.equal(toggle(0).checked, true)
    assert.equal(toggle(1).disabled, true)
    toggle(1).onChange(check())
    assert.equal(writes.length, 1)
    fail = false
    await source.reload()
    runner.render()
    assert.equal(toggle(1).disabled, false)
    toggle(1).onChange(check())
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(writes[1], { volume_id: 'disk', events: true, plugin_logs: true })
  } finally {
    runner.unmount()
    ;[globalThis.__pmHarness, globalThis.__pluginsApi, globalThis.fetch, globalThis.window] = before
  }
})

test('hasPluginUpdate detects available/manual market updates and suppresses same-version or non-market items', () => {
  assert.equal(normalizePluginVersion(' v1.2.3 '), '1.2.3')
  assert.equal(normalizePluginVersion('V2.0.0'), '2.0.0')
  assert.equal(
    hasPluginUpdate({
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      update_status: 'available',
      latest_version: 'v1.3.0',
      manifest: { version: '1.2.0' },
    }),
    true,
  )
  assert.equal(
    hasPluginUpdate({
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      update_status: 'manual',
      latest_version: 'v1.3.0',
      manifest: { version: '1.2.0' },
    }),
    true,
  )
  // Same version after stripping leading "v" must NOT falsely show update badge.
  assert.equal(
    hasPluginUpdate({
      market_repo: 'MiohalationM/zteplus-plugin-ddns',
      update_status: 'available',
      latest_version: 'v1.2.0',
      manifest: { version: '1.2.0' },
    }),
    false,
  )
  // Current, failed, updated, empty, or local (no market_repo) plugins must NOT show update badge.
  for (const status of ['current', 'failed', 'updated', '', undefined]) {
    assert.equal(
      hasPluginUpdate({
        market_repo: 'MiohalationM/zteplus-plugin-ddns',
        update_status: status,
        latest_version: 'v1.3.0',
        manifest: { version: '1.2.0' },
      }),
      false,
    )
  }
  assert.equal(
    hasPluginUpdate({
      update_status: 'available',
      latest_version: 'v1.3.0',
      manifest: { version: '1.2.0' },
    }),
    false,
  )

  const pluginsSrc = readFileSync(new URL('../src/plugins.tsx', import.meta.url), 'utf8')
  assert.ok(pluginsSrc.includes('checkPluginUpdates'), 'PluginsPage should wire on-demand checkPluginUpdates')
  assert.ok(pluginsSrc.includes('rpkg-update-pill'), 'PluginCard should render clickable update pill')
})

test('market update pill bypasses cached release and summary scopes results to marketplace', () => {
  const page = readFileSync(new URL('../src/plugins.tsx', import.meta.url), 'utf8')
  const modal = readFileSync(new URL('../src/plugin-market.tsx', import.meta.url), 'utf8')
  assert.match(page, /class="rpkg-update-pill"[^>]*=> onOpenDialog\(\{[^}]*forceRefresh: true/)
  assert.ok(page.includes('forceRefresh={dialog.forceRefresh}'))
  assert.ok(modal.includes('void fetchRelease(forceRefresh)'))
  assert.match(modal, /marketRelease\(repo, \{[^}]*\brefresh,/)
  assert.ok(page.includes('发现 ${res.available} 个插件有新版本'))
  assert.ok(page.includes('另有 ${res.failed} 个检查失败'))
  assert.ok(page.includes('已从市场安装的插件均为最新版本'))
})

test('delisted marketplace plugins stay neutral and never show update pill', () => {
  assert.equal(
    hasPluginUpdate({
      market_repo: 'alice/removed-plugin',
      update_status: 'delisted',
      latest_version: 'v9.9.9',
      manifest: { version: '1.0.0' },
    }),
    false,
  )
  const page = readFileSync(new URL('../src/plugins.tsx', import.meta.url), 'utf8')
  const modal = readFileSync(new URL('../src/plugin-market.tsx', import.meta.url), 'utf8')
  assert.ok(page.includes("item.update_status === 'delisted'"), 'PluginCard should render neutral delisted badge')
  assert.ok(page.includes('市场已下架'), 'PluginCard should use neutral delisted wording')
  assert.ok(page.includes('已安装的市场插件仓库均已下架，已跳过更新检查'))
  assert.ok(modal.includes('market_delisted'), 'ReleaseModal should handle HTTP 410 market_delisted cleanly')
  assert.ok(modal.includes('onRepoDelisted'), 'ReleaseModal should notify list to prune stale delisted repo')
})
