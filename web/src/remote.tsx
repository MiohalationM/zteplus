import { useEffect, useRef, useState } from 'preact/hooks'
import { ArrowUpRight, Download, Globe, Network, Play, Plus, ShieldCheck } from 'lucide-preact'
import { useRemote } from './api'
import { ReleaseModal } from './plugin-market'
import { OFFICIAL_RUNTIME_ID, type PluginInventory, type PluginItem } from './rpkg'
import { pluginControl } from './rpkg-api'
import { Badge, Button, Card, Failure, Loader, Selection, useAction, useConsole } from './ui'

type RemoteCatalogItem = {
  id: string
  repo: string
  name: string
  desc: string
  tag?: string
  recommended?: boolean
}

export const REMOTE_ACCESS_CATALOG: readonly RemoteCatalogItem[] = [
  {
    id: 'ssh-tunnel',
    repo: 'MiohalationM/zteplus-plugin-ssh-tunnel',
    name: 'SSH 内网穿透',
    desc: '通过自有 VPS 反向隧道回连，适合搭配 Cloudflare、Caddy 或 Nginx 访问家庭服务。',
    tag: '推荐',
    recommended: true,
  },
  {
    id: 'wireguard',
    repo: 'MiohalationM/zteplus-plugin-wireguard',
    name: 'WireGuard 组网',
    desc: '轻量点对点加密隧道，适合有公网 IP 或中转节点的手机、电脑直连回家。',
  },
  {
    id: 'tailscale',
    repo: 'MiohalationM/zteplus-plugin-tailscale',
    name: 'Tailscale 组网',
    desc: '免公网 IP 异地组网，扫码登录后即可安全访问家里局域网设备。',
  },
]

function CatalogIcon({ id }: { id: string }) {
  if (id === 'wireguard') return <ShieldCheck size={19} />
  if (id === 'tailscale') return <Network size={19} />
  return <Globe size={19} />
}

export default function RemoteAccessPage() {
  const { tab, reload: reloadConsole, notify } = useConsole()
  const source = useRemote<PluginInventory>('/rpkg', 10000)
  const startAction = useAction()
  const [selectedId, setSelectedId] = useState('')
  const [installRepo, setInstallRepo] = useState<string>()
  const [frameHeight, setFrameHeight] = useState<number | null>(null)
  const iframeRef = useRef<HTMLIFrameElement>(null)

  const inv = source.data
  const allItems = inv?.items ?? []

  const findInstalled = (cat: RemoteCatalogItem): PluginItem | undefined =>
    allItems.find((i) => i.id === cat.id || i.market_repo?.toLowerCase() === cat.repo.toLowerCase())

  const installedEntries = REMOTE_ACCESS_CATALOG
    .map((cat) => ({ cat, item: findInstalled(cat) }))
    .filter((x): x is { cat: RemoteCatalogItem; item: PluginItem } => !!x.item)
  const missingEntries = REMOTE_ACCESS_CATALOG.filter((cat) => !findInstalled(cat))

  const queryUi = new URLSearchParams(tab ?? '').get('ui') || ''
  useEffect(() => {
    if (!installedEntries.length) {
      setSelectedId('')
      return
    }
    if (queryUi && installedEntries.some((x) => x.item.id === queryUi)) {
      setSelectedId(queryUi)
      return
    }
    if (!selectedId || !installedEntries.some((x) => x.item.id === selectedId)) {
      const firstRunning = installedEntries.find((x) => x.item.running && x.item.web_ui_path)
      setSelectedId((firstRunning ?? installedEntries[0]).item.id)
    }
  }, [queryUi, installedEntries.map((x) => `${x.item.id}:${x.item.running ? 1 : 0}`).join(',')])

  const activeEntry = installedEntries.find((x) => x.item.id === selectedId) ?? installedEntries[0]
  const activeItem = activeEntry?.item
  const activeReady = !!(inv?.available && activeItem && (activeItem.running || activeItem.manifest.kind === 'page') && activeItem.web_ui_path)

  useEffect(() => {
    setFrameHeight(null)
  }, [activeItem?.id])

  useEffect(() => {
    if (!activeItem?.id) return
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== window.location.origin) return
      if (!iframeRef.current || e.source !== iframeRef.current.contentWindow) return
      const data = e.data as { type?: unknown; height?: unknown; message?: unknown; tone?: unknown } | null
      if (!data || typeof data !== 'object') return
      if (data.type === 'zteplus-rpkg-toast' && typeof data.message === 'string') {
        const msg = data.message.trim().slice(0, 160)
        if (!msg) return
        notify(msg, data.tone === 'warn' || data.tone === 'err' ? 'warn' : 'ok')
        return
      }
      if (data.type !== 'zteplus-rpkg-height') return
      if (typeof data.height !== 'number' || !Number.isFinite(data.height)) return
      const next = Math.max(420, Math.min(8000, Math.ceil(data.height)))
      setFrameHeight((prev) => (prev === next ? prev : next))
    }
    window.addEventListener('message', onMessage)
    return () => window.removeEventListener('message', onMessage)
  }, [activeItem?.id, notify])

  async function refreshAll() {
    await Promise.all([source.reload(), reloadConsole()])
  }

  return (
    <div class="stack remote-page">
      <Failure error={source.error} retry={source.reload} />

      {!inv && !source.error ? (
        <div class="card rpkg-empty"><Loader /></div>
      ) : installedEntries.length === 0 ? (
        <>
          <div class="hint">
            <small>按需选择一种方式从外网安全回家；安装后将自动收归本页管理，不增加多余菜单。</small>
          </div>
          <div class="remote-grid">
            {REMOTE_ACCESS_CATALOG.map((cat) => (
              <section class={`card remote-card ${cat.recommended ? 'recommended' : ''}`} key={cat.id}>
                <div class="rpkg-card-head">
                  <span class={`rpkg-icon ${cat.recommended ? 'page' : ''}`} aria-hidden="true">
                    <CatalogIcon id={cat.id} />
                  </span>
                  <div class="rpkg-title-stack">
                    <h2 class="rpkg-title">{cat.name}</h2>
                    <span class="market-author">{cat.repo}</span>
                  </div>
                  {cat.tag && <Badge tone="teal">{cat.tag}</Badge>}
                </div>
                <p class="rpkg-desc">{cat.desc}</p>
                <div class="rpkg-foot">
                  <Button
                    kind={cat.recommended ? 'primary' : undefined}
                    icon={<Download size={15} />}
                    onClick={() => setInstallRepo(cat.repo)}
                  >
                    立即安装
                  </Button>
                </div>
              </section>
            ))}
          </div>
        </>
      ) : (
        <>
          <div class="rpkg-topbar">
            <div class="tabs rpkg-tabs" role="tablist" aria-label="已安装的远程访问方式">
              <Selection value={activeItem?.id ?? ''} />
              {installedEntries.map(({ cat, item }) => (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={activeItem?.id === item.id}
                  aria-pressed={activeItem?.id === item.id}
                  onClick={() => setSelectedId(item.id)}
                >
                  <i class={`dot ${item.running ? 'green' : 'muted'}`} />
                  {cat.name}
                </button>
              ))}
            </div>
            <div class="rpkg-topbar-actions">
              {activeReady && activeItem && (
                <a
                  class="btn rpkg-embed-btn"
                  href={`/plugins?ui=${encodeURIComponent(activeItem.id)}&view=standalone`}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  全屏打开 <ArrowUpRight size={14} />
                </a>
              )}
              <a class="btn ghost rpkg-embed-btn" href="/plugins">管理插件</a>
            </div>
          </div>

          {!inv?.available ? (
            <Card title={activeEntry?.cat.name}>
              <small class="muted">{inv?.reason || '插件宿主尚未就绪，请稍候自动刷新。'}</small>
            </Card>
          ) : activeReady && activeItem?.web_ui_path ? (
            <iframe
              ref={iframeRef}
              class="rpkg-frame rpkg-frame-seamless"
              src={activeItem.web_ui_path}
              title={activeItem.manifest.name}
              style={frameHeight ? { height: `${frameHeight}px` } : undefined}
            />
          ) : activeItem ? (
            <Card title={activeEntry?.cat.name}>
              <div class="stack tight">
                <small class="muted">该插件当前已停止，启动后即可在此直接配置和使用。</small>
                <Failure error={startAction.error} />
                <div class="row wrap rpkg-gap-xs">
                  <Button
                    kind="primary"
                    icon={<Play size={15} />}
                    busy={startAction.busy}
                    onClick={() =>
                      void startAction.run(async () => {
                        await pluginControl(activeItem.id, 'start')
                        await refreshAll()
                      }, `${activeEntry.cat.name} 已启动`)
                    }
                  >
                    启动
                  </Button>
                  <a class="btn" href="/plugins">前往插件中心配置</a>
                </div>
              </div>
            </Card>
          ) : null}

          {missingEntries.length > 0 && (
            <details class="card disclosure remote-more">
              <summary>
                <Plus size={15} />
                添加更多方式（还有 {missingEntries.length} 种可选）
              </summary>
              <div class="remote-more-list">
                {missingEntries.map((cat) => (
                  <div class="space-cleanup-row" key={cat.id}>
                    <div class="space-cleanup-info">
                      <div class="row wrap rpkg-gap-xs">
                        <b>{cat.name}</b>
                        {cat.tag && <Badge tone="teal">{cat.tag}</Badge>}
                      </div>
                      <small class="muted">{cat.desc}</small>
                    </div>
                    <Button
                      kind={cat.recommended ? 'primary' : undefined}
                      class="inline-btn"
                      icon={<Download size={14} />}
                      onClick={() => setInstallRepo(cat.repo)}
                    >
                      立即安装
                    </Button>
                  </div>
                ))}
              </div>
            </details>
          )}
        </>
      )}

      {installRepo && (
        <ReleaseModal
          repo={installRepo}
          installed={allItems.find((i) => i.market_repo?.toLowerCase() === installRepo.toLowerCase())}
          runtimeStorage={allItems.find((i) => i.id === OFFICIAL_RUNTIME_ID)?.storage_location}
          close={() => setInstallRepo(undefined)}
          onInstalled={refreshAll}
          onOpenImport={() => {
            setInstallRepo(undefined)
            location.assign('/plugins')
          }}
        />
      )}
    </div>
  )
}
