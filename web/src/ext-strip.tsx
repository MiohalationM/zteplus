import { lazy, Suspense } from 'preact/compat'
import { useState } from 'preact/hooks'
import { ArrowRight, Download, Play, Puzzle } from 'lucide-preact'
import { api, useRemote } from './api'
import { CATEGORY_OWNED_PLUGINS, OFFICIAL_RUNTIME_ID, type PluginInventory, type PluginItem } from './rpkg'
import { Badge, Button, useConsole } from './ui'

const ReleaseModal = lazy(() => import('./plugin-market').then((m) => ({ default: m.ReleaseModal })))

export type OfficialExtension = {
  id: string
  repo: string
  name: string
  desc: string
}

function pluginHref(item: PluginItem): string {
  if (CATEGORY_OWNED_PLUGINS[item.id] === 'remote') {
    return `/remote?ui=${encodeURIComponent(item.id)}`
  }
  return `/plugins?ui=${encodeURIComponent(item.id)}`
}

export function ExtensionStrip({
  title = '推荐扩展',
  items,
}: {
  title?: string
  items: OfficialExtension[]
}) {
  const { status, reload: reloadConsole, notify } = useConsole()
  const inv = useRemote<PluginInventory>((status.plugins?.installed ?? 0) > 0 ? '/rpkg' : null, 0, { shareCache: true })
  const [installRepo, setInstallRepo] = useState<string>()
  const [startingId, setStartingId] = useState('')
  const installed = inv.data?.items ?? []

  async function refresh() {
    await Promise.all([reloadConsole(), inv.reload()])
  }

  async function startPlugin(item: PluginItem) {
    if (startingId) return
    setStartingId(item.id)
    try {
      await api(`/rpkg/${encodeURIComponent(item.id)}/start`, 'POST', {})
      await refresh()
      notify(`${item.manifest.name} 已启动`)
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), 'warn')
    } finally {
      setStartingId('')
    }
  }

  return (
    <section class="card ext-strip" aria-label={title}>
      <div class="ext-strip-head">
        <span class="ext-strip-title">
          <Puzzle size={15} class="violet" />
          {title}
        </span>
        <a href="/plugins" class="subtle-link">
          全部插件
          <ArrowRight size={14} />
        </a>
      </div>
      <div class="ext-strip-grid">
        {items.map((ext) => {
          const hit = installed.find(
            (p) => p.id === ext.id || p.market_repo?.toLowerCase() === ext.repo.toLowerCase(),
          )
          const runnable = hit && (hit.running || hit.manifest.kind === 'page') && hit.web_ui_path
          return (
            <div class="ext-item" key={ext.id}>
              <div class="ext-item-copy">
                <div class="row wrap rpkg-gap-xs">
                  <b>{ext.name}</b>
                  {hit && (
                    <Badge tone={hit.running || hit.manifest.kind === 'page' ? 'green' : 'muted'}>
                      {hit.running || hit.manifest.kind === 'page' ? '运行中' : '已停止'}
                    </Badge>
                  )}
                </div>
                <small class="muted">{ext.desc}</small>
              </div>
              {runnable && hit ? (
                <a class="btn inline-btn" href={pluginHref(hit)}>
                  打开
                </a>
              ) : hit ? (
                <Button
                  class="inline-btn"
                  icon={<Play size={13} />}
                  busy={startingId === hit.id}
                  disabled={!!startingId}
                  onClick={() => void startPlugin(hit)}
                >
                  启动
                </Button>
              ) : (
                <Button
                  class="inline-btn"
                  icon={<Download size={13} />}
                  onClick={() => setInstallRepo(ext.repo)}
                >
                  一键安装
                </Button>
              )}
            </div>
          )
        })}
      </div>
      {installRepo && (
        <Suspense fallback={null}>
          <ReleaseModal
            repo={installRepo}
            runtimeStorage={installed.find((i) => i.id === OFFICIAL_RUNTIME_ID)?.storage_location}
            close={() => setInstallRepo(undefined)}
            onInstalled={refresh}
            onOpenImport={() => {
              setInstallRepo(undefined)
              location.assign('/plugins')
            }}
          />
        </Suspense>
      )}
    </section>
  )
}
