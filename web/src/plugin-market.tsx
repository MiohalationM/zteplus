import { useEffect, useRef, useState } from 'preact/hooks'
import {
  ArrowUpRight, Clock, Download, LoaderCircle, Package, RotateCw, Search, Star, Store, X,
} from 'lucide-preact'
import {
  canInstallMarketPackage,
  describeMarketProgress,
  formatPackageOptionLabel,
  marketPackageHint,
  marketVariantLabel,
  pickRecommendedPackage,
  type MarketProgress,
  type PluginItem,
} from './rpkg'
import {
  marketInstall, marketProgress, marketRelease, marketSearch,
  type MarketRelease, type MarketRepo, type MarketSort,
} from './rpkg-api'
import { Badge, Button, bytes, Failure, Loader, Modal, Select, Selection, useConsole, useModalClose } from './ui'

const repoSlugRe = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}\/[a-zA-Z0-9_.-]{1,100}$/

const sortOptions: { value: MarketSort; label: string }[] = [
  { value: 'stars', label: '最热 Star' },
  { value: 'updated', label: '最近更新' },
  { value: 'best', label: '综合排序' },
]

function formatCount(n?: number): string {
  const v = typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : 0
  if (v >= 1000) {
    return `${(v / 1000).toFixed(v >= 10000 ? 0 : 1).replace(/\.0$/, '')}k`
  }
  return String(v)
}

function formatUpdated(iso?: string): string {
  if (!iso) return ''
  const ts = Date.parse(iso)
  if (Number.isNaN(ts)) return ''
  const diff = Date.now() - ts
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  if (diff < 30 * 86_400_000) return `${Math.floor(diff / 86_400_000)} 天前`
  return iso.slice(0, 10)
}

function formatUpdatedLabel(iso?: string): string {
  const rel = formatUpdated(iso)
  if (!rel) return ''
  return rel.includes('-') ? rel : `${rel}更新`
}

function splitRepo(fullName: string): { owner: string; name: string } {
  const idx = fullName.indexOf('/')
  if (idx <= 0 || idx === fullName.length - 1) return { owner: '', name: fullName }
  return { owner: fullName.slice(0, idx), name: fullName.slice(idx + 1) }
}

function safeHttpUrl(raw?: string): string | undefined {
  if (!raw) return undefined
  return /^https?:\/\//i.test(raw) ? raw : undefined
}

function visibleTopics(topics?: string[]): string[] {
  return (topics ?? []).filter((t) => t && t.toLowerCase() !== 'zteplus-plugin').slice(0, 3)
}

function BindDismiss({ target, fallback }: { target: { current: () => void }; fallback: () => void }) {
  target.current = useModalClose(fallback)
  return null
}

function ReleaseModal({
  repo,
  repoMeta,
  installed,
  close,
  onInstalled,
}: {
  repo: string
  repoMeta?: MarketRepo
  installed?: PluginItem
  close: () => void
  onInstalled: () => Promise<void>
}) {
  const { notify } = useConsole()
  const dismissRef = useRef(close)
  dismissRef.current = close
  const reqIdRef = useRef(0)
  const [release, setRelease] = useState<MarketRelease>()
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [pkgId, setPkgId] = useState(0)
  const [keyId, setKeyId] = useState(0)
  const [installing, setInstalling] = useState(false)
  const [installError, setInstallError] = useState('')
  const [progress, setProgress] = useState<MarketProgress>()
  const [elapsedSec, setElapsedSec] = useState(0)

  useEffect(() => {
    if (!installing) {
      setProgress(undefined)
      setElapsedSec(0)
      return
    }
    let cancelled = false
    const started = Date.now()
    const poll = async () => {
      try {
        const snap = await marketProgress()
        if (cancelled) return
        if (
          snap.repo?.toLowerCase() === repo.toLowerCase() &&
          snap.package_id === pkgId &&
          (snap.active || snap.phase === 'done' || snap.phase === 'installing')
        ) {
          setProgress(snap)
        }
      } catch {
        /* transient poll error while router is busy downloading */
      }
    }
    void poll()
    const pollTimer = window.setInterval(() => void poll(), 350)
    const tickTimer = window.setInterval(() => {
      if (!cancelled) setElapsedSec(Math.floor((Date.now() - started) / 1000))
    }, 500)
    return () => {
      cancelled = true
      clearInterval(pollTimer)
      clearInterval(tickTimer)
    }
  }, [installing, repo, pkgId])

  async function fetchRelease() {
    const reqId = ++reqIdRef.current
    setLoading(true)
    setLoadError('')
    setInstallError('')
    setRelease(undefined)
    try {
      const rel = await marketRelease(repo)
      if (reqIdRef.current !== reqId) return
      setRelease(rel)
      const keys = rel.assets.filter((a) => a.name.toLowerCase().endsWith('.pub'))
      setPkgId(pickRecommendedPackage(rel))
      setKeyId(keys.length === 1 ? keys[0].id : 0)
    } catch (e) {
      if (reqIdRef.current === reqId) {
        setLoadError(e instanceof Error ? e.message : String(e))
      }
    } finally {
      if (reqIdRef.current === reqId) setLoading(false)
    }
  }

  useEffect(() => {
    void fetchRelease()
    return () => {
      reqIdRef.current += 1
    }
  }, [repo])

  const pkgs = release?.assets.filter((a) => a.name.toLowerCase().endsWith('.rpkg')) ?? []
  const selectedPkg = pkgs.find((a) => a.id === pkgId)
  const canInstall = canInstallMarketPackage(selectedPkg) && !installing
  const pkgHint = release ? marketPackageHint(release, selectedPkg) : undefined
  const progressView = installing
    ? describeMarketProgress(progress, selectedPkg?.name ?? '', elapsedSec)
    : undefined
  const needRefreshRelease = installError.includes('发布附件不匹配')
  const { name } = splitRepo(repo)
  const repoUrl = safeHttpUrl(repoMeta?.html_url)
  const published = formatUpdated(release?.published_at)
  const notes = release?.body?.trim() ?? ''

  async function doInstall() {
    if (!canInstall) return
    setInstalling(true)
    setInstallError('')
    try {
      await marketInstall(repo, pkgId, keyId)
      await onInstalled()
      dismissRef.current()
      notify(
        installed
          ? `${name} 已更新，可在「已安装」中查看`
          : `${name} 已安装，可在「已安装」中配置并启动`,
        'ok',
      )
    } catch (e) {
      setInstallError(e instanceof Error ? e.message : String(e))
    } finally {
      setInstalling(false)
    }
  }

  return (
    <Modal title={name} close={close} busy={installing} wide>
      <BindDismiss target={dismissRef} fallback={close} />
      <div class="stack">
        {loading && (
          <div class="market-loading">
            <Loader />
            <small class="muted">正在读取 {repo} 最新发布信息…</small>
          </div>
        )}

        {!loading && loadError && (
          <div class="stack">
            <Failure error={loadError} retry={() => void fetchRelease()} />
            <div class="modal-foot">
              <Button onClick={() => dismissRef.current()}>关闭</Button>
            </div>
          </div>
        )}

        {!loading && release && (
          <>
            <div class="rpkg-preview">
              <div class="row wrap between rpkg-gap-sm">
                <div class="row wrap rpkg-gap-xs">
                  <b>{repo}</b>
                  <Badge tone="blue">{release.tag_name}</Badge>
                  {installed && (
                    <Badge tone="green">已安装 v{installed.manifest.version}</Badge>
                  )}
                </div>
                {repoUrl && (
                  <a
                    class="market-repo-link"
                    href={repoUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    GitHub 仓库 <ArrowUpRight size={13} />
                  </a>
                )}
              </div>
              {release.name && release.name !== release.tag_name && (
                <small class="market-release-title">{release.name}</small>
              )}
              <div class="market-stats">
                {published && (
                  <span class="market-stat">
                    <Clock size={13} />
                    {published.includes('-') ? `发布于 ${published}` : `${published}发布`}
                  </span>
                )}
                {typeof release.total_downloads === 'number' && (
                  <span class="market-stat">
                    <Download size={13} />
                    {formatCount(release.total_downloads)} 次下载
                  </span>
                )}
                {repoMeta && (
                  <span class="market-stat">
                    <Star size={13} />
                    {formatCount(repoMeta.stargazers_count)}
                  </span>
                )}
              </div>
            </div>

            {notes && (
              <div class="stack tight">
                <span class="field-label">更新说明</span>
                <div class="market-notes">{notes}</div>
              </div>
            )}

            {pkgs.length === 0 ? (
              <div class="hint amber"><small>该版本暂未提供可用的 .rpkg 插件包。</small></div>
            ) : (
              <div class="stack tight">
                {pkgs.length === 1 ? (
                  <div class="market-pkg-single">
                    <div class="row wrap rpkg-gap-xs">
                      {marketVariantLabel(pkgs[0].variant) && (
                        <Badge tone="blue">{marketVariantLabel(pkgs[0].variant)}</Badge>
                      )}
                      <b class="market-pkg-name">{pkgs[0].name}</b>
                    </div>
                    <div class="row wrap rpkg-gap-xs">
                      <small class="muted">
                        {[
                          bytes(pkgs[0].size),
                          pkgs[0].download_count ? `${formatCount(pkgs[0].download_count)} 次下载` : '',
                        ].filter(Boolean).join(' · ')}
                      </small>
                      {pkgs[0].fits_storage === false && <Badge tone="amber">空间不足</Badge>}
                    </div>
                  </div>
                ) : (
                  <div class="field-group">
                    <span class="field-label">选择插件包</span>
                    <Select
                      aria-label="选择插件包"
                      value={String(pkgId)}
                      placeholder="暂无可安装的插件包"
                      options={pkgs.map((a) => ({
                        value: String(a.id),
                        disabled: !canInstallMarketPackage(a),
                        label: formatPackageOptionLabel(
                          a,
                          release.recommended_package_id,
                          bytes(a.size),
                          a.download_count ? `${formatCount(a.download_count)} 次下载` : '',
                        ),
                      }))}
                      onChange={(v) => setPkgId(Number(v))}
                    />
                  </div>
                )}
                {pkgHint && (
                  <div class={`hint ${pkgHint.tone}`}>
                    <small>{pkgHint.text}</small>
                  </div>
                )}
              </div>
            )}

            {progressView && (
              <div class="inset rpkg-progress" role="status" aria-live="polite">
                <div class="row between rpkg-gap-xs">
                  <span class="rpkg-progress-label">
                    <LoaderCircle size={14} class="spin" />
                    {progressView.label}
                  </span>
                  {!progressView.indeterminate && (
                    <span class="rpkg-progress-pct">{Math.round(progressView.ratio * 100)}%</span>
                  )}
                </div>
                <div class={`rpkg-progress-track ${progressView.indeterminate ? 'indeterminate' : ''}`}>
                  <div
                    class="rpkg-progress-fill"
                    style={progressView.indeterminate ? undefined : { transform: `scaleX(${progressView.ratio})` }}
                  />
                </div>
                {progressView.detail && <small class="rpkg-progress-meta">{progressView.detail}</small>}
              </div>
            )}

            <Failure
              error={installError}
              retry={
                installError && !installing
                  ? () => void (needRefreshRelease ? fetchRelease() : doInstall())
                  : undefined
              }
            />
            <div class="modal-foot">
              <Button disabled={installing} onClick={() => dismissRef.current()}>取消</Button>
              {pkgs.length > 0 && (
                <Button
                  kind="primary"
                  icon={<Download />}
                  busy={installing}
                  disabled={!canInstall}
                  onClick={() => void doInstall()}
                >
                  {installing
                    ? '正在下载安装…'
                    : installed
                      ? '下载并更新'
                      : '下载并安装'}
                </Button>
              )}
            </div>
          </>
        )}
      </div>
    </Modal>
  )
}

export function Marketplace({
  installedItems,
  onInstalled,
  onOpenImport,
}: {
  installedItems: PluginItem[]
  onInstalled: () => Promise<void>
  onOpenImport: () => void
}) {
  const reqIdRef = useRef(0)
  const [query, setQuery] = useState('')
  const [activeQuery, setActiveQuery] = useState('')
  const [sort, setSort] = useState<MarketSort>('stars')
  const [repos, setRepos] = useState<MarketRepo[]>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<{ repo: string; meta?: MarketRepo }>()

  const installedByRepo = new Map<string, PluginItem>()
  for (const item of installedItems) {
    if (item.market_repo) installedByRepo.set(item.market_repo.toLowerCase(), item)
  }

  async function loadCatalog(rawQuery: string, nextSort: MarketSort) {
    const q = rawQuery.trim()
    const reqId = ++reqIdRef.current
    setLoading(true)
    setError('')
    setActiveQuery(q)
    try {
      const list = await marketSearch(q, nextSort)
      if (reqIdRef.current !== reqId) return
      setRepos(list)
    } catch (e) {
      if (reqIdRef.current === reqId) {
        setError(e instanceof Error ? e.message : String(e))
      }
    } finally {
      if (reqIdRef.current === reqId) setLoading(false)
    }
  }

  useEffect(() => {
    void loadCatalog('', 'stars')
    return () => {
      reqIdRef.current += 1
    }
  }, [])

  function handleSubmit(e: Event) {
    e.preventDefault()
    const q = query.trim()
    if (repoSlugRe.test(q)) {
      const match = repos?.find((r) => r.full_name.toLowerCase() === q.toLowerCase())
      setSelected({ repo: match?.full_name ?? q, meta: match })
      return
    }
    void loadCatalog(q, sort)
  }

  function handleClear() {
    setQuery('')
    void loadCatalog('', sort)
  }

  function handleSort(nextSort: MarketSort) {
    if (nextSort === sort && !error) return
    setSort(nextSort)
    void loadCatalog(activeQuery, nextSort)
  }

  const showInitialLoading = loading && !repos && !error
  const showOfflineEmpty = !loading && !!error && (!repos || repos.length === 0)

  return (
    <div class="stack market">
      <div class="market-toolbar">
        <form class="market-search-form" onSubmit={handleSubmit}>
          <div class="search market-search-input">
            <Search size={15} />
            <input
              value={query}
              aria-label="搜索插件名称、功能关键词，或输入 owner/repo"
              placeholder="搜索插件名称、功能关键词，或输入 owner/repo"
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
            {query && (
              <button
                type="button"
                class="market-clear"
                aria-label="清空搜索"
                onClick={handleClear}
              >
                <X size={14} />
              </button>
            )}
          </div>
          <Button type="submit" busy={loading && !!repos}>搜索</Button>
        </form>

        <div class="tabs market-sort" role="group" aria-label="排序方式">
          <Selection value={sort} />
          {sortOptions.map((opt) => (
            <button
              key={opt.value}
              type="button"
              aria-pressed={sort === opt.value}
              onClick={() => handleSort(opt.value)}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {error && repos && repos.length > 0 && (
        <Failure error={error} retry={() => void loadCatalog(activeQuery, sort)} />
      )}

      {showInitialLoading && (
        <div class="card rpkg-empty">
          <Loader />
          <small class="muted">正在加载社区插件市场…</small>
        </div>
      )}

      {showOfflineEmpty && (
        <div class="card rpkg-empty">
          <Store />
          <b>暂时无法连接社区插件市场</b>
          <small>{error}</small>
          <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
            <Button kind="primary" icon={<RotateCw />} onClick={() => void loadCatalog(activeQuery, sort)}>
              重试
            </Button>
            <Button onClick={onOpenImport}>导入本地插件</Button>
          </div>
        </div>
      )}

      {!showInitialLoading && !showOfflineEmpty && repos && repos.length === 0 && (
        <div class="card rpkg-empty">
          <Store />
          <b>{activeQuery ? `未找到「${activeQuery}」相关插件` : '暂无收录的社区插件'}</b>
          <small>
            {activeQuery
              ? '可以尝试更短的关键词、直接输入 owner/repo，或导入本地插件包。'
              : '可直接输入 owner/repo 获取插件，或导入本地 .rpkg 插件包。'}
          </small>
          <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
            {activeQuery ? (
              <Button kind="primary" onClick={handleClear}>清空筛选</Button>
            ) : (
              <Button kind="primary" icon={<RotateCw />} onClick={() => void loadCatalog('', sort)}>
                重试
              </Button>
            )}
            <Button onClick={onOpenImport}>导入本地插件</Button>
          </div>
        </div>
      )}

      {!showInitialLoading && repos && repos.length > 0 && (
        <div class="rpkg-grid">
          {repos.map((r) => {
            const { owner, name } = splitRepo(r.full_name)
            const installed = installedByRepo.get(r.full_name.toLowerCase())
            const topics = visibleTopics(r.topics)
            const updatedLabel = formatUpdatedLabel(r.pushed_at || r.updated_at)
            const repoUrl = safeHttpUrl(r.html_url)
            return (
              <section class="card market-card" key={r.full_name}>
                <div class="rpkg-card-head">
                  <span class="rpkg-icon market-icon" aria-hidden="true">
                    <Package size={19} />
                  </span>
                  <div class="rpkg-title-stack">
                    <h2 class="rpkg-title">{name}</h2>
                    {owner && <span class="market-author">by {owner}</span>}
                  </div>
                  {installed && (
                    <Badge tone="green" title={`当前已安装 v${installed.manifest.version}`}>
                      已安装
                    </Badge>
                  )}
                </div>

                <div class="rpkg-card-body">
                  <p class="rpkg-desc">{r.description || '作者暂未提供功能简介。'}</p>
                  {topics.length > 0 && (
                    <div class="market-topics">
                      {topics.map((tag) => (
                        <span class="market-topic" key={tag}>{tag}</span>
                      ))}
                    </div>
                  )}
                </div>

                <div class="rpkg-foot market-card-foot">
                  <div class="market-stats">
                    <span class="market-stat" title={`Star 数 ${r.stargazers_count}`}>
                      <Star size={13} />
                      {formatCount(r.stargazers_count)}
                    </span>
                    {updatedLabel && (
                      <span class="market-stat">
                        <Clock size={13} />
                        {updatedLabel}
                      </span>
                    )}
                    {repoUrl && (
                      <a
                        class="market-ext"
                        href={repoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label={`在 GitHub 查看 ${r.full_name}`}
                        title="在 GitHub 查看"
                      >
                        <ArrowUpRight size={14} />
                      </a>
                    )}
                  </div>
                  <Button
                    kind={installed ? undefined : 'primary'}
                    onClick={() => setSelected({ repo: r.full_name, meta: r })}
                  >
                    {installed ? '查看更新' : '获取'}
                  </Button>
                </div>
              </section>
            )
          })}
        </div>
      )}

      {selected && (
        <ReleaseModal
          repo={selected.repo}
          repoMeta={selected.meta}
          installed={installedByRepo.get(selected.repo.toLowerCase())}
          close={() => setSelected(undefined)}
          onInstalled={onInstalled}
        />
      )}
    </div>
  )
}
