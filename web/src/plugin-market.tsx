import { ReleaseNotes, TransferProgress } from './update-ui'
import { useEffect, useRef, useState } from 'preact/hooks'
import {
  ArrowUpRight, Clock, Download, Package, RotateCw, Search, Star, Store, X,
} from 'lucide-preact'
import { ApiError, isRequestAborted } from './api'
import {
  canInstallMarketPackage,
  classifyMarketRepo,
  describeMarketProgress,
  formatPackageOptionLabel,
  isOfficialMarketRepo,
  isSpaceShortageError,
  MARKET_CATEGORIES,
  marketCategoryLabel,
  marketHardwareTags,
  marketPackageHint,
  marketReleasePageUrl,
  marketVariantLabel,
  mergeMarketProgress,
  mergeReleaseStats,
  newMarketOpId,
  OFFICIAL_RUNTIME_ID,
  parseMarketRepoInput,
  parseRuntimeOutdatedError,
  pickRecommendedPackage,
  reconcileAmbiguousInstallError,
  resolveSmartInstallPlan,
  sortMarketRepos,
  visibleMarketTopics,
  type MarketCategoryId,
  type MarketListSort,
  type MarketProgress,
  type MarketReleaseStat,
  type MarketSourceFilter,
  type PluginItem,
  type RuntimeOutdatedInfo,
  type StorageTarget,
} from './rpkg'
import {
  marketCancel, marketInstall, marketProgress, marketRelease, marketSearch,
  type MarketRelease, type MarketRepo, type MarketSort,
} from './rpkg-api'
import { SpaceCleanupPanel } from './space-cleanup'
import { Badge, Button, bytes, Failure, Loader, Modal, Select, Selection, useConsole, useModalClose } from './ui'

const sortOptions: { value: MarketListSort; label: string }[] = [
  { value: 'hot', label: '近期热度' },
  { value: 'stars', label: '最热 Star' },
  { value: 'updated', label: '最近更新' },
  { value: 'best', label: '综合排序' },
]

function backendSortFor(nextSort: MarketListSort): MarketSort {
  return nextSort === 'hot' ? 'stars' : nextSort
}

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

function isApiDownloadCanceled(e: unknown): boolean {
  return e instanceof ApiError && (e.code === 'canceled' || e.code === 'request_canceled')
}

function safeHttpUrl(raw?: string): string | undefined {
  if (!raw) return undefined
  return /^https?:\/\//i.test(raw) ? raw : undefined
}

function BindDismiss({ target, fallback }: { target: { current: () => void }; fallback: () => void }) {
  target.current = useModalClose(fallback)
  return null
}

const MAX_STALE_BG_POLLS = 15

type ChainInstallState = {
  phase: 'runtime' | 'target'
  opId: string
  repo: string
  pkgId: number
  targetPkgId: number
  runtimeRepo?: string
}

type BgInstallState = {
  phase: 'runtime' | 'target'
  opId: string
  targetPkgId: number
  runtimeRepo?: string
}

export function ReleaseModal({
  repo,
  repoMeta,
  installed,
  runtimeStorage,
  preferredVariant,
  forceRefresh = false,
  close,
  onInstalled,
  onOpenImport,
  onReleaseLoaded,
  onSwitchRepo,
  onRepoDelisted,
}: {
  repo: string
  repoMeta?: MarketRepo
  installed?: PluginItem
  runtimeStorage?: StorageTarget
  preferredVariant?: 'shared'
  forceRefresh?: boolean
  close: () => void
  onInstalled: (item?: PluginItem) => Promise<void>
  onOpenImport: () => void
  onReleaseLoaded?: (repo: string, rel: MarketRelease) => void
  onSwitchRepo?: (repo: string) => void
  onRepoDelisted?: (repo: string) => void
}) {
  const { notify } = useConsole()
  const dismissRef = useRef(close)
  dismissRef.current = close
  const onReleaseLoadedRef = useRef(onReleaseLoaded)
  onReleaseLoadedRef.current = onReleaseLoaded
  const onRepoDelistedRef = useRef(onRepoDelisted)
  onRepoDelistedRef.current = onRepoDelisted
  const reqIdRef = useRef(0)
  const releaseAbortRef = useRef<AbortController | null>(null)
  const installAbortRef = useRef<AbortController | null>(null)
  const activeChainRef = useRef<ChainInstallState | null>(null)
  const pendingRetryRef = useRef<{ phase: 'runtime' | 'target'; targetPkgId: number; runtimeRepo?: string } | null>(null)
  const canceledByUserRef = useRef(false)
  const mountedRef = useRef(true)
  const [release, setRelease] = useState<MarketRelease>()
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [loadDelisted, setLoadDelisted] = useState(false)
  const [pkgId, setPkgId] = useState(0)
  const [keyId, setKeyId] = useState(0)
  const [storageTarget, setStorageTarget] = useState<StorageTarget>('internal')
  const [installing, setInstalling] = useState(false)
  const [pollTarget, setPollTarget] = useState<{ opId: string; repo: string; pkgId: number } | null>(null)
  const [bgState, setBgState] = useState<BgInstallState | null>(null)
  const [canceling, setCanceling] = useState(false)
  const [installError, setInstallError] = useState('')
  const [runtimeOutdated, setRuntimeOutdated] = useState<RuntimeOutdatedInfo>()
  const [chainLabel, setChainLabel] = useState('')
  const [progress, setProgress] = useState<MarketProgress>()
  const [elapsedSec, setElapsedSec] = useState(0)
  const [thirdPartyAck, setThirdPartyAck] = useState(false)
  const doInstallRef = useRef<
    (overridePkgId?: number, chainRuntimeRepo?: string, startPhase?: 'runtime' | 'target', resumeFromBg?: boolean) => Promise<void>
  >(async () => {})
  const backgroundInstalling = bgState !== null

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (!installing || !pollTarget) {
      setProgress(undefined)
      setElapsedSec(0)
      return
    }
    let cancelled = false
    let pollTimer: number | undefined
    const { opId, repo: pollRepo, pkgId: opPkgId } = pollTarget
    const pollAbort = new AbortController()
    const started = Date.now()
    const scheduleNext = () => {
      if (cancelled) return
      pollTimer = window.setTimeout(() => void poll(), 350)
    }
    const poll = async () => {
      if (cancelled) return
      try {
        const snap = await marketProgress({ signal: pollAbort.signal })
        if (cancelled || activeChainRef.current?.opId !== opId) return
        setProgress((prev) => mergeMarketProgress(prev, snap, { opId, repo: pollRepo, pkgId: opPkgId }))
      } catch {
        /* transient poll error or aborted on cleanup while router is busy downloading */
      } finally {
        scheduleNext()
      }
    }
    void poll()
    const tickTimer = window.setInterval(() => {
      if (!cancelled) setElapsedSec(Math.floor((Date.now() - started) / 1000))
    }, 500)
    return () => {
      cancelled = true
      pollAbort.abort()
      if (pollTimer !== undefined) clearTimeout(pollTimer)
      clearInterval(tickTimer)
    }
  }, [installing, pollTarget?.opId, pollTarget?.repo, pollTarget?.pkgId])

  useEffect(() => {
    if (!bgState) return
    const { opId, phase, targetPkgId } = bgState
    if (!opId) return
    let cancelled = false
    let stalePolls = 0
    let pollTimer: number | undefined
    const pollAbort = new AbortController()
    const { name: repoName } = splitRepo(repo)
    const successMessage = installed
      ? `${repoName} 已更新，可在「已安装」中查看`
      : `${repoName} 已安装，可在「已安装」中配置并启动`
    const scheduleNext = () => {
      if (cancelled) return
      pollTimer = window.setTimeout(() => void poll(), 1000)
    }
    const stopStale = () => {
      setBgState(null)
      setInstallError('无法确认后台安装进度，请刷新「已安装」列表确认')
    }
    const poll = async () => {
      if (cancelled) return
      try {
        const snap = await marketProgress({ signal: pollAbort.signal })
        if (cancelled) return
        if (snap.op_id !== opId) {
          stalePolls += 1
          if (stalePolls >= MAX_STALE_BG_POLLS) {
            stopStale()
            return
          }
          scheduleNext()
          return
        }
        stalePolls = 0
        if (snap.phase === 'done') {
          setInstallError('')
          try {
            await onInstalled()
          } catch {
            /* install completed on router; ignore transient list refresh failure */
          }
          if (cancelled || !mountedRef.current) return
          if (phase === 'runtime') {
            pendingRetryRef.current = { phase: 'target', targetPkgId }
            await refreshReleaseSilently()
            if (cancelled || !mountedRef.current) return
            void doInstallRef.current(targetPkgId, undefined, 'target', true)
            return
          }
          setBgState(null)
          pendingRetryRef.current = null
          dismissRef.current()
          notify(successMessage, 'ok')
          return
        }
        if (snap.phase === 'error') {
          setBgState(null)
          setInstallError(snap.error || '后台安装失败，请刷新「已安装」列表确认')
          return
        }
        if (snap.phase === 'canceled') {
          setBgState(null)
          setInstallError('')
          notify('已取消下载')
          return
        }
      } catch {
        stalePolls += 1
        if (stalePolls >= MAX_STALE_BG_POLLS) {
          stopStale()
          return
        }
      }
      scheduleNext()
    }
    pollTimer = window.setTimeout(() => void poll(), 1000)
    return () => {
      cancelled = true
      pollAbort.abort()
      if (pollTimer !== undefined) clearTimeout(pollTimer)
    }
  }, [bgState?.opId, bgState?.phase, bgState?.targetPkgId, repo, installed])

  const repoMetaTopicsKnown = Boolean(
    repoMeta && (repoMeta.topics_known === true || (repoMeta.topics?.length ?? 0) > 0),
  )

  async function fetchRelease(refresh = false) {
    releaseAbortRef.current?.abort()
    const controller = new AbortController()
    releaseAbortRef.current = controller
    const reqId = ++reqIdRef.current
    activeChainRef.current = null
    pendingRetryRef.current = null
    setBgState(null)
    setPollTarget(null)
    setLoading(true)
    setLoadError('')
    setLoadDelisted(false)
    setInstallError('')
    setRuntimeOutdated(undefined)
    setRelease(undefined)
    setThirdPartyAck(false)
    try {
      const rel = await marketRelease(repo, { signal: controller.signal, refresh, includeRepo: !repoMetaTopicsKnown })
      if (reqIdRef.current !== reqId) return
      setRelease(rel)
      onReleaseLoadedRef.current?.(repo, rel)
      const keys = rel.assets.filter((a) => a.name.toLowerCase().endsWith('.pub'))
      let nextStorage: StorageTarget = 'internal'
      let nextPkgId = pickRecommendedPackage(rel, 'internal')
      if (rel.usb_bound && installed?.storage_location === 'usb') {
        nextStorage = 'usb'
        nextPkgId = pickRecommendedPackage(rel, 'usb')
      } else if (rel.usb_bound) {
        const recAsset = rel.assets.find(
          (a) => a.id === rel.recommended_package_id && a.name.toLowerCase().endsWith('.rpkg'),
        )
        if (recAsset && recAsset.fits_storage === false && recAsset.fits_usb === true && recAsset.arch_match !== false) {
          nextStorage = 'usb'
          nextPkgId = recAsset.id
        } else if (nextPkgId === 0) {
          const usbOnlyCandidates = rel.assets.filter(
            (a) => a.fits_storage === false && canInstallMarketPackage(a, 'usb'),
          )
          const usbPkgId = usbOnlyCandidates.length > 0
            ? pickRecommendedPackage({ ...rel, assets: usbOnlyCandidates }, 'usb')
            : 0
          if (usbPkgId !== 0) {
            nextStorage = 'usb'
            nextPkgId = usbPkgId
          }
        }
      }
      if (preferredVariant === 'shared' && (rel.shared_package_id ?? 0) > 0) {
        const sharedAsset = rel.assets.find((a) => a.id === rel.shared_package_id)
        if (canInstallMarketPackage(sharedAsset, nextStorage)) {
          nextPkgId = sharedAsset!.id
        }
      } else {
        const plan = resolveSmartInstallPlan(rel, nextStorage)
        if ((plan.mode === 'shared_ready' || plan.mode === 'chain_runtime') && plan.sharedAsset) {
          nextPkgId = plan.sharedAsset.id
        }
      }
      setStorageTarget(nextStorage)
      setPkgId(nextPkgId)
      setKeyId(keys.length === 1 ? keys[0].id : 0)
    } catch (e) {
      if (isRequestAborted(e)) return
      if (reqIdRef.current === reqId) {
        if (e instanceof ApiError && e.code === 'market_delisted') {
          setRelease(undefined)
          setLoadDelisted(true)
          setLoadError(e.message)
          onRepoDelistedRef.current?.(repo)
          return
        }
        setLoadError(
          e instanceof ApiError && e.code === 'request_canceled'
            ? '当前读取已被同会话的新操作替代，请点击重试'
            : e instanceof Error ? e.message : String(e),
        )
      }
    } finally {
      if (reqIdRef.current === reqId) setLoading(false)
    }
  }

  useEffect(() => {
    void fetchRelease(forceRefresh)
    return () => {
      reqIdRef.current += 1
      releaseAbortRef.current?.abort()
    }
  }, [repo, preferredVariant, forceRefresh])

  async function refreshReleaseSilently() {
    try {
      const rel = await marketRelease(repo, { refresh: true, includeRepo: !repoMetaTopicsKnown })
      if (!mountedRef.current) return
      setRelease(rel)
      onReleaseLoadedRef.current?.(repo, rel)
      const rec = pickRecommendedPackage(rel, rel.usb_bound ? storageTarget : 'internal')
      if (rec > 0 && !canInstallMarketPackage(rel.assets.find((a) => a.id === pkgId), rel.usb_bound ? storageTarget : 'internal')) {
        setPkgId(rec)
      }
    } catch {
      /* keep existing release snapshot while user continues cleanup */
    }
  }

  const effectiveStorage: StorageTarget = release?.usb_bound ? storageTarget : 'internal'
  const requestStorage: StorageTarget | undefined = release?.usb_bound ? effectiveStorage : undefined
  const pkgs = release?.assets.filter((a) => a.name.toLowerCase().endsWith('.rpkg')) ?? []
  const selectedPkg = pkgs.find((a) => a.id === pkgId)
  const smartPlan = release ? resolveSmartInstallPlan(release, effectiveStorage) : { mode: 'normal' as const }
  const isChainMode =
    smartPlan.mode === 'chain_runtime' &&
    !!smartPlan.sharedAsset &&
    !!smartPlan.sharedRuntimeRepo &&
    selectedPkg?.id === smartPlan.sharedAsset.id
  const standaloneAlt =
    isChainMode &&
    smartPlan.standaloneAsset &&
    canInstallMarketPackage(smartPlan.standaloneAsset, effectiveStorage)
      ? smartPlan.standaloneAsset
      : undefined
  const archMatchedPkgs = pkgs.filter((a) => a.arch_match === true)
  const allArchOutOfSpace =
    effectiveStorage === 'internal' &&
    archMatchedPkgs.length > 0 &&
    archMatchedPkgs.every((a) => a.fits_storage === false)
  const showSpaceCleanup = isSpaceShortageError(installError) || allArchOutOfSpace
  const isThirdParty = !isOfficialMarketRepo(repo)
  const needsThirdPartyAck = isThirdParty && !installed
  const canInstall =
    canInstallMarketPackage(selectedPkg, effectiveStorage) &&
    !installing &&
    !backgroundInstalling &&
    (!needsThirdPartyAck || thirdPartyAck)
  const pkgHint = release ? marketPackageHint(release, selectedPkg, effectiveStorage) : undefined
  const cancelLocked = progress?.phase === 'installing' || progress?.phase === 'done'
  const effectiveProgress = canceling && !cancelLocked
    ? { ...(progress ?? { active: true, downloaded_bytes: 0, total_bytes: 0 }), phase: 'canceled' as const }
    : progress
  const baseProgressView = installing
    ? describeMarketProgress(effectiveProgress, selectedPkg?.name ?? '', elapsedSec)
    : undefined
  const progressView = baseProgressView && chainLabel
    ? { ...baseProgressView, label: chainLabel }
    : baseProgressView
  const needRefreshRelease = installError.includes('发布附件不匹配')
  const waitBackgroundInstall = backgroundInstalling
  const { name } = splitRepo(repo)
  const effectiveTopics = repoMetaTopicsKnown ? repoMeta?.topics : (release?.repo_topics ?? repoMeta?.topics)
  const effectiveStars = repoMeta?.stargazers_count ?? (release?.repo_topics_known ? release.repo_stars : undefined)
  const effectiveRepoUrl = repoMeta?.html_url ?? release?.repo_html_url
  const repoUrl = safeHttpUrl(effectiveRepoUrl)
  const releaseUrl = marketReleasePageUrl(repo, release, effectiveRepoUrl)
  const requiresUsb = marketHardwareTags(effectiveTopics).includes('usb')
  const topicsUnknown = Boolean(release && !repoMetaTopicsKnown && !release.repo_topics_known)
  const published = formatUpdated(release?.published_at)
  const notes = release?.body?.trim() ?? ''
  const standaloneSizeLabel = standaloneAlt
    ? standaloneAlt.size >= 1024 * 1024
      ? `${(standaloneAlt.size / (1024 * 1024)).toFixed(1)} MiB`
      : bytes(standaloneAlt.size)
    : ''
  const primaryLabel = installing
    ? (chainLabel || '正在下载安装…')
    : backgroundInstalling
      ? '路由器正在后台安装…'
      : isChainMode
        ? '推荐安装（自动配好官方公共组件）'
        : smartPlan.mode === 'shared_ready' && selectedPkg?.id === smartPlan.sharedAsset?.id
          ? (installed ? '更新为轻量版' : '安装轻量版')
          : installed
            ? '下载并更新'
            : '下载并安装'

  async function handleCancelDownload() {
    const active = activeChainRef.current
    if (!installing || canceling || cancelLocked || !active?.opId) return
    const { opId, repo: activeRepo, pkgId: activePkgId } = active
    const controller = installAbortRef.current
    setCanceling(true)
    try {
      const res = await marketCancel(opId)
      if (!mountedRef.current || activeChainRef.current?.opId !== opId) return
      if (res.canceled === true) {
        canceledByUserRef.current = true
        controller?.abort()
      } else if (res.status === 'installing') {
        setCanceling(false)
        setProgress((prev) => {
          if (prev?.op_id === opId && prev.phase === 'done') return prev
          return {
            ...(prev ?? {
              active: true,
              op_id: opId,
              repo: activeRepo,
              package_id: activePkgId,
              downloaded_bytes: 0,
              total_bytes: 0,
            }),
            op_id: opId,
            phase: 'installing',
          }
        })
        notify('下载已完成，正在写入安装，请稍候…')
      } else if (res.status === 'done') {
        setCanceling(false)
      } else {
        setCanceling(false)
        notify('未能确认取消当前下载，正在等待路由器返回状态，可稍后再试', 'warn')
      }
    } catch {
      if (!mountedRef.current || activeChainRef.current?.opId !== opId) return
      setCanceling(false)
      notify('取消请求通信异常，正在等待路由器返回实际状态…', 'warn')
    }
  }

  async function doInstall(
    overridePkgId?: number,
    chainRuntimeRepo?: string,
    startPhase: 'runtime' | 'target' = 'runtime',
    resumeFromBg = false,
  ) {
    const targetPkgId = overridePkgId ?? pkgId
    const targetAsset = pkgs.find((a) => a.id === targetPkgId)
    if ((needsThirdPartyAck && !thirdPartyAck) || !canInstallMarketPackage(targetAsset, effectiveStorage) || installing || (!resumeFromBg && backgroundInstalling)) return
    const shouldChainRuntime = Boolean(chainRuntimeRepo && startPhase === 'runtime')
    const successMessage = installed
      ? `${name} 已更新，可在「已安装」中查看`
      : `${name} 已安装，可在「已安装」中配置并启动`
    const targetOpId = newMarketOpId()
    const boxStorage: StorageTarget = runtimeStorage ?? effectiveStorage
    const boxRequestStorage: StorageTarget | undefined =
      runtimeStorage !== undefined && (release?.usb_bound || runtimeStorage === 'usb')
        ? runtimeStorage
        : requestStorage
    setBgState(null)
    canceledByUserRef.current = false
    setCanceling(false)
    setProgress(undefined)
    setInstalling(true)
    setInstallError('')
    setRuntimeOutdated(undefined)
    setChainLabel('')
    const controller = new AbortController()
    installAbortRef.current = controller
    let runtimeAdvanced = false
    try {
      if (shouldChainRuntime && chainRuntimeRepo) {
        pendingRetryRef.current = { phase: 'runtime', targetPkgId, runtimeRepo: chainRuntimeRepo }
        const boxOpId = newMarketOpId()
        activeChainRef.current = {
          phase: 'runtime',
          opId: boxOpId,
          repo: chainRuntimeRepo,
          pkgId: 0,
          targetPkgId,
          runtimeRepo: chainRuntimeRepo,
        }
        setPollTarget({ opId: boxOpId, repo: chainRuntimeRepo, pkgId: 0 })
        setChainLabel('1/2 正在安装官方公共组件…')
        const boxRel = await marketRelease(chainRuntimeRepo, { signal: controller.signal, refresh: true })
        const boxPkgId = pickRecommendedPackage(boxRel, boxStorage)
        if (!boxPkgId) {
          throw new Error('官方公共组件暂无适配本机或当前空间的版本，请先释放闪存空间')
        }
        const boxKeys = boxRel.assets.filter((a) => a.name.toLowerCase().endsWith('.pub'))
        const boxKeyId = boxKeys.length === 1 ? boxKeys[0].id : 0
        activeChainRef.current = {
          phase: 'runtime',
          opId: boxOpId,
          repo: chainRuntimeRepo,
          pkgId: boxPkgId,
          targetPkgId,
          runtimeRepo: chainRuntimeRepo,
        }
        setPollTarget({ opId: boxOpId, repo: chainRuntimeRepo, pkgId: boxPkgId })
        try {
          await marketInstall(chainRuntimeRepo, boxPkgId, boxKeyId, {
            signal: controller.signal,
            opId: boxOpId,
            storage: boxRequestStorage,
          })
        } catch (step1Err) {
          if (!mountedRef.current) return
          if (isRequestAborted(step1Err) || isApiDownloadCanceled(step1Err) || canceledByUserRef.current || step1Err instanceof ApiError) {
            throw step1Err
          }
          let snap: MarketProgress | undefined
          try {
            snap = await marketProgress()
          } catch {
            /* router unreachable during reconciliation; fall back to original error */
          }
          if (!mountedRef.current) return
          const outcome = reconcileAmbiguousInstallError(boxOpId, snap, step1Err)
          if (outcome.kind === 'done') {
            runtimeAdvanced = true
            try {
              await onInstalled()
            } catch {
              /* runtime install completed; continue with target plugin */
            }
          } else if (outcome.kind === 'installing') {
            setBgState({ phase: 'runtime', opId: boxOpId, targetPkgId, runtimeRepo: chainRuntimeRepo })
            setInstallError('官方公共组件正在后台安装，完成后将自动继续安装插件')
            return
          } else if (outcome.kind === 'canceled') {
            setInstallError('')
            notify('已取消下载')
            return
          } else {
            throw new Error(outcome.error)
          }
        }
        if (!mountedRef.current) return
        setChainLabel('2/2 正在安装轻量版插件…')
        setProgress(undefined)
      }
      pendingRetryRef.current = { phase: 'target', targetPkgId }
      activeChainRef.current = {
        phase: 'target',
        opId: targetOpId,
        repo,
        pkgId: targetPkgId,
        targetPkgId,
        runtimeRepo: shouldChainRuntime ? chainRuntimeRepo : undefined,
      }
      setPollTarget({ opId: targetOpId, repo, pkgId: targetPkgId })
      const installedItem = await marketInstall(repo, targetPkgId, keyId, {
        signal: controller.signal,
        opId: targetOpId,
        storage: requestStorage,
      })
      pendingRetryRef.current = null
      await onInstalled(installedItem)
      if (!mountedRef.current) return
      dismissRef.current()
      notify(shouldChainRuntime || runtimeAdvanced ? `${name} 及官方公共组件已安装` : successMessage, 'ok')
    } catch (e) {
      if (!mountedRef.current) return
      const active = activeChainRef.current
      const activeOpId = active?.opId || targetOpId
      const activePhase = active?.phase || (shouldChainRuntime ? 'runtime' : 'target')
      if (isRequestAborted(e) || isApiDownloadCanceled(e) || canceledByUserRef.current) {
        setInstallError('')
        notify('已取消下载')
      } else if (!(e instanceof ApiError)) {
        let snap: MarketProgress | undefined
        try {
          snap = await marketProgress()
        } catch {
          /* router unreachable during reconciliation; fall back to original error */
        }
        if (!mountedRef.current) return
        const outcome = reconcileAmbiguousInstallError(activeOpId, snap, e)
        if (outcome.kind === 'done') {
          try {
            await onInstalled()
          } catch {
            /* install completed on router; ignore transient list refresh failure */
          }
          if (!mountedRef.current) return
          if (activePhase === 'runtime') {
            pendingRetryRef.current = { phase: 'target', targetPkgId }
            await refreshReleaseSilently()
            if (!mountedRef.current) return
            setInstallError('官方公共组件已安装，请点击重试完成插件安装')
            notify('官方公共组件已安装，可继续安装插件', 'ok')
          } else {
            pendingRetryRef.current = null
            dismissRef.current()
            notify(successMessage, 'ok')
          }
        } else if (outcome.kind === 'installing') {
          setBgState({
            phase: activePhase,
            opId: activeOpId,
            targetPkgId,
            runtimeRepo: activePhase === 'runtime' ? chainRuntimeRepo : undefined,
          })
          setInstallError(outcome.error)
        } else if (outcome.kind === 'canceled') {
          setInstallError('')
          notify('已取消下载')
        } else {
          setInstallError(outcome.error)
        }
      } else if (e instanceof ApiError && e.code === 'market_delisted') {
        setRelease(undefined)
        setLoadDelisted(true)
        setLoadError(e.message)
        onRepoDelistedRef.current?.(repo)
      } else {
        const outdated = parseRuntimeOutdatedError(e)
        if (outdated) setRuntimeOutdated(outdated)
        setInstallError(e.message)
      }
    } finally {
      if (installAbortRef.current === controller) {
        installAbortRef.current = null
        activeChainRef.current = null
      }
      if (mountedRef.current) {
        setCanceling(false)
        setChainLabel('')
        setPollTarget(null)
        setInstalling(false)
      }
    }
  }

  function triggerRetry() {
    if (needRefreshRelease) {
      void fetchRelease(true)
      return
    }
    const pending = pendingRetryRef.current
    if (pending) {
      void doInstall(pending.targetPkgId, pending.phase === 'runtime' ? pending.runtimeRepo : undefined, pending.phase)
      return
    }
    void doInstall(
      pkgId,
      isChainMode ? smartPlan.sharedRuntimeRepo : (runtimeOutdated?.canAutoChainOfficial ? runtimeOutdated.requiredRepo : undefined),
      'runtime',
    )
  }
  doInstallRef.current = doInstall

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
            {loadDelisted ? (
              <div class="hint" role="status">
                <small>{loadError}</small>
              </div>
            ) : (
              <Failure error={loadError} retry={() => void fetchRelease(true)} />
            )}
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
                  <Badge tone={isThirdParty ? 'muted' : 'blue'}>{isThirdParty ? '第三方' : '官方'}</Badge>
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
                {typeof effectiveStars === 'number' && Number.isFinite(effectiveStars) && (
                  <span class="market-stat">
                    <Star size={13} />
                    {formatCount(effectiveStars)}
                  </span>
                )}
              </div>
            </div>

            {requiresUsb && (
              <div class="hint amber">
                <small>该插件需要外接 USB 存储空间，仅适用于具备 USB 接口的路由器机型。</small>
              </div>
            )}

            {topicsUnknown && (
              <div class="hint">
                <small>未能读取仓库硬件标签，如为存储或下载类插件请先确认本机是否具备外接 USB 存储。</small>
              </div>
            )}

            {notes && <ReleaseNotes market notes={notes} />}

            {release.usb_bound && (
              <div class="field-group">
                <span class="field-label">安装位置</span>
                <div class="tabs rpkg-tabs" role="group" aria-label="安装位置">
                  <Selection value={effectiveStorage} />
                  <button
                    type="button"
                    aria-pressed={effectiveStorage === 'internal'}
                    disabled={installing || backgroundInstalling}
                    onClick={() => {
                      setStorageTarget('internal')
                      if (!selectedPkg) setPkgId(pickRecommendedPackage(release, 'internal'))
                    }}
                  >
                    内置闪存
                  </button>
                  <button
                    type="button"
                    aria-pressed={effectiveStorage === 'usb'}
                    disabled={installing || backgroundInstalling}
                    onClick={() => {
                      setStorageTarget('usb')
                      if (!selectedPkg) setPkgId(pickRecommendedPackage(release, 'usb'))
                    }}
                  >
                    {typeof release.usb_free_bytes === 'number'
                      ? `USB 扩展存储 · 剩余 ${bytes(release.usb_free_bytes)}`
                      : 'USB 扩展存储'}
                  </button>
                </div>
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
                        <Badge tone={pkgs[0].variant === 'shared' ? 'green' : 'blue'}>
                          {marketVariantLabel(pkgs[0].variant)}
                        </Badge>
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
                      {(effectiveStorage === 'usb' ? pkgs[0].fits_usb !== true : pkgs[0].fits_storage === false) && (
                        <Badge tone="amber">{effectiveStorage === 'usb' ? 'USB 空间不足' : '空间不足'}</Badge>
                      )}
                    </div>
                  </div>
                ) : (
                  <div class="field-group">
                    <div class="row wrap between rpkg-gap-xs">
                      <span class="field-label">选择插件包</span>
                      {selectedPkg && marketVariantLabel(selectedPkg.variant) && (
                        <Badge tone={selectedPkg.variant === 'shared' ? 'green' : 'blue'}>
                          {marketVariantLabel(selectedPkg.variant)}
                        </Badge>
                      )}
                    </div>
                    <Select
                      aria-label="选择插件包"
                      value={String(pkgId)}
                      disabled={installing || backgroundInstalling}
                      placeholder="暂无可安装的插件包"
                      options={pkgs.map((a) => ({
                        value: String(a.id),
                        disabled: !canInstallMarketPackage(a, effectiveStorage),
                        label: formatPackageOptionLabel(
                          a,
                          release.recommended_package_id,
                          bytes(a.size),
                          a.download_count ? `${formatCount(a.download_count)} 次下载` : '',
                          effectiveStorage,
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
              <TransferProgress view={progressView} />
            )}

            <Failure
              error={installError}
              retry={
                installError && !installing && !waitBackgroundInstall
                  ? () => triggerRetry()
                  : undefined
              }
            >
              <div class="market-err-actions">
                {runtimeOutdated?.canAutoChainOfficial && runtimeOutdated.requiredRepo && !installing && !waitBackgroundInstall && (
                  <button
                    type="button"
                    class="market-err-action"
                    onClick={() => void doInstall(pkgId, runtimeOutdated.requiredRepo, 'runtime')}
                  >
                    升级官方公共组件并继续安装
                  </button>
                )}
                {runtimeOutdated && !runtimeOutdated.canAutoChainOfficial && runtimeOutdated.kind === 'unavailable' && (
                  <small class="amber">
                    {runtimeOutdated.reason === 'usb_detached'
                      ? '请先插回绑定了该公共组件的 U 盘后再重试。'
                      : `依赖组件 ${runtimeOutdated.requiredId || ''} 当前不可用，请先在插件中心检查其状态。`}
                  </small>
                )}
                {runtimeOutdated && !runtimeOutdated.canAutoChainOfficial && runtimeOutdated.kind === 'outdated' && runtimeOutdated.requiredRepo && (
                  <a
                    class="market-err-link"
                    href={marketReleasePageUrl(runtimeOutdated.requiredRepo)}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    查看依赖组件 {runtimeOutdated.requiredId || runtimeOutdated.requiredRepo} <ArrowUpRight size={13} />
                  </a>
                )}
                {releaseUrl && (
                  <a
                    class="market-err-link"
                    href={releaseUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    前往 Release 页手动下载 <ArrowUpRight size={13} />
                  </a>
                )}
                <button
                  type="button"
                  class="market-err-action"
                  onClick={() => {
                    dismissRef.current()
                    onOpenImport()
                  }}
                >
                  转到本地导入 .rpkg
                </button>
              </div>
            </Failure>
            {showSpaceCleanup && !installing && (
              <SpaceCleanupPanel
                targetStorage={effectiveStorage}
                freeBytes={effectiveStorage === 'usb' ? release.usb_free_bytes : release.plugin_free_bytes}
                onFreed={() => Promise.all([onInstalled(), refreshReleaseSilently()]).then(() => undefined)}
                onRetry={triggerRetry}
                onSwitchLight={onSwitchRepo}
              />
            )}
            {needsThirdPartyAck && pkgs.length > 0 && !installing && !backgroundInstalling && (
              <label class="row tight" style={{ alignItems: 'flex-start', gap: '8px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={thirdPartyAck}
                  onChange={(e) => setThirdPartyAck(e.currentTarget.checked)}
                />
                <small class="muted">
                  我已知晓该插件由第三方仓库（{repo}）独立提供，与 ZTEPlus 官方无关，安全与合规责任由本人自负。
                </small>
              </label>
            )}
            <div class="modal-foot">
              {installing ? (
                <Button disabled={canceling || cancelLocked} onClick={() => void handleCancelDownload()}>
                  {canceling ? '正在取消…' : '取消下载'}
                </Button>
              ) : (
                <Button onClick={() => dismissRef.current()}>取消</Button>
              )}
              {pkgs.length > 0 && (
                <div class="stack tight" style={{ alignItems: 'flex-end', gap: '4px' }}>
                  <Button
                    kind="primary"
                    icon={<Download />}
                    busy={installing || backgroundInstalling}
                    disabled={!canInstall}
                    onClick={() => void doInstall(pkgId, isChainMode ? smartPlan.sharedRuntimeRepo : undefined)}
                  >
                    {primaryLabel}
                  </Button>
                  {standaloneAlt && !installing && !backgroundInstalling && (
                    <button
                      type="button"
                      class="market-alt-link"
                      disabled={needsThirdPartyAck && !thirdPartyAck}
                      onClick={() => {
                        setPkgId(standaloneAlt.id)
                        void doInstall(standaloneAlt.id)
                      }}
                    >
                      仅装独立版 ({standaloneSizeLabel})
                    </button>
                  )}
                </div>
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
  releaseStats: externalReleaseStats,
  onReleaseLoaded,
  onInstalled,
  onOpenImport,
}: {
  installedItems: PluginItem[]
  releaseStats?: Record<string, MarketReleaseStat>
  onReleaseLoaded?: (repo: string, rel: MarketRelease) => void
  onInstalled: (item?: PluginItem) => Promise<void>
  onOpenImport: () => void
}) {
  const isOnlineDemo = useConsole()?.status?.build === 'online-demo'
  const reqIdRef = useRef(0)
  const searchAbortRef = useRef<AbortController | null>(null)
  const pendingQueryRef = useRef('')
  const lastBackendFetchRef = useRef<{ query: string; sort: MarketSort } | null>(null)
  const inFlightBackendFetchRef = useRef<{ query: string; sort: MarketSort } | null>(null)
  const [query, setQuery] = useState('')
  const [activeQuery, setActiveQuery] = useState('')
  const [sort, setSort] = useState<MarketListSort>('hot')
  const [sourceFilter, setSourceFilter] = useState<MarketSourceFilter>('all')
  const [categoryFilter, setCategoryFilter] = useState<MarketCategoryId>('all')
  const [repos, setRepos] = useState<MarketRepo[]>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<{ repo: string; meta?: MarketRepo; preferredVariant?: 'shared' }>()
  const [localReleaseStats, setLocalReleaseStats] = useState<Record<string, MarketReleaseStat>>({})
  const releaseStats = externalReleaseStats ?? localReleaseStats

  const installedByRepo = new Map<string, PluginItem>()
  for (const item of installedItems) {
    if (item.market_repo) installedByRepo.set(item.market_repo.toLowerCase(), item)
  }

  async function loadCatalog(rawQuery: string, nextSort: MarketListSort, refresh = false) {
    const q = rawQuery.trim()
    const apiSort = backendSortFor(nextSort)
    searchAbortRef.current?.abort()
    const controller = new AbortController()
    searchAbortRef.current = controller
    const reqId = ++reqIdRef.current
    pendingQueryRef.current = q
    inFlightBackendFetchRef.current = { query: q, sort: apiSort }
    setLoading(true)
    setError('')
    try {
      const list = await marketSearch(q, apiSort, { signal: controller.signal, refresh })
      if (reqIdRef.current !== reqId) return
      lastBackendFetchRef.current = { query: q, sort: apiSort }
      setActiveQuery(q)
      setRepos(list)
    } catch (e) {
      if (isRequestAborted(e)) return
      if (reqIdRef.current === reqId) {
        setError(
          e instanceof ApiError && e.code === 'request_canceled'
            ? '当前检索已被同会话的新操作替代，请点击重试'
            : e instanceof Error ? e.message : String(e),
        )
      }
    } finally {
      if (reqIdRef.current === reqId) {
        inFlightBackendFetchRef.current = null
        setLoading(false)
      }
    }
  }

  useEffect(() => {
    void loadCatalog('', 'hot')
    return () => {
      reqIdRef.current += 1
      inFlightBackendFetchRef.current = null
      searchAbortRef.current?.abort()
    }
  }, [])

  function handleSubmit(e: Event) {
    e.preventDefault()
    const q = query.trim()
    const directRepo = parseMarketRepoInput(q)
    if (directRepo) {
      const match = repos?.find((r) => r.full_name.toLowerCase() === directRepo.toLowerCase())
      setSelected({ repo: match?.full_name ?? directRepo, meta: match })
      return
    }
    void loadCatalog(q, sort)
  }

  function handleClear() {
    setQuery('')
    void loadCatalog('', sort)
  }

  function handleSort(nextSort: MarketListSort) {
    if (nextSort === sort && !error) return
    setSort(nextSort)
    const apiSort = backendSortFor(nextSort)
    const targetQuery = pendingQueryRef.current
    const inFlight = inFlightBackendFetchRef.current
    if (!error && loading && inFlight && inFlight.query === targetQuery && inFlight.sort === apiSort) {
      return
    }
    const last = lastBackendFetchRef.current
    if (!error && !loading && repos && last && last.query === targetQuery && last.sort === apiSort) {
      return
    }
    void loadCatalog(targetQuery, nextSort)
  }

  function handleReleaseLoaded(repoName: string, rel: MarketRelease) {
    if (!externalReleaseStats) {
      setLocalReleaseStats((prev) => mergeReleaseStats(prev, repoName, rel))
    }
    onReleaseLoaded?.(repoName, rel)
  }

  function resetFilters() {
    setSourceFilter('all')
    setCategoryFilter('all')
  }

  const catalog = repos ?? []
  const officialCount = catalog.filter((r) => isOfficialMarketRepo(r.full_name)).length
  const communityCount = catalog.length - officialCount
  const sourceRepos = catalog.filter((r) => {
    if (sourceFilter === 'official') return isOfficialMarketRepo(r.full_name)
    if (sourceFilter === 'community') return !isOfficialMarketRepo(r.full_name)
    return true
  })
  const categoryCounts = new Map<Exclude<MarketCategoryId, 'all'>, number>()
  for (const r of sourceRepos) {
    const cat = classifyMarketRepo(r)
    categoryCounts.set(cat, (categoryCounts.get(cat) ?? 0) + 1)
  }
  const availableCategories = MARKET_CATEGORIES.filter((c) => (categoryCounts.get(c.id) ?? 0) > 0)
  const effectiveCategory: MarketCategoryId =
    categoryFilter !== 'all' && (categoryCounts.get(categoryFilter) ?? 0) === 0 ? 'all' : categoryFilter
  const filteredRepos = effectiveCategory === 'all'
    ? sourceRepos
    : sourceRepos.filter((r) => classifyMarketRepo(r) === effectiveCategory)
  const displayedRepos = sortMarketRepos(filteredRepos, sort)

  useEffect(() => {
    if (categoryFilter !== 'all' && (categoryCounts.get(categoryFilter) ?? 0) === 0) {
      setCategoryFilter('all')
    }
  }, [categoryFilter, repos, sourceFilter])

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
              aria-label="搜索插件关键词，或粘贴 GitHub 仓库地址 / owner/repo"
              placeholder="搜索插件关键词，或粘贴 GitHub 仓库地址 / owner/repo"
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

      {!showInitialLoading && repos && repos.length > 0 && (
        <div class="market-filters">
          <div class="market-filter-row" role="group" aria-label="插件来源筛选">
            <button
              type="button"
              class="market-chip"
              aria-pressed={sourceFilter === 'all'}
              onClick={() => setSourceFilter('all')}
            >
              全部 <span class="market-chip-count">{catalog.length}</span>
            </button>
            <button
              type="button"
              class="market-chip"
              aria-pressed={sourceFilter === 'official'}
              onClick={() => setSourceFilter('official')}
            >
              官方维护 <span class="market-chip-count">{officialCount}</span>
            </button>
            <button
              type="button"
              class="market-chip"
              aria-pressed={sourceFilter === 'community'}
              onClick={() => setSourceFilter('community')}
            >
              社区插件 <span class="market-chip-count">{isOnlineDemo ? '安装后可见' : communityCount}</span>
            </button>
          </div>
          {availableCategories.length > 0 && (
            <div class="market-filter-row" role="group" aria-label="插件分类筛选">
              <button
                type="button"
                class="market-chip"
                aria-pressed={effectiveCategory === 'all'}
                onClick={() => setCategoryFilter('all')}
              >
                全部分类
              </button>
              {availableCategories.map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  class="market-chip"
                  aria-pressed={effectiveCategory === cat.id}
                  onClick={() => setCategoryFilter(cat.id)}
                >
                  {cat.label} <span class="market-chip-count">{categoryCounts.get(cat.id) ?? 0}</span>
                </button>
              ))}
            </div>
          )}
          {sourceFilter === 'community' && !isOnlineDemo && (
            <small class="muted">
              社区插件由第三方开发者在 GitHub 独立维护，非 ZTEPlus 官方出品。本页面仅按公开标签索引，不对其内容、安全性与合规性背书，请自行甄别。
            </small>
          )}
        </div>
      )}

      {error && repos && repos.length > 0 && (
        <Failure error={error} retry={() => void loadCatalog(pendingQueryRef.current, sort, true)} />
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
            <Button kind="primary" icon={<RotateCw />} onClick={() => void loadCatalog(pendingQueryRef.current, sort, true)}>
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
              ? '可以尝试更短的关键词、粘贴 GitHub 仓库地址或 owner/repo，或导入本地插件包。'
              : '可直接粘贴 GitHub 仓库地址或 owner/repo 获取插件，或导入本地 .rpkg 插件包。'}
          </small>
          <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
            {activeQuery ? (
              <Button kind="primary" onClick={handleClear}>清空筛选</Button>
            ) : (
              <Button kind="primary" icon={<RotateCw />} onClick={() => void loadCatalog('', sort, true)}>
                重试
              </Button>
            )}
            <Button onClick={onOpenImport}>导入本地插件</Button>
          </div>
        </div>
      )}

      {!showInitialLoading && repos && repos.length > 0 && displayedRepos.length === 0 && (
        <div class="card rpkg-empty">
          <Store />
          {isOnlineDemo && sourceFilter === 'community' ? (
            <>
              <b>在线体验仅展示官方 MIT 插件</b>
              <small>第三方社区插件由独立开发者在 GitHub 公开维护，官网演示不加载外部仓库。请在路由器本地安装 ZTEPlus 后，于控制台内浏览或粘贴仓库地址安装。</small>
              <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
                <Button kind="primary" onClick={resetFilters}>查看官方插件</Button>
                <Button onClick={onOpenImport}>导入本地插件</Button>
              </div>
            </>
          ) : (
            <>
              <b>当前筛选条件下暂无插件</b>
              <small>可切换其他来源或分类，或重置筛选查看全部插件。</small>
              <div class="row wrap rpkg-gap-sm rpkg-empty-actions">
                <Button kind="primary" onClick={resetFilters}>重置筛选</Button>
              </div>
            </>
          )}
        </div>
      )}

      {!showInitialLoading && repos && displayedRepos.length > 0 && (
        <div class="rpkg-grid">
          {displayedRepos.map((r) => {
            const { owner, name } = splitRepo(r.full_name)
            const installed = installedByRepo.get(r.full_name.toLowerCase())
            const official = isOfficialMarketRepo(r.full_name)
            const category = classifyMarketRepo(r)
            const hwTags = marketHardwareTags(r.topics)
            const topics = visibleMarketTopics(r.topics, 2)
            const stats = releaseStats[r.full_name.toLowerCase()]
            const updatedLabel = formatUpdatedLabel(r.pushed_at || r.updated_at)
            const repoUrl = safeHttpUrl(r.html_url)
            return (
              <section class="card market-card" key={r.full_name}>
                <div class="rpkg-card-head">
                  <span class="rpkg-icon market-icon" aria-hidden="true">
                    <Package size={19} />
                  </span>
                  <div class="rpkg-title-stack">
                    <h2 class="rpkg-title">
                      {repoUrl ? (
                        <a
                          class="market-title-link"
                          href={repoUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          {name}
                        </a>
                      ) : (
                        name
                      )}
                    </h2>
                    {owner && <span class="market-author">by {owner}</span>}
                  </div>
                  <div class="market-card-badges">
                    <Badge tone={official ? 'blue' : 'muted'}>{official ? '官方' : '第三方'}</Badge>
                    {installed && (
                      <Badge tone="green" title={`当前已安装 v${installed.manifest.version}`}>
                        已安装
                      </Badge>
                    )}
                  </div>
                </div>

                <div class="rpkg-card-body">
                  <p class="rpkg-desc">{r.description || '作者暂未提供功能简介。'}</p>
                  <div class="market-topics">
                    <span class="market-topic market-cat-tag">{marketCategoryLabel(category)}</span>
                    {hwTags.map((hw) =>
                      hw === 'lite' ? (
                        <span class="market-topic market-hw-tag green" key={hw}>兼容 Lite</span>
                      ) : (
                        <span class="market-topic market-hw-tag amber" key={hw}>需 USB 存储</span>
                      ),
                    )}
                    {topics.map((tag) => (
                      <span class="market-topic" key={tag}>{tag}</span>
                    ))}
                  </div>
                </div>

                <div class="rpkg-foot market-card-foot">
                  <div class="market-stats">
                    <span class="market-stat" title={`Star 数 ${r.stargazers_count}`}>
                      <Star size={13} />
                      {formatCount(r.stargazers_count)}
                    </span>
                    {stats?.tag && (
                      <span class="market-stat market-ver-tag" title={stats.tag}>{stats.tag}</span>
                    )}
                    {stats && stats.downloads >= 0 && (
                      <span class="market-stat" title={`最新发布下载 ${stats.downloads} 次`}>
                        ↓ {formatCount(stats.downloads)}
                      </span>
                    )}
                    {updatedLabel && (
                      <span class="market-stat">
                        <Clock size={13} />
                        {updatedLabel}
                      </span>
                    )}
                  </div>
                  <div class="market-card-actions">
                    {repoUrl && (
                      <a
                        class="btn ghost market-repo-btn"
                        href={repoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label={`在 GitHub 查看 ${r.full_name}`}
                      >
                        仓库 <ArrowUpRight size={13} />
                      </a>
                    )}
                    <Button
                      kind={installed ? undefined : 'primary'}
                      onClick={() => setSelected({ repo: r.full_name, meta: r })}
                    >
                      {installed ? '查看更新' : '获取'}
                    </Button>
                  </div>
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
          preferredVariant={selected.preferredVariant}
          installed={installedByRepo.get(selected.repo.toLowerCase())}
          runtimeStorage={installedItems.find((i) => i.id === OFFICIAL_RUNTIME_ID)?.storage_location}
          close={() => setSelected(undefined)}
          onInstalled={onInstalled}
          onOpenImport={onOpenImport}
          onReleaseLoaded={handleReleaseLoaded}
          onSwitchRepo={(nextRepo) => setSelected({ repo: nextRepo, preferredVariant: 'shared' })}
          onRepoDelisted={(delistedRepo) => {
            const key = delistedRepo.toLowerCase()
            setRepos((prev) => (prev ? prev.filter((r) => r.full_name.toLowerCase() !== key) : prev))
          }}
        />
      )}
    </div>
  )
}
