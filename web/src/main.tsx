import { formatHookLabel, menuPlacements, type Placement } from './rpkg-nav'
import { render, type JSX } from 'preact'
import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { lazy, Suspense } from 'preact/compat'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Box,
  CheckCircle2,
  ChevronRight,
  CircleUserRound,
  Cpu,
  Ellipsis,
  Globe,
  LayoutDashboard,
  History,
  LoaderCircle,
  LogOut,
  MonitorSmartphone,
  Network,
  RotateCcw,
  Router,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-preact'
import { api, ApiError, setSession, useRemote, useTelemetry, waitAndReload } from './api'
import { detectHomeScreenPlatform, homeScreenHint, isStandaloneDisplay, type InstallPromptEvent } from './webapp'
import { getWallpaperMeta, subscribeWallpaperMeta, type WallpaperMeta } from './appearance'
import { resolveMobilePages, resolveMorePages, resolveNavGroups } from './view-prefs'
import { formatRecoveryAction, t } from './i18n'
import {
  resolveScopeBarMode,
  resolveScopeBarSummary,
  resolveUnreadAlerts,
  type Auth,
  type RememberMode,
  type SeenAlertCursor,
  type Status,
} from './model'
import {
  Badge,
  Brand,
  Button,
  Confirm,
  ConsoleContext,
  Facts,
  Failure,
  href,
  Link,
  Modal,
  names,
  Password,
  Read,
  Save,
  Selection,
  ThemeToggle,
  time,
  useAction,
  useConsole,
  useMinimalView,
  type Close,
  type Page,
  type StockPendingAlert,
} from './ui'
import './style.css'

const chunkReloadKey = 'zteplus_chunk_reload'
function lazyPage(load: () => Promise<{ default: () => JSX.Element }>) {
  return lazy(() =>
    load().catch((error) => {
      try {
        if (!sessionStorage.getItem(chunkReloadKey)) {
          sessionStorage.setItem(chunkReloadKey, '1')
          location.reload()
          return new Promise<never>(() => {})
        }
      } catch {
        /* ignore storage restrictions */
      }
      throw error
    }),
  )
}

const pages = {
  home: lazyPage(() => import('./traffic').then((m) => ({ default: m.Overview }))),
  traffic: lazyPage(() => import('./traffic').then((m) => ({ default: m.Traffic }))),
  devices: lazyPage(() => import('./devices').then((m) => ({ default: m.Devices }))),
  adblock: lazyPage(() => import('./adblock').then((m) => ({ default: m.Adblock }))),
  remote: lazyPage(() => import('./remote')),
  plugins: lazyPage(() => import('./plugins')),
  network: lazyPage(() => import('./network')),
  ai: lazyPage(() => import('./ai').then((m) => ({ default: m.AIPage }))),
  system: lazyPage(() => import('./system')),
}
const OnboardingWizard = lazy(() => import('./onboarding'))
const OnboardingBanner = lazy(() => import('./onboarding').then((m) => ({ default: m.OnboardingBanner })))
const icons = {
  home: LayoutDashboard,
  traffic: Activity,
  devices: MonitorSmartphone,
  adblock: ShieldCheck,
  remote: Globe,
  plugins: Box,
  network: Wrench,
  ai: Sparkles,
  system: Cpu,
}
const mobilePages: Page[] = ['home', 'devices', 'adblock', 'plugins']
const groups: Page[][] = [
  ['home', 'devices', 'traffic'],
  ['adblock', 'remote', 'network', 'plugins'],
  ['ai', 'system'],
]
// Old bookmarks keep working: /dns opens the DNS tab, /mcp opens AI & MCP,
// /notifications opens the notifications tab, and /proxy redirects to overview.
const aliases: Record<string, { page: Page; tab?: string }> = {
  proxy: { page: 'home' },
  dns: { page: 'adblock', tab: 'dns' },
  mcp: { page: 'ai' },
  notifications: { page: 'system', tab: 'notifications' },
}
function resolveRoute(): { page: Page; tab?: string } {
  const path = location.pathname.replace(/\/$/, '')
  const name = path.replace(/^\//, '')
  if (name === 'plugins' || name === 'remote') return { page: name, tab: location.search || undefined }
  if (aliases[name]) return aliases[name]
  const page = names(pages).find((p) => href(p) === path)
  const queryTab = new URLSearchParams(location.search).get('tab') || undefined
  if (page === 'system' && queryTab === 'ai') return { page: 'ai' }
  return { page: page || 'home', tab: page ? queryTab : undefined }
}
const currentPage = () => resolveRoute().page
const currentTab = () => resolveRoute().tab

const rememberPrefKey = 'zteplus-remember-mode'
function loadRememberPref(): RememberMode {
  try {
    const raw = localStorage.getItem(rememberPrefKey)
    if (raw === 'session' || raw === '7d' || raw === '30d' || raw === 'persistent') return raw
  } catch {
    /* ignore storage restrictions */
  }
  return '30d'
}

function Login({
  initial,
  error,
  reload,
  enter,
}: {
  initial?: Auth
  error: string
  reload: () => void
  enter: (session: Auth) => void
}) {
  const setup = !!initial?.setup_required
  const [remaining, wait] = useState(0)
  const [remember, setRemember] = useState<RememberMode>(loadRememberPref)
  const [lastPersistent, setLastPersistent] = useState<'7d' | '30d' | 'persistent'>(() => {
    const pref = loadRememberPref()
    return pref === 'session' ? '30d' : pref
  })
  const action = useAction()
  useEffect(() => {
    if (!remaining) return
    const timer = setTimeout(() => {
      if (remaining <= 1) {
        wait(0)
        action.clear()
      } else {
        wait(remaining - 1)
      }
    }, 1000)
    return () => clearTimeout(timer)
  }, [remaining, action.clear])
  function updateRemember(next: RememberMode) {
    setRemember(next)
    if (next !== 'session') setLastPersistent(next)
    try {
      localStorage.setItem(rememberPrefKey, next)
    } catch {
      /* ignore storage restrictions */
    }
  }
  async function submit(data: FormData) {
    const password = String(data.get('password'))
    if (setup && password !== data.get('confirm')) throw new Error(t.mismatch)
    try {
      enter(await api<Auth>(setup ? '/auth/setup' : '/auth/login', 'POST', { password, remember }))
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.retryAfter) wait(error.retryAfter)
        if (['already_initialised', 'setup_required'].includes(error.code)) reload()
      }
      throw error
    }
  }
  const model = initial?.model?.replace(' (dev-mock)', '')
  const keepSignedIn = remember !== 'session'
  return (
    <div class="welcome">
      <header class="welcome-bar">
        <Brand />
        <div class="welcome-tools">
          {initial && (
            <span class="state">
              <i class="dot green" />
              {t.local}
            </span>
          )}
          <ThemeToggle />
        </div>
      </header>
      <main class="login">
        <section class="login-card">
          <div class="login-head">
            <span class="login-symbol" aria-hidden="true"><Router /></span>
            <span class="eyebrow">{t.console}</span>
            {model && <Badge tone="teal">{model}</Badge>}
          </div>
          <h1>{setup ? t.setup : t.login}</h1>
          {initial ? (
            <>
              <p>{setup ? t.firstRun : t.welcome}</p>
              <form
                key={String(setup)}
                onSubmit={(e) => {
                  e.preventDefault()
                  const data = new FormData(e.currentTarget)
                  void action.run(() => submit(data))
                }}
              >
                <input type="hidden" name="username" value="admin" autoComplete="username" />
                <Password
                  label={t.password}
                  name="password"
                  minLength={setup ? 8 : 1}
                  placeholder={setup ? t.passwordHint : t.enterPassword}
                  autoComplete={setup ? 'new-password' : 'current-password'}
                />
                {setup && (
                  <Password
                    label={t.confirmPassword}
                    placeholder={t.repeatPassword}
                    name="confirm"
                    minLength={8}
                    autoComplete="new-password"
                  />
                )}
                <div class="login-remember">
                  <div class="login-remember-row">
                    <label class="remember-check">
                      <input
                        type="checkbox"
                        checked={keepSignedIn}
                        onChange={(e) => updateRemember(e.currentTarget.checked ? lastPersistent : 'session')}
                      />
                      <span>{t.rememberLogin}</span>
                    </label>
                    {keepSignedIn && (
                      <div class="tabs remember-tabs" role="radiogroup" aria-label={t.rememberDuration}>
                        <Selection value={remember} />
                        {(['7d', '30d', 'persistent'] as const).map((mode) => (
                          <button
                            key={mode}
                            type="button"
                            role="radio"
                            aria-checked={remember === mode}
                            aria-pressed={remember === mode}
                            title={t.rememberModes[mode]}
                            onClick={() => updateRemember(mode)}
                          >
                            {t.rememberShort[mode]}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                  <small class="remember-hint">{t.rememberHint[remember]}</small>
                </div>
                <Failure error={remaining ? t.limited(remaining) : action.error || error} />
                <Button busy={action.busy} disabled={remaining > 0} type="submit" kind="primary">
                  {setup ? t.createButton : t.loginButton}
                  <ArrowRight />
                </Button>
                {!setup && <small class="login-help">{t.forgotPasswordHint}</small>}
              </form>
            </>
          ) : error ? (
            <Failure error={error} retry={reload} />
          ) : (
            <LoaderCircle class="spin" />
          )}
        </section>
      </main>
      <footer class="welcome-foot">
        <span>ZTEPlus</span>
      </footer>
    </div>
  )
}

function Account({ close, leave }: Close & { leave: () => void }) {
  const session = useRemote<Auth>('/auth/session')
  const action = useAction()
  const logout = useAction()
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false)
  const busy = action.busy || logout.busy
  return (
    <Modal title={t.account} close={close} busy={busy}>
      <Read source={session}>
        {(auth) => {
          const mode: RememberMode = auth.remember || 'session'
          return (
            <Facts
              rows={[
                [t.user, auth.username],
                [t.sessionPolicy, t.rememberLabels[mode]],
                [t.expires, time(auth.expires_at)],
              ]}
            />
          )
        }}
      </Read>
      <details class="disclosure">
        <summary>{t.changePassword}</summary>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (busy) return
            const data = new FormData(e.currentTarget)
            const new_password = data.get('new')
            void action.run(
              async () => {
                if (new_password !== data.get('confirm')) throw new Error(t.mismatch)
                await api('/auth/password', 'POST', { current_password: data.get('current'), new_password })
              },
              t.passwordSaved,
              close,
            )
          }}
        >
          <fieldset>
            <input type="hidden" name="username" value="admin" autoComplete="username" />
            <Password label={t.currentPassword} name="current" autoComplete="current-password" />
            <Password
              label={t.newPassword}
              minLength={8}
              placeholder={t.passwordHint}
              name="new"
              autoComplete="new-password"
            />
            <Password label={t.confirmPassword} minLength={8} name="confirm" autoComplete="new-password" />
            <small>{t.passwordRule}</small>
            <Save label={t.changePassword} action={action} />
          </fieldset>
        </form>
      </details>
      <Failure error={logout.error} />
      <div class="actions">
        <Button
          disabled={busy}
          busy={logout.busy}
          icon={<LogOut />}
          onClick={() => logout.run(() => api('/auth/logout', 'POST'), undefined, leave)}
        >
          {t.logout}
        </Button>
        <Button
          disabled={busy}
          kind="ghost"
          onClick={() => setConfirmLogoutAll(true)}
        >
          {t.logoutAll}
        </Button>
      </div>
      {confirmLogoutAll && (
        <Confirm
          title={t.logoutAll}
          danger
          close={() => setConfirmLogoutAll(false)}
          success={t.logoutAllDone}
          task={async () => {
            await api('/auth/logout-all', 'POST')
            leave()
          }}
        >
          将立即清除所有已登录手机、电脑的会话（包括勾选了长期保持的设备），所有终端都需要重新输入 ZTEPlus 面板密码登录。
        </Confirm>
      )}
    </Modal>
  )
}

const alertsSeenKey = 'zteplus.alerts.seen'
function loadSeenAlerts(): SeenAlertCursor | null {
  try {
    const raw = localStorage.getItem(alertsSeenKey)
    if (!raw) return null
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== 'object') return null
    const rec = parsed as { id?: unknown; time?: unknown }
    const id = typeof rec.id === 'string' && rec.id ? rec.id : undefined
    const time = typeof rec.time === 'string' && rec.time ? rec.time : undefined
    if (!id && !time) return null
    return { ...(id ? { id } : {}), ...(time ? { time } : {}) }
  } catch {
    return null
  }
}
function saveSeenAlerts(cursor: SeenAlertCursor) {
  if (!cursor.id && !cursor.time) return
  try {
    localStorage.setItem(alertsSeenKey, JSON.stringify(cursor))
  } catch {
    /* ignore storage restrictions */
  }
}

const Timeline = lazyPage(() => import('./events'))
function Events({
  status,
  initialTab = 'timeline',
  onMarkAlertsSeen,
  close,
}: Close & {
  status: Status
  initialTab?: 'timeline' | 'alerts'
  onMarkAlertsSeen?: () => void
}) {
  const [alerts, showAlerts] = useState(initialTab === 'alerts')
  const latestAlert = status.alerts?.[status.alerts.length - 1]
  const latestKey = `${latestAlert?.id ?? ''}|${latestAlert?.time ?? ''}|${status.alerts?.length ?? 0}`
  useEffect(() => {
    if (alerts) onMarkAlertsSeen?.()
  }, [alerts, latestKey, onMarkAlertsSeen])
  return (
    <Modal title={t.activityLog} close={close} wide>
      <div class="tabs">
        <Selection value={alerts ? 'alerts' : 'timeline'} />
        <button aria-pressed={!alerts} onClick={() => showAlerts(false)}>操作时间线</button>
        <button
          aria-pressed={alerts}
          onClick={() => {
            showAlerts(true)
            onMarkAlertsSeen?.()
          }}
        >
          系统提醒 · {status.alerts?.length ?? 0}
        </button>
      </div>
      {!alerts && <Suspense fallback={<div class="empty"><LoaderCircle class="spin" /></div>}><Timeline /></Suspense>}
      {alerts && !status.alerts?.length && <p class="empty">{t.noEvents}</p>}
      {alerts && [...(status.alerts || [])].reverse().map((event, i) => (
        <div key={i} class="row">
          <i class={`dot ${event.level === 'error' ? 'red' : event.level === 'warn' ? 'amber' : 'blue'}`} />
          <div>
            {event.message}
            <small>{time(event.time)}</small>
          </div>
        </div>
      ))}
    </Modal>
  )
}

function SafeMode({ status }: { status: Status }) {
  const [confirm, ask] = useState(false)
  return (
    <section class="card stack safe">
      <div class="notice red" role="alert">
        <ShieldAlert />
        <div>
          <h2>{t.safe}</h2>
          {t.safeExplain}
        </div>
      </div>
      <Facts
        rows={[
          [t.since, time(status.recovery.safe_mode_since)],
          [t.crashes, status.recovery.crashes_in_120s],
          [t.lastAction, formatRecoveryAction(status.recovery.last_action)],
        ]}
      />
      <div class="actions">
        <Button kind="primary" onClick={() => ask(true)}>
          {t.leaveSafe}
        </Button>
      </div>
      {confirm && (
        <Confirm
          title={t.leaveSafe}
          close={() => ask(false)}
          success={t.safeDone}
          task={() => api('/recovery/exit-safe-mode', 'POST')}
        >
          {t.safeExitNote}
        </Confirm>
      )}
    </section>
  )
}

function UpdatePendingBanner({
  restarting,
  onRestarting,
}: {
  restarting: boolean
  onRestarting: (next: boolean) => void
}) {
  const { reload } = useConsole()
  const confirmAction = useAction()
  const rollbackAction = useAction()
  const [askRollback, setAskRollback] = useState(false)
  const busy = confirmAction.busy || rollbackAction.busy || restarting

  async function confirmUpdate() {
    await api('/system/update/confirm', 'POST')
    await reload()
  }

  async function rollbackUpdate() {
    onRestarting(true)
    try {
      await api('/system/update/rollback', 'POST', { reason: '用户手动回退' })
    } catch (err) {
      onRestarting(false)
      throw err
    }
    setAskRollback(false)
    waitAndReload(3000)
  }

  return (
    <section class="update-banner" role="status" aria-live="polite">
      <div class="update-banner-main">
        <span class="update-banner-icon" aria-hidden="true">
          {restarting ? <LoaderCircle class="spin" /> : <CheckCircle2 />}
        </span>
        <div class="update-banner-copy">
          <p>{restarting ? '正在切换版本并重启，服务恢复后页面会自动刷新。' : '已升级到新版本，当前可正常使用；确认没问题后可保留，如遇异常可一键回退上一版。'}</p>
        </div>
      </div>
      {!restarting && (
        <div class="update-banner-actions">
          <Button
            kind="primary"
            icon={<CheckCircle2 />}
            busy={confirmAction.busy}
            disabled={busy}
            onClick={() => void confirmAction.run(confirmUpdate, '已保留新版本')}
          >
            确认保留
          </Button>
          <Button
            kind="ghost"
            class="red"
            icon={<RotateCcw />}
            disabled={busy}
            onClick={() => {
              rollbackAction.clear()
              setAskRollback(true)
            }}
          >
            回退上一版
          </Button>
        </div>
      )}
      {confirmAction.error && <Failure error={confirmAction.error} />}
      {askRollback && (
        <Modal
          title="回退上一版"
          close={() => {
            if (!rollbackAction.busy) {
              rollbackAction.clear()
              setAskRollback(false)
            }
          }}
          busy={rollbackAction.busy}
        >
          <p>将恢复到上一版本并重启服务，网络会短暂中断数秒。</p>
          <Failure error={rollbackAction.error} />
          <div class="actions">
            <Button
              disabled={rollbackAction.busy}
              onClick={() => {
                rollbackAction.clear()
                setAskRollback(false)
              }}
            >
              {t.cancel}
            </Button>
            <Button
              kind="danger"
              busy={rollbackAction.busy}
              onClick={() => void rollbackAction.run(rollbackUpdate, '正在回退上一版')}
            >
              确认回退
            </Button>
          </div>
        </Modal>
      )}
    </section>
  )
}

function StockPendingBanner({
  expiresAt,
  count,
  onExpire,
}: {
  expiresAt: number
  count: number
  onExpire: () => void
}) {
  const calc = () => Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000))
  const [remaining, setRemaining] = useState(calc)
  useEffect(() => {
    const next = calc()
    setRemaining(next)
    if (next <= 0) {
      onExpire()
      return
    }
    const timer = window.setInterval(() => {
      const value = calc()
      setRemaining(value)
      if (value <= 0) onExpire()
    }, 1000)
    return () => clearInterval(timer)
  }, [expiresAt, onExpire])
  if (remaining <= 0) return null
  return (
    <div class="stock-pending-banner" role="status" aria-live="polite">
      <div class="stock-pending-copy">
        <AlertTriangle size={16} />
        <span>
          AI 修改了原厂设置{count > 1 ? `（${count} 项）` : ''}，<b>{remaining}</b> 秒内未确认将自动恢复
        </span>
      </div>
      <a href="/ai" class="stock-pending-link">前往保留或撤销 →</a>
    </div>
  )
}

function Toast({ message, tone, leaving }: { message: string; tone: 'ok' | 'warn'; leaving?: boolean }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const el = ref.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null
    if (!el) return
    try {
      el.showPopover?.()
    } catch {
      /* ignore browsers or DOMs without Popover API */
    }
    return () => {
      try {
        el.hidePopover?.()
      } catch {
        /* ignore */
      }
    }
  }, [])
  return (
    <div
      ref={ref}
      popover="manual"
      class={`toast ${leaving ? 'leaving' : ''}`}
      role="status"
      aria-live={tone === 'warn' ? 'assertive' : 'polite'}
    >
      {tone === 'warn' ? <AlertTriangle class="amber" /> : <CheckCircle2 class="green" />}
      {message}
    </div>
  )
}

function NavPluginIcon({ src }: { src?: string }) {
  const [broken, setBroken] = useState(false)
  useEffect(() => {
    setBroken(false)
  }, [src])
  if (!src || broken) return <Box />
  return <img class="nav-plugin-icon" src={src} alt="" onError={() => setBroken(true)} />
}

function ShellWallpaper() {
  const [meta, setMeta] = useState<WallpaperMeta>(getWallpaperMeta)
  const [dataUrl, setDataUrl] = useState<string>('')
  const [ready, setReady] = useState(false)
  const forceStoredRef = useRef(false)

  useEffect(() => subscribeWallpaperMeta((remote) => {
    if (remote) forceStoredRef.current = true
    setMeta(getWallpaperMeta())
  }), [])

  useEffect(() => {
    let active = true
    const forceStored = forceStoredRef.current
    forceStoredRef.current = false
    if (!meta.enabled) {
      setDataUrl('')
      setReady(false)
      delete document.documentElement.dataset.wallpaper
      return
    }
    void import('./wallpaper').then((m) => m.loadWallpaperDataUrl(forceStored)).then((url) => {
      if (!active) return
      if (url) {
        setDataUrl(url)
      } else {
        setDataUrl('')
        setReady(false)
        delete document.documentElement.dataset.wallpaper
      }
    }).catch(() => {
      if (!active) return
      setDataUrl('')
      setReady(false)
      delete document.documentElement.dataset.wallpaper
    })
    return () => {
      active = false
    }
  }, [meta.enabled, meta.rev])

  useEffect(() => {
    if (ready && dataUrl) document.documentElement.dataset.wallpaper = '1'
    else delete document.documentElement.dataset.wallpaper
    return () => {
      delete document.documentElement.dataset.wallpaper
    }
  }, [ready, dataUrl])

  if (!meta.enabled || !dataUrl) return null
  return (
    <div
      class={`shell-bg ${ready ? 'ready' : ''}`}
      aria-hidden="true"
      style={{ '--wp-dim': `${meta.dim / 100}`, '--wp-blur': `${meta.blur}px` } as JSX.CSSProperties}
    >
      <img
        src={dataUrl}
        alt=""
        decoding="async"
        onLoad={() => setReady(true)}
        onError={() => {
          setReady(false)
          setDataUrl('')
        }}
      />
      <div class="shell-bg-scrim" />
    </div>
  )
}

function Console({ leave }: { leave: () => void }) {
  const [page, setPage] = useState<Page>(currentPage)
  const [tab, setTab] = useState<string | undefined>(currentTab)
  const [minimalView] = useMinimalView()
  const [overlay, show] = useState<'account' | 'more' | 'alerts' | null>(null)
  const [eventsInitialTab, setEventsInitialTab] = useState<'timeline' | 'alerts'>('timeline')
  const [seenAlerts, setSeenAlerts] = useState<SeenAlertCursor | null>(loadSeenAlerts)
  const [wizard, setWizard] = useState(false)
  const [updateRestarting, setUpdateRestarting] = useState(false)
  const [stockPendingState, setStockPendingState] = useState<(StockPendingAlert & { expiresAt: number }) | undefined>()
  const [toast, setToast] = useState<{ id: number; message: string; tone: 'ok' | 'warn'; leaving?: boolean }>()
  const toastId = useRef(0)
  const timer = useRef(0)
  const leaveTimer = useRef(0)
  const statusSource = useRemote<Status>('/status', 5000)
  const { data: status, error } = statusSource
  const statusReload = statusSource.reload
  const projectedReloadRef = useRef<() => Promise<void>>(async () => {})
  const reload = useCallback(async () => {
    await Promise.all([statusReload(), projectedReloadRef.current()])
  }, [statusReload])
  const setStockPending = useCallback((next: StockPendingAlert | undefined) => {
    if (!next || next.remaining <= 0) {
      setStockPendingState(undefined)
      return
    }
    const remaining = Math.ceil(next.remaining)
    setStockPendingState({ remaining, count: next.count, expiresAt: Date.now() + remaining * 1000 })
  }, [])
  const clearStockPending = useCallback(() => setStockPendingState(undefined), [])
  useEffect(() => {
    if (!stockPendingState) return
    const ms = stockPendingState.expiresAt - Date.now()
    if (ms <= 0) {
      setStockPendingState(undefined)
      return
    }
    const id = window.setTimeout(() => setStockPendingState(undefined), ms)
    return () => clearTimeout(id)
  }, [stockPendingState])
  const telemetry = useTelemetry(status)
  const latestAlertCursorRef = useRef<SeenAlertCursor>({})
  const unreadAlerts = resolveUnreadAlerts(status?.alerts, seenAlerts)
  latestAlertCursorRef.current = unreadAlerts.latest
  const markAlertsSeen = useCallback((cursor?: SeenAlertCursor) => {
    const next = cursor ?? latestAlertCursorRef.current
    if (!next.id && !next.time) return
    saveSeenAlerts(next)
    setSeenAlerts((prev) => (prev?.id === next.id && prev?.time === next.time ? prev : next))
  }, [])
  const openEvents = () => {
    if (unreadAlerts.count > 0) {
      setEventsInitialTab('alerts')
      markAlertsSeen(unreadAlerts.latest)
    } else {
      setEventsInitialTab('timeline')
    }
    show('alerts')
  }
  const [installPrompt, setInstallPrompt] = useState<InstallPromptEvent>()
  const [installedApp, setInstalledApp] = useState(() => isStandaloneDisplay())
  useEffect(() => {
    const onPrompt = (e: Event) => {
      e.preventDefault()
      setInstallPrompt(e as InstallPromptEvent)
    }
    const onInstalled = () => {
      setInstallPrompt(undefined)
      setInstalledApp(true)
    }
    window.addEventListener('beforeinstallprompt', onPrompt)
    window.addEventListener('appinstalled', onInstalled)
    return () => {
      window.removeEventListener('beforeinstallprompt', onPrompt)
      window.removeEventListener('appinstalled', onInstalled)
    }
  }, [])
  const lastServer = useRef<{uptime: number; build: string}>()
  useEffect(() => {
    try {
      sessionStorage.removeItem(chunkReloadKey)
    } catch {
      /* ignore */
    }
  }, [])
  useEffect(() => {
    const onReadonly = () => void reload()
    window.addEventListener('update-pending-readonly', onReadonly)
    return () => window.removeEventListener('update-pending-readonly', onReadonly)
  }, [reload])
  useEffect(() => {
    if (!status) return
    const prev = lastServer.current
    if (prev && document.querySelector('dialog[open]')) return
    lastServer.current = {uptime: status.uptime_seconds, build: status.build}
    if (prev && status.build === prev.build && status.uptime_seconds >= prev.uptime - 5) return
    const currentSrc = document.querySelector<HTMLScriptElement>('script[type="module"][src]')?.getAttribute('src')
    if (!currentSrc) return
    void fetch('/', { cache: 'no-store' })
      .then((r) => (r.ok ? r.text() : ''))
      .then((html) => {
        const nextSrc = html.match(/<script[^>]+type="module"[^>]+src="([^"]+)"/)?.[1]
        if (nextSrc && nextSrc !== currentSrc) location.reload()
      })
      .catch(() => {})
  }, [status?.uptime_seconds, status?.build])
  const close = () => show(null)
  const notify = useCallback((message: string, tone: 'ok' | 'warn' = 'ok') => {
    clearTimeout(timer.current)
    clearTimeout(leaveTimer.current)
    const id = ++toastId.current
    setToast({ id, message, tone })
    timer.current = window.setTimeout(() => {
      setToast((cur) => (cur && cur.id === id ? { ...cur, leaving: true } : cur))
      leaveTimer.current = window.setTimeout(() => {
        setToast((cur) => (cur && cur.id === id ? undefined : cur))
      }, 150)
    }, 2600)
  }, [])
  useEffect(() => {
    const change = () => {
      close()
      setPage(currentPage())
      setTab(currentTab())
      window.scrollTo(0, 0)
    }
    const follow = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return
      const link = (e.target as Element).closest<HTMLAnchorElement>('a[href]')
      if (!link || link.target || link.origin !== location.origin) return
      e.preventDefault()
      if (link.href !== location.href) history.pushState(null, '', link.href)
      change()
    }
    window.addEventListener('popstate', change)
    document.addEventListener('click', follow)
    return () => {
      clearTimeout(timer.current)
      clearTimeout(leaveTimer.current)
      window.removeEventListener('popstate', change)
      document.removeEventListener('click', follow)
    }
  }, [])
  const safe = status?.safe_mode || status?.recovery.safe_mode
  const standalone = !safe && page === 'plugins' && new URLSearchParams(tab).get('view') === 'standalone'
  const updatePending = !!status?.update_pending
  const placementsPath = !safe && (status === undefined || status.plugins?.installed)
    ? '/rpkg/placements' : null
  const projected = useRemote<Placement[]>(placementsPath, 15000, { shareCache: true })
  projectedReloadRef.current = projected.reload
  const pluginRunSync = status ? `${status.update_pending ? 1 : 0}:${status.plugins?.running ?? 0}` : null
  const prevPluginRunSync = useRef<string | null>(null)
  const prevPlacementsPath = useRef<string | null>(placementsPath)
  useEffect(() => {
    const pathJustEnabled = prevPlacementsPath.current === null && placementsPath !== null
    prevPlacementsPath.current = placementsPath
    if (pluginRunSync === null) return
    if (prevPluginRunSync.current === null) {
      prevPluginRunSync.current = pluginRunSync
      return
    }
    if (prevPluginRunSync.current === pluginRunSync) return
    prevPluginRunSync.current = pluginRunSync
    if (!pathJustEnabled && !safe && status?.plugins?.installed) void projected.reload()
  }, [placementsPath, pluginRunSync, safe, status?.plugins?.installed, projected.reload])
  const slots = safe || !status?.plugins?.installed ? [] : projected.data ?? []
  const menu = menuPlacements(slots)
  useEffect(() => {
    document.title = `${safe ? t.safe : t.pages[page]} · ZTEPlus`
    if (safe) close()
  }, [page, safe])
  if (!status)
    return (
      <div class="center">
        <Brand />
        {error ? <Failure error={error} retry={reload} /> : <LoaderCircle class="spin" />}
      </div>
    )
  const Content = pages[page]
  const visibleMobilePages = resolveMobilePages(mobilePages, minimalView)
  const visibleGroups = resolveNavGroups(groups, minimalView)
  const activeUiId = page === 'plugins' ? new URLSearchParams(tab ?? '').get('ui') : null
  const activePluginMenu = !!activeUiId && menu.some((p) => p.id === activeUiId)
  const navItem = (p: Page, mobile = false, more = false) => {
    const Icon = icons[p]
    const label = mobile
      ? (p === 'home'
          ? t.home
          : p === 'adblock'
            ? t.mobileAdblock
            : p === 'plugins'
              ? '插件'
              : p === 'traffic'
                ? '流量'
                : p === 'system'
                  ? '系统'
                  : t.pages[p])
      : t.pages[p]
    return (
      <a
        href={href(p)}
        key={p}
        aria-current={p === page && !(p === 'plugins' && activePluginMenu && !mobile) ? 'page' : undefined}
      >
        <Icon />
        {label}
        {more && <ChevronRight class="push" />}
      </a>
    )
  }
  const moreOrder: Page[] = ['traffic', 'remote', 'network', 'ai', 'system']
  const pluginNav = (more: boolean) =>
    menu.length > 0 ? (
      <div key="mounted-plugins">
        {!more && <small>插件</small>}
        {menu.map((p) => (
          <a
            key={p.id}
            href={`/plugins?ui=${encodeURIComponent(p.id)}`}
            aria-current={activeUiId === p.id ? 'page' : undefined}
          >
            <NavPluginIcon src={p.icon_url} />
            {p.title}
            {more && <ChevronRight class="push" />}
          </a>
        ))}
      </div>
    ) : null
  const pluginAfterGroupIndex = visibleGroups.some((g) => g.index === 1) ? 1 : 0
  const nav = (more = false) => (
    <nav class={more ? 'more-list' : 'nav'} aria-label={more ? t.more : t.console}>
      {more ? (
        <>
          {pluginNav(true)}
          <div>
            {resolveMorePages(moreOrder, visibleMobilePages, minimalView).map((p) => navItem(p, false, true))}
            <button type="button" onClick={openEvents}>
              <History />
              {t.activityLog}
              {alertCount > 0 && <Badge tone={alertSeverity === 'red' ? 'red' : 'amber'}>{alertCount > 9 ? '9+' : alertCount}</Badge>}
              <ChevronRight class="push" />
            </button>
          </div>
        </>
      ) : (
        visibleGroups.flatMap(({ index: i, items: group }) => {
          const section = (
            <div key={t.nav[i]}>
              <small>{t.nav[i]}</small>
              {group.map((p) => navItem(p, false, false))}
            </div>
          )
          // Place mounted plugin entries right below 网络增强 (or 家庭网络 in minimal view) and above 管理.
          return i === pluginAfterGroupIndex && menu.length > 0 ? [section, pluginNav(false)] : [section]
        })
      )}
    </nav>
  )
  const { storage } = status
  const mobileIndex = visibleMobilePages.indexOf(page)
  const alertSeverity = unreadAlerts.severity
  const alertCount = unreadAlerts.count
  const scopeMode = resolveScopeBarMode(status)
  const activeHooks = safe ? [] : (status.plugins?.active_hooks ?? [])
  const scopeSummary = resolveScopeBarSummary(scopeMode, activeHooks)
  const visibleHooks = activeHooks.slice(0, 2)
  const overflowHooks = Math.max(0, activeHooks.length - visibleHooks.length)
  const showScope = (page === 'home' || page === 'adblock') && (scopeMode === 'standalone_dns' || activeHooks.length > 0)
  function updateTab(next: string | undefined) {
    setTab(next)
    const canonical = href(page)
    if (location.pathname !== canonical) history.replaceState(null, '', canonical)
  }
  return (
    <ConsoleContext.Provider value={{
      status,
      reload,
      notify,
      openOnboarding: () => setWizard(true),
      tab,
      setTab: updateTab,
      stockPending: stockPendingState ? { remaining: stockPendingState.remaining, count: stockPendingState.count } : undefined,
      setStockPending,
      setUpdateRestarting,
      ...telemetry,
    }}>
      <div class={standalone ? 'shell rpkg-standalone' : 'shell'}>
        <ShellWallpaper />
        <aside>
          <a class="logo-row" href="/">
            <Brand />
          </a>
          {!safe && nav()}
          <div class="aside-foot">
            <ThemeToggle />
            {!safe && (
              <button class="account" onClick={() => show('account')}>
                <CircleUserRound />
                <span>
                  admin
                  <small>
                    ZTEPlus v{status.build?.match(/^\d+\.\d+\.\d+[^+]*/)?.[0] || status.version}
                    {status.model ? ` · ${status.model.replace(' (dev-mock)', '')}` : ''}
                  </small>
                </span>
                <ChevronRight class="push" />
              </button>
            )}
          </div>
        </aside>
        <main class="workspace">
          <header class="top">
            <h1>{safe ? t.pages.home : t.pages[page]}</h1>
            {showScope && (
              <div class="scope">
                <Network />
                <span class="scope-chips">
                  {scopeSummary.primary && (
                    <Badge tone={scopeSummary.primary.tone}>{scopeSummary.primary.label}</Badge>
                  )}
                  {scopeSummary.secondary && (
                    <Badge tone={scopeSummary.secondary.tone}>{scopeSummary.secondary.label}</Badge>
                  )}
                  {visibleHooks.map((h) => (
                    <a key={h.id} href="/plugins" class="scope-hook-link" title={formatHookLabel(h)}>
                      <Badge tone="violet">插件 {formatHookLabel(h)}</Badge>
                    </a>
                  ))}
                  {overflowHooks > 0 && (
                    <a href="/plugins" class="scope-hook-link">
                      <Badge tone="muted">+{overflowHooks}</Badge>
                    </a>
                  )}
                </span>
              </div>
            )}
            <div class="tools">
              {status.build === 'dev-mock' && <Badge>{t.mock}</Badge>}
              <span class={`state ${error ? 'red' : telemetry.live ? 'green' : 'muted'}`}>
                <i class="dot" />
                {error ? t.offline : telemetry.live ? t.realTime : telemetry.connecting ? t.gettingData : t.polling}
              </span>
              <ThemeToggle class="mobile" />
              {!safe && (
                <Button
                  class="event-button"
                  icon={<History />}
                  aria-label={alertCount ? `${t.activityLog} · ${t.alerts} (${alertCount})` : t.activityLog}
                  title={t.activityLog}
                  onClick={openEvents}
                >
                  <span>{t.activityLog}</span>
                  {alertCount > 0 && <i class={`event-badge ${alertSeverity}`} aria-hidden="true">{alertCount > 9 ? '9+' : alertCount}</i>}
                </Button>
              )}
              {!safe && (
                <Button
                  class="square mobile"
                  icon={<CircleUserRound />}
                  aria-label={t.account}
                  onClick={() => show('account')}
                />
              )}
            </div>
          </header>
          {(updatePending || updateRestarting) && (
            <UpdatePendingBanner
              restarting={updateRestarting}
              onRestarting={setUpdateRestarting}
            />
          )}
          {stockPendingState && !safe && page !== 'ai' && (
            <StockPendingBanner
              expiresAt={stockPendingState.expiresAt}
              count={stockPendingState.count}
              onExpire={clearStockPending}
            />
          )}
          {error && <Failure error={t.stale} retry={reload} />}
          {storage.plugin_free_bytes < storage.plugin_floor_bytes && (
            <Failure error={t.lowSpace}>
              {!safe && page !== 'plugins' && <Link page="plugins">{t.pages.plugins}</Link>}
            </Failure>
          )}
          {page === 'home' && !safe && status.onboarding?.needed && (
            <Suspense fallback={null}>
              <OnboardingBanner />
            </Suspense>
          )}
          {safe ? (
            <div>
              <SafeMode status={status} />
            </div>
          ) : (
            <>
              <div
                class={`page page-${page}`}
                key={page}
              >
                <Suspense
                  fallback={
                    <div class="empty">
                      <LoaderCircle class="spin" />
                    </div>
                  }
                >
                  <Content />
                </Suspense>
              </div>
              <nav
                class="dock"
                style={{
                  '--slot': mobileIndex < 0 ? visibleMobilePages.length : mobileIndex,
                  '--slots': visibleMobilePages.length + 1,
                }}
              >
                <i aria-hidden="true" />
                {visibleMobilePages.map((p) => navItem(p, true))}
                <button
                  class={mobileIndex < 0 ? 'selected' : ''}
                  aria-expanded={overlay === 'more'}
                  aria-haspopup="dialog"
                  onClick={() => show('more')}
                >
                  <Ellipsis />
                  {t.more}
                </button>
              </nav>
            </>
          )}
        </main>
      </div>
      {overlay === 'more' && (
        <Modal title={t.more} close={close}>
          {nav(true)}
          {!installedApp && (
            <div class="homescreen-tip">
              <div class="homescreen-tip-copy">
                <strong>添加到主屏幕</strong>
                <small>{homeScreenHint(detectHomeScreenPlatform())}</small>
              </div>
              {installPrompt && (
                <Button
                  kind="primary"
                  onClick={() => {
                    const ev = installPrompt
                    setInstallPrompt(undefined)
                    void ev.prompt().then(() => ev.userChoice).then((choice) => {
                      if (choice.outcome === 'accepted') setInstalledApp(true)
                    }).catch(() => {})
                  }}
                >
                  安装到桌面
                </Button>
              )}
            </div>
          )}
        </Modal>
      )}
      {overlay === 'account' && <Account close={close} leave={leave} />}
      {overlay === 'alerts' && (
        <Events
          close={close}
          status={status}
          initialTab={eventsInitialTab}
          onMarkAlertsSeen={markAlertsSeen}
        />
      )}
      {wizard && (
        <Suspense fallback={null}>
          <OnboardingWizard close={() => { setWizard(false); void reload() }} />
        </Suspense>
      )}
      {toast && (
        <Toast key={toast.id} message={toast.message} tone={toast.tone} leaving={toast.leaving} />
      )}
    </ConsoleContext.Provider>
  )
}

function App() {
  const state = useRemote<Auth>('/auth/state')
  const [auth, setAuth] = useState<Auth>()
  const [reason, setReason] = useState('')
  function enter(session: Auth) {
    setSession(session.csrf_token)
    setAuth(session)
    setReason('')
  }
  function leave(message = '') {
    setSession()
    document.title = 'ZTEPlus'
    setAuth((prev) => prev && { authenticated: false, version: prev.version, model: state.data?.model })
    setReason(message)
  }
  useEffect(() => {
    if (state.data) enter(state.data)
  }, [state.data])
  useEffect(() => {
    const expired = (event: Event) => leave((event as CustomEvent<string>).detail)
    window.addEventListener('session-expired', expired)
    return () => window.removeEventListener('session-expired', expired)
  }, [state.data])
  if (auth?.authenticated && auth.csrf_token) return <Console leave={() => leave()} />
  return <Login initial={auth} error={state.error || reason} reload={state.reload} enter={enter} />
}

render(<App />, document.getElementById('app')!)
