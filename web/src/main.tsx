import { render, type JSX } from 'preact'
import { useEffect, useRef, useState } from 'preact/hooks'
import { lazy, Suspense } from 'preact/compat'
import {
  Activity,
  ArrowRight,
  Box,
  CheckCircle2,
  ChevronRight,
  CircleUserRound,
  Cpu,
  Earth,
  Ellipsis,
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
  Wrench,
} from 'lucide-preact'
import { api, ApiError, setSession, useRemote, useTelemetry, waitAndReload } from './api'
import { formatRecoveryAction, t } from './i18n'
import { resolveScopeBarMode, type Auth, type RememberMode, type Status } from './model'
import { guardUpdateReadonlyEvent } from './readonly'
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
  type Close,
  type Page,
} from './ui'
import { ModeButton } from './mode'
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
  proxy: lazyPage(() => import('./proxy').then((m) => ({ default: m.Proxy }))),
  adblock: lazyPage(() => import('./adblock').then((m) => ({ default: m.Adblock }))),
  plugins: lazyPage(() => import('./plugins')),
  network: lazyPage(() => import('./network')),
  system: lazyPage(() => import('./system')),
}
const OnboardingWizard = lazy(() => import('./onboarding'))
const icons = {
  home: LayoutDashboard,
  traffic: Activity,
  devices: MonitorSmartphone,
  proxy: Earth,
  adblock: ShieldCheck,
  plugins: Box,
  network: Wrench,
  system: Cpu,
}
const mobilePages: Page[] = ['home', 'devices', 'proxy', 'adblock']
const groups: Page[][] = [
  ['home', 'devices', 'traffic'],
  ['proxy', 'adblock', 'network'],
  ['system'],
]
// Old bookmarks keep working: /dns opens the DNS tab, /notifications the
// maintenance tab, and /plugins opens Utilities where plugins live inline.
const aliases: Record<string, { page: Page; tab?: string }> = {
  dns: { page: 'adblock', tab: 'dns' },
  ai: { page: 'system', tab: 'ai' },
  mcp: { page: 'system', tab: 'ai' },
  notifications: { page: 'system', tab: 'notifications' },
  plugins: { page: 'network' },
}
function resolveRoute(): { page: Page; tab?: string } {
  const path = location.pathname.replace(/\/$/, '')
  const name = path.replace(/^\//, '')
  if (aliases[name]) return aliases[name]
  const page = names(pages).find((p) => href(p) === path)
  return { page: page || 'home' }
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
    const timer = setTimeout(() => wait(remaining - 1), 1000)
    return () => clearTimeout(timer)
  }, [remaining])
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

function Account({ close, leave, updatePending = false }: Close & { leave: () => void; updatePending?: boolean }) {
  const session = useRemote<Auth>('/auth/session')
  const action = useAction()
  const logout = useAction()
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false)
  const busy = action.busy || logout.busy
  return (
    <Modal title={t.account} close={close} busy={busy} allowDuringUpdate>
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
      {updatePending && <small class="amber">{t.updateAccountReadonly}</small>}
      <details class="disclosure">
        <summary>{t.changePassword}</summary>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (busy || updatePending) return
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
          <fieldset disabled={updatePending}>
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
          data-allow-during-update="true"
          disabled={busy}
          busy={logout.busy}
          icon={<LogOut />}
          onClick={() => logout.run(() => api('/auth/logout', 'POST'), undefined, leave)}
        >
          {t.logout}
        </Button>
        <Button
          disabled={busy || updatePending}
          kind="ghost"
          onClick={() => setConfirmLogoutAll(true)}
        >
          {t.logoutAll}
        </Button>
      </div>
      {confirmLogoutAll && !updatePending && (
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
          将立即清除所有已登录手机、电脑的会话（包括勾选了长期保持的设备），所有终端都需要重新输入管理密码登录。
        </Confirm>
      )}
    </Modal>
  )
}

function Events({ status, close }: Close & { status: Status }) {
  return (
    <Modal title={t.alerts} close={close}>
      {!status.alerts?.length && <p class="empty">{t.noEvents}</p>}
      {[...(status.alerts || [])].reverse().map((event, i) => (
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
          [t.core, status.core.last_error || t.recoveryStates[status.core.state] || status.core.state],
        ]}
      />
      <div class="actions">
        <ModeButton />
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
  onRestarting: () => void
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
    await api('/system/update/rollback', 'POST', { reason: '用户手动回退' })
    setAskRollback(false)
    onRestarting()
    waitAndReload(3000)
  }

  return (
    <section class="update-banner" role="status" aria-live="polite" data-allow-during-update="true">
      <div class="update-banner-main">
        <span class="update-banner-icon" aria-hidden="true">
          <ShieldAlert />
        </span>
        <div class="update-banner-copy">
          <div class="update-banner-head">
            <b>{t.updatePendingTitle}</b>
            <Badge tone="amber">{t.updatePendingBadge}</Badge>
          </div>
          <p>{restarting ? t.updateRestarting : t.updatePendingBanner}</p>
        </div>
      </div>
      {!restarting && (
        <div class="update-banner-actions">
          <Button
            data-allow-during-update="true"
            kind="primary"
            icon={<CheckCircle2 />}
            busy={confirmAction.busy}
            disabled={busy}
            onClick={() => void confirmAction.run(confirmUpdate, t.updateConfirmed)}
          >
            {t.updateConfirmAction}
          </Button>
          <Button
            data-allow-during-update="true"
            kind="danger"
            icon={<RotateCcw />}
            disabled={busy}
            onClick={() => {
              rollbackAction.clear()
              setAskRollback(true)
            }}
          >
            {t.updateRollbackAction}
          </Button>
        </div>
      )}
      {confirmAction.error && <Failure error={confirmAction.error} />}
      {askRollback && (
        <Modal
          title={t.updateRollbackTitle}
          close={() => {
            if (!rollbackAction.busy) {
              rollbackAction.clear()
              setAskRollback(false)
            }
          }}
          busy={rollbackAction.busy}
          allowDuringUpdate
        >
          <p>{t.updateRollbackDesc}</p>
          <Failure error={rollbackAction.error} />
          <div class="actions" data-allow-during-update="true">
            <Button
              data-allow-during-update="true"
              disabled={rollbackAction.busy}
              onClick={() => {
                rollbackAction.clear()
                setAskRollback(false)
              }}
            >
              {t.cancel}
            </Button>
            <Button
              data-allow-during-update="true"
              kind="danger"
              busy={rollbackAction.busy}
              onClick={() => void rollbackAction.run(rollbackUpdate, t.updateRollbackDone)}
            >
              {t.confirm}
            </Button>
          </div>
        </Modal>
      )}
    </section>
  )
}

function Console({ leave }: { leave: () => void }) {
  const [page, setPage] = useState<Page>(currentPage)
  const [tab, setTab] = useState<string | undefined>(currentTab)
  const [overlay, show] = useState<'account' | 'more' | 'alerts' | null>(null)
  const [wizard, setWizard] = useState(false)
  const [updateRestarting, setUpdateRestarting] = useState(false)
  const wizardAuto = useRef(false)
  const [toast, setToast] = useState<{ message: string }>()
  const timer = useRef(0)
  const [panel, setPanel] = useState(false)
  const { data: status, error, reload } = useRemote<Status>('/status', 5000)
  const telemetry = useTelemetry(status)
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
  function notify(message: string) {
    clearTimeout(timer.current)
    setToast({ message })
    timer.current = window.setTimeout(() => setToast(undefined), 2800)
  }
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
    void fetch('/panel/', { method: 'HEAD' })
      .then((r) => setPanel(r.ok))
      .catch(() => {})
    return () => {
      clearTimeout(timer.current)
      window.removeEventListener('popstate', change)
      document.removeEventListener('click', follow)
    }
  }, [])
  const safe = status?.safe_mode || status?.recovery.safe_mode
  const updatePending = !!status?.update_pending
  useEffect(() => {
    if (status?.onboarding?.needed && !status.safe_mode && !status.update_pending && !wizardAuto.current) {
      wizardAuto.current = true
      setWizard(true)
    }
  }, [status?.onboarding?.needed, status?.safe_mode, status?.update_pending])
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
  const navItem = (p: Page, mobile = false, more = false) => {
    const Icon = icons[p]
    const label = mobile ? (p === 'home' ? t.home : p === 'adblock' ? t.mobileAdblock : t.pages[p]) : t.pages[p]
    return (
      <a href={href(p)} key={p} aria-current={p === page ? 'page' : undefined}>
        <Icon />
        {label}
        {more && <ChevronRight class="push" />}
      </a>
    )
  }
  const nav = (more = false) => (
    <nav class={more ? 'more-list' : 'nav'} aria-label={more ? t.more : t.console}>
      {groups.map((group, i) => (
        <div key={t.nav[i]}>
          {!more && <small>{t.nav[i]}</small>}
          {group.filter((p) => !more || !mobilePages.includes(p)).map((p) => navItem(p, false, more))}
        </div>
      ))}
    </nav>
  )
  const { storage } = status
  const mobileIndex = mobilePages.indexOf(page)
  const alertSeverity = status.alerts?.some((a) => a.level === 'error')
    ? 'red'
    : status.alerts?.some((a) => a.level === 'warn')
      ? 'amber'
      : ''
  const alertCount = status.alerts?.filter((a) => a.level === 'error' || a.level === 'warn').length || 0
  const scopeMode = resolveScopeBarMode(status)
  const showScope = (page === 'home' || page === 'proxy' || page === 'adblock') && scopeMode !== 'none'
  function updateTab(next: string | undefined) {
    setTab(next)
    const canonical = href(page)
    if (location.pathname !== canonical) history.replaceState(null, '', canonical)
  }
  const readonlyGuard: JSX.HTMLAttributes<HTMLDivElement> = updatePending
    ? {
        onClickCapture: (e) => {
          guardUpdateReadonlyEvent(e)
        },
        onSubmitCapture: (e) => {
          guardUpdateReadonlyEvent(e)
        },
        onChangeCapture: (e) => {
          guardUpdateReadonlyEvent(e)
        },
        onKeyDownCapture: (e) => {
          guardUpdateReadonlyEvent(e)
        },
      }
    : {}
  return (
    <ConsoleContext.Provider value={{ status, reload, panel, notify, openOnboarding: () => setWizard(true), tab, setTab: updateTab, ...telemetry }}>
      <div class="shell">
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
                  admin<small>ZTEPlus v{status.build?.match(/^\d+\.\d+\.\d+[^+]*/)?.[0] || status.version}</small>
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
                {scopeMode === 'proxy' ? (
                  <span>
                    {t.ipv4}
                    {status.ipv6_stock_direct && ` · ${t.ipv6}`}
                  </span>
                ) : (
                  <span class="scope-chips">
                    <Badge tone="muted">{t.stockDirect}</Badge>
                    <Badge tone="teal">{t.standaloneDNSCapture}</Badge>
                  </span>
                )}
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
                  aria-label={alertCount ? `${t.alerts} (${alertCount})` : t.alerts}
                  title={t.alerts}
                  onClick={() => show('alerts')}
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
              onRestarting={() => setUpdateRestarting(true)}
            />
          )}
          {error && <Failure error={t.stale} retry={reload} />}
          {storage.plugin_free_bytes < storage.plugin_floor_bytes && (
            <Failure error={t.lowSpace}>
              {!safe && page !== 'plugins' && page !== 'network' && <Link page="network">{t.pages.network}</Link>}
            </Failure>
          )}
          {safe ? (
            <div
              class={updatePending ? 'update-readonly' : undefined}
              data-update-readonly={updatePending ? 'true' : undefined}
              {...readonlyGuard}
            >
              <SafeMode status={status} />
            </div>
          ) : (
            <>
              <div
                class={`page page-${page}${updatePending ? ' update-readonly' : ''}`}
                data-update-readonly={updatePending ? 'true' : undefined}
                key={page}
                {...readonlyGuard}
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
              <nav class="dock" style={{ '--slot': mobileIndex < 0 ? mobilePages.length : mobileIndex }}>
                <i aria-hidden="true" />
                {mobilePages.map((p) => navItem(p, true))}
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
        <Modal title={t.more} close={close} allowDuringUpdate>
          {nav(true)}
        </Modal>
      )}
      {overlay === 'account' && <Account close={close} leave={leave} updatePending={updatePending} />}
      {overlay === 'alerts' && <Events close={close} status={status} />}
      {wizard && (
        <Suspense fallback={null}>
          <OnboardingWizard close={() => { setWizard(false); void reload() }} />
        </Suspense>
      )}
      {toast && (
        <div class="toast" role="status" key={timer.current}>
          <CheckCircle2 class="green" />
          {toast.message}
        </div>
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
