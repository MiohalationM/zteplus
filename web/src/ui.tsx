import { createContext, type ComponentChildren, type JSX } from 'preact'
import { useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  HardDrive,
  Inbox,
  Layers,
  LoaderCircle,
  LockKeyhole,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  Unplug,
  X,
} from 'lucide-preact'
import { t } from './i18n'
import type { Rate, Sample, Status } from './model'
import { formatApiError, getRecentApiFailures, type Remote } from './api'
import { formatSpeed, getSpeedUnit, setSpeedUnit, subscribeSpeedUnit, type SpeedUnit } from './speed-unit'
import { getMinimalView, setMinimalView, subscribeMinimalView } from './view-prefs'
import { cycleTheme, useTheme } from './theme'
import mark from './mark.svg'

export type Page = keyof typeof t.pages
export type Child = ComponentChildren
export type Close = { close: () => void }
export interface StockPendingAlert {
  remaining: number
  count: number
}
export interface ConsoleState {
  status: Status
  reload: () => Promise<void>
  history: Rate[]
  sample?: Sample
  live: boolean
  connecting: boolean
  notify: (message: string, tone?: 'ok' | 'warn') => void
  openOnboarding: () => void
  // Deep-link tab from a backward-compatible alias such as /dns.
  tab?: string
  setTab: (tab: string | undefined) => void
  stockPending?: StockPendingAlert
  setStockPending?: (pending: StockPendingAlert | undefined) => void
  setUpdateRestarting?: (restarting: boolean) => void
}
export const ConsoleContext = createContext<ConsoleState>(null!)
export const useConsole = () => useContext(ConsoleContext)
export const href = (page: Page) => (page === 'home' ? '/' : `/${page}`)
export const names = <T extends object>(dict: T) => Object.keys(dict) as (keyof T & string)[]
export const count = (n: number) => n.toLocaleString('zh-CN')
export const percent = (ratio: number) => `${(ratio * 100).toFixed(1).replace(/\.0$/, '')}%`
export function bytes(value?: number) {
  if (value == null || value < 0 || !Number.isFinite(value)) return '—'
  const power = value ? Math.min(4, Math.floor(Math.log(value) / Math.log(1024))) : 0
  return `${Number((value / 1024 ** power).toFixed(2))} ${['B', 'KiB', 'MiB', 'GiB', 'TiB'][power]}`
}
export function speed(bps: number, unit?: SpeedUnit) {
  return formatSpeed(bps, unit ?? getSpeedUnit())
}
export function useSpeedUnit(): [SpeedUnit, (next: SpeedUnit) => void] {
  const [unit, setUnit] = useState<SpeedUnit>(getSpeedUnit)
  useEffect(() => subscribeSpeedUnit(() => setUnit(getSpeedUnit())), [])
  return [unit, setSpeedUnit]
}
export function useMinimalView(): [boolean, (next: boolean) => void] {
  const [minimal, setMinimal] = useState<boolean>(getMinimalView)
  useEffect(() => subscribeMinimalView(() => setMinimal(getMinimalView())), [])
  return [minimal, setMinimalView]
}
export function time(value?: string, date = true) {
  if (!value || value.startsWith('0001-') || Number.isNaN(Date.parse(value))) return '—'
  const d = new Date(value)
  return date ? d.toLocaleString('zh-CN', { hour12: false }) : d.toLocaleTimeString('zh-CN', { hour12: false })
}
export function uptime(seconds: number) {
  return t.uptimeText(
    Math.floor(seconds / 86400),
    Math.floor(seconds / 3600) % 24,
    Math.floor(seconds / 60) % 60,
    seconds % 60,
  )
}

export function Brand() {
  return (
    <span class="brand">
      <img src={mark} alt="" width="36" height="36" />
      ZTEPlus
    </span>
  )
}

// Keep the highlight aligned when the rail collapses or a translated label changes width.
export function Selection({ value }: { value: string }) {
  const marker = useRef<HTMLElement>(null)
  const initialized = useRef(false)
  useLayoutEffect(() => {
    const element = marker.current!
    const group = element.parentElement!
    const active = group.querySelector<HTMLElement>('[aria-current], [aria-pressed="true"]')
    if (!active) return
    const position = () => {
      element.style.transform = `translate(${active.offsetLeft}px, ${active.offsetTop}px)`
      element.style.width = `${active.offsetWidth}px`
      element.style.height = `${active.offsetHeight}px`
    }
    if (!initialized.current) {
      element.style.transition = 'none'
      position()
      void element.offsetWidth
      element.style.transition = ''
      initialized.current = true
    } else {
      position()
    }
    const observer = new ResizeObserver(position)
    observer.observe(group)
    observer.observe(active)
    return () => observer.disconnect()
  }, [value])
  return <i class="selection" aria-hidden="true" ref={marker} />
}

export function ThemeToggle({ class: classes = '' }: { class?: string }) {
  const { mode, current, target } = useTheme()
  const auto = mode === 'system'
  const label = t.switchTheme(t.themes[current], auto, t.themes[target])
  return (
    <button
      type="button"
      class={`theme-toggle ${classes}`}
      data-auto={auto}
      aria-label={label}
      title={label}
      onClick={(event) => cycleTheme(event.currentTarget)}
    >
      <span class="theme-icon" aria-hidden="true">
        <Moon data-active={current === 'dark'} />
        <Sun data-active={current === 'light'} />
      </span>
      <span class="theme-label">{t.themes[current]}</span>
      <span class="theme-auto" aria-hidden="true">{t.autoTheme}</span>
      <i key={mode} aria-hidden="true" />
    </button>
  )
}

export function Button({
  children,
  busy,
  icon,
  kind = '',
  class: classes = '',
  ...props
}: JSX.ButtonHTMLAttributes<HTMLButtonElement> & {
  busy?: boolean
  icon?: Child
  kind?: 'primary' | 'danger' | 'link' | 'ghost' | ''
}) {
  return (
    <button type="button" {...props} disabled={busy || props.disabled} class={`btn ${kind} ${classes}`}>
      {busy ? <LoaderCircle class="spin" /> : icon}
      {children}
    </button>
  )
}
export function Link({
  page,
  children,
  class: classes = 'subtle-link',
}: {
  page: Page
  children?: Child
  class?: string
}) {
  return (
    <a href={href(page)} class={classes} aria-label={children ? undefined : t.pages[page]}>
      {children || t.details}
      <ChevronRight size={16} />
    </a>
  )
}
export function Card({
  title,
  side,
  children,
  class: classes = '',
  onDragEnter,
  onDragOver,
  onDragLeave,
  onDrop,
}: {
  title?: Child
  side?: Child
  children: Child
  class?: string
  onDragEnter?: JSX.DragEventHandler<HTMLElement>
  onDragOver?: JSX.DragEventHandler<HTMLElement>
  onDragLeave?: JSX.DragEventHandler<HTMLElement>
  onDrop?: JSX.DragEventHandler<HTMLElement>
}) {
  return (
    <section
      class={`card ${classes}`}
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      {title && (
        <div class="card-head">
          <h2>{title}</h2>
          {side}
        </div>
      )}
      {children}
    </section>
  )
}
export function Badge({ tone = 'muted', title, children }: { tone?: string; title?: string; children: Child }) {
  return <span class={`badge ${tone}`} title={title}>{children}</span>
}
export function State({ on, yes = t.running, no = t.stopped }: { on: boolean; yes?: string; no?: string }) {
  return (
    <span class={`state ${on ? 'green' : 'muted'}`}>
      <i class="dot" />
      {on ? yes : no}
    </span>
  )
}
export function Metric({ label, value, tone }: { label: Child; value: Child; tone?: string }) {
  return (
    <div class="metric">
      <span>{label}</span>
      <strong class={tone}>{value}</strong>
    </div>
  )
}
export function Facts({ rows }: { rows: [Child, Child][] }) {
  return (
    <dl class="facts">
      {rows.map(([key, value], index) => (
        <div key={index}>
          <dt>{key}</dt>
          <dd>{value === undefined || value === null || value === '' ? '—' : value}</dd>
        </div>
      ))}
    </dl>
  )
}
export function Meter({
  value,
  max,
  tone = 'blue',
  label,
}: {
  value: number
  max: number
  label: string
  tone?: string
}) {
  const ratio = max > 0 ? Math.max(0, Math.min(value / max, 1)) : 0
  return (
    <div class={`meter ${tone}`} role="meter" aria-label={label} aria-valuenow={Math.round(ratio * 100)}>
      <div style={{ transform: `scaleX(${ratio})` }} />
    </div>
  )
}
export function Toggle({ label, ...props }: JSX.InputHTMLAttributes<HTMLInputElement> & { label: string }) {
  return (
    <label class="toggle">
      {label}
      <input {...props} type="checkbox" role="switch" />
      <span />
    </label>
  )
}
export function Password({
  label,
  icon = <LockKeyhole size={18} />,
  ...props
}: JSX.InputHTMLAttributes<HTMLInputElement> & { label: string; icon?: Child | null }) {
  const [show, reveal] = useState(false)
  return (
    <label>
      {label}
      <div class={`password ${icon ? '' : 'no-lead'}`}>
        {icon}
        <input required {...props} type={show ? 'text' : 'password'} />
        <Button
          class="square"
          kind="ghost"
          aria-label={show ? t.hide : t.show}
          onClick={() => reveal(!show)}
          icon={show ? <EyeOff /> : <Eye />}
        />
      </div>
    </label>
  )
}
export function Failure({ error, retry, children }: { error?: string; retry?: () => void; children?: Child }) {
  const ctx = useContext(ConsoleContext)
  const [copied, setCopied] = useState(false)
  if (!error) return null
  const icons = { integrity: ShieldCheck, arch: Cpu, space: HardDrive, memory: Layers, conflict: Unplug }
  const gate = names(icons).find((key) => error.startsWith(`plugins: gate ${key}:`))
  const Icon = gate ? icons[gate] : AlertTriangle
  async function copyDiag() {
    const recentErrors = getRecentApiFailures()
    try {
      const { formatRouterDiagnosticSummary, formatStandaloneErrorSummary } = await import('./diagnostics-summary')
      const payload = ctx?.status
        ? formatRouterDiagnosticSummary({
            status: ctx.status,
            sample: ctx.sample,
            currentError: error,
            recentErrors,
          })
        : formatStandaloneErrorSummary(error!, recentErrors)
      await copyText(payload)
      setCopied(true)
      ctx?.notify?.('已复制脱敏排障信息，可直接粘贴反馈')
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      ctx?.notify?.('复制失败，请到维护页导出脱敏诊断包', 'warn')
    }
  }
  return (
    <div class="notice red" role="alert">
      <Icon />
      <div>
        {gate && (
          <strong>
            {t.gates[gate]}
            <br />
          </strong>
        )}
        {error}
        {children}
      </div>
      <div class="row tight push">
        <Button
          kind="ghost"
          class="square"
          aria-label="复制脱敏排障信息"
          title="复制脱敏排障信息"
          icon={copied ? <Check class="green" /> : <Copy />}
          onClick={() => void copyDiag()}
        />
        {retry && (
          <Button
            kind="ghost"
            class="square"
            aria-label={t.retry}
            title={t.retry}
            icon={<RefreshCw />}
            onClick={retry}
          />
        )}
      </div>
    </div>
  )
}
export function Read<T>({ source, children }: { source: Remote<T>; children: (data: T) => Child }) {
  return (
    <>
      <Failure error={source.error} retry={source.reload} />
      {source.data != null
        ? children(source.data)
        : !source.error && (
            <div class="empty">
              <LoaderCircle class="spin" />
              {t.loading}
            </div>
          )}
    </>
  )
}
export function Empty({ text = t.empty }: { text?: string }) {
  return (
    <div class="empty">
      <Inbox class="empty-icon" />
      <span>{text}</span>
    </div>
  )
}
export async function copyText(value: string): Promise<void> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value)
      return
    } catch {
      /* fall back to execCommand on insecure HTTP LAN origins */
    }
  }
  if (typeof document === 'undefined') throw new Error('clipboard unavailable')
  const area = document.createElement('textarea')
  area.value = value
  area.setAttribute('readonly', 'true')
  area.style.position = 'fixed'
  area.style.opacity = '0'
  area.style.pointerEvents = 'none'
  document.body.appendChild(area)
  try {
    area.select()
    if (!document.execCommand('copy')) throw new Error('copy command failed')
  } finally {
    area.remove()
  }
}
export function CopyButton({ value, label = t.copy }: { value?: string; label?: string }) {
  const { notify } = useConsole()
  const [done, setDone] = useState(false)
  if (!value) return null
  async function copy() {
    try {
      await copyText(value!)
    } catch {
      notify('复制失败，请手动选中复制', 'warn')
      return
    }
    setDone(true)
    notify(t.copied)
    setTimeout(() => setDone(false), 1600)
  }
  return (
    <button
      type="button"
      class={`copy-btn ${done ? 'green' : ''}`}
      aria-label={label}
      title={label}
      onClick={() => void copy()}
    >
      {done ? <Check /> : <Copy />}
    </button>
  )
}
export function Loader() {
  return (
    <div class="empty">
      <LoaderCircle class="spin" />
    </div>
  )
}
export type SelectOption = { value: string; label: string; disabled?: boolean }
export type SelectGroup = { label: string; options: SelectOption[] }

export function Select({
  value,
  defaultValue,
  options,
  groups,
  onChange,
  disabled,
  name,
  placeholder,
  required,
  menuMinWidth = 160,
  'aria-label': ariaLabel,
  class: cls,
}: {
  value?: string
  defaultValue?: string
  options?: SelectOption[]
  groups?: SelectGroup[]
  onChange?: (value: string) => void
  disabled?: boolean
  name?: string
  placeholder?: string
  required?: boolean
  menuMinWidth?: number
  'aria-label'?: string
  class?: string
}) {
  const controlled = value !== undefined
  const [inner, setInner] = useState(defaultValue ?? '')
  const current = controlled ? value : inner
  const [open, setOpen] = useState(false)
  const [menuStyle, setMenuStyle] = useState<JSX.CSSProperties>()
  const wrapRef = useRef<HTMLDivElement>(null)
  const btnRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)

  const flat: SelectOption[] = [
    ...(options || []),
    ...(groups ? groups.flatMap((g) => g.options) : []),
  ]
  const active = flat.find((o) => o.value === current)
  const label = active?.label ?? placeholder ?? (flat[0]?.label || '请选择')

  function pick(next: string) {
    if (!controlled) setInner(next)
    onChange?.(next)
    setOpen(false)
    btnRef.current?.focus()
  }

  useLayoutEffect(() => {
    if (!open || !btnRef.current) return
    const updatePos = () => {
      const btn = btnRef.current
      if (!btn) return
      const r = btn.getBoundingClientRect()
      const vw = window.innerWidth
      const vh = window.innerHeight
      const pad = 8
      const width = Math.min(Math.max(r.width, menuMinWidth), vw - pad * 2)
      let left = r.left
      if (left + width > vw - pad) left = Math.max(pad, vw - pad - width)
      const below = vh - r.bottom - pad
      const above = r.top - pad
      const openUp = below < 200 && above > below
      const maxHeight = Math.max(120, Math.min(280, (openUp ? above : below) - 6))
      setMenuStyle(
        openUp
          ? { left: `${left}px`, bottom: `${vh - r.top + 6}px`, width: `${width}px`, maxHeight: `${maxHeight}px` }
          : { left: `${left}px`, top: `${r.bottom + 6}px`, width: `${width}px`, maxHeight: `${maxHeight}px` },
      )
    }
    updatePos()
    window.addEventListener('resize', updatePos)
    window.addEventListener('scroll', updatePos, true)
    return () => {
      window.removeEventListener('resize', updatePos)
      window.removeEventListener('scroll', updatePos, true)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (wrapRef.current?.contains(target) || menuRef.current?.contains(target)) return
      setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        setOpen(false)
        btnRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey, true)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [open])

  function onTriggerKey(e: KeyboardEvent) {
    if (disabled) return
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      const enabled = flat.filter((o) => !o.disabled)
      if (!enabled.length) return
      const idx = enabled.findIndex((o) => o.value === current)
      const next = enabled[(idx + (e.key === 'ArrowDown' ? 1 : -1) + enabled.length) % enabled.length]
      if (next) pick(next.value)
    }
  }

  return (
    <div ref={wrapRef} class={`select-wrap ${open ? 'open' : ''} ${cls || ''}`}>
      {name && <input type="hidden" name={name} value={current} required={required} />}
      <button
        ref={btnRef}
        type="button"
        class="select-trigger"
        role="combobox"
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => !disabled && setOpen((v) => !v)}
        onKeyDown={onTriggerKey}
      >
        <span class={`truncate ${!active && placeholder ? 'muted' : ''}`}>{label}</span>
        <ChevronDown class="select-chevron" />
      </button>
      {open && (
        <div ref={menuRef} class="select-menu" role="listbox" aria-label={ariaLabel} style={menuStyle}>
          {options?.map((opt) => {
            const selected = opt.value === current
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                class={`select-option ${selected ? 'selected' : ''}`}
                aria-selected={selected}
                disabled={opt.disabled}
                onClick={() => pick(opt.value)}
              >
                <span class="truncate">{opt.label}</span>
                {selected && <Check class="blue select-check" />}
              </button>
            )
          })}
          {groups?.map((g) => (
            <div class="select-group" key={g.label}>
              <div class="select-group-label">{g.label}</div>
              {g.options.map((opt) => {
                const selected = opt.value === current
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    class={`select-option ${selected ? 'selected' : ''}`}
                    aria-selected={selected}
                    disabled={opt.disabled}
                    onClick={() => pick(opt.value)}
                  >
                    <span class="truncate">{opt.label}</span>
                    {selected && <Check class="blue select-check" />}
                  </button>
                )
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

const ModalDismissContext = createContext<(() => void) | undefined>(undefined)
export const useModalClose = (fallback: () => void) => useContext(ModalDismissContext) ?? fallback

export function Modal({
  title,
  close,
  children,
  wide,
  busy,
  dirty = false,
  closeOnBackdrop = true,
}: Close & {
  title: Child
  children: Child
  wide?: boolean
  busy?: boolean
  dirty?: boolean
  closeOnBackdrop?: boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const discardRef = useRef<HTMLDivElement>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  useEffect(() => {
    const element = dialog.current!
    element.showModal()
    return () => element.close()
  }, [])
  useEffect(() => {
    if (!dirty && confirmDiscard) setConfirmDiscard(false)
  }, [dirty, confirmDiscard])
  useEffect(() => {
    if (confirmDiscard) discardRef.current?.querySelector('button')?.focus()
  }, [confirmDiscard])
  function dismiss(force = false) {
    const element = dialog.current
    if (!element || !element.isConnected || (!force && busy) || element.inert) return
    setConfirmDiscard(false)
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return close()
    element.inert = true
    const transform = matchMedia('(max-width: 720px)').matches ? 'translateY(100%)' : 'scale(.97)'
    const exit = element.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform }], {
      duration: 170, easing: 'ease-in', fill: 'forwards',
    })
    exit.onfinish = () => {
      if (element.isConnected) close()
    }
  }
  function requestClose() {
    const element = dialog.current
    if (!element || !element.isConnected || busy || element.inert) return
    if (dirty) {
      setConfirmDiscard(true)
      return
    }
    dismiss()
  }
  const forceDismiss = () => dismiss(true)
  return (
    <dialog
      ref={dialog}
      class={wide ? 'wide-modal' : ''}
      aria-label={typeof title === 'string' ? title : undefined}
      onCancel={(e) => {
        e.preventDefault()
        requestClose()
      }}
      onClick={(e) => {
        if (e.target !== dialog.current) return
        if (dirty) {
          setConfirmDiscard(true)
          return
        }
        if (closeOnBackdrop) requestClose()
      }}
    >
      <div class="modal-inner">
        <div class="card-head modal-head">
          <h2>{title}</h2>
          <Button
            disabled={busy}
            kind="ghost"
            aria-label={t.close}
            class="square"
            icon={<X />}
            onClick={requestClose}
          />
        </div>
        {confirmDiscard && dirty && (
          <div ref={discardRef} class="modal-discard" role="alert">
            <div class="modal-discard-copy">
              <AlertTriangle size={16} />
              <span>有未保存的修改，确定放弃并关闭吗？</span>
            </div>
            <div class="modal-discard-actions">
              <Button class="inline-btn" onClick={() => setConfirmDiscard(false)}>
                继续编辑
              </Button>
              <Button class="inline-btn" kind="danger" onClick={forceDismiss}>
                放弃修改
              </Button>
            </div>
          </div>
        )}
        <div class="modal-body">
          <ModalDismissContext.Provider value={forceDismiss}>{children}</ModalDismissContext.Provider>
        </div>
      </div>
    </dialog>
  )
}
export function useAction() {
  const context = useConsole()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const lock = useRef(false)
  const clear = useCallback(() => setError(''), [])
  async function run(task: () => Promise<unknown>, message?: string, done?: () => void) {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await task()
      if (message) {
        context.notify(message)
        void context.reload()
      }
      done?.()
    } catch (error) {
      setError(formatApiError(error))
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return { run, error, busy, clear }
}
function ConfirmBody({
  children,
  close,
  task,
  success,
  danger,
  action,
}: Close & {
  children: Child
  task: () => Promise<unknown>
  success: string
  danger: boolean
  action: ReturnType<typeof useAction>
}) {
  const dismiss = useModalClose(close)
  return (
    <>
      <p>{children}</p>
      <Failure error={action.error} />
      <div class="actions">
        <Button disabled={action.busy} onClick={dismiss}>
          {t.cancel}
        </Button>
        <Button
          busy={action.busy}
          kind={danger ? 'danger' : 'primary'}
          onClick={() => action.run(task, success, dismiss)}
        >
          {t.confirm}
        </Button>
      </div>
    </>
  )
}
export function Confirm({
  title,
  children,
  close,
  task,
  success,
  danger = false,
}: Close & {
  title: string
  children: Child
  task: () => Promise<unknown>
  success: string
  danger?: boolean
}) {
  const action = useAction()
  return (
    <Modal title={title} close={close} busy={action.busy}>
      <ConfirmBody close={close} task={task} success={success} danger={danger} action={action}>
        {children}
      </ConfirmBody>
    </Modal>
  )
}
export function Save({ action, label = t.save, extra }: { action: ReturnType<typeof useAction>; label?: string; extra?: Child }) {
  return (
    <>
      <Failure error={action.error} />
      <div class={`actions ${extra ? 'between' : ''}`}>
        {extra}
        <Button type="submit" kind="primary" busy={action.busy} icon={<Check />}>
          {label}
        </Button>
      </div>
    </>
  )
}
