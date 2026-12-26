import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { t } from './i18n'
import type { Rate, Sample, Status } from './model'

let csrf = ''
let sessionGen = 0
const sharedRemoteCache = new Map<string, unknown>()
const sharedRemoteSeq = new Map<string, number>()
export function setSession(token = '') {
  if (token !== csrf) {
    sessionGen++
    sharedRemoteCache.clear()
    sharedRemoteSeq.clear()
  }
  csrf = token
}

/**
 * Parses an HTTP error response body from `/api/v1/*`, supporting both
 * `{ error: code, message }` and `{ error, code, message? }` payloads.
 */
export function parseApiFailure(
  status: number,
  raw: string,
  errorMap: Record<string, string> = {},
): { code: string; message: string; details?: Record<string, unknown> } {
  let failure: Record<string, unknown> = {}
  try {
    const parsed: unknown = JSON.parse(raw)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      failure = parsed as Record<string, unknown>
    }
  } catch {
    /* upstream can send plain text */
  }
  const fCode = typeof failure.code === 'string' ? failure.code : ''
  const fError = typeof failure.error === 'string' ? failure.error : ''
  const fMsg = typeof failure.message === 'string' ? failure.message : ''
  const code = fCode || fError || `HTTP ${status}`
  const fallback = fMsg || (fCode && fError ? fError : code)
  return { code, message: errorMap[code] || fallback, details: Object.keys(failure).length ? failure : undefined }
}

export class ApiError extends Error {
  code: string
  retryAfter: number
  status: number
  details?: Record<string, unknown>
  constructor(code: string, message: string, retryAfter = 0, status = 0, details?: Record<string, unknown>) {
    super(message)
    this.code = code
    this.retryAfter = retryAfter
    this.status = status
    this.details = details
  }
}

export function parseApiError(status: number, raw: string, retryAfterHeader?: string | null): ApiError {
  const { code, message, details } = parseApiFailure(status, raw, t.errors)
  return new ApiError(code, message, Number(retryAfterHeader), status, details)
}

export class RequestAbortedError extends Error {
  constructor(message = '请求已取消') {
    super(message)
    this.name = 'RequestAbortedError'
  }
}

export function isRequestAborted(err: unknown): boolean {
  return err instanceof RequestAbortedError || (err instanceof Error && err.name === 'RequestAbortedError')
}

type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'PUT'
export interface ApiOptions {
  timeoutMs?: number
  signal?: AbortSignal
}
export interface UploadProgress {
  loaded: number
  total: number
  speedBps: number
}
export async function api<T = void>(
  path: string,
  method: Method = 'GET',
  data?: unknown,
  options?: ApiOptions,
): Promise<T> {
  const timeoutMs =
    typeof options?.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : method === 'GET'
        ? 12000
        : 150000
  const token = csrf
  const headers = new Headers()
  if (token && method !== 'GET') headers.set('X-CSRF-Token', token)
  const upload = data instanceof FormData || data instanceof Blob
  if (data !== undefined && !upload) headers.set('Content-Type', 'application/json')
  const externalSignal = options?.signal
  if (externalSignal?.aborted) throw new RequestAbortedError()
  const abort = new AbortController()
  let timedOut = false
  const onExternalAbort = () => abort.abort()
  externalSignal?.addEventListener('abort', onExternalAbort, { once: true })
  const timer = window.setTimeout(() => {
    timedOut = true
    abort.abort()
  }, timeoutMs)
  try {
    const res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      signal: abort.signal,
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: /^(?:\/(?:rpkg|timeline)(?:[/?]|$)|\/ai\/stock-web(?:[/?]|$))/.test(path) ? 'error' : 'follow',
      body: upload ? data : JSON.stringify(data),
    })
    const raw = await res.text()
    if (!res.ok) {
      const err = parseApiError(res.status, raw, res.headers.get('Retry-After'))
      if (token && token === csrf && (err.code === 'unauthorized' || err.code === 'csrf_invalid')) {
        setSession()
        window.dispatchEvent(new CustomEvent('session-expired', { detail: t.errors[err.code] }))
      }
      if (res.status === 423 || err.code === 'update_pending_readonly') {
        window.dispatchEvent(new CustomEvent('update-pending-readonly'))
      }
      throw err
    }
    if (!raw) return undefined as T
    return JSON.parse(raw)
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (externalSignal?.aborted && !timedOut) throw new RequestAbortedError()
    if (timedOut || abort.signal.aborted) throw new Error(t.timedOut)
    throw new Error(error instanceof SyntaxError ? t.invalid : t.disconnected)
  } finally {
    clearTimeout(timer)
    externalSignal?.removeEventListener('abort', onExternalAbort)
  }
}

export function uploadForm<T = void>(
  path: string,
  form: FormData,
  onProgress?: (progress: UploadProgress) => void,
  options?: ApiOptions,
): Promise<T> {
  if (typeof XMLHttpRequest === 'undefined') {
    return api<T>(path, 'POST', form, options)
  }
  const timeoutMs =
    typeof options?.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : 150000
  const token = csrf
  return new Promise<T>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const started = Date.now()
    xhr.open('POST', `/api/v1${path}`, true)
    xhr.timeout = timeoutMs
    xhr.withCredentials = false
    if (token) xhr.setRequestHeader('X-CSRF-Token', token)
    xhr.setRequestHeader('Cache-Control', 'no-store')
    if (onProgress) {
      xhr.upload.onprogress = (ev) => {
        const loaded = ev.loaded || 0
        const total = ev.lengthComputable ? ev.total : 0
        const elapsedSec = (Date.now() - started) / 1000
        const speedBps = elapsedSec >= 0.1 ? Math.round(loaded / elapsedSec) : 0
        onProgress({ loaded, total, speedBps })
      }
    }
    xhr.onerror = () => reject(new Error(t.disconnected))
    xhr.ontimeout = () => reject(new Error(t.timedOut))
    xhr.onabort = () => reject(new Error(t.timedOut))
    xhr.onload = () => {
      const raw = xhr.responseText ?? ''
      if (xhr.status < 200 || xhr.status >= 300) {
        const err = parseApiError(xhr.status, raw, xhr.getResponseHeader('Retry-After'))
        if (token && token === csrf && (err.code === 'unauthorized' || err.code === 'csrf_invalid')) {
          setSession()
          window.dispatchEvent(new CustomEvent('session-expired', { detail: t.errors[err.code] }))
        }
        if (xhr.status === 423 || err.code === 'update_pending_readonly') {
          window.dispatchEvent(new CustomEvent('update-pending-readonly'))
        }
        reject(err)
        return
      }
      if (!raw) {
        resolve(undefined as T)
        return
      }
      try {
        resolve(JSON.parse(raw) as T)
      } catch {
        reject(new Error(t.invalid))
      }
    }
    xhr.send(form)
  })
}

export type Remote<T> = {
  data?: T
  error: string
  reload: () => Promise<void>
}

// A manual refresh after a mutation supersedes an older poll, even when
// responses arrive out of order. A background poll keeps the last view on
// disconnect. Views tied to an authorization can drop it on refresh and hide.
export function useRemote<T>(
  path: string | null, pollMs = 0, { reuseWithinPoll = false, clearOnRefresh = false, shareCache = false } = {},
): Remote<T> & { adopt: (data: T) => void } {
  const cache = useRef<Map<string, { data: T; expires: number }>>()
  const cached = path ? cache.current?.get(path) : undefined
  const sharedInitial = path && shareCache && sharedRemoteCache.has(path) ? (sharedRemoteCache.get(path) as T) : undefined
  const [state, setState] = useState<{ path: string | null; data?: T; error: string }>({
    path,
    data: sharedInitial,
    error: '',
  })
  const revision = useRef(0)
  const loading = useRef(false)
  const lastFetched = useRef(0)
  const pollMsRef = useRef(pollMs)
  pollMsRef.current = pollMs
  const read = useCallback(async (polling: boolean) => {
    if (!path) return
    const request = ++revision.current
    const gen = sessionGen
    const seq = shareCache ? (sharedRemoteSeq.get(path) ?? 0) + 1 : 0
    if (shareCache) sharedRemoteSeq.set(path, seq)
    if (clearOnRefresh && !polling) {
      cache.current?.delete(path)
      if (shareCache) sharedRemoteCache.delete(path)
      setState({ path, error: '' })
      if (document.hidden) {
        loading.current = false
        return
      }
    }
    loading.current = true
    lastFetched.current = Date.now()
    try {
      const data = await api<T>(path)
      if (shareCache && gen === sessionGen && (sharedRemoteSeq.get(path) ?? 0) === seq && data != null) {
        sharedRemoteCache.set(path, data)
      }
      if (request !== revision.current) return
      if (data == null) throw new Error(t.invalid)
      if (reuseWithinPoll) {
        cache.current ??= new Map()
        cache.current.set(path, { data, expires: Date.now() + pollMsRef.current })
      }
      setState({ path, data, error: '' })
    } catch (error) {
      if (request === revision.current) {
        setState((prev) => ({
          path,
          data: prev.path === path ? prev.data : undefined,
          error: (error as Error).message,
        }))
      }
    } finally {
      if (request === revision.current) loading.current = false
    }
  }, [path, reuseWithinPoll, clearOnRefresh, shareCache])
  const reload = useCallback(() => read(false), [read])
  useEffect(() => {
    if (!path) return
    const entry = reuseWithinPoll ? cache.current?.get(path) : undefined
    const remaining = entry ? entry.expires - Date.now() : 0
    if (entry && remaining > 0) {
      setState({ path, data: entry.data, error: '' })
    } else {
      if (shareCache && sharedRemoteCache.has(path)) {
        setState({ path, data: sharedRemoteCache.get(path) as T, error: '' })
      }
      void reload()
    }
    return () => {
      revision.current++
      loading.current = false
    }
  }, [path, reload, reuseWithinPoll, shareCache])
  useEffect(() => {
    if (!path || !pollMs) return
    const entry = reuseWithinPoll ? cache.current?.get(path) : undefined
    const remaining = entry ? entry.expires - Date.now() : 0
    const poll = () => {
      if (!document.hidden && !loading.current) void read(true)
    }
    const visibility = clearOnRefresh ? reload : poll
    const onFocus = () => {
      if (document.hidden || loading.current || Date.now() - lastFetched.current < 2000) return
      if (clearOnRefresh) void reload()
      else void read(true)
    }
    let timeout = 0
    let interval = 0
    if (entry && remaining > 0) {
      timeout = window.setTimeout(() => {
        poll()
        interval = window.setInterval(poll, pollMs)
      }, remaining)
    } else {
      interval = window.setInterval(poll, pollMs)
    }
    document.addEventListener('visibilitychange', visibility)
    window.addEventListener('focus', onFocus)
    return () => {
      clearTimeout(timeout)
      clearInterval(interval)
      document.removeEventListener('visibilitychange', visibility)
      window.removeEventListener('focus', onFocus)
    }
  }, [path, pollMs, read, reload, reuseWithinPoll, clearOnRefresh])
  // A mutation response supersedes polls that started before the write.
  function adopt(data: T) {
    if (!path) return
    revision.current++
    loading.current = false
    cache.current?.delete(path)
    if (shareCache) {
      sharedRemoteSeq.set(path, (sharedRemoteSeq.get(path) ?? 0) + 1)
      sharedRemoteCache.set(path, data)
    }
    setState({ path, data, error: '' })
  }
  if (state.path === path) return { data: state.data, error: state.error, reload, adopt }
  // On a return visit, start the zoom in the click frame, before the polling effect runs.
  const data = cached && cached.expires > Date.now()
    ? cached.data
    : (path && shareCache && sharedRemoteCache.has(path) ? (sharedRemoteCache.get(path) as T) : undefined)
  return { data, error: '', reload, adopt }
}

export function useTelemetry(status?: Status) {
  const [history, setHistory] = useState<Rate[]>([])
  const [sample, setSample] = useState<Sample>()
  const [streamState, setStreamState] = useState<'starting' | 'live' | 'polling'>('starting')
  useEffect(() => {
    let disposed = false
    let stream: EventSource | undefined
    let timer = 0
    function retry() {
      setStreamState('polling')
      stream?.close()
      clearTimeout(timer)
      timer = window.setTimeout(connect, 5000)
    }
    function connect() {
      stream?.close()
      clearTimeout(timer)
      setStreamState('starting')
      if (document.hidden) return
      void api<{ samples: Sample[] | null }>('/telemetry/live?limit=60')
        .then(({ samples }) => {
          if (disposed || !samples?.length) return
          const latest = samples[samples.length - 1]
          setSample((prev) => (prev && Date.parse(prev.time) > Date.parse(latest.time) ? prev : latest))
          setHistory((prev) =>
            [...samples, ...prev.filter((p) => Date.parse(p.time) > Date.parse(latest.time))].slice(-60),
          )
        })
        .catch(() => {
          /* status polling still provides WAN rates */
        })
      if (!window.EventSource) {
        setStreamState('polling')
        return
      }
      timer = window.setTimeout(retry, 5000)
      stream = new EventSource('/api/v1/telemetry/stream')
      stream.addEventListener('sample', (event) => {
        let data: Sample
        try {
          data = JSON.parse(event.data)
        } catch {
          return
        }
        if (!data?.time || !Number.isFinite(data.rx_bps) || !Number.isFinite(data.tx_bps)) return
        clearTimeout(timer)
        setStreamState('live')
        setSample(data)
        setHistory((prev) => [...prev.filter((p) => Date.parse(p.time) < Date.parse(data.time)), data].slice(-60))
        timer = window.setTimeout(retry, 5000)
      })
      stream.onerror = retry
    }
    connect()
    document.addEventListener('visibilitychange', connect)
    return () => {
      disposed = true
      clearTimeout(timer)
      stream?.close()
      document.removeEventListener('visibilitychange', connect)
    }
  }, [])
  useEffect(() => {
    if (!status || streamState !== 'polling') return
    const wans = status.wan.interfaces?.length
      ? status.wan.interfaces.map((w) => ({ id: w.id, iface: w.iface, up: w.up, rx_bps: w.rx_bps, tx_bps: w.tx_bps }))
      : undefined
    const point = { time: status.time, rx_bps: status.wan.rx_bps, tx_bps: status.wan.tx_bps, wans }
    setHistory((prev) => {
      const last = prev.at(-1)
      if (last && Date.parse(last.time) >= Date.parse(point.time)) return prev
      return [...prev, point].slice(-60)
    })
  }, [status, streamState])
  return { history, sample, live: streamState === 'live', connecting: streamState === 'starting' }
}

export interface WaitAndReloadOptions {
  initialDelayMs?: number
  timeoutMs?: number
  probeTimeoutMs?: number
  retryDelayMs?: number
  url?: string
  fetchFn?: typeof fetch
  reload?: () => void
  setTimeoutFn?: (fn: () => void, ms: number) => unknown
  clearTimeoutFn?: (handle: unknown) => void
  now?: () => number
  AbortControllerCtor?: typeof AbortController
}

// Wait until the router restarts and answers /api/v1/auth/state again before
// reloading the page. Every probe has its own AbortController timeout, while
// an independent deadline aborts any in-flight request and guarantees reload
// runs at most once (even if a late probe resolves after the deadline).
export function waitForServerAndReload(options: WaitAndReloadOptions = {}): () => void {
  const initialDelayMs = Math.max(0, options.initialDelayMs ?? 2500)
  const timeoutMs = Math.max(0, options.timeoutMs ?? 45000)
  const probeTimeoutMs = Math.max(1, options.probeTimeoutMs ?? 4000)
  const retryDelayMs = Math.max(0, options.retryDelayMs ?? 1500)
  const url = options.url ?? '/api/v1/auth/state'
  const fetchFn = options.fetchFn ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init))
  const reload = options.reload ?? (() => location.reload())
  const setTimeoutFn = options.setTimeoutFn ?? ((fn: () => void, ms: number) => window.setTimeout(fn, ms))
  const clearTimeoutFn = options.clearTimeoutFn ?? ((handle: unknown) => window.clearTimeout(handle as number))
  const now = options.now ?? (() => Date.now())
  const AbortControllerCtor = options.AbortControllerCtor ?? AbortController

  const deadline = now() + timeoutMs
  let finished = false
  let inFlight: AbortController | null = null
  let nextTimer: unknown = undefined
  let probeTimer: unknown = undefined
  let deadlineTimer: unknown = undefined

  const clearTimers = () => {
    if (nextTimer !== undefined) {
      clearTimeoutFn(nextTimer)
      nextTimer = undefined
    }
    if (probeTimer !== undefined) {
      clearTimeoutFn(probeTimer)
      probeTimer = undefined
    }
    if (deadlineTimer !== undefined) {
      clearTimeoutFn(deadlineTimer)
      deadlineTimer = undefined
    }
  }

  const cancel = () => {
    if (finished) return
    finished = true
    clearTimers()
    if (inFlight) {
      const controller = inFlight
      inFlight = null
      try {
        controller.abort()
      } catch {
        /* ignore abort errors from custom fetch doubles */
      }
    }
  }

  const finish = () => {
    if (finished) return
    cancel()
    reload()
  }

  const scheduleRetry = () => {
    if (finished) return
    const remaining = deadline - now()
    if (remaining <= 0) {
      finish()
      return
    }
    nextTimer = setTimeoutFn(probe, Math.min(retryDelayMs, remaining))
  }

  const probe = () => {
    nextTimer = undefined
    if (finished) return
    const remaining = deadline - now()
    if (remaining <= 0) {
      finish()
      return
    }
    const controller = new AbortControllerCtor()
    inFlight = controller
    let settled = false
    const perProbeMs = Math.min(probeTimeoutMs, remaining)
    const onSettled = (ok: boolean) => {
      if (settled) return
      settled = true
      if (probeTimer !== undefined) {
        clearTimeoutFn(probeTimer)
        probeTimer = undefined
      }
      if (inFlight === controller) inFlight = null
      if (finished) return
      if (ok) finish()
      else scheduleRetry()
    }

    probeTimer = setTimeoutFn(() => {
      if (settled || finished) return
      try {
        controller.abort()
      } catch {
        /* ignore abort errors */
      }
      onSettled(false)
    }, perProbeMs)

    Promise.resolve()
      .then(() => fetchFn(url, { cache: 'no-store', signal: controller.signal }))
      .then(
        (res) => onSettled(!!res?.ok),
        () => onSettled(false),
      )
  }

  deadlineTimer = setTimeoutFn(finish, timeoutMs)
  nextTimer = setTimeoutFn(probe, Math.min(initialDelayMs, timeoutMs))
  return cancel
}

export function waitAndReload(initialDelayMs = 2500, timeoutMs = 45000): () => void {
  return waitForServerAndReload({ initialDelayMs, timeoutMs })
}
