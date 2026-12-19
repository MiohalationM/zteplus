import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { t } from './i18n'
import type { Rate, Sample, Status } from './model'
import { parseApiFailure } from './readonly'

let csrf = ''
export function setSession(token = '') {
  csrf = token
}

export class ApiError extends Error {
  code: string
  retryAfter: number
  status: number
  constructor(code: string, message: string, retryAfter = 0, status = 0) {
    super(message)
    this.code = code
    this.retryAfter = retryAfter
    this.status = status
  }
}

export function parseApiError(status: number, raw: string, retryAfterHeader?: string | null): ApiError {
  const { code, message } = parseApiFailure(status, raw, t.errors)
  return new ApiError(code, message, Number(retryAfterHeader), status)
}

type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'PUT'
export async function api<T = void>(
  path: string,
  method: Method = 'GET',
  data?: unknown,
  bearer?: string,
): Promise<T> {
  const token = csrf
  const headers = new Headers()
  const isHA = path.startsWith('/ha/')
  const core = path.startsWith('/api/core/')
  if (isHA) headers.set('Authorization', `Bearer ${bearer || ''}`)
  if (!isHA && token && method !== 'GET') headers.set('X-CSRF-Token', token)
  const upload = data instanceof FormData
  if (data !== undefined && !upload) headers.set('Content-Type', 'application/json')
  const abort = new AbortController()
  const timer = window.setTimeout(() => abort.abort(), method === 'GET' ? 12000 : 150000)
  try {
    const res = await fetch(core ? path : `/api/v1${path}`, {
      method,
      headers,
      signal: abort.signal,
      cache: 'no-store',
      credentials: isHA ? 'omit' : 'same-origin',
      body: upload ? data : JSON.stringify(data),
    })
    const raw = await res.text()
    if (!res.ok) {
      const err = parseApiError(res.status, raw, res.headers.get('Retry-After'))
      if (isHA && res.status === 401) throw new ApiError(err.code, t.haBad, 0, res.status)
      if (token && token === csrf && !isHA && (err.code === 'unauthorized' || err.code === 'csrf_invalid')) {
        setSession()
        window.dispatchEvent(new CustomEvent('session-expired', { detail: t.errors[err.code] }))
      }
      if (!isHA && (res.status === 423 || err.code === 'update_pending_readonly')) {
        window.dispatchEvent(new CustomEvent('update-pending-readonly'))
      }
      throw err
    }
    if (!raw) return undefined as T
    // Only the dedicated, masked config endpoint supplies form values.
    if (path === '/plugins')
      return JSON.parse(raw, (key, value) => (key === 'config' || key === 'ui_schema' ? undefined : value))
    return JSON.parse(raw)
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (abort.signal.aborted) throw new Error(t.timedOut)
    throw new Error(error instanceof SyntaxError ? t.invalid : t.disconnected)
  } finally {
    clearTimeout(timer)
  }
}

export type Remote<T> = {
  data?: T
  error: string
  reload: () => Promise<void>
}

// A manual refresh after a mutation supersedes an older poll, even when
// responses arrive out of order. Keep the last successful view on disconnect.
export function useRemote<T>(path: string | null, pollMs = 0, { reuseWithinPoll = false } = {}): Remote<T> {
  const cache = useRef<Map<string, { data: T; expires: number }>>()
  const cached = path ? cache.current?.get(path) : undefined
  const [state, setState] = useState<{ path: string | null; data?: T; error: string }>({ path, error: '' })
  const revision = useRef(0)
  const loading = useRef(false)
  const pollMsRef = useRef(pollMs)
  pollMsRef.current = pollMs
  const reload = useCallback(async () => {
    if (!path) return
    const request = ++revision.current
    loading.current = true
    try {
      const data = await api<T>(path)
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
  }, [path, reuseWithinPoll])
  useEffect(() => {
    if (!path) return
    const entry = reuseWithinPoll ? cache.current?.get(path) : undefined
    const remaining = entry ? entry.expires - Date.now() : 0
    if (entry && remaining > 0) {
      setState({ path, data: entry.data, error: '' })
    } else {
      void reload()
    }
    return () => {
      revision.current++
      loading.current = false
    }
  }, [path, reload, reuseWithinPoll])
  useEffect(() => {
    if (!path || !pollMs) return
    const entry = reuseWithinPoll ? cache.current?.get(path) : undefined
    const remaining = entry ? entry.expires - Date.now() : 0
    const poll = () => {
      if (!document.hidden && !loading.current) void reload()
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
    document.addEventListener('visibilitychange', poll)
    return () => {
      clearTimeout(timeout)
      clearInterval(interval)
      document.removeEventListener('visibilitychange', poll)
    }
  }, [path, pollMs, reload, reuseWithinPoll])
  if (state.path === path) return { data: state.data, error: state.error, reload }
  // On a return visit, start the zoom in the click frame, before the polling effect runs.
  const data = cached && cached.expires > Date.now() ? cached.data : undefined
  return { data, error: '', reload }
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
    const point = { time: status.time, rx_bps: status.wan.rx_bps, tx_bps: status.wan.tx_bps }
    setHistory((prev) => {
      const last = prev.at(-1)
      if (last && Date.parse(last.time) >= Date.parse(point.time)) return prev
      return [...prev, point].slice(-60)
    })
  }, [status, streamState])
  return { history, sample, live: streamState === 'live', connecting: streamState === 'starting' }
}

// Wait until the router restarts and answers /api/v1/auth/state again before
// reloading the page, so a slightly slow boot never lands on a browser error.
export function waitAndReload(initialDelayMs = 2500, timeoutMs = 45000) {
  const deadline = Date.now() + timeoutMs
  const probe = () => {
    void fetch('/api/v1/auth/state', { cache: 'no-store' })
      .then((res) => {
        if (res.ok) location.reload()
        else if (Date.now() < deadline) window.setTimeout(probe, 1500)
        else location.reload()
      })
      .catch(() => {
        if (Date.now() < deadline) window.setTimeout(probe, 1500)
        else location.reload()
      })
  }
  window.setTimeout(probe, initialDelayMs)
}
