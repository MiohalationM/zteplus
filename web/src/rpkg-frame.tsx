import { useEffect, useRef, useState } from 'preact/hooks'
import { Loader } from './ui'

export function PluginFrame({
  src,
  title,
  standalone = false,
  minHeight = 420,
  notify,
}: {
  src: string
  title: string
  standalone?: boolean
  minHeight?: number
  notify: (message: string, tone?: 'ok' | 'warn') => void
}) {
  const iframeRef = useRef<HTMLIFrameElement>(null)
  const [frameHeight, setFrameHeight] = useState<number | null>(null)
  const [frameReady, setFrameReady] = useState(false)

  useEffect(() => {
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
      const next = Math.max(minHeight, Math.min(8000, Math.ceil(data.height)))
      setFrameHeight((prev) => (prev === next ? prev : next))
      setFrameReady(true)
    }
    window.addEventListener('message', onMessage)
    return () => window.removeEventListener('message', onMessage)
  }, [notify, minHeight])

  return (
    <div class="rpkg-frame-wrap">
      {!frameReady && (
        <div class="card rpkg-frame-loading" role="status" aria-live="polite">
          <Loader />
          <small class="muted">正在加载插件界面…</small>
        </div>
      )}
      <iframe
        ref={iframeRef}
        class={`rpkg-frame rpkg-frame-seamless ${frameReady ? 'ready' : 'loading'}`}
        src={src}
        title={title}
        onLoad={() => setFrameReady(true)}
        style={frameHeight && !standalone ? { height: `${frameHeight}px` } : undefined}
      />
    </div>
  )
}
