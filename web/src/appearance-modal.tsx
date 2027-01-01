import { useEffect, useRef, useState } from 'preact/hooks'
import { Download, Layers, RotateCcw, Sun, Trash2, Upload } from 'lucide-preact'
import {
  DEFAULT_APPEARANCE,
  DEFAULT_WALLPAPER_META,
  SKIN_PRESETS,
  ZTHEME_MAX_BYTES,
  getAppearance,
  getWallpaperMeta,
  isDefaultAppearance,
  setAppearance,
  setWallpaperMeta,
  subscribeAppearance,
  subscribeWallpaperMeta,
  type AppearanceConfig,
  type DensityScale,
  type RadiusScale,
  type SkinId,
  type SurfaceStyle,
  type WallpaperMeta,
} from './appearance'
import { contrastRatio, deriveAccentPair, parseZThemeJSON, serializeZThemeJSON } from './appearance-codec'
import { setThemeMode, useTheme, type ThemeMode } from './theme'
import { Badge, Button, Failure, Modal, Selection, bytes, useConsole } from './ui'

const MODE_OPTIONS: readonly { value: ThemeMode; label: string }[] = [
  { value: 'system', label: '跟随系统' },
  { value: 'light', label: '浅色' },
  { value: 'dark', label: '深色' },
]

const RADIUS_OPTIONS: readonly { value: RadiusScale; label: string }[] = [
  { value: 'sharp', label: '利落' },
  { value: 'normal', label: '标准' },
  { value: 'round', label: '圆润' },
]

const DENSITY_OPTIONS: readonly { value: DensityScale; label: string }[] = [
  { value: 'normal', label: '标准' },
  { value: 'compact', label: '紧凑' },
]

const SURFACE_OPTIONS: readonly { value: SurfaceStyle; label: string }[] = [
  { value: 'solid', label: '实色' },
  { value: 'glass', label: '磨砂玻璃' },
]

export default function AppearanceModal({ close }: { close: () => void }) {
  const { notify } = useConsole()
  const { mode, current } = useTheme()
  const [cfg, setCfg] = useState<AppearanceConfig>(getAppearance)
  const [wpMeta, setWpMeta] = useState<WallpaperMeta>(getWallpaperMeta)
  const [wpBusy, setWpBusy] = useState(false)
  const [wpError, setWpError] = useState('')
  const [wpVolatile, setWpVolatile] = useState(false)
  const [importError, setImportError] = useState('')
  const wpInputRef = useRef<HTMLInputElement>(null)
  const themeInputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const unsubA = subscribeAppearance(() => setCfg(getAppearance()))
    const unsubW = subscribeWallpaperMeta(() => setWpMeta(getWallpaperMeta()))
    return () => {
      unsubA()
      unsubW()
    }
  }, [])

  function update(patch: Partial<AppearanceConfig>) {
    setImportError('')
    const next: AppearanceConfig = { ...cfg, ...patch }
    if (next.skin !== 'custom') delete next.accent
    setAppearance(next)
  }

  function selectSkin(id: SkinId) {
    if (id === 'custom') {
      const base = cfg.accent?.light || '#1663ED'
      update({ skin: 'custom', accent: deriveAccentPair(base) })
      return
    }
    update({ skin: id, accent: undefined })
  }

  function onPickCustomColor(hex: string) {
    update({ skin: 'custom', accent: deriveAccentPair(hex) })
  }

  async function onSelectWallpaper(file?: File) {
    if (!file) return
    setWpBusy(true)
    setWpError('')
    try {
      const mod = await import('./wallpaper')
      const res = await mod.saveWallpaperFile(file)
      setWpVolatile(!res.persisted)
      setWallpaperMeta(
        { ...wpMeta, enabled: true, rev: Date.now() % 1_000_000_000 },
        res.persisted,
      )
      notify(
        res.persisted
          ? `已设置本地背景图（压缩至 ${bytes(res.bytes)}，零占用路由器存储）`
          : '已临时预览背景图（当前隐私模式无法持久保存）',
        res.persisted ? 'ok' : 'warn',
      )
    } catch (e) {
      setWpError(e instanceof Error ? e.message : String(e))
    } finally {
      setWpBusy(false)
      if (wpInputRef.current) wpInputRef.current.value = ''
    }
  }

  async function onClearWallpaper() {
    setWpBusy(true)
    setWpError('')
    try {
      const mod = await import('./wallpaper')
      await mod.clearWallpaperStorage()
      setWpVolatile(false)
      setWallpaperMeta({ ...DEFAULT_WALLPAPER_META, enabled: false, rev: Date.now() % 1_000_000_000 })
      notify('已清除本地背景图')
    } finally {
      setWpBusy(false)
    }
  }

  function onExportTheme() {
    const text = serializeZThemeJSON(cfg)
    const blob = new Blob([text], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `zteplus-${cfg.skin}.ztheme.json`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    notify('已导出外观配置 (.ztheme.json，不含背景图与登录信息)')
  }

  async function onImportTheme(file?: File) {
    if (!file) return
    setImportError('')
    try {
      if (file.size > ZTHEME_MAX_BYTES) {
        setImportError('主题文件超过 2 KiB 上限，仅支持纯外观配置 JSON')
        return
      }
      const raw = await file.text()
      const res = parseZThemeJSON(raw)
      if (!res.ok) {
        setImportError(res.error)
        return
      }
      setAppearance(res.config)
      notify('已导入并应用外观配置')
    } catch {
      setImportError('读取主题文件失败')
    } finally {
      if (themeInputRef.current) themeInputRef.current.value = ''
    }
  }

  async function onResetAll() {
    setThemeMode('system')
    setAppearance({ ...DEFAULT_APPEARANCE })
    if (wpMeta.enabled || wpVolatile) {
      await onClearWallpaper()
    }
    notify('已恢复默认外观')
  }

  const activeAccent = cfg.skin === 'custom' && cfg.accent
    ? (current === 'dark' ? cfg.accent.dark : cfg.accent.light)
    : ''
  const activeRatio = activeAccent
    ? contrastRatio(activeAccent, current === 'dark' ? '#1C1D20' : '#FFFFFF')
    : 0

  return (
    <Modal title="外观与皮肤定制" close={close} wide>
      <div class="stack appearance-modal">
        <div class="hint">
          <small>
            所有皮肤、配色与背景图均仅保存在当前浏览器本地，<b>零占用路由器闪存与内存</b>，不影响其他设备。
          </small>
        </div>

        <div class="appearance-section">
          <div class="appearance-row">
            <div>
              <b>明暗模式</b>
              <small class="muted">与配色方案独立，可跟随系统自动切换</small>
            </div>
            <div class="tabs" role="group" aria-label="明暗模式">
              <Selection value={mode} />
              {MODE_OPTIONS.map((o) => (
                <button
                  key={o.value}
                  type="button"
                  aria-pressed={mode === o.value}
                  onClick={() => setThemeMode(o.value)}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div class="appearance-section">
          <div class="appearance-head">
            <b><Sun /> 主题配色</b>
            {cfg.skin === 'custom' && cfg.accent && (
              <Badge tone="teal">
                对比度 {activeRatio.toFixed(1)}:1 · 亮 {cfg.accent.light} / 暗 {cfg.accent.dark}
              </Badge>
            )}
          </div>
          <div class="skin-grid" role="radiogroup" aria-label="主题配色">
            {SKIN_PRESETS.map((p) => {
              const selected = cfg.skin === p.id
              const sw = current === 'dark' ? p.swatchDark : p.swatchLight
              return (
                <button
                  key={p.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  class={`skin-chip ${selected ? 'active' : ''}`}
                  onClick={() => selectSkin(p.id)}
                >
                  <i class="skin-dot" style={{ background: sw }} />
                  <span>{p.label}</span>
                </button>
              )
            })}
            <label class={`skin-chip skin-custom ${cfg.skin === 'custom' ? 'active' : ''}`}>
              <input
                type="color"
                aria-label="自定义主题色"
                value={cfg.accent?.light || '#1663ED'}
                onInput={(e) => onPickCustomColor(e.currentTarget.value)}
              />
              <i
                class="skin-dot"
                style={{ background: activeAccent || 'conic-gradient(#1663ED,#0B7A62,#B85600,#4F46E5,#1663ED)' }}
              />
              <span>自定义</span>
            </label>
          </div>
          <small class="muted">状态提示色（红/绿/琥珀）保持独立不变，自定义主题色会自动校准亮暗两套可读对比度。</small>
        </div>

        <div class="appearance-section">
          <div class="appearance-row">
            <div>
              <b>圆角风格</b>
              <small class="muted">统一调整卡片、按钮、输入框与内嵌区圆角</small>
            </div>
            <div class="tabs" role="group" aria-label="圆角风格">
              <Selection value={cfg.radius} />
              {RADIUS_OPTIONS.map((o) => (
                <button
                  key={o.value}
                  type="button"
                  aria-pressed={cfg.radius === o.value}
                  onClick={() => update({ radius: o.value })}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>

          <div class="appearance-row">
            <div>
              <b>排布密度</b>
              <small class="muted">紧凑模式减少留白，同屏展示更多运维数据</small>
            </div>
            <div class="tabs" role="group" aria-label="排布密度">
              <Selection value={cfg.density} />
              {DENSITY_OPTIONS.map((o) => (
                <button
                  key={o.value}
                  type="button"
                  aria-pressed={cfg.density === o.value}
                  onClick={() => update({ density: o.value })}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>

          <div class="appearance-row">
            <div>
              <b>卡片材质</b>
              <small class="muted">搭配本地背景图时可开启磨砂半透明效果，弹窗与表单保持高可读实色</small>
            </div>
            <div class="tabs" role="group" aria-label="卡片材质">
              <Selection value={cfg.surface} />
              {SURFACE_OPTIONS.map((o) => (
                <button
                  key={o.value}
                  type="button"
                  aria-pressed={cfg.surface === o.value}
                  onClick={() => update({ surface: o.value })}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div class="appearance-section">
          <div class="appearance-head">
            <b><Layers /> 本地背景图</b>
            <div class="row">
              <input
                ref={wpInputRef}
                type="file"
                accept="image/jpeg,image/png,image/webp"
                hidden
                onChange={(e) => void onSelectWallpaper(e.currentTarget.files?.[0])}
              />
              <Button busy={wpBusy} onClick={() => wpInputRef.current?.click()}>
                {wpMeta.enabled ? '更换图片' : '选择本地图片'}
              </Button>
              {wpMeta.enabled && (
                <Button kind="ghost" class="red" busy={wpBusy} onClick={() => void onClearWallpaper()}>
                  <Trash2 />
                  清除
                </Button>
              )}
            </div>
          </div>
          <small class="muted">
            仅在浏览器端自动压缩至 ≤ 256 KiB 并存入 IndexedDB（剥离 EXIF，清理浏览器缓存后需重选）。请勿选择含隐私信息的图片。
          </small>
          <Failure error={wpError} />
          {wpVolatile && (
            <div class="notice amber" role="status">
              <small>当前浏览器禁用或受限于 IndexedDB（如隐私浏览模式），背景图仅在本次打开期间生效。</small>
            </div>
          )}
          {wpMeta.enabled && (
            <div class="wp-sliders">
              <label class="wp-slider">
                <span>背景遮罩强度 <b>{wpMeta.dim}%</b></span>
                <input
                  type="range"
                  min={0}
                  max={75}
                  step={5}
                  value={wpMeta.dim}
                  onInput={(e) => setWallpaperMeta({ ...wpMeta, dim: Number(e.currentTarget.value) }, !wpVolatile)}
                />
              </label>
              <label class="wp-slider">
                <span>背景柔和模糊 <b>{wpMeta.blur}px</b></span>
                <input
                  type="range"
                  min={0}
                  max={20}
                  step={2}
                  value={wpMeta.blur}
                  onInput={(e) => setWallpaperMeta({ ...wpMeta, blur: Number(e.currentTarget.value) }, !wpVolatile)}
                />
              </label>
            </div>
          )}
        </div>

        <div class="appearance-section">
          <div class="appearance-head">
            <b>主题配置导入与分享（ztheme v1）</b>
            <div class="row wrap">
              <input
                ref={themeInputRef}
                type="file"
                accept=".json,.ztheme.json,application/json"
                hidden
                onChange={(e) => void onImportTheme(e.currentTarget.files?.[0])}
              />
              <Button onClick={() => themeInputRef.current?.click()}>
                <Upload />
                导入 .ztheme.json
              </Button>
              <Button onClick={onExportTheme}>
                <Download />
                导出配置
              </Button>
            </div>
          </div>
          <small class="muted">纯声明式 JSON（上限 2 KiB、严格无脚本），不包含本地背景图或登录凭据。</small>
          <Failure error={importError} />
        </div>

        <div class="modal-foot between">
          <Button
            kind="ghost"
            disabled={mode === 'system' && isDefaultAppearance(cfg) && !wpMeta.enabled && !wpVolatile}
            onClick={() => void onResetAll()}
          >
            <RotateCcw />
            恢复默认
          </Button>
          <Button kind="primary" onClick={close}>完成</Button>
        </div>
      </div>
    </Modal>
  )
}
