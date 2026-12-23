import { useEffect, useRef, useState } from 'preact/hooks'
import { AlertTriangle, Check, ShieldCheck, X } from 'lucide-preact'
import { api, useRemote } from './api'
import { describeAdPreset, type AdPreset } from './feed'
import { t } from './i18n'
import { formatRuleHint } from './model'
import { Badge, Button, Facts, Failure, count, useAction, useConsole, type Child } from './ui'

type FeedStatus = {
  merged?: number
  count: number
  sources?: Record<string, FeedStatus>
  presets?: AdPreset[]
  preset?: string
  error?: string
}

const steps = ['启用域名过滤规则', '完成与核验']
const fallbackAdPreset: AdPreset = {
  id: 'awavenue',
  name: '秋风广告规则（AWAvenue）',
  description: '精简高频的 DNS 隐私保护与追踪/广告域名过滤规则，更新频繁、极低误杀，适合作为日常基础规则（推荐首选）。',
  url: 'https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt',
  hours: 24,
  recommended: true,
}

// Dedicated wizard dialog: identical visual shell to Modal, but never dismisses on accidental backdrop clicks.
function WizardDialog({
  title,
  close,
  busy,
  children,
}: {
  title: string
  close: () => void
  busy?: boolean
  children: Child
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = dialog.current!
    element.showModal()
    return () => element.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      class="wide-modal"
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault()
        if (!busy) close()
      }}
    >
      <div class="modal-inner">
        <div class="card-head modal-head">
          <h2>{title}</h2>
          <Button disabled={busy} kind="ghost" aria-label={t.close} class="square" icon={<X />} onClick={close} />
        </div>
        <div class="modal-body">{children}</div>
      </div>
    </dialog>
  )
}

export function OnboardingBanner() {
  const { reload, openOnboarding } = useConsole()
  const action = useAction()
  const [busyOp, setBusyOp] = useState<'' | 'enable' | 'dismiss'>('')
  const adFeed = useRemote<FeedStatus>('/feeds/adblock')
  const presets = adFeed.data?.presets || []
  const installedAdPresets = new Set(
    Object.values(adFeed.data?.sources || {})
      .map((entry) => entry.preset)
      .filter((id): id is string => !!id),
  )
  const recommendedPreset =
    presets.find((p) => describeAdPreset(p).recommended && !installedAdPresets.has(p.id)) ||
    presets.find((p) => describeAdPreset(p).recommended) ||
    presets[0] ||
    fallbackAdPreset

  function runOp(op: 'enable' | 'dismiss', task: () => Promise<void>, message?: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  async function enableRecommended() {
    await api<FeedStatus>('/feeds/adblock', 'POST', {
      action: 'install',
      preset: recommendedPreset.id,
    })
    await api('/adblock', 'PATCH', { enabled: true })
    await api('/system/onboarding', 'POST', { action: 'complete' })
    await reload()
  }

  async function dismissBanner() {
    await api('/system/onboarding', 'POST', { action: 'dismiss' })
    await reload()
  }

  return (
    <section class="card span onboarding-banner" role="region" aria-label="欢迎使用 ZTEPlus · 快速开启隐私过滤">
      <div class="onboarding-banner-main">
        <span class="onboarding-banner-icon" aria-hidden="true">
          <ShieldCheck />
        </span>
        <div class="onboarding-banner-copy">
          <b>欢迎使用 ZTEPlus · 快速开启隐私过滤</b>
          <p>一键开启推荐域名过滤规则，自动屏蔽常见广告与追踪；随时可在侧栏调整。</p>
        </div>
      </div>
      <div class="onboarding-banner-actions">
        <Button
          kind="primary"
          icon={<ShieldCheck />}
          busy={busyOp === 'enable'}
          disabled={action.busy}
          onClick={() => runOp('enable', enableRecommended, '已开启推荐域名过滤')}
        >
          一键开启推荐过滤
        </Button>
        <Button
          disabled={action.busy}
          onClick={() => openOnboarding()}
        >
          自定义选择
        </Button>
        <Button
          kind="ghost"
          busy={busyOp === 'dismiss'}
          disabled={action.busy}
          onClick={() => runOp('dismiss', dismissBanner)}
        >
          暂不需要
        </Button>
      </div>
      <Failure error={action.error} />
    </section>
  )
}

export default function OnboardingWizard({ close }: { close: () => void }) {
  const { status, reload, notify } = useConsole()
  const action = useAction()
  const [step, setStep] = useState(0)

  const adFeed = useRemote<FeedStatus>('/feeds/adblock')
  const [presetId, setPresetId] = useState('')
  const presets = adFeed.data?.presets || []
  const installedAdPresets = new Set(
    Object.values(adFeed.data?.sources || {})
      .map((entry) => entry.preset)
      .filter((id): id is string => !!id),
  )
  const recommendedPreset =
    presets.find((p) => describeAdPreset(p).recommended && !installedAdPresets.has(p.id)) ||
    presets.find((p) => describeAdPreset(p).recommended) ||
    presets[0] ||
    fallbackAdPreset
  const preset = presets.find((p) => p.id === presetId) || recommendedPreset

  useEffect(() => {
    if (step === 0 && presets.length && (!presetId || !presets.some((p) => p.id === presetId))) {
      setPresetId(recommendedPreset.id)
    }
    if (step === 1) {
      void adFeed.reload()
    }
  }, [step, presets.map((p) => p.id).join(','), presetId, recommendedPreset.id])

  function go(next: number) {
    action.clear()
    setStep(next)
  }

  async function dismiss() {
    try {
      await api('/system/onboarding', 'POST', { action: 'dismiss' })
    } catch {
      /* closing the wizard is always allowed */
    }
    await reload()
    close()
  }

  async function enableAdblock() {
    await api<FeedStatus>('/feeds/adblock', 'POST', {
      action: 'install',
      preset: preset.id,
    })
    await api('/adblock', 'PATCH', { enabled: true })
    notify(`已启用 ${describeAdPreset(preset).name}`)
    await Promise.all([adFeed.reload(), reload()])
    go(1)
  }

  async function finish(dest = '/') {
    await api('/system/onboarding', 'POST', { action: 'complete' })
    notify('快速配置已完成')
    await reload()
    close()
    history.pushState(null, '', dest)
    window.dispatchEvent(new PopStateEvent('popstate'))
  }

  const adCount = adFeed.data?.merged ?? adFeed.data?.count ?? 0

  function handleDialogClose() {
    if (action.busy) return
    if (step === 1) {
      void action.run(() => finish('/'))
      return
    }
    void dismiss()
  }

  return (
    <WizardDialog title="快速配置向导" close={handleDialogClose} busy={action.busy}>
      <div class="wizard-steps" role="tablist" aria-label="配置步骤">
        {steps.map((name, index) => (
          <button
            type="button"
            role="tab"
            aria-selected={index === step}
            disabled={action.busy}
            class={`wizard-step ${index === step ? 'active' : ''} ${index < step ? 'done' : ''}`}
            key={name}
            onClick={() => {
              if (index !== step) go(index)
            }}
          >
            <span>{index < step ? <Check /> : index + 1}</span>
            {name}
          </button>
        ))}
      </div>

      {step === 0 && (
        <>
          <h3>
            <ShieldCheck class="teal" />
            启用域名过滤规则
          </h3>
          <p>
            选择一套过滤规则并开启，系统会定期自动更新。上网数据保持直连路由器，仅在域名查询时拦截常见广告与追踪。
          </p>
          <div class="choices onboarding-ad-choices">
            {(presets.length ? presets : [fallbackAdPreset]).map((p) => {
              const info = describeAdPreset(p)
              const hint = formatRuleHint(info.rule_hint)
              const alreadyOn = installedAdPresets.has(p.id)
              return (
                <button
                  type="button"
                  key={p.id}
                  class="choice"
                  aria-pressed={preset.id === p.id}
                  disabled={action.busy}
                  onClick={() => {
                    setPresetId(p.id)
                    action.clear()
                  }}
                >
                  <div class="shrink">
                    <span class="preset-choice-head">
                      <b>{info.name}</b>
                      {info.recommended && <Badge tone="blue">推荐</Badge>}
                      {alreadyOn && <Badge tone="green">已启用</Badge>}
                      {hint && <Badge tone="muted">{hint}</Badge>}
                    </span>
                    {info.description && <small>{info.description}</small>}
                    {info.warning && (
                      <div class="preset-warning" role="note">
                        <AlertTriangle />
                        <span>{info.warning}</span>
                      </div>
                    )}
                  </div>
                  {preset.id === p.id && <Check class="blue" />}
                </button>
              )
            })}
          </div>
          <Failure error={action.error} />
          <div class="actions">
            <Button
              kind="primary"
              icon={<Check />}
              busy={action.busy}
              disabled={action.busy}
              onClick={() => void action.run(enableAdblock)}
            >
              {action.busy ? '正在启用…' : installedAdPresets.has(preset.id) ? '重新同步并继续' : '立即启用并继续'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => go(1)}>
              {adCount > 0 ? '保留现有规则，下一步' : '跳过此步'}
            </Button>
            <Button type="button" kind="ghost" disabled={action.busy} onClick={() => void dismiss()}>
              稍后配置
            </Button>
          </div>
        </>
      )}

      {step === 1 && (
        <>
          <h3>
            <Check class="green" />
            配置完成与核验
          </h3>
          <Facts
            rows={[
              ['域名过滤状态', status.adblock.enabled ? <Badge tone="green">已开启</Badge> : <Badge tone="muted">未开启</Badge>],
              ['过滤规则数', `${count(adCount)} 条拦截规则`],
              ['本地域名过滤', status.dns_capture_active ? <Badge tone="teal">已启用</Badge> : <Badge tone="muted">未接管</Badge>],
              ['运行方式', '原厂直连（仅域名过滤）'],
            ]}
          />
          <small>完成后会自动关闭本向导，随时可在「系统与维护 → 快速引导」中重新打开。</small>
          <div class="row wrap" style={{ gap: '8px' }}>
            <Button type="button" disabled={action.busy} onClick={() => void action.run(() => finish('/dns'))}>
              配置加密 DNS
            </Button>
            <Button type="button" disabled={action.busy} onClick={() => void action.run(() => finish('/ai'))}>
              连接 AI 助手
            </Button>
            <Button type="button" disabled={action.busy} onClick={() => void action.run(() => finish('/plugins'))}>
              探索扩展插件
            </Button>
          </div>
          <Failure error={action.error} />
          <div class="actions">
            <Button type="button" disabled={action.busy} onClick={() => go(0)}>
              上一步
            </Button>
            <Button kind="primary" busy={action.busy} disabled={action.busy} onClick={() => void action.run(() => finish('/'))}>
              完成并进入控制台
            </Button>
          </div>
        </>
      )}
    </WizardDialog>
  )
}
