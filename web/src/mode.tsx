import { useState } from 'preact/hooks'
import { Check, ChevronDown } from 'lucide-preact'
import { api } from './api'
import { t } from './i18n'
import { isProxyEnabled, preferredProxyMode, type ActiveProxyMode, type Mode, type Status } from './model'
import { Badge, Button, Confirm, Failure, Modal, Toggle, useAction, useConsole } from './ui'

// Active working modes when Proxy is ON: hybrid is the recommended default;
// explicit / TUN variants live behind an advanced disclosure.
const primary: ActiveProxyMode[] = ['hybrid']
const advanced: ActiveProxyMode[] = ['explicit', 'tun_only']

export function ProxyMasterToggle({
  status: explicitStatus,
  compact = false,
  action: externalAction,
  onDone,
}: {
  status?: Status
  compact?: boolean
  action?: ReturnType<typeof useAction>
  onDone?: () => void | Promise<void>
}) {
  const consoleState = useConsole()
  const status = explicitStatus ?? consoleState.status
  const internalAction = useAction()
  const action = externalAction ?? internalAction
  const safe = status.safe_mode || status.recovery.safe_mode
  const on = isProxyEnabled(status)
  const target = preferredProxyMode(status)
  return (
    <Toggle
      label={compact ? '' : on ? t.on : t.off}
      aria-label="开启或关闭代理分流"
      checked={on}
      disabled={safe || !!status.update_pending || action.busy}
      onChange={(e) => {
        const next = e.currentTarget.checked
        const mode: Mode = next ? target : 'bypass'
        const toast = next ? t.proxyOnToast(t.modes[target]) : t.proxyOffToast
        void action.run(async () => {
          await api('/proxy/mode', 'POST', { mode })
          await onDone?.()
        }, toast)
      }}
    />
  )
}

export function ModeButton() {
  const { status } = useConsole()
  const [show, open] = useState(false)
  const [experimental, ask] = useState(false)
  const [confirmBypass, setConfirmBypass] = useState(false)
  const action = useAction()
  const info = t.modeInfo(status.explicit_port)
  function change(mode: ActiveProxyMode) {
    void action.run(
      () => api('/proxy/mode', 'POST', { mode }),
      t.modeSaved,
      () => open(false),
    )
  }
  const safe = status.safe_mode || status.recovery.safe_mode
  if (safe)
    return (
      <>
        <Button busy={action.busy} onClick={() => setConfirmBypass(true)}>
          切回原厂直连
        </Button>
        {confirmBypass && (
          <Confirm
            title="切回原厂直连"
            close={() => setConfirmBypass(false)}
            success={t.proxyOffToast}
            task={() => api('/proxy/mode', 'POST', { mode: 'bypass' })}
          >
            切回关闭代理后可退出代理接管，所有设备 TCP/UDP 保持原厂硬件直连；广告过滤、DNS 优选与内网域名需退出安全模式后独立恢复，后续可随时重新开启代理。
          </Confirm>
        )}
        <Failure error={action.error} />
      </>
    )
  const advancedActive = advanced.includes(status.mode as ActiveProxyMode)
  const activeMode = isProxyEnabled(status) ? status.mode : preferredProxyMode(status)
  return (
    <>
      <Button
        aria-label={`${t.switchMode} · ${t.modes[activeMode]}`}
        onClick={() => {
          action.clear()
          open(true)
        }}
      >
        {t.modeShort[activeMode]}
        <ChevronDown />
      </Button>
      {show && (
        <Modal title={t.switchMode} close={() => open(false)} busy={action.busy}>
          <div class="choices">
            {primary.map((mode) => (
              <button
                key={mode}
                class="choice"
                aria-pressed={mode === status.mode}
                disabled={action.busy || status.mode === mode}
                onClick={() => change(mode)}
              >
                <div>
                  <b>{t.modes[mode]}</b> <Badge tone="green">推荐</Badge>
                  <small>{info[mode]}</small>
                </div>
                {mode === status.mode && <Check class="blue" />}
              </button>
            ))}
          </div>
          <details class="disclosure" open={advancedActive}>
            <summary>更多工作模式（高级 / 实验）</summary>
            <div class="choices">
              {advanced.map((mode) => (
                <button
                  key={mode}
                  class="choice"
                  aria-pressed={mode === status.mode}
                  disabled={action.busy || status.mode === mode}
                  onClick={() => (mode === 'tun_only' ? ask(true) : change(mode))}
                >
                  <div>
                    <b>{t.modes[mode]}</b> {mode === 'tun_only' && <Badge tone="amber">{t.advanced}</Badge>}
                    <small>{info[mode]}</small>
                  </div>
                  {mode === status.mode && <Check class="blue" />}
                </button>
              ))}
            </div>
          </details>
          <small class="muted">如需临时关闭代理并保持原厂硬件直连，直接使用右上角代理总开关即可（不影响去广告、DNS 优选与内网域名）。</small>
          <Failure error={action.error} />
          {experimental && (
            <Confirm
              title={t.modes.tun_only}
              task={() => api('/proxy/mode', 'POST', { mode: 'tun_only' }).then(() => open(false))}
              success={t.modeSaved}
              close={() => ask(false)}
            >
              将在智能代理基础上同时接管 UDP 流量，可能影响国内网游与语音通话；且该模式下暂不支持编辑分流策略、双跳代理链与设备独立出口。遇到问题可随时切回智能代理。
            </Confirm>
          )}
        </Modal>
      )}
    </>
  )
}
