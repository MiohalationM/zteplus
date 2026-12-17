import { useEffect, useRef, useState } from 'preact/hooks'
import { Bell, Check, ChevronRight, History, Mail, Send } from 'lucide-preact'
import { api, useRemote } from './api'
import { t } from './i18n'
import {
  Badge,
  Button,
  Card,
  Empty,
  Failure,
  Modal,
  names,
  Password,
  Read,
  Save,
  time,
  Toggle,
  useAction,
  type Close,
} from './ui'

type ChannelName = keyof typeof t.channelNames
type EventName = keyof typeof t.events
interface Channel {
  id: ChannelName
  target?: string
  enabled: boolean
  chat_id?: string
  topic?: string
  group?: string
}
interface View {
  cooldown_minutes: number
  preferences?: Partial<Record<EventName, boolean>>
  channels: Channel[]
  history?: { time: string; event: EventName | 'test' | 'pcdn_ratio' | string; channel: ChannelName; ok: boolean; error?: string }[]
}

const historyEventLabels: Record<string, string> = {
  test: t.testEvent,
  pcdn_ratio: '异常上传',
  ...t.events,
}

const fields = {
  pushplus: { token: t.token, topic: t.topic },
  serverchan: { token: 'SendKey' },
  wecom: { url: 'Webhook URL' },
  bark: { token: 'Device Key', url: 'Bark URL', group: t.groupName },
  telegram: { token: 'Bot Token', chat_id: 'Chat ID' },
  webhook: { url: 'Webhook URL' },
}

const deliveryErrors: Record<string, string> = {
  'request failed: timeout': '请求超时',
  'request failed: canceled': '请求已取消',
  'request failed: tls certificate error': 'TLS 证书校验失败',
  'request failed: connection failed': '网络连接失败',
}
function formatDeliveryError(raw?: string) {
  if (!raw) return ''
  return deliveryErrors[raw] || raw
}

function EditChannel({ channel, close, reload }: Close & { channel: Channel; reload: () => Promise<void> }) {
  const action = useAction()
  const formRef = useRef<HTMLFormElement>(null)
  const [busyOp, setBusyOp] = useState<'save' | 'test' | ''>('')
  const [enabled, set] = useState(channel.enabled)
  const config = fields[channel.id]
  const nonSecret = (key: string) =>
    key === 'chat_id' ? channel.chat_id || '' : key === 'topic' ? channel.topic || '' : key === 'group' ? channel.group || '' : ''

  async function save(data: FormData) {
    if (enabled && channel.id === 'bark' && !channel.target && !data.get('token') && !data.get('url')) {
      throw new Error(t.barkKey)
    }
    const values = { ...Object.fromEntries(data), enabled }
    await api('/notifications', 'PATCH', { channels: { [channel.id]: values } })
    await reload()
  }

  function submitSave(data: FormData) {
    setBusyOp('save')
    void action.run(
      async () => {
        try {
          await save(data)
        } finally {
          setBusyOp('')
        }
      },
      t.saved,
      close,
    )
  }

  function submitSaveAndTest() {
    const form = formRef.current
    if (!form || !form.reportValidity()) return
    const data = new FormData(form)
    setBusyOp('test')
    void action.run(
      async () => {
        try {
          await save(data)
          try {
            await api('/notifications/test', 'POST', { channel: channel.id })
          } finally {
            await reload()
          }
        } finally {
          setBusyOp('')
        }
      },
      '配置已保存，测试通知已发送',
      close,
    )
  }

  return (
    <Modal title={t.channelNames[channel.id]} close={close} busy={action.busy}>
      <form
        ref={formRef}
        onSubmit={(e) => {
          e.preventDefault()
          submitSave(new FormData(e.currentTarget))
        }}
      >
        <Toggle label={t.channelEnabled} checked={enabled} disabled={action.busy} onChange={(e) => set(e.currentTarget.checked)} />
        {channel.target && (
          <div class="hint amber">
            {channel.target}
            <br />
            {channel.id === 'bark'
              ? '留空即保留已保存的凭据；填写新值会覆盖。切换 Device Key 与 Bark URL 时，另一项会自动清除。'
              : '留空即保留已保存的凭据；填写新值会覆盖。'}
          </div>
        )}
        {Object.entries(config).map(([key, label]) => {
          const isSecretField = key === 'token' || key === 'url'
          const isRequired = !channel.target && enabled && channel.id !== 'bark' && key !== 'topic'
          if (isSecretField) {
            return (
              <Password
                key={key}
                label={label}
                icon={null}
                name={key}
                autoComplete="off"
                spellcheck={false}
                required={isRequired}
                disabled={action.busy}
                placeholder={channel.target ? '留空保留已存值' : undefined}
              />
            )
          }
          return (
            <label key={key}>
              {label}
              <input
                name={key}
                type="text"
                defaultValue={nonSecret(key)}
                autoComplete="off"
                spellcheck={false}
                required={isRequired}
                disabled={action.busy}
              />
            </label>
          )
        })}
        {channel.id === 'bark' && <small>{t.barkKey}</small>}
        <Failure error={action.error} />
        <div class="actions between">
          <Button
            icon={<Send />}
            busy={busyOp === 'test'}
            disabled={action.busy || !enabled}
            title={!enabled ? '启用此渠道后可发送测试' : undefined}
            onClick={submitSaveAndTest}
          >
            保存并测试
          </Button>
          <Button type="submit" kind="primary" icon={<Check />} busy={busyOp === 'save'} disabled={action.busy}>
            {t.save}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function samePreferences(
  prefs: Partial<Record<EventName, boolean>>,
  cooldown: number,
  data: View,
): boolean {
  if (cooldown !== data.cooldown_minutes) return false
  return names(t.events).every((key) => (prefs[key] ?? true) === (data.preferences?.[key] ?? true))
}

function Preferences({ data, reload }: { data: View; reload: () => Promise<void> }) {
  const action = useAction()
  const [preferences, set] = useState<Partial<Record<EventName, boolean>>>(data.preferences || {})
  const [cooldown, change] = useState(data.cooldown_minutes)
  const [dirty, setDirty] = useState(false)

  useEffect(() => {
    if (dirty) return
    set(data.preferences || {})
    change(data.cooldown_minutes)
  }, [data, dirty])

  return (
    <Card
      title={
        <>
          <Bell class="violet" />
          {t.preferences}
        </>
      }
      side={dirty ? <Badge tone="amber">未保存</Badge> : undefined}
    >
      <form
        class="preferences"
        onSubmit={(e) => {
          e.preventDefault()
          const diff = names(t.events).filter((key) => (preferences[key] ?? true) !== (data.preferences?.[key] ?? true))
          void action.run(async () => {
            await api('/notifications', 'PATCH', {
              cooldown_minutes: cooldown,
              ...(diff.length ? { preferences: Object.fromEntries(diff.map((key) => [key, preferences[key] ?? true])) } : {}),
            })
            await reload()
            setDirty(false)
          }, t.saved)
        }}
      >
        {names(t.events).map((key) => (
          <Toggle
            key={key}
            label={t.events[key]}
            checked={preferences[key] ?? true}
            disabled={action.busy}
            onChange={(e) => {
              const next = { ...preferences, [key]: e.currentTarget.checked }
              set(next)
              setDirty(!samePreferences(next, cooldown, data))
            }}
          />
        ))}
        <label>
          {t.cooldown}
          <input
            type="number"
            required
            min={0}
            max={1440}
            value={cooldown}
            disabled={action.busy}
            onInput={(e) => {
              const n = e.currentTarget.valueAsNumber
              if (Number.isFinite(n)) {
                change(n)
                setDirty(!samePreferences(preferences, n, data))
              }
            }}
            onChange={(e) => {
              const n = e.currentTarget.valueAsNumber
              if (Number.isFinite(n)) {
                change(n)
                setDirty(!samePreferences(preferences, n, data))
              }
            }}
          />
        </label>
        <Save action={action} />
      </form>
    </Card>
  )
}

export default function Notifications() {
  const source = useRemote<View>('/notifications')
  const action = useAction()
  const [testingId, setTestingId] = useState<ChannelName>()
  const [editingId, select] = useState<ChannelName>()
  async function test(id: ChannelName) {
    setTestingId(id)
    try {
      await api('/notifications/test', 'POST', { channel: id })
    } finally {
      setTestingId(undefined)
      void source.reload()
    }
  }
  return (
    <Read source={source}>
      {(data) => {
        const activeChannel = editingId ? data.channels.find((c) => c.id === editingId) : undefined
        return (
          <div class="stack">
            <div class="columns">
              <Card
                title={
                  <>
                    <Mail class="blue" />
                    {t.channels}
                  </>
                }
              >
                <div>
                  {data.channels.map((ch) => (
                    <div class="item" key={ch.id}>
                      <button
                        class="channel"
                        aria-label={`${t.edit} ${t.channelNames[ch.id]}`}
                        onClick={() => select(ch.id)}
                      >
                        <span class="shrink">
                          <b class="row">
                            <i class={`dot ${ch.enabled ? 'green' : 'muted'}`} />
                            {t.channelNames[ch.id]}
                          </b>
                          <small class="truncate">{ch.target || (ch.enabled ? t.enabled : t.disabled)}</small>
                        </span>
                        <ChevronRight class="muted" />
                      </button>
                      {ch.enabled && (
                        <Button
                          busy={testingId === ch.id}
                          disabled={action.busy}
                          icon={<Send />}
                          onClick={() => void action.run(() => test(ch.id), t.testOk)}
                        >
                          {t.test}
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
                <Failure error={action.error} />
              </Card>
              <Preferences data={data} reload={source.reload} />
            </div>
            <Card
              title={
                <>
                  <History class="teal" />
                  {t.history}
                </>
              }
            >
              {!data.history?.length && <Empty />}
              <div>
                {[...(data.history || [])].reverse().map((row, index) => (
                  <div class="item" key={index}>
                    <div class="shrink">
                      <b>{historyEventLabels[row.event] || row.event}</b>
                      <small>{time(row.time)}</small>
                      {!row.ok && row.error && <small class="red">{formatDeliveryError(row.error)}</small>}
                    </div>
                    <small>{t.channelNames[row.channel]}</small>
                    <Badge tone={row.ok ? 'green' : 'red'}>{row.ok ? t.success : t.failed}</Badge>
                  </div>
                ))}
              </div>
            </Card>
            {activeChannel && (
              <EditChannel key={activeChannel.id} channel={activeChannel} close={() => select(undefined)} reload={source.reload} />
            )}
          </div>
        )
      }}
    </Read>
  )
}
