import { useState } from 'preact/hooks'
import {
  Box,
  FileUp,
  HardDrive,
  LoaderCircle,
  MemoryStick,
  Package,
  Play,
  RefreshCw,
  Settings2,
  Square,
  Trash2,
  Upload,
} from 'lucide-preact'
import { api, useRemote } from './api'
import { isSecret, pluginValues, schemaFields, type Field, type Schema, type Value } from './forms'
import { t } from './i18n'
import {
  Badge,
  Button,
  bytes,
  Card,
  Confirm,
  CopyButton,
  Facts,
  Failure,
  Meter,
  Modal,
  Read,
  Save,
  Select,
  State,
  time,
  Toggle,
  useAction,
  useConsole,
  type Close,
} from './ui'

interface Plugin {
  id: string
  name: string
  description?: string
  version: string
  author?: string
  license?: string
  enabled: boolean
  running: boolean
  autostart: boolean
  signed: boolean
  memory_mb: number
  ports?: { proto: string; port: number }[]
  installed_at?: string
  last_error?: string
  pid?: number
  rss_bytes?: number
  package_sha256?: string
}
const pluginPath = (id: string) => `/plugins/${encodeURIComponent(id)}`

function Control({ field, value }: { field: Field; value?: Value }) {
  const secret = isSecret(field)
  const initial = secret ? '' : (value ?? field.default ?? '')
  const common = {
    name: field.key,
    required: !secret && field.required,
    autoComplete: secret ? 'new-password' : 'off',
    placeholder: secret ? t.secret : field.placeholder,
    maxLength: field.max_length || undefined,
  }
  if (!secret && field.type === 'boolean')
    return (
      <div>
        <Toggle name={field.key} label={field.label} defaultChecked={initial === true} />
        <small>{field.help}</small>
      </div>
    )
  const label = field.label + (common.required ? ' *' : '')
  if (!secret && field.type === 'select')
    return (
      <label>
        {label}
        <Select
          name={field.key}
          aria-label={field.label}
          required={common.required}
          defaultValue={String(initial)}
          options={[
            ...(!field.options?.some((o) => o.value === initial) ? [{ value: '', label: t.select }] : []),
            ...(field.options?.map((o) => ({ value: String(o.value), label: o.label })) || []),
          ]}
        />
        <small>{field.help}</small>
      </label>
    )
  if (!secret && field.type === 'multiline')
    return (
      <label>
        {label}
        <textarea {...common} defaultValue={String(initial)} />
        <small>{field.help}</small>
      </label>
    )
  const numeric = field.type === 'number'
  return (
    <label>
      {label}
      <input
        {...common}
        type={secret ? 'password' : numeric ? 'number' : 'text'}
        defaultValue={String(initial)}
        inputMode={numeric ? 'decimal' : undefined}
        min={field.min}
        max={field.max}
        step={field.step || 'any'}
        pattern={field.pattern || undefined}
        spellcheck={false}
      />
      <small>{field.help}</small>
    </label>
  )
}

function SchemaForm({ plugin, close, onSaved }: Close & { plugin: Plugin; onSaved?: () => void }) {
  const root = pluginPath(plugin.id)
  const spec = useRemote<Schema>(`${root}/ui-schema`)
  const values = useRemote<{ config: Record<string, Value> | null }>(`${root}/config`)
  const action = useAction()
  return (
    <Modal title={spec.data?.title || plugin.name} close={close} busy={action.busy} wide>
      <Read source={spec}>
        {(schema) => (
          <Read source={values}>
            {({ config }) => {
              const fields = schemaFields(schema)
              if (!fields) return <Failure error={t.invalidSchema} />
              const control = (f: Field) => (
                <Control key={f.key} field={f} value={isSecret(f) ? undefined : config?.[f.key]} />
              )
              return (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    const update = pluginValues(fields, new FormData(e.currentTarget))
                    void action.run(
                      () => api(`${root}/config`, 'PUT', { config: update }),
                      plugin.running ? '配置已保存，请重启插件使新配置生效' : t.saved,
                      () => {
                        onSaved?.()
                        close()
                      },
                    )
                  }}
                >
                  {schema.description && <p>{schema.description}</p>}
                  {schema.fields?.map(control)}
                  {schema.sections?.map((section) => (
                    <fieldset key={section.id}>
                      <legend>{section.title}</legend>
                      {section.description && <small>{section.description}</small>}
                      {section.fields.map(control)}
                    </fieldset>
                  ))}
                  {plugin.running && <small class="muted">插件正在运行中，保存配置后需重启插件使新配置生效。</small>}
                  <Save action={action} />
                </form>
              )
            }}
          </Read>
        )}
      </Read>
    </Modal>
  )
}

type PackageInfo = Plugin & { previous_version?: string; previous_sha?: string; flash_bytes: number; package_sha256: string }
function isValidCPK(file?: File): file is File {
  return !!file && /\.cpk$/i.test(file.name) && file.size > 0 && file.size <= 16 * 1024 * 1024
}

function Install({ close, reload, target }: Close & { reload: () => Promise<void>; target?: Plugin }) {
  const action = useAction()
  const [busyOp, setBusyOp] = useState<'preview' | 'install' | ''>('')
  const [file, setFile] = useState<File>()
  const [preview, setPreview] = useState<PackageInfo>()
  const [over, highlight] = useState(false)
  const update = !!preview?.previous_version
  const valid = isValidCPK(file)

  async function verifyPackage(picked?: File) {
    const targetFile = picked || file
    if (!isValidCPK(targetFile)) throw new Error(t.badFile)
    setBusyOp('preview')
    try {
      const data = new FormData()
      data.append('package', targetFile)
      const info = await api<PackageInfo>('/plugins/preview', 'POST', data)
      if (target && (info.id !== target.id || !info.previous_version)) {
        throw new Error('插件与已选项目不匹配，请重新选择。')
      }
      setPreview(info)
    } finally {
      setBusyOp('')
    }
  }

  function select(next?: File) {
    if (action.busy) return
    setFile(next)
    setPreview(undefined)
    action.clear()
    if (next && isValidCPK(next)) {
      void action.run(() => verifyPackage(next))
    }
  }

  return (
    <Modal close={close} title={target ? `升级 ${target.name}` : '安装或升级插件'} busy={action.busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (!file || !valid || !preview) return
          const data = new FormData()
          data.append('package', file)
          data.append('sha256', preview.package_sha256)
          if (preview.previous_sha) data.append('previous', preview.previous_sha)
          setBusyOp('install')
          void action.run(
            async () => {
              try {
                await api(update ? `${pluginPath(preview.id)}/update` : '/plugins/install', 'POST', data)
                await reload()
              } finally {
                setBusyOp('')
              }
            },
            update ? '插件已升级' : t.installed,
            close,
          )
        }}
      >
        <label
          class={`drop plugin-drop ${over ? 'over' : ''}`}
          onDragOver={(e) => {
            e.preventDefault()
            highlight(true)
          }}
          onDragLeave={() => highlight(false)}
          onDrop={(e) => {
            e.preventDefault()
            highlight(false)
            select(e.dataTransfer?.files[0])
          }}
        >
          <FileUp />
          <b>{file ? file.name : t.drop}</b>
          <small>
            {file ? bytes(file.size) : `${t.file}（选定后自动校验）`} · {t.size}
          </small>
          <input
            type="file"
            accept=".cpk"
            disabled={action.busy}
            aria-label={t.file}
            onChange={(e) => {
              const picked = e.currentTarget.files?.[0]
              select(picked)
            }}
          />
        </label>
        {busyOp === 'preview' && (
          <div class="hint dns-info" role="status">
            <LoaderCircle class="spin blue" />
            <span>正在上传并校验插件包…</span>
          </div>
        )}
        {preview && <>
          <Facts rows={[
            ['插件', `${preview.name} · ${preview.id}`],
            ['版本', update ? `${preview.previous_version} → ${preview.version}` : preview.version],
            ['签名', preview.signed ? t.signed : t.unsigned],
            ['内存配额', `${preview.memory_mb} MiB`],
            ['安装所需空间', bytes(preview.flash_bytes)],
            [t.ports, preview.ports?.map(p => `${p.proto}/${p.port}`).join('、') || '无'],
          ]} />
          {!preview.signed && <small class="amber">此包未签名，请确认来源可信。</small>}
          {update && <small>保留原有配置和启用状态。{preview.running ? '升级时插件将短暂重启。' : '升级后保持停止。'}</small>}
        </>}
        <Failure error={file && !valid ? t.badFile : action.error} />
        <div class="actions">
          <Button disabled={action.busy} onClick={close}>
            {t.cancel}
          </Button>
          {file && valid && !preview && !!action.error && !action.busy && (
            <Button kind="primary" icon={<Upload />} onClick={() => void action.run(() => verifyPackage())}>
              重新校验
            </Button>
          )}
          {preview && (
            <Button kind="primary" icon={<Upload />} type="submit" busy={busyOp === 'install'} disabled={action.busy}>
              {update ? '确认升级' : '确认安装'}
            </Button>
          )}
        </div>
      </form>
    </Modal>
  )
}

function PluginCard({ plugin, reload }: { plugin: Plugin; reload: () => Promise<void> }) {
  const [modal, show] = useState<'config' | 'uninstall' | 'disable' | 'update'>()
  const [busyOp, setBusyOp] = useState('')
  const [needsRestart, setNeedsRestart] = useState(false)
  const close = () => show(undefined)
  const action = useAction()
  const root = pluginPath(plugin.id)

  async function change(operation: 'start' | 'stop' | 'restart' | 'enable' | 'disable' | 'uninstall') {
    setBusyOp(operation)
    try {
      if (operation === 'uninstall') {
        await api(root, 'DELETE')
      } else if (operation === 'restart') {
        await api(`${root}/stop`, 'POST')
        await api(`${root}/start`, 'POST')
        setNeedsRestart(false)
      } else {
        await api(`${root}/${operation}`, 'POST')
        if (operation === 'stop' || operation === 'disable') setNeedsRestart(false)
      }
      await reload()
    } finally {
      setBusyOp('')
    }
  }

  return (
    <Card
      class="plugin"
      title={
        <>
          <Package class="violet" />
          {plugin.name}
        </>
      }
      side={<State on={plugin.running} no={plugin.enabled ? t.stopped : t.disabled} />}
    >
      <div class="row wrap">
        <Badge>v{plugin.version}</Badge>
        <Badge tone={plugin.signed ? 'green' : 'amber'}>{plugin.signed ? t.signed : t.unsigned}</Badge>
        <small>
          内存上限 {plugin.memory_mb} MiB {plugin.rss_bytes ? ` · 当前占用 ${bytes(plugin.rss_bytes)}` : ''}{plugin.pid ? ` · PID ${plugin.pid}` : ''}
        </small>
      </div>
      {plugin.description && <p>{plugin.description}</p>}
      {needsRestart && plugin.running && (
        <div class="hint amber" role="status">
          配置已保存，请重启插件使新配置生效
        </div>
      )}
      <details>
        <summary>{t.pluginManagement}</summary>
        <Facts
          rows={[
            ['ID', plugin.id],
            [t.author, plugin.author],
            [t.license, plugin.license],
            [t.autorun, plugin.autostart ? t.on : t.off],
            [t.ports, plugin.ports?.map((p) => `${p.proto}/${p.port}`).join(', ') || '—'],
            [t.installTime, time(plugin.installed_at)],
            [
              'SHA-256',
              plugin.package_sha256 ? (
                <span class="copy-wrap">
                  <code class="hash" title={plugin.package_sha256}>{plugin.package_sha256}</code>
                  <CopyButton value={plugin.package_sha256} label="复制 SHA-256" />
                </span>
              ) : (
                '—'
              ),
            ],
          ]}
        />
        <div class="actions plugin-management">
          <Button disabled={action.busy} kind="ghost" class="red" icon={<Trash2 />} onClick={() => show('uninstall')}>
            {t.uninstall}
          </Button>
        </div>
      </details>
      <Failure error={action.error || plugin.last_error} />
      <div class="actions bottom">
        {plugin.enabled ? (
          <>
            <Button
              busy={busyOp === (plugin.running ? 'stop' : 'start')}
              disabled={action.busy}
              icon={plugin.running ? <Square /> : <Play />}
              onClick={() => void action.run(() => change(plugin.running ? 'stop' : 'start'), t.pluginUpdated)}
            >
              {plugin.running ? t.stop : t.start}
            </Button>
            {plugin.running && (
              <Button
                busy={busyOp === 'restart'}
                disabled={action.busy}
                icon={<RefreshCw />}
                onClick={() => void action.run(() => change('restart'), '插件已重启')}
              >
                重启
              </Button>
            )}
            <Button disabled={action.busy} onClick={() => show('disable')}>
              {t.disable}
            </Button>
          </>
        ) : (
          <Button
            busy={busyOp === 'enable'}
            disabled={action.busy}
            onClick={() => void action.run(() => change('enable'), t.pluginUpdated)}
          >
            {t.enable}
          </Button>
        )}
        <Button disabled={action.busy} icon={<Upload />} onClick={() => show('update')}>升级</Button>
        <Button disabled={action.busy} icon={<Settings2 />} onClick={() => show('config')}>
          {t.configure}
        </Button>
      </div>
      {modal === 'update' && <Install close={close} reload={reload} target={plugin} />}
      {modal === 'config' && (
        <SchemaForm
          plugin={plugin}
          close={close}
          onSaved={() => {
            if (plugin.running) setNeedsRestart(true)
          }}
        />
      )}
      {modal === 'uninstall' && (
        <Confirm close={close} danger title={t.uninstall} task={() => change('uninstall')} success={t.uninstalled}>
          {t.uninstallText(plugin.name)}
        </Confirm>
      )}
      {modal === 'disable' && (
        <Confirm close={close} title={t.disable} task={() => change('disable')} success={t.pluginUpdated}>
          {t.disabling}
        </Confirm>
      )}
    </Card>
  )
}

export default function Plugins() {
  const source = useRemote<{ plugins: Plugin[] | null }>('/plugins', 20000)
  const {
    status: { plugins, storage },
  } = useConsole()
  const [install, open] = useState(false)
  const used = storage.plugin_installed_bytes ?? 0
  const available = storage.plugin_installable_bytes ?? Math.max(0, storage.plugin_free_bytes - storage.plugin_floor_bytes)
  const installedCount = source.data?.plugins?.length ?? plugins.installed
  return (
    <div class="stack">
      <Card
        title={
          <>
            <Box class="violet" />
            扩展插件 · {installedCount}
          </>
        }
        side={
          <Button kind="primary" icon={<Upload />} onClick={() => open(true)}>
            {installedCount === 0 ? '安装插件' : '安装或升级'}
          </Button>
        }
      >
        <Failure error={source.error} retry={source.reload} />
        {installedCount === 0 ? <small>可安装空间 {bytes(available)} · 支持本地 .cpk 文件</small> : <div class="columns">
          <div class="stack tight">
            <div class="row wrap">
              <HardDrive />
              {t.pluginUsage} · {bytes(used)}
              <small class="push">
                可安装空间 {bytes(available)}
              </small>
            </div>
            {storage.plugin_total_bytes > 0 && (
              <Meter
                label={t.pluginUsage}
                value={used}
                max={Math.max(1, used + available)}
                tone={storage.plugin_free_bytes < storage.plugin_floor_bytes ? 'red' : 'blue'}
              />
            )}
          </div>
          <div class="stack tight">
            <div class="row wrap">
              <MemoryStick />
              {t.pluginMem}
              <small class="push">
                {plugins.memory_used_mb} / {plugins.memory_cap_mb} MiB
              </small>
            </div>
            <Meter label={t.pluginMem} value={plugins.memory_used_mb} max={plugins.memory_cap_mb} tone="violet" />
          </div>
        </div>}
      </Card>
      {source.data?.plugins?.length ? (
        <div class="columns">
          {source.data.plugins.map((plugin) => (
            <PluginCard key={plugin.id} plugin={plugin} reload={source.reload} />
          ))}
        </div>
      ) : null}
      {install && <Install close={() => open(false)} reload={source.reload} />}
    </div>
  )
}
