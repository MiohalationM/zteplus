export type Value = string | number | boolean
export interface Field {
  type: 'text' | 'password' | 'multiline' | 'number' | 'select' | 'boolean'
  key: string
  label: string
  secret?: boolean
  required?: boolean
  default?: Value
  min?: number
  max?: number
  step?: number
  max_length?: number
  pattern?: string
  placeholder?: string
  help?: string
  options?: { label: string; value: string }[]
}
export interface Schema {
  version: number
  title?: string
  description?: string
  fields?: Field[]
  sections?: { id: string; title: string; description?: string; fields: Field[] }[]
}

export const isSecret = (field: Field) => field.secret || field.type === 'password'

export function schemaFields(schema: Schema) {
  if (schema.version !== 1) return null
  const fields = [...(schema.fields || []), ...(schema.sections || []).flatMap((s) => s.fields)]
  const keys = new Set<string>()
  for (const field of fields) {
    if (!field?.label || !/^[a-z][a-z0-9_]{0,31}$/.test(field.key) || keys.has(field.key)) return null
    if (!['text', 'password', 'multiline', 'number', 'boolean', 'select'].includes(field.type)) return null
    if (field.type === 'select' && !field.options?.length) return null
    keys.add(field.key)
  }
  return fields.length ? fields : null
}

// Only send declared keys. An omitted secret preserves the router's stored value.
export function pluginValues(fields: Field[], form: FormData) {
  const update: Record<string, Value> = {}
  for (const field of fields) {
    const raw = form.get(field.key)
    if (isSecret(field) && !raw) continue
    if (field.type === 'boolean') update[field.key] = isSecret(field) ? raw === 'true' : form.has(field.key)
    else if (field.type === 'number') {
      if (raw !== '' && raw != null) update[field.key] = Number(raw)
    } else update[field.key] = String(raw ?? '')
  }
  return update
}

// The core generator emits its controller key as a single top-level YAML
// scalar. Preserve that exact line, including escaping, when left blank.
export function coreEditor(yaml: string) {
  const line = yaml.match(/^secret:[ \t]+(?![|>])[^\r\n]+/m)?.[0]
  const blank = 'secret: ""'
  return {
    hidden: !!line,
    text: line ? yaml.replace(line, blank) : yaml,
    restore: (edited: string) => (line ? edited.replace(/^secret:[ \t]*(?:""|'')?[ \t]*$/m, () => line) : edited),
  }
}
