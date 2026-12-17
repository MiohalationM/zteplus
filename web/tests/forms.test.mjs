import assert from 'node:assert/strict'
import test from 'node:test'
import { randomUUID } from 'node:crypto'
import { coreEditor, pluginValues, schemaFields } from '../src/forms.ts'

const schema = {
  version: 1,
  fields: [{ key: 'port', type: 'number', label: 'Port' }],
  sections: [
    {
      id: 'access',
      title: 'Access',
      fields: [
        { key: 'active', type: 'boolean', label: 'Active' },
        { key: 'password', type: 'password', label: 'Password' },
        { key: 'token', type: 'text', label: 'Token', secret: true },
      ],
    },
  ],
}

test('combines both form levels and rejects duplicate keys and unknown versions', () => {
  assert.deepEqual(
    schemaFields(schema).map((f) => f.key),
    ['port', 'active', 'password', 'token'],
  )
  assert.equal(schemaFields({ ...schema, fields: schema.sections[0].fields }), null)
  assert.equal(schemaFields({ ...schema, version: 2 }), null)
})

test('keeps numeric and checkbox types and omits unchanged secrets and undeclared fields', () => {
  const data = new FormData()
  data.set('port', '0')
  data.set('password', '')
  data.set('token', '')
  data.set('undeclared', 'ignored')
  const fields = schemaFields(schema)
  assert.deepEqual(pluginValues(fields, data), { port: 0, active: false })
  data.set('active', 'on')
  data.set('token', randomUUID())
  assert.deepEqual(pluginValues(fields, data), { port: 0, active: true, token: data.get('token') })
})

test('masks and restores a generated controller key without changing other edits', () => {
  const original = `mode: rule\nsecret: "${randomUUID()}$&"\nipv6: true\n`
  const editor = coreEditor(original)
  assert.equal(editor.text, 'mode: rule\nsecret: ""\nipv6: true\n')
  assert.equal(editor.restore(editor.text.replace('true', 'false')), original.replace('true', 'false'))
  assert.equal(coreEditor('mode: rule').restore('mode: global'), 'mode: global')
})
