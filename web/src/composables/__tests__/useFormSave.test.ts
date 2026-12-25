// ABOUTME: Tests how useFormSave and useCheckedMessage keep the messages of a form's own check in step with its fields.
// ABOUTME: Covers when a message appears, changes and goes, and that the server's messages wait for the next save.

import { describe, it, expect, afterEach } from 'vitest'
import { effectScope, nextTick, reactive, ref, type EffectScope } from 'vue'
import { problem } from '@/__tests__/fixtures'
import { useCheckedMessage } from '../useCheckedMessage'
import { useFormSave } from '../useFormSave'

let scope: EffectScope

function run<T>(setup: () => T): T {
  scope = effectScope()
  return scope.run(setup)!
}

afterEach(() => scope.stop())

describe('useFormSave', () => {
  function open() {
    const draft = reactive({ name: '', time: '' })
    const check = () => ({
      ...(draft.name === '' ? { name: 'Enter a name.' } : draft.name.length > 5 && { name: 'Too long.' }),
      ...(draft.time === '' && { time: 'Enter a time.' }),
    })
    const form = run(() =>
      useFormSave<'name' | 'time'>({ locations: { 'body.name': 'name' }, fallback: 'Not saved.', conflict: 'name' }),
    )
    return { draft, check, ...form }
  }

  it('changes the message of the edited field only, and shows none again before the next save', async () => {
    const { draft, check, errors, passes } = open()
    expect(passes(check)).toBe(false)
    expect(errors.value).toEqual({ name: 'Enter a name.', time: 'Enter a time.' })
    await nextTick()

    draft.name = 'Nightly'
    await nextTick()
    expect(errors.value).toEqual({ name: 'Too long.', time: 'Enter a time.' })
    draft.name = 'Night'
    await nextTick()
    expect(errors.value).toEqual({ time: 'Enter a time.' })
    draft.name = ''
    await nextTick()
    expect(errors.value).toEqual({ time: 'Enter a time.' })

    draft.time = '09:00'
    expect(passes(check)).toBe(false)
    expect(errors.value).toEqual({ name: 'Enter a name.' })
  })

  it('shows no message before the first save, nor after one that passed', async () => {
    const { draft, check, errors, passes } = open()
    Object.assign(draft, { name: 'Night', time: '09:00' })
    await nextTick()
    expect(passes(check)).toBe(true)
    draft.name = ''
    await nextTick()
    expect(errors.value).toEqual({})
  })

  it('keeps what the server said until the next save, whatever the check says meanwhile', async () => {
    const { draft, check, errors, summary, passes, save } = open()
    Object.assign(draft, { name: 'Night', time: '09:00' })
    passes(check)
    await save(() => Promise.resolve(problem(409, undefined, 'name in use')))
    for (const name of ['', 'Nightly', 'Day']) {
      draft.name = name
      await nextTick()
      expect(errors.value).toEqual({ name: 'name in use' })
    }

    await save(() => Promise.resolve(problem(403, undefined, 'admin role required')))
    draft.name = 'Dawn'
    await nextTick()
    expect(summary.value).toBe('admin role required')
    expect(passes(check)).toBe(true)
    expect([errors.value, summary.value]).toEqual([{}, ''])
  })

  it('leaves the messages of a form without a check alone', async () => {
    const { draft, errors, show } = open()
    show({ name: 'Enter a name.' })
    draft.name = 'Night'
    await nextTick()
    expect(errors.value).toEqual({ name: 'Enter a name.' })
  })
})

describe('useCheckedMessage', () => {
  it('follows only a message that the check gave', async () => {
    const value = ref('right')
    const check = () => (value.value === 'right' ? '' : `${value.value} is wrong`)
    const message = ref('')
    run(() => useCheckedMessage(message, check))

    value.value = 'one'
    await nextTick()
    expect(message.value).toBe('')

    message.value = check()
    value.value = 'two'
    await nextTick()
    expect(message.value).toBe('two is wrong')
    value.value = 'right'
    await nextTick()
    expect(message.value).toBe('')

    message.value = 'refused by the server'
    value.value = 'three'
    await nextTick()
    value.value = 'right'
    await nextTick()
    expect(message.value).toBe('refused by the server')
  })
})
