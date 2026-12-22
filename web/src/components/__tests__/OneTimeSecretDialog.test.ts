// ABOUTME: Tests for the dialog that shows a secret once.
// ABOUTME: Covers how it can be closed, that the secret leaves the page with it, and where keyboard focus goes.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import OneTimeSecretDialog from '@/components/OneTimeSecretDialog.vue'
import { bodyText, cleanupPortals, clickTestId, findTestId, getInput } from '@/__tests__/dom'

let wrapper: VueWrapper

async function open(secret: string | null = 'whsec_abc') {
  wrapper = mount(OneTimeSecretDialog, {
    attachTo: document.body,
    props: {
      secret,
      title: 'Channel created',
      description: 'Receivers verify deliveries with it.',
      label: 'Signing secret',
    },
  })
  await flushPromises()
}

const doneButton = () => findTestId('secret-done') as HTMLButtonElement

describe('OneTimeSecretDialog', () => {
  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it('is closed without a secret', async () => {
    await open(null)

    expect(findTestId('secret-done')).toBeNull()
  })

  it('shows the secret and says that it is the only time', async () => {
    await open()

    expect(getInput('one-time-secret').value).toBe('whsec_abc')
    expect(bodyText()).toContain('Channel created')
    expect(bodyText()).toContain('Receivers verify deliveries with it.')
    expect(bodyText()).toContain('This is the only time it is shown.')
  })

  it('closes with Done, once the user says it is saved', async () => {
    await open()
    expect(doneButton().disabled).toBe(true)

    await clickTestId('secret-saved')
    await flushPromises()
    expect(doneButton().disabled).toBe(false)
    await clickTestId('secret-done')

    expect(wrapper.emitted('close')).toHaveLength(1)
  })

  it('stays open on Escape and on a click outside', async () => {
    await open()
    document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    document.body.click()
    await flushPromises()

    expect(wrapper.emitted('close')).toBeUndefined()
    expect(getInput('one-time-secret').value).toBe('whsec_abc')
  })

  it('has no close button beside Done', async () => {
    await open()

    expect(document.querySelector('[data-slot="dialog-close"]')).toBeNull()
  })

  it('leaves no secret in the page once it is closed', async () => {
    await open()
    await wrapper.setProps({ secret: null })
    await flushPromises()

    expect(document.body.innerHTML).not.toContain('whsec_abc')
    expect([...document.querySelectorAll('input')].map((i) => i.value)).not.toContain('whsec_abc')
  })

  it('asks again for the next secret', async () => {
    await open()
    await clickTestId('secret-saved')
    await wrapper.setProps({ secret: 'whsec_def' })
    await flushPromises()

    expect(getInput('one-time-secret').value).toBe('whsec_def')
    expect(getInput('secret-saved').checked).toBe(false)
    expect(doneButton().disabled).toBe(true)
  })

  it('gives keyboard focus back to the control that opened the dialog before it', async () => {
    const opener = document.body.appendChild(document.createElement('button'))
    const confirmation = document.body.appendChild(document.createElement('div'))
    confirmation.setAttribute('role', 'alertdialog')
    const confirmButton = confirmation.appendChild(document.createElement('button'))
    await open(null)

    opener.focus()
    confirmButton.focus()
    await wrapper.setProps({ secret: 'whsec_abc' })
    await flushPromises()
    confirmation.remove()
    await wrapper.setProps({ secret: null })

    await vi.waitFor(() => expect(document.activeElement).toBe(opener))
    opener.remove()
  })
})
