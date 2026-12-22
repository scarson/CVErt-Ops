// ABOUTME: Tests for the confirmation dialog of destructive actions.
// ABOUTME: Covers success, errors, the pending state, the typed phrase and initial focus.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { h } from 'vue'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { bodyText, cleanupPortals, clickTestId, findTestId, getInput, loseFocus, setInputValue } from '@/__tests__/dom'

type Action = () => Promise<string | null>

let wrapper: VueWrapper

async function open(action: Action, props: { phrase?: string } = {}) {
  wrapper = mount(ConfirmDialog, {
    attachTo: document.body,
    props: {
      open: true,
      title: 'Delete rule?',
      description: 'Notifications stop.',
      confirmLabel: 'Delete',
      pendingLabel: 'Deleting...',
      action,
      ...props,
      'onUpdate:open': (value: boolean) => wrapper.setProps({ open: value }),
    },
  })
  await flushPromises()
  return wrapper
}

function pressEscape() {
  document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
}

// An action that stays pending until the test settles it.
function heldAction() {
  const settle: ((error: string | null) => void)[] = []
  const action = vi.fn<Action>(() => new Promise((resolve) => settle.push(resolve)))
  return { action, settle }
}

const confirmButton = () => findTestId('confirm-action') as HTMLButtonElement

describe('ConfirmDialog', () => {
  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it('shows the title, the consequence and the button label', async () => {
    await open(async () => null)

    expect(bodyText()).toContain('Delete rule?')
    expect(bodyText()).toContain('Notifications stop.')
    expect(confirmButton().textContent!.trim()).toBe('Delete')
  })

  it('emits done and closes after the action succeeds', async () => {
    await open(async () => null)
    await clickTestId('confirm-action')
    await flushPromises()

    expect(wrapper.emitted('done')).toHaveLength(1)
    expect(wrapper.emitted('update:open')).toEqual([[false]])
    expect(findTestId('confirm-action')).toBeNull()
  })

  it('stays open and shows the error the action returns', async () => {
    await open(async () => 'channel is in use')
    await clickTestId('confirm-action')
    await flushPromises()

    expect(findTestId('confirm-error')!.textContent).toBe('channel is in use')
    expect(findTestId('confirm-error')!.getAttribute('role')).toBe('alert')
    expect(wrapper.emitted('done')).toBeUndefined()
    expect(wrapper.emitted('update:open')).toBeUndefined()
    expect(confirmButton().disabled).toBe(false)
  })

  it('gives keyboard focus back to the button after a failure', async () => {
    const { action, settle } = heldAction()
    await open(action)
    confirmButton().focus()
    await clickTestId('confirm-action')
    loseFocus()
    settle[0]!('channel is in use')
    await flushPromises()

    expect(document.activeElement).toBe(confirmButton())
  })

  it('shows the error slot in place of the text, for an error that needs a link', async () => {
    wrapper = mount(ConfirmDialog, {
      attachTo: document.body,
      props: {
        open: true,
        title: 'Delete the connection?',
        description: 'Sign-in with it stops.',
        confirmLabel: 'Delete',
        pendingLabel: 'Deleting...',
        action: async () => 'SCIM is configured',
      },
      slots: { error: ({ message }: { message: string }) => [`${message}. `, h('a', { href: '/settings/scim' }, 'SCIM')] },
    })
    await flushPromises()
    await clickTestId('confirm-action')
    await flushPromises()

    const shown = findTestId('confirm-error')!
    expect(shown.textContent).toBe('SCIM is configured. SCIM')
    expect(shown.querySelector('a')!.getAttribute('href')).toBe('/settings/scim')
  })

  it('shows a general error when the action rejects', async () => {
    await open(async () => {
      throw new Error('boom')
    })
    await clickTestId('confirm-action')
    await flushPromises()

    expect(findTestId('confirm-error')!.textContent).toBe('Something went wrong. Please try again.')
  })

  it('clears the error when the action runs again and when the dialog opens again', async () => {
    const { action, settle } = heldAction()
    await open(action)
    await clickTestId('confirm-action')
    settle[0]!('first failure')
    await flushPromises()
    await clickTestId('confirm-action')
    await flushPromises()
    expect(findTestId('confirm-error')).toBeNull()

    settle[1]!('second failure')
    await flushPromises()
    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()

    expect(findTestId('confirm-error')).toBeNull()
  })

  it('runs the action once and cannot be closed while it is pending', async () => {
    const { action, settle } = heldAction()
    await open(action)
    const button = confirmButton()
    button.click()
    button.click()
    await flushPromises()

    expect(action).toHaveBeenCalledTimes(1)
    expect(button.textContent!.trim()).toBe('Deleting...')
    expect(button.disabled).toBe(true)
    expect((findTestId('confirm-cancel') as HTMLButtonElement).disabled).toBe(true)
    pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()

    settle[0]!(null)
    await flushPromises()
    expect(wrapper.emitted('done')).toHaveLength(1)
  })

  it('ignores the result of an action whose dialog the page closed', async () => {
    const { action, settle } = heldAction()
    await open(action)
    await clickTestId('confirm-action')
    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()

    settle[0]!(null)
    await flushPromises()

    expect(wrapper.emitted('done')).toBeUndefined()
    expect(confirmButton().disabled).toBe(false)
  })

  it('closes on Cancel and on Escape', async () => {
    await open(async () => null)
    await clickTestId('confirm-cancel')
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false]])

    await wrapper.setProps({ open: true })
    await flushPromises()
    pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false], [false]])
  })

  it('focuses Cancel first', async () => {
    await open(async () => null)

    expect(document.activeElement).toBe(findTestId('confirm-cancel'))
  })

  describe('with a phrase', () => {
    it('focuses the phrase and enables the button only on an exact match', async () => {
      const action = vi.fn<Action>().mockResolvedValue(null)
      await open(action, { phrase: 'Critical CVEs' })
      expect(document.activeElement).toBe(findTestId('confirm-phrase'))
      expect(confirmButton().disabled).toBe(true)

      for (const [typed, disabled] of [
        ['Critical', true],
        ['critical cves', true],
        ['  Critical CVEs ', false],
      ] as const) {
        await setInputValue('confirm-phrase', typed)
        expect(confirmButton().disabled).toBe(disabled)
      }
    })

    it('runs on Enter only once the phrase matches', async () => {
      const action = vi.fn<Action>().mockResolvedValue(null)
      await open(action, { phrase: 'Critical CVEs' })
      const pressEnter = () =>
        getInput('confirm-phrase').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))

      pressEnter()
      expect(action).not.toHaveBeenCalled()

      await setInputValue('confirm-phrase', 'Critical CVEs')
      pressEnter()
      await flushPromises()
      expect(action).toHaveBeenCalledTimes(1)
    })

    it('gives keyboard focus back to the phrase after a failure of an action run with Enter', async () => {
      const { action, settle } = heldAction()
      await open(action, { phrase: 'Critical CVEs' })
      await setInputValue('confirm-phrase', 'Critical CVEs')
      getInput('confirm-phrase').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
      await flushPromises()
      loseFocus()
      settle[0]!('channel is in use')
      await flushPromises()

      expect(document.activeElement).toBe(getInput('confirm-phrase'))
    })

    it('is empty again when the dialog opens again', async () => {
      await open(async () => null, { phrase: 'Critical CVEs' })
      await setInputValue('confirm-phrase', 'Critical CVEs')
      await wrapper.setProps({ open: false })
      await wrapper.setProps({ open: true })
      await flushPromises()

      expect(getInput('confirm-phrase').value).toBe('')
      expect(confirmButton().disabled).toBe(true)
    })
  })
})
