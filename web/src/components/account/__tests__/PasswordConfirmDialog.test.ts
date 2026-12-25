// ABOUTME: Tests for the dialog that asks for the current password before a sensitive account change.
// ABOUTME: Covers handing the password to the parent and forgetting it when the dialog closes.

import { describe, it, expect, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { bodyQuery, confirmPassword } from '@/__tests__/passwordDialog'
import PasswordConfirmDialog from '../PasswordConfirmDialog.vue'

enableAutoUnmount(afterEach)

describe('PasswordConfirmDialog', () => {
  it('keeps the password while a refusal is shown and forgets it when the dialog closes', async () => {
    const wrapper = mount(PasswordConfirmDialog, {
      attachTo: document.body,
      props: { open: true, title: 'Add', description: 'Enter it', confirmLabel: 'Continue', busy: false, error: '' },
    })
    await flushPromises()
    await confirmPassword('test-password-1234')
    expect(wrapper.emitted('confirm')).toEqual([['test-password-1234']])

    await wrapper.setProps({ error: 'Your password is not correct.' })
    expect((bodyQuery('#confirm-current-password') as HTMLInputElement).value).toBe('test-password-1234')

    await wrapper.setProps({ open: false })
    expect((wrapper.vm as unknown as { password: string }).password).toBe('')
  })
})
