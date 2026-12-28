// ABOUTME: Test helpers for the dialog that asks for the current password.
// ABOUTME: Dialog content is teleported to <body>, outside the mounted wrapper.

import { flushPromises } from '@vue/test-utils'

export function bodyQuery(selector: string) {
  return document.body.querySelector(selector) as HTMLElement | null
}

export async function confirmPassword(password: string) {
  const input = bodyQuery('#confirm-current-password') as HTMLInputElement
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, password)
  input.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
  bodyQuery('[data-testid="password-confirm-submit"]')!.click()
  await flushPromises()
}
