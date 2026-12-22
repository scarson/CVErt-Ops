// ABOUTME: DOM helpers for dialogs and selects that teleport their content to document.body.
// ABOUTME: Acting on a missing element throws, so a test cannot pass by doing nothing.

export function findTestId(id: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-testid="${id}"]`)
}

function requireTestId(id: string): HTMLElement {
  const element = findTestId(id)
  if (!element) throw new Error(`no element with data-testid "${id}"`)
  return element
}

export function getInput(id: string): HTMLInputElement {
  return requireTestId(id) as HTMLInputElement
}

export function bodyText(): string {
  return document.body.textContent ?? ''
}

// Sets the value through the native setter so v-model sees the input event.
export async function setInputValue(id: string, value: string) {
  const input = getInput(id)
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

export async function clickTestId(id: string) {
  requireTestId(id).click()
}

export async function pressEscape() {
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
}

// Moves focus to the body, as a browser does when the focused control becomes disabled.
// jsdom leaves focus on it, and its blur() does nothing to a disabled control.
export function loseFocus() {
  const other = document.body.appendChild(document.createElement('button'))
  other.focus()
  other.remove()
}

// Removes what reka-ui portals leave in document.body.
export function cleanupPortals() {
  document
    .querySelectorAll('[data-reka-portal], [data-radix-popper-content-wrapper]')
    .forEach((element) => element.remove())
}

// jsdom lacks the pointer capture calls reka-ui makes when a Select opens.
export function stubPointerCapture(element: HTMLElement) {
  element.hasPointerCapture = () => false
  element.releasePointerCapture = () => {}
}
