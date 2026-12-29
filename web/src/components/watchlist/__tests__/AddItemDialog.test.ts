// ABOUTME: Tests for the add watchlist item dialog component.
// ABOUTME: Covers package/CPE item type selection, form validation, API submission, and error handling.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { answerUnsavedChanges, isAskingAboutChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import AddItemDialog from '@/components/watchlist/AddItemDialog.vue'
import { clickTestId, findTestId, getInput, pressEscape, setInputValue, stubPointerCapture } from '@/__tests__/dom'
import { makeWatchlistItem, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ params: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: vi.fn<(...args: unknown[]) => unknown>(),
    DELETE: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'
const TEST_WATCHLIST_ID = 'wl-123'

function makePackageItem(overrides: Parameters<typeof makeWatchlistItem>[0] = {}) {
  return makeWatchlistItem({ created_at: '2025-01-01T00:00:00Z', ...overrides })
}

function makeCpeItem(overrides: Parameters<typeof makeWatchlistItem>[0] = {}) {
  return makePackageItem({
    id: 'item-002',
    item_type: 'cpe',
    ecosystem: undefined,
    package_name: undefined,
    cpe_normalized: 'cpe:2.3:a:vendor:product:',
    ...overrides,
  })
}

function mockAddSuccess(item: Record<string, unknown> = makePackageItem()) {
  mockPOST.mockResolvedValueOnce(ok(item))
}

function mockAddConflict() {
  mockPOST.mockResolvedValueOnce(problem(409, undefined, 'item already exists in watchlist'))
}

// The server names each problem in errors[]; detail only says that validation failed.
function mockAddValidationError(...errors: { message: string; location: string }[]) {
  mockPOST.mockResolvedValueOnce(problem(422, undefined, 'validation failed', { errors }))
}

const PACKAGE_NAME_ERROR = {
  message: 'package_name must be 1 to 255 characters',
  location: 'body.package_name',
}
const NAMESPACE_ERROR = {
  message: 'namespace must be at most 255 characters',
  location: 'body.namespace',
}

// reka-ui Select is hard to interact with in JSDOM, so we call the
// exposed selectEcosystem method directly (same pattern as MembersView tests).
async function selectEcosystem(value: string) {
  const vm = wrapper.vm as any
  vm.selectEcosystem(value)
  await flushPromises()
}

// JSDOM lacks the pointer capture API that reka-ui calls when its Select opens.
// The pointerup ends the opening press: reka-ui cancels the first pointerup after
// opening, so without it the click on an option would select nothing.
async function openEcosystemSelect() {
  const trigger = findTestId('ecosystem-select-trigger')
  if (!trigger) throw new Error('ecosystem-select-trigger not found')
  stubPointerCapture(trigger)
  trigger.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, cancelable: true, button: 0, pointerId: 1 }),
  )
  await flushPromises()
  trigger.dispatchEvent(
    new PointerEvent('pointerup', { bubbles: true, cancelable: true, button: 0, pointerId: 1 }),
  )
  await flushPromises()
}

async function clickOption(testId: string) {
  const option = findTestId(testId)
  if (!option) throw new Error(`${testId} not found`)
  option.dispatchEvent(
    new PointerEvent('pointerup', { bubbles: true, cancelable: true, button: 0, pointerId: 1 }),
  )
  await flushPromises()
}

let wrapper: VueWrapper

async function mountDialog(open = true) {
  wrapper = mount(AddItemDialog, {
    props: { open, watchlistId: TEST_WATCHLIST_ID },
    attachTo: document.body,
  })
  return wrapper
}

describe('AddItemDialog', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockPOST.mockReset()

    const auth = useAuthStore()
    auth.activeOrgId = TEST_ORG_ID
  })

  afterEach(() => {
    wrapper?.unmount()
  })

  it('renders item type selector', async () => {
    await mountDialog()
    await flushPromises()

    const packageBtn = findTestId('item-type-package')
    const cpeBtn = findTestId('item-type-cpe')
    expect(packageBtn).not.toBeNull()
    expect(cpeBtn).not.toBeNull()
  })

  it('shows package fields by default', async () => {
    await mountDialog()
    await flushPromises()

    expect(findTestId('ecosystem-select-trigger')).not.toBeNull()
    expect((findTestId('package-name-input') as HTMLInputElement).maxLength).toBe(255)
  })

  // Matching compares the full package name and ignores a namespace.
  it('asks for the full name with an example of the selected ecosystem', async () => {
    await mountDialog()
    await flushPromises()
    const input = findTestId('package-name-input') as HTMLInputElement

    expect(document.body.textContent).not.toContain('Namespace')
    const hint = document.getElementById(input.getAttribute('aria-describedby')!)
    expect(hint!.textContent).toContain('full name')

    await selectEcosystem('npm')
    expect(input.placeholder).toBe('e.g. @types/node')

    await selectEcosystem('Maven')
    expect(input.placeholder).toBe('e.g. org.apache.logging.log4j:log4j-core')
  })

  // These distributions' advisories name source packages, so a binary package's name never matches.
  it.each(['Debian', 'Ubuntu', 'Alpine'])('asks for the source package on %s', async (ecosystem) => {
    await mountDialog()
    await flushPromises()
    const input = findTestId('package-name-input') as HTMLInputElement
    const hint = () => document.getElementById(input.getAttribute('aria-describedby')!)!.textContent

    await selectEcosystem(ecosystem)
    expect(hint()).toContain('source package')

    await selectEcosystem('Red Hat')
    expect(hint()).toContain('full name')
    expect(hint()).not.toContain('source package')
  })

  it('posts a scoped npm package under its full name, without a namespace', async () => {
    mockAddSuccess(makePackageItem({ package_name: '@types/node' }))
    await mountDialog()
    await flushPromises()

    await selectEcosystem('npm')
    await setInputValue('package-name-input', '@types/node')
    await flushPromises()
    await clickTestId('add-item-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledExactlyOnceWith(
      '/orgs/{org_id}/watchlists/{id}/items',
      expect.objectContaining({
        body: { item_type: 'package', ecosystem: 'npm', package_name: '@types/node' },
      }),
    )
  })

  describe('version', () => {
    async function fill(ecosystem: string, version: string) {
      await mountDialog()
      await flushPromises()
      await selectEcosystem(ecosystem)
      await setInputValue('package-name-input', 'lodash')
      await setInputValue('package-version-input', version)
      await flushPromises()
    }
    const sentBody = () => (mockPOST.mock.calls[0]![1] as { body: unknown }).body

    it('is optional, and the field says what it does', async () => {
      mockAddSuccess()
      await fill('npm', '  ')
      const input = findTestId('package-version-input') as HTMLInputElement
      const hint = document.getElementById(input.getAttribute('aria-describedby')!)!.textContent
      expect(hint).toContain('Leave empty to match every version')

      await clickTestId('add-item-btn')
      await flushPromises()
      expect(sentBody()).toEqual({ item_type: 'package', ecosystem: 'npm', package_name: 'lodash' })
    })

    // The ecosystems for which the API documents a version.
    it.each([
      'npm',
      'PyPI',
      'Go',
      'Maven',
      'crates.io',
      'RubyGems',
      'NuGet',
      'Hex',
      'Pub',
      'Packagist',
    ])('is sent for %s without surrounding space', async (ecosystem) => {
      mockAddSuccess(makePackageItem({ ecosystem, version: '4.17.20' }))
      await fill(ecosystem, ' 4.17.20 ')
      await clickTestId('add-item-btn')
      await flushPromises()
      expect(sentBody()).toEqual({
        item_type: 'package',
        ecosystem,
        package_name: 'lodash',
        version: '4.17.20',
      })
    })

    const versionInput = () => findTestId('package-version-input') as HTMLInputElement
    const describedBy = () =>
      versionInput()
        .getAttribute('aria-describedby')!
        .split(' ')
        .map((id) => document.getElementById(id)?.textContent)
        .join(' ')

    // An input that stops at a limit would send another version than the pasted one.
    it('is refused at the field when it is too long, and never cut', async () => {
      await fill('npm', '1'.repeat(257))
      expect(versionInput().maxLength).toBe(-1)
      await clickTestId('add-item-btn')
      await flushPromises()
      expect(mockPOST).not.toHaveBeenCalled()
      expect(versionInput().getAttribute('aria-invalid')).toBe('true')
      expect(describedBy()).toContain('Use at most 256 characters.')
      expect(document.activeElement).toBe(versionInput())

      // The server counts characters, not the two units that each of these takes here.
      mockAddSuccess()
      await setInputValue('package-version-input', '😀'.repeat(256))
      await flushPromises()
      expect(describedBy()).not.toContain('Use at most')
      await clickTestId('add-item-btn')
      await flushPromises()
      expect(sentBody()).toMatchObject({ version: '😀'.repeat(256) })
    })

    it('shows what the server says of it at the field', async () => {
      mockAddValidationError({ message: 'version must not hold control characters', location: 'body.version' })
      await fill('npm', '1.0')
      await clickTestId('add-item-btn')
      await flushPromises()
      expect(versionInput().getAttribute('aria-invalid')).toBe('true')
      expect(describedBy()).toContain('version must not hold control characters')
      expect(findTestId('add-item-error')).toBeNull()
      expect(document.activeElement).toBe(versionInput())
    })

    // The answer can be about the version, whose field another type or ecosystem would hide.
    it('stays in sight while it is being sent', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
      await fill('npm', '1.0')
      const choices = ['item-type-package', 'item-type-cpe', 'ecosystem-select-trigger']
      const disabled = () => choices.map((id) => (findTestId(id) as HTMLButtonElement).disabled)
      expect(disabled()).toEqual([false, false, false])
      await clickTestId('add-item-btn')
      expect(disabled()).toEqual([true, true, true])
      answer(problem(500, undefined, 'internal error'))
      await flushPromises()
      expect(disabled()).toEqual([false, false, false])
    })

    it('is not marked as wrong when the request fails', async () => {
      mockPOST.mockRejectedValueOnce(new TypeError('Failed to fetch'))
      await fill('npm', '')
      await clickTestId('add-item-btn')
      await flushPromises()
      expect(findTestId('add-item-error')).not.toBeNull()
      expect(versionInput().getAttribute('aria-invalid')).toBeNull()
    })

    // The server refuses a version on these.
    it.each(['Debian', 'Ubuntu', 'Alpine', 'Red Hat', 'SwiftURL'])('is not offered and not sent on %s', async (ecosystem) => {
      mockAddSuccess()
      await fill('npm', '4.17.20')
      await selectEcosystem(ecosystem)
      expect(findTestId('package-version-input')).toBeNull()

      await clickTestId('add-item-btn')
      await flushPromises()
      expect(sentBody()).toEqual({ item_type: 'package', ecosystem, package_name: 'lodash' })
    })

    it('is not offered before an ecosystem is chosen', async () => {
      await mountDialog()
      await flushPromises()
      expect(findTestId('package-version-input')).toBeNull()
    })

    it('is empty when the dialog opens again', async () => {
      await fill('npm', '4.17.20')
      await wrapper.setProps({ open: false })
      await wrapper.setProps({ open: true })
      await flushPromises()
      await selectEcosystem('npm')
      expect((findTestId('package-version-input') as HTMLInputElement).value).toBe('')
    })
  })

  it('shows CPE field when CPE type is selected', async () => {
    await mountDialog()
    await flushPromises()

    await clickTestId('item-type-cpe')
    await flushPromises()

    expect((findTestId('cpe-input') as HTMLInputElement).maxLength).toBe(512)
    // Package fields should be hidden
    expect(findTestId('package-name-input')).toBeNull()
  })

  it('has add button disabled when required fields are empty', async () => {
    await mountDialog()
    await flushPromises()

    const btn = findTestId('add-item-btn') as HTMLButtonElement
    expect(btn).not.toBeNull()
    expect(btn.disabled).toBe(true)
  })

  it('submits package item correctly', async () => {
    const item = makePackageItem()
    mockAddSuccess(item)

    await mountDialog()
    await flushPromises()

    // Select ecosystem via native select
    await selectEcosystem('npm')
    await flushPromises()

    // Fill package name
    await setInputValue('package-name-input', 'lodash')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/watchlists/{id}/items',
      expect.objectContaining({
        params: { path: { org_id: TEST_ORG_ID, id: TEST_WATCHLIST_ID } },
        body: expect.objectContaining({
          item_type: 'package',
          ecosystem: 'npm',
          package_name: 'lodash',
        }),
      }),
    )
  })

  it('offers ecosystems under their canonical names', async () => {
    await mountDialog()
    await flushPromises()

    await openEcosystemSelect()

    expect(findTestId('ecosystem-option-PyPI')).not.toBeNull()
    expect(findTestId('ecosystem-option-pypi')).toBeNull()
  })

  it('posts the canonical name of the selected ecosystem', async () => {
    mockAddSuccess(makePackageItem({ ecosystem: 'PyPI', package_name: 'requests' }))

    await mountDialog()
    await flushPromises()

    await openEcosystemSelect()
    await clickOption('ecosystem-option-PyPI')

    await setInputValue('package-name-input', 'requests')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/watchlists/{id}/items',
      expect.objectContaining({
        body: expect.objectContaining({
          item_type: 'package',
          ecosystem: 'PyPI',
          package_name: 'requests',
        }),
      }),
    )
  })

  // A CPE item is compared as a literal prefix, so the example must not end in the wildcards of a full CPE.
  it('shows a CPE prefix as the example and says how it matches', async () => {
    await mountDialog()
    await flushPromises()
    await clickTestId('item-type-cpe')
    await flushPromises()

    const input = findTestId('cpe-input') as HTMLInputElement
    expect(input.placeholder).toBe('cpe:2.3:a:apache:http_server:')
    const hint = document.getElementById(input.getAttribute('aria-describedby')!)!.textContent
    expect(hint).toContain('every CPE that starts with this text')
    expect(hint).toContain('* is not a wildcard')
    expect(document.querySelector('label[for="add-item-cpe"]')!.textContent).toBe('CPE prefix')
    expect(document.querySelector('[role="dialog"]')!.textContent).not.toContain('pattern')
  })

  it('submits CPE item correctly', async () => {
    const item = makeCpeItem()
    mockAddSuccess(item)

    await mountDialog()
    await flushPromises()

    // Switch to CPE
    await clickTestId('item-type-cpe')
    await flushPromises()

    // Fill CPE
    await setInputValue('cpe-input', 'cpe:2.3:a:vendor:product:')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/watchlists/{id}/items',
      expect.objectContaining({
        params: { path: { org_id: TEST_ORG_ID, id: TEST_WATCHLIST_ID } },
        body: expect.objectContaining({
          item_type: 'cpe',
          cpe_normalized: 'cpe:2.3:a:vendor:product:',
        }),
      }),
    )
  })

  it('accepts a CPE typed in upper case', async () => {
    mockAddSuccess(makeCpeItem())

    await mountDialog()
    await flushPromises()
    await clickTestId('item-type-cpe')
    await flushPromises()
    await setInputValue('cpe-input', 'CPE:2.3:A:Vendor:Product')
    await flushPromises()
    await clickTestId('add-item-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/watchlists/{id}/items',
      expect.objectContaining({
        body: { item_type: 'cpe', cpe_normalized: 'CPE:2.3:A:Vendor:Product' },
      }),
    )
  })

  it('shows error on 409 duplicate', async () => {
    mockAddConflict()

    await mountDialog()
    await flushPromises()

    await selectEcosystem('npm')
    await flushPromises()

    await setInputValue('package-name-input', 'lodash')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    const errorEl = findTestId('add-item-error')
    expect(errorEl).not.toBeNull()
    expect(errorEl?.textContent).toContain('item already exists in watchlist')
  })

  it('shows error on 422 validation', async () => {
    mockAddValidationError(PACKAGE_NAME_ERROR)

    await mountDialog()
    await flushPromises()

    await selectEcosystem('npm')
    await flushPromises()

    await setInputValue('package-name-input', 'something')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    const errorEl = findTestId('add-item-error')
    expect(errorEl?.textContent?.trim()).toBe('package_name must be 1 to 255 characters')
  })

  // The handler reports one problem at a time; the problem format allows several.
  it('shows every validation message the server returns', async () => {
    mockAddValidationError(PACKAGE_NAME_ERROR, NAMESPACE_ERROR)

    await mountDialog()
    await flushPromises()
    await selectEcosystem('npm')
    await setInputValue('package-name-input', 'something')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(findTestId('add-item-error')?.textContent?.trim()).toBe(
      'package_name must be 1 to 255 characters; namespace must be at most 255 characters',
    )
  })

  it.each([
    {
      name: 'a 400 carries a decoder message',
      error: {
        status: 400,
        detail: 'invalid request body',
        errors: [{ message: 'invalid JSON: jsontext: unexpected EOF', location: 'body' }],
      },
    },
    {
      name: 'a 422 carries no message',
      error: { status: 422, detail: 'validation failed', errors: [] },
    },
  ])('shows the detail when $name', async ({ error }) => {
    mockPOST.mockResolvedValueOnce(problem(error.status, undefined, error.detail, { errors: error.errors }))

    await mountDialog()
    await flushPromises()
    await selectEcosystem('npm')
    await setInputValue('package-name-input', 'something')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(findTestId('add-item-error')?.textContent?.trim()).toBe(error.detail)
  })

  it('emits added event on success', async () => {
    const item = makePackageItem()
    mockAddSuccess(item)

    await mountDialog()
    await flushPromises()

    await selectEcosystem('npm')
    await flushPromises()

    await setInputValue('package-name-input', 'lodash')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(wrapper.emitted('added')).toBeTruthy()
    expect(wrapper.emitted('added')![0]).toEqual([item])
  })

  it('closes dialog on success', async () => {
    const item = makePackageItem()
    mockAddSuccess(item)

    await mountDialog()
    await flushPromises()

    await selectEcosystem('npm')
    await flushPromises()

    await setInputValue('package-name-input', 'lodash')
    await flushPromises()

    await clickTestId('add-item-btn')
    await flushPromises()

    expect(wrapper.emitted('update:open')).toBeTruthy()
    const openEvents = wrapper.emitted('update:open')!
    const lastEvent = openEvents[openEvents.length - 1]
    expect(lastEvent).toEqual([false])
  })

  it('stays open until the request ends, so its result is seen', async () => {
    const requests = holdOrgRequests(mockPOST)
    await mountDialog()
    await selectEcosystem('npm')
    await setInputValue('package-name-input', 'lodash')
    await flushPromises()
    await clickTestId('add-item-btn')

    await pressEscape()
    expect(wrapper.emitted('update:open')).toBeUndefined()

    await requests.answer('/orgs/{org_id}/watchlists/{id}/items', TEST_ORG_ID, problem(500, undefined, 'boom'))
    // What was typed is still there, so the app asks before it is lost.
    await pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()
    expect(isAskingAboutChanges.value).toBe(true)
    answerUnsavedChanges(true)
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  // The list is in the order of IDs, so an item can be on a page that is not loaded.
  it('says that an item without an answer may have been added, and that it can be sent again', async () => {
    mockPOST.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
    await mountDialog()
    await selectEcosystem('npm')
    await setInputValue('package-name-input', 'lodash')
    await flushPromises()
    await clickTestId('add-item-btn')
    await flushPromises()

    expect(findTestId('add-item-error')?.textContent?.trim()).toBe(
      'No answer came back, so the item may have been added all the same. You can add it again: the watchlist does not take the same item twice.',
    )
    expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
    expect(getInput('package-name-input').value).toBe('lodash')
  })

  it('closes without a question when only the ecosystem was chosen', async () => {
    await mountDialog()
    await selectEcosystem('npm')
    await pressEscape()
    await flushPromises()
    expect(isAskingAboutChanges.value).toBe(false)
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  it('asks about a package name also while the CPE field is on screen', async () => {
    await mountDialog()
    await setInputValue('package-name-input', 'lodash')
    await clickTestId('item-type-cpe')
    await flushPromises()
    await pressEscape()
    await flushPromises()
    expect(isAskingAboutChanges.value).toBe(true)
    answerUnsavedChanges(false)
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()
  })
})
