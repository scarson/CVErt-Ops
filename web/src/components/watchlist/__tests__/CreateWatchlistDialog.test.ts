// ABOUTME: Tests for the create watchlist dialog component.
// ABOUTME: Covers form validation, API submission, error handling, and event emission.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { answerUnsavedChanges, isAskingAboutChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import CreateWatchlistDialog from '@/components/watchlist/CreateWatchlistDialog.vue'
import { clickTestId, findTestId, getInput, pressEscape, setInputValue } from '@/__tests__/dom'
import { makeWatchlist, ok, problem } from '@/__tests__/fixtures'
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

function makeWatchlistEntry(overrides: Parameters<typeof makeWatchlist>[0] = {}) {
  return makeWatchlist({
    name: 'My Watchlist',
    description: 'Test description',
    item_count: 0,
    updated_at: '2025-01-01T00:00:00Z',
    ...overrides,
  })
}

function mockCreateSuccess(entry = makeWatchlistEntry()) {
  mockPOST.mockResolvedValueOnce(ok(entry))
}

function mockCreateConflict() {
  mockPOST.mockResolvedValueOnce(problem(409, undefined, 'watchlist name already exists'))
}

function mockCreateForbidden() {
  mockPOST.mockResolvedValueOnce(
    problem(403, 'urn:cvert:error:tier-limit', 'watchlist limit reached for current tier'),
  )
}

// Dialog content renders inside a portal (teleported to body).
// We mount with attachTo: document.body and query the document for elements.
let wrapper: VueWrapper

async function mountDialog(open = true) {
  wrapper = mount(CreateWatchlistDialog, {
    props: { open },
    attachTo: document.body,
  })
  return wrapper
}

describe('CreateWatchlistDialog', () => {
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

  it('renders name and description fields when open', async () => {
    await mountDialog()
    await flushPromises()

    expect(findTestId('watchlist-name-input')).not.toBeNull()
    expect(findTestId('watchlist-description-input')).not.toBeNull()
  })

  it('takes a name of at most 255 characters and a description of 1000', async () => {
    await mountDialog()
    await flushPromises()

    expect(getInput('watchlist-name-input').maxLength).toBe(255)
    expect(getInput('watchlist-description-input').maxLength).toBe(1000)
  })

  it('has create button disabled when name is empty', async () => {
    await mountDialog()
    await flushPromises()

    const btn = findTestId('create-watchlist-btn') as HTMLButtonElement
    expect(btn).not.toBeNull()
    expect(btn.disabled).toBe(true)
  })

  it('enables create button when name has a value', async () => {
    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'Test Watchlist')
    await flushPromises()

    const btn = findTestId('create-watchlist-btn') as HTMLButtonElement
    expect(btn.disabled).toBe(false)
  })

  it('submits correctly with name and description', async () => {
    const entry = makeWatchlistEntry({ name: 'Test WL', description: 'Desc' })
    mockCreateSuccess(entry)

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'Test WL')
    await setInputValue('watchlist-description-input', 'Desc')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(mockPOST).toHaveBeenCalledWith(
      '/orgs/{org_id}/watchlists',
      expect.objectContaining({
        params: { path: { org_id: TEST_ORG_ID } },
      }),
    )

    // Verify the body includes name and description
    const callArgs = mockPOST.mock.calls[0] as [string, { body: Record<string, unknown> }]
    expect(callArgs[1].body.name).toBe('Test WL')
    expect(callArgs[1].body.description).toBe('Desc')
  })

  it('sends null description when empty', async () => {
    mockCreateSuccess(makeWatchlistEntry({ description: undefined }))

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'Name Only')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    const callArgs = mockPOST.mock.calls[0] as [string, { body: Record<string, unknown> }]
    expect(callArgs[1].body.name).toBe('Name Only')
    expect(callArgs[1].body.description).toBeNull()
  })

  it('shows error on 409 conflict', async () => {
    mockCreateConflict()

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'Duplicate')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    const errorEl = findTestId('create-error')
    expect(errorEl?.textContent).toContain('watchlist name already exists')
  })

  it('shows error on 403 tier limit', async () => {
    mockCreateForbidden()

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'Too Many')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    const errorEl = findTestId('create-error')
    expect(errorEl?.textContent).toContain('watchlist limit reached')
  })

  it('shows the validation message on 422', async () => {
    // The server names each problem in errors[]; detail only says that validation failed.
    mockPOST.mockResolvedValueOnce(
      problem(422, undefined, 'validation failed', {
        errors: [{ message: 'name is required', location: 'body.name' }],
      }),
    )

    await mountDialog()
    await flushPromises()
    await setInputValue('watchlist-name-input', 'Prod')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(findTestId('create-error')?.textContent?.trim()).toBe('name is required')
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
    await setInputValue('watchlist-name-input', 'Prod')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(findTestId('create-error')?.textContent?.trim()).toBe(error.detail)
  })

  it('emits created event on success', async () => {
    const entry = makeWatchlistEntry()
    mockCreateSuccess(entry)

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'My Watchlist')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(wrapper.emitted('created')).toBeTruthy()
    expect(wrapper.emitted('created')![0]).toEqual([entry])
  })

  it('emits update:open with false on success', async () => {
    mockCreateSuccess()

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'My Watchlist')
    await flushPromises()

    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(wrapper.emitted('update:open')).toBeTruthy()
    const openEvents = wrapper.emitted('update:open')!
    const lastEvent = openEvents[openEvents.length - 1]
    expect(lastEvent).toEqual([false])
  })

  it('resets form fields when dialog closes', async () => {
    mockCreateSuccess()

    await mountDialog()
    await flushPromises()

    await setInputValue('watchlist-name-input', 'My Watchlist')
    await setInputValue('watchlist-description-input', 'Desc')
    await flushPromises()

    // Submit to trigger close (emits update:open false)
    await clickTestId('create-watchlist-btn')
    await flushPromises()

    // Simulate parent responding to update:open by closing the dialog
    await wrapper.setProps({ open: false })
    await flushPromises()

    // Reopen
    await wrapper.setProps({ open: true })
    await flushPromises()

    const nameInput = getInput('watchlist-name-input')
    expect(nameInput.value).toBe('')
  })

  it('stays open until the request ends, so its result is seen', async () => {
    const requests = holdOrgRequests(mockPOST)
    await mountDialog()
    await setInputValue('watchlist-name-input', 'My Watchlist')
    await flushPromises()
    await clickTestId('create-watchlist-btn')

    await pressEscape()
    expect(wrapper.emitted('update:open')).toBeUndefined()

    await requests.answer('/orgs/{org_id}/watchlists', TEST_ORG_ID, problem(500, undefined, 'boom'))
    // What was typed is still there, so the app asks before it is lost.
    await pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()
    expect(isAskingAboutChanges.value).toBe(true)
    answerUnsavedChanges(true)
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  it('says that a watchlist without an answer may have been created, and has the list loaded again', async () => {
    mockPOST.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
    await mountDialog()
    await setInputValue('watchlist-name-input', 'My Watchlist')
    await flushPromises()
    await clickTestId('create-watchlist-btn')
    await flushPromises()

    expect(findTestId('create-error')?.textContent?.trim()).toBe(
      'No answer came back, so the watchlist may have been created all the same. Look for it in the list before you try again.',
    )
    expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
    expect(getInput('watchlist-name-input').value).toBe('My Watchlist')
  })

  it('closes without a question when only spaces were typed', async () => {
    await mountDialog()
    await setInputValue('watchlist-name-input', '  ')
    await flushPromises()
    await pressEscape()
    await flushPromises()
    expect(isAskingAboutChanges.value).toBe(false)
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })
})
