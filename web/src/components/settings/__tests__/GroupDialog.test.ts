// ABOUTME: Tests for the group create/edit dialog component.
// ABOUTME: Covers create mode, edit mode, form validation, API calls, and event emission.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { answerUnsavedChanges, isAskingAboutChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import type { GroupEntry } from '@/components/settings/GroupDialog.vue'
import GroupDialog from '@/components/settings/GroupDialog.vue'
import { clickTestId, findTestId, getInput, pressEscape, setInputValue } from '@/__tests__/dom'
import { makeGroup, ok, problem } from '@/__tests__/fixtures'
import { holdOrgRequests } from '@/__tests__/requests'

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ params: {} })),
  useRouter: vi.fn<() => unknown>(() => ({ push: vi.fn<(...args: unknown[]) => unknown>() })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

const TEST_ORG_ID = '00000000-0000-0000-0000-000000000001'

function mockCreateSuccess(entry = makeGroup()) {
  mockPOST.mockResolvedValueOnce(ok(entry))
}

function mockPatchSuccess(entry = makeGroup()) {
  mockPATCH.mockResolvedValueOnce(ok(entry))
}

let wrapper: VueWrapper

async function mountDialog(props: { open?: boolean; group?: GroupEntry | null } = {}) {
  wrapper = mount(GroupDialog, {
    props: { open: true, group: null, ...props },
    attachTo: document.body,
  })
  return wrapper
}

describe('GroupDialog', () => {
  beforeEach(() => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.clearAllMocks()
    mockPOST.mockReset()
    mockPATCH.mockReset()

    const auth = useAuthStore()
    auth.activeOrgId = TEST_ORG_ID
  })

  afterEach(() => {
    wrapper?.unmount()
  })

  describe('create mode', () => {
    it('renders empty name and description fields', async () => {
      await mountDialog()
      await flushPromises()

      const nameInput = getInput('group-name-input')
      const descInput = getInput('group-description-input')
      expect(nameInput).not.toBeNull()
      expect(descInput).not.toBeNull()
      expect(nameInput.value).toBe('')
      expect(descInput.value).toBe('')
    })

    it('takes a description of at most 1000 characters', async () => {
      await mountDialog()
      await flushPromises()

      expect(getInput('group-description-input').maxLength).toBe(1000)
    })

    it('takes a name of at most 255 characters', async () => {
      await mountDialog()
      await flushPromises()

      expect(getInput('group-name-input').maxLength).toBe(255)
    })

    it('shows "Create" button text', async () => {
      await mountDialog()
      await flushPromises()

      const btn = findTestId('group-submit-btn')
      expect(btn).not.toBeNull()
      expect(btn!.textContent).toContain('Create')
    })

    it('submit button disabled when name is empty', async () => {
      await mountDialog()
      await flushPromises()

      const btn = findTestId('group-submit-btn') as HTMLButtonElement
      expect(btn.disabled).toBe(true)
    })

    it('submit button enabled when name has value', async () => {
      await mountDialog()
      await flushPromises()

      await setInputValue('group-name-input', 'New Group')
      await flushPromises()

      const btn = findTestId('group-submit-btn') as HTMLButtonElement
      expect(btn.disabled).toBe(false)
    })

    it('calls POST to create a group', async () => {
      const entry = makeGroup({ name: 'New Group', description: 'A new group' })
      mockCreateSuccess(entry)

      await mountDialog()
      await flushPromises()

      await setInputValue('group-name-input', 'New Group')
      await setInputValue('group-description-input', 'A new group')
      await flushPromises()

      await clickTestId('group-submit-btn')
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID } },
          body: { name: 'New Group', description: 'A new group' },
        }),
      )
    })

    it('emits saved with group entry on success', async () => {
      const entry = makeGroup({ name: 'New Group' })
      mockCreateSuccess(entry)

      await mountDialog()
      await flushPromises()

      await setInputValue('group-name-input', 'New Group')
      await flushPromises()

      await clickTestId('group-submit-btn')
      await flushPromises()

      expect(wrapper.emitted('saved')).toBeTruthy()
      expect(wrapper.emitted('saved')![0]).toEqual([entry])
    })
  })

  describe('edit mode', () => {
    it('pre-fills name and description', async () => {
      await mountDialog({ group: makeGroup({ name: 'Existing', description: 'A team' }) })
      await flushPromises()

      const nameInput = getInput('group-name-input')
      const descInput = getInput('group-description-input')
      expect(nameInput.value).toBe('Existing')
      expect(descInput.value).toBe('A team')
    })

    it('shows "Save" button text', async () => {
      await mountDialog({ group: makeGroup() })
      await flushPromises()

      const btn = findTestId('group-submit-btn')
      expect(btn).not.toBeNull()
      expect(btn!.textContent).toContain('Save')
    })

    it('calls PATCH to update a group', async () => {
      const existing = makeGroup({ id: 'grp-edit', name: 'Old Name', description: 'Old desc' })
      const updated = { ...existing, name: 'Updated Name', description: 'Updated desc' }
      mockPatchSuccess(updated)

      await mountDialog({ group: existing })
      await flushPromises()

      await setInputValue('group-name-input', 'Updated Name')
      await setInputValue('group-description-input', 'Updated desc')
      await flushPromises()

      await clickTestId('group-submit-btn')
      await flushPromises()

      expect(mockPATCH).toHaveBeenCalledWith(
        '/orgs/{org_id}/groups/{group_id}',
        expect.objectContaining({
          params: { path: { org_id: TEST_ORG_ID, group_id: 'grp-edit' } },
          body: { name: 'Updated Name', description: 'Updated desc' },
        }),
      )
    })

    it('emits saved with updated entry on success', async () => {
      const existing = makeGroup({ id: 'grp-edit', name: 'Old' })
      const updated = { ...existing, name: 'New' }
      mockPatchSuccess(updated)

      await mountDialog({ group: existing })
      await flushPromises()

      await setInputValue('group-name-input', 'New')
      await flushPromises()

      await clickTestId('group-submit-btn')
      await flushPromises()

      expect(wrapper.emitted('saved')).toBeTruthy()
      expect(wrapper.emitted('saved')![0]).toEqual([updated])
    })
  })

  describe('form reset', () => {
    it('resets form when dialog closes and reopens', async () => {
      await mountDialog()
      await flushPromises()

      await setInputValue('group-name-input', 'Temp Name')
      await flushPromises()

      // Close the dialog
      await wrapper.setProps({ open: false })
      await flushPromises()

      // Reopen in create mode
      await wrapper.setProps({ open: true, group: null })
      await flushPromises()

      const nameInput = getInput('group-name-input')
      expect(nameInput.value).toBe('')
    })
  })

  it('stays open until the request ends, so its result is seen', async () => {
    const requests = holdOrgRequests(mockPOST)
    await mountDialog()
    await setInputValue('group-name-input', 'Security')
    await flushPromises()
    await clickTestId('group-submit-btn')

    await pressEscape()
    expect(wrapper.emitted('update:open')).toBeUndefined()

    await requests.answer('/orgs/{org_id}/groups', TEST_ORG_ID, problem(500, undefined, 'boom'))
    // What was typed is still there, so the app asks before it is lost.
    await pressEscape()
    await flushPromises()
    expect(wrapper.emitted('update:open')).toBeUndefined()
    expect(isAskingAboutChanges.value).toBe(true)
    answerUnsavedChanges(true)
    await flushPromises()
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })

  it('says that a group without an answer may have been created, and has the list loaded again', async () => {
    await mountDialog()
    await setInputValue('group-name-input', 'Security')
    mockPOST.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
    await flushPromises()
    await clickTestId('group-submit-btn')
    await flushPromises()

    expect(findTestId('group-error')?.textContent?.trim()).toBe(
      'No answer came back, so the group may have been created all the same. Look for it in the list before you try again.',
    )
    expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
    expect(getInput('group-name-input').value).toBe('Security')
  })

  it('says that an edit without an answer may have been saved, and that it can be repeated', async () => {
    await mountDialog({ group: makeGroup() })
    await setInputValue('group-name-input', 'Security')
    mockPATCH.mockResolvedValueOnce(problem(504, undefined, 'Please try again.'))
    await flushPromises()
    await clickTestId('group-submit-btn')
    await flushPromises()

    expect(findTestId('group-error')?.textContent?.trim()).toBe(
      'No answer came back, so the changes may have been saved all the same. You can save them again.',
    )
    expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
  })

  it('closes without a question when stored text only differs in the spaces around it', async () => {
    await mountDialog({ group: makeGroup({ description: ' Dev team ' }) })
    await pressEscape()
    await flushPromises()
    expect(isAskingAboutChanges.value).toBe(false)
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })
})
