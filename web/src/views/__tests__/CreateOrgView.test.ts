// ABOUTME: Tests for the create organization page view.
// ABOUTME: Covers form rendering, API submission, error handling, and post-creation navigation.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: Record<string, unknown> }>(() => ({ query: {} })),
  useRouter: vi.fn<() => { push: typeof mockPush }>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: (...args: unknown[]) => mockPOST(...args),
  },
}))

import { ok, problem } from '@/__tests__/fixtures'
import { useAuthStore } from '@/stores/auth'
import CreateOrgView from '@/views/CreateOrgView.vue'

async function mountCreateOrg() {
  return mount(CreateOrgView)
}

describe('CreateOrgView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
    mockPOST.mockReset()
  })

  describe('rendering', () => {
    it('renders org name input', async () => {
      const wrapper = await mountCreateOrg()
      const nameInput = wrapper.find('#org-name')
      expect(nameInput.exists()).toBe(true)
    })

    it('renders create button', async () => {
      const wrapper = await mountCreateOrg()
      const button = wrapper.find('button[type="submit"]')
      expect(button.exists()).toBe(true)
      expect(button.text()).toContain('Create Organization')
    })
  })

  describe('form submission', () => {
    it('disables button while submitting', async () => {
      const auth = useAuthStore()
      vi.spyOn(auth, 'fetchMe').mockResolvedValue(true)
      vi.spyOn(auth, 'setActiveOrg')

      let resolvePost: (value: unknown) => void
      mockPOST.mockImplementation(
        () =>
          new Promise((resolve) => {
            resolvePost = resolve
          }),
      )

      const wrapper = await mountCreateOrg()

      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await nextTick()

      const submitButton = wrapper.find('button[type="submit"]')
      expect(submitButton.attributes('disabled')).toBeDefined()

      resolvePost!(ok({ org_id: 'org-1', name: 'My Org' }))
      await flushPromises()
    })

    it('calls API and navigates on success', async () => {
      mockPOST.mockResolvedValue(ok({ org_id: 'org-1', name: 'My Org' }))

      const auth = useAuthStore()
      vi.spyOn(auth, 'fetchMe').mockResolvedValue(true)
      vi.spyOn(auth, 'setActiveOrg')

      const wrapper = await mountCreateOrg()

      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockPOST).toHaveBeenCalledWith(
        '/orgs',
        expect.objectContaining({
          body: { name: 'My Org' },
        }),
      )

      expect(auth.fetchMe).toHaveBeenCalled()
      expect(auth.setActiveOrg).toHaveBeenCalledWith('org-1')
      expect(mockPush).toHaveBeenCalledWith('/cves')
    })
  })

  describe('error handling', () => {
    it('shows RFC 9457 detail message on API failure', async () => {
      mockPOST.mockResolvedValue(problem(422, undefined, 'validation failed'))

      const wrapper = await mountCreateOrg()

      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.text()).toContain('validation failed')
      expect(mockPush).not.toHaveBeenCalled()
    })

    it('shows fallback error when response has no detail', async () => {
      mockPOST.mockResolvedValue({ ...problem(500, undefined, ''), error: { status: 500 } })

      const wrapper = await mountCreateOrg()

      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.text()).toContain('Failed to create organization')
      expect(mockPush).not.toHaveBeenCalled()
    })

    it('says that an organization without an answer may be there, and loads the menu again', async () => {
      const fetchMe = vi.spyOn(useAuthStore(), 'fetchMe').mockRejectedValue(new Error('offline'))
      mockPOST.mockResolvedValue(problem(504, undefined, 'Please try again.'))
      const wrapper = await mountCreateOrg()
      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.find('[role="alert"]').text()).toBe(
        'No answer came back, so the organization may have been created all the same. Look for it in the organization menu before you try again. Another try would create a second one.',
      )
      expect(fetchMe).toHaveBeenCalledOnce()
      expect(mockPush).not.toHaveBeenCalled()
      expect(wrapper.find<HTMLInputElement>('#org-name').element.value).toBe('My Org')
    })

    it('sends one request for a repeated submit', async () => {
      mockPOST.mockReturnValue(new Promise(() => {}))
      const wrapper = await mountCreateOrg()
      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await wrapper.find('form').trigger('submit')
      expect(mockPOST).toHaveBeenCalledOnce()
    })

    it('stays busy while the session of a created organization loads', async () => {
      vi.spyOn(useAuthStore(), 'fetchMe').mockReturnValue(new Promise(() => {}))
      mockPOST.mockResolvedValue(ok({ org_id: 'org-1', name: 'My Org' }))
      const wrapper = await mountCreateOrg()
      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      expect(mockPOST).toHaveBeenCalledOnce()
      expect(wrapper.find('button[type="submit"]').attributes('disabled')).toBeDefined()
    })
  })
})
