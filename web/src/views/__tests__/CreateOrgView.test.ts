// ABOUTME: Tests for the create organization page view.
// ABOUTME: Covers form rendering, API submission, error handling, and post-creation navigation.

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => { query: Record<string, unknown> }>(() => ({ query: {} })),
  useRouter: vi.fn<() => { push: typeof mockPush }>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
  },
}))

import { makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'
import { useAuthStore } from '@/stores/auth'
import CreateOrgView from '@/views/CreateOrgView.vue'

const MAY_BE_CREATED =
  'No answer came back, so the organization may have been created all the same. Try again: the app looks for it first, and creates it only if it is not there.'

async function mountCreateOrg() {
  return mount(CreateOrgView)
}

describe('CreateOrgView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
    mockGET.mockReset()
    mockPOST.mockReset()
  })

  describe('rendering', () => {
    it('has a page heading', async () => {
      const wrapper = await mountCreateOrg()
      expect(wrapper.findAll('h1').map((h) => h.text())).toEqual(['Create your organization'])
    })

    it('renders org name input', async () => {
      const wrapper = await mountCreateOrg()
      const nameInput = wrapper.find('#org-name')
      expect(nameInput.exists()).toBe(true)
    })

    it('takes a name of at most 255 characters', async () => {
      const wrapper = await mountCreateOrg()
      expect(wrapper.find('#org-name').attributes('maxlength')).toBe('255')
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

    // Names are not unique, so the server would make a second organization of a repeated request.
    describe('without an answer', () => {
      const noAnswer = problem(504, undefined, 'Please try again.')
      const earlier = makeOrg({ org_id: 'org-0', name: 'My Org' })
      const created = makeOrg({ org_id: 'org-1', name: 'My Org', role: 'owner' })
      const lists = (...orgs: ReturnType<typeof makeOrg>[]) =>
        mockGET.mockResolvedValueOnce(ok(makeUser({ orgs })))

      async function submit(wrapper: VueWrapper) {
        await wrapper.find('form').trigger('submit')
        await flushPromises()
      }

      // As a user who has an organization of the same name.
      async function submitWithoutAnswer() {
        useAuthStore().user = makeUser({ orgs: [earlier] })
        mockPOST.mockResolvedValueOnce(noAnswer)
        const wrapper = await mountCreateOrg()
        await wrapper.find('#org-name').setValue('My Org')
        await submit(wrapper)
        return wrapper
      }

      function expectOpened() {
        expect(useAuthStore().activeOrgId).toBe('org-1')
        expect(mockPush).toHaveBeenCalledWith('/cves')
      }

      it('opens the organization when it was created', async () => {
        lists(earlier, created)
        const wrapper = await submitWithoutAnswer()
        expectOpened()
        expect(mockPOST).toHaveBeenCalledOnce()
        expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      })

      it('says what is known when it is not there', async () => {
        lists(earlier)
        const wrapper = await submitWithoutAnswer()
        expect(mockPush).not.toHaveBeenCalled()
        expect(wrapper.find('[role="alert"]').text()).toBe(MAY_BE_CREATED)
        expect(wrapper.find<HTMLInputElement>('#org-name').element.value).toBe('My Org')
      })

      it('looks for it before another try, and opens it', async () => {
        mockGET.mockRejectedValueOnce(new Error('offline'))
        const wrapper = await submitWithoutAnswer()
        expect(wrapper.find('[role="alert"]').text()).toBe(MAY_BE_CREATED)
        lists(earlier, created)
        await submit(wrapper)
        expectOpened()
        expect(mockPOST).toHaveBeenCalledOnce()
      })

      it('sends nothing again while it cannot look', async () => {
        mockGET.mockRejectedValueOnce(new Error('offline'))
        const wrapper = await submitWithoutAnswer()
        mockGET.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))
        await submit(wrapper)
        expect(mockPOST).toHaveBeenCalledOnce()
        expect(wrapper.find('[role="alert"]').text()).toBe(MAY_BE_CREATED)
      })

      it('creates it with another try when it is not there', async () => {
        lists(earlier)
        const wrapper = await submitWithoutAnswer()
        lists(earlier)
        mockPOST.mockResolvedValueOnce(ok({ org_id: 'org-1', name: 'My Org' }))
        lists(earlier, created)
        await submit(wrapper)
        expect(mockPOST).toHaveBeenCalledTimes(2)
        expectOpened()
      })
    })

    // Without an organization in the session, every page sends the user back to create one.
    it.each([
      ['is refused', () => mockGET.mockResolvedValueOnce(problem(503, undefined, 'Could not reach the server.'))],
      ['fails', () => mockGET.mockRejectedValueOnce(new Error('offline'))],
    ])('opens a created organization when loading the session again %s', async (_what, answer) => {
      const auth = useAuthStore()
      auth.user = makeUser({ orgs: [] })
      mockPOST.mockResolvedValueOnce(ok({ org_id: 'org-1', name: 'My Org' }))
      answer()
      const wrapper = await mountCreateOrg()
      await wrapper.find('#org-name').setValue('My Org')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(auth.activeOrg).toEqual({ org_id: 'org-1', name: 'My Org', role: 'owner', suspended: false })
      expect(mockPush).toHaveBeenCalledWith('/cves')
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
