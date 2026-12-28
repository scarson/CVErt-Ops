// ABOUTME: Tests for the notification channels bound to an alert rule or a report.
// ABOUTME: Covers the read-only list, binding and unbinding, failures at the row, and the warning.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { loseFocus } from '@/__tests__/dom'
import { makeChannel, makeEmailChannel, makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPUT = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    PUT: (...args: unknown[]) => mockPUT(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

vi.mock('vue-router', async () => ({
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

import ChannelBindings from '@/components/ChannelBindings.vue'

const WARNING = 'This rule notifies nobody.'
const webhook = makeChannel({ id: 'ch-1', name: 'Ops Webhook' })
const email = makeEmailChannel({ id: 'ch-2', name: 'Security Team' })

let wrapper: VueWrapper

function answer({ all = [webhook, email], bound = [webhook] } = {}) {
  mockGET.mockImplementation(async (path) =>
    ok({ items: path === '/orgs/{org_id}/channels' ? all : bound }),
  )
}

async function mountBindings(
  props: Partial<{ resource: 'alert-rules' | 'reports'; id: string; canEdit: boolean }> = {},
) {
  wrapper = mount(ChannelBindings, {
    attachTo: document.body,
    props: { resource: 'alert-rules', id: 'rule-1', canEdit: true, emptyWarning: WARNING, ...props },
  })
  await flushPromises()
}

const box = (id: string) => wrapper.get<HTMLInputElement>(`[data-testid="bind-channel-${id}"]`)

// Leaves the request open until the test answers it.
function hold(method: typeof mockPUT) {
  let resolve!: (result: unknown) => void
  method.mockImplementationOnce(() => new Promise((r) => (resolve = r)))
  return (result: unknown) => {
    resolve(result)
    return flushPromises()
  }
}

describe('ChannelBindings', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.resetAllMocks()
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg(), makeOrg({ org_id: 'org-2' })] })
    auth.setActiveOrg('org-1')
  })

  afterEach(() => {
    wrapper.unmount()
  })

  it.each([
    ['alert-rules', '/orgs/{org_id}/alert-rules/{id}/channels'],
    ['reports', '/orgs/{org_id}/reports/{id}/channels'],
  ] as const)('loads the channels of the org and those bound under %s', async (resource, path) => {
    answer()
    await mountBindings({ resource, id: 'x-1' })

    expect(mockGET).toHaveBeenCalledWith('/orgs/{org_id}/channels', {
      params: { path: { org_id: 'org-1' } },
      signal: expect.any(AbortSignal),
    })
    expect(mockGET).toHaveBeenCalledWith(path, {
      params: { path: { org_id: 'org-1', id: 'x-1' } },
      signal: expect.any(AbortSignal),
    })
  })

  it('shows only the bound channels, without controls, to those who may not edit', async () => {
    answer()
    await mountBindings({ canEdit: false })

    expect(wrapper.text()).toContain('Ops Webhook')
    expect(wrapper.text()).toContain('Webhook')
    expect(wrapper.text()).not.toContain('Security Team')
    expect(wrapper.find('input').exists()).toBe(false)
  })

  it('asks only for the bound channels for those who may not edit', async () => {
    answer({ bound: [] })
    await mountBindings({ canEdit: false })

    expect(mockGET.mock.calls.map((c) => c[0])).toEqual(['/orgs/{org_id}/alert-rules/{id}/channels'])
    expect(wrapper.text()).toContain(WARNING)
    expect(wrapper.text()).not.toContain('has no notification channels')
  })

  it('loads every channel once the caller may edit', async () => {
    answer()
    await mountBindings({ canEdit: false })
    await wrapper.setProps({ canEdit: true })
    await flushPromises()
    expect(box('ch-2').element.checked).toBe(false)
  })

  it('shows a labelled checkbox for every channel to those who may edit', async () => {
    answer()
    await mountBindings()

    expect(box('ch-1').element.checked).toBe(true)
    expect(box('ch-2').element.checked).toBe(false)
    const names = box('ch-2').attributes('aria-labelledby')!.split(' ').map((id) => wrapper.get(`#${id}`).text())
    expect(names).toEqual(['Security Team', 'Email'])
    expect(box('ch-2').element.labels![0]!.textContent).toContain('security@example.com')
  })

  it.each([
    [true, ['/settings/channels/ch-1', '/settings/channels/ch-2']],
    [false, ['/settings/channels/ch-1']],
  ])('links each channel shown to its page, may edit: %s', async (canEdit, pages) => {
    answer()
    await mountBindings({ canEdit })

    const links = wrapper.findAll('li a')
    expect(links.map((link) => link.attributes('href'))).toEqual(pages)
    expect(links[0]!.text()).toBe('Ops Webhook')
    // A click on a link in a label would follow it and change the box.
    expect(links[0]!.element.closest('label')).toBeNull()
  })

  it.each([
    ['alert-rules', '/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}'],
    ['reports', '/orgs/{org_id}/reports/{id}/channels/{channel_id}'],
  ] as const)('binds and unbinds at once under %s', async (resource, path) => {
    answer()
    mockPUT.mockResolvedValue(ok(undefined))
    mockDELETE.mockResolvedValue(ok(undefined))
    await mountBindings({ resource, id: 'x-1' })

    await box('ch-2').setValue(true)
    await flushPromises()
    expect(mockPUT.mock.calls).toEqual([
      [path, { params: { path: { org_id: 'org-1', id: 'x-1', channel_id: 'ch-2' } } }],
    ])
    expect(box('ch-2').element.checked).toBe(true)

    await box('ch-1').setValue(false)
    await flushPromises()
    expect(mockDELETE.mock.calls).toEqual([
      [path, { params: { path: { org_id: 'org-1', id: 'x-1', channel_id: 'ch-1' } } }],
    ])
    expect(box('ch-1').element.checked).toBe(false)
  })

  it('disables only the row being changed and keeps keyboard focus on it', async () => {
    answer()
    const respond = hold(mockPUT)
    await mountBindings()
    box('ch-2').element.focus()
    await box('ch-2').setValue(true)

    expect(box('ch-2').element.disabled).toBe(true)
    expect(box('ch-1').element.disabled).toBe(false)
    loseFocus()

    await respond(ok(undefined))
    expect(box('ch-2').element.disabled).toBe(false)
    expect(document.activeElement).toBe(box('ch-2').element)
  })

  it('leaves focus where the user moved it during the request', async () => {
    answer()
    const respond = hold(mockPUT)
    await mountBindings()
    await box('ch-2').setValue(true)
    box('ch-1').element.focus()
    await respond(ok(undefined))

    expect(document.activeElement).toBe(box('ch-1').element)
  })

  it('restores the box and shows the message at the row when a change fails', async () => {
    answer()
    mockPUT.mockResolvedValueOnce(problem(403, undefined, 'insufficient permissions'))
    mockDELETE.mockRejectedValueOnce(new Error('boom'))
    await mountBindings()

    await box('ch-2').setValue(true)
    await flushPromises()
    expect(box('ch-2').element.checked).toBe(false)
    expect(wrapper.get('[data-testid="bind-error-ch-2"]').text()).toBe('insufficient permissions')
    expect(wrapper.get('[data-testid="bind-error-ch-2"]').attributes('role')).toBe('alert')
    expect(wrapper.find('[data-testid="bind-error-ch-1"]').exists()).toBe(false)

    await box('ch-1').setValue(false)
    await flushPromises()
    expect(box('ch-1').element.checked).toBe(true)
    expect(wrapper.get('[data-testid="bind-error-ch-1"]').text()).toBe('Could not remove the channel. Please try again.')
  })

  it('counts a channel as removed when its binding is already gone', async () => {
    answer()
    mockDELETE.mockResolvedValue(problem(404, undefined, 'not found'))
    await mountBindings()
    await box('ch-1').setValue(false)
    await flushPromises()

    expect(box('ch-1').element.checked).toBe(false)
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })

  it('reports a channel that is gone when it is added', async () => {
    answer()
    mockPUT.mockResolvedValue(problem(404, undefined, 'channel not found'))
    await mountBindings()
    await box('ch-2').setValue(true)
    await flushPromises()

    expect(box('ch-2').element.checked).toBe(false)
    expect(wrapper.get('[data-testid="bind-error-ch-2"]').text()).toBe('channel not found')
  })

  it('clears a row’s message when it is changed again', async () => {
    answer()
    mockPUT.mockResolvedValueOnce(problem(500, undefined, 'internal error')).mockResolvedValueOnce(ok(undefined))
    await mountBindings()
    await box('ch-2').setValue(true)
    await flushPromises()
    await box('ch-2').setValue(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="bind-error-ch-2"]').exists()).toBe(false)
    expect(box('ch-2').element.checked).toBe(true)
  })

  describe('warning', () => {
    it('shows while no channel is bound', async () => {
      answer({ bound: [] })
      mockPUT.mockResolvedValue(ok(undefined))
      await mountBindings()
      expect(wrapper.text()).toContain(WARNING)

      await box('ch-1').setValue(true)
      await flushPromises()
      expect(wrapper.text()).not.toContain(WARNING)
    })

    it('does not show while loading', async () => {
      mockGET.mockImplementation(() => new Promise(() => {}))
      await mountBindings()

      expect(wrapper.text()).toContain('Loading channels')
      expect(wrapper.text()).not.toContain(WARNING)
    })

    it.each(['/orgs/{org_id}/channels', '/orgs/{org_id}/alert-rules/{id}/channels'])(
      'does not show after a failed load of %s, which can be tried again',
      async (failing) => {
        mockGET.mockImplementation(async (path) =>
          path === failing ? problem(500, undefined, 'internal error') : ok({ items: [] }),
        )
        await mountBindings()
        expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load channels. Please try again.')
        expect(wrapper.text()).not.toContain(WARNING)

        answer()
        await wrapper.get('[data-testid="retry"]').trigger('click')
        await flushPromises()
        expect(box('ch-1').element.checked).toBe(true)
      },
    )
  })

  it('links to the channels page when the org has none', async () => {
    answer({ all: [], bound: [] })
    await mountBindings()

    expect(wrapper.find('a[href="/settings/channels"]').exists()).toBe(true)
    expect(wrapper.text()).toContain(WARNING)
  })

  it('loads the bindings of another record when the id changes', async () => {
    answer()
    await mountBindings()
    answer({ bound: [email] })
    await wrapper.setProps({ id: 'rule-2' })
    await flushPromises()

    expect(box('ch-1').element.checked).toBe(false)
    expect(box('ch-2').element.checked).toBe(true)
  })

  it('does not carry a failed change over to another record', async () => {
    answer({ bound: [] })
    const respond = hold(mockPUT)
    await mountBindings()
    await box('ch-1').setValue(true)
    answer({ bound: [webhook] })
    await wrapper.setProps({ id: 'rule-2' })
    await flushPromises()

    await respond(problem(500, undefined, 'internal error'))

    expect(box('ch-1').element.checked).toBe(true)
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })

  it('does not ask another org for this record', async () => {
    answer()
    await mountBindings()
    mockGET.mockClear()
    useAuthStore().setActiveOrg('org-2')
    await flushPromises()

    expect(mockGET).not.toHaveBeenCalled()
    expect(wrapper.text()).not.toContain('Ops Webhook')
  })
})
