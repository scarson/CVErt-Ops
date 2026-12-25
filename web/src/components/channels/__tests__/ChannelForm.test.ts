// ABOUTME: Tests for the form that creates or changes a notification channel.
// ABOUTME: Covers the exact requests, masked values, header rows, messages at their fields and keyboard focus.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { components } from '@/lib/api/schema'
import { makeChannel, makeEmailChannel, ok, problem } from '@/__tests__/fixtures'
import { PROBLEM_TIER_LIMIT } from '@/lib/api/problems'
import { CHANNEL_FORMATS } from '@/lib/channels'

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
  },
}))

import ChannelForm from '@/components/channels/ChannelForm.vue'

type ChannelEntry = components['schemas']['ChannelEntry']

let wrapper: VueWrapper

function mountForm(channel?: ChannelEntry) {
  wrapper = mount(ChannelForm, { attachTo: document.body, props: { orgId: 'org-1', channel } })
}

const byId = (id: string) => wrapper.find(`[data-testid="${id}"]`)
const setValue = (id: string, value: unknown) => wrapper.get(`[data-testid="${id}"]`).setValue(value)
const click = (id: string) => wrapper.get(`[data-testid="${id}"]`).trigger('click')
const isInvalid = (id: string) => byId(id).attributes('aria-invalid') === 'true'

async function submit() {
  await wrapper.get('form').trigger('submit')
  await flushPromises()
}

const invalid = (errors: components['schemas']['ErrorDetail'][]) =>
  problem(422, undefined, 'validation failed', { errors })

const createBody = () => (mockPOST.mock.calls[0]![1] as { body: unknown }).body
const patchBody = () => (mockPATCH.mock.calls[0]![1] as { body: unknown }).body

describe('ChannelForm', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    setActivePinia(createPinia())
  })

  afterEach(() => {
    wrapper.unmount()
  })

  describe('for a new channel', () => {
    it('creates a webhook channel and leaves the format to the server', async () => {
      const created = { ...makeChannel({ id: 'ch-9' }), signing_secret: 'aa11' }
      mockPOST.mockResolvedValue(ok(created))
      mountForm()
      await setValue('channel-name', ' Ops ')
      await setValue('webhook-url', 'https://hooks.slack.com/services/T0/B0/x')
      await submit()

      expect(mockPOST.mock.calls).toEqual([
        [
          '/orgs/{org_id}/channels',
          {
            params: { path: { org_id: 'org-1' } },
            body: {
              name: 'Ops',
              type: 'webhook',
              config: { url: 'https://hooks.slack.com/services/T0/B0/x' },
            },
          },
        ],
      ])
      expect(wrapper.emitted('saved')).toEqual([[created]])
    })

    // The dialog around it takes a moment to close, while the page of the channel opens.
    it('holds nothing up once it is saved', async () => {
      const mayClose = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }))
      mockPOST.mockResolvedValueOnce(problem(500, undefined, 'internal error')).mockResolvedValue(ok(makeChannel()))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/a')
      await submit()
      expect(mayClose()).toBe(false)
      await submit()
      expect(wrapper.emitted('saved')).toHaveLength(1)
      expect(mayClose()).toBe(true)
    })

    it('sends a chosen format and custom headers', async () => {
      mockPOST.mockResolvedValue(ok(makeChannel()))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/a')
      await setValue('webhook-format', 'slack')
      await click('add-header')
      await setValue('header-name-0', 'X-Api-Key')
      await setValue('header-value-0', 'k1')
      await submit()

      expect(createBody()).toMatchObject({
        config: {
          url: 'https://hooks.example.com/a',
          format: 'slack',
          custom_headers: { 'X-Api-Key': 'k1' },
        },
      })
    })

    it('offers every format the app knows, detection first', () => {
      mountForm()
      const options = byId('webhook-format').findAll('option').map((o) => o.text())

      expect(options).toEqual(['Detect from the URL', ...CHANNEL_FORMATS.map((f) => f.label)])
    })

    it('says what a Teams workflow needs when that format is chosen', async () => {
      mountForm()
      expect(byId('format-hint').text()).toBe('')
      await setValue('webhook-format', 'teams')

      expect(byId('format-hint').text()).toContain('Anyone')
      expect(byId('format-hint').text()).toContain('Authorization')
      expect(byId('webhook-format').attributes('aria-describedby')).toContain(byId('format-hint').attributes('id'))

      await setValue('webhook-format', 'slack')
      expect(byId('format-hint').text()).toBe('')
    })

    it('asks for the format of a Power Automate address, and warns that Teams ignores JSON', async () => {
      mockPOST.mockResolvedValue(ok(makeChannel()))
      mountForm()
      await setValue('channel-name', 'Team')
      await setValue('webhook-url', 'https://prod-1.westeurope.logic.azure.com/workflows/a?sig=b')
      await submit()

      expect(mockPOST).not.toHaveBeenCalled()
      expect(isInvalid('webhook-format')).toBe(true)
      expect(document.activeElement).toBe(byId('webhook-format').element)

      await setValue('webhook-format', 'json')
      expect(isInvalid('webhook-format')).toBe(false)
      expect(byId('format-hint').text()).toContain('posts nothing')

      await setValue('webhook-format', 'teams')
      await submit()
      expect(createBody()).toMatchObject({ config: { format: 'teams' } })
    })

    it('creates an email channel', async () => {
      const created = makeEmailChannel()
      mockPOST.mockResolvedValue(ok(created))
      mountForm()
      await setValue('channel-name', 'Team')
      await setValue('type-email', true)
      expect(byId('webhook-url').exists()).toBe(false)
      await setValue('recipients', 'a@example.com\nb@example.com\n')
      await submit()

      expect(createBody()).toEqual({
        name: 'Team',
        type: 'email',
        config: { recipients: ['a@example.com', 'b@example.com'] },
      })
      expect(wrapper.emitted('saved')).toEqual([[created]])
    })

    it('sends nothing while a field is missing, and focuses the first one', async () => {
      mountForm()
      await submit()

      expect(mockPOST).not.toHaveBeenCalled()
      expect(wrapper.text()).toContain('Enter a name.')
      expect(wrapper.text()).toContain('Enter the URL.')
      expect(isInvalid('channel-name')).toBe(true)
      expect(document.activeElement).toBe(byId('channel-name').element)
      expect(byId('channel-name').attributes('aria-describedby')).toBe(
        wrapper.findAll('[role="alert"]')[0]!.attributes('id'),
      )
    })

    it('puts each message of the server at its field, and the others above the buttons', async () => {
      mockPOST.mockResolvedValue(
        invalid([
          { location: 'body.config.url', message: 'webhook url must not target private or internal addresses' },
          { location: 'body.config', message: 'something about the whole' },
        ]),
      )
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://10.0.0.1/a')
      await submit()

      expect(isInvalid('webhook-url')).toBe(true)
      expect(isInvalid('channel-name')).toBe(false)
      expect(document.activeElement).toBe(byId('webhook-url').element)
      expect(byId('form-error').text()).toBe('something about the whole')
      expect(wrapper.emitted('saved')).toBeUndefined()
      // What was typed stays.
      expect((byId('webhook-url').element as HTMLInputElement).value).toBe('https://10.0.0.1/a')
    })

    it('says what is still wrong with a field while it is corrected, then nothing', async () => {
      mountForm()
      await click('add-header')
      await setValue('header-name-0', 'X-Team')
      await submit()
      expect(isInvalid('channel-name')).toBe(true)
      expect(wrapper.text()).toContain('Enter the URL.')
      expect(wrapper.text()).toContain('Every header needs a name and a value.')

      await setValue('channel-name', 'Ops')
      expect(isInvalid('channel-name')).toBe(false)
      expect(wrapper.text()).not.toContain('Enter a name.')

      await setValue('webhook-url', 'hooks.example.com')
      expect(wrapper.text()).toContain('Enter a whole URL, starting with https://.')
      await setValue('webhook-url', 'https://hooks.example.com')
      expect(isInvalid('webhook-url')).toBe(false)

      await setValue('header-value-0', 'blue')
      expect(wrapper.text()).not.toContain('Every header needs a name and a value.')
    })

    it('drops the message of a missing recipient once one is typed', async () => {
      mountForm()
      await setValue('type-email', true)
      await submit()
      expect(isInvalid('recipients')).toBe(true)

      await setValue('recipients', 'sec@example.com')
      expect(isInvalid('recipients')).toBe(false)
    })

    it('puts a name conflict at the name', async () => {
      mockPOST.mockResolvedValue(problem(409, undefined, 'a channel with this name already exists'))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/a')
      await submit()

      expect(isInvalid('channel-name')).toBe(true)
      expect(wrapper.text()).toContain('a channel with this name already exists')

      // Only the server can tell whether another name is free, so its answer stays until the next save.
      await setValue('channel-name', '')
      await setValue('channel-name', 'Ops 2')
      expect(wrapper.text()).toContain('a channel with this name already exists')
    })

    it.each([
      ['a tier without email', problem(403, PROBLEM_TIER_LIMIT, 'channel type not available for current tier'), 'channel type not available for current tier'],
      ['a role that changed', problem(403, undefined, 'insufficient permissions'), 'insufficient permissions'],
    ])('shows the reason for %s', async (_case, answer, message) => {
      mockPOST.mockResolvedValue(answer)
      mountForm()
      await setValue('channel-name', 'Team')
      await setValue('type-email', true)
      await setValue('recipients', 'a@example.com')
      await submit()

      expect(byId('form-error').text()).toBe(message)
      expect(byId('form-error').attributes('role')).toBe('alert')
    })

    it('reports a request that fails without an answer, and none of what was typed', async () => {
      mockPOST.mockRejectedValue(new Error('POST https://hooks.example.com/secret-path'))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/secret-path')
      await submit()

      expect(byId('form-error').text()).toContain('may have been created all the same')
      expect(wrapper.emitted('unconfirmed')).toHaveLength(1)
      expect(document.body.textContent).not.toContain('secret-path')
    })

    it('does not suspect a channel that the server refused to create', async () => {
      mockPOST.mockResolvedValue(problem(500, undefined, 'internal error'))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/a')
      await submit()

      expect(byId('form-error').text()).toBe('Could not create the channel. Please try again.')
      expect(wrapper.emitted('unconfirmed')).toBeUndefined()
    })

    it('sends one request for two submits, and disables the form meanwhile', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      mountForm()
      await setValue('channel-name', 'Ops')
      await setValue('webhook-url', 'https://hooks.example.com/a')
      await wrapper.get('form').trigger('submit')
      await wrapper.get('form').trigger('submit')

      expect(mockPOST).toHaveBeenCalledTimes(1)
      expect((byId('save-channel').element as HTMLButtonElement).disabled).toBe(true)
      expect((byId('channel-name').element as HTMLInputElement).disabled).toBe(true)
      expect(wrapper.emitted('update:saving')).toEqual([[true]])

      answer(ok(makeChannel()))
      await flushPromises()
      expect(wrapper.emitted('saved')).toHaveLength(1)
      expect(wrapper.emitted('update:saving')).toEqual([[true], [false]])
    })
  })

  describe('for an existing channel', () => {
    const channel = makeChannel({ id: 'ch-1', name: 'Ops' })
    const config = channel.config as { custom_headers: Record<string, string> }

    it('does not offer another type', () => {
      mountForm(channel)

      expect(byId('type-email').exists()).toBe(false)
    })

    it('sends only the name when only the name changed', async () => {
      const updated = makeChannel({ name: 'Ops 2' })
      mockPATCH.mockResolvedValue(ok(updated))
      mountForm(channel)
      await setValue('channel-name', 'Ops 2')
      await submit()

      expect(mockPATCH.mock.calls).toEqual([
        [
          '/orgs/{org_id}/channels/{id}',
          { params: { path: { org_id: 'org-1', id: 'ch-1' } }, body: { name: 'Ops 2' } },
        ],
      ])
      expect(wrapper.emitted('saved')).toEqual([[updated]])
    })

    it('sends the whole config, masked values as read, when the format changed', async () => {
      mockPATCH.mockResolvedValue(ok(channel))
      mountForm(channel)
      await setValue('webhook-format', 'slack')
      await submit()

      expect(patchBody()).toEqual({
        config: { ...config, format: 'slack' },
      })
    })

    it('asks to save again when the answer to a change is lost', async () => {
      mockPATCH.mockRejectedValue(new Error('network'))
      mountForm(channel)
      await setValue('channel-name', 'Ops 2')
      await submit()

      expect(byId('form-error').text()).toBe('Could not save the channel. Please try again.')
    })

    it('goes back without a request when nothing changed', async () => {
      mountForm(channel)
      await submit()

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(wrapper.emitted('cancel')).toHaveLength(1)
    })

    it('shows the masked address as text and opens an empty field to change it', async () => {
      mountForm(channel)
      expect(byId('stored-url').text()).toBe('https://hooks.example.com/***')
      expect(byId('webhook-url').exists()).toBe(false)

      await click('change-url')
      await flushPromises()

      expect((byId('webhook-url').element as HTMLInputElement).value).toBe('')
      expect(document.activeElement).toBe(byId('webhook-url').element)

      await click('keep-url')
      await flushPromises()
      expect(byId('stored-url').exists()).toBe(true)
      expect(document.activeElement).toBe(byId('change-url').element)
    })

    it('refuses the masked address typed in as a new one', async () => {
      mountForm(channel)
      await click('change-url')
      await setValue('webhook-url', 'https://hooks.example.com/***')
      await submit()

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(isInvalid('webhook-url')).toBe(true)
    })

    it('shows a stored header value as unchanged, and an empty field to replace it', async () => {
      mockPATCH.mockResolvedValue(ok(channel))
      mountForm(channel)
      expect(byId('header-0').text()).toContain('X-Api-Key')
      expect(byId('header-0').text()).toContain('Unchanged')
      expect(byId('header-value-0').exists()).toBe(false)
      expect(wrapper.html()).not.toContain('[REDACTED]')

      await click('replace-header-0')
      await flushPromises()
      expect((byId('header-value-0').element as HTMLInputElement).value).toBe('')
      expect(document.activeElement).toBe(byId('header-value-0').element)

      await setValue('header-value-0', 'k2')
      await submit()
      expect(patchBody()).toEqual({ config: { ...config, custom_headers: { 'X-Api-Key': 'k2' } } })
    })

    it('asks for every header value again when the address leaves the host, and says why', async () => {
      mockPATCH.mockResolvedValue(ok(channel))
      mountForm(channel)
      expect(byId('headers-note').text()).toBe('')
      await click('change-url')
      await setValue('webhook-url', 'https://elsewhere.example/a')

      expect(byId('headers-note').text()).toContain('Enter each value again')
      expect(byId('headers-note').attributes('role')).toBe('status')
      const value = byId('header-value-0').element as HTMLInputElement
      expect(value.value).toBe('')
      expect(value.required).toBe(true)

      await submit()
      expect(mockPATCH).not.toHaveBeenCalled()
      expect(document.activeElement).toBe(value)

      await setValue('header-value-0', 'k3')
      await submit()
      expect(patchBody()).toEqual({
        config: {
          url: 'https://elsewhere.example/a',
          format: 'json',
          custom_headers: { 'X-Api-Key': 'k3' },
        },
      })
    })

    it('moves focus to the next Remove button, then to Add header, as rows are removed', async () => {
      mockPATCH.mockResolvedValue(ok(channel))
      mountForm(makeChannel({ config: { url: 'https://h.example/***', custom_headers: { A: '[REDACTED]', B: '[REDACTED]' } } }))
      await click('remove-header-0')
      await flushPromises()
      expect(byId('header-0').text()).toContain('B')
      expect(document.activeElement).toBe(byId('remove-header-0').element)

      await click('remove-header-0')
      await flushPromises()
      expect(document.activeElement).toBe(byId('add-header').element)

      await submit()
      expect(patchBody()).toEqual({ config: { url: 'https://h.example/***' } })
    })

    it('keeps a format this app does not list', async () => {
      mockPATCH.mockResolvedValue(ok(channel))
      mountForm(makeChannel({ config: { url: 'https://h.example/***', format: 'other' } }))
      expect((byId('webhook-format').element as HTMLSelectElement).value).toBe('other')

      await click('add-header')
      await setValue('header-name-0', 'A')
      await setValue('header-value-0', '1')
      await submit()
      expect(patchBody()).toEqual({
        config: { url: 'https://h.example/***', format: 'other', custom_headers: { A: '1' } },
      })
    })

    it('changes the recipients of an email channel', async () => {
      const email = makeEmailChannel({ id: 'ch-2', config: { recipients: ['a@example.com'] } })
      mockPATCH.mockResolvedValue(ok(email))
      mountForm(email)
      expect((byId('recipients').element as HTMLTextAreaElement).value).toBe('a@example.com')
      await setValue('recipients', 'a@example.com\nb@example.com')
      await submit()

      expect(patchBody()).toEqual({ config: { recipients: ['a@example.com', 'b@example.com'] } })
    })

    it('puts a message about a header at the headers and keeps focus in the form', async () => {
      mockPATCH.mockResolvedValue(
        invalid([{ location: 'body.config.custom_headers.Host', message: 'header Host is reserved' }]),
      )
      mountForm(channel)
      await click('add-header')
      await setValue('header-name-1', 'Host')
      await setValue('header-value-1', 'x')
      await submit()

      expect(byId('headers-error').text()).toBe('header Host is reserved')
      expect(document.activeElement).toBe(byId('header-name-1').element)
    })
  })
})
