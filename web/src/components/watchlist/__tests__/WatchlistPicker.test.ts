// ABOUTME: Tests the choice of watchlists: every page loaded, and the selection kept.
// ABOUTME: Neither a failed load nor a deleted watchlist may change the selection by itself.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { makeOrg, makeUser, makeWatchlist, ok, problem } from '@/__tests__/fixtures'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
vi.mock('@/lib/api/client', () => ({ default: { GET: (...args: unknown[]) => mockGET(...args) } }))

import WatchlistPicker from '../WatchlistPicker.vue'

let wrapper: VueWrapper

async function mountPicker(modelValue: string[], props: Record<string, unknown> = {}) {
  wrapper = mount(WatchlistPicker, {
    attachTo: document.body,
    props: {
      modelValue,
      'onUpdate:modelValue': (value: string[]) => wrapper.setProps({ modelValue: value } as never),
      ...props,
    },
    slots: { hint: 'What the selection does.', deleted: 'Clear the deleted watchlists.' },
  })
  await flushPromises()
}

const box = (id: string) => wrapper.get<HTMLInputElement>(`[data-testid="watchlist-${id}"]`)
const selected = () => wrapper.props('modelValue' as never) as string[]
const page = (ids: string[], next_cursor?: string) =>
  ok({ items: ids.map((id) => makeWatchlist({ id, name: `List ${id}` })), next_cursor })

describe('WatchlistPicker', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    mockGET.mockReset()
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg()] })
    auth.setActiveOrg('org-1')
  })
  afterEach(() => wrapper.unmount())

  it('lists the watchlists of every page', async () => {
    mockGET
      .mockResolvedValueOnce(page(['a'], 'c1'))
      .mockResolvedValueOnce(page(['b'], 'c2'))
      .mockResolvedValueOnce(page(['c']))
    await mountPicker(['b'])

    expect(mockGET.mock.calls.map((c) => (c[1] as any).params)).toEqual([
      { path: { org_id: 'org-1' }, query: { limit: 20 } },
      { path: { org_id: 'org-1' }, query: { limit: 20, cursor: 'c1' } },
      { path: { org_id: 'org-1' }, query: { limit: 20, cursor: 'c2' } },
    ])
    expect(['a', 'b', 'c'].map((id) => box(id).element.checked)).toEqual([false, true, false])
    expect(box('b').element.labels![0]!.textContent).toContain('List b')
    expect(wrapper.text()).not.toContain('newest watchlists are listed')
  })

  it('stops at 50 pages', async () => {
    mockGET.mockResolvedValue(page(['a'], 'again'))
    await mountPicker([])
    expect(mockGET).toHaveBeenCalledTimes(50)
  })

  it('calls no selected watchlist deleted when there are more than it loads', async () => {
    mockGET.mockResolvedValue(page(['a'], 'again'))
    await mountPicker(['a', '12345678-further'])
    const further = box('12345678-further')
    expect(further.element.checked).toBe(true)
    expect(further.element.labels![0]!.textContent).toBe('Watchlist (12345678), name not loaded')
    expect(wrapper.text()).toContain('Only the 1000 newest watchlists are listed.')
    expect(wrapper.text()).not.toContain('Clear the deleted watchlists')
  })

  it('adds and removes', async () => {
    mockGET.mockResolvedValue(page(['a', 'b']))
    await mountPicker(['a'])
    await box('b').setValue(true)
    expect(selected()).toEqual(['a', 'b'])
    await box('a').setValue(false)
    expect(selected()).toEqual(['b'])
  })

  it('keeps a deleted watchlist until it is unchecked', async () => {
    mockGET.mockResolvedValue(page(['a']))
    await mountPicker(['gone', 'a'])
    expect(box('gone').element.checked).toBe(true)
    expect(box('gone').element.labels![0]!.textContent).toContain('Deleted watchlist')
    expect(selected()).toEqual(['gone', 'a'])
    expect(wrapper.text()).toContain('Clear the deleted watchlists')

    box('gone').element.focus()
    await box('gone').setValue(false)
    expect(selected()).toEqual(['a'])
    expect(wrapper.text()).not.toContain('Clear the deleted watchlists')
    // The row stays, so focus does.
    expect(document.activeElement).toBe(box('gone').element)
  })

  it('keeps the selection when a page fails to load, and loads again on request', async () => {
    mockGET.mockResolvedValueOnce(page(['a'], 'c1')).mockResolvedValueOnce(problem(500, undefined, 'internal error'))
    await mountPicker(['b'])
    expect(wrapper.get('[role="alert"]').text()).toContain('selection stays as it is')
    expect(wrapper.find('input').exists()).toBe(false)
    expect(selected()).toEqual(['b'])

    mockGET.mockResolvedValueOnce(page(['a', 'b']))
    await wrapper.get('[data-testid="retry"]').trigger('click')
    await flushPromises()
    expect(box('b').element.checked).toBe(true)
  })

  // What holds the picker can give it the selection that the server has by now.
  it('lists a watchlist that is selected from outside, by its name or as deleted', async () => {
    mockGET.mockResolvedValue(page(['a']))
    await mountPicker(['a'])
    mockGET.mockResolvedValue(page(['a', 'made-since']))
    await wrapper.setProps({ modelValue: ['a', 'made-since', 'gone'] } as never)
    await flushPromises()
    expect(box('made-since').element.labels![0]!.textContent).toContain('List made-since')
    expect(box('gone').element.labels![0]!.textContent).toContain('Deleted watchlist')
    expect(box('gone').element.checked).toBe(true)
  })

  it('loads the watchlists again when the selection is refused, so that a deleted one shows', async () => {
    mockGET.mockResolvedValue(page(['a', 'b']))
    await mountPicker(['a', 'b'])
    expect(box('b').attributes('aria-invalid')).toBeUndefined()

    mockGET.mockResolvedValue(page(['a']))
    await wrapper.setProps({ error: 'one or more not found' } as never)
    expect(box('b').attributes('aria-invalid')).toBe('true')
    await flushPromises()
    expect(box('b').element.labels![0]!.textContent).toContain('Deleted watchlist')
    expect(selected()).toEqual(['a', 'b'])
    expect(wrapper.text()).toContain('Clear the deleted watchlists.')
  })

  it('says when there is none', async () => {
    mockGET.mockResolvedValue(page([]))
    await mountPicker([])
    expect(wrapper.text()).toContain('This organization has no watchlists.')
  })

  it('shows an error of the selection and describes the group with it', async () => {
    mockGET.mockResolvedValue(page(['a']))
    await mountPicker(['a'], { error: 'one or more not found' })
    const described = wrapper.get('fieldset').attributes('aria-describedby')!.split(' ')
    expect(described.map((id) => document.getElementById(id)!.textContent).join(' ')).toContain('one or more not found')
  })
})
