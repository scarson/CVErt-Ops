// ABOUTME: Tests for checking a query with the server while it is edited.
// ABOUTME: Covers the delay, overtaken and aborted requests, and the difference between an invalid query and a failed check.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { nextTick, ref, shallowRef } from 'vue'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import type { RuleQuery } from '@/lib/alertRules/draft'
import { PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({ default: { POST: (...args: unknown[]) => mockPOST(...args) } }))

import { useQueryValidation } from '../useQueryValidation'

const PATH = '/orgs/{org_id}/alert-rules/validate'
const severity = (value: string): RuleQuery => ({
  logic: 'and',
  conditions: [{ field: 'severity', operator: 'eq', value }],
})

function verdict(errors: { index: number; message: string }[] = [], warnings: typeof errors = []) {
  const entries = (list: typeof errors, level: string) =>
    list.map((e) => ({ field: '', severity: level, ...e }))
  return ok({
    valid: errors.length === 0,
    errors: entries(errors, 'error'),
    warnings: entries(warnings, 'warning'),
    is_epss_only: false,
    has_epss_condition: false,
  })
}

interface Held {
  body: unknown
  signal: AbortSignal
  resolve: (result: unknown) => Promise<unknown>
  reject: () => Promise<unknown>
}

function holdRequests(): Held[] {
  const held: Held[] = []
  mockPOST.mockImplementation((_path, options) => {
    const { body, signal } = options as { body: unknown; signal: AbortSignal }
    return new Promise((resolve, reject) =>
      held.push({
        body,
        signal,
        resolve: (result) => (resolve(result), flushPromises()),
        reject: () => (reject(new Error('Network error')), flushPromises()),
      }),
    )
  })
  return held
}

let wrapper: VueWrapper
const query = shallowRef<RuleQuery | null>(null)
const watchlistIds = ref<string[]>([])

function use() {
  let validation!: ReturnType<typeof useQueryValidation>
  wrapper = mount({
    setup() {
      validation = useQueryValidation(query, watchlistIds)
      return () => null
    },
  })
  return validation
}

async function set(value: RuleQuery | null) {
  query.value = value
  await nextTick()
}

async function pause(ms = 500) {
  await vi.advanceTimersByTimeAsync(ms)
}

describe('useQueryValidation', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    localStorage.clear()
    mockPOST.mockReset()
    query.value = null
    watchlistIds.value = []
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg(), makeOrg({ org_id: 'org-2' })] })
    auth.setActiveOrg('org-1')
  })

  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
  })

  it('sends the query it starts with, half a second later', async () => {
    mockPOST.mockResolvedValue(verdict())
    query.value = severity('high')
    watchlistIds.value = ['wl-1']
    const { state } = use()
    expect(state.value).toBe('checking')

    await pause(499)
    expect(mockPOST).not.toHaveBeenCalled()
    await pause(1)

    expect(mockPOST).toHaveBeenCalledExactlyOnceWith(PATH, {
      params: { path: { org_id: 'org-1' } },
      body: { ...severity('high'), watchlist_ids: ['wl-1'] },
      signal: expect.any(AbortSignal),
    })
    expect(state.value).toBe('checked')
  })

  it('sends nothing for null', async () => {
    const { state } = use()
    await pause(5000)
    expect(mockPOST).not.toHaveBeenCalled()
    expect(state.value).toBe('idle')
  })

  it('gives the errors and warnings of an invalid query with their places', async () => {
    mockPOST.mockResolvedValue(
      verdict([{ index: -1, message: 'needs narrowing' }, { index: 1, message: 'bad regex' }], [{ index: 0, message: 'slow' }]),
    )
    query.value = severity('high')
    const { errors, warnings, checkedQuery } = use()
    await pause()

    expect(errors.value).toEqual([{ index: -1, message: 'needs narrowing' }, { index: 1, message: 'bad regex' }])
    expect(warnings.value).toEqual([{ index: 0, message: 'slow' }])
    expect(checkedQuery.value).toBe(query.value)
  })

  it('sends one request for two quick changes', async () => {
    mockPOST.mockResolvedValue(verdict())
    use()
    await set(severity('high'))
    await pause(400)
    await set(severity('low'))
    await pause(400)
    expect(mockPOST).not.toHaveBeenCalled()
    await pause(100)

    expect(mockPOST).toHaveBeenCalledTimes(1)
    expect(mockPOST.mock.calls[0]![1]).toMatchObject({ body: severity('low') })
  })

  it('checks again when the watchlists change', async () => {
    mockPOST.mockResolvedValue(verdict())
    query.value = severity('high')
    use()
    await pause()
    watchlistIds.value = ['wl-2']
    await nextTick()
    await pause()

    expect(mockPOST).toHaveBeenCalledTimes(2)
    expect(mockPOST.mock.calls[1]![1]).toMatchObject({ body: { watchlist_ids: ['wl-2'] } })
  })

  it('does not check an equal query again, and names the latest one as checked', async () => {
    mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'bad' }]))
    query.value = severity('high')
    const { checkedQuery, errors, state } = use()
    await pause()
    const equal = severity('high')
    await set(equal)
    await pause()

    expect(mockPOST).toHaveBeenCalledTimes(1)
    expect(checkedQuery.value).toBe(equal)
    expect(errors.value).toHaveLength(1)
    expect(state.value).toBe('checked')
  })

  it('aborts the older request and drops its late answer', async () => {
    const held = holdRequests()
    query.value = severity('high')
    const { errors, state } = use()
    await pause()
    await set(severity('low'))
    expect(held[0]!.signal.aborted).toBe(true)
    await pause()

    await held[1]!.resolve(verdict([{ index: 0, message: 'of the newer' }]))
    await held[0]!.resolve(verdict([{ index: 0, message: 'of the older' }]))

    expect(errors.value).toEqual([{ index: 0, message: 'of the newer' }])
    expect(state.value).toBe('checked')
  })

  it('keeps the last messages while the query is unfinished, and drops an answer on its way', async () => {
    const held = holdRequests()
    query.value = severity('high')
    const { errors, state } = use()
    await pause()
    await held[0]!.resolve(verdict([{ index: 0, message: 'bad' }]))
    await set(severity('low'))
    await pause()
    await set(null)
    await held[1]!.resolve(verdict())

    expect(state.value).toBe('idle')
    expect(errors.value).toEqual([{ index: 0, message: 'bad' }])
  })

  it('checks a query again after an unfinished one in between', async () => {
    const held = holdRequests()
    query.value = severity('high')
    const { state } = use()
    await pause()
    await set(null)
    await set(severity('high'))
    await pause()

    expect(held).toHaveLength(2)
    await held[1]!.resolve(verdict())
    expect(state.value).toBe('checked')
  })

  it('reads a 422 as errors at their places', async () => {
    mockPOST.mockResolvedValue(
      problem(422, undefined, 'validation failed', {
        errors: [
          { location: 'body.conditions[2].value', message: 'not readable' },
          { location: 'body.conditions', message: 'as a whole' },
        ],
      }),
    )
    query.value = severity('high')
    const { errors, state } = use()
    await pause()

    expect(errors.value).toEqual([{ index: 2, message: 'not readable' }, { index: -1, message: 'as a whole' }])
    expect(state.value).toBe('checked')
  })

  it.each([
    ['a refusal for too many requests', () => mockPOST.mockResolvedValue(problem(429, PROBLEM_RATE_LIMITED, 'rate limit exceeded'))],
    ['a 422 about something else', () => mockPOST.mockResolvedValue(problem(422, undefined, 'x', { errors: [{ location: 'body.watchlist_ids', message: 'x' }] }))],
    ['a request that rejects', () => mockPOST.mockRejectedValue(new Error('Network error'))],
  ])('reports %s as a failed check without errors', async (_name, answer) => {
    mockPOST.mockResolvedValueOnce(verdict([{ index: 0, message: 'bad' }]))
    query.value = severity('high')
    const { errors, state } = use()
    await pause()
    expect(errors.value).toHaveLength(1)

    answer()
    await set(severity('low'))
    await pause()

    expect(state.value).toBe('failed')
    expect(errors.value).toEqual([])
  })

  it('checks an equal query again after a failed check', async () => {
    mockPOST.mockResolvedValueOnce(problem(429, PROBLEM_RATE_LIMITED, 'x')).mockResolvedValueOnce(verdict())
    query.value = severity('high')
    const { state } = use()
    await pause()
    await set(severity('high'))
    await pause()

    expect(mockPOST).toHaveBeenCalledTimes(2)
    expect(state.value).toBe('checked')
  })

  it('checks again in the org that becomes active, and drops the answer of the one before', async () => {
    const held = holdRequests()
    query.value = severity('high')
    const { errors, state } = use()
    await pause()
    useAuthStore().setActiveOrg('org-2')
    await nextTick()
    expect(held[0]!.signal.aborted).toBe(true)
    await held[0]!.resolve(verdict([{ index: 0, message: 'of the org before' }]))
    expect(errors.value).toEqual([])
    expect(state.value).toBe('checking')
    await pause()

    expect(mockPOST.mock.calls.map((call) => call[1])).toMatchObject([
      { params: { path: { org_id: 'org-1' } } },
      { params: { path: { org_id: 'org-2' } } },
    ])
    await held[1]!.resolve(verdict([{ index: 0, message: 'of the active org' }]))
    expect(errors.value).toEqual([{ index: 0, message: 'of the active org' }])
  })

  it('sends one request, to the active org, when the org changes before the first', async () => {
    mockPOST.mockResolvedValue(verdict())
    query.value = severity('high')
    use()
    await pause(400)
    useAuthStore().setActiveOrg('org-2')
    await nextTick()
    await pause(499)
    expect(mockPOST).not.toHaveBeenCalled()
    await pause(1)
    expect(mockPOST.mock.calls.map((call) => call[1])).toMatchObject([{ params: { path: { org_id: 'org-2' } } }])
  })

  it('waits for an active org', async () => {
    mockPOST.mockResolvedValue(verdict())
    const auth = useAuthStore()
    auth.activeOrgId = null
    query.value = severity('high')
    const { state } = use()
    await pause()
    expect(state.value).toBe('idle')
    auth.activeOrgId = 'org-1'
    await nextTick()
    await pause()
    expect(mockPOST).toHaveBeenCalledTimes(1)
    expect(state.value).toBe('checked')
  })

  it('stops when the page is left', async () => {
    const held = holdRequests()
    query.value = severity('high')
    use()
    await pause()
    wrapper.unmount()
    expect(held[0]!.signal.aborted).toBe(true)
  })

  it('does not send after the page is left', async () => {
    query.value = severity('high')
    use()
    wrapper.unmount()
    await pause()
    expect(mockPOST).not.toHaveBeenCalled()
  })
})
