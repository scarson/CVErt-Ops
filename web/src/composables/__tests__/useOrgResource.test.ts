// ABOUTME: Tests for loading org data and classifying the outcome.
// ABOUTME: Covers each status, overtaken responses, refreshes, role checks and org switches.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { useOrgResource, type ApiResult } from '@/composables/useOrgResource'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_RATE_LIMITED, PROBLEM_TIER_LIMIT } from '@/lib/api/problems'
import { makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'

vi.mock('@/lib/api/client', () => ({ default: {} }))

type Load = (orgId: string, signal: AbortSignal) => Promise<ApiResult<string>> | null
type Options = Parameters<typeof useOrgResource>[1]

interface HeldLoad {
  orgId: string
  signal: AbortSignal
  resolve: (result: ApiResult<string>) => void
  reject: (reason: unknown) => void
}

// A load that stays open until the test settles it.
function heldLoads() {
  const held: HeldLoad[] = []
  const load: Load = (orgId, signal) =>
    new Promise((resolve, reject) => held.push({ orgId, signal, resolve, reject }))
  return { held, load }
}

let wrapper: VueWrapper

function use(load: Load, options: Partial<Options> = {}) {
  let resource!: ReturnType<typeof useOrgResource<string>>
  wrapper = mount({
    setup() {
      resource = useOrgResource(load, { fallback: 'Failed to load.', ...options })
      return () => null
    },
  })
  return resource
}

describe('useOrgResource', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    const auth = useAuthStore()
    auth.user = makeUser({
      orgs: [makeOrg({ role: 'admin' }), makeOrg({ org_id: 'org-2', role: 'owner' })],
    })
    auth.setActiveOrg('org-1')
  })

  afterEach(() => {
    wrapper.unmount()
  })

  describe('first load', () => {
    it('loads once on creation for the active org', async () => {
      const load = vi.fn<Load>().mockResolvedValue(ok('rows'))
      const { data, status, message } = use(load)
      expect(status.value).toBe('loading')
      expect(data.value).toBeNull()

      await flushPromises()

      expect(load).toHaveBeenCalledTimes(1)
      expect(load.mock.calls[0]![0]).toBe('org-1')
      expect(status.value).toBe('ready')
      expect(data.value).toBe('rows')
      expect(message.value).toBe('')
    })

    it.each([
      ['a 404', problem(404, undefined, 'not found'), 'notFound', 'It may have been deleted, or it belongs to another organization.'],
      ['a suspended org', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.'), 'suspended', 'This organization is suspended.'],
      ['a tier limit', problem(403, PROBLEM_TIER_LIMIT, 'SSO requires enterprise tier'), 'upgrade', 'SSO requires enterprise tier'],
      ['another 403', problem(403, undefined, 'Your membership in this organization has been deactivated.'), 'forbidden', 'Your membership in this organization has been deactivated.'],
      ['a 429', problem(429, PROBLEM_RATE_LIMITED, 'rate limit exceeded'), 'error', 'rate limit exceeded'],
      ['a 500', problem(500, undefined, 'internal error'), 'error', 'Failed to load.'],
      ['a refusal without a body', { error: undefined, response: { ok: false, status: 502 } as Response }, 'error', 'Failed to load.'],
    ] as const)('classifies %s', async (_name, result, expectedStatus, expectedMessage) => {
      const { data, status, message } = use(async () => result)
      await flushPromises()

      expect(status.value).toBe(expectedStatus)
      expect(message.value).toBe(expectedMessage)
      expect(data.value).toBeNull()
    })

    it('is an error when the load rejects', async () => {
      const { status, message } = use(async () => {
        throw new Error('boom')
      })
      await flushPromises()

      expect(status.value).toBe('error')
      expect(message.value).toBe('Failed to load.')
    })
  })

  describe('reload', () => {
    it('clears the data and shows loading', async () => {
      const { held, load } = heldLoads()
      const { data, status, reload } = use(load)
      held[0]!.resolve(ok('first'))
      await flushPromises()

      const done = reload()
      expect(status.value).toBe('loading')
      expect(data.value).toBeNull()

      held[1]!.resolve(ok('second'))
      await done
      expect(status.value).toBe('ready')
      expect(data.value).toBe('second')
    })

    it('clears the message of an earlier failure', async () => {
      const load = vi.fn<Load>().mockResolvedValueOnce(problem(500, undefined, 'x')).mockResolvedValueOnce(ok('rows'))
      const { message, status, reload } = use(load)
      await flushPromises()
      expect(message.value).not.toBe('')

      await reload()

      expect(status.value).toBe('ready')
      expect(message.value).toBe('')
    })

    it('aborts the load before it and drops its response', async () => {
      const { held, load } = heldLoads()
      const { data, reload } = use(load)
      void reload()
      expect(held[0]!.signal.aborted).toBe(true)
      expect(held[1]!.signal.aborted).toBe(false)

      held[1]!.resolve(ok('second'))
      await flushPromises()
      held[0]!.resolve(ok('first'))
      await flushPromises()

      expect(data.value).toBe('second')
    })

    it('shows no error for a load that rejects because it was aborted', async () => {
      const { held, load } = heldLoads()
      const { status, reload } = use(load)
      void reload()
      held[0]!.reject(new DOMException('aborted', 'AbortError'))
      await flushPromises()

      expect(status.value).toBe('loading')
    })
  })

  describe('refresh', () => {
    async function ready() {
      const { held, load } = heldLoads()
      const resource = use(load)
      held[0]!.resolve(ok('first'))
      await flushPromises()
      return { held, ...resource }
    }

    it('keeps the data on screen until the answer replaces it', async () => {
      const { held, data, status, refresh } = await ready()
      void refresh()
      expect(status.value).toBe('ready')
      expect(data.value).toBe('first')

      held[1]!.resolve(ok('second'))
      await flushPromises()
      expect(data.value).toBe('second')
    })

    it('keeps the data and marks it stale when it fails', async () => {
      const { held, data, status, stale, refresh } = await ready()
      expect(stale.value).toBe(false)
      void refresh()
      held[1]!.resolve(problem(500, undefined, 'internal error'))
      await flushPromises()

      expect(stale.value).toBe(true)
      expect(status.value).toBe('ready')
      expect(data.value).toBe('first')
    })

    it('marks the data stale when it rejects', async () => {
      const { held, data, stale, refresh } = await ready()
      void refresh()
      held[1]!.reject(new Error('boom'))
      await flushPromises()

      expect(stale.value).toBe(true)
      expect(data.value).toBe('first')
    })

    it('is no longer stale after a later one succeeds', async () => {
      const { held, stale, refresh } = await ready()
      void refresh()
      held[1]!.resolve(problem(500, undefined, 'internal error'))
      await flushPromises()
      void refresh()
      held[2]!.resolve(ok('third'))
      await flushPromises()

      expect(stale.value).toBe(false)
    })

    it.each([
      ['notFound', problem(404, undefined, 'not found')],
      ['suspended', problem(403, PROBLEM_ORG_SUSPENDED, 'This organization is suspended.')],
      ['forbidden', problem(403, undefined, 'forbidden')],
    ] as const)('takes the status %s and drops the data', async (expected, result) => {
      const { held, data, status, stale, refresh } = await ready()
      void refresh()
      held[1]!.resolve(result)
      await flushPromises()

      expect(status.value).toBe(expected)
      expect(data.value).toBeNull()
      expect(stale.value).toBe(false)
    })

    it.each([
      ['an answer', ok('first')],
      ['a failure', problem(500, undefined, 'internal error')],
      ['a refusal', problem(404, undefined, 'not found')],
    ])('keeps what a save wrote meanwhile from %s, and loads once more', async (_what, answer) => {
      const { held, data, status, stale, refresh } = await ready()
      let done = false
      void refresh().then(() => (done = true))
      data.value = 'saved'
      held[1]!.resolve(answer)
      await flushPromises()
      expect([data.value, status.value, stale.value]).toEqual(['saved', 'ready', false])
      expect(held).toHaveLength(3)
      expect(done).toBe(false)

      held[2]!.resolve(ok('saved, and more'))
      await flushPromises()
      expect(data.value).toBe('saved, and more')
      expect(held).toHaveLength(3)
      expect(done).toBe(true)
    })

    it('keeps what a save wrote meanwhile when the load breaks off', async () => {
      const { held, data, stale, refresh } = await ready()
      void refresh()
      data.value = 'saved'
      held[1]!.reject(new Error('boom'))
      await flushPromises()
      expect([data.value, stale.value]).toEqual(['saved', false])
      expect(held).toHaveLength(3)
    })

    it('shows a failure when there is no data to keep', async () => {
      const { held, load } = heldLoads()
      const { status, stale, refresh } = use(load)
      void refresh()
      held[1]!.resolve(problem(500, undefined, 'internal error'))
      await flushPromises()

      expect(status.value).toBe('error')
      expect(stale.value).toBe(false)
    })
  })

  describe('minimum role', () => {
    it('is forbidden below the role and sends nothing', async () => {
      const load = vi.fn<Load>().mockResolvedValue(ok('rows'))
      const { status, message, reload, refresh } = use(load, { minRole: 'owner' })
      await reload()
      await refresh()

      expect(status.value).toBe('forbidden')
      expect(message.value).toBe('This page needs the owner role or higher.')
      expect(load).not.toHaveBeenCalled()
    })

    it('is checked again after an org switch', async () => {
      const load = vi.fn<Load>().mockResolvedValue(ok('rows'))
      const { status } = use(load, { minRole: 'owner' })
      await flushPromises()

      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expect(status.value).toBe('ready')
      expect(load.mock.calls.map(([orgId]) => orgId)).toEqual(['org-2'])
    })
  })

  describe('a load with nothing to ask for, as on the page of a new record', () => {
    it('is ready without data', async () => {
      const { data, status } = use(() => null)
      await flushPromises()

      expect(status.value).toBe('ready')
      expect(data.value).toBeNull()
    })

    it('is suspended in a suspended org', async () => {
      const auth = useAuthStore()
      auth.user = makeUser({ orgs: [makeOrg({ suspended: true })] })
      const { status, message } = use(() => null)
      await flushPromises()

      expect(status.value).toBe('suspended')
      expect(message.value).toBe('This organization is suspended.')
    })

    it('is forbidden below the role', async () => {
      const { status } = use(() => null, { minRole: 'owner' })
      await flushPromises()

      expect(status.value).toBe('forbidden')
    })

    it('replaces the record of a page that goes from editing to a new one', async () => {
      let editing = true
      const { held, load } = heldLoads()
      const { data, status, reload } = use((orgId, signal) => (editing ? load(orgId, signal) : null))
      editing = false
      await reload()
      held[0]!.resolve(ok('record'))
      await flushPromises()

      expect(status.value).toBe('ready')
      expect(data.value).toBeNull()
    })
  })

  describe('org switch', () => {
    it('loads the data of the other org and drops the response for the first', async () => {
      const { held, load } = heldLoads()
      const { data } = use(load)
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      expect(held.map((h) => h.orgId)).toEqual(['org-1', 'org-2'])

      held[1]!.resolve(ok('rows of org-2'))
      held[0]!.resolve(ok('rows of org-1'))
      await flushPromises()

      expect(data.value).toBe('rows of org-2')
    })

    it('drops the data and leaves the load to onOrgChange when given', async () => {
      const load = vi.fn<Load>().mockResolvedValue(ok('rows'))
      const onOrgChange = vi.fn<() => void>()
      const { data, status } = use(load, { onOrgChange })
      await flushPromises()

      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expect(onOrgChange).toHaveBeenCalledTimes(1)
      expect(load).toHaveBeenCalledTimes(1)
      expect(data.value).toBeNull()
      expect(status.value).toBe('loading')
    })

    it('neither loads nor calls onOrgChange when sign-out clears the org', async () => {
      const load = vi.fn<Load>().mockResolvedValue(ok('rows'))
      const onOrgChange = vi.fn<() => void>()
      const { data } = use(load, { onOrgChange })
      await flushPromises()

      useAuthStore().activeOrgId = null
      await flushPromises()

      expect(load).toHaveBeenCalledTimes(1)
      expect(onOrgChange).not.toHaveBeenCalled()
      expect(data.value).toBeNull()
    })
  })

  it('aborts and writes nothing after unmount', async () => {
    const { held, load } = heldLoads()
    const { data, status, reload } = use(load)
    wrapper.unmount()
    expect(held[0]!.signal.aborted).toBe(true)

    held[0]!.resolve(ok('rows'))
    await flushPromises()
    await reload()

    expect(status.value).toBe('loading')
    expect(data.value).toBeNull()
    expect(held).toHaveLength(1)
  })
})
