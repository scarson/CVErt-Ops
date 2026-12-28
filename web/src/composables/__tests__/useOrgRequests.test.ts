// ABOUTME: Tests for the composable that ties a view's requests to the org it shows.
// ABOUTME: Covers when loads run and when a load or a row action stops being current.

import { describe, it, expect, beforeEach } from 'vitest'
import { defineComponent } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { useOrgRequests } from '@/composables/useOrgRequests'

const ORG_A_ID = '00000000-0000-0000-0000-000000000001'
const ORG_B_ID = '00000000-0000-0000-0000-000000000002'

function mountWithComposable() {
  const calls: string[] = []
  let requests!: ReturnType<typeof useOrgRequests>
  mount(
    defineComponent({
      setup() {
        requests = useOrgRequests({
          load: () => calls.push(`load ${requests.shownOrgId.value}`),
          reset: () => calls.push('reset'),
        })
        return () => null
      },
    }),
  )
  return { calls, requests }
}

async function switchOrg(orgId: string | null) {
  useAuthStore().activeOrgId = orgId
  await flushPromises()
}

describe('useOrgRequests', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    useAuthStore().activeOrgId = ORG_A_ID
  })

  it('loads on mount, and resets before it loads the next org', async () => {
    const { calls } = mountWithComposable()
    expect(calls).toEqual([`load ${ORG_A_ID}`])

    await switchOrg(ORG_B_ID)

    expect(calls).toEqual([`load ${ORG_A_ID}`, 'reset', `load ${ORG_B_ID}`])
  })

  it('resets without loading when sign-out clears the active org', async () => {
    const { calls } = mountWithComposable()

    await switchOrg(null)

    expect(calls).toEqual([`load ${ORG_A_ID}`, 'reset'])
  })

  it('ends a load when a later one starts, and keeps row actions current', () => {
    const { requests } = mountWithComposable()
    const first = requests.startLoad()
    const action = requests.startAction()
    const second = requests.startLoad()

    expect(first.isCurrent()).toBe(false)
    expect(second.isCurrent()).toBe(true)
    expect(action.isCurrent()).toBe(true)
  })

  it('ends requests of an earlier visit to the org the view shows again', async () => {
    const { requests } = mountWithComposable()
    const load = requests.startLoad()
    const action = requests.startAction()

    await switchOrg(ORG_B_ID)
    await switchOrg(ORG_A_ID)

    expect(load.isCurrent()).toBe(false)
    expect(action.isCurrent()).toBe(false)
    expect(requests.startAction()).toMatchObject({ orgId: ORG_A_ID })
  })
})
