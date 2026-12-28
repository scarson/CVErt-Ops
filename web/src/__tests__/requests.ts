// ABOUTME: Holds a mocked client method's org requests open until a spec answers each one.
// ABOUTME: Lets a spec choose the order in which responses for different orgs arrive.

import { flushPromises } from '@vue/test-utils'

interface HeldRequest {
  path: string
  orgId: string
  resolve: (result: unknown) => void
  reject: (reason: Error) => void
}

interface MockedMethod {
  mockImplementation: (implementation: (...args: unknown[]) => unknown) => unknown
}

export function holdOrgRequests(method: MockedMethod) {
  const held: HeldRequest[] = []
  method.mockImplementation((...args) => {
    const [path, options] = args as [string, { params: { path: { org_id: string } } }]
    return new Promise((resolve, reject) => {
      held.push({ path, orgId: options.params.path.org_id, resolve, reject })
    })
  })

  // Takes the oldest open request for the path and org; none open is a spec error.
  function take(path: string, orgId: string): HeldRequest {
    const index = held.findIndex((r) => r.path === path && r.orgId === orgId)
    if (index === -1) throw new Error(`no open request for ${path} in org ${orgId}`)
    return held.splice(index, 1)[0]!
  }

  return {
    async answer(path: string, orgId: string, result: unknown) {
      take(path, orgId).resolve(result)
      await flushPromises()
    },
    async fail(path: string, orgId: string) {
      take(path, orgId).reject(new Error('Network error'))
      await flushPromises()
    },
  }
}
