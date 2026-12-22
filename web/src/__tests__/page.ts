// ABOUTME: Mounts a page through the app's own routes, as a user who holds one role in two orgs.
// ABOUTME: A navigation or an org switch in a spec then runs as it does in the app.

import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { routes } from '@/router'
import { useAuthStore } from '@/stores/auth'
import { makeOrg, makeUser } from './fixtures'

/** `org` overrides the active org, which is the first of the two. */
export function signIn(role: string, org: Parameters<typeof makeOrg>[0] = {}) {
  setActivePinia(createPinia())
  localStorage.clear()
  const auth = useAuthStore()
  auth.user = makeUser({ orgs: [makeOrg({ role, ...org }), makeOrg({ org_id: 'org-2', role })] })
  auth.setActiveOrg('org-1')
  return auth
}

/**
 * The routes load views on demand, which can take longer than a test may: import them in the spec.
 * `stubs` names components to leave out, such as the rows of a long list.
 */
export async function mountAt(url: string, stubs: Record<string, boolean> = {}) {
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(url)
  const wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [router], stubs } })
  await flushPromises()
  return { router, wrapper }
}
