// ABOUTME: Mounts a page through the app's own routes, as a user who holds one role in two orgs.
// ABOUTME: A navigation or an org switch in a spec then runs as it does in the app.

import { mount, flushPromises } from '@vue/test-utils'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import UnsavedChangesDialog from '@/components/UnsavedChangesDialog.vue'
import { unsavedChangesGuard } from '@/composables/useUnsavedChanges'
import { routes } from '@/router'
import { useAuthStore } from '@/stores/auth'
import { clickTestId } from './dom'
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
  router.beforeEach(unsavedChangesGuard)
  // The page, and beside it the question that the app asks before unsaved changes are lost.
  const App = () => [h(RouterView), h(UnsavedChangesDialog)]
  const wrapper = mount(App, { attachTo: document.body, global: { plugins: [router], stubs } })
  await flushPromises()
  return { router, wrapper }
}

/** Goes to another page from a form with unsaved changes, which are given up when the app asks. */
export async function leaveForm(router: Router, to: string) {
  const arrived = router.push(to)
  await flushPromises()
  await clickTestId('confirm-action')
  await arrived
  await flushPromises()
}
