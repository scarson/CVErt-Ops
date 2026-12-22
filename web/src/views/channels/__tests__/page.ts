// ABOUTME: Mounts a channel page through the app's own routes, as a user who holds one role in two orgs.
// ABOUTME: A navigation or an org switch in a spec then runs as it does in the app.

import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { routes } from '@/router'
import { useAuthStore } from '@/stores/auth'
import { makeOrg, makeUser } from '@/__tests__/fixtures'
// The routes load these on demand, which on a busy machine can take longer than a test may.
import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'

export function signIn(role: string) {
  setActivePinia(createPinia())
  localStorage.clear()
  const auth = useAuthStore()
  auth.user = makeUser({ orgs: [makeOrg({ role }), makeOrg({ org_id: 'org-2', role })] })
  auth.setActiveOrg('org-1')
  return auth
}

export async function mountAt(url: string) {
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(url)
  const wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [router] } })
  await flushPromises()
  return { router, wrapper }
}
