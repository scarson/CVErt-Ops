// ABOUTME: Tests for the authenticated sidebar navigation components.
// ABOUTME: Covers AppSidebar nav links, OrgSwitcher org display, and UserMenu display and logout.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { effectScope } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { answerUnsavedChanges, isAskingAboutChanges, useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { makeOrg, makeUser } from '@/__tests__/fixtures'

const mockPush = vi.fn<(...args: unknown[]) => unknown>()
let currentPath = '/cves'

// Mock vue-router
vi.mock('vue-router', async () => ({
  useRoute: vi.fn<() => unknown>(() => ({ path: currentPath })),
  useRouter: vi.fn<() => unknown>(() => ({ push: mockPush })),
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

// Mock API client (needed by auth store)
vi.mock('@/lib/api/client', () => ({
  default: {
    GET: vi.fn<(...args: unknown[]) => unknown>(),
    POST: vi.fn<(...args: unknown[]) => unknown>(),
  },
}))

// Areas with one entry for everyone and entries for some roles.
vi.mock('@/router/areas', () => {
  const icon = { template: '<svg />' }
  return {
    orgAreas: [
      { routes: [], main: [{ label: 'Alert Rules', to: '/alert-rules', icon }], settings: [] },
      {
        routes: [],
        main: [],
        settings: [
          { label: 'Single Sign-On', to: '/settings/sso', icon, minRole: 'owner' },
          { label: 'SCIM Provisioning', to: '/settings/scim', icon, minRole: 'admin' },
        ],
      },
    ],
  }
})

const mockToastError = vi.fn<(message: string) => unknown>()

vi.mock('vue-sonner', () => ({
  toast: { error: (message: string) => mockToastError(message) },
}))

import client from '@/lib/api/client'
import AppSidebar from '@/components/AppSidebar.vue'
import OrgSwitcher from '@/components/OrgSwitcher.vue'
import UserMenu from '@/components/UserMenu.vue'

// Renders the dropdown contents inline so the logout item can be clicked without
// driving the menu's open/close interaction.
const dropdownStubs = {
  DropdownMenuContent: { template: '<div><slot /></div>' },
  DropdownMenuItem: {
    emits: ['click'],
    template: '<button data-testid="menu-item" @click="$emit(\'click\')"><slot /></button>',
  },
}

function seedAuthStore() {
  const auth = useAuthStore()
  auth.user = samCarter()
  auth.setActiveOrg('org-1')
  return auth
}

// A member of two orgs.
function samCarter() {
  return makeUser({
    email: 'sam@example.com',
    display_name: 'Sam Carter',
    orgs: [
      makeOrg({ name: 'Acme Corp', role: 'owner' }),
      makeOrg({ org_id: 'org-2', name: 'Globex Inc', role: 'member' }),
    ],
  })
}

describe('AppSidebar', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    currentPath = '/cves'
  })

  describe('navigation links', () => {
    it('renders all main navigation links', async () => {
      seedAuthStore()
      const wrapper = mount(AppSidebar)

      const text = wrapper.text()
      expect(text).toContain('CVE Search')
      expect(text).toContain('Watchlists')
    })

    it('renders settings navigation links', async () => {
      seedAuthStore()
      const wrapper = mount(AppSidebar)

      const text = wrapper.text()
      expect(text).toContain('Members')
      expect(text).toContain('Groups')
    })

    it('renders admin navigation links for site admins', async () => {
      const auth = seedAuthStore()
      auth.user!.is_site_admin = true
      const wrapper = mount(AppSidebar)

      const text = wrapper.text()
      expect(text).toContain('Feed Status')
      expect(text).toContain('Dashboard')
      expect(text).toContain('Audit Log')
    })

    it('hides admin navigation links for non-admins', async () => {
      seedAuthStore()
      const wrapper = mount(AppSidebar)

      const text = wrapper.text()
      expect(text).not.toContain('Audit Log')
    })

    it('links point to correct routes', async () => {
      const auth = seedAuthStore()
      auth.user!.is_site_admin = true
      const wrapper = mount(AppSidebar)

      const links = wrapper.findAll('a')
      const hrefs = links.map((l) => l.attributes('href'))
      expect(hrefs).toContain('/cves')
      expect(hrefs).toContain('/watchlists')
      expect(hrefs).toContain('/settings/members')
      expect(hrefs).toContain('/settings/groups')
      expect(hrefs).toContain('/admin/feeds')
    })
  })

  describe('area entries', () => {
    function hrefsAs(role: string) {
      const auth = useAuthStore()
      auth.user = makeUser({ orgs: [makeOrg({ role })] })
      auth.setActiveOrg('org-1')
      return mount(AppSidebar)
        .findAll('a')
        .map((a) => a.attributes('href'))
    }

    it('follow the entries of their section', () => {
      expect(hrefsAs('owner')).toEqual([
        '/cves',
        '/watchlists',
        '/alert-rules',
        '/settings/members',
        '/settings/groups',
        '/settings/sso',
        '/settings/scim',
      ])
    })

    it.each([
      ['admin', false, true],
      ['member', false, false],
      ['viewer', false, false],
    ])('are shown to %s only when the role reaches them', (role, sso, scim) => {
      const hrefs = hrefsAs(role)

      expect(hrefs).toContain('/alert-rules')
      expect(hrefs.includes('/settings/sso')).toBe(sso)
      expect(hrefs.includes('/settings/scim')).toBe(scim)
    })
  })

  describe('active entry', () => {
    it.each([
      ['/watchlists', ['/watchlists']],
      ['/watchlists/w1', ['/watchlists']],
      ['/settings/sso', ['/settings/sso']],
      ['/settings/sso-other', []],
      ['/admin/users', ['/admin/users']],
    ])('at %s is %o', (path, expected) => {
      currentPath = path
      const auth = seedAuthStore()
      auth.user!.is_site_admin = true
      const wrapper = mount(AppSidebar)

      const current = wrapper.findAll('a[aria-current="page"]').map((a) => a.attributes('href'))
      expect(current).toEqual(expected)
    })
  })
})

describe('OrgSwitcher', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
  })

  it('shows active org name', async () => {
    seedAuthStore()
    const wrapper = mount(OrgSwitcher)

    expect(wrapper.text()).toContain('Acme Corp')
  })

  it('shows placeholder when no active org', async () => {
    const auth = useAuthStore()
    auth.user = samCarter()
    // No active org set

    const wrapper = mount(OrgSwitcher)

    expect(wrapper.text()).toContain('Select org')
  })

  it('marks a suspended org in the trigger and the list', async () => {
    const auth = seedAuthStore()
    auth.user!.orgs = [
      makeOrg({ name: 'Acme Corp', role: 'owner', suspended: true }),
      makeOrg({ org_id: 'org-2', name: 'Globex Inc', role: 'member' }),
    ]

    const wrapper = mount(OrgSwitcher, { global: { stubs: dropdownStubs } })

    expect(wrapper.get('[data-testid="org-switcher-trigger"]').text()).toContain('Suspended')
    const items = wrapper.findAll('[data-testid="menu-item"]')
    expect(items[0]!.text()).toContain('Suspended')
    expect(items[1]!.text()).not.toContain('Suspended')
  })

  describe('while a form has unsaved changes', () => {
    let page: ReturnType<typeof effectScope>

    async function choose(index: number) {
      const auth = seedAuthStore()
      auth.user!.orgs = [makeOrg({ name: 'Acme Corp' }), makeOrg({ org_id: 'org-2', name: 'Globex Inc' })]
      page = effectScope()
      page.run(() => useUnsavedChanges(() => true))
      const wrapper = mount(OrgSwitcher, { global: { stubs: dropdownStubs } })
      await wrapper.findAll('[data-testid="menu-item"]')[index]!.trigger('click')
      return auth
    }
    afterEach(() => page.stop())

    it.each([
      [true, 'org-2'],
      [false, 'org-1'],
    ])('asks first, and with the answer %s has %s open', async (leave, org) => {
      const auth = await choose(1)
      expect(isAskingAboutChanges.value).toBe(true)
      expect(auth.activeOrgId).toBe('org-1')
      answerUnsavedChanges(leave)
      await flushPromises()
      expect(auth.activeOrgId).toBe(org)
    })

    it('opens none when the session has ended before the answer', async () => {
      const auth = await choose(1)
      auth.clearAuth()
      answerUnsavedChanges(true)
      await flushPromises()
      expect(auth.activeOrgId).toBeNull()
      expect(localStorage.getItem('activeOrgId')).toBeNull()
    })

    it('asks nothing when the organization on screen is chosen', async () => {
      await choose(0)
      expect(isAskingAboutChanges.value).toBe(false)
    })
  })
})

// Finds a user menu item by its label.
function menuItem(wrapper: ReturnType<typeof mount>, label: string) {
  const item = wrapper.findAll('[data-testid="menu-item"]').find((b) => b.text().includes(label))
  if (!item) throw new Error(`no menu item labelled ${label}`)
  return item
}

describe('UserMenu', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
  })

  it('shows user display name', async () => {
    seedAuthStore()
    const wrapper = mount(UserMenu)

    expect(wrapper.text()).toContain('Sam Carter')
  })

  it('shows user email', async () => {
    seedAuthStore()
    const wrapper = mount(UserMenu)

    expect(wrapper.text()).toContain('sam@example.com')
  })

  it('navigates to login after a successful logout', async () => {
    vi.mocked(client.POST).mockResolvedValue({
      data: undefined,
      error: undefined,
      response: { status: 200 } as Response,
    })
    seedAuthStore()
    const wrapper = mount(UserMenu, { global: { stubs: dropdownStubs } })

    await menuItem(wrapper, 'Log out').trigger('click')
    await flushPromises()

    expect(mockPush).toHaveBeenCalledWith('/login')
    expect(mockToastError).not.toHaveBeenCalled()
  })

  it('shows an error and stays logged in when logout fails', async () => {
    vi.mocked(client.POST).mockResolvedValue({
      data: undefined,
      error: {
        type: 'about:blank',
        status: 503,
        detail: 'Could not reach the server. Check your connection and try again.',
      },
      response: { status: 503 } as Response,
    })
    const auth = seedAuthStore()
    const wrapper = mount(UserMenu, { global: { stubs: dropdownStubs } })

    await menuItem(wrapper, 'Log out').trigger('click')
    await flushPromises()

    expect(mockPush).not.toHaveBeenCalled()
    expect(mockToastError).toHaveBeenCalledWith(
      'Could not reach the server. Check your connection and try again.',
    )
    expect(auth.isAuthenticated).toBe(true)
  })

  it('navigates to the account page', async () => {
    seedAuthStore()
    const { default: UserMenu } = await import('@/components/UserMenu.vue')
    const wrapper = mount(UserMenu, { global: { stubs: dropdownStubs } })

    await menuItem(wrapper, 'Account').trigger('click')

    expect(mockPush).toHaveBeenCalledWith({ name: 'account' })
  })
})
