// ABOUTME: Tests what pages and a dialog say when the session has ended, over the real API client.
// ABOUTME: Covers that nothing typed is lost, and that a sign-in in another tab lets the save go through.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from './apiServer'
import { cleanupPortals, clickTestId, findTestId, getInput, setInputValue } from './dom'
import {
  makeDelivery,
  makeGroup,
  makeInvitation,
  makeMember,
  makeWatchlist,
  makeWatchlistItem,
} from './fixtures'
import { mountAt, signIn } from './page'
import { Select } from '@/components/ui/select'

// Imported here so that loading them does not count against a test's time.
import '@/views/CveDetailView.vue'
import '@/views/CveSearchView.vue'
import '@/views/GroupsView.vue'
import MembersView from '@/views/MembersView.vue'
import '@/views/WatchlistDetailView.vue'
import '@/views/WatchlistListView.vue'
import '@/views/admin/AdminAuditLogView.vue'
import '@/views/admin/AdminDashboardView.vue'
import '@/views/admin/AdminDeliveriesView.vue'
import '@/views/admin/AdminFeedsView.vue'
import '@/views/admin/AdminOrgsView.vue'
import '@/views/admin/AdminSystemView.vue'
import '@/views/admin/AdminUsersView.vue'

const toastError = vi.hoisted(() => vi.fn<(message: string) => void>())
vi.mock('vue-sonner', () => ({ toast: { error: toastError, success: () => {}, info: () => {} } }))

const GROUPS = '/orgs/org-1/groups'
const TEXT =
  'Your session has ended or could not be renewed. Reload the page to sign in again. To keep what you entered here, sign in in another tab instead, then try again.'

let wrapper: VueWrapper
let sessionEnded: boolean

// The server refuses everything once the session has ended, also to renew it.
const whileSignedIn = (answer: () => Response) => () => (sessionEnded ? problemResponse(401, 'unauthorized') : answer())

describe('a session that has ended', () => {
  beforeEach(async () => {
    resetApiServer()
    sessionEnded = false
    respondTo(`GET ${GROUPS}`, whileSignedIn(() => json({ items: [] })))
    respondTo(`POST ${GROUPS}`, whileSignedIn(() => json(makeGroup({ name: 'Platform' }), 201)))
    respondTo('POST /auth/refresh', whileSignedIn(() => json({})))
    signIn('admin')
    ;({ wrapper } = await mountAt('/settings/groups'))
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it('is told in plain words in a dialog, which keeps the input until the user has signed in elsewhere', async () => {
    await clickTestId('new-group-btn')
    await flushPromises()
    await setInputValue('group-name-input', 'Platform')
    sessionEnded = true
    await clickTestId('group-submit-btn')
    await expect.poll(() => findTestId('group-error')?.textContent?.trim()).toBe(TEXT)
    expect(getInput('group-name-input').value).toBe('Platform')
    // Refused, not lost: nothing may have been created, so there is nothing to look for in the list.
    expect(requestsTo(`GET ${GROUPS}`)).toHaveLength(1)

    sessionEnded = false
    await clickTestId('group-submit-btn')
    await expect.poll(() => wrapper.find('tbody').exists() && wrapper.get('tbody').text()).toContain('Platform')
    expect(findTestId('group-name-input')).toBeNull()
  })
})

const ORG = '/orgs/org-1'
const refuse = () => problemResponse(401, 'unauthorized')

// The errors on the page and in the dialogs over it.
const alerts = () => [...document.querySelectorAll('[role="alert"]')].map((e) => e.textContent?.trim())

describe('a page after the session has ended', () => {
  beforeEach(() => {
    resetApiServer()
    toastError.mockReset()
    respondTo('POST /auth/refresh', refuse)
    respondTo('GET /auth/me', refuse)
    signIn('admin').user!.is_site_admin = true
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it.each([
    ['/cves', ['/cves']],
    ['/cves/CVE-2024-1', ['/cves/CVE-2024-1', '/cves/CVE-2024-1/sources', '/cves/CVE-2024-1/fix-status']],
    ['/watchlists', [`${ORG}/watchlists`]],
    ['/watchlists/wl-001', [`${ORG}/watchlists/wl-001`]],
    ['/settings/members', [`${ORG}/members`]],
    ['/settings/groups', [`${ORG}/groups`]],
    ['/admin/dashboard', ['/admin/orgs', '/admin/users', '/admin/feeds', '/admin/deliveries']],
    ['/admin/orgs', ['/admin/orgs']],
    ['/admin/users', ['/admin/users']],
    ['/admin/feeds', ['/admin/feeds']],
    ['/admin/deliveries', ['/admin/deliveries']],
    ['/admin/audit-log', ['/admin/audit-log']],
    ['/admin/system', ['/admin/version', '/admin/doctor', '/admin/config']],
  ])('says so in place of its data: %s', async (path, routes) => {
    for (const route of routes) respondTo(`GET ${route}`, refuse)
    ;({ wrapper } = await mountAt(path))

    await expect.poll(() => new Set(alerts())).toEqual(new Set([TEXT]))
  })

  // The page shows its data, and the next request finds that the session has ended.
  const page = (path: string, data: Record<string, unknown>, refused: string, act: () => Promise<unknown> | unknown) =>
    [`${path}, ${refused}`, { path, data, refused, act }] as const

  const clickButton = (text: string) => {
    const button = [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)
    if (!button) throw new Error(`no button "${text}"`)
    button.click()
  }
  const inDialog = (open: string, confirm: string) => async () => {
    await clickTestId(open)
    await flushPromises()
    await clickTestId(confirm)
  }
  const membersPage = () => wrapper.findComponent(MembersView).vm

  const list = (...items: unknown[]) => ({ items })
  const more = (...items: unknown[]) => ({ items, next_cursor: 'c2' })
  const members = { [`${ORG}/members`]: list(makeMember()), [`${ORG}/invitations`]: list(makeInvitation()) }
  const group = {
    [`${ORG}/groups`]: list(makeGroup()),
    [`${ORG}/members`]: list(makeMember()),
    [`${ORG}/groups/grp-001/members`]: list(makeMember()),
  }
  const watchlist = {
    [`${ORG}/watchlists/wl-001`]: makeWatchlist(),
    [`${ORG}/watchlists/wl-001/items`]: more(makeWatchlistItem()),
  }

  it.each([
    page('/watchlists', { [`${ORG}/watchlists`]: more(makeWatchlist()) }, `GET ${ORG}/watchlists`, () => clickTestId('load-more-btn')),
    page('/watchlists', { [`${ORG}/watchlists`]: list(makeWatchlist()) }, `DELETE ${ORG}/watchlists/wl-001`, inDialog('delete-watchlist-btn', 'confirm-delete-btn')),
    page('/watchlists/wl-001', watchlist, `GET ${ORG}/watchlists/wl-001/items`, () => clickTestId('load-more-btn')),
    page('/watchlists/wl-001', watchlist, `DELETE ${ORG}/watchlists/wl-001/items/item-001`, () => clickTestId('delete-item-btn')),
    page('/settings/groups', { [`${ORG}/groups`]: list(makeGroup()) }, `DELETE ${ORG}/groups/grp-001`, inDialog('delete-group-btn', 'confirm-delete-group-btn')),
    page('/settings/groups', group, `GET ${ORG}/groups/grp-001/members`, () => clickTestId('manage-members-btn')),
    page('/settings/groups', group, `DELETE ${ORG}/groups/grp-001/members/user-001`, inDialog('manage-members-btn', 'remove-group-member-btn')),
    page('/settings/members', members, `DELETE ${ORG}/members/user-001`, inDialog('remove-member-btn', 'confirm-remove-btn')),
    page('/settings/members', members, `DELETE ${ORG}/invitations/inv-001`, () => clickTestId('cancel-invitation-btn')),
    page('/settings/members', members, `PATCH ${ORG}/members/user-001`, () => membersPage().changeRole('user-001', 'viewer')),
    page('/admin/orgs', { '/admin/orgs': more() }, 'GET /admin/orgs', () => clickButton('Load More')),
    page('/admin/users', { '/admin/users': more() }, 'GET /admin/users', () => clickButton('Load More')),
    page('/admin/deliveries', { '/admin/deliveries': more(makeDelivery()) }, 'GET /admin/deliveries', () => clickButton('Load More')),
    page('/admin/audit-log', { '/admin/audit-log': more() }, 'GET /admin/audit-log', () => clickButton('Load More')),
  ])('says so when the user goes on there: %s', async (_name, { path, data, refused, act }) => {
    for (const [route, body] of Object.entries(data)) respondTo(`GET ${route}`, () => json(body))
    ;({ wrapper } = await mountAt(path))
    await vi.waitFor(() => expect(document.body.textContent).not.toContain('Loading'))
    respondTo(refused, refuse)

    await act()

    await expect.poll(alerts).toEqual([TEXT])
  })

  const feed = { feed_name: 'nvd', consecutive_failures: 0, recent_logs: [] }
  const org = { id: 'org-9', name: 'Acme', tier: 'free', suspended_at: '2026-01-01T00:00:00Z', created_at: '2026-01-01T00:00:00Z' }
  const user = {
    id: 'user-9',
    email: 'user@example.com',
    display_name: 'User',
    is_site_admin: false,
    locked_at: '2026-01-01T00:00:00Z',
    force_password_reset: false,
    created_at: '2026-01-01T00:00:00Z',
  }
  const users = { '/admin/users': list(user) }
  // Opens the actions of the one user and takes the named one.
  const userAction = (name: string) => async () => {
    await wrapper.get('[aria-label="User actions"]').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    const item = [...document.querySelectorAll<HTMLElement>('[role="menuitem"]')].find((e) => e.textContent?.trim() === name)
    if (!item) throw new Error(`no action "${name}"`)
    item.click()
  }

  it.each([
    page('/admin/deliveries', { '/admin/deliveries': list(makeDelivery({ status: 'failed' })) }, 'POST /admin/deliveries/delivery-001/retry', () => wrapper.get('[aria-label^="Retry alert delivery"]').trigger('click')),
    page('/admin/deliveries', { '/admin/deliveries': list(makeDelivery({ status: 'failed' })) }, 'POST /admin/deliveries/retry-failed', () => clickButton('Retry All Failed')),
    page('/admin/feeds', { '/admin/feeds': list(feed) }, 'POST /admin/feeds/nvd/run', () => clickButton('Run')),
    page('/admin/feeds', { '/admin/feeds': list(feed) }, 'POST /admin/feeds/nvd/pause', () => clickButton('Pause')),
    page('/admin/feeds', { '/admin/feeds': list({ ...feed, paused_at: '2026-01-01T00:00:00Z' }) }, 'POST /admin/feeds/nvd/resume', () => clickButton('Resume')),
    page('/admin/orgs', { '/admin/orgs': list(org) }, 'PATCH /admin/orgs/org-9', () => clickButton('Unsuspend')),
    page('/admin/orgs', { '/admin/orgs': list(org) }, 'PATCH /admin/orgs/org-9', () => wrapper.getComponent(Select).vm.$emit('update:modelValue', 'pro')),
    page('/admin/users', users, 'POST /admin/users/user-9/disable', userAction('Disable')),
    page('/admin/users', users, 'POST /admin/users/user-9/unlock', userAction('Unlock')),
    page('/admin/users', users, 'POST /admin/users/user-9/reset-password', userAction('Force Password Reset')),
  ])('says so in the note about an action of the site admin: %s', async (_name, { path, data, refused, act }) => {
    for (const [route, body] of Object.entries(data)) respondTo(`GET ${route}`, () => json(body))
    ;({ wrapper } = await mountAt(path))
    await vi.waitFor(() => expect(document.body.textContent).not.toContain('Loading'))
    respondTo(refused, refuse)

    await act()

    await expect.poll(() => toastError.mock.calls).toEqual([[TEXT]])
  })

  it('says so when the feed table, which stays on screen, cannot be renewed', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    try {
      respondTo('GET /admin/feeds', () => json(list(feed)))
      ;({ wrapper } = await mountAt('/admin/feeds'))
      await expect.poll(() => wrapper.find('table').exists()).toBe(true)
      respondTo('GET /admin/feeds', refuse)
      vi.advanceTimersByTime(30_000)

      await expect.poll(alerts).toEqual([`${TEXT} Showing the last answer received.`])
      expect(wrapper.find('table').exists()).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })
})
