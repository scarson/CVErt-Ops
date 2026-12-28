// ABOUTME: Tests that every form with something to lose asks before it is left, and only then.
// ABOUTME: Mounts the pages through the app's routes with the app's own guard and question.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import {
  makeAlertRule,
  makeChannel,
  makeGroup,
  makeReport,
  makeSavedSearch,
  makeSCIMConfig,
  makeSCIMGroup,
  makeSSO,
  makeWatchlist,
  ok,
  problem,
} from './fixtures'
import { bodyText, cleanupPortals, clickTestId, findTestId, pressEscape } from './dom'
import { mountAt, signIn } from './page'
import { useAuthStore } from '@/stores/auth'

const api = vi.hoisted(() => {
  const method = () => vi.fn<(...args: any[]) => any>()
  return { GET: method(), POST: method(), PATCH: method(), DELETE: method(), PUT: method() }
})
vi.mock('@/lib/api/client', () => ({ default: api }))

// Imported here so that loading them does not count against the first test's time.
import '@/views/alertRules/AlertRuleEditView.vue'
import '@/views/alertRules/AlertRuleListView.vue'
import '@/views/savedSearches/SavedSearchEditView.vue'
import '@/views/savedSearches/SavedSearchListView.vue'
import '@/views/channels/ChannelDetailView.vue'
import '@/views/channels/ChannelListView.vue'
import '@/views/channels/DeliveryLogView.vue'
import '@/views/identity/SSOSettingsView.vue'
import '@/views/reports/ReportDetailView.vue'
import '@/views/reports/ReportListView.vue'
import '@/views/AccountView.vue'
import '@/views/CreateOrgView.vue'
import '@/views/GroupsView.vue'
import '@/views/MembersView.vue'
import '@/views/WatchlistDetailView.vue'
import '@/views/WatchlistListView.vue'
import '@/views/identity/SCIMSettingsView.vue'
import ReportForm from '@/components/reports/ReportForm.vue'

const HIGH = { field: 'severity', operator: 'eq', value: 'high' }
const AWAY = '/settings/deliveries'

let wrapper: VueWrapper
let router: Router
let answers: Record<string, unknown>

const path = () => router.currentRoute.value.path
const asks = () => bodyText().includes('Discard your changes?')

async function open(url: string) {
  signIn('owner')
  ;({ wrapper, router } = await mountAt(url))
}
async function click(testid: string) {
  await clickTestId(testid)
  await flushPromises()
}
async function type(testid: string, value: string) {
  const input = findTestId(testid) as HTMLInputElement
  input.value = value
  input.dispatchEvent(new Event(input instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }))
  await flushPromises()
}
async function leave(to = AWAY) {
  void router.push(to)
  await flushPromises()
}
function closesTab(): boolean {
  const event = new Event('beforeunload', { cancelable: true })
  window.dispatchEvent(event)
  return !event.defaultPrevented
}

interface Form {
  url: string
  /** Opens the form on the page. */
  open?: () => Promise<void>
  /** The field that is edited. */
  field: string
  value: string
}

const FORMS: Record<string, Form> = {
  'a new rule': { url: '/alert-rules/new', field: 'rule-name', value: 'My rule' },
  'the query of a new rule': { url: '/alert-rules/new', field: 'condition-value', value: 'high' },
  'a rule': { url: '/alert-rules/rule-001/edit', field: 'rule-name', value: 'Renamed' },
  'the query of a rule': { url: '/alert-rules/rule-001/edit', field: 'condition-value', value: 'low' },
  'a new saved search': { url: '/saved-searches/new', field: 'search-name', value: 'My search' },
  'the query of a saved search': { url: '/saved-searches/search-001/edit', field: 'condition-value', value: 'low' },
  'a new channel': {
    url: '/settings/channels',
    open: () => click('new-channel'),
    field: 'webhook-url',
    value: 'https://hooks.example.com/a',
  },
  'a channel': {
    url: '/settings/channels/channel-001',
    open: () => click('edit-channel'),
    field: 'channel-name',
    value: 'Renamed',
  },
  'a new report': { url: '/reports', open: () => click('new-report'), field: 'report-name', value: 'Morning' },
  'a report': { url: '/reports/report-001', open: () => click('edit-report'), field: 'report-time', value: '10:00' },
  'the SSO connection': { url: '/settings/sso', field: 'sso-client-secret', value: 'typed' },
  'the SSO domains': { url: '/settings/sso', field: 'sso-domains', value: 'example.org' },
  'the SCIM settings': { url: '/settings/scim', field: 'scim-default-role', value: 'member' },
  'a SCIM mapping': {
    url: '/settings/scim',
    open: () => click('edit-mapping-scim-group-001'),
    field: 'mapping-role',
    value: 'viewer',
  },
  'a new watchlist': {
    url: '/watchlists',
    open: () => click('new-watchlist-btn'),
    field: 'watchlist-description-input',
    value: 'Servers',
  },
  'a watchlist': {
    url: '/watchlists/wl-001',
    open: () => click('edit-name-btn'),
    field: 'edit-description-input',
    value: 'Servers',
  },
  'a new watchlist item': {
    url: '/watchlists/wl-001',
    open: () => click('add-item-btn-trigger'),
    field: 'package-name-input',
    value: 'lodash',
  },
  'a new group': {
    url: '/settings/groups',
    open: () => click('new-group-btn'),
    field: 'group-name-input',
    value: 'Security',
  },
  'a group': {
    url: '/settings/groups',
    open: () => click('edit-group-btn'),
    field: 'group-description-input',
    value: 'Security team',
  },
  'an invitation': {
    url: '/settings/members',
    open: () => click('invite-member-btn'),
    field: 'invite-email-input',
    value: 'bob@example.com',
  },
  'a new organization': { url: '/create-org', field: 'org-name', value: 'Acme' },
}

async function openForm({ url, open: openIt }: Form) {
  await open(url)
  await openIt?.()
}

describe('unsaved changes', () => {
  beforeEach(() => {
    for (const method of Object.values(api)) method.mockReset()
    const org = '/orgs/{org_id}'
    answers = {
      [`${org}/alert-rules/{id}`]: ok(makeAlertRule({ conditions: [HIGH] })),
      [`${org}/saved-searches/{id}`]: ok(makeSavedSearch({ query_json: { logic: 'and', conditions: [HIGH] } })),
      [`${org}/channels`]: ok({ items: [makeChannel()] }),
      [`${org}/channels/{id}`]: ok(makeChannel()),
      [`${org}/reports/{id}`]: ok(makeReport()),
      [`${org}/sso`]: ok(makeSSO()),
      [`${org}/sso/scim`]: ok(makeSCIMConfig()),
      [`${org}/sso/scim/groups`]: ok({ items: [makeSCIMGroup()] }),
      [`${org}/watchlists/{id}`]: ok(makeWatchlist()),
      [`${org}/groups`]: ok({ items: [makeGroup()] }),
    }
    api.GET.mockImplementation((p) => Promise.resolve(answers[p] ?? ok({ items: [] })))
    const valid = ok({ valid: true, errors: [], warnings: [], is_epss_only: false, has_epss_condition: false })
    api.POST.mockResolvedValue(valid)
  })
  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe.each(Object.entries(FORMS))('of %s', (_what, form) => {
    it('are asked about once there are any, and kept or given up as the user says', async () => {
      await openForm(form)
      expect(closesTab()).toBe(true)
      await type(form.field, form.value)
      expect(closesTab()).toBe(false)

      await leave()
      expect(asks()).toBe(true)
      await click('confirm-cancel')
      expect(asks()).toBe(false)
      expect(path()).toBe(form.url)
      expect((findTestId(form.field) as HTMLInputElement).value).toBe(form.value)

      await leave()
      await click('confirm-action')
      await vi.waitFor(() => expect(path()).toBe(AWAY))
      expect(closesTab()).toBe(true)
    })

    it('are not asked about when nothing was changed, or what was changed is back', async () => {
      await openForm(form)
      const before = (findTestId(form.field) as HTMLInputElement).value
      await type(form.field, form.value)
      await type(form.field, before)
      expect(closesTab()).toBe(true)
      await leave()
      expect(asks()).toBe(false)
      await vi.waitFor(() => expect(path()).toBe(AWAY))
    })
  })

  it('of an unfinished condition are asked about, and a look at the JSON is no change', async () => {
    await open('/alert-rules/rule-001/edit')
    await wrapper.get('[data-testid="tab-json"]').trigger('mousedown')
    await flushPromises()
    expect(findTestId('query-json')).not.toBeNull()
    expect(closesTab()).toBe(true)
    await type('query-json', '{')
    expect(closesTab()).toBe(false)
  })

  it.each([
    ['a stored query that the builder cannot show', [{ field: 'vendor', operator: 'eq', value: 'x' }]],
    ['one that holds more than a query may', [HIGH]],
  ])('are none for %s', async (_what, conditions) => {
    answers['/orgs/{org_id}/saved-searches/{id}'] = ok(
      makeSavedSearch({ query_json: { logic: 'and', conditions, watchlist_ids: ['w'] } }),
    )
    await open('/saved-searches/search-001/edit')
    expect(findTestId('query-json')).not.toBeNull()
    expect(closesTab()).toBe(true)
  })

  it.each([
    ['a new channel', 'cancel-channel'],
    ['a channel', 'cancel-channel'],
    ['a new report', 'cancel-report'],
    ['a report', 'cancel-report'],
    ['a SCIM mapping', 'mapping-cancel'],
    ['a new watchlist', 'cancel-watchlist'],
    ['a watchlist', 'cancel-name-btn'],
    ['a new watchlist item', 'cancel-add-item'],
    ['a new group', 'cancel-group'],
    ['a group', 'cancel-group'],
    ['an invitation', 'cancel-invite'],
  ])('of %s are asked about on Cancel', async (what, cancel) => {
    const form = FORMS[what]!
    await openForm(form)
    await click(cancel)
    expect(asks()).toBe(false)
    expect(findTestId(form.field)).toBeNull()

    await form.open!()
    await type(form.field, form.value)
    await click(cancel)
    expect(asks()).toBe(true)
    await click('confirm-cancel')
    expect((findTestId(form.field) as HTMLInputElement).value).toBe(form.value)
    await click(cancel)
    await click('confirm-action')
    expect(findTestId(form.field)).toBeNull()
    expect(path()).toBe(form.url)
  })

  it.each([
    'a new channel',
    'a new report',
    'a report',
    'a SCIM mapping',
    'a new watchlist',
    'a new watchlist item',
    'a new group',
    'a group',
    'an invitation',
  ])('of %s are asked about on Escape', async (what) => {
    const form = FORMS[what]!
    await openForm(form)
    await pressEscape()
    await flushPromises()
    expect(asks()).toBe(false)
    expect(findTestId(form.field)).toBeNull()

    await form.open!()
    await type(form.field, form.value)
    await pressEscape()
    await flushPromises()
    expect(asks()).toBe(true)
    expect((findTestId(form.field) as HTMLInputElement).value).toBe(form.value)
    await click('confirm-action')
    expect(findTestId(form.field)).toBeNull()
  })

  // The page behind a dialog can hold a form of its own, which closing the dialog leaves as it is.
  it('of the page are not asked about when a dialog over it closes, and stay when its own are given up', async () => {
    await open('/settings/scim')
    await type('scim-default-role', 'member')
    await click('edit-mapping-scim-group-001')
    await pressEscape()
    await flushPromises()
    expect(asks()).toBe(false)
    expect(findTestId('mapping-role')).toBeNull()

    await click('edit-mapping-scim-group-001')
    await type('mapping-role', 'viewer')
    await pressEscape()
    await flushPromises()
    expect(asks()).toBe(true)
    await click('confirm-action')
    expect(findTestId('mapping-role')).toBeNull()
    expect((findTestId('scim-default-role') as HTMLSelectElement).value).toBe('member')
    expect(closesTab()).toBe(false)
  })

  it('are asked about each time a dialog is opened, also after one that was saved', async () => {
    await openForm(FORMS['a new watchlist']!)
    await type('watchlist-name-input', 'First')
    api.POST.mockResolvedValue(ok(makeWatchlist({ id: 'wl-002', name: 'First' })))
    await click('create-watchlist-btn')
    expect(findTestId('watchlist-name-input')).toBeNull()
    expect(closesTab()).toBe(true)

    await click('new-watchlist-btn')
    await type('watchlist-name-input', 'Second')
    expect(closesTab()).toBe(false)
    await pressEscape()
    await flushPromises()
    expect(asks()).toBe(true)
  })

  it('are none in an organization that was created', async () => {
    await open('/create-org')
    await type('org-name', 'Acme')
    api.POST.mockResolvedValue(ok({ org_id: 'org-3', name: 'Acme' }))
    await wrapper.get('form').trigger('submit')
    await vi.waitFor(() => expect(path()).toBe('/cves'))
    expect(asks()).toBe(false)
  })

  it('are not asked about for a filter in the address, which leaves the form open', async () => {
    const form = FORMS['a channel']!
    await openForm(form)
    await type(form.field, form.value)
    await leave(`${form.url}?status=failed`)
    expect(asks()).toBe(false)
    expect((findTestId(form.field) as HTMLInputElement).value).toBe(form.value)
  })

  // The browser's history can lead from one watchlist to another.
  it('go away with the watchlist they belong to when another one is opened', async () => {
    const form = FORMS['a watchlist']!
    await openForm(form)
    await type(form.field, form.value)
    answers['/orgs/{org_id}/watchlists/{id}'] = ok(makeWatchlist({ id: 'wl-002', name: 'Laptops' }))
    await leave('/watchlists/wl-002')
    expect(asks()).toBe(true)
    await click('confirm-action')
    await vi.waitFor(() => expect(wrapper.text()).toContain('Laptops'))
    expect(findTestId(form.field)).toBeNull()
    expect(closesTab()).toBe(true)
  })

  it('are not asked about once the record they belong to was deleted', async () => {
    const form = FORMS['a channel']!
    await openForm(form)
    await type(form.field, form.value)
    api.DELETE.mockResolvedValue(ok(undefined))
    await click('delete-channel')
    await click('confirm-action')
    await vi.waitFor(() => expect(path()).toBe('/settings/channels'))
    expect(asks()).toBe(false)
  })

  it.each([
    ['the session ends', () => useAuthStore().clearAuth()],
    ['another organization is opened', () => useAuthStore().setActiveOrg('org-2')],
  ])('hold nothing up when %s', async (_what, change) => {
    await open('/alert-rules/new')
    await type('rule-name', 'My rule')
    change()
    expect(closesTab()).toBe(true)
    await leave()
    expect(asks()).toBe(false)
    await vi.waitFor(() => expect(path()).not.toBe('/alert-rules/new'))
  })

  it('are asked about again after a save that failed, and not after one that worked', async () => {
    await open('/alert-rules/rule-001/edit')
    await type('rule-name', 'Renamed')
    api.PATCH.mockResolvedValueOnce(problem(403, undefined, 'member role required'))
    const submit = async () => {
      await wrapper.get('[data-testid="rule-form"]').trigger('submit')
      await flushPromises()
    }
    await submit()
    expect(closesTab()).toBe(false)

    api.PATCH.mockResolvedValueOnce(ok(makeAlertRule({ name: 'Renamed' })))
    await submit()
    expect(asks()).toBe(false)
    await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
  })

  // Its dialog takes a moment to close, while the page of the report opens.
  it('are none in a report that was saved, while its form is still on screen', async () => {
    signIn('owner')
    wrapper = mount(ReportForm, { attachTo: document.body, props: { orgId: 'org-1' } })
    await type('report-name', 'Morning')
    expect(closesTab()).toBe(false)
    api.POST.mockResolvedValue(ok(makeReport()))
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(wrapper.emitted('saved')).toHaveLength(1)
    expect(closesTab()).toBe(true)
  })

  it('leave no question on screen when a dialog that stays on the page has saved behind it', async () => {
    await openForm(FORMS['a new watchlist']!)
    await type('watchlist-name-input', 'First')
    let answer!: (result: unknown) => void
    api.POST.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    await click('create-watchlist-btn')
    await leave()
    expect(asks()).toBe(true)
    answer(ok(makeWatchlist({ id: 'wl-002', name: 'First' })))
    await flushPromises()
    await vi.waitFor(() => expect(asks()).toBe(false))
    await vi.waitFor(() => expect(path()).toBe(AWAY))
  })

  it('leave no question on screen when a save goes on to the next page behind it', async () => {
    await open('/alert-rules/rule-001/edit')
    await type('rule-name', 'Renamed')
    let answer!: (result: unknown) => void
    api.PATCH.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    await wrapper.get('[data-testid="rule-form"]').trigger('submit')
    await leave()
    expect(asks()).toBe(true)
    answer(ok(makeAlertRule({ name: 'Renamed' })))
    await flushPromises()
    await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
    await flushPromises()
    expect(asks()).toBe(false)
  })
})
