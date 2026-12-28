// ABOUTME: Tests the page that creates and edits an alert rule, inside a real router with the real editor.
// ABOUTME: Asserts the exact bodies sent, and that no failure loses anything that was typed.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { PROBLEM_ORG_SUSPENDED, PROBLEM_TIER_LIMIT } from '@/lib/api/problems'
import { makeAlertRule, makeWatchlist, ok, problem } from '@/__tests__/fixtures'
import { loseFocus } from '@/__tests__/dom'
import { leaveForm, mountAt, signIn } from '@/__tests__/page'

const api = vi.hoisted(() => {
  const method = () => vi.fn<(...args: any[]) => any>()
  return { GET: method(), POST: method(), PATCH: method() }
})
vi.mock('@/lib/api/client', () => ({ default: api }))

// Imported here so that loading them does not count against the first test's time.
import '@/views/alertRules/AlertRuleEditView.vue'
import '@/views/alertRules/AlertRuleDetailView.vue'
import '@/views/alertRules/AlertRuleListView.vue'

const RULES = '/orgs/{org_id}/alert-rules'
const RULE = `${RULES}/{id}`
const VALIDATE = `${RULES}/validate`
const DRY_RUN = `${RULES}/dry-run`
const HIGH = { field: 'severity', operator: 'eq', value: 'high' }
const VENDOR = { field: 'vendor', operator: 'eq', value: 'x' }

let answers: Record<string, unknown>
let posts: Record<string, unknown>
let wrapper: VueWrapper
let router: Router

async function openPage(path: string, role = 'member', suspended = false) {
  signIn(role, { suspended })
  ;({ wrapper, router } = await mountAt(path))
}
const openNew = (role?: string) => openPage('/alert-rules/new', role)
async function openEdit(rule: Parameters<typeof makeAlertRule>[0] = {}) {
  answers[RULE] = ok(makeAlertRule({ conditions: [HIGH], ...rule }))
  await openPage('/alert-rules/rule-001/edit')
}

const get = (testid: string) => wrapper.get<HTMLInputElement>(`[data-testid="${testid}"]`)
const has = (testid: string) => wrapper.find(`[data-testid="${testid}"]`).exists()
const path = () => router.currentRoute.value.fullPath
const sent = (method: 'POST' | 'PATCH', to: string) =>
  api[method].mock.calls.filter((c) => c[0] === to).map((c) => c[1].body)
const saves = () => [...sent('POST', RULES), ...sent('PATCH', RULE)]

async function submit() {
  await get('rule-form').trigger('submit')
  await flushPromises()
}
async function press(testid: string) {
  await get(testid).trigger('click')
  await flushPromises()
}
const checked = () => new Promise((resolve) => setTimeout(resolve, 550)).then(flushPromises)
const valid = ok({ valid: true, errors: [], warnings: [], is_epss_only: false, has_epss_condition: false })

function created(status: number, rule: Parameters<typeof makeAlertRule>[0]) {
  answers[RULE] = ok(makeAlertRule(rule))
  return { data: makeAlertRule(rule), error: undefined, response: { ok: true, status, headers: new Headers() } }
}

describe('AlertRuleEditView', () => {
  beforeEach(() => {
    for (const method of Object.values(api)) method.mockReset()
    answers = {
      [RULES]: ok({ items: [] }),
      [`${RULE}/channels`]: ok({ items: [] }),
      '/orgs/{org_id}/channels': ok({ items: [] }),
      '/orgs/{org_id}/alert-events': ok({ items: [] }),
      '/orgs/{org_id}/watchlists': ok({
        items: [makeWatchlist({ id: 'wl-1', name: 'One' }), makeWatchlist({ id: 'wl-2', name: 'Two' })],
      }),
    }
    posts = { [VALIDATE]: valid }
    api.GET.mockImplementation((p) => Promise.resolve(answers[p]))
    api.POST.mockImplementation((p) => Promise.resolve(posts[p]))
  })
  afterEach(() => wrapper.unmount())

  describe('states', () => {
    it.each(['/alert-rules/new', '/alert-rules/rule-001/edit'])('%s is refused to a viewer without a request', async (to) => {
      await openPage(to, 'viewer')
      expect(wrapper.text()).toContain('You do not have access to this page')
      expect(wrapper.text()).toContain('member')
      expect(has('rule-form')).toBe(false)
      expect(api.GET).not.toHaveBeenCalled()
    })

    it.each([
      ['/alert-rules/new', 'New Alert Rule'],
      ['/alert-rules/rule-001/edit', 'Edit Alert Rule'],
    ])('%s says that the organization is suspended', async (to, heading) => {
      answers[RULE] = problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended')
      await openPage(to, 'member', true)
      expect(wrapper.get('h1').text()).toBe(heading)
      expect(wrapper.text()).toContain('Organization suspended')
      expect(has('rule-form')).toBe(false)
    })

    it('says that it is loading', async () => {
      api.GET.mockReturnValue(new Promise(() => {}))
      await openPage('/alert-rules/rule-001/edit')
      expect(wrapper.text()).toContain('Loading the alert rule...')
      expect(has('rule-form')).toBe(false)
    })

    it('says that the rule was not found', async () => {
      answers[RULE] = problem(404, undefined, 'not found')
      await openPage('/alert-rules/rule-001/edit')
      expect(wrapper.text()).toContain('Not found')
    })

    it('shows a failure and loads again on request', async () => {
      answers[RULE] = ok(makeAlertRule())
      api.GET.mockRejectedValueOnce(new Error('Network error'))
      await openPage('/alert-rules/rule-001/edit')
      expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load')
      await press('retry')
      expect(get('rule-name').element.value).toBe('Critical CVEs')
    })

    it('goes to the list when another organization is chosen', async () => {
      await openNew()
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await vi.waitFor(() => expect(path()).toBe('/alert-rules'))
    })

    it('starts again when the address changes between rules, and to a new one', async () => {
      await openEdit({ name: 'First' })
      await get('rule-name').setValue('Typed')
      answers[RULE] = ok(makeAlertRule({ id: 'rule-002', name: 'Second', conditions: [VENDOR] }))
      await leaveForm(router, '/alert-rules/rule-002/edit')
      expect(get('rule-name').element.value).toBe('Second')
      expect(has('query-json')).toBe(true)

      await router.push('/alert-rules/new')
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('New Alert Rule')
      expect(get('rule-name').element.value).toBe('')
      expect(has('query-json')).toBe(false)
    })
  })

  describe('new', () => {
    async function fill() {
      await openNew()
      await get('rule-name').setValue('My rule')
      await get('condition-value').setValue('high')
      await get('watchlist-wl-2').setValue(true)
    }

    it('saves a draft, then shows the rule', async () => {
      await fill()
      posts[RULES] = created(201, { id: 'new-1', name: 'My rule', status: 'draft' })
      await submit()
      expect(saves()).toEqual([
        { name: 'My rule', logic: 'and', conditions: [HIGH], watchlist_ids: ['wl-2'], enabled: false },
      ])
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/new-1'))
    })

    it('saves and activates, then shows the rule', async () => {
      await fill()
      posts[RULES] = created(202, { id: 'new-1', name: 'My rule', status: 'activating' })
      await press('save-active')
      expect(saves()).toEqual([
        { name: 'My rule', logic: 'and', conditions: [HIGH], watchlist_ids: ['wl-2'], enabled: true },
      ])
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/new-1'))
      await flushPromises()
      expect(wrapper.text()).toContain('Scanning existing CVEs')
    })

    it('checks the query again for the first watchlist and for none, but not for each one', async () => {
      await openNew()
      await get('condition-value').setValue('high')
      await checked()
      const counts = () => sent('POST', VALIDATE).map((body) => body.watchlist_ids.length)
      expect(counts()).toEqual([0])
      await get('watchlist-wl-1').setValue(true)
      await checked()
      await get('watchlist-wl-2').setValue(true)
      await checked()
      await get('watchlist-wl-1').setValue(false)
      await checked()
      expect(counts()).toEqual([0, 1])
      await get('watchlist-wl-2').setValue(false)
      await checked()
      expect(counts()).toEqual([0, 1, 0])
    })

    it('submits with a button that saves a draft', async () => {
      await openNew()
      const submits = wrapper.findAll('[data-testid="rule-form"] button[type="submit"]')
      expect(submits.map((b) => b.text())).toEqual(['Save as draft'])
      expect(get('rule-name').attributes('maxlength')).toBe('255')
    })

    it('shows what is missing and sends nothing', async () => {
      await openNew()
      await get('rule-name').setValue('  ')
      await submit()
      expect(saves()).toEqual([])
      expect(get('rule-name').attributes('aria-invalid')).toBe('true')
      expect(wrapper.text()).toContain('Enter a name.')
      expect(wrapper.text()).toContain('Choose a value.')
      expect(document.activeElement).toBe(get('rule-name').element)

      await get('rule-name').setValue(' ')
      expect(get('rule-name-error').text()).toBe('Enter a name.')
      await get('rule-name').setValue('My rule')
      expect(wrapper.text()).not.toContain('Enter a name.')
      expect(wrapper.text()).toContain('Choose a value.')
      await submit()
      expect(document.activeElement).toBe(get('condition-value').element)
      expect(saves()).toEqual([])
    })

    it('sends nothing without a name, although the rest is complete', async () => {
      await fill()
      await get('rule-name').setValue('')
      await checked()
      await submit()
      expect(saves()).toEqual([])
      expect(get('rule-name-error').text()).toBe('Enter a name.')
      expect(document.activeElement).toBe(get('rule-name').element)
    })

    it('does not send a query that the server found errors in', async () => {
      posts[VALIDATE] = ok({
        valid: false,
        errors: [{ index: 0, message: 'can never match' }],
        warnings: [],
        is_epss_only: false,
        has_epss_condition: false,
      })
      await fill()
      await checked()
      await submit()
      expect(saves()).toEqual([])
      expect(document.activeElement).toBe(get('condition-value').element)
    })

    describe('refused', () => {
      function expectDraftKept() {
        expect(path()).toBe('/alert-rules/new')
        expect(get('rule-name').element.value).toBe('My rule')
        expect(get('condition-value').element.value).toBe('high')
        expect(get('watchlist-wl-2').element.checked).toBe(true)
        expect(get('save-active').element.matches(':disabled')).toBe(false)
      }

      it.each([
        ['by the tier limit', () => problem(403, PROBLEM_TIER_LIMIT, 'alert rule limit reached for current tier'), 'alert rule limit reached for current tier'],
        ['by a suspended organization', () => problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'), 'organization is suspended'],
        ['by the role', () => problem(403, undefined, 'member role required'), 'member role required'],
        [
          'by a lost connection, after which the rule may be there',
          () => problem(503, undefined, 'Could not reach the server. Check your connection and try again.'),
          'No answer came back, so the rule may have been created all the same. Look for it in the list before you try again.',
        ],
        ['with an unknown place', () => problem(422, undefined, 'validation failed', { errors: [{ location: 'body.other', message: 'odd' }] }), 'odd'],
      ])('%s keeps the draft and says why', async (_why, answer, text) => {
        await fill()
        posts[RULES] = answer()
        await submit()
        expect(get('form-error').text()).toBe(text)
        expect(get('form-error').attributes('role')).toBe('alert')
        expectDraftKept()
      })

      it('by the network keeps the draft and says so', async () => {
        await fill()
        api.POST.mockRejectedValue(new Error('Network error'))
        await submit()
        expect(get('form-error').text()).toContain('Could not save the rule. Please try again.')
        expectDraftKept()
      })

      it('for a name in use shows it at the name', async () => {
        await fill()
        posts[RULES] = problem(409, 'urn:cvert:error:alert_rule_name_taken', 'this name is in use')
        await submit()
        expect(get('rule-name-error').text()).toBe('this name is in use')
        expect(has('form-error')).toBe(false)
        expect(document.activeElement).toBe(get('rule-name').element)
        expectDraftKept()

        await get('rule-name').setValue('My rule 2')
        expect(get('rule-name-error').text()).toBe('this name is in use')
      })

      it('puts each message at its field', async () => {
        await fill()
        posts[RULES] = problem(422, undefined, 'validation failed', {
          errors: [
            { location: 'body.conditions[0].value', message: 'bad value' },
            { location: 'body.watchlist_ids', message: 'watchlist not found' },
          ],
        })
        await submit()
        expect(get('condition-messages').text()).toBe('bad value')
        expect(document.activeElement).toBe(get('condition-value').element)
        expect(get('watchlist-section').text()).toContain('watchlist not found')
        expect(has('form-error')).toBe(false)
        expectDraftKept()

        // A second answer with the same message is shown again after an edit removed it.
        await get('condition-value').setValue('low')
        await checked()
        expect(get('condition-messages').text()).toBe('')
        await submit()
        expect(get('condition-messages').text()).toBe('bad value')
      })
    })

    it('is saved once while a save is under way, and focus returns after a failure', async () => {
      await fill()
      let answer!: (result: unknown) => void
      api.POST.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      get('save-active').element.focus()
      await press('save-active')
      expect(get('rule-name').element.matches(':disabled')).toBe(true)
      expect(get('condition-value').element.matches(':disabled')).toBe(true)
      loseFocus()
      await submit()
      expect(sent('POST', RULES)).toHaveLength(1)
      answer(problem(403, PROBLEM_TIER_LIMIT, 'limit reached'))
      await flushPromises()
      expect(document.activeElement).toBe(get('save-active').element)
    })

    it('is saved once when Save is pressed again before the page has changed', async () => {
      await fill()
      posts[RULES] = created(201, { id: 'new-1' })
      let proceed!: () => void
      router.beforeEach(() => new Promise<void>((resolve) => (proceed = resolve)))
      await submit()
      expect(get('save-draft').element.matches(':disabled')).toBe(true)
      await submit()
      expect(sent('POST', RULES)).toHaveLength(1)
      proceed()
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/new-1'))
    })

    it('does not go to the rule when the page was left during the save', async () => {
      await fill()
      let answer!: (result: unknown) => void
      api.POST.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      await submit()
      await leaveForm(router, '/alert-rules')
      answer(created(201, { id: 'new-1' }))
      await flushPromises()
      expect(path()).toBe('/alert-rules')
    })
  })

  describe('edit', () => {
    beforeEach(() => {
      api.PATCH.mockResolvedValue(ok(makeAlertRule()))
    })

    it('has one button and does not offer to activate', async () => {
      await openEdit()
      expect(get('save').text()).toBe('Save')
      expect(has('save-active')).toBe(false)
    })

    it('sends only a changed name', async () => {
      await openEdit()
      await get('rule-name').setValue('Renamed')
      expect(wrapper.text()).not.toContain('will be scanned again')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
      expect(api.PATCH.mock.calls[0]![1].params).toEqual({ path: { org_id: 'org-1', id: 'rule-001' } })
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
    })

    it('renames a rule that the builder cannot show without touching its query', async () => {
      await openEdit({ conditions: [VENDOR] })
      expect(JSON.parse(get('query-json').element.value)).toEqual({ logic: 'and', conditions: [VENDOR] })
      await get('rule-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
    })

    it('renames a rule whose stored query the server finds errors in', async () => {
      posts[VALIDATE] = ok({
        valid: false,
        errors: [{ index: 0, message: 'no longer allowed' }],
        warnings: [],
        is_epss_only: false,
        has_epss_condition: false,
      })
      await openEdit()
      await checked()
      await get('rule-name').setValue('Renamed')
      await submit()
      expect(saves()).toEqual([{ name: 'Renamed' }])
    })

    it('says what a selection of watchlists does, and what to do about a deleted one', async () => {
      await openEdit({ watchlist_ids: ['wl-1', 'deadbeef-0000'] })
      const text = () => get('watchlist-section').text().replace(/\s+/g, ' ')
      expect(text()).toContain('With none selected, the conditions alone decide.')
      const advice =
        'The deleted watchlists no longer match any CVE. Uncheck them before you preview the rule or save another selection.'
      expect(text()).toContain(advice)
      await get('watchlist-deadbeef-0000').setValue(false)
      expect(text()).not.toContain(advice)
    })

    it('goes back without a request when nothing has changed', async () => {
      await openEdit({ watchlist_ids: ['wl-1', 'wl-2'] })
      await get('watchlist-wl-1').setValue(false)
      await get('watchlist-wl-1').setValue(true)
      await get('condition-value').setValue('low')
      await get('condition-value').setValue('high')
      await submit()
      expect(saves()).toEqual([])
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
    })

    it('sends a changed query whole, and nothing else', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [{ ...HIGH, value: 'low' }] }])
    })

    it('sends changed watchlists, and nothing else', async () => {
      await openEdit({ watchlist_ids: ['wl-1'] })
      await get('watchlist-wl-1').setValue(false)
      await submit()
      expect(saves()).toEqual([{ watchlist_ids: [] }])
    })

    it.each([
      ['active', true],
      ['draft', false],
      ['disabled', false],
      ['error', false],
    ] as const)('of a rule that is %s announces another scan: %s', async (status, announced) => {
      await openEdit({ status })
      expect(wrapper.text()).not.toContain('will be scanned again')
      await get('condition-value').setValue('low')
      expect(wrapper.text().includes('will be scanned again')).toBe(announced)
      await get('condition-value').setValue('high')
      expect(wrapper.text()).not.toContain('will be scanned again')
      await get('watchlist-wl-1').setValue(true)
      expect(wrapper.text().includes('will be scanned again')).toBe(announced)
    })

    it('says that a rule being scanned takes only a new name', async () => {
      await openEdit({ status: 'activating' })
      expect(wrapper.text()).toContain('Only its name can be changed until the scan has finished.')
    })

    it.each([
      ['urn:cvert:error:alert_rule_name_taken', 'rule-name-error', 'form-error'],
      ['urn:cvert:error:alert_rule_activating', 'form-error', 'rule-name-error'],
    ])('shows the conflict %s at %s', async (type, shown, absent) => {
      const detail = `the detail of ${type}`
      await openEdit()
      await get('rule-name').setValue('Renamed')
      await get('condition-value').setValue('low')
      api.PATCH.mockResolvedValue(problem(409, type, detail))
      await submit()
      expect(get(shown).text()).toBe(detail)
      expect(has(absent)).toBe(false)
      expect(get('condition-value').element.value).toBe('low')
    })
  })

  describe('edit of a rule that was changed elsewhere since', () => {
    const LOW = { ...HIGH, value: 'low' }
    const stored = (rule: Parameters<typeof makeAlertRule>[0]) =>
      (answers[RULE] = ok(makeAlertRule({ conditions: [HIGH], ...rule })))

    beforeEach(() => {
      api.PATCH.mockResolvedValue(ok(makeAlertRule()))
    })

    it('says so before it replaces the conditions, once for each change', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      stored({ conditions: [HIGH, VENDOR] })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The conditions of this rule were changed elsewhere')
      expect(get('form-error').attributes('role')).toBe('alert')
      expect(get('condition-value').element.value).toBe('low')

      stored({ conditions: [VENDOR] })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The conditions of this rule were changed elsewhere')

      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [LOW] }])
    })

    it('says so before it replaces the watchlists', async () => {
      await openEdit({ watchlist_ids: ['wl-1'] })
      await get('watchlist-wl-1').setValue(false)
      stored({ watchlist_ids: ['wl-1', 'wl-2'] })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The watchlists of this rule were changed elsewhere')
      await submit()
      expect(saves()).toEqual([{ watchlist_ids: [] }])
    })

    it('puts the earlier conditions back when they are chosen again after that', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      stored({ conditions: [HIGH, VENDOR] })
      await submit()
      await get('condition-value').setValue('high')
      expect(wrapper.text()).toContain('will be scanned again')
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [HIGH] }])
    })

    it('puts the earlier watchlists and name back when they are chosen again after that', async () => {
      await openEdit({ watchlist_ids: ['wl-1'], name: 'Mine' })
      await get('rule-name').setValue('Edited')
      await get('watchlist-wl-1').setValue(false)
      stored({ watchlist_ids: ['wl-1', 'wl-2'], name: 'Theirs' })
      await submit()
      expect(get('form-error').text()).toContain('The name and watchlists of this rule were changed elsewhere')
      await get('rule-name').setValue('Mine')
      await get('watchlist-wl-1').setValue(true)
      await submit()
      expect(saves()).toEqual([{ name: 'Mine', watchlist_ids: ['wl-1'] }])
    })

    it('shows the other changes after that, and does not take them for the user\'s', async () => {
      await openEdit({ watchlist_ids: ['wl-1'], name: 'Before' })
      await get('condition-value').setValue('low')
      stored({ conditions: [VENDOR], watchlist_ids: ['wl-2'], name: 'Theirs' })
      await submit()
      expect(get('rule-name').element.value).toBe('Theirs')
      expect([get('watchlist-wl-1').element.checked, get('watchlist-wl-2').element.checked]).toEqual([false, true])
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [LOW] }])
    })

    it('keeps a name that was edited here', async () => {
      await openEdit({ name: 'Before' })
      await get('rule-name').setValue('Mine')
      await get('condition-value').setValue('low')
      stored({ conditions: [VENDOR], name: 'Theirs' })
      await submit()
      expect(get('rule-name').element.value).toBe('Mine')
      await submit()
      expect(saves()).toEqual([{ name: 'Mine', logic: 'and', conditions: [LOW] }])
    })

    it('asks no second time about watchlists that it shows', async () => {
      await openEdit({ watchlist_ids: ['wl-1'] })
      await get('condition-value').setValue('low')
      stored({ conditions: [VENDOR], watchlist_ids: ['wl-2'] })
      await submit()
      await get('watchlist-wl-2').setValue(false)
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [LOW], watchlist_ids: [] }])
    })

    it('says so before it replaces the name, when it reads the rule for another change', async () => {
      await openEdit({ name: 'Before' })
      await get('rule-name').setValue('Mine')
      await get('condition-value').setValue('low')
      stored({ name: 'Theirs' })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The name of this rule was changed elsewhere')
      await submit()
      expect(saves()).toEqual([{ name: 'Mine', logic: 'and', conditions: [LOW] }])
    })

    it('names every part that it would replace', async () => {
      await openEdit({ name: 'Before', watchlist_ids: ['wl-1'] })
      await get('rule-name').setValue('Mine')
      await get('condition-value').setValue('low')
      await get('watchlist-wl-1').setValue(false)
      stored({ name: 'Theirs', conditions: [VENDOR], watchlist_ids: ['wl-2'] })
      await submit()
      expect(get('form-error').text()).toContain('The name, conditions and watchlists of this rule were changed elsewhere')
    })

    it('says so also when a scan held up the save before', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      stored({ status: 'activating', conditions: [VENDOR] })
      await submit()
      stored({ status: 'active', conditions: [VENDOR] })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The conditions of this rule were changed elsewhere')
    })

    it('leaves conditions alone that were changed elsewhere and not here', async () => {
      await openEdit({ watchlist_ids: ['wl-1'] })
      await get('watchlist-wl-1').setValue(false)
      stored({ conditions: [VENDOR], watchlist_ids: ['wl-2'] })
      await submit()
      await submit()
      expect(saves()).toEqual([{ watchlist_ids: [] }])
    })

    it.each([
      ['another part', { watchlist_ids: ['wl-2'], name: 'Other' }],
      ['the same part in the same way', { conditions: [LOW] }],
    ])('saves when the change was to %s', async (_what, change) => {
      await openEdit()
      await get('condition-value').setValue('low')
      stored(change)
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [LOW] }])
    })

    it('tells of changed conditions also when it read them before they were edited here', async () => {
      await openEdit({ watchlist_ids: ['wl-1'] })
      await get('watchlist-wl-1').setValue(false)
      stored({ watchlist_ids: ['wl-1'], conditions: [VENDOR] })
      api.PATCH.mockResolvedValue(problem(403, undefined, 'member role required'))
      await submit()
      expect(saves()).toEqual([{ watchlist_ids: [] }])

      await get('condition-value').setValue('low')
      await submit()
      expect(saves()).toHaveLength(1)
      expect(get('form-error').text()).toContain('The conditions of this rule were changed elsewhere')
    })

    it('waits for a scan that was started', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      stored({ status: 'activating' })
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('This rule is being scanned')
      expect(get('condition-value').element.value).toBe('low')
      stored({ status: 'active' })
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [LOW] }])
    })

    it.each([
      ['refused', () => Promise.resolve(problem(429, undefined, 'rate limit exceeded')), 'rate limit exceeded'],
      ['a network failure', () => Promise.reject(new Error('x')), 'Could not save the rule. Please try again.'],
    ])('saves nothing when it cannot tell: %s', async (_what, answer, text) => {
      await openEdit()
      await get('condition-value').setValue('low')
      api.GET.mockImplementation(answer)
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toBe(text)
      expect(get('save').element.matches(':disabled')).toBe(false)
    })

    it('saves nothing when the page is left before the answer', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      let answer!: (result: unknown) => void
      api.GET.mockImplementation((p) =>
        p === RULE ? new Promise((resolve) => (answer = resolve)) : Promise.resolve(answers[p]),
      )
      await submit()
      await leaveForm(router, '/alert-rules')
      answer(answers[RULE])
      await flushPromises()
      expect(saves()).toEqual([])
      expect(path()).toBe('/alert-rules')
    })

    it('asks nothing for a new name, which replaces nothing else', async () => {
      await openEdit()
      api.GET.mockClear()
      await get('rule-name').setValue('Renamed')
      let answer!: (result: unknown) => void
      api.PATCH.mockImplementation(() => new Promise((resolve) => (answer = resolve)))
      await submit()
      expect(api.GET).not.toHaveBeenCalled()
      answer(problem(403, undefined, 'member role required'))
      await flushPromises()
    })
  })

  describe('edit whose answer was lost', () => {
    const LOW = { ...HIGH, value: 'low' }
    const MAYBE = 'No answer came back, so the changes may have been saved all the same. You can save them again.'
    const lost = problem(503, undefined, 'Could not reach the server. Check your connection and try again.')
    const stored = (rule: Parameters<typeof makeAlertRule>[0]) =>
      (answers[RULE] = ok(makeAlertRule({ name: 'Before', conditions: [HIGH], watchlist_ids: ['wl-1'], ...rule })))

    /** Opens the rule, edits all of it and saves, without an answer. `after` is what is read then. */
    async function loseAnswer(after: () => void) {
      await openEdit({ name: 'Before', watchlist_ids: ['wl-1'] })
      await get('rule-name').setValue('Mine')
      await get('condition-value').setValue('low')
      await get('watchlist-wl-1').setValue(false)
      api.PATCH.mockImplementationOnce(() => {
        after()
        return Promise.resolve(lost)
      })
      api.PATCH.mockResolvedValue(ok(makeAlertRule()))
      await submit()
      api.PATCH.mockClear()
    }
    async function restore() {
      await get('rule-name').setValue('Before')
      await get('condition-value').setValue('high')
      await get('watchlist-wl-1').setValue(true)
    }
    const MINE = { name: 'Mine', logic: 'and', conditions: [LOW], watchlist_ids: [] }
    const EARLIER = { name: 'Before', logic: 'and', conditions: [HIGH], watchlist_ids: ['wl-1'] }

    it('shows the rule when all of it turns out to be saved', async () => {
      await loseAnswer(() => stored({ name: 'Mine', conditions: [LOW], watchlist_ids: [] }))
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
    })

    it('says so when it is not saved, and saves again', async () => {
      await loseAnswer(() => {})
      expect(get('form-error').text()).toBe(MAYBE)
      expect(path()).toBe('/alert-rules/rule-001/edit')
      await submit()
      expect(saves()).toEqual([MINE])
    })

    it('goes back without a request when it is not saved and the user takes it back', async () => {
      await loseAnswer(() => {})
      await restore()
      await submit()
      expect(saves()).toEqual([])
      await vi.waitFor(() => expect(path()).toBe('/alert-rules/rule-001'))
    })

    it.each([
      ['again', () => Promise.resolve(), MINE],
      ['as it was before', restore, EARLIER],
    ])('sends everything %s while it cannot tell what is saved', async (_what, edit, body) => {
      await loseAnswer(() => (answers[RULE] = lost))
      expect(get('form-error').text()).toBe(MAYBE)
      await edit()
      stored({})
      await submit()
      expect(saves()).toEqual([body])
    })

    it('undoes a change that was saved without its answer or a look at it since', async () => {
      await loseAnswer(() => (answers[RULE] = lost))
      await restore()
      stored({ name: 'Mine', conditions: [LOW], watchlist_ids: [] })
      await submit()
      expect(saves()).toEqual([EARLIER])
    })

    it('leaves alone what was not sent, while it cannot tell what is saved', async () => {
      await openEdit({ name: 'Before', watchlist_ids: ['wl-1'] })
      await get('rule-name').setValue('Mine')
      answers[RULE] = lost
      api.PATCH.mockResolvedValue(lost)
      await submit()
      await submit()
      expect(saves()).toEqual([{ name: 'Mine' }, { name: 'Mine' }])
    })

    it('does not take its own change for one made elsewhere', async () => {
      // Another name keeps the form open, although the rest is saved.
      await loseAnswer(() => stored({ name: 'Theirs', conditions: [LOW], watchlist_ids: [] }))
      expect(get('form-error').text()).toBe(MAYBE)
      await get('rule-name').setValue('Theirs')
      await get('condition-value').setValue('high')
      await get('watchlist-wl-2').setValue(true)
      await submit()
      expect(saves()).toEqual([{ logic: 'and', conditions: [HIGH], watchlist_ids: ['wl-2'] }])
    })

    it('still tells of a change made elsewhere meanwhile', async () => {
      await loseAnswer(() => stored({ conditions: [VENDOR] }))
      expect(get('form-error').text()).toBe(MAYBE)
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toContain('The conditions of this rule were changed elsewhere')
    })

    it('does nothing more when the page was left meanwhile', async () => {
      await openEdit()
      await get('rule-name').setValue('Mine')
      let answer!: (result: unknown) => void
      api.PATCH.mockResolvedValue(lost)
      api.GET.mockImplementation((p) =>
        p === RULE ? new Promise((resolve) => (answer = resolve)) : Promise.resolve(answers[p]),
      )
      await submit()
      await leaveForm(router, '/alert-rules')
      answer(ok(makeAlertRule({ name: 'Mine', conditions: [HIGH] })))
      await flushPromises()
      expect(path()).toBe('/alert-rules')
    })

    it('says that nothing was sent when the rule could not even be read before', async () => {
      await openEdit()
      await get('condition-value').setValue('low')
      answers[RULE] = lost
      await submit()
      expect(saves()).toEqual([])
      expect(get('form-error').text()).toBe('Could not reach the server. Check your connection and try again.')
    })
  })

  describe('preview', () => {
    it('takes the draft as it is, and is outside the form', async () => {
      await openNew()
      await get('condition-value').setValue('high')
      posts[DRY_RUN] = ok({ match_count: 0, candidates_evaluated: 0, partial: false, sample_cves: [] })
      await get('preview-form').trigger('submit')
      await flushPromises()
      expect(sent('POST', DRY_RUN)).toEqual([
        { logic: 'and', conditions: [HIGH], watchlist_ids: [], lookback_days: 30 },
      ])
      expect(saves()).toEqual([])
      expect(get('preview-form').element.closest('[data-testid="rule-form"]')).toBeNull()
    })

    it('of an unfinished query shows what is missing', async () => {
      await openNew()
      await get('preview-form').trigger('submit')
      await flushPromises()
      expect(get('condition-messages').text()).toBe('Choose a value.')
      expect(document.activeElement).toBe(get('condition-value').element)
      expect(sent('POST', DRY_RUN)).toEqual([])
    })

    it('puts the messages of a refusal at the conditions', async () => {
      await openNew()
      await get('condition-value').setValue('high')
      posts[DRY_RUN] = problem(422, undefined, 'validation failed', {
        errors: [{ location: 'body.conditions[0].value', message: 'bad value' }],
      })
      await get('preview-form').trigger('submit')
      await flushPromises()
      expect(get('condition-messages').text()).toBe('bad value')
      expect(document.activeElement).toBe(get('condition-value').element)
    })
  })
})
