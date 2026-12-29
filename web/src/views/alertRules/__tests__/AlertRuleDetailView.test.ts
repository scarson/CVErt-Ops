// ABOUTME: Tests the alert rule page inside a real router: states, actions by role and status, and polling.
// ABOUTME: Asserts the exact bodies sent, because the API reads a condition in one as a changed query.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import type { Router } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { isRunning, type RuleStatus } from '@/lib/alertRules/status'
import { PROBLEM_ORG_SUSPENDED } from '@/lib/api/problems'
import {
  makeAlertEvent,
  makeAlertRule,
  makeChannel,
  makeWatchlist,
  ok,
  problem,
} from '@/__tests__/fixtures'
import { cleanupPortals, clickTestId, findTestId, bodyText, setInputValue } from '@/__tests__/dom'
import { mountAt, signIn } from '@/__tests__/page'

const api = vi.hoisted(() => {
  const method = () => vi.fn<(...args: any[]) => any>()
  return { GET: method(), PATCH: method(), DELETE: method() }
})
vi.mock('@/lib/api/client', () => ({ default: api }))

// Imported here so that loading them does not count against the first test's time.
import '@/views/alertRules/AlertRuleDetailView.vue'
import '@/views/channels/ChannelListView.vue'

const RULE = '/orgs/{org_id}/alert-rules/{id}'
let answers: Record<string, unknown>
let wrapper: VueWrapper
let router: Router

async function openPage({ role = 'member', path = '/alert-rules/rule-001' } = {}) {
  signIn(role)
  ;({ wrapper, router } = await mountAt(path))
}

function setRule(overrides: Parameters<typeof makeAlertRule>[0]) {
  answers[RULE] = ok(makeAlertRule(overrides))
}

const ruleRequests = () => api.GET.mock.calls.filter((c) => c[0] === RULE)
const get = (testid: string) => wrapper.get<HTMLElement>(`[data-testid="${testid}"]`)
const has = (testid: string) => wrapper.find(`[data-testid="${testid}"]`).exists()
async function press(testid: string) {
  await clickTestId(testid)
  await flushPromises()
}
const path = () => router.currentRoute.value.fullPath

const STATUSES: RuleStatus[] = ['draft', 'activating', 'active', 'error', 'disabled']

describe('AlertRuleDetailView', () => {
  beforeEach(() => {
    for (const method of Object.values(api)) method.mockReset()
    answers = {
      [RULE]: ok(makeAlertRule()),
      '/orgs/{org_id}/alert-rules': ok({ items: [] }),
      '/orgs/{org_id}/alert-rules/{id}/channels': ok({ items: [makeChannel()] }),
      '/orgs/{org_id}/channels': ok({ items: [makeChannel()] }),
      '/orgs/{org_id}/alert-events': ok({ items: [makeAlertEvent()] }),
      '/orgs/{org_id}/watchlists': ok({ items: [makeWatchlist({ id: 'wl-1', name: 'Production' })] }),
    }
    api.GET.mockImplementation((p) => Promise.resolve(answers[p]))
  })
  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
    vi.useRealTimers()
  })

  describe('states', () => {
    it('says that it is loading, under a heading', async () => {
      api.GET.mockReturnValue(new Promise(() => {}))
      await openPage()
      expect(wrapper.get('h1').text()).toBe('Alert Rule')
      expect(wrapper.text()).toContain('Loading the alert rule...')
      expect(has('delete-rule')).toBe(false)
    })

    it('shows the rule in words, with its watchlists by name', async () => {
      setRule({
        name: '<i>x</i>',
        logic: 'or',
        conditions: [
          { field: 'severity', operator: 'eq', value: 'high' },
          { field: 'vendor', operator: 'eq', value: '<img src=x>' },
        ],
        watchlist_ids: ['wl-1', 'deadbeef-0000'],
      })
      await openPage()
      expect(wrapper.get('h1').text()).toBe('<i>x</i>')
      expect(get('rule-conditions').findAll('li').map((li) => li.text())).toEqual([
        'Severity is high',
        '{"field":"vendor","operator":"eq","value":"<img src=x>"}',
      ])
      expect(get('rule-conditions').text()).toContain('any of these')
      expect(get('rule-watchlists').text()).toContain('Production')
      expect(get('rule-watchlists').text()).toContain('Deleted watchlist (deadbeef)')
      expect(wrapper.find('img').exists()).toBe(false)
    })

    it('names the items that match, and loads them again when the rule gets other watchlists', async () => {
      const EVENTS = '/orgs/{org_id}/alert-events'
      const matching = (package_name: string) =>
        ok({
          items: [
            makeAlertEvent({
              rule: {
                name: 'Rule',
                deleted: false,
                matched_watchlist_items: [
                  { watchlist_id: 'wl', item_id: package_name, item_type: 'package', ecosystem: 'npm', package_name, version: '1.0.0' },
                ],
              },
            }),
          ],
        })
      const queries = () => api.GET.mock.calls.filter((c) => c[0] === EVENTS).map((c) => (c[1] as any).params.query.expand)
      setRule({ status: 'active', watchlist_ids: ['wl-1'] })
      answers[EVENTS] = matching('lodash')
      await openPage()
      expect(get('matched-items').text()).toBe('npm/lodash 1.0.0')
      expect(queries()).toEqual(['rule'])

      // The answer of a change made here can hold a change that someone else made to the lists.
      api.PATCH.mockResolvedValue(ok(makeAlertRule({ status: 'disabled', watchlist_ids: ['wl-2'] })))
      setRule({ status: 'disabled', watchlist_ids: ['wl-2'] })
      answers[EVENTS] = matching('fastify')
      await press('toggle-rule')
      await press('confirm-action')
      expect(get('matched-items').text()).toBe('npm/fastify 1.0.0')
    })

    it('links watchlists whose names are beyond those it loads, and calls none deleted', async () => {
      setRule({ status: 'active', watchlist_ids: ['deadbeef-0000'] })
      answers['/orgs/{org_id}/watchlists'] = ok({ items: [makeWatchlist({ id: 'wl-1' })], next_cursor: 'more' })
      await openPage()
      const link = get('rule-watchlists').get('a[href="/watchlists/deadbeef-0000"]')
      expect(link.text()).toBe('Watchlist (deadbeef), name not loaded')
      expect(get('rule-watchlists').text()).not.toContain('this rule matches no CVE')
    })

    it.each([
      [['deadbeef-0000', 'feedbeef-0000'], true],
      [['deadbeef-0000', 'wl-1'], false],
    ])('says that a rule matches nothing when its watchlists %j are all deleted: %s', async (ids, said) => {
      setRule({ status: 'active', watchlist_ids: ids })
      await openPage()
      expect(get('rule-watchlists').text().includes('this rule matches no CVE')).toBe(said)
    })

    it('does not load watchlists for a rule without any', async () => {
      await openPage()
      expect(api.GET.mock.calls.some((c) => c[0] === '/orgs/{org_id}/watchlists')).toBe(false)
      expect(get('rule-conditions').text()).not.toContain('any of these')
    })

    it('says that the rule was not found', async () => {
      answers[RULE] = problem(404, undefined, 'not found')
      await openPage()
      expect(wrapper.text()).toContain('Not found')
      expect(wrapper.get('a[href="/alert-rules"]').text()).toContain('Back to alert rules')
    })

    it('says that the organization is suspended, with no controls', async () => {
      answers[RULE] = problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended')
      await openPage()
      expect(wrapper.text()).toContain('Organization suspended')
      expect(has('toggle-rule')).toBe(false)
    })

    it('shows a refusal', async () => {
      answers[RULE] = problem(403, undefined, 'forbidden')
      await openPage()
      expect(wrapper.text()).toContain('You do not have access to this page')
    })

    it('shows a failure and loads again on request', async () => {
      api.GET.mockRejectedValueOnce(new Error('Network error'))
      await openPage()
      expect(wrapper.get('[role="alert"]').text()).toContain('Failed to load the alert rule')
      await press('retry')
      expect(wrapper.get('h1').text()).toBe('Critical CVEs')
    })

    it('loads the other rule when the address changes', async () => {
      await openPage()
      setRule({ id: 'rule-002', name: 'Second' })
      await router.push('/alert-rules/rule-002')
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('Second')
      expect(ruleRequests().at(-1)![1].params.path).toEqual({ org_id: 'org-1', id: 'rule-002' })
      const events = api.GET.mock.calls.filter((c) => c[0] === '/orgs/{org_id}/alert-events')
      expect(events.at(-1)![1].params.query.rule_id).toBe('rule-002')
    })

    it('goes to the list when another organization is chosen', async () => {
      await openPage()
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      await vi.waitFor(() => expect(path()).toBe('/alert-rules'))
      expect(ruleRequests()).toHaveLength(1)
    })
  })

  describe('sections', () => {
    it('link to the channel page of an organization that has none', async () => {
      answers['/orgs/{org_id}/alert-rules/{id}/channels'] = ok({ items: [] })
      answers['/orgs/{org_id}/channels'] = ok({ items: [] })
      await openPage()
      await wrapper.get('a[href="/settings/channels"]').trigger('click')
      await vi.waitFor(() => expect(wrapper.get('h1').text()).toBe('Notification Channels'))
      expect(path()).toBe('/settings/channels')
    })

    it('warn that a rule without channels notifies nobody', async () => {
      answers['/orgs/{org_id}/alert-rules/{id}/channels'] = ok({ items: [] })
      await openPage()
      expect(wrapper.text()).toContain('This rule notifies nobody until you add a channel.')
      expect(wrapper.text()).toContain('CVE-2024-12345')
    })

    it('do not tell a viewer to add a channel', async () => {
      answers['/orgs/{org_id}/alert-rules/{id}/channels'] = ok({ items: [] })
      await openPage({ role: 'viewer' })
      expect(get('no-channels-bound').text()).toBe('This rule has no channels, so it notifies nobody.')
    })
  })

  // The free tier gives an organization 60 requests a minute and 10 at once, for all its users.
  describe('requests', () => {
    const paths = () => api.GET.mock.calls.map((c) => (c[0] as string).replace('/orgs/{org_id}', '')).sort()

    it.each<[string, string, Parameters<typeof makeAlertRule>[0], string[]]>([
      ['member', 'a running rule', {}, ['/alert-events', '/alert-rules/{id}', '/alert-rules/{id}/channels', '/channels']],
      ['viewer', 'a running rule', {}, ['/alert-events', '/alert-rules/{id}', '/alert-rules/{id}/channels']],
      ['member', 'a draft', { status: 'draft' }, ['/alert-rules/{id}', '/alert-rules/{id}/channels', '/channels']],
    ])('a %s opens %s with these', async (role, _what, rule, expected) => {
      setRule(rule)
      await openPage({ role })
      expect(paths()).toEqual(expected)
    })

    it('ask for no more pages of watchlists once every name is known', async () => {
      answers['/orgs/{org_id}/watchlists'] = ok({
        items: [makeWatchlist({ id: 'wl-1', name: 'Production' }), makeWatchlist({ id: 'wl-2', name: 'Lab' })],
        next_cursor: 'c1',
      })
      setRule({ watchlist_ids: ['wl-2', 'wl-1'] })
      await openPage()
      expect(paths().filter((p) => p === '/watchlists')).toHaveLength(1)
      expect(get('rule-watchlists').findAll('li').map((li) => li.text())).toEqual(['Lab', 'Production'])
    })

    it.each<[RuleStatus, boolean]>([
      ['disabled', true],
      ['active', false],
    ])('are not made after a change of a rule that was %s: its answer is the rule', async (status, enabled) => {
      setRule({ status })
      await openPage()
      api.GET.mockClear()
      api.PATCH.mockResolvedValue(ok(makeAlertRule({ status: enabled ? 'activating' : 'disabled' })))
      await press('toggle-rule')
      if (!enabled) await press('confirm-action')
      expect(get('toggle-rule').text()).toBe(enabled ? 'Disable' : 'Activate')
      expect(paths()).toEqual([])
    })
  })

  describe('controls', () => {
    const CONTROLS = ['toggle-rule', 'edit-rule', 'delete-rule', 'bind-channel-channel-001']

    it('are absent for a viewer', async () => {
      await openPage({ role: 'viewer' })
      expect(CONTROLS.filter(has)).toEqual([])
      expect(wrapper.text()).toContain('Severity is critical')
    })

    it.each(['member', 'admin', 'owner'])('are there for a %s', async (role) => {
      await openPage({ role })
      expect(CONTROLS.filter(has)).toEqual(CONTROLS)
    })

    it.each(STATUSES)('fit the status %s', async (status) => {
      setRule({ status })
      await openPage()
      const running = status === 'active' || status === 'activating'
      expect(get('toggle-rule').text()).toBe(running ? 'Disable' : 'Activate')
      expect(has('edit-rule')).toBe(status !== 'activating')
      expect(wrapper.text().includes('It can be edited when the scan has finished')).toBe(status === 'activating')
    })

    it.each<[RuleStatus, string]>([
      ['draft', 'Draft'],
      ['activating', 'Scanning existing CVEs. Matches found by this scan are recorded and send no notification.'],
      ['active', 'Active'],
      ['error', 'This rule is not running. Its scan failed, or the server could not evaluate its conditions.'],
      ['disabled', 'Disabled'],
    ])('explain the status %s', async (status, text) => {
      setRule({ status })
      await openPage()
      expect(wrapper.get('[role="status"]').text()).toContain(text)
    })
  })

  describe('activate', () => {
    it('sends only enabled, and shows the scan', async () => {
      setRule({ status: 'draft' })
      await openPage()
      api.PATCH.mockImplementation(() => {
        setRule({ status: 'activating' })
        return Promise.resolve(answers[RULE])
      })
      get('toggle-rule').element.focus()
      await press('toggle-rule')
      expect(api.PATCH).toHaveBeenCalledTimes(1)
      expect(api.PATCH).toHaveBeenCalledWith(RULE, {
        params: { path: { org_id: 'org-1', id: 'rule-001' } },
        body: { enabled: true },
      })
      expect(wrapper.get('[role="status"]').text()).toContain('Scanning existing CVEs')
      expect(document.activeElement).toBe(get('toggle-rule').element)
    })

    it.each([
      ['a refusal', () => Promise.resolve(problem(403, undefined, 'member role required')), 'member role required'],
      ['a suspended organization', () => Promise.resolve(problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended')), 'organization is suspended'],
      ['a network failure', () => Promise.reject(new Error('x')), 'Could not activate the rule. Please try again.'],
    ])('shows %s', async (_what, answer, text) => {
      setRule({ status: 'error' })
      await openPage()
      api.PATCH.mockImplementation(answer)
      await press('toggle-rule')
      expect(get('action-error').text()).toBe(text)
      expect(get('action-error').attributes('role')).toBe('alert')
      expect(get('toggle-rule').attributes('disabled')).toBeUndefined()
    })

    it('says which condition keeps a rule that cannot be evaluated from running', async () => {
      setRule({ status: 'error' })
      await openPage()
      api.PATCH.mockResolvedValue(
        problem(422, undefined, 'the saved rule is not valid', {
          errors: [
            { location: 'rule.conditions[1].severity', message: 'value must list at least one item' },
            { location: 'rule.conditions[2]', message: 'a condition must be an object, not null' },
          ],
        }),
      )
      await press('toggle-rule')
      expect(get('action-error').text()).toBe(
        'This rule cannot run as it is saved. Condition 2: value must list at least one item; ' +
          'Condition 3: a condition must be an object, not null. Edit the rule to correct it.',
      )
    })

    it('shows the result when the rule cannot be loaded again', async () => {
      setRule({ status: 'draft' })
      await openPage()
      api.PATCH.mockResolvedValue(ok(makeAlertRule({ status: 'activating' })))
      answers[RULE] = problem(500, undefined, 'internal error')
      await press('toggle-rule')
      expect(wrapper.get('[role="status"]').text()).toContain('Scanning existing CVEs')
    })

    it('starts to list the matches of a draft', async () => {
      setRule({ status: 'draft' })
      await openPage()
      expect(wrapper.text()).toContain('This rule has not run yet, so it has no matches.')
      expect(wrapper.text()).not.toContain('CVE-2024-12345')
      api.PATCH.mockResolvedValue(ok(makeAlertRule({ status: 'activating' })))
      await press('toggle-rule')
      expect(wrapper.text()).toContain('CVE-2024-12345')
    })
  })

  describe('disable', () => {
    it('asks first, then sends only enabled', async () => {
      await openPage()
      await press('toggle-rule')
      expect(api.PATCH).not.toHaveBeenCalled()
      expect(bodyText()).toContain(
        'CVEs that start to match while it is disabled send no notification, also after it is activated again.',
      )
      expect(findTestId('confirm-phrase')).toBeNull()
      api.PATCH.mockImplementation(() => {
        setRule({ status: 'disabled' })
        return Promise.resolve(answers[RULE])
      })
      await press('confirm-action')
      expect(api.PATCH.mock.calls).toEqual([
        [RULE, { params: { path: { org_id: 'org-1', id: 'rule-001' } }, body: { enabled: false } }],
      ])
      expect(findTestId('confirm-action')).toBeNull()
      expect(get('toggle-rule').text()).toBe('Activate')
    })

    it('shows a failure in the dialog', async () => {
      await openPage()
      await press('toggle-rule')
      api.PATCH.mockRejectedValue(new Error('x'))
      await press('confirm-action')
      expect(findTestId('confirm-error')!.textContent).toContain('Could not disable the rule. Please try again.')
    })
  })

  describe('a lost answer', () => {
    const lost: [string, () => Promise<unknown>][] = [
      ['a lost connection', () => Promise.resolve(problem(503, undefined, 'Could not reach the server. Try again.'))],
      ['a broken answer', () => Promise.reject(new Error('x'))],
    ]

    async function change(status: RuleStatus, answer: () => Promise<unknown>, latest: RuleStatus) {
      setRule({ status })
      await openPage()
      api.PATCH.mockImplementation(answer)
      setRule({ status: latest })
      await press('toggle-rule')
      if (isRunning(status)) await press('confirm-action')
    }

    it.each(lost)('to activate shows the scan when the rule turns out to run: %s', async (_what, answer) => {
      await change('draft', answer, 'activating')
      expect(wrapper.get('[role="status"]').text()).toContain('Scanning existing CVEs')
      expect(get('toggle-rule').text()).toBe('Disable')
      expect(has('action-error')).toBe(false)
    })

    it.each(lost)('to disable closes the question when the rule turns out to be disabled: %s', async (_what, answer) => {
      await change('active', answer, 'disabled')
      expect(findTestId('confirm-action')).toBeNull()
      expect(get('toggle-rule').text()).toBe('Activate')
    })

    it.each<[RuleStatus, string]>([
      ['disabled', 'action-error'],
      ['active', 'confirm-error'],
    ])('is shown when the rule is still %s', async (status, error) => {
      await change(status, lost[0]![1], status)
      expect(findTestId(error)!.textContent!.trim()).toBe('Could not reach the server. Try again.')
      expect(ruleRequests()).toHaveLength(2)
    })

    it('is shown when the rule cannot be loaded again either', async () => {
      setRule({ status: 'draft' })
      await openPage()
      api.PATCH.mockImplementation(lost[0]![1])
      answers[RULE] = problem(503, undefined, 'Could not reach the server. Try again.')
      await press('toggle-rule')
      expect(get('action-error').text()).toBe('Could not reach the server. Try again.')
      expect(get('toggle-rule').text()).toBe('Activate')
    })

    it('says only that the rule is gone when it is', async () => {
      setRule({ status: 'draft' })
      await openPage()
      api.PATCH.mockImplementation(lost[0]![1])
      answers[RULE] = problem(404, undefined, 'not found')
      await press('toggle-rule')
      expect(wrapper.text()).toContain('Not found')
      expect(has('action-error')).toBe(false)
    })
  })

  describe('delete', () => {
    it.each(STATUSES)('of a rule that is %s asks for its name if it is running', async (status) => {
      setRule({ status })
      await openPage()
      await press('delete-rule')
      const running = status === 'active' || status === 'activating'
      expect(findTestId('confirm-phrase') !== null).toBe(running)
      expect(bodyText().includes('Notifications stop.')).toBe(running)
      api.DELETE.mockResolvedValue({ response: { ok: true, status: 204, headers: new Headers() } })
      await vi.waitFor(() => expect(findTestId('confirm-action')).not.toBeNull())
      expect((findTestId('confirm-action') as HTMLButtonElement).disabled).toBe(running)
      if (running) await setInputValue('confirm-phrase', 'Critical CVEs')
      await flushPromises()
      await press('confirm-action')
      expect(api.DELETE).toHaveBeenCalledWith(RULE, { params: { path: { org_id: 'org-1', id: 'rule-001' } } })
      await vi.waitFor(() => expect(path()).toBe('/alert-rules'))
    })

    it('that fails stays on the page', async () => {
      setRule({ status: 'draft' })
      await openPage()
      await press('delete-rule')
      api.DELETE.mockResolvedValue(problem(403, PROBLEM_ORG_SUSPENDED, 'organization is suspended'))
      await press('confirm-action')
      expect(findTestId('confirm-error')!.textContent).toContain('organization is suspended')
      expect(path()).toBe('/alert-rules/rule-001')
    })

    it('of a rule that is gone already goes to the list', async () => {
      setRule({ status: 'draft' })
      await openPage()
      await press('delete-rule')
      api.DELETE.mockResolvedValue(problem(404, undefined, 'not found'))
      await press('confirm-action')
      await vi.waitFor(() => expect(path()).toBe('/alert-rules'))
    })
  })

  describe('polling', () => {
    const FAKED = { toFake: ['setTimeout', 'clearTimeout', 'Date'] as const }
    async function wait(seconds: number) {
      await vi.advanceTimersByTimeAsync(seconds * 1000)
      await flushPromises()
    }

    it('follows the scan to its end, then loads the matches again and stops', async () => {
      vi.useFakeTimers({ toFake: [...FAKED.toFake] })
      setRule({ status: 'activating' })
      await openPage()
      const eventRequests = () => api.GET.mock.calls.filter((c) => c[0] === '/orgs/{org_id}/alert-events').length
      expect(eventRequests()).toBe(1)
      get('delete-rule').element.focus()
      await wait(5)
      expect(ruleRequests()).toHaveLength(2)
      expect(eventRequests()).toBe(1)

      setRule({ status: 'active' })
      await wait(5)
      expect(ruleRequests()).toHaveLength(3)
      expect(wrapper.get('[role="status"]').text()).toContain('Active')
      expect(eventRequests()).toBe(2)
      expect(document.activeElement).toBe(get('delete-rule').element)
      await wait(60)
      expect(ruleRequests()).toHaveLength(3)
    })

    it('keeps the rule on screen when it fails, says so, and goes on', async () => {
      vi.useFakeTimers({ toFake: [...FAKED.toFake] })
      setRule({ status: 'activating' })
      await openPage()
      answers[RULE] = problem(429, undefined, 'rate limit exceeded')
      await wait(5)
      expect(has('stale')).toBe(true)
      expect(wrapper.text()).toContain('Severity is critical')
      setRule({ status: 'active' })
      await wait(5)
      expect(has('stale')).toBe(false)
      expect(wrapper.get('[role="status"]').text()).toContain('Active')
    })

    it('names the watchlists that the rule has since then', async () => {
      vi.useFakeTimers({ toFake: [...FAKED.toFake] })
      const watchlistRequests = () => api.GET.mock.calls.filter((c) => c[0] === '/orgs/{org_id}/watchlists').length
      setRule({ status: 'activating', watchlist_ids: ['wl-1'] })
      await openPage()
      await wait(5)
      expect(watchlistRequests()).toBe(1)

      answers['/orgs/{org_id}/watchlists'] = ok({ items: [makeWatchlist({ id: 'wl-9', name: 'Added' })] })
      setRule({ status: 'activating', watchlist_ids: ['wl-9'] })
      await wait(5)
      expect(get('rule-watchlists').findAll('li').map((li) => li.text())).toEqual(['Added'])
      expect(watchlistRequests()).toBe(2)
    })

    it('does not bring the scan back when it is answered after the rule was disabled', async () => {
      vi.useFakeTimers({ toFake: [...FAKED.toFake] })
      setRule({ status: 'activating' })
      await openPage()
      let answer!: (result: unknown) => void
      let aborted!: AbortSignal
      api.GET.mockImplementationOnce((_path, { signal }) => {
        aborted = signal
        return new Promise((resolve) => (answer = resolve))
      })
      await wait(5)
      api.PATCH.mockImplementation(() => {
        setRule({ status: 'disabled' })
        return Promise.resolve(answers[RULE])
      })
      await press('toggle-rule')
      await press('confirm-action')
      expect(aborted.aborted).toBe(true)
      answer(ok(makeAlertRule({ status: 'activating' })))
      await flushPromises()
      expect(get('toggle-rule').text()).toBe('Activate')
      expect(wrapper.get('[role="status"]').text()).toContain('Disabled')
    })

    it('stops when the page is left', async () => {
      vi.useFakeTimers({ toFake: [...FAKED.toFake] })
      setRule({ status: 'activating' })
      await openPage()
      await router.push('/alert-rules')
      await flushPromises()
      await wait(60)
      expect(ruleRequests()).toHaveLength(1)
    })
  })
})
