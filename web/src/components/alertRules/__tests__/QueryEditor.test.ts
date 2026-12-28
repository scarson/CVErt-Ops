// ABOUTME: Tests for the query editor as a page uses it: the query it emits, its two views and its messages.
// ABOUTME: Nothing typed may be lost by switching views, and each message must stay with its condition.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import type { EditedQuery, RuleQuery } from '@/lib/alertRules/draft'
import { PROBLEM_RATE_LIMITED } from '@/lib/api/problems'
import { makeOrg, makeUser, ok, problem } from '@/__tests__/fixtures'

const mockPOST = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({ default: { POST: (...args: unknown[]) => mockPOST(...args) } }))

import QueryEditor from '../QueryEditor.vue'

type Entry = { index: number; message: string }

function verdict(errors: Entry[] = [], warnings: Entry[] = []) {
  return ok({ valid: errors.length === 0, errors, warnings, is_epss_only: false, has_epss_condition: false })
}

const severity = (value: unknown) => ({ field: 'severity', operator: 'eq', value })
const all = (...conditions: unknown[]): RuleQuery => ({ logic: 'and', conditions })

let wrapper: VueWrapper<InstanceType<typeof QueryEditor>>

async function mountEditor(initial: RuleQuery | null, props: Record<string, unknown> = {}) {
  wrapper = mount(QueryEditor, { attachTo: document.body, props: { initial, ...props } })
  await vi.advanceTimersByTimeAsync(0)
}

// What the page has last been told.
const lastChange = () => wrapper.emitted<[EditedQuery]>('change')!.at(-1)![0]
const touched = () => lastChange().touched
function state() {
  const { query, blocked } = lastChange()
  return { query, blocked }
}

const get = (testid: string) => wrapper.get<HTMLInputElement>(`[data-testid="${testid}"]`)
const rows = () => wrapper.findAll('[data-testid="condition"]')
const inRow = (n: number, testid: string) => rows()[n - 1]!.get<HTMLInputElement>(`[data-testid="${testid}"]`)
const rowMessages = (n: number) => inRow(n, 'condition-messages').text()
const jsonText = () => get('query-json').element.value
const settle = () => vi.advanceTimersByTimeAsync(500)

async function open(view: 'builder' | 'json') {
  await get(`tab-${view}`).trigger('mousedown', { button: 0 })
  await vi.advanceTimersByTimeAsync(0)
}

describe('QueryEditor', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    localStorage.clear()
    mockPOST.mockReset()
    mockPOST.mockResolvedValue(verdict())
    const auth = useAuthStore()
    auth.user = makeUser({ orgs: [makeOrg()] })
    auth.setActiveOrg('org-1')
  })

  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
  })

  describe('builder', () => {
    it('starts with one empty condition, blocked and without an error', async () => {
      await mountEditor(null)
      expect(wrapper.emitted('change')).toHaveLength(1)
      expect(state()).toEqual({ query: null, blocked: true })
      expect(rows()).toHaveLength(1)
      expect(wrapper.find('[aria-invalid="true"]').exists()).toBe(false)
      await settle()
      expect(mockPOST).not.toHaveBeenCalled()
    })

    it('emits the query as it is built', async () => {
      await mountEditor(null)
      await inRow(1, 'condition-value').setValue('high')
      expect(state()).toEqual({ query: all(severity('high')), blocked: false })

      await get('add-condition').trigger('click')
      expect(state()).toEqual({ query: null, blocked: true })
      await inRow(2, 'condition-field').setValue('epss_score')
      await inRow(2, 'condition-operator').setValue('gte')
      await inRow(2, 'condition-value').setValue('0.5')
      await get('query-logic').setValue('or')

      expect(state()).toEqual({
        query: { logic: 'or', conditions: [severity('high'), { field: 'epss_score', operator: 'gte', value: 0.5 }] },
        blocked: false,
      })
    })

    it('opens a stored query without changing it', async () => {
      const stored = all(severity('high'), { field: 'cve_id', operator: 'in', value: ['CVE-1', 'CVE-2'] })
      await mountEditor(stored)
      expect(rows()).toHaveLength(2)
      expect(state()).toEqual({ query: stored, blocked: false })
    })

    it('says that it holds something else than when it opened, until that is back', async () => {
      await mountEditor(all(severity('high')))
      expect(touched()).toBe(false)
      await get('add-condition').trigger('click')
      expect(touched()).toBe(true)
      await rows()[1]!.get('[data-testid="remove-condition"]').trigger('click')
      expect(touched()).toBe(false)

      await open('json')
      expect(touched()).toBe(false)
      const text = jsonText()
      await get('query-json').setValue('{')
      expect(touched()).toBe(true)
      await get('query-json').setValue(text)
      expect(touched()).toBe(false)
      await get('query-json').setValue(text.replace('high', 'low'))
      await open('builder')
      expect(touched()).toBe(true)
    })

    it('checks with the watchlists it is given', async () => {
      await mountEditor(all(severity('high')), { watchlistIds: ['wl-1'] })
      await settle()
      expect(mockPOST.mock.calls[0]![1]).toMatchObject({ body: { watchlist_ids: ['wl-1'] } })
    })
  })

  describe('a query with more text searches than a rule may hold', () => {
    const search = (value: string) => ({ field: 'description_primary', operator: 'contains', value })
    const searches = (n: number) => Array.from({ length: n }, (_, i) => search(`word ${i}`))
    const TOO_MANY = 'a rule may hold at most 10 text search conditions'

    it('is refused in both views, without asking the server', async () => {
      await mountEditor(all(severity('high'), ...searches(11)))
      expect(state().blocked).toBe(true)
      await settle()
      expect(get('query-messages').text()).toContain(TOO_MANY)
      await open('json')
      await settle()
      expect(get('query-messages').text()).toContain(TOO_MANY)
      expect(state().blocked).toBe(true)
      expect(mockPOST).not.toHaveBeenCalled()
    })

    it('is taken once a search is removed or replaced', async () => {
      await mountEditor(all(...searches(11)))
      await settle()
      await inRow(11, 'condition-field').setValue('severity')
      await inRow(11, 'condition-value').setValue('high')
      await settle()
      expect(get('query-messages').text()).toBe('')
      expect(state()).toEqual({ query: all(...searches(10), severity('high')), blocked: false })
      expect(mockPOST).toHaveBeenCalledTimes(1)
    })

    it('gets the focus on its message when saving is attempted', async () => {
      await mountEditor(all(...searches(11)))
      await wrapper.vm.focusFirstError()
      expect(document.activeElement).toBe(get('query-messages').element)
      expect(get('query-messages').get('[role="alert"]').text()).toContain(TOO_MANY)
    })
  })

  describe('messages of a check', () => {
    it('are at their conditions, or above the list when they are about the whole', async () => {
      mockPOST.mockResolvedValue(
        verdict(
          [{ index: 1, message: 'bad severity' }, { index: -1, message: 'can never match' }],
          [{ index: 0, message: 'may be slow' }],
        ),
      )
      await mountEditor(all(severity('high'), severity('low')))
      await settle()

      expect(rowMessages(1)).toBe('Warning: may be slow')
      expect(rowMessages(2)).toBe('bad severity')
      expect(inRow(2, 'condition-value').attributes('aria-invalid')).toBe('true')
      expect(inRow(1, 'condition-value').attributes('aria-invalid')).toBeUndefined()
      const describedby = inRow(2, 'condition-value').attributes('aria-describedby')!
      expect(document.getElementById(describedby)!.textContent).toContain('bad severity')
      expect(get('query-messages').text()).toBe('can never match')
      expect(state().blocked).toBe(true)
    })

    it('do not interrupt typing', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
      expect(inRow(1, 'condition-messages').attributes('aria-live')).toBe('polite')
    })

    it('do not block when they are warnings', async () => {
      mockPOST.mockResolvedValue(verdict([], [{ index: 0, message: 'may be slow' }, { index: -1, message: 'x' }]))
      await mountEditor(all(severity('high')))
      await settle()
      expect(state().blocked).toBe(false)
      expect(get('query-messages').text()).toBe('Warning: x')
    })

    it('stay with their condition when an earlier one is removed', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 2, message: 'about low' }]))
      await mountEditor(all(severity('high'), severity('medium'), severity('low')))
      await settle()
      await inRow(1, 'remove-condition').trigger('click')

      expect(rowMessages(1)).toBe('')
      expect(rowMessages(2)).toBe('about low')
    })

    it('go to the right condition when one was removed while the check was under way', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)))
      await mountEditor(all(severity('high'), severity('medium')))
      await settle()
      // An unfinished row stops the next check, not the one that is on its way.
      await inRow(1, 'remove-condition').trigger('click')
      answer(verdict([{ index: 1, message: 'about medium' }]))
      await vi.advanceTimersByTimeAsync(0)
      expect(rowMessages(1)).toBe('')

      mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'about medium' }]))
      await settle()
      expect(rowMessages(1)).toBe('about medium')
    })

    it('go away, and stop blocking, with the condition they are about', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 1, message: 'bad' }]))
      await mountEditor(all(severity('high'), severity('medium')))
      await settle()
      expect(state().blocked).toBe(true)
      await inRow(2, 'remove-condition').trigger('click')
      expect(wrapper.text()).not.toContain('bad')
      expect(state().blocked).toBe(false)
    })

    it('go away when the condition is about another field', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await inRow(1, 'condition-field').setValue('cve_id')
      expect(rowMessages(1)).toBe('')
      await inRow(1, 'condition-value').setValue('CVE-2024-1')
      expect(rowMessages(1)).toBe('')
    })

    it('go away when the condition has another operator', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await inRow(1, 'condition-operator').setValue('neq')
      expect(rowMessages(1)).toBe('')
      expect(state().blocked).toBe(false)
    })

    it('go away while the condition is unfinished, which blocks by itself', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await inRow(1, 'condition-value').setValue('')
      expect(rowMessages(1)).toBe('')
      expect(state()).toEqual({ query: null, blocked: true })
    })

    it('find their condition when the view changed while the check was under way', async () => {
      let answer!: (result: unknown) => void
      mockPOST.mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)))
      await mountEditor(null)
      await open('json')
      await get('query-json').setValue(JSON.stringify(all(severity('high'), severity('low'))))
      await settle()
      await open('builder')
      answer(verdict([{ index: 1, message: 'about low' }]))
      await vi.advanceTimersByTimeAsync(0)
      expect(rowMessages(2)).toBe('about low')
      expect(mockPOST).toHaveBeenCalledTimes(1)
    })

    it('are replaced by those of the next check', async () => {
      mockPOST.mockResolvedValueOnce(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await inRow(1, 'condition-value').setValue('low')
      expect(rowMessages(1)).toBe('bad')
      await settle()
      expect(rowMessages(1)).toBe('')
      expect(state().blocked).toBe(false)
    })

    it('stop blocking when the query is changed, before the next check has ended', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      expect(state().blocked).toBe(true)
      await inRow(1, 'condition-value').setValue('low')
      expect(state()).toEqual({ query: all(severity('low')), blocked: false })
      await settle()
      expect(state()).toEqual({ query: all(severity('low')), blocked: true })
    })

    it('keep blocking when only the view changes', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'bad' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await open('json')
      expect(state().blocked).toBe(true)
      await open('builder')
      expect(state().blocked).toBe(true)
    })

    it('leave saving possible when the check itself fails, and say so', async () => {
      mockPOST.mockResolvedValue(problem(429, PROBLEM_RATE_LIMITED, 'rate limit exceeded'))
      await mountEditor(all(severity('high')))
      await settle()
      expect(state().blocked).toBe(false)
      expect(get('check-failed').text()).toContain('could not be checked')
    })
  })

  describe('focusFirstError', () => {
    it('shows what is missing in each unfinished condition and focuses the first', async () => {
      await mountEditor(all(severity('high')))
      await get('add-condition').trigger('click')
      await get('add-condition').trigger('click')
      await inRow(3, 'condition-field').setValue('epss_score')
      expect(rowMessages(2)).toBe('')

      await wrapper.vm.focusFirstError()

      expect(rowMessages(1)).toBe('')
      expect(rowMessages(2)).toBe('Choose a value.')
      expect(rowMessages(3)).toBe('Enter a number.')
      expect(inRow(2, 'condition-messages').find('[role="alert"]').exists()).toBe(true)
      expect(document.activeElement).toBe(inRow(2, 'condition-value').element)

      await inRow(2, 'condition-value').setValue('low')
      expect(rowMessages(2)).toBe('')
      // Typing goes on: what is still missing is not read out at once.
      expect(rowMessages(3)).toBe('Enter a number.')
      expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    })

    it('does not mark a condition added afterwards', async () => {
      await mountEditor(null)
      await wrapper.vm.focusFirstError()
      await get('add-condition').trigger('click')
      expect(rowMessages(1)).toBe('Choose a value.')
      expect(rowMessages(2)).toBe('')
    })

    it.each([
      ['severity', 'in', 'Choose at least one value.', 'input'],
      ['affected.ecosystem', 'in', 'Add at least one ecosystem to the list.', 'select'],
      ['cwe_ids', 'contains_any', 'Enter at least one value.', 'textarea'],
      ['date_published', 'gt', 'Enter a date and time.', 'input'],
      ['description_primary', 'contains', 'Enter a value.', 'input'],
    ])('focuses the control for %s %s', async (field, operator, message, element) => {
      await mountEditor(null)
      await inRow(1, 'condition-field').setValue(field)
      await inRow(1, 'condition-operator').setValue(operator)
      await wrapper.vm.focusFirstError()
      expect(rowMessages(1)).toBe(message)
      expect(document.activeElement!.matches(`[data-value] ${element}`)).toBe(true)
    })

    it('asks for a condition when there is none', async () => {
      await mountEditor(all(severity('high')))
      await inRow(1, 'remove-condition').trigger('click')
      expect(state()).toEqual({ query: null, blocked: true })
      expect(get('query-messages').text()).toBe('')
      await wrapper.vm.focusFirstError()
      expect(get('query-messages').text()).toBe('Add at least one condition.')
      expect(document.activeElement).toBe(get('add-condition').element)
    })

    it('focuses a message about the whole query', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: -1, message: 'can never match' }]))
      await mountEditor(all(severity('high')))
      await settle()
      await wrapper.vm.focusFirstError()
      expect(document.activeElement!.textContent).toContain('can never match')
    })

    it('focuses the text of the JSON view, and shows its message at once', async () => {
      await mountEditor(all(severity('high')))
      await open('json')
      await get('query-json').setValue('{')
      expect(wrapper.text()).not.toContain('not valid JSON')
      await wrapper.vm.focusFirstError()
      expect(wrapper.text()).toContain('not valid JSON')
      expect(document.activeElement).toBe(get('query-json').element)
    })
  })

  describe('messages of a failed save', () => {
    const submitErrors = [
      { location: 'conditions[1].severity', message: 'refused value' },
      { location: 'conditions', message: 'refused as a whole' },
    ]

    it('are read out at once and stay with their condition', async () => {
      await mountEditor(all(severity('high'), severity('low')))
      await settle()
      await wrapper.setProps({ submitErrors })
      expect(rowMessages(2)).toBe('refused value')
      expect(inRow(2, 'condition-messages').find('[role="alert"]').exists()).toBe(true)
      expect(get('query-messages').text()).toBe('refused as a whole')

      await inRow(1, 'remove-condition').trigger('click')
      expect(rowMessages(1)).toBe('refused value')
    })

    it('do not block another attempt, and go away after a check of the changed query', async () => {
      await mountEditor(all(severity('high'), severity('low')))
      await settle()
      await wrapper.setProps({ submitErrors })
      expect(state().blocked).toBe(false)
      await inRow(2, 'condition-value').setValue('medium')
      expect(rowMessages(2)).toBe('refused value')
      await settle()
      expect(rowMessages(2)).toBe('')
      expect(get('query-messages').text()).toBe('')
    })

    it('are not hidden by a check of the same query that ends later', async () => {
      await mountEditor(all(severity('high'), severity('low')))
      await wrapper.setProps({ submitErrors })
      await settle()
      expect(mockPOST).toHaveBeenCalledTimes(1)
      expect(rowMessages(2)).toBe('refused value')
    })
  })

  describe('JSON view', () => {
    it('shows the query of the builder and gives it back unchanged', async () => {
      const stored = all(severity('high'), severity('low'))
      await mountEditor(stored)
      await open('json')
      expect(JSON.parse(jsonText())).toEqual(stored)
      expect(state()).toEqual({ query: stored, blocked: false })
      await open('builder')
      expect(rows()).toHaveLength(2)
      expect(state()).toEqual({ query: stored, blocked: false })
    })

    it('does not lose an unfinished condition', async () => {
      await mountEditor(all(severity('high')))
      await get('add-condition').trigger('click')
      await inRow(2, 'condition-field').setValue('epss_score')
      await open('json')
      expect(JSON.parse(jsonText()).conditions[1]).toEqual({ field: 'epss_score', operator: 'gt', value: null })
      await open('builder')
      expect(rows()).toHaveLength(2)
      expect(inRow(2, 'condition-field').element.value).toBe('epss_score')
      expect(state()).toEqual({ query: null, blocked: true })
    })

    it('takes an edit back to the builder', async () => {
      await mountEditor(all(severity('high')))
      await open('json')
      await get('query-json').setValue(JSON.stringify({ logic: 'or', conditions: [severity('low'), severity('none')] }))
      expect(state().query).toEqual({ logic: 'or', conditions: [severity('low'), severity('none')] })
      await open('builder')
      expect(rows()).toHaveLength(2)
      expect(get('query-logic').element.value).toBe('or')
      expect(inRow(1, 'condition-value').element.value).toBe('low')
    })

    it('opens a stored query that the builder cannot show, unchanged and with the reason', async () => {
      const stored = all(severity('high'), { field: 'vendor', operator: 'eq', value: 'x' })
      await mountEditor(stored)
      expect(get('tab-json').attributes('aria-selected')).toBe('true')
      expect(JSON.parse(jsonText())).toEqual(stored)
      expect(get('builder-refusal').text()).toContain('condition 2')
      expect(get('builder-refusal').text()).toContain('"vendor"')
      expect(get('query-messages').text()).toBe('Condition 2: unknown field "vendor"')
      expect(state()).toEqual({ query: stored, blocked: true })
    })

    it('stays when the builder cannot show the text, and keeps the text', async () => {
      await mountEditor(all(severity('high')))
      await open('json')
      const text = '{"logic":"and","conditions":[{"field":"vendor","operator":"eq","value":"x"}]}'
      await get('query-json').setValue(text)
      expect(wrapper.find('[data-testid="builder-refusal"]').exists()).toBe(false)
      get('tab-builder').element.focus()
      await open('builder')

      expect(get('tab-json').attributes('aria-selected')).toBe('true')
      expect(jsonText()).toBe(text)
      expect(get('builder-refusal').text()).toContain('condition 1')
      expect(document.activeElement).toBe(get('tab-builder').element)
      expect(state().query).toEqual(JSON.parse(text))

      await get('query-json').setValue(JSON.stringify(all(severity('low'))))
      expect(wrapper.find('[data-testid="builder-refusal"]').exists()).toBe(false)
    })

    it('waits for a pause in typing before it gives another reason', async () => {
      const vendor = (name: string) => JSON.stringify(all({ field: name, operator: 'eq', value: 'x' }))
      await mountEditor(JSON.parse(vendor('ve')))
      const reason = () => get('builder-refusal').text()
      expect(reason()).toContain('"ve"')
      await get('query-json').setValue(vendor('ven'))
      await vi.advanceTimersByTimeAsync(400)
      await get('query-json').setValue(vendor('vend'))
      await vi.advanceTimersByTimeAsync(400)
      expect(reason()).toContain('"ve"')
      await vi.advanceTimersByTimeAsync(100)
      expect(reason()).toContain('"vend"')

      await get('query-json').setValue(vendor('vendor'))
      await open('builder')
      expect(reason()).toContain('"vendor"')
    })

    it.each([
      ['text that is not JSON', '{"logic":', 'not valid JSON'],
      ['another logic', '{"logic":"xor","conditions":[]}', '"logic"'],
      ['a member that would be dropped', '{"logic":"and","conditions":[],"watchlist_ids":[]}', '"watchlist_ids"'],
      ['a member given twice', '{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high","value":"low"}]}', '"value" is given twice'],
    ])('blocks on %s and says why', async (_name, text, message) => {
      await mountEditor(all(severity('high')))
      await open('json')
      await get('query-json').setValue(text)
      expect(state()).toEqual({ query: null, blocked: true })
      await settle()
      expect(get('json-error').text()).toContain(message)
      expect(get('query-json').attributes('aria-invalid')).toBe('true')

      await open('builder')
      expect(get('tab-json').attributes('aria-selected')).toBe('true')
      expect(jsonText()).toBe(text)
    })

    it('refuses a value that names nothing before it sends the query, at its condition', async () => {
      await mountEditor(all(severity('high')))
      await settle()
      await open('json')
      mockPOST.mockClear()
      const list = (value: unknown) => ({ field: 'cve_id', operator: 'not_in', value })
      const query = all(severity('high'), list([]), list(['CVE-1', null]))
      await get('query-json').setValue(JSON.stringify(query))
      expect(state()).toEqual({ query, blocked: true })
      expect(get('query-json').attributes('aria-invalid')).toBe('true')
      expect(get('query-messages').text()).toBe('')

      await settle()
      const messages = () => get('query-messages').findAll('p').map((p) => p.text())
      expect(messages()).toEqual([
        'Condition 2: value must list at least one item',
        'Condition 3: value[1] must be a string, not null',
      ])
      expect(mockPOST).not.toHaveBeenCalled()

      await get('query-json').setValue(JSON.stringify(all(severity('high'), list(['CVE-1']))))
      expect(messages()).toEqual([])
      expect(state().blocked).toBe(false)
      expect(get('query-json').attributes('aria-invalid')).toBeUndefined()
      await settle()
      expect(mockPOST).toHaveBeenCalledTimes(1)
    })

    it('says at once what an attempt to save would be refused for', async () => {
      await mountEditor(all(severity('high')))
      await open('json')
      await get('query-json').setValue(JSON.stringify(all({ field: 'severity', operator: 'in', value: null })))
      expect(get('query-messages').text()).toBe('')
      await wrapper.vm.focusFirstError()
      expect(get('query-messages').get('[role="alert"]').text()).toBe(
        'Condition 1: value must be an array of strings, not null',
      )
      expect(document.activeElement).toBe(get('query-json').element)
    })

    it('replaces the last check\'s messages by its own', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: 0, message: 'from the server' }]))
      await mountEditor(all(severity('high')))
      await open('json')
      await settle()
      expect(get('query-messages').text()).toBe('Condition 1: from the server')
      await get('query-json').setValue(JSON.stringify(all(5)))
      await settle()
      expect(get('query-messages').text()).toBe('Condition 1: a condition must be an object, not a number')
    })

    it('names the condition of each message', async () => {
      mockPOST.mockResolvedValue(
        verdict([{ index: 2, message: 'bad' }, { index: -1, message: 'as a whole' }], [{ index: 0, message: 'slow' }]),
      )
      await mountEditor(all(severity('high'), severity('low'), severity('none')))
      await open('json')
      await settle()
      expect(get('query-messages').findAll('p').map((p) => p.text())).toEqual([
        'Condition 3: bad',
        'as a whole',
        'Warning: Condition 1: slow',
      ])
      expect(state().blocked).toBe(true)
    })

    it('does not check again for a change of view', async () => {
      await mountEditor(all(severity('high')))
      await settle()
      await open('json')
      await settle()
      await open('builder')
      await settle()
      expect(mockPOST).toHaveBeenCalledTimes(1)
    })

    it('keeps messages with their conditions on the way back to the builder', async () => {
      mockPOST.mockResolvedValue(verdict([{ index: 1, message: 'about low' }]))
      await mountEditor(null)
      await open('json')
      await get('query-json').setValue(JSON.stringify(all(severity('high'), severity('low'))))
      await settle()
      await open('builder')
      expect(rowMessages(2)).toBe('about low')
      expect(state().blocked).toBe(true)
    })
  })
})
