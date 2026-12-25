// ABOUTME: Tests for the list of conditions: one value editor per kind, and adding and removing rows.
// ABOUTME: Asserts the query the edits give, and where keyboard focus goes.

import { describe, it, expect, afterEach, vi } from 'vitest'
import { defineComponent, h, ref } from 'vue'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { draftFromQuery, emptyCondition, isComplete, queryFromDraft, type QueryDraft } from '@/lib/alertRules/draft'
import { MAX_CONDITIONS } from '@/lib/alertRules/vocabulary.gen'
import ConditionBuilder from '../ConditionBuilder.vue'

vi.mock('@/lib/api/client', () => ({ default: {} }))

let wrapper: VueWrapper
let draft: { value: QueryDraft }

function mountBuilder(initial: QueryDraft, stubs: Record<string, boolean> = {}) {
  const state = ref(initial)
  draft = state
  const Host = defineComponent(() => () =>
    h(ConditionBuilder, {
      modelValue: state.value,
      'onUpdate:modelValue': (value: QueryDraft) => (state.value = value),
      messages: new Map(),
    }),
  )
  wrapper = mount(Host, { attachTo: document.body, global: { stubs } })
}

function mountQuery(...conditions: [string, string, unknown][]) {
  const result = draftFromQuery({
    logic: 'and',
    conditions: conditions.map(([field, operator, value]) => ({ field, operator, value })),
  })
  if (!result.ok) throw new Error(result.reason)
  mountBuilder(result.draft)
}

const rows = () => wrapper.findAll('[data-testid="condition"]')
const row = (n: number) => rows()[n - 1]!
const part = (n: number, name: string) => row(n).get<HTMLInputElement>(`[data-testid="${name}"]`)
const conditions = () => queryFromDraft(draft.value).conditions
const labelOf = (control: { element: HTMLInputElement }) => control.element.labels![0]!.textContent!.trim()

async function choose(n: number, field: string, operator?: string) {
  await part(n, 'condition-field').setValue(field)
  if (operator) await part(n, 'condition-operator').setValue(operator)
}

describe('ConditionBuilder', () => {
  afterEach(() => wrapper.unmount())

  describe('value editors', () => {
    it.each([
      ['epss_score', 'gte', '0.5', 0.5],
      ['epss_score', 'gte', '1e-7', 1e-7],
      ['in_cisa_kev', undefined, 'false', false],
      ['severity', 'neq', 'low', 'low'],
      ['description_primary', 'contains', ' heap ', ' heap '],
      ['affected.package', 'in', 'lodash\n left-pad \n', ['lodash', 'left-pad']],
      ['cwe_ids', 'contains_any', 'CWE-79', ['CWE-79']],
      ['date_published', 'gt', '2024-01-02T03:04:05', '2024-01-02T03:04:05Z'],
      ['date_published', 'gt', '2024-01-02T03:04', '2024-01-02T03:04:00Z'],
      ['affected.ecosystem', 'eq', 'npm', 'npm'],
    ])('writes %s %s from %j', async (field, operator, input, value) => {
      mountBuilder({ logic: 'and', conditions: [emptyCondition()] })
      await choose(1, field, operator)
      await part(1, 'condition-value').setValue(input)

      expect(isComplete(draft.value)).toBe(true)
      expect(conditions()).toEqual([{ field, operator: operator ?? 'eq', value }])
    })

    it('labels every value control', async () => {
      mountBuilder({ logic: 'and', conditions: [emptyCondition()] })
      expect(labelOf(part(1, 'condition-field'))).toBe('Field')
      expect(labelOf(part(1, 'condition-operator'))).toBe('Operator')
      expect(labelOf(part(1, 'condition-value'))).toBe('Value')
      await choose(1, 'date_published')
      expect(labelOf(part(1, 'condition-value'))).toBe('Date and time (UTC)')
      await choose(1, 'cwe_ids')
      expect(labelOf(part(1, 'condition-value'))).toBe('Values, one per line')
    })

    it('says how a CPE product is written', async () => {
      mountBuilder({ logic: 'and', conditions: [emptyCondition()] })
      await choose(1, 'affected.cpe_product')
      const hint = part(1, 'condition-value').attributes('aria-describedby')!
      expect(document.getElementById(hint)!.textContent).toContain('vendor:product')
    })

    it('shows a stored value in its editor', () => {
      mountQuery(
        ['cvss_v3_score', 'gte', 7],
        ['date_published', 'gt', '2024-01-02T03:04:05Z'],
        ['severity', 'in', ['high']],
        ['affected.ecosystem', 'eq', 'Debian:13'],
        ['in_cisa_kev', 'eq', true],
      )
      expect(part(1, 'condition-value').element.value).toBe('7')
      expect(part(2, 'condition-value').element.type).toBe('datetime-local')
      expect(part(2, 'condition-value').element.valueAsNumber).toBe(Date.UTC(2024, 0, 2, 3, 4, 5))
      expect(row(3).findAll<HTMLInputElement>('input:checked').map((box) => box.element.value)).toEqual(['high'])
      expect(part(4, 'condition-value').element.value).toBe('Debian')
      expect(part(4, 'ecosystem-release').element.value).toBe('13')
      expect(part(5, 'condition-value').element.value).toBe('true')
    })

    it('shows a date with an offset as text, and changes it only when it is edited', async () => {
      mountQuery(['date_published', 'gt', '2024-01-02T03:04:05+02:00'])
      const input = part(1, 'condition-value')
      expect(input.element.type).toBe('text')
      expect(input.element.value).toBe('2024-01-02T03:04:05+02:00')

      input.element.focus()
      await input.setValue('2024-01-02T03:04:05Z')
      expect(document.activeElement).toBe(part(1, 'condition-value').element)
      expect(conditions()[0]).toMatchObject({ value: '2024-01-02T03:04:05Z' })
    })

    it('shows a date in the year 0, which the picker cannot hold, as text', () => {
      mountQuery(['date_published', 'gt', '0000-01-01T00:00:00Z'])
      expect(part(1, 'condition-value').element.type).toBe('text')
      expect(part(1, 'condition-value').element.value).toBe('0000-01-01T00:00:00Z')
    })

    it('offers the date picker once the text is cleared, and keeps focus', async () => {
      mountQuery(['date_published', 'gt', '2024-01-02T03:04:05+02:00'])
      part(1, 'condition-value').element.focus()
      await part(1, 'condition-value').setValue('')
      await flushPromises()
      expect(part(1, 'condition-value').element.type).toBe('datetime-local')
      expect(document.activeElement).toBe(part(1, 'condition-value').element)
    })

    it('adds and removes checked values, and keeps the order of the others', async () => {
      mountQuery(['severity', 'in', ['high', 'critical', 'high']])
      const box = (value: string) => row(1).get<HTMLInputElement>(`input[value="${value}"]`)
      await box('low').setValue(true)
      expect(conditions()[0]).toMatchObject({ value: ['high', 'critical', 'high', 'low'] })
      await box('high').setValue(false)
      expect(conditions()[0]).toMatchObject({ value: ['critical', 'low'] })
    })

    it('takes a release only for an ecosystem that has them, and drops it with the ecosystem', async () => {
      mountBuilder({ logic: 'and', conditions: [emptyCondition()] })
      await choose(1, 'affected.ecosystem')
      await part(1, 'condition-value').setValue('Debian')
      await part(1, 'ecosystem-release').setValue('13')
      expect(conditions()[0]).toMatchObject({ value: 'Debian:13' })
      await part(1, 'ecosystem-release').setValue('')
      expect(conditions()[0]).toMatchObject({ value: 'Debian' })
      await part(1, 'ecosystem-release').setValue('12')
      await part(1, 'condition-value').setValue('npm')
      expect(conditions()[0]).toMatchObject({ value: 'npm' })
      expect(row(1).find('[data-testid="ecosystem-release"]').exists()).toBe(false)
    })

    it('builds a list of ecosystems', async () => {
      mountBuilder({ logic: 'and', conditions: [emptyCondition()] })
      await choose(1, 'affected.ecosystem', 'in')
      expect(isComplete(draft.value)).toBe(false)

      await part(1, 'condition-value').setValue('Debian')
      await part(1, 'ecosystem-release').setValue('13')
      expect(row(1).text()).toContain('Not in the list yet')
      await part(1, 'add-ecosystem').trigger('click')
      expect(part(1, 'condition-value').element.value).toBe('')
      expect(row(1).text()).not.toContain('Not in the list yet')
      expect(document.activeElement).toBe(part(1, 'condition-value').element)

      await part(1, 'condition-value').setValue('npm')
      await part(1, 'add-ecosystem').trigger('click')
      expect(conditions()[0]).toMatchObject({ operator: 'in', value: ['Debian:13', 'npm'] })

      const remove = row(1).findAll('[data-testid="remove-ecosystem"]')
      expect(remove[0]!.attributes('aria-label')).toBe('Remove Debian:13')
      await remove[0]!.trigger('click')
      expect(conditions()[0]).toMatchObject({ value: ['npm'] })
      expect(document.activeElement).toBe(row(1).get('[data-testid="remove-ecosystem"]').element)
    })

    it('announces what is added to a list of ecosystems and removed from it', async () => {
      mountQuery(['affected.ecosystem', 'in', ['npm', 'Go', 'Go']])
      const status = part(1, 'ecosystem-status')
      expect(status.attributes('aria-live')).toBe('polite')
      expect(status.text()).toBe('')
      const add = async (name: string) => {
        await part(1, 'condition-value').setValue(name)
        await part(1, 'add-ecosystem').trigger('click')
      }
      await add('PyPI')
      expect(status.text()).toBe('PyPI added, 4 in the list')
      await add('npm')
      expect(status.text()).toBe('npm is in the list already')
      await row(1).get('[aria-label="Remove Go"]').trigger('click')
      expect(status.text()).toBe('Go removed, 3 left')
      await row(1).get('[aria-label="Remove Go"]').trigger('click')
      expect(status.text()).toBe('Go removed, 2 left')
    })

    it('adds an ecosystem with Enter in the release, and does not add one twice', async () => {
      mountQuery(['affected.ecosystem', 'in', ['Debian:13']])
      await part(1, 'condition-value').setValue('Debian')
      await part(1, 'ecosystem-release').setValue('13')
      await part(1, 'ecosystem-release').trigger('keydown', { key: 'Enter' })
      expect(conditions()[0]).toMatchObject({ value: ['Debian:13'] })
      expect(part(1, 'condition-value').element.value).toBe('')
    })
  })

  describe('changing field and operator', () => {
    it('resets the operator and empties the value with the field', async () => {
      mountQuery(['cvss_v3_score', 'lte', 7])
      await part(1, 'condition-field').setValue('cvss_v4_score')
      expect(draft.value.conditions[0]).toMatchObject({ operator: 'gt', text: '', items: [] })
      expect(part(1, 'condition-value').element.value).toBe('')
    })

    it('keeps the value for an operator with the same editor, and empties it for another', async () => {
      mountQuery(['severity', 'eq', 'high'])
      await part(1, 'condition-operator').setValue('neq')
      expect(conditions()[0]).toEqual({ field: 'severity', operator: 'neq', value: 'high' })
      await part(1, 'condition-operator').setValue('in')
      expect(conditions()[0]).toEqual({ field: 'severity', operator: 'in', value: [] })
    })

    it('does not carry a value over to an operator with another editor, nor back', async () => {
      mountQuery(['affected.package', 'eq', 'lodash'])
      await part(1, 'condition-operator').setValue('in')
      expect(conditions()[0]).toEqual({ field: 'affected.package', operator: 'in', value: [] })
      await part(1, 'condition-value').setValue('lodash\nleft-pad')
      await part(1, 'condition-operator').setValue('contains')
      expect(conditions()[0]).toEqual({ field: 'affected.package', operator: 'contains', value: '' })
    })

    it('leaves the other conditions as they are', async () => {
      mountQuery(
        ['description_primary', 'contains', ' heap '],
        ['severity', 'in', ['low', 'low']],
        ['date_published', 'gt', '2024-01-02T03:04:05.5+02:00'],
      )
      const before = conditions()
      await part(2, 'condition-field').setValue('cve_id')
      expect(conditions()).toEqual([before[0], { field: 'cve_id', operator: 'eq', value: '' }, before[2]])
    })

    it('keeps focus on the field that was changed', async () => {
      mountQuery(['severity', 'eq', 'high'], ['severity', 'eq', 'low'])
      part(2, 'condition-field').element.focus()
      await part(2, 'condition-field').setValue('cve_id')
      expect(document.activeElement).toBe(part(2, 'condition-field').element)
    })

    it('offers the operators of the field only, in words', () => {
      mountQuery(['date_published', 'gt', '2024-01-02T03:04:05Z'])
      const words = part(1, 'condition-operator').findAll('option').map((o) => o.text())
      expect(words).toEqual(['is after', 'is on or after', 'is before', 'is on or before', 'is', 'is not'])
    })

    it('changes whether all or any condition must hold', async () => {
      mountQuery(['severity', 'eq', 'high'])
      await wrapper.get('[data-testid="query-logic"]').setValue('or')
      expect(queryFromDraft(draft.value).logic).toBe('or')
      await wrapper.get('[data-testid="query-logic"]').setValue('and')
      expect(queryFromDraft(draft.value).logic).toBe('and')
    })
  })

  describe('adding and removing', () => {
    const three: [string, string, unknown][] = [
      ['severity', 'eq', 'high'],
      ['severity', 'eq', 'medium'],
      ['severity', 'eq', 'low'],
    ]
    const values = () => conditions().map((c) => (c as { value: unknown }).value)
    const status = () => wrapper.get('[data-testid="condition-status"]').text()

    it('numbers the rows for assistive technology', () => {
      mountQuery(...three)
      expect(rows().map((r) => r.get('legend').text())).toEqual(['Condition 1', 'Condition 2', 'Condition 3'])
      expect(part(2, 'remove-condition').attributes('aria-label')).toBe('Remove condition 2')
    })

    it('adds a row, focuses its field and announces it', async () => {
      mountQuery(...three)
      await wrapper.get('[data-testid="add-condition"]').trigger('click')
      await flushPromises()
      expect(rows()).toHaveLength(4)
      expect(document.activeElement).toBe(part(4, 'condition-field').element)
      expect(status()).toBe('Condition 4 added')
    })

    it.each([
      ['first', 1, ['medium', 'low'], 1],
      ['middle', 2, ['high', 'low'], 2],
      ['last', 3, ['high', 'medium'], 2],
    ])('removes the %s row, and focuses the Remove button that takes its place', async (_name, n, left, focused) => {
      mountQuery(...three)
      await part(n, 'remove-condition').trigger('click')
      await flushPromises()
      expect(values()).toEqual(left)
      expect(document.activeElement).toBe(part(focused, 'remove-condition').element)
      expect(status()).toBe(`Condition ${n} removed, 2 left`)
    })

    // A live region that keeps its text is not read out again.
    it('announces each of two removals at the same place', async () => {
      mountQuery(...three)
      await part(1, 'remove-condition').trigger('click')
      const first = status()
      await part(1, 'remove-condition').trigger('click')
      expect(first).toBe('Condition 1 removed, 2 left')
      expect(status()).toBe('Condition 1 removed, 1 left')
    })

    it('focuses Add condition after the only row is removed', async () => {
      mountQuery(['severity', 'eq', 'high'])
      await part(1, 'remove-condition').trigger('click')
      await flushPromises()
      expect(rows()).toHaveLength(0)
      expect(document.activeElement).toBe(wrapper.get('[data-testid="add-condition"]').element)
    })

    it('keeps the inputs of the other rows when one is removed', async () => {
      mountQuery(...three)
      const third = part(3, 'condition-value').element
      await part(1, 'remove-condition').trigger('click')
      expect(part(2, 'condition-value').element).toBe(third)
    })

    it('stops at the limit of the language', async () => {
      const full = Array.from({ length: MAX_CONDITIONS - 1 }, () => emptyCondition())
      // The rows are left out: this many take seconds to render on a busy machine.
      mountBuilder({ logic: 'and', conditions: full }, { ConditionRow: true })
      const add = wrapper.get('[data-testid="add-condition"]')
      expect(add.attributes('disabled')).toBeUndefined()
      await add.trigger('click')
      expect(add.attributes('disabled')).toBeDefined()
      expect(wrapper.text()).toContain(`at most ${MAX_CONDITIONS} conditions`)
    })
  })
})
