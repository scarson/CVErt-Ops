// ABOUTME: Tests for the draft the condition builder edits and its way to and from the API's query.
// ABOUTME: No query may change by being opened: what the builder cannot reproduce must be refused.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import {
  draftFromQuery,
  editorKind,
  emptyCondition,
  isComplete,
  parseQueryText,
  queryFromDraft,
  sameQuery,
  type EditorKind,
  type QueryDraft,
} from '../draft'
import { VOCABULARY, type FieldName, type Operator } from '../vocabulary.gen'

// A value the server accepts for each kind of editor.
const SAMPLES: Record<EditorKind, (field: FieldName) => unknown> = {
  number: () => 7.5,
  datetime: () => '2024-01-01T00:00:00Z',
  boolean: () => true,
  choice: () => 'high',
  choices: () => ['high', 'critical'],
  ecosystem: () => 'npm',
  ecosystems: () => ['npm', 'Debian:13'],
  text: () => 'apache:log4j',
  lines: () => ['apache:log4j', 'CWE-79'],
}

const everyPair = VOCABULARY.flatMap((field) =>
  field.operators.map((operator) => [field.name, operator] as [FieldName, Operator]),
)

function query(field: string, operator: string, value: unknown) {
  return { logic: 'and' as const, conditions: [{ field, operator, value }] }
}

function draftOf(input: unknown): QueryDraft {
  const result = draftFromQuery(input)
  if (!result.ok) throw new Error(`refused: ${result.reason}`)
  return result.draft
}

function refusalOf(input: unknown) {
  const result = draftFromQuery(input)
  if (result.ok) throw new Error('not refused')
  return result
}

describe('a query opened in the builder', () => {
  it.each(everyPair)('is unchanged for %s %s', (field, operator) => {
    const input = query(field, operator, SAMPLES[editorKind(field, operator)](field))
    const draft = draftOf(input)
    expect(isComplete(draft)).toBe(true)
    expect(queryFromDraft(draft)).toEqual(input)
  })

  it.each([
    ['an ecosystem with a release', query('affected.ecosystem', 'eq', 'Debian:13')],
    ['a date with an offset', query('date_published', 'gt', '2024-01-01T00:00:00+02:00')],
    ['a date with fractional seconds', query('date_published', 'gt', '2024-01-01T00:00:00.123Z')],
    ['zero', query('cvss_v3_score', 'gt', 0)],
    ['a very small number', query('epss_score', 'lt', 1e-7)],
    ['false', query('in_cisa_kev', 'eq', false)],
    ['text with spaces around it', query('description_primary', 'contains', ' heap ')],
    ['a list that names a value twice', query('severity', 'in', ['high', 'high'])],
  ])('is unchanged for %s', (_name, input) => {
    expect(queryFromDraft(draftOf(input))).toEqual(input)
  })

  it('keeps "or" and the order of its conditions', () => {
    const input = {
      logic: 'or' as const,
      conditions: [
        { field: 'severity', operator: 'eq', value: 'high' },
        { field: 'in_cisa_kev', operator: 'eq', value: true },
        { field: 'severity', operator: 'eq', value: 'low' },
      ],
    }
    const draft = draftOf(input)
    expect(queryFromDraft(draft)).toEqual(input)
    expect(new Set(draft.conditions.map((c) => c.key)).size).toBe(3)
  })
})

describe('a query the builder cannot show', () => {
  const good = { field: 'severity', operator: 'eq', value: 'high' }

  it.each([
    ['an unknown field', { field: 'vendor', operator: 'eq', value: 'x' }, 'vendor'],
    ['a field named like an object member', { field: 'toString', operator: 'eq', value: 'x' }, 'toString'],
    ['an unknown operator', { field: 'severity', operator: 'like', value: 'high' }, 'like'],
    ['an operator of another field', { field: 'severity', operator: 'gt', value: 'high' }, 'gt'],
    ['a severity outside the list', { field: 'severity', operator: 'eq', value: 'urgent' }, 'urgent'],
    ['a severity outside the list among others', { field: 'severity', operator: 'in', value: ['high', 'urgent'] }, 'urgent'],
    ['an unknown ecosystem', { field: 'affected.ecosystem', operator: 'eq', value: 'NPM' }, 'NPM'],
    ['a release of an ecosystem that has none', { field: 'affected.ecosystem', operator: 'eq', value: 'npm:1' }, 'npm:1'],
    ['a missing release', { field: 'affected.ecosystem', operator: 'in', value: ['Debian:'] }, 'Debian:'],
    ['spaces around a list item', { field: 'cve_id', operator: 'in', value: [' padded '] }, 'spaces'],
    ['a line break in a list item', { field: 'cve_id', operator: 'in', value: ['a\nb'] }, 'line breaks'],
    ['an empty list item', { field: 'cve_id', operator: 'in', value: ['a', ''] }, 'spaces'],
    ['a carriage return in a list item', { field: 'cve_id', operator: 'in', value: ['a\rb'] }, 'line breaks'],
    ['a line break in text', { field: 'description_primary', operator: 'contains', value: 'a\nb' }, 'line break'],
    ['a line break in a release', { field: 'affected.ecosystem', operator: 'eq', value: 'Debian:1\n3' }, 'line break'],
    ['an extra member', { ...good, note: 'mine' }, 'note'],
    ['a list operator without a list', { field: 'severity', operator: 'in', value: 'high' }, 'list'],
    ['an empty list', { field: 'severity', operator: 'in', value: [] }, 'empty'],
    ['empty text', { field: 'description_primary', operator: 'contains', value: '' }, 'empty'],
    ['text for a number', { field: 'cvss_v3_score', operator: 'gt', value: '7' }, 'number'],
    ['a number too large for the server', { field: 'cvss_v3_score', operator: 'gt', value: Infinity }, 'number'],
    ['null for a number', { field: 'cvss_v3_score', operator: 'gt', value: null }, 'number'],
    ['text for a yes or no', { field: 'in_cisa_kev', operator: 'eq', value: 'true' }, 'true or false'],
    ['a date without a time', { field: 'date_published', operator: 'gt', value: '2024-01-01' }, 'date'],
    ['a day that does not exist', { field: 'date_published', operator: 'gt', value: '2024-02-30T00:00:00Z' }, 'date'],
    ['a number for text', { field: 'description_primary', operator: 'contains', value: 5 }, 'text'],
    ['a missing value', { field: 'description_primary', operator: 'contains' }, 'text'],
    ['a condition that is not an object', 'severity', 'object'],
    ['a null condition', null, 'object'],
  ])('is refused for %s, with the place and a reason', (_name, bad, reason) => {
    const refusal = refusalOf({ logic: 'and', conditions: [good, bad, good] })
    expect(refusal.index).toBe(1)
    expect(refusal.reason).toContain(reason)
  })

  it.each([
    ['another member', { logic: 'and', conditions: [good], watchlist_ids: [] }, 'watchlist_ids'],
    ['another logic', { logic: 'xor', conditions: [good] }, 'logic'],
    ['no logic', { conditions: [good] }, 'logic'],
    ['no conditions', { logic: 'and' }, 'conditions'],
    ['conditions that are not a list', { logic: 'and', conditions: {} }, 'conditions'],
    ['an empty list of conditions', { logic: 'and', conditions: [] }, 'condition'],
    ['a list', [good], 'object'],
    ['null', null, 'object'],
  ])('is refused for %s, without a place', (_name, input, reason) => {
    const refusal = refusalOf(input)
    expect(refusal.index).toBeNull()
    expect(refusal.reason).toContain(reason)
  })
})

describe('isComplete', () => {
  function draft(field: FieldName, operator: Operator, part: { text?: string; items?: string[] }) {
    return {
      logic: 'and' as const,
      conditions: [{ ...emptyCondition(field), operator, ...part }],
    }
  }

  it('is false without conditions', () => {
    expect(isComplete({ logic: 'and', conditions: [] })).toBe(false)
  })

  it.each(everyPair)('is false for %s %s without a value', (field, operator) => {
    expect(isComplete(draft(field, operator, {}))).toBe(false)
  })

  it.each([
    ['cvss_v3_score', 'gt', { text: '  ' }, false],
    ['cvss_v3_score', 'gt', { text: '1e999' }, false],
    ['cvss_v3_score', 'gt', { text: '1e' }, false],
    ['cvss_v3_score', 'gt', { text: '0' }, true],
    ['date_published', 'gt', { text: '2024-01-01' }, false],
    ['date_published', 'gt', { text: '2024-13-01T00:00:00Z' }, false],
    ['date_published', 'gt', { text: '2024-01-01T24:00:00Z' }, false],
    ['date_published', 'gt', { text: '2024-01-01T23:59:59-05:30' }, true],
    ['cve_id', 'in', { text: ' \n \n' }, false],
    ['cve_id', 'in', { text: '\nCVE-2024-1\n' }, true],
    ['description_primary', 'contains', { text: ' ' }, true],
    ['affected.ecosystem', 'eq', { text: 'Debian:' }, false],
  ] as const)('%s %s with %j is %s', (field, operator, part, complete) => {
    expect(isComplete(draft(field, operator, { ...part }))).toBe(complete)
  })

  it('is false when one of several conditions is unfinished', () => {
    const whole = draft('cve_id', 'eq', { text: 'CVE-2024-1' }).conditions[0]!
    expect(isComplete({ logic: 'or', conditions: [whole, emptyCondition()] })).toBe(false)
  })
})

describe('queryFromDraft', () => {
  it('takes one value per line, trimmed, without the blank lines', () => {
    const condition = { ...emptyCondition('cve_id'), operator: 'in' as const, text: ' CVE-1 \r\n\nCVE-2' }
    expect(queryFromDraft({ logic: 'and', conditions: [condition] })).toEqual(
      query('cve_id', 'in', ['CVE-1', 'CVE-2']),
    )
  })
})

describe('sameQuery', () => {
  it('ignores the order of keys and nothing else', () => {
    const a = query('severity', 'in', ['high', 'low'])
    expect(sameQuery(a, { conditions: [{ value: ['high', 'low'], operator: 'in', field: 'severity' }], logic: 'and' })).toBe(true)
    expect(sameQuery(a, { ...a, logic: 'or' })).toBe(false)
    expect(sameQuery(a, query('severity', 'in', ['low', 'high']))).toBe(false)
    expect(sameQuery(a, query('severity', 'in', ['high']))).toBe(false)
    expect(sameQuery(query('x', 'eq', 1), query('x', 'eq', '1'))).toBe(false)
    expect(sameQuery(query('x', 'eq', null), query('x', 'eq', {}))).toBe(false)
    expect(sameQuery(query('x', 'eq', []), query('x', 'eq', {}))).toBe(false)
    expect(sameQuery({ logic: 'and', conditions: [{ a: undefined }] }, { logic: 'and', conditions: [{ b: undefined }] })).toBe(false)
  })
})

describe('parseQueryText', () => {
  it('returns the query of text the API could take, whatever its conditions hold', () => {
    const text = '{"logic":"or","conditions":[{"field":"vendor","extra":1}]}'
    expect(parseQueryText(text)).toEqual({
      ok: true,
      query: { logic: 'or', conditions: [{ field: 'vendor', extra: 1 }] },
    })
  })

  it.each([
    ['text that is not JSON', '{"logic":', 'JSON'],
    ['nothing', '', 'JSON'],
    ['another logic', '{"logic":"xor","conditions":[]}', 'logic'],
    ['another member', '{"logic":"and","conditions":[],"watchlist_ids":[]}', 'watchlist_ids'],
    ['no conditions', '{"logic":"and"}', 'conditions'],
    ['a member given twice', '{"logic":"and","logic":"or","conditions":[]}', '"logic" is given twice'],
    ['a member of a condition given twice', '{"logic":"and","conditions":[{"field":"cve_id","field":"severity"}]}', '"field" is given twice'],
    ['a member given twice, once escaped', String.raw`{"logic":"and","conditions":[{"value":1,"va\u006cue" : 2}]}`, '"value" is given twice'],
    ['a member given twice after a list', '{"logic":"and","conditions":[{"value":[{"a":1},{"b":[]}],"value":1}]}', '"value" is given twice'],
    ['a member given twice inside a value', '{"logic":"and","conditions":[{"value":[{"a":1,"a":1}]}]}', '"a" is given twice'],
    ['a member given twice on another line', '{\n"logic":"and",\n"conditions":[],\n"logic":"and"}', 'line 4'],
  ])('gives a message for %s', (_name, text, part) => {
    const result = parseQueryText(text)
    expect(result.ok).toBe(false)
    expect(result.ok ? '' : result.message).toContain(part)
  })

  it.each([
    ['in different conditions', '{"logic":"and","conditions":[{"value":1},{"value":1}]}'],
    ['in an object and one inside it', '{"logic":"and","conditions":[{"value":{"value":1}}]}'],
    ['in text that looks like a member', String.raw`{"logic":"and","conditions":[{"value":"\",\"value\":{","field":"\\"}]}`],
    ['as a value', '{"logic":"and","conditions":[{"value":["a","a"],"a":"a"}]}'],
  ])('takes a name that comes again %s', (_name, text) => {
    expect(parseQueryText(text)).toEqual({ ok: true, query: JSON.parse(text) })
  })
})
