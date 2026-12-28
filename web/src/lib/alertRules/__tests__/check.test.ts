// ABOUTME: Tests that the editor refuses the queries the server's rule language refuses, in the same words.
// ABOUTME: Reads the list of refused queries that the server's own tests check.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it, expect } from 'vitest'
import { checkQuery } from '../check'
import type { RuleQuery } from '../draft'
import { fieldSpec } from '../labels'
import { VOCABULARY } from '../vocabulary.gen'

interface RefusedQuery {
  name: string
  query: RuleQuery
  errors: { index: number; field: string; message: string }[]
}

const refused = JSON.parse(
  readFileSync(
    path.resolve(import.meta.dirname, '../../../../../internal/alert/dsl/testdata/refused_queries.json'),
    'utf8',
  ),
) as RefusedQuery[]

const LISTS: readonly string[] = ['in', 'not_in', 'contains_any', 'contains_all']
const VALUES = { number: 7, datetime: '2024-01-01T00:00:00Z', boolean: true } as Record<string, unknown>

describe('checkQuery', () => {
  it('has queries to check', () => {
    expect(refused.length).toBeGreaterThan(50)
  })

  it.each(refused)('refuses $name as the server does', ({ query, errors }) => {
    expect(checkQuery(query)).toEqual(errors.map(({ index, message }) => ({ index, message })))
  })

  it('takes values of exactly the longest length and the longest lists', () => {
    const conditions = VOCABULARY.map(({ name }) => fieldSpec(name)).flatMap(({ name, type, operators, maxLength = 1, maxItems = 2 }) =>
      operators.map((operator) => {
        const text = '😀'.repeat(maxLength)
        const value = LISTS.includes(operator) ? [text, ...Array(maxItems - 1).fill('x')] : (VALUES[type] ?? text)
        return { field: name, operator, value }
      }),
    )
    expect(checkQuery({ logic: 'and', conditions })).toEqual([])
  })

  it('refuses one value more than the longest list of identifiers', () => {
    const value = Array(10_001).fill('CVE-2024-3094')
    expect(checkQuery({ logic: 'and', conditions: [{ field: 'cve_id', operator: 'in', value }] })).toEqual([
      { index: 0, message: 'value must list at most 10000 items' },
    ])
  })

  it('refuses nothing for a value of the right type, on every field and operator', () => {
    const conditions = VOCABULARY.flatMap(({ name, type, operators }) =>
      operators.map((operator) => {
        const value = VALUES[type] ?? 'x'
        return { field: name, operator, value: LISTS.includes(operator) ? [value] : value }
      }),
    )
    expect(checkQuery({ logic: 'and', conditions })).toEqual([])
  })
})
