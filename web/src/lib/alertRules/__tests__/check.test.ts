// ABOUTME: Tests that the editor refuses the queries the server's rule language refuses, in the same words.
// ABOUTME: Reads the list of refused queries that the server's own tests check.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it, expect } from 'vitest'
import { checkQuery } from '../check'
import type { RuleQuery } from '../draft'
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
