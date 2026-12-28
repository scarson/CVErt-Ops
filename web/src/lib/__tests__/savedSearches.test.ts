// ABOUTME: Tests who may change a saved search, over every role and kind of search, and its query in words.
// ABOUTME: The rule must be the server's (canModifySavedSearch and the route's minimum role).
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { makeSavedSearch } from '@/__tests__/fixtures'
import { canModify, queryInWords } from '../savedSearches'

describe('canModify', () => {
  it.each([
    // creator, shared, and the roles that may change it
    [true, false, ['member', 'admin', 'owner']],
    [true, true, ['member', 'admin', 'owner']],
    [false, true, ['admin', 'owner']],
    [false, false, []],
  ])('creator %s, shared %s: %s', (is_creator, is_shared, allowed) => {
    const search = makeSavedSearch({ is_creator, is_shared })
    const roles = [undefined, 'unknown', 'viewer', 'member', 'admin', 'owner']
    expect(roles.filter((role) => canModify(search, role))).toEqual(allowed)
  })
})

describe('queryInWords', () => {
  it('gives the connective and one text per condition', () => {
    expect(
      queryInWords({
        logic: 'or',
        conditions: [
          { field: 'severity', operator: 'eq', value: 'high' },
          { field: 'vendor', operator: 'eq', value: 'x' },
        ],
      }),
    ).toEqual({
      logic: 'or',
      conditions: ['Severity is high', '{"field":"vendor","operator":"eq","value":"x"}'],
    })
  })

  it.each([
    { logic: 'and', conditions: [], watchlist_ids: ['w'] },
    { logic: 'xor', conditions: [] },
    { conditions: 'x' },
    null,
  ])('gives the JSON of a value that is not a query: %j', (stored) => {
    expect(queryInWords(stored)).toEqual({ logic: 'and', conditions: [JSON.stringify(stored)] })
  })
})
