// ABOUTME: What the saved search pages share: who may change a search, and its query as stored and in words.
// ABOUTME: The server decides on every request; the pages only leave out what it would refuse.

import { problemDetail, problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { describeCondition } from '@/lib/alertRules/describe'
import { parseQueryText, type RuleQuery } from '@/lib/alertRules/draft'
import { hasRole } from '@/lib/roles'

export type SavedSearch = components['schemas']['SavedSearchEntry']

/** The text for a search the server does not find, which is its answer for a private one of another member too. */
export const NOT_FOUND = 'It was deleted, is private to the person who made it, or belongs to another organization.'

/** Whether the server lets a caller with this role edit and delete the search. */
export function canModify(
  search: Pick<SavedSearch, 'is_creator' | 'is_shared'>,
  role: string | undefined,
): boolean {
  return hasRole(role, 'member') && (search.is_creator || (search.is_shared && hasRole(role, 'admin')))
}

/**
 * The text for a refused change of a search. Several details of the server are only "forbidden",
 * "not found" or "internal error", which do not tell the user what happened.
 */
export function changeRefusal(error: unknown, status: number, fallback: string): string {
  if (status === 404) return 'This search cannot be saved any more. It was deleted, or it is no longer shared.'
  if (status === 403 && problemDetail(error, '') === 'forbidden') {
    return 'You can no longer change or delete this search. It may not be shared any more, or your role may have changed.'
  }
  return status === 500 ? fallback : problemMessage(error, fallback)
}

/**
 * The stored query as it is, for the query editor, which shows one it cannot read as JSON and
 * says why. Narrowing it here would hide what has to be repaired.
 */
export function storedQuery(search: Pick<SavedSearch, 'query_json'>): RuleQuery {
  return search.query_json as RuleQuery
}

/** The query's conditions in words. A stored value that is not a query is given as its JSON. */
export function queryInWords(stored: unknown): { logic: RuleQuery['logic']; conditions: string[] } {
  const json = JSON.stringify(stored)
  const read = parseQueryText(json)
  if (!read.ok) return { logic: 'and', conditions: [json] }
  return { logic: read.query.logic, conditions: read.query.conditions.map(describeCondition) }
}
