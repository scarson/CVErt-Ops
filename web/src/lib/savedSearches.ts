// ABOUTME: What the saved search pages share: who may change a search, and its query as stored and in words.
// ABOUTME: The server decides on every request; the pages only leave out what it would refuse.

import type { components } from '@/lib/api/schema'
import { describeCondition } from '@/lib/alertRules/describe'
import { parseQueryText, type RuleQuery } from '@/lib/alertRules/draft'
import { hasRole } from '@/lib/roles'

export type SavedSearch = components['schemas']['SavedSearchEntry']

/** Whether the server lets a caller with this role edit and delete the search. */
export function canModify(
  search: Pick<SavedSearch, 'is_creator' | 'is_shared'>,
  role: string | undefined,
): boolean {
  return hasRole(role, 'member') && (search.is_creator || (search.is_shared && hasRole(role, 'admin')))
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
