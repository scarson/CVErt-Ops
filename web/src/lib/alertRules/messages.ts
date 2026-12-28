// ABOUTME: Messages about a query's conditions, and their place in the draft being edited.
// ABOUTME: The server names a condition by its index, which changes as others are added and removed.

import { errorsUnder, type FieldError } from '@/lib/api/problems'
import { editorKind, incompleteConditions, type EditorKind, type QueryDraft, type RuleQuery } from './draft'

/** A message about the condition at `index`, or about the query as a whole at -1. */
export interface QueryMessage {
  index: number
  message: string
}

export interface ConditionMessage {
  severity: 'error' | 'warning'
  message: string
}

/** Reads the condition's index from locations such as `conditions[2].severity`. */
export function messageAt({ location, message }: FieldError): QueryMessage {
  const index = /^conditions\[(\d+)\]/.exec(location)?.[1]
  return { index: index === undefined ? -1 : Number(index), message }
}

/** The message with its condition's number, for where it does not stand beside the condition. */
export function numbered({ index, message }: QueryMessage): string {
  return index < 0 ? message : `Condition ${index + 1}: ${message}`
}

/**
 * What a refused request says is wrong with the stored query it is about, which the server
 * locates under `base`. Empty when it says nothing of the kind.
 */
export function storedQueryFaults(error: unknown, base: string): string {
  return errorsUnder(error, base, ['logic', 'conditions'])
    .map((fault) => numbered(messageAt(fault)))
    .join('; ')
}

/**
 * Finds the condition of the draft that a message is about: `query` is what the server judged,
 * and `keys` its conditions' keys. Returns null for a message about the query as a whole, and
 * undefined when the condition is gone, unfinished again, or about another field or operator.
 */
export function messageKey(
  { index }: QueryMessage,
  query: RuleQuery,
  keys: readonly number[],
  draft: QueryDraft,
): number | null | undefined {
  if (index < 0 || index >= query.conditions.length) return null
  const judged = query.conditions[index] as { field?: unknown; operator?: unknown }
  const condition = draft.conditions.find((c) => c.key === keys[index])
  if (!condition || condition.field !== judged.field || condition.operator !== judged.operator) return undefined
  return incompleteConditions({ ...draft, conditions: [condition] }).length > 0 ? undefined : condition.key
}

const MISSING_VALUE = {
  number: 'Enter a number.',
  datetime: 'Enter a date and time.',
  boolean: 'Choose a value.',
  choice: 'Choose a value.',
  choices: 'Choose at least one value.',
  ecosystem: 'Choose an ecosystem.',
  ecosystems: 'Add at least one ecosystem to the list.',
  text: 'Enter a value.',
  lines: 'Enter at least one value.',
} satisfies Record<EditorKind, string>

/** What each unfinished condition still needs, by its key. */
export function missingValues(draft: QueryDraft): Map<number, string> {
  return new Map(
    incompleteConditions(draft).map(({ key, field, operator }) => [
      key,
      MISSING_VALUE[editorKind(field, operator)],
    ]),
  )
}
