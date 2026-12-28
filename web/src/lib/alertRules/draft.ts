// ABOUTME: The draft a condition builder edits, and its way to and from the API's query.
// ABOUTME: A query the builder would change by opening it is refused with a reason, so nothing is lost.

import { FIELD_LABELS, fieldSpec, findField } from './labels'
import type { FieldName, Operator } from './vocabulary.gen'

/** The part of an alert rule or saved search that holds its conditions. */
export interface RuleQuery {
  logic: 'and' | 'or'
  conditions: unknown[]
}

/** What the query editor tells the form around it. */
export interface EditedQuery {
  /** Null while it is unfinished or not readable. */
  query: RuleQuery | null
  /** It cannot be saved as it is. */
  blocked: boolean
  /** The editor holds something else than when it opened. */
  touched: boolean
}

export type EditorKind =
  | 'number'
  | 'datetime'
  | 'boolean'
  | 'choice'
  | 'choices'
  | 'ecosystem'
  | 'ecosystems'
  | 'text'
  | 'lines'

/** A condition being edited: its value is the text typed so far, which may be unfinished. */
export interface ConditionDraft {
  /** Tells the condition from the others while they are added and removed. */
  key: number
  field: FieldName
  operator: Operator
  /** The values of `choices` and `ecosystems`; every other kind uses `text`. */
  items: string[]
  /** `lines` holds one value per line, and `boolean` 'true' or 'false'. */
  text: string
}

export interface QueryDraft {
  logic: 'and' | 'or'
  conditions: ConditionDraft[]
}

const LIST_OPERATORS: readonly Operator[] = ['in', 'not_in', 'contains_any', 'contains_all']

/** Whether the operator compares with a list of values. */
export function isListOperator(operator: Operator): boolean {
  return LIST_OPERATORS.includes(operator)
}

export function editorKind(field: FieldName, operator: Operator): EditorKind {
  const isList = isListOperator(operator)
  const { type } = fieldSpec(field)
  switch (type) {
    case 'number':
    case 'datetime':
    case 'boolean':
      return type
    case 'enum':
      return isList ? 'choices' : 'choice'
    case 'ecosystem':
      return isList ? 'ecosystems' : 'ecosystem'
    case 'string':
    case 'stringList':
    case 'text':
    case 'product':
    case 'search':
      return isList ? 'lines' : 'text'
    default:
      return type satisfies never
  }
}

let lastKey = 0

export function emptyCondition(field: FieldName = 'severity'): ConditionDraft {
  return { key: ++lastKey, field, operator: fieldSpec(field).operators[0]!, text: '', items: [] }
}

// RFC 3339 as the server's parser takes it: capital T and Z, and a point before the fraction.
const DATE_TIME =
  /^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/

function isDateTime(text: string): boolean {
  const match = DATE_TIME.exec(text)
  if (!match) return false
  const [, year, month, day] = match
  const date = `${year}-${month}-${day}`
  const parsed = new Date(`${date}T00:00:00Z`)
  // A day the month does not have parses as one of the next month.
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(date)
}

function isEcosystem(field: FieldName, value: string): boolean {
  const { values, suffixed } = fieldSpec(field)
  const colon = value.indexOf(':')
  if (colon === -1) return values?.includes(value) ?? false
  return (suffixed?.includes(value.slice(0, colon)) ?? false) && colon < value.length - 1
}

function linesOf(text: string): string[] {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

function isConditionComplete({ field, operator, text, items }: ConditionDraft): boolean {
  const kind = editorKind(field, operator)
  switch (kind) {
    case 'number':
      return text.trim() !== '' && Number.isFinite(Number(text))
    case 'datetime':
      return isDateTime(text)
    case 'boolean':
    case 'choice':
    case 'text':
      return text !== ''
    case 'ecosystem':
      return isEcosystem(field, text)
    case 'choices':
    case 'ecosystems':
      return items.length > 0
    case 'lines':
      return linesOf(text).length > 0
    default:
      return kind satisfies never
  }
}

/** The conditions that do not have a value of the right shape yet. */
export function incompleteConditions(draft: QueryDraft): ConditionDraft[] {
  return draft.conditions.filter((condition) => !isConditionComplete(condition))
}

export function isComplete(draft: QueryDraft): boolean {
  return draft.conditions.length > 0 && draft.conditions.every(isConditionComplete)
}

function conditionValue(condition: ConditionDraft): unknown {
  const { field, operator, text, items } = condition
  const kind = editorKind(field, operator)
  switch (kind) {
    case 'number':
      return isConditionComplete(condition) ? Number(text) : null
    case 'boolean':
      return text === '' ? null : text === 'true'
    case 'datetime':
    case 'choice':
    case 'ecosystem':
    case 'text':
      return text
    case 'choices':
    case 'ecosystems':
      return items
    case 'lines':
      return linesOf(text)
    default:
      return kind satisfies never
  }
}

/** Builds the API's query. An unfinished number or yes-or-no becomes null, which the API refuses. */
export function queryFromDraft(draft: QueryDraft): RuleQuery {
  return {
    logic: draft.logic,
    conditions: draft.conditions.map((condition) => ({
      field: condition.field,
      operator: condition.operator,
      value: conditionValue(condition),
    })),
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

// Deep equality of JSON values. The order of an object's keys does not count.
function sameJson(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => sameJson(item, b[i]))
  }
  if (isRecord(a) && isRecord(b)) {
    const keys = Object.keys(a)
    return (
      keys.length === Object.keys(b).length &&
      keys.every((key) => Object.hasOwn(b, key) && sameJson(a[key], b[key]))
    )
  }
  return a === b
}

export function sameQuery(a: RuleQuery, b: RuleQuery): boolean {
  return sameJson(a, b)
}

// Checks that a value is an object with exactly `logic` and `conditions`. The conditions
// themselves are not looked at: the server judges them.
function readQuery(value: unknown): { ok: true; query: RuleQuery } | { ok: false; reason: string } {
  if (!isRecord(value)) {
    return { ok: false, reason: 'the query must be an object with "logic" and "conditions"' }
  }
  const { logic, conditions, ...others } = value
  if (logic !== 'and' && logic !== 'or') return { ok: false, reason: '"logic" must be "and" or "or"' }
  if (!Array.isArray(conditions)) return { ok: false, reason: '"conditions" must be a list' }
  const other = Object.keys(others)[0]
  if (other !== undefined) {
    return { ok: false, reason: `"${other}" is not part of a query, which has only "logic" and "conditions"` }
  }
  return { ok: true, query: { logic, conditions } }
}

// A string, with the colon after it if it is a member's name; or the start or end of an object.
const NAME_OR_BRACE = /("[^"\\]*(?:\\.[^"\\]*)*")(\s*:)?|[{}]/g

// Finds a member that an object of valid JSON names twice. The server refuses such an object,
// but JSON.parse keeps only the last of the two.
function repeatedMember(json: string): { name: string; line: number } | null {
  const objects: Set<string>[] = []
  for (const { 0: token, 1: quoted, 2: colon, index } of json.matchAll(NAME_OR_BRACE)) {
    if (token === '{') objects.push(new Set())
    else if (token === '}') objects.pop()
    else if (colon !== undefined) {
      const name = JSON.parse(quoted!) as string
      const names = objects.at(-1)!
      if (names.has(name)) return { name, line: json.slice(0, index).split('\n').length }
      names.add(name)
    }
  }
  return null
}

/** Reads the text of the JSON view. The message says why the text is not a query. */
export function parseQueryText(
  text: string,
): { ok: true; query: RuleQuery } | { ok: false; message: string } {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (error) {
    return { ok: false, message: `This is not valid JSON: ${(error as Error).message}` }
  }
  const repeated = repeatedMember(text)
  if (repeated) {
    const { name, line } = repeated
    return { ok: false, message: `This cannot be used: "${name}" is given twice in one object (line ${line}).` }
  }
  const result = readQuery(value)
  return result.ok ? result : { ok: false, message: `This cannot be used: ${result.reason}.` }
}

const VALUE_WORDS = {
  number: 'a number',
  datetime: 'a date and time such as 2024-01-01T00:00:00Z',
  boolean: 'true or false',
  choice: 'text',
  ecosystem: 'text',
  text: 'text',
  choices: 'a list of text',
  ecosystems: 'a list of text',
  lines: 'a list of text',
} satisfies Record<EditorKind, string>

/** The reason is part of a sentence, such as `the field "vendor" is not known`. */
function readCondition(input: unknown): { condition: ConditionDraft } | { reason: string } {
  if (!isRecord(input)) return { reason: 'it is not an object' }
  const { field: name, operator, value, ...others } = input
  const other = Object.keys(others)[0]
  if (other !== undefined) return { reason: `it also has "${other}"` }
  const spec = findField(name)
  if (!spec) return { reason: `the field ${JSON.stringify(name)} is not known` }
  const field = spec.name
  const label = FIELD_LABELS[field]
  const known = spec.operators.find((o) => o === operator)
  if (!known) return { reason: `${label} has no operator ${JSON.stringify(operator)}` }

  const condition: ConditionDraft = { ...emptyCondition(field), operator: known }
  const kind = editorKind(field, known)
  const wrongType = { reason: `its value is not ${VALUE_WORDS[kind]}` }
  const unknownValue = (v: string) => ({ reason: `${JSON.stringify(v)} is not a known value of ${label}` })

  switch (kind) {
    case 'number':
      // JSON.parse gives Infinity for a number that is too large for the server too.
      if (typeof value !== 'number' || !Number.isFinite(value)) return wrongType
      return { condition: { ...condition, text: String(value) } }
    case 'boolean':
      if (typeof value !== 'boolean') return wrongType
      return { condition: { ...condition, text: String(value) } }
    case 'datetime':
      if (typeof value !== 'string' || !isDateTime(value)) return wrongType
      return { condition: { ...condition, text: value } }
    case 'choice':
    case 'ecosystem':
    case 'text': {
      if (typeof value !== 'string') return wrongType
      if (value === '') return { reason: 'its value is empty' }
      // A one-line input drops line breaks.
      if (/[\r\n]/.test(value)) return { reason: 'its value has a line break' }
      if (kind === 'choice' && !spec.values?.includes(value)) return unknownValue(value)
      if (kind === 'ecosystem' && !isEcosystem(field, value)) return unknownValue(value)
      return { condition: { ...condition, text: value } }
    }
    case 'choices':
    case 'ecosystems':
    case 'lines': {
      if (!Array.isArray(value) || !value.every((v) => typeof v === 'string')) return wrongType
      if (value.length === 0) return { reason: 'its list is empty' }
      if (kind === 'lines') return { condition: { ...condition, text: value.join('\n') } }
      const unknown = value.find((v) =>
        kind === 'choices' ? !spec.values?.includes(v) : !isEcosystem(field, v) || /[\r\n]/.test(v),
      )
      if (unknown !== undefined) return unknownValue(unknown)
      return { condition: { ...condition, items: [...value] } }
    }
    default:
      return kind satisfies never
  }
}

/**
 * Builds the draft of a query. It is refused when the builder could not give the same query
 * back, with the index of the first condition at fault, or null when the query as a whole is.
 */
export function draftFromQuery(
  query: unknown,
): { ok: true; draft: QueryDraft } | { ok: false; index: number | null; reason: string } {
  const shape = readQuery(query)
  if (!shape.ok) return { ok: false, index: null, reason: shape.reason }
  const { logic, conditions } = shape.query
  if (conditions.length === 0) return { ok: false, index: null, reason: 'the query has no condition' }

  const draft: QueryDraft = { logic, conditions: [] }
  for (const [index, input] of conditions.entries()) {
    const result = readCondition(input)
    if ('reason' in result) return { ok: false, index, reason: result.reason }
    const { condition } = result
    // The guarantee against silent loss: whatever readCondition misses is found here.
    const same = sameQuery(queryFromDraft({ logic, conditions: [condition] }), { logic, conditions: [input] })
    if (!same || !isConditionComplete(condition)) {
      return {
        ok: false,
        index,
        reason: 'its value has spaces, blank items or line breaks that the builder would remove',
      }
    }
    draft.conditions.push(condition)
  }
  return { ok: true, draft }
}
