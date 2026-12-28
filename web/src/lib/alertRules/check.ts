// ABOUTME: Finds what the server would refuse in a query's structure and in the types of its values.
// ABOUTME: Its words are the server's, so a message reads the same before and after the query is sent.

import { isListOperator, isRecord, type RuleQuery } from './draft'
import { findField, type FieldSpec } from './labels'
import type { QueryMessage } from './messages'
import { MAX_TEXT_SEARCHES, TEXT_SEARCH_OPERATORS, type Operator } from './vocabulary.gen'

const MEMBERS = ['field', 'operator', 'value']

/** How many characters of a name the server repeats. */
const MAX_ECHOED = 64

// The characters that the server gives a short escape, and the ones it writes as they are.
const SHORT_ESCAPES: Record<string, string> = {
  '"': '\\"',
  '\\': '\\\\',
  '\x07': '\\a',
  '\b': '\\b',
  '\f': '\\f',
  '\n': '\\n',
  '\r': '\\r',
  '\t': '\\t',
  '\v': '\\v',
}
const SHOWN = /^[ \p{L}\p{M}\p{N}\p{P}\p{S}]$/u

function escaped(character: string): string {
  const short = SHORT_ESCAPES[character]
  if (short !== undefined) return short
  if (SHOWN.test(character)) return character
  const code = character.codePointAt(0)!
  const hex = (digits: number) => code.toString(16).padStart(digits, '0')
  if (code < 0x80) return `\\x${hex(2)}`
  return code < 0x10000 ? `\\u${hex(4)}` : `\\U${hex(8)}`
}

// Quotes a name as the server does, so that a character without a shape of its own is seen.
function echo(name: string): string {
  const characters = Array.from(name)
  const quoted = `"${characters.slice(0, MAX_ECHOED).map(escaped).join('')}"`
  return characters.length > MAX_ECHOED ? `${quoted}...` : quoted
}

function kindOf(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'an array'
  switch (typeof value) {
    case 'boolean':
      return 'true or false'
    case 'number':
      return 'a number'
    case 'string':
      return 'a string'
    default:
      return 'an object'
  }
}

const HOLDS_NUL = 'must not hold a NUL character'

function holdsNul(value: unknown): boolean {
  return typeof value === 'string' && value.includes('\0')
}

// Counts characters as the server does.
function tooLong(value: string, { maxLength }: FieldSpec): boolean {
  // A string has at least as many code units as characters.
  return maxLength !== undefined && value.length > maxLength && Array.from(value).length > maxLength
}

function listProblem(value: unknown, field: FieldSpec): string | null {
  if (!Array.isArray(value)) return `value must be an array of strings, not ${kindOf(value)}`
  if (value.length === 0) return 'value must list at least one item'
  // The server names an item of another type before one that is null.
  const other = value.findIndex((item) => item !== null && typeof item !== 'string')
  const at = other !== -1 ? other : value.findIndex((item) => item === null || holdsNul(item))
  if (at !== -1) {
    return holdsNul(value[at])
      ? `value[${at}] ${HOLDS_NUL}`
      : `value[${at}] must be a string, not ${kindOf(value[at])}`
  }
  if (field.maxItems !== undefined && value.length > field.maxItems) {
    return `value must list at most ${field.maxItems} items`
  }
  const long = value.findIndex((item) => tooLong(item, field))
  return long === -1 ? null : `value[${long}] must not exceed ${field.maxLength} characters`
}

function valueProblem(condition: Record<string, unknown>, field: FieldSpec, operator: Operator): string | null {
  const { type } = field
  const name = operator === 'regex' ? 'regex value' : 'value'
  if (!('value' in condition)) return `${name} is missing`
  const { value } = condition
  if (isListOperator(operator)) return listProblem(value, field)
  const wanted = type === 'number' ? 'a number' : type === 'boolean' ? 'true or false' : 'a string'
  const kind = kindOf(value)
  if (kind !== wanted) return `${name} must be ${wanted}, not ${kind}`
  if (holdsNul(value)) return `${name} ${HOLDS_NUL}`
  // A regular expression has a limit of its own, in bytes, which the server checks.
  if (operator !== 'regex' && typeof value === 'string' && tooLong(value, field)) {
    return `${name} must not exceed ${field.maxLength} characters`
  }
  // JSON.parse gives Infinity for a number that is too large.
  if (typeof value === 'number' && !Number.isFinite(value)) return `${name} must be a number in the allowed range`
  return null
}

function conditionProblem(condition: unknown): string | null {
  if (!isRecord(condition)) return `a condition must be an object, not ${kindOf(condition)}`
  const other = Object.keys(condition).find((key) => !MEMBERS.includes(key))
  if (other !== undefined) {
    return `${echo(other)} is not part of a condition, which has only "field", "operator" and "value"`
  }
  for (const member of ['field', 'operator']) {
    const name = condition[member] ?? ''
    if (typeof name !== 'string') return `${member} must be a string, not ${kindOf(name)}`
  }
  const { field, operator } = condition
  if (!field) return 'field is missing'
  const spec = findField(field)
  if (!spec) return `unknown field ${echo(field as string)}`
  if (!operator) return 'operator is missing'
  const known = spec.operators.find((o) => o === operator)
  if (!known) return `operator ${echo(operator as string)} is not valid for field "${spec.name}"`
  return valueProblem(condition, spec, known)
}

const TOO_MANY_TEXT_SEARCHES = `a rule may hold at most ${MAX_TEXT_SEARCHES} text search conditions: fts_query, and contains, starts_with and ends_with on description_primary and affected.package`

// Counts as the server does: a condition whose field does not take its operator is not a search.
function isTextSearch(condition: unknown): boolean {
  if (!isRecord(condition)) return false
  const { field, operator } = condition
  return (
    TEXT_SEARCH_OPERATORS.some((search) => search === operator) &&
    (findField(field)?.operators.some((known) => known === operator) ?? false)
  )
}

/**
 * Returns a message for each condition that the server refuses for its structure, or for a value
 * that has the wrong type, names nothing, holds null or is too long, and one for a query with too
 * many text searches. What a value says is left to the server.
 */
export function checkQuery({ conditions }: RuleQuery): QueryMessage[] {
  if (conditions.length === 0) return [{ index: -1, message: 'conditions must list at least one condition' }]
  const messages = conditions.flatMap((condition, index) => {
    const message = conditionProblem(condition)
    return message === null ? [] : [{ index, message }]
  })
  if (conditions.filter(isTextSearch).length > MAX_TEXT_SEARCHES) {
    messages.push({ index: -1, message: TOO_MANY_TEXT_SEARCHES })
  }
  return messages
}
