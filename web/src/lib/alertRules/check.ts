// ABOUTME: Finds what the server would refuse in a query's structure and in the types of its values.
// ABOUTME: Its words are the server's, so a message reads the same before and after the query is sent.

import { isListOperator, isRecord, type RuleQuery } from './draft'
import { findField } from './labels'
import type { QueryMessage } from './messages'
import type { Operator, ValueType } from './vocabulary.gen'

const MEMBERS = ['field', 'operator', 'value']

/** How many characters of a name the server repeats. */
const MAX_ECHOED = 64

function echo(name: string): string {
  const characters = Array.from(name)
  return characters.length > MAX_ECHOED
    ? `${JSON.stringify(characters.slice(0, MAX_ECHOED).join(''))}...`
    : JSON.stringify(name)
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

function listProblem(value: unknown): string | null {
  if (!Array.isArray(value)) return `value must be an array of strings, not ${kindOf(value)}`
  if (value.length === 0) return 'value must list at least one item'
  const at = value.findIndex((item) => typeof item !== 'string' || holdsNul(item))
  if (at === -1) return null
  return holdsNul(value[at])
    ? `value[${at}] ${HOLDS_NUL}`
    : `value[${at}] must be a string, not ${kindOf(value[at])}`
}

function valueProblem(condition: Record<string, unknown>, type: ValueType, operator: Operator): string | null {
  const name = operator === 'regex' ? 'regex value' : 'value'
  if (!('value' in condition)) return `${name} is missing`
  const { value } = condition
  if (isListOperator(operator)) return listProblem(value)
  const wanted = type === 'number' ? 'a number' : type === 'boolean' ? 'true or false' : 'a string'
  const kind = kindOf(value)
  if (kind !== wanted) return `${name} must be ${wanted}, not ${kind}`
  if (holdsNul(value)) return `${name} ${HOLDS_NUL}`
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
  return valueProblem(condition, spec.type, known)
}

/**
 * Returns a message for each condition that the server refuses for its structure, or for a value
 * that has the wrong type, names nothing or holds null. What a value says is left to the server.
 */
export function checkQuery({ conditions }: RuleQuery): QueryMessage[] {
  if (conditions.length === 0) return [{ index: -1, message: 'conditions must list at least one condition' }]
  return conditions.flatMap((condition, index) => {
    const message = conditionProblem(condition)
    return message === null ? [] : [{ index, message }]
  })
}
