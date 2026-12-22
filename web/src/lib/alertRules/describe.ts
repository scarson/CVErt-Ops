// ABOUTME: Puts a stored condition in words, such as "Severity is one of critical, high".
// ABOUTME: A condition that the words would misrepresent is given as its JSON.

import { editorKind } from './draft'
import { FIELD_LABELS, findField, operatorLabel } from './labels'

const UTC_SECONDS = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z$/

// Whether an item of a list can be told from its neighbours when commas join them.
function isPlainItem(item: unknown): boolean {
  return typeof item === 'string' && item !== '' && item === item.trim() && !/[,\r\n]/.test(item)
}

export function describeCondition(condition: unknown): string {
  const json = JSON.stringify(condition)
  if (typeof condition !== 'object' || condition === null) return json
  const { field: name, operator, value, ...others } = condition as Record<string, unknown>
  const spec = findField(name)
  const known = spec?.operators.find((o) => o === operator)
  if (!spec || !known || Object.keys(others).length > 0) return json

  const words = valueWords()
  return words === undefined ? json : `${FIELD_LABELS[spec.name]} ${operatorLabel(spec.name, known)} ${words}`

  function valueWords(): string | undefined {
    const kind = editorKind(spec!.name, known!)
    switch (kind) {
      case 'number':
        return typeof value === 'number' ? String(value) : undefined
      case 'boolean':
        return typeof value === 'boolean' ? (value ? 'yes' : 'no') : undefined
      case 'datetime':
        return typeof value === 'string' ? value.replace(UTC_SECONDS, '$1 $2 UTC') : undefined
      case 'choice':
      case 'ecosystem':
        return typeof value === 'string' ? value : undefined
      case 'text':
        return typeof value === 'string' && !/[\r\n]/.test(value) ? `"${value}"` : undefined
      case 'choices':
      case 'ecosystems':
      case 'lines':
        return Array.isArray(value) && value.length > 0 && value.every(isPlainItem)
          ? value.join(', ')
          : undefined
      default:
        return kind satisfies never
    }
  }
}

/** Puts each condition of a stored rule or saved search in words. */
export function describeConditions(conditions: unknown): string[] {
  return (Array.isArray(conditions) ? conditions : [conditions]).map(describeCondition)
}
