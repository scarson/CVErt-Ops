// ABOUTME: Tests for the words that name the rule language's fields and operators.
// ABOUTME: Every field must be in exactly one group of the field select.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { FIELD_GROUPS, operatorLabel } from '../labels'
import { VOCABULARY } from '../vocabulary.gen'

describe('field groups', () => {
  it('hold every field exactly once', () => {
    const grouped = FIELD_GROUPS.flatMap((group) => group.fields)
    expect([...grouped].sort()).toEqual(VOCABULARY.map((field) => field.name).sort())
  })
})

describe('operatorLabel', () => {
  it('compares dates by before and after', () => {
    expect(operatorLabel('date_published', 'gt')).toBe('is after')
    expect(operatorLabel('kev_due_date', 'lte')).toBe('is on or before')
  })

  it('compares numbers by size', () => {
    expect(operatorLabel('cvss_v3_score', 'gt')).toBe('is greater than')
    expect(operatorLabel('cvss_v3_score', 'gte')).toBe('is at least')
  })
})
