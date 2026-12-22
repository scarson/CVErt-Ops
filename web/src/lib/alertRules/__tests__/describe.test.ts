// ABOUTME: Tests for a condition written as a sentence.
// ABOUTME: What this build cannot put in words must appear as its JSON.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { describeCondition, describeConditions } from '../describe'

describe('describeCondition', () => {
  it.each([
    [{ field: 'severity', operator: 'in', value: ['critical', 'high'] }, 'Severity is one of critical, high'],
    [{ field: 'cvss_v3_score', operator: 'gte', value: 7.5 }, 'CVSS v3 score is at least 7.5'],
    [{ field: 'epss_score', operator: 'gt', value: 0 }, 'EPSS score is greater than 0'],
    [{ field: 'in_cisa_kev', operator: 'eq', value: false }, 'In CISA KEV is no'],
    [{ field: 'exploit_available', operator: 'eq', value: true }, 'Exploit available is yes'],
    [{ field: 'affected.ecosystem', operator: 'eq', value: 'Debian:13' }, 'Affected ecosystem is Debian:13'],
    [{ field: 'date_published', operator: 'gte', value: '2024-01-01T00:00:00Z' }, 'Date published is on or after 2024-01-01 00:00:00 UTC'],
    [{ field: 'date_published', operator: 'lt', value: '2024-01-01T00:00:00+02:00' }, 'Date published is before 2024-01-01T00:00:00+02:00'],
    [{ field: 'description_primary', operator: 'contains', value: ' heap ' }, 'Description contains " heap "'],
    [{ field: 'cve_id', operator: 'regex', value: '^CVE-2024' }, 'CVE ID matches the regular expression "^CVE-2024"'],
    [{ field: 'description_primary', operator: 'regex', value: '\\d+ "x"' }, 'Description matches the regular expression "\\d+ "x""'],
    [{ field: 'cwe_ids', operator: 'contains_all', value: ['CWE-79', 'CWE-80'] }, 'CWE IDs contains all of CWE-79, CWE-80'],
  ])('puts %j in words', (condition, words) => {
    expect(describeCondition(condition)).toBe(words)
  })

  it.each([
    ['an unknown field', { field: 'vendor', operator: 'eq', value: 'x' }],
    ['a field named like an object member', { field: 'constructor', operator: 'eq', value: 'x' }],
    ['an operator the field does not have', { field: 'severity', operator: 'gt', value: 'high' }],
    ['a value of another type', { field: 'cvss_v3_score', operator: 'gte', value: '7' }],
    ['a list where one value belongs', { field: 'severity', operator: 'eq', value: ['high'] }],
    ['one value where a list belongs', { field: 'severity', operator: 'in', value: 'high' }],
    ['a list with a value that is not text', { field: 'severity', operator: 'in', value: ['high', 3] }],
    ['an empty list', { field: 'severity', operator: 'in', value: [] }],
    ['a member that the words would leave out', { field: 'severity', operator: 'eq', value: 'high', note: 'x' }],
    ['a list item with a comma', { field: 'affected.cpe_product', operator: 'in', value: ['acme:tools\\,_inc', 'a:b'] }],
    ['a list item with spaces around it', { field: 'cve_id', operator: 'in', value: ['CVE-2024-1 '] }],
    ['an empty list item', { field: 'cve_id', operator: 'in', value: ['CVE-2024-1', ''] }],
    ['text with a line break', { field: 'description_primary', operator: 'contains', value: 'a\nb' }],
    ['a condition that is not an object', 'severity'],
    ['null', null],
  ])('shows the JSON of %s', (_name, condition) => {
    expect(describeCondition(condition)).toBe(JSON.stringify(condition))
  })
})

describe('describeConditions', () => {
  it('gives one text per condition', () => {
    expect(
      describeConditions([
        { field: 'severity', operator: 'eq', value: 'high' },
        { field: 'vendor', operator: 'eq', value: 'x' },
      ]),
    ).toEqual(['Severity is high', '{"field":"vendor","operator":"eq","value":"x"}'])
  })

  it('gives the JSON of anything that is not a list', () => {
    expect(describeConditions({ severity: 'high' })).toEqual(['{"severity":"high"}'])
  })
})
