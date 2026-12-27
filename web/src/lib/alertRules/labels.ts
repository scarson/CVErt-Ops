// ABOUTME: The words the pages use for the alert rule language's fields and operators.
// ABOUTME: A field or operator without a label fails the type check.

import { VOCABULARY, type FieldName, type Operator, type ValueType } from './vocabulary.gen'

/** What the generated vocabulary says about a field. */
export interface FieldSpec {
  name: FieldName
  type: ValueType
  operators: readonly Operator[]
  /** The most characters of a value. */
  maxLength?: number
  /** The most values of a list. */
  maxItems?: number
  /** The only values the field takes, where it has such a list. */
  values?: readonly string[]
  /** The values that a colon and a release may follow. */
  suffixed?: readonly string[]
}

const FIELD_SPECS = new Map<unknown, FieldSpec>(VOCABULARY.map((field) => [field.name, field]))

/** The field of that name, or undefined for a name outside the vocabulary. */
export function findField(name: unknown): FieldSpec | undefined {
  return FIELD_SPECS.get(name)
}

export function fieldSpec(name: FieldName): FieldSpec {
  return FIELD_SPECS.get(name)!
}

export const FIELD_LABELS = {
  'affected.cpe_product': 'Affected product (CPE)',
  'affected.ecosystem': 'Affected ecosystem',
  'affected.package': 'Affected package',
  cve_id: 'CVE ID',
  cvss_v3_score: 'CVSS v3 score',
  cvss_v4_score: 'CVSS v4 score',
  cwe_ids: 'CWE IDs',
  date_modified_source_max: 'Date modified at the source',
  date_published: 'Date published',
  description_primary: 'Description',
  epss_score: 'EPSS score',
  exploit_available: 'Exploit available',
  fts_query: 'Full-text search',
  in_cisa_kev: 'In CISA KEV',
  kev_date_added: 'Date added to CISA KEV',
  kev_due_date: 'CISA KEV due date',
  kev_ransomware_use: 'Used in ransomware (CISA KEV)',
  severity: 'Severity',
} satisfies Record<FieldName, string>

/** The fields in the order and groups of the field select. */
export const FIELD_GROUPS: readonly { label: string; fields: readonly FieldName[] }[] = [
  { label: 'Identity', fields: ['cve_id', 'cwe_ids'] },
  {
    label: 'Severity and scores',
    fields: ['severity', 'cvss_v3_score', 'cvss_v4_score', 'epss_score'],
  },
  { label: 'Exploitation', fields: ['in_cisa_kev', 'kev_ransomware_use', 'exploit_available'] },
  {
    label: 'Affected software',
    fields: ['affected.ecosystem', 'affected.package', 'affected.cpe_product'],
  },
  { label: 'Text', fields: ['description_primary', 'fts_query'] },
  {
    label: 'Dates',
    fields: ['date_published', 'date_modified_source_max', 'kev_date_added', 'kev_due_date'],
  },
]

export const OPERATOR_LABELS = {
  contains: 'contains',
  contains_all: 'contains all of',
  contains_any: 'contains any of',
  ends_with: 'ends with',
  eq: 'is',
  gt: 'is greater than',
  gte: 'is at least',
  in: 'is one of',
  lt: 'is less than',
  lte: 'is at most',
  matches: 'matches',
  neq: 'is not',
  not_in: 'is not one of',
  regex: 'matches the regular expression',
  starts_with: 'starts with',
} satisfies Record<Operator, string>

const DATE_OPERATOR_LABELS: Partial<Record<Operator, string>> = {
  gt: 'is after',
  gte: 'is on or after',
  lt: 'is before',
  lte: 'is on or before',
}

/** The operator in words that suit the field: a date is after another, not greater. */
export function operatorLabel(field: FieldName, operator: Operator): string {
  const dateLabel = fieldSpec(field).type === 'datetime' ? DATE_OPERATOR_LABELS[operator] : undefined
  return dateLabel ?? OPERATOR_LABELS[operator]
}
