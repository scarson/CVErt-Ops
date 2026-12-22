// ABOUTME: The statuses of an alert rule: their names, and what a rule in each can do.
// ABOUTME: A running rule records matches; an activating one is scanning the CVEs that already exist.

import type { components } from '@/lib/api/schema'

export type RuleStatus = components['schemas']['AlertRuleEntry']['status']

export const STATUS_LABELS: Record<RuleStatus, string> = {
  draft: 'Draft',
  activating: 'Activating',
  active: 'Active',
  error: 'Error',
  disabled: 'Disabled',
}

export const RULE_STATUSES = Object.keys(STATUS_LABELS) as RuleStatus[]

/** Whether the rule can be disabled. In every other status it can be activated instead. */
export function isRunning(status: RuleStatus): boolean {
  return status === 'active' || status === 'activating'
}
