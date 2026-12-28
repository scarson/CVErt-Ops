// ABOUTME: The areas of organization pages, in the order their entries appear in the sidebar.
// ABOUTME: The router takes its routes from them, and the sidebar its entries.

import type { OrgArea } from './types'
import { alertRulesArea } from './alertRules'
import { savedSearchesArea } from './savedSearches'
import { reportsArea } from './reports'
import { channelsArea } from './channels'
import { identityArea } from './identity'

export type { NavItem, OrgArea } from './types'

export const orgAreas: OrgArea[] = [
  alertRulesArea,
  savedSearchesArea,
  reportsArea,
  channelsArea,
  identityArea,
]
