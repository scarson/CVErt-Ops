// ABOUTME: Types of an area: a group of organization pages with its routes and sidebar entries.
// ABOUTME: The router and the sidebar read the areas, so adding a page changes only its area's file.

import type { Component } from 'vue'
import type { RouteRecordRaw } from 'vue-router'
import type { OrgRole } from '@/composables/useOrgRole'

export interface NavItem {
  label: string
  to: string
  icon: Component
  /** The lowest role that sees the entry. Without it, every member does. */
  minRole?: OrgRole
}

export interface OrgArea {
  routes: RouteRecordRaw[]
  /** Entries of the sidebar's Main section. */
  main: NavItem[]
  /** Entries of the sidebar's Settings section. */
  settings: NavItem[]
}
