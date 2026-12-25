<!-- ABOUTME: Main sidebar navigation for authenticated pages. -->
<!-- ABOUTME: Renders nav sections (main, settings, admin) with route-aware active highlighting. -->

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, RouterLink } from 'vue-router'
import {
  Search,
  Eye,
  Users,
  FolderClosed,
  Activity,
  Building2,
  Send,
  ScrollText,
  Settings,
  LayoutDashboard,
} from 'lucide-vue-next'
import { Separator } from '@/components/ui/separator'
import OrgSwitcher from '@/components/OrgSwitcher.vue'
import UserMenu from '@/components/UserMenu.vue'
import { useOrgRole } from '@/composables/useOrgRole'
import { orgAreas, type NavItem } from '@/router/areas'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const { atLeast } = useOrgRole()

const mainNav: NavItem[] = [
  { label: 'CVE Search', to: '/cves', icon: Search },
  { label: 'Watchlists', to: '/watchlists', icon: Eye },
  ...orgAreas.flatMap((area) => area.main),
]

const settingsNav: NavItem[] = [
  { label: 'Members', to: '/settings/members', icon: Users },
  { label: 'Groups', to: '/settings/groups', icon: FolderClosed },
  ...orgAreas.flatMap((area) => area.settings),
]

const adminNav: NavItem[] = [
  { label: 'Dashboard', to: '/admin/dashboard', icon: LayoutDashboard },
  { label: 'Organizations', to: '/admin/orgs', icon: Building2 },
  { label: 'Users', to: '/admin/users', icon: Users },
  { label: 'Feed Status', to: '/admin/feeds', icon: Activity },
  { label: 'Deliveries', to: '/admin/deliveries', icon: Send },
  { label: 'Audit Log', to: '/admin/audit-log', icon: ScrollText },
  { label: 'System', to: '/admin/system', icon: Settings },
]

const visible = (items: NavItem[]) => items.filter((item) => !item.minRole || atLeast(item.minRole))

const sections = computed(() => [
  { label: 'Main', items: visible(mainNav) },
  { label: 'Settings', items: visible(settingsNav) },
  ...(auth.isSiteAdmin ? [{ label: 'Admin', items: adminNav }] : []),
])

const route = useRoute()

function isActive(to: string): boolean {
  return route.path === to || route.path.startsWith(`${to}/`)
}
</script>

<template>
  <aside
    class="flex h-full w-60 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground"
  >
    <!-- Header: org switcher. On a narrow screen the sidebar is a sheet, whose close button is on the right. -->
    <div class="flex h-14 items-center border-b border-sidebar-border pr-11 pl-3 md:pr-3">
      <OrgSwitcher />
    </div>

    <!-- Navigation -->
    <nav class="flex-1 overflow-y-auto px-3 py-2">
      <template v-for="(section, index) in sections" :key="section.label">
        <Separator v-if="index > 0" class="my-3" />

        <div class="space-y-0.5">
          <span class="mb-1 block px-2 text-xs font-medium text-muted-foreground">
            {{ section.label }}
          </span>
          <RouterLink
            v-for="item in section.items"
            :key="item.to"
            :to="item.to"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors"
            :class="
              isActive(item.to)
                ? 'bg-sidebar-accent text-sidebar-accent-foreground font-medium'
                : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground'
            "
            :aria-current="isActive(item.to) ? 'page' : undefined"
          >
            <component :is="item.icon" class="size-4 shrink-0" aria-hidden="true" />
            {{ item.label }}
          </RouterLink>
        </div>
      </template>
    </nav>

    <!-- Footer: user menu -->
    <div class="border-t border-sidebar-border px-3 py-2">
      <UserMenu />
    </div>
  </aside>
</template>
