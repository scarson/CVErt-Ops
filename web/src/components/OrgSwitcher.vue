<!-- ABOUTME: Dropdown to switch between the user's organizations. -->
<!-- ABOUTME: Reads from auth store and calls setActiveOrg on selection. -->

<script setup lang="ts">
import { ChevronsUpDown, Check } from 'lucide-vue-next'
import { mayLoseChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

const auth = useAuthStore()

async function switchTo(orgId: string) {
  if (orgId !== auth.activeOrgId && !(await mayLoseChanges())) return
  // The session can end while the question is on screen.
  if (auth.isAuthenticated) auth.setActiveOrg(orgId)
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button
        class="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-sm font-medium hover:bg-sidebar-accent"
        data-testid="org-switcher-trigger"
      >
        <span class="truncate">
          {{ auth.activeOrg?.name ?? 'Select org' }}
        </span>
        <span v-if="auth.activeOrg?.suspended" class="ml-1 shrink-0 text-xs text-destructive">Suspended</span>
        <ChevronsUpDown class="ml-1 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      </button>
    </DropdownMenuTrigger>
    <DropdownMenuContent class="w-56" align="start" side="bottom">
      <DropdownMenuLabel>Organizations</DropdownMenuLabel>
      <DropdownMenuSeparator />
      <DropdownMenuItem
        v-for="org in auth.user?.orgs ?? []"
        :key="org.org_id"
        class="flex items-center justify-between"
        @click="switchTo(org.org_id)"
      >
        <span class="truncate">{{ org.name }}</span>
        <span v-if="org.suspended" class="ml-2 shrink-0 text-xs text-destructive">Suspended</span>
        <Check
          v-if="auth.activeOrgId === org.org_id"
          class="ml-2 size-4 shrink-0"
        />
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
