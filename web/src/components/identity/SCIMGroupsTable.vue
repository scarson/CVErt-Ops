<!-- ABOUTME: The groups the identity provider sent through SCIM, with the role and group each maps to. -->
<!-- ABOUTME: Mappings are edited in a dialog; the page works without the names of the organization's groups. -->

<script setup lang="ts">
import { computed, ref } from 'vue'
import { Pencil } from 'lucide-vue-next'
import PageState from '@/components/PageState.vue'
import SCIMMappingDialog from '@/components/identity/SCIMMappingDialog.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'

type SCIMGroup = components['schemas']['ScimGroupItem']
type Mapping = Pick<SCIMGroup, 'mapped_role' | 'mapped_group_id'>

defineProps<{ orgId: string }>()

// The page loads the configuration of another org first, and mounts this section again after.
const onOrgChange = () => {}

const { data, status, message, reload, refresh } = useOrgResource(
  (org_id, signal) =>
    client.GET('/orgs/{org_id}/sso/scim/groups', { params: { path: { org_id } }, signal }),
  { fallback: 'Failed to load groups. Please try again.', onOrgChange },
)
const { data: orgGroups, status: orgGroupsStatus } = useOrgResource(
  (org_id, signal) => client.GET('/orgs/{org_id}/groups', { params: { path: { org_id } }, signal }),
  { fallback: 'Failed to load groups.', onOrgChange },
)

const groups = computed(() => data.value?.items ?? [])

const ROLE_LABELS = { viewer: 'Viewer', member: 'Member', admin: 'Admin' }

function groupName(id: string | null): string {
  if (!id) return 'None'
  if (!orgGroups.value) return orgGroupsStatus.value === 'loading' ? 'Loading...' : 'Name not available'
  return orgGroups.value.items.find((group) => group.id === id)?.name ?? 'Unknown group'
}

const editedId = ref<string | null>(null)
const edited = computed(() => groups.value.find((group) => group.id === editedId.value))
const editing = ref(false)
// Gives each opening of the dialog its own state.
const openings = ref(0)

function edit(group: SCIMGroup) {
  editedId.value = group.id
  openings.value++
  editing.value = true
}

function onSaved(id: string, { mapped_role, mapped_group_id }: Mapping) {
  data.value = {
    items: groups.value.map((g) => (g.id === id ? { ...g, mapped_role, mapped_group_id } : g)),
  }
}
</script>

<template>
  <SettingsSection
    title="Groups"
    description="A member gets the highest role among their mapped groups, or the default role. A group can also fill a group of CVErt Ops."
  >
    <PageState
      :status="status"
      :message="message"
      loading-text="Loading groups..."
      :empty="groups.length === 0"
      @retry="reload"
    >
      <template #empty>
        <p class="text-sm text-muted-foreground">
          No groups yet. They appear here after your identity provider sends them.
        </p>
      </template>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Group</TableHead>
            <TableHead>Members</TableHead>
            <TableHead>Mapped role</TableHead>
            <TableHead>Mapped group</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="group in groups" :key="group.id" :data-testid="`scim-group-${group.id}`">
            <TableCell class="min-w-40">
              <Button
                type="button"
                variant="link"
                class="h-auto justify-start px-0 py-1 text-left break-words whitespace-normal text-foreground underline has-[>svg]:px-0"
                :aria-label="`Edit mapping of ${group.display_name}`"
                :data-testid="`edit-mapping-${group.id}`"
                @click="edit(group)"
              >
                <span class="min-w-0">{{ group.display_name }}</span>
                <Pencil class="size-3.5 text-muted-foreground" aria-hidden="true" />
              </Button>
            </TableCell>
            <TableCell>{{ group.member_count }}</TableCell>
            <TableCell>{{ group.mapped_role ? ROLE_LABELS[group.mapped_role] : 'None' }}</TableCell>
            <TableCell class="min-w-32 break-words whitespace-normal">
              {{ groupName(group.mapped_group_id) }}
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </PageState>

    <SCIMMappingDialog
      v-if="edited"
      :key="openings"
      v-model:open="editing"
      :org-id="orgId"
      :group="edited"
      :org-groups="orgGroups?.items ?? null"
      :org-groups-loading="orgGroupsStatus === 'loading'"
      @saved="onSaved(edited.id, $event)"
      @unconfirmed="refresh"
    />
  </SettingsSection>
</template>
