<!-- ABOUTME: Organization groups page — manage member groups. -->
<!-- ABOUTME: Admin+ can create/edit/delete groups and manage membership. -->

<script setup lang="ts">
import { ref, computed, useTemplateRef } from 'vue'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import { useOrgRequests } from '@/composables/useOrgRequests'
import { useOrgRole } from '@/composables/useOrgRole'
import { useReturnFocus } from '@/composables/useReturnFocus'
import GroupDialog from '@/components/settings/GroupDialog.vue'
import type { GroupEntry } from '@/components/settings/GroupDialog.vue'
import GroupMembersDialog from '@/components/settings/GroupMembersDialog.vue'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Plus, Trash2, Pencil, Users, Loader2 } from 'lucide-vue-next'

const groups = ref<GroupEntry[]>([])
const loading = ref(true)
const error = ref('')

const groupDialogOpen = ref(false)
const editTarget = ref<GroupEntry | null>(null)
const deleteTarget = ref<GroupEntry | null>(null)
const deleteDialogOpen = ref(false)
const deleting = ref(false)
const deleteError = ref('')
const membersDialogOpen = ref(false)
const membersTarget = ref<GroupEntry | null>(null)
const membersDialogKey = ref(0)
const returnFocus = useReturnFocus(
  () => groupDialogOpen.value || deleteDialogOpen.value,
  useTemplateRef<HTMLHeadingElement>('heading'),
)

const { atLeast } = useOrgRole()
const isAdmin = computed(() => atLeast('admin'))

const { shownOrgId, startAction, startLoad } = useOrgRequests({
  load: fetchGroups,
  reset: () => {
    groups.value = []
    loading.value = true
    groupDialogOpen.value = false
    editTarget.value = null
    deleteTarget.value = null
    deleteDialogOpen.value = false
    deleting.value = false
    membersDialogOpen.value = false
    membersTarget.value = null
  },
})

async function fetchGroups() {
  const fallback = 'Failed to load groups. Please try again.'
  const { orgId, isCurrent } = startLoad()
  loading.value = true
  error.value = ''

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/groups', {
      params: { path: { org_id: orgId } },
    })
    if (!isCurrent()) return

    if (fetchError) {
      error.value = problemMessage(fetchError, fallback)
      return
    }

    groups.value = data.items as GroupEntry[]
  } catch {
    if (!isCurrent()) return
    error.value = fallback
  } finally {
    if (isCurrent()) loading.value = false
  }
}

function openCreateDialog() {
  editTarget.value = null
  groupDialogOpen.value = true
}

function openEditDialog(group: GroupEntry) {
  editTarget.value = group
  groupDialogOpen.value = true
}

function onGroupSaved(entry: GroupEntry) {
  // The list on its way may or may not hold the entry, and a failed one hides it.
  if (loading.value || error.value) {
    fetchGroups()
    return
  }
  if (editTarget.value) {
    groups.value = groups.value.map((g) =>
      g.id === entry.id ? entry : g,
    )
  } else {
    groups.value = [...groups.value, entry]
  }
}

function promptDelete(group: GroupEntry) {
  deleteTarget.value = group
  deleteError.value = ''
  deleteDialogOpen.value = true
}

async function confirmDelete() {
  const fallback = 'Failed to delete group. Please try again.'
  if (!deleteTarget.value || deleting.value) return
  const { orgId, isCurrent } = startAction()
  deleting.value = true
  deleteError.value = ''

  const id = deleteTarget.value.id

  try {
    const { error: fetchError, response } = await client.DELETE('/orgs/{org_id}/groups/{group_id}', {
      params: { path: { org_id: orgId, group_id: id } },
    })
    if (!isCurrent()) return

    // A 404 means that the group is gone, for example by an earlier try whose answer was lost.
    if (!fetchError || response.status === 404) {
      groups.value = groups.value.filter((g) => g.id !== id)
      deleteDialogOpen.value = false
      deleteTarget.value = null
      // The list on its way may still hold the group.
      if (loading.value) fetchGroups()
    } else {
      deleteError.value = problemMessage(fetchError, fallback)
    }
  } catch {
    if (!isCurrent()) return
    deleteError.value = fallback
  } finally {
    if (isCurrent()) deleting.value = false
  }
}

function openMembersDialog(group: GroupEntry) {
  membersTarget.value = group
  membersDialogKey.value++
  membersDialogOpen.value = true
}

function formatDate(dateStr: string): string {
  const date = new Date(dateStr)
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

</script>

<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 ref="heading" tabindex="-1" class="text-2xl font-semibold tracking-tight">Groups</h1>
        <p class="text-sm text-muted-foreground">
          Organize members into groups for watchlist sharing
        </p>
      </div>
      <Button
        v-if="isAdmin"
        data-testid="new-group-btn"
        @click="openCreateDialog"
      >
        <Plus class="mr-2 size-4" aria-hidden="true" />
        New Group
      </Button>
    </div>

    <div aria-live="polite">
      <!-- Loading state. Rows that load again stay, and with them the button that keyboard focus returns to. -->
      <div v-if="loading && groups.length === 0" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading groups...
      </div>

      <!-- Error state -->
      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <!-- Empty state -->
      <Card v-else-if="groups.length === 0" class="py-16">
        <CardContent class="flex flex-col items-center text-center">
          <Users class="mb-4 size-12 text-muted-foreground" aria-hidden="true" />
          <h2 class="text-lg font-semibold">No groups yet</h2>
          <p class="mt-1 text-sm text-muted-foreground">
            {{
              isAdmin
                ? 'Create your first group to organize members'
                : 'An admin of this organization can create one'
            }}
          </p>
          <Button
            v-if="isAdmin"
            class="mt-4"
            data-testid="empty-create-group-btn"
            @click="openCreateDialog"
          >
            <Plus class="mr-2 size-4" aria-hidden="true" />
            New Group
          </Button>
        </CardContent>
      </Card>

      <!-- Groups table -->
      <Table v-else>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Description</TableHead>
          <TableHead class="w-36">Created</TableHead>
          <TableHead v-if="isAdmin" class="w-32">
            <span class="sr-only">Actions</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="g in groups" :key="g.id">
          <TableCell class="font-medium">{{ g.name }}</TableCell>
          <TableCell class="text-muted-foreground">{{ g.description }}</TableCell>
          <TableCell class="text-muted-foreground">
            {{ formatDate(g.created_at) }}
          </TableCell>
          <TableCell v-if="isAdmin">
            <div class="flex items-center gap-1">
              <Button
                variant="ghost"
                size="sm"
                aria-label="Edit group"
                data-testid="edit-group-btn"
                @click="openEditDialog(g)"
              >
                <Pencil class="size-4" />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                aria-label="Manage members"
                data-testid="manage-members-btn"
                @click="openMembersDialog(g)"
              >
                <Users class="size-4" />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                aria-label="Delete group"
                data-testid="delete-group-btn"
                @click="promptDelete(g)"
              >
                <Trash2 class="size-4 text-destructive" />
              </Button>
            </div>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
    </div>

    <!-- Create/Edit group dialog; its key drops a save still in flight when the org changes -->
    <GroupDialog
      :key="shownOrgId ?? ''"
      :open="groupDialogOpen"
      :group="editTarget"
      @update:open="groupDialogOpen = $event"
      @saved="onGroupSaved"
      @closed="returnFocus"
      @unconfirmed="fetchGroups"
    />

    <!-- Members dialog; its key drops the responses to an earlier opening -->
    <GroupMembersDialog
      v-if="membersTarget"
      :key="membersDialogKey"
      :open="membersDialogOpen"
      :group-id="membersTarget.id"
      :group-name="membersTarget.name"
      @update:open="membersDialogOpen = $event"
    />

    <!-- Delete confirmation dialog -->
    <AlertDialog :open="deleteDialogOpen" @update:open="deleteDialogOpen = deleting || $event">
      <AlertDialogContent @close-auto-focus="returnFocus">
        <AlertDialogHeader>
          <AlertDialogTitle>Are you sure?</AlertDialogTitle>
          <AlertDialogDescription>
            This will permanently delete the group. Members will not be removed from the organization.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p v-if="deleteError" class="text-sm text-destructive" role="alert">{{ deleteError }}</p>
        <AlertDialogFooter>
          <AlertDialogCancel :disabled="deleting" @click="deleteDialogOpen = false">Cancel</AlertDialogCancel>
          <Button
            data-testid="confirm-delete-group-btn"
            variant="destructive"
            :disabled="deleting"
            @click="confirmDelete"
          >
            {{ deleting ? 'Deleting...' : 'Delete' }}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  </div>
</template>
