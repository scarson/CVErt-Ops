<!-- ABOUTME: Maps one SCIM group to a role and to a group of CVErt Ops. -->
<!-- ABOUTME: Sends only what changed, and asks before a changed role, which applies to every member at once. -->

<script setup lang="ts">
import { computed, reactive, ref, useTemplateRef, watch } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { NativeSelect } from '@/components/ui/native-select'
import { useFormSave } from '@/composables/useFormSave'
import { useOrgRole } from '@/composables/useOrgRole'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import { MAYBE_SAVED } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'

type SCIMGroup = components['schemas']['ScimGroupItem']

const props = defineProps<{
  open: boolean
  orgId: string
  group: SCIMGroup
  /** The groups of the organization, or null when they are not loaded. */
  orgGroups: components['schemas']['GroupEntry'][] | null
  orgGroupsLoading: boolean
}>()

const emit = defineEmits<{
  'update:open': [open: boolean]
  saved: [mapping: Pick<SCIMGroup, 'mapped_role' | 'mapped_group_id'>]
  /** No answer came back, so the group may have the mapping. */
  unconfirmed: []
}>()

const { atLeast } = useOrgRole()

const { saving, summary, save, refusal } = useFormSave({
  form: useTemplateRef<HTMLFormElement>('form'),
  locations: {},
  fallback: 'Could not save the mapping. Please try again.',
  unconfirmed: () => {
    emit('unconfirmed')
    return MAYBE_SAVED
  },
})

// Selects have no null, so an empty text stands for no mapping.
const saved = computed(() => ({
  role: props.group.mapped_role ?? '',
  groupId: props.group.mapped_group_id ?? '',
}))
const draft = reactive({ ...saved.value })
// What the user did not edit follows a group that is loaded again.
watch(saved, (latest, before) => {
  if (draft.role === before.role) draft.role = latest.role
  if (draft.groupId === before.groupId) draft.groupId = latest.groupId
})
const confirming = ref(false)

const { mayClose } = useUnsavedChanges(
  () => props.open && (draft.role !== saved.value.role || draft.groupId !== saved.value.groupId),
)

// A mapping can name a group that was deleted since. It stays unless it is changed.
const showsUnknownGroup = computed(
  () => saved.value.groupId !== '' && !props.orgGroups?.some((group) => group.id === saved.value.groupId),
)

const consequence = computed(() => {
  const { member_count: count, display_name: name } = props.group
  const members = count === 1 ? 'the 1 member' : `each of the ${count} members`
  return [
    count === 0
      ? `The group "${name}" has no members yet. The role applies to those it gets.`
      : `The role of ${members} of "${name}" is set again now, to the highest role among their mapped groups or the default role. Members whose role falls lose access.`,
    'Owners and members exempt from SCIM keep their role.',
    ...(atLeast('owner') ? [] : ['If you are in this group, your own role can change.']),
  ].join(' ')
})

/** Resolves to whether the group has the mapping. */
async function send(): Promise<boolean> {
  const params = { path: { org_id: props.orgId, id: props.group.id } }
  const body = {
    ...(draft.role !== saved.value.role && { mapped_role: draft.role }),
    ...(draft.groupId !== saved.value.groupId && { mapped_group_id: draft.groupId || null }),
  }
  // Loading the group again can show that an earlier try was saved.
  if (Object.keys(body).length === 0) return true
  const mapping = await save(() =>
    client.PATCH('/orgs/{org_id}/sso/scim/groups/{id}/mapping', { params, body }),
  )
  if (mapping) emit('saved', mapping)
  return mapping !== null
}

async function sendConfirmed(): Promise<string | null> {
  return (await send()) ? null : refusal()
}

function close() {
  emit('update:open', false)
}

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayClose()))) emit('update:open', open)
}

async function submit() {
  if (saving.value) return
  if (draft.role !== saved.value.role) {
    confirming.value = true
    return
  }
  if (draft.groupId === saved.value.groupId || (await send())) close()
}
</script>

<template>
  <Dialog :open="open" @update:open="onUpdateOpen">
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Edit mapping</DialogTitle>
        <DialogDescription class="break-words">
          What the members of "{{ group.display_name }}" get in CVErt Ops.
        </DialogDescription>
      </DialogHeader>
      <form ref="form" novalidate @submit.prevent="submit">
        <fieldset :disabled="saving" class="space-y-4">
          <SettingsField v-slot="field" label="Role" testid="mapping-role">
            <NativeSelect v-bind="field" v-model="draft.role">
              <option value="">None</option>
              <option value="viewer">Viewer</option>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </NativeSelect>
          </SettingsField>
          <SettingsField
            v-if="orgGroups"
            v-slot="field"
            label="Group"
            testid="mapping-group"
            hint="SCIM adds the members to this group of CVErt Ops and removes them from it."
          >
            <NativeSelect v-bind="field" v-model="draft.groupId">
              <option value="">None</option>
              <option v-if="showsUnknownGroup" :value="saved.groupId">Unknown group</option>
              <option v-for="option in orgGroups" :key="option.id" :value="option.id">
                {{ option.name }}
              </option>
            </NativeSelect>
          </SettingsField>
          <p
            v-else-if="orgGroupsLoading"
            class="text-sm text-muted-foreground"
            data-testid="mapping-groups-loading"
          >
            Loading groups...
          </p>
          <p v-else class="text-sm text-muted-foreground" data-testid="mapping-groups-failed">
            The groups of this organization could not be loaded, so only the role can be changed.
          </p>
          <p v-if="summary" class="text-sm text-destructive" role="alert" data-testid="mapping-error">
            {{ summary }}
          </p>
          <DialogFooter>
            <Button type="button" variant="outline" data-testid="mapping-cancel" @click="onUpdateOpen(false)">
              Cancel
            </Button>
            <Button type="submit" data-testid="mapping-save">{{ saving ? 'Saving...' : 'Save' }}</Button>
          </DialogFooter>
        </fieldset>
      </form>
    </DialogContent>
  </Dialog>

  <!-- Beside the dialog: inside it, both would close as one and keyboard focus would be lost. -->
  <ConfirmDialog
    v-model:open="confirming"
    title="Change the role of the group?"
    :description="consequence"
    confirm-label="Change role"
    pending-label="Changing..."
    :action="sendConfirmed"
    @done="close"
  />
</template>
