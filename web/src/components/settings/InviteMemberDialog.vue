<!-- ABOUTME: Dialog for inviting a member to the organization with email and role selection. -->
<!-- ABOUTME: Emits 'invited' with the invitation entry on success; role options are RBAC-restricted. -->

<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { maybeCreated } from '@/lib/api/problems'
import { noInvitationEmail } from '@/lib/invitationEmail'
import { rolesAssignableBy } from '@/lib/roles'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { UserPlus } from 'lucide-vue-next'

export interface InvitationEntry {
  id: string
  email: string
  role: string
  expires_at: string
  created_at: string
}

const props = defineProps<{
  open: boolean
  currentUserRole: string
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  invited: [entry: InvitationEntry]
  /** No answer came back, so the invitation may be there. */
  unconfirmed: []
}>()

const auth = useAuthStore()
const email = ref('')
const role = ref('member')
const success = ref(false)
const noEmail = ref('')

const { saving, summary: error, show, save } = useFormSave({
  locations: {},
  fallback: 'Failed to send invitation',
  unconfirmed: () => {
    emit('unconfirmed')
    return maybeCreated('invitation', 'under Pending Invitations')
  },
})

const { mayClose } = useUnsavedChanges(() => props.open && !success.value && email.value.trim() !== '')

const availableRoles = computed(() => rolesAssignableBy(props.currentUserRole))

function resetForm() {
  email.value = ''
  role.value = 'member'
  show({})
  success.value = false
  noEmail.value = ''
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      resetForm()
    }
  },
)

async function handleSend() {
  if (!email.value.trim()) return

  const entry = await save(() =>
    client.POST('/orgs/{org_id}/invitations', {
      params: { path: { org_id: auth.activeOrgId! } },
      body: { email: email.value.trim(), role: role.value },
    }),
  )
  if (!entry) return
  success.value = true
  noEmail.value = noInvitationEmail(entry)
  emit('invited', entry)
}

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayClose()))) emit('update:open', open)
}
</script>

<template>
  <Dialog
    :open="props.open"
    @update:open="onUpdateOpen"
  >
    <DialogContent :show-close-button="true">
      <DialogHeader>
        <DialogTitle>Invite Member</DialogTitle>
        <DialogDescription>
          Send an invitation to join this organization.
        </DialogDescription>
      </DialogHeader>

      <div class="space-y-4 py-2">
        <p v-if="noEmail" class="text-sm text-destructive [overflow-wrap:anywhere]" role="alert" data-testid="invite-no-email">
          {{ noEmail }}
        </p>
        <div v-else-if="success" data-testid="invite-success" class="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200">
          <div class="flex items-center gap-2">
            <UserPlus class="size-4" aria-hidden="true" />
            Invitation sent successfully
          </div>
        </div>

        <template v-if="!success">
          <div class="space-y-2">
            <Label for="invite-email">Email address</Label>
            <Input
              id="invite-email"
              v-model="email"
              type="email"
              data-testid="invite-email-input"
              placeholder="user@example.com"
              :disabled="saving"
              :aria-invalid="!!error || undefined"
              :aria-describedby="error ? 'invite-error' : undefined"
            />
          </div>

          <div class="space-y-2">
            <Label for="invite-role">Role</Label>
            <Select v-model="role">
              <SelectTrigger data-testid="invite-role-trigger">
                <SelectValue placeholder="Select role" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem
                  v-for="r in availableRoles"
                  :key="r"
                  :value="r"
                  :data-testid="`invite-role-option-${r}`"
                >
                  {{ r.charAt(0).toUpperCase() + r.slice(1) }}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>

          <p v-if="error" id="invite-error" class="text-sm text-destructive" role="alert" data-testid="invite-error">
            {{ error }}
          </p>
        </template>
      </div>

      <DialogFooter>
        <Button
          variant="outline"
          data-testid="cancel-invite"
          :disabled="saving"
          @click="onUpdateOpen(false)"
        >
          {{ success ? 'Close' : 'Cancel' }}
        </Button>
        <Button
          v-if="!success"
          data-testid="send-invite-btn"
          :disabled="!email.trim() || saving"
          @click="handleSend"
        >
          {{ saving ? 'Sending...' : 'Send Invitation' }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
