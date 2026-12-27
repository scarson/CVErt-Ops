<!-- ABOUTME: Organization members page — lists members with roles, invitations, and management actions. -->
<!-- ABOUTME: Admin+ can change roles, invite members, and remove members; RBAC-gated UI elements. -->

<script setup lang="ts">
import { ref, computed, useTemplateRef } from 'vue'
import { useRouter } from 'vue-router'
import client from '@/lib/api/client'
import { useOrgRequests, type OrgRequest } from '@/composables/useOrgRequests'
import { useOrgRole } from '@/composables/useOrgRole'
import { useReturnFocus } from '@/composables/useReturnFocus'
import { isUnconfirmed, MAYBE_SAVED, problemMessage } from '@/lib/api/problems'
import { rememberFocus } from '@/lib/focus'
import { noInvitationEmail } from '@/lib/invitationEmail'
import { rolesAssignableBy } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth'
import PageState from '@/components/PageState.vue'
import InviteMemberDialog from '@/components/settings/InviteMemberDialog.vue'
import type { InvitationEntry } from '@/components/settings/InviteMemberDialog.vue'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Plus, Send, Trash2, Loader2 } from 'lucide-vue-next'

interface MemberEntry {
  user_id: string
  email: string
  display_name: string
  role: string
  joined_at: string
}

const members = ref<MemberEntry[]>([])
const invitations = ref<InvitationEntry[]>([])
const invitationsStatus = ref<'loading' | 'ready' | 'error'>('ready')
const invitationsError = ref('')
const loading = ref(true)
const error = ref('')
const inviteDialogOpen = ref(false)
const removeTarget = ref<MemberEntry | null>(null)
const removeDialogOpen = ref(false)
const removing = ref(false)
const removeError = ref('')
const roleChangeError = ref('')
const invitationError = ref('')
const resentTo = ref('')
const busyInvitationIds = ref<string[]>([])

const heading = useTemplateRef<HTMLHeadingElement>('heading')
const returnFocus = useReturnFocus(() => removeDialogOpen.value, heading)

const router = useRouter()
const auth = useAuthStore()
const { role, atLeast } = useOrgRole()
const userRole = computed(() => role.value ?? 'viewer')
const isAdmin = computed(() => atLeast('admin'))

const isSelf = (userId?: string) => userId !== undefined && userId === auth.user?.user_id

function canChangeRole(member: MemberEntry): boolean {
  return isAdmin.value && member.role !== 'owner'
}

function canRemove(member: MemberEntry): boolean {
  return isAdmin.value && member.role !== 'owner'
}

const roleBadgeVariant: Record<string, 'default' | 'secondary' | 'outline' | 'destructive'> = {
  owner: 'default',
  admin: 'secondary',
  member: 'outline',
  viewer: 'outline',
}

const { shownOrgId, startAction, startLoad } = useOrgRequests({
  load: fetchMembers,
  reset: () => {
    members.value = []
    invitations.value = []
    loading.value = true
    inviteDialogOpen.value = false
    removeTarget.value = null
    removeDialogOpen.value = false
    removing.value = false
    roleChangeError.value = ''
    invitationError.value = ''
    resentTo.value = ''
  },
})

async function fetchMembers() {
  const fallback = 'Failed to load members. Please try again.'
  const request = startLoad()
  const { orgId, isCurrent } = request
  loading.value = true
  error.value = ''
  invitations.value = []
  invitationsStatus.value = 'ready'

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/members', {
      params: { path: { org_id: orgId } },
    })
    if (!isCurrent()) return

    if (fetchError) {
      error.value = problemMessage(fetchError, fallback)
      return
    }

    members.value = data.items as MemberEntry[]
    const own = members.value.find((m) => isSelf(m.user_id))
    if (own) auth.setOrgRole(orgId, own.role)

    // Fetch invitations in parallel for admin+ users
    if (isAdmin.value) {
      await fetchInvitations(request)
    }
  } catch {
    if (!isCurrent()) return
    error.value = fallback
  } finally {
    if (isCurrent()) loading.value = false
  }
}

async function fetchInvitations({ orgId, isCurrent }: OrgRequest) {
  const fallback = 'Failed to load invitations. Please try again.'
  invitationsStatus.value = 'loading'

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/invitations', {
      params: { path: { org_id: orgId } },
    })
    if (!isCurrent()) return

    if (!fetchError) {
      invitations.value = data.items as InvitationEntry[]
      invitationsStatus.value = 'ready'
      return
    }
    invitationsError.value = problemMessage(fetchError, fallback)
  } catch {
    if (!isCurrent()) return
    invitationsError.value = fallback
  }
  invitationsStatus.value = 'error'
}

async function changeRole(userId: string, newRole: string) {
  const fallback = 'Failed to change role. Please try again.'
  const { orgId, isCurrent } = startAction()
  const returnFocus = rememberFocus(heading)
  roleChangeError.value = ''

  try {
    const { data, error: fetchError, response } = await client.PATCH('/orgs/{org_id}/members/{user_id}', {
      params: { path: { org_id: orgId, user_id: userId } },
      body: { role: newRole },
    })
    if (!fetchError && isSelf(userId)) auth.setOrgRole(orgId, data.role)
    if (!isCurrent()) return

    if (!fetchError) {
      members.value = members.value.map((m) =>
        m.user_id === userId ? { ...m, role: data.role } : m,
      )
    } else if (isUnconfirmed(response)) {
      // The members tell whether the role is stored.
      await fetchMembers()
      if (!isCurrent()) return
      const stored = members.value.find((m) => m.user_id === userId)?.role
      if (stored !== newRole) roleChangeError.value = MAYBE_SAVED
    } else {
      roleChangeError.value = problemMessage(fetchError, fallback)
      // Force re-render to snap Select back to actual role value.
      members.value = [...members.value]
    }
  } catch {
    if (!isCurrent()) return
    roleChangeError.value = fallback
    members.value = [...members.value]
  }
  // Users who are no longer an admin have lost the control they used.
  await returnFocus()
}

function promptRemove(member: MemberEntry) {
  removeTarget.value = member
  removeError.value = ''
  removeDialogOpen.value = true
}

async function confirmRemove() {
  const fallback = 'Failed to remove member. Please try again.'
  if (!removeTarget.value || removing.value) return
  const { orgId, isCurrent } = startAction()
  removing.value = true
  removeError.value = ''

  const userId = removeTarget.value.user_id

  try {
    const { error: fetchError, response } = await client.DELETE('/orgs/{org_id}/members/{user_id}', {
      params: { path: { org_id: orgId, user_id: userId } },
    })
    // A 404 means that the member is gone, for example by an earlier try whose answer was lost.
    const removed = !fetchError || response.status === 404
    const onScreen = isCurrent()
    if (removed && isSelf(userId)) {
      auth.removeOrg(orgId)
      if (onScreen) void router.push('/cves')
      return
    }
    if (!onScreen) return

    if (removed) {
      members.value = members.value.filter((m) => m.user_id !== userId)
      removeDialogOpen.value = false
      removeTarget.value = null
    } else {
      removeError.value = problemMessage(fetchError, fallback)
    }
  } catch {
    if (!isCurrent()) return
    removeError.value = fallback
  } finally {
    if (isCurrent()) removing.value = false
  }
}

async function cancelInvitation(invitationId: string) {
  const fallback = 'Failed to cancel invitation. Please try again.'
  const { orgId, isCurrent } = startAction()
  const returnFocus = rememberFocus(heading)
  invitationError.value = ''
  resentTo.value = ''
  busyInvitationIds.value = [...busyInvitationIds.value, invitationId]

  try {
    const { error: fetchError, response } = await client.DELETE('/orgs/{org_id}/invitations/{id}', {
      params: { path: { org_id: orgId, id: invitationId } },
    })
    if (!isCurrent()) return

    // A 404 means that the invitation is gone, for example by an earlier try whose answer was lost.
    if (!fetchError || response.status === 404) {
      invitations.value = invitations.value.filter((i) => i.id !== invitationId)
    } else {
      invitationError.value = problemMessage(fetchError, fallback)
    }
  } catch {
    if (!isCurrent()) return
    invitationError.value = fallback
  } finally {
    busyInvitationIds.value = busyInvitationIds.value.filter((id) => id !== invitationId)
    if (isCurrent()) await returnFocus()
  }
}

async function resendInvitation(invitation: InvitationEntry) {
  const fallback = 'Failed to send the invitation again. Please try again.'
  const { orgId, isCurrent } = startAction()
  const returnFocus = rememberFocus(heading)
  invitationError.value = ''
  resentTo.value = ''
  busyInvitationIds.value = [...busyInvitationIds.value, invitation.id]

  try {
    const { data, error: fetchError, response } = await client.POST('/orgs/{org_id}/invitations/{id}/resend', {
      params: { path: { org_id: orgId, id: invitation.id } },
    })
    if (!isCurrent()) return

    if (!fetchError) {
      invitationError.value = noInvitationEmail(data)
      if (!invitationError.value) resentTo.value = data.email
    } else if (isUnconfirmed(response)) {
      invitationError.value = 'No answer came back, so the email may have been sent all the same.'
    } else {
      invitationError.value = problemMessage(fetchError, fallback)
    }
  } catch {
    if (!isCurrent()) return
    invitationError.value = fallback
  } finally {
    busyInvitationIds.value = busyInvitationIds.value.filter((id) => id !== invitation.id)
    if (isCurrent()) await returnFocus()
  }
}

function onInvited(entry: InvitationEntry) {
  // The list on its way may or may not hold the entry, and a failed one hides it.
  if (loading.value || error.value || invitationsStatus.value !== 'ready') {
    fetchMembers()
    return
  }
  invitations.value = [...invitations.value, entry]
}

function formatDate(dateStr: string): string {
  const date = new Date(dateStr)
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

// Expose methods for test access (reka-ui Select is hard to trigger in JSDOM)
defineExpose({ changeRole, rolesAssignableBy })

</script>

<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 ref="heading" tabindex="-1" class="text-2xl font-semibold tracking-tight">Members</h1>
        <p class="text-sm text-muted-foreground">
          Manage team members and roles
        </p>
      </div>
      <Button
        v-if="isAdmin"
        data-testid="invite-member-btn"
        @click="inviteDialogOpen = true"
      >
        <Plus class="mr-2 size-4" aria-hidden="true" />
        Invite Member
      </Button>
    </div>

    <div aria-live="polite" class="space-y-6">
      <!-- Loading state -->
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading members...
      </div>

      <!-- Error state -->
      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <!-- Members table -->
      <template v-else>
      <!-- Role change error -->
      <p v-if="roleChangeError" class="text-sm text-destructive" role="alert">{{ roleChangeError }}</p>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Email</TableHead>
            <TableHead>Name</TableHead>
            <TableHead class="w-36">Role</TableHead>
            <TableHead class="w-36">Joined</TableHead>
            <TableHead v-if="isAdmin" class="w-16">
              <span class="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="m in members" :key="m.user_id">
            <TableCell class="font-medium">{{ m.email }}</TableCell>
            <TableCell class="text-muted-foreground">{{ m.display_name }}</TableCell>
            <TableCell>
              <!-- Admin+ users see a select for non-owner members -->
              <Select
                v-if="canChangeRole(m)"
                :model-value="m.role"
                @update:model-value="(val) => changeRole(m.user_id, String(val))"
              >
                <SelectTrigger data-testid="role-select-trigger" class="w-28" size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem
                    v-for="r in rolesAssignableBy(userRole)"
                    :key="r"
                    :value="r"
                  >
                    {{ r.charAt(0).toUpperCase() + r.slice(1) }}
                  </SelectItem>
                </SelectContent>
              </Select>
              <!-- Non-admin users or owner role: plain badge -->
              <Badge
                v-else
                data-testid="member-role-badge"
                :variant="roleBadgeVariant[m.role] ?? 'outline'"
              >
                {{ m.role }}
              </Badge>
            </TableCell>
            <TableCell class="text-muted-foreground">
              {{ formatDate(m.joined_at) }}
            </TableCell>
            <TableCell v-if="isAdmin">
              <Button
                v-if="canRemove(m)"
                variant="ghost"
                size="sm"
                aria-label="Remove member"
                data-testid="remove-member-btn"
                @click="promptRemove(m)"
              >
                <Trash2 class="size-4 text-destructive" />
              </Button>
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>

      <!-- Pending Invitations -->
      <div v-if="isAdmin && (invitations.length > 0 || invitationsStatus !== 'ready')" class="space-y-4">
        <h2 class="text-lg font-semibold tracking-tight">Pending Invitations</h2>
        <p v-if="invitationError" class="text-sm text-destructive [overflow-wrap:anywhere]" role="alert">{{ invitationError }}</p>
        <p v-if="resentTo" class="text-sm text-muted-foreground [overflow-wrap:anywhere]" role="status" data-testid="invitation-sent">
          The invitation email to {{ resentTo }} was sent again.
        </p>
        <PageState
          :status="invitationsStatus"
          :message="invitationsError"
          loading-text="Loading invitations..."
          @retry="fetchInvitations(startLoad())"
        >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Email</TableHead>
              <TableHead class="w-28">Role</TableHead>
              <TableHead class="w-36">Expires</TableHead>
              <TableHead class="w-24">
                <span class="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <TableRow v-for="inv in invitations" :key="inv.id">
              <TableCell class="font-medium">{{ inv.email }}</TableCell>
              <TableCell>
                <Badge :variant="roleBadgeVariant[inv.role] ?? 'outline'">
                  {{ inv.role }}
                </Badge>
              </TableCell>
              <TableCell class="text-muted-foreground">
                {{ formatDate(inv.expires_at) }}
              </TableCell>
              <TableCell class="whitespace-nowrap">
                <Button
                  variant="ghost"
                  size="sm"
                  :aria-label="`Send the invitation email to ${inv.email} again`"
                  title="Send email again"
                  data-testid="resend-invitation-btn"
                  :disabled="busyInvitationIds.includes(inv.id)"
                  @click="resendInvitation(inv)"
                >
                  <Send class="size-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label="Cancel invitation"
                  data-testid="cancel-invitation-btn"
                  :disabled="busyInvitationIds.includes(inv.id)"
                  @click="cancelInvitation(inv.id)"
                >
                  <Trash2 class="size-4 text-destructive" />
                </Button>
              </TableCell>
            </TableRow>
          </TableBody>
        </Table>
        </PageState>
      </div>
    </template>
    </div>

    <!-- Invite dialog; its key drops an invitation still being sent when the org changes -->
    <InviteMemberDialog
      :key="shownOrgId ?? ''"
      :open="inviteDialogOpen"
      :current-user-role="userRole"
      @update:open="inviteDialogOpen = $event"
      @invited="onInvited"
      @unconfirmed="fetchMembers"
    />

    <!-- Remove confirmation dialog -->
    <AlertDialog :open="removeDialogOpen" @update:open="removeDialogOpen = removing || $event">
      <AlertDialogContent @close-auto-focus="returnFocus">
        <AlertDialogHeader>
          <AlertDialogTitle>Remove member</AlertDialogTitle>
          <AlertDialogDescription>
            {{ isSelf(removeTarget?.user_id) ? 'You' : 'They' }} will lose access to this organization. This action cannot be undone.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p v-if="removeError" class="text-sm text-destructive" role="alert">{{ removeError }}</p>
        <AlertDialogFooter>
          <AlertDialogCancel :disabled="removing" @click="removeDialogOpen = false">Cancel</AlertDialogCancel>
          <Button
            data-testid="confirm-remove-btn"
            variant="destructive"
            :disabled="removing"
            @click="confirmRemove"
          >
            {{ removing ? 'Removing...' : 'Remove' }}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  </div>
</template>
