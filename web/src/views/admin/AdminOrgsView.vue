<!-- ABOUTME: Site admin organizations list with tier management and suspend toggle. -->
<!-- ABOUTME: Follows MembersView pattern — data table with keyset pagination. -->

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import client, { noteOrgSuspensionChanged } from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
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
import { Loader2 } from 'lucide-vue-next'
import { toast } from 'vue-sonner'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()

interface OrgEntry {
  id: string
  name: string
  tier: string
  suspended_at?: string | null
  created_at: string
}

const orgs = ref<OrgEntry[]>([])
const loading = ref(true)
const loadingMore = ref(false)
const error = ref('')
const nextCursor = ref<string | undefined>()

const TIERS = ['free', 'pro', 'enterprise'] as const

async function fetchOrgs(cursor?: string) {
  const fallback = 'Failed to load organizations.'
  if (cursor) {
    loadingMore.value = true
  } else {
    loading.value = true
  }
  error.value = ''

  try {
    const { data, error: fetchError } = await client.GET('/admin/orgs', {
      params: { query: { limit: 50, cursor } },
    })
    if (fetchError) {
      error.value = problemMessage(fetchError, fallback)
      return
    }

    if (cursor) {
      orgs.value = [...orgs.value, ...data.items]
    } else {
      orgs.value = data.items
    }
    nextCursor.value = data.next_cursor
  } catch {
    error.value = fallback
  } finally {
    loading.value = false
    loadingMore.value = false
  }
}

async function changeTier(orgId: string, tier: string) {
  const fallback = 'Failed to update tier'
  try {
    const { data, error: fetchError } = await client.PATCH('/admin/orgs/{org_id}', {
      params: { path: { org_id: orgId } },
      body: { tier },
    })
    if (!fetchError) {
      orgs.value = orgs.value.map((o) => (o.id === orgId ? { ...o, tier: data.tier } : o))
      toast.success('Tier updated')
    } else {
      toast.error(problemMessage(fetchError, fallback))
      orgs.value = [...orgs.value]
    }
  } catch {
    toast.error(fallback)
    orgs.value = [...orgs.value]
  }
}

// The org a suspend confirmation is open for, or null when none is.
const suspendTarget = ref<OrgEntry | null>(null)
const suspending = ref(false)

// Suspending asks for confirmation first; unsuspending is sent at once.
function onSuspendToggle(org: OrgEntry) {
  if (org.suspended_at) {
    void setSuspended(org, false)
  } else {
    suspendTarget.value = org
  }
}

async function confirmSuspend() {
  if (!suspendTarget.value) return
  suspending.value = true
  try {
    await setSuspended(suspendTarget.value, true)
  } finally {
    suspending.value = false
    suspendTarget.value = null
  }
}

async function setSuspended(org: OrgEntry, suspend: boolean) {
  const fallback = 'Failed to update organization'
  try {
    const { data, error: fetchError } = await client.PATCH('/admin/orgs/{org_id}', {
      params: { path: { org_id: org.id } },
      body: { suspend },
    })
    if (!fetchError) {
      orgs.value = orgs.value.map((o) =>
        o.id === org.id ? { ...o, suspended_at: data.suspended_at } : o,
      )
      noteOrgSuspensionChanged(org.id)
      auth.setOrgSuspended(org.id, !!data.suspended_at)
      toast.success(suspend ? 'Organization suspended' : 'Organization unsuspended')
    } else {
      toast.error(problemMessage(fetchError, fallback))
    }
  } catch {
    toast.error(fallback)
  }
}

function formatDate(dateStr: string): string {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

onMounted(fetchOrgs)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-bold tracking-tight">Organizations</h1>
      <p class="text-muted-foreground">Manage all organizations</p>
    </div>

    <div aria-live="polite">
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading organizations...
      </div>

      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <Table v-else>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead class="w-36">Tier</TableHead>
            <TableHead class="w-28">Status</TableHead>
            <TableHead class="w-32">Created</TableHead>
            <TableHead class="w-28">
              <span class="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="org in orgs" :key="org.id">
            <TableCell class="font-medium">{{ org.name }}</TableCell>
            <TableCell>
              <Select
                :model-value="org.tier"
                @update:model-value="(val) => changeTier(org.id, String(val))"
              >
                <SelectTrigger class="w-32" size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem v-for="t in TIERS" :key="t" :value="t">
                    {{ t.charAt(0).toUpperCase() + t.slice(1) }}
                  </SelectItem>
                </SelectContent>
              </Select>
            </TableCell>
            <TableCell>
              <Badge :variant="org.suspended_at ? 'destructive' : 'default'">
                {{ org.suspended_at ? 'Suspended' : 'Active' }}
              </Badge>
            </TableCell>
            <TableCell class="text-muted-foreground">{{ formatDate(org.created_at) }}</TableCell>
            <TableCell>
              <Button variant="outline" size="sm" @click="onSuspendToggle(org)">
                {{ org.suspended_at ? 'Unsuspend' : 'Suspend' }}
              </Button>
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>

      <div v-if="nextCursor && !loading" class="flex justify-center pt-4">
        <Button variant="outline" :disabled="loadingMore" @click="fetchOrgs(nextCursor)">
          <Loader2 v-if="loadingMore" class="mr-2 size-4 animate-spin" aria-hidden="true" />
          Load More
        </Button>
      </div>
    </div>

    <AlertDialog :open="suspendTarget !== null" @update:open="(open) => { if (!open) suspendTarget = null }">
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Suspend {{ suspendTarget?.name }}</AlertDialogTitle>
          <AlertDialogDescription>
            While it is suspended, its members, API keys and SCIM provisioning are refused. Alerts raised
            during the suspension are kept in the org's alert list, but no notification is sent for them,
            then or after unsuspend. Notifications already pending are held and sent after unsuspend.
            Scheduled reports due during the suspension are skipped.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel :disabled="suspending" @click="suspendTarget = null">Cancel</AlertDialogCancel>
          <Button
            data-testid="confirm-suspend-btn"
            variant="destructive"
            :disabled="suspending"
            @click="confirmSuspend"
          >
            {{ suspending ? 'Suspending...' : 'Suspend' }}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  </div>
</template>
