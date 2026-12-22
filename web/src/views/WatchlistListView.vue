<!-- ABOUTME: Watchlist listing page — shows all org watchlists with create and delete. -->
<!-- ABOUTME: Fetches via typed API client; supports empty, loading, and error states. -->

<script setup lang="ts">
import { ref, computed } from 'vue'
import { RouterLink } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { useOrgRequests } from '@/composables/useOrgRequests'
import { hasRole } from '@/lib/roles'
import CreateWatchlistDialog from '@/components/watchlist/CreateWatchlistDialog.vue'
import type { WatchlistEntry } from '@/components/watchlist/CreateWatchlistDialog.vue'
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
import { Plus, Trash2, FileText, Loader2 } from 'lucide-vue-next'

const auth = useAuthStore()

const watchlists = ref<WatchlistEntry[]>([])
const loading = ref(true)
const loadingMore = ref(false)
const loadMoreError = ref('')
const nextCursor = ref<string | undefined>()
const error = ref('')
const createDialogOpen = ref(false)
const deleteTarget = ref<WatchlistEntry | null>(null)
const deleteDialogOpen = ref(false)
const deleting = ref(false)
const deleteError = ref('')

const canEdit = computed(() => hasRole(auth.activeOrg?.role, 'member'))

const { shownOrgId, startAction, startLoad } = useOrgRequests({
  load: () => fetchWatchlists(),
  reset: () => {
    watchlists.value = []
    nextCursor.value = undefined
    loading.value = true
    createDialogOpen.value = false
    deleteTarget.value = null
    deleteDialogOpen.value = false
    deleting.value = false
  },
})

// Loads the first page, or with a cursor appends the page after the rows on screen.
async function fetchWatchlists(cursor?: string) {
  const { orgId, isCurrent } = startLoad()
  const failure = cursor ? loadMoreError : error
  const failureText = `Failed to load ${cursor ? 'more ' : ''}watchlists. Please try again.`
  loading.value = !cursor
  loadingMore.value = !!cursor
  error.value = ''
  loadMoreError.value = ''

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/watchlists', {
      params: { path: { org_id: orgId }, query: { cursor } },
    })
    if (!isCurrent()) return

    if (fetchError) {
      failure.value = failureText
      return
    }

    watchlists.value = cursor ? [...watchlists.value, ...data.items] : data.items
    nextCursor.value = data.next_cursor
  } catch {
    if (!isCurrent()) return
    failure.value = failureText
  } finally {
    if (isCurrent()) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

// The server lists the most recently created watchlist first.
function onWatchlistCreated(entry: WatchlistEntry) {
  // The list on its way may or may not hold the entry, and a failed one hides it.
  if (loading.value || error.value) {
    fetchWatchlists()
    return
  }
  watchlists.value = [entry, ...watchlists.value]
}

function promptDelete(wl: WatchlistEntry) {
  deleteTarget.value = wl
  deleteError.value = ''
  deleteDialogOpen.value = true
}

async function confirmDelete() {
  if (!deleteTarget.value || deleting.value) return

  const { orgId, isCurrent } = startAction()
  deleting.value = true
  deleteError.value = ''
  const id = deleteTarget.value.id

  try {
    const { error: fetchError } = await client.DELETE('/orgs/{org_id}/watchlists/{id}', {
      params: { path: { org_id: orgId, id } },
    })
    if (!isCurrent()) return

    if (!fetchError) {
      watchlists.value = watchlists.value.filter((w) => w.id !== id)
      deleteDialogOpen.value = false
      deleteTarget.value = null
      if (watchlists.value.length === 0 && nextCursor.value && !loadingMore.value) {
        fetchWatchlists(nextCursor.value)
      }
    } else {
      deleteError.value = 'Failed to delete watchlist. Please try again.'
    }
  } catch {
    if (!isCurrent()) return
    deleteError.value = 'Failed to delete watchlist. Please try again.'
  } finally {
    if (isCurrent()) deleting.value = false
  }
}

function formatRelativeTime(dateStr: string): string {
  const date = new Date(dateStr)
  const now = new Date()
  const diffMs = now.getTime() - date.getTime()
  const diffMins = Math.floor(diffMs / 60_000)
  const diffHours = Math.floor(diffMs / 3_600_000)
  const diffDays = Math.floor(diffMs / 86_400_000)

  if (diffMins < 1) return 'just now'
  if (diffMins < 60) return `${diffMins} minute${diffMins === 1 ? '' : 's'} ago`
  if (diffHours < 24) return `${diffHours} hour${diffHours === 1 ? '' : 's'} ago`
  if (diffDays < 30) return `${diffDays} day${diffDays === 1 ? '' : 's'} ago`

  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

function truncate(text: string | undefined, max: number): string {
  if (!text) return ''
  if (text.length <= max) return text
  return text.slice(0, max) + '...'
}

</script>

<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Watchlists</h1>
        <p class="text-sm text-muted-foreground">
          Track packages and products for vulnerability monitoring
        </p>
      </div>
      <Button
        v-if="canEdit"
        data-testid="new-watchlist-btn"
        @click="createDialogOpen = true"
      >
        <Plus class="mr-2 size-4" aria-hidden="true" />
        New Watchlist
      </Button>
    </div>

    <div aria-live="polite">
      <!-- Loading state -->
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading watchlists...
      </div>

      <!-- Error state -->
      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <!-- Empty state -->
      <Card v-else-if="watchlists.length === 0 && !nextCursor" class="py-16">
        <CardContent class="flex flex-col items-center text-center">
          <FileText class="mb-4 size-12 text-muted-foreground" aria-hidden="true" />
          <h2 class="text-lg font-semibold">No watchlists yet</h2>
          <p class="mt-1 text-sm text-muted-foreground">
            {{
              canEdit
                ? 'Create your first watchlist to start tracking vulnerabilities'
                : 'A member of this organization can create one'
            }}
          </p>
        </CardContent>
      </Card>

      <!-- Watchlists table -->
      <Table v-else>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Description</TableHead>
          <TableHead class="w-24 text-right">Items</TableHead>
          <TableHead class="w-40">Last Updated</TableHead>
          <TableHead v-if="canEdit" class="w-16">
            <span class="sr-only">Actions</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="wl in watchlists" :key="wl.id">
          <TableCell class="font-medium">
            <RouterLink
              :to="`/watchlists/${wl.id}`"
              class="underline underline-offset-4 hover:text-foreground"
            >
              {{ wl.name }}
            </RouterLink>
          </TableCell>
          <TableCell data-testid="watchlist-description" class="text-muted-foreground">
            {{ truncate(wl.description, 100) }}
          </TableCell>
          <TableCell class="text-right">{{ wl.item_count }}</TableCell>
          <TableCell class="text-muted-foreground">
            {{ formatRelativeTime(wl.updated_at) }}
          </TableCell>
          <TableCell v-if="canEdit">
            <Button
              variant="ghost"
              size="sm"
              aria-label="Delete watchlist"
              data-testid="delete-watchlist-btn"
              @click="promptDelete(wl)"
            >
              <Trash2 class="size-4 text-destructive" />
            </Button>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

      <div v-if="nextCursor && !loading" class="flex flex-col items-center gap-2 pt-4">
        <p v-if="loadMoreError" class="text-sm text-destructive" role="alert">{{ loadMoreError }}</p>
        <Button
          variant="outline"
          data-testid="load-more-btn"
          :disabled="loadingMore"
          @click="fetchWatchlists(nextCursor)"
        >
          <Loader2 v-if="loadingMore" class="mr-2 size-4 animate-spin" aria-hidden="true" />
          Load More
        </Button>
      </div>
    </div>

    <!-- Create dialog; its key drops a create still in flight when the org changes -->
    <CreateWatchlistDialog
      :key="shownOrgId ?? ''"
      :open="createDialogOpen"
      data-testid="create-watchlist-dialog"
      @update:open="createDialogOpen = $event"
      @created="onWatchlistCreated"
    />

    <!-- Delete confirmation dialog -->
    <AlertDialog :open="deleteDialogOpen" @update:open="deleteDialogOpen = deleting || $event">
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Are you sure?</AlertDialogTitle>
          <AlertDialogDescription>
            This will permanently delete the watchlist and all its items.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p v-if="deleteError" class="text-sm text-destructive" role="alert">{{ deleteError }}</p>
        <AlertDialogFooter>
          <AlertDialogCancel :disabled="deleting" @click="deleteDialogOpen = false">Cancel</AlertDialogCancel>
          <Button
            data-testid="confirm-delete-btn"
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
