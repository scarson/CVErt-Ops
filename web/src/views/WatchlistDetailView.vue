<!-- ABOUTME: Watchlist detail page — shows items in a watchlist. -->
<!-- ABOUTME: Supports adding/removing items and editing watchlist name/description inline. -->

<script setup lang="ts">
import { ref, computed, onMounted, useTemplateRef, watch } from 'vue'
import { useRoute, useRouter, RouterLink } from 'vue-router'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { isUnconfirmed, MAYBE_SAVED, problemMessage } from '@/lib/api/problems'
import { rememberFocus } from '@/lib/focus'
import { hasRole } from '@/lib/roles'
import type { WatchlistEntry } from '@/components/watchlist/CreateWatchlistDialog.vue'
import AddItemDialog from '@/components/watchlist/AddItemDialog.vue'
import type { WatchlistItemEntry } from '@/components/watchlist/AddItemDialog.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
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
  ArrowLeft,
  Trash2,
  Plus,
  Pencil,
  Check,
  X,
  Package,
  Cpu,
  ShieldAlert,
  Loader2,
} from 'lucide-vue-next'
import { MAX_DESCRIPTION } from '@/lib/textLimits'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
// A switch to another org leaves this page, so every request is for the org it opened in.
const orgId = auth.activeOrgId!
const canEdit = computed(() => hasRole(auth.activeOrg?.role, 'member'))

const watchlist = ref<WatchlistEntry | null>(null)
const items = ref<WatchlistItemEntry[]>([])
const itemsNextCursor = ref<string | undefined>()
const loadingMore = ref(false)
const reloading = ref(false)
const loadMoreError = ref('')
const loading = ref(true)
const notFound = ref(false)
const error = ref('')
const itemsError = ref('')
const deleteError = ref('')
const deletingItemIds = ref<string[]>([])
const addDialogOpen = ref(false)
const itemsHeading = useTemplateRef<HTMLHeadingElement>('itemsHeading')

// Inline edit state
const editingName = ref(false)
const editName = ref('')
const editDescription = ref('')
const { saving, summary: saveError, show, save } = useFormSave({
  locations: {},
  fallback: 'Failed to save. Please try again.',
  unconfirmed: () => MAYBE_SAVED,
})

/** The edited fields that differ. The server keeps the current value of an omitted field. */
function changes() {
  const name = editName.value.trim()
  const description = editDescription.value.trim()
  return {
    ...(name !== watchlist.value?.name.trim() && { name }),
    ...(description !== (watchlist.value?.description ?? '').trim() && { description }),
  }
}

const { mayClose } = useUnsavedChanges(() => editingName.value && Object.keys(changes()).length > 0)

function watchlistId() {
  return route.params.id as string
}

async function fetchWatchlist() {
  const fallback = 'Failed to load watchlist. Please try again.'
  error.value = ''

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/watchlists/{id}', {
      params: { path: { org_id: orgId, id: watchlistId() } },
    })

    if (fetchError) {
      if (fetchError.status === 404) {
        notFound.value = true
      } else {
        error.value = problemMessage(fetchError, fallback)
      }
      loading.value = false
      return
    }

    watchlist.value = data as WatchlistEntry
  } catch {
    error.value = fallback
    loading.value = false
  }
}

/** Reads the watchlist beside what is on screen, which stays as it is when that fails. */
async function readWatchlist(): Promise<WatchlistEntry | undefined> {
  try {
    const { data } = await client.GET('/orgs/{org_id}/watchlists/{id}', {
      params: { path: { org_id: orgId, id: watchlistId() } },
    })
    return data
  } catch {
    return undefined
  }
}

// Counts the loads of items. A later one supersedes those before it.
let itemLoads = 0
// The items removed here. An answer from before the removal can still list one.
const removedIds = new Set<string>()

// Loads the first page, or with a cursor appends the page after the rows on screen.
async function fetchItems(cursor?: string) {
  const load = ++itemLoads
  const failure = cursor ? loadMoreError : itemsError
  const fallback = `Failed to load ${cursor ? 'more ' : ''}items. Please try again.`
  loadingMore.value = !!cursor
  itemsError.value = ''
  loadMoreError.value = ''

  try {
    const { data, error: fetchError } = await client.GET('/orgs/{org_id}/watchlists/{id}/items', {
      params: { path: { org_id: orgId, id: watchlistId() }, query: { cursor } },
    })
    if (load !== itemLoads) return

    if (!fetchError) {
      // Items are listed in ID order, so one added here can also be on a later page.
      const listed = new Set(cursor ? items.value.map((i) => i.id) : [])
      const added = data.items.filter((i) => !listed.has(i.id) && !removedIds.has(i.id))
      items.value = cursor ? [...items.value, ...added] : added
      itemsNextCursor.value = data.next_cursor
    } else {
      failure.value = problemMessage(fetchError, fallback)
    }
  } catch {
    if (load === itemLoads) failure.value = fallback
  } finally {
    if (load === itemLoads) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

function startEditName() {
  if (!watchlist.value) return
  editingName.value = true
  editName.value = watchlist.value.name
  editDescription.value = watchlist.value.description ?? ''
  show({})
}

async function cancelEditName() {
  if (!(await mayClose())) return
  editingName.value = false
  show({})
}

async function saveName() {
  if (!watchlist.value) return

  const body = changes()
  if (Object.keys(body).length > 0) {
    const saved = await save(async () => {
      const result = await client.PATCH('/orgs/{org_id}/watchlists/{id}', {
        params: { path: { org_id: orgId, id: watchlistId() } },
        body,
      })
      if (isUnconfirmed(result.response)) {
        watchlist.value = (await readWatchlist()) ?? watchlist.value
      }
      return result
    })
    if (saved) watchlist.value = saved
    // Without an answer, the watchlist that was read again tells whether the changes are stored.
    else if (Object.keys(changes()).length > 0) return
  }
  editingName.value = false
  show({})
}

async function deleteItem(itemId: string) {
  const fallback = 'Failed to delete item. Please try again.'
  const returnFocus = rememberFocus(itemsHeading)
  deleteError.value = ''
  deletingItemIds.value = [...deletingItemIds.value, itemId]

  try {
    const { error: fetchError, response } = await client.DELETE('/orgs/{org_id}/watchlists/{id}/items/{item_id}', {
      params: { path: { org_id: orgId, id: watchlistId(), item_id: itemId } },
    })

    // A 404 means that the item is gone, for example by an earlier try whose answer was lost.
    if (!fetchError || response.status === 404) {
      removedIds.add(itemId)
      items.value = items.value.filter((i) => i.id !== itemId)
      changeItemCount(-1)
      if (items.value.length === 0 && itemsNextCursor.value && !loadingMore.value && !reloading.value) {
        fetchItems(itemsNextCursor.value)
      }
    } else {
      deleteError.value = problemMessage(fetchError, fallback)
    }
  } catch {
    deleteError.value = fallback
  } finally {
    deletingItemIds.value = deletingItemIds.value.filter((id) => id !== itemId)
    await returnFocus()
  }
}

function onItemAdded(item: WatchlistItemEntry) {
  // The items on their way may or may not hold this one.
  if (reloading.value) {
    void reloadItems()
    return
  }
  if (!items.value.some((i) => i.id === item.id)) items.value = [...items.value, item]
  changeItemCount(1)
}

// Loads the first items and the number of items again, for an item that may have been added.
async function reloadItems() {
  reloading.value = true
  const loaded = fetchItems()
  const load = itemLoads
  void loadItemCount()
  await loaded
  if (load === itemLoads) reloading.value = false
}

// Counts the loads of the number of items. A later one supersedes those before it.
let countLoads = 0

async function loadItemCount() {
  const load = ++countLoads
  const stored = await readWatchlist()
  if (load !== countLoads || !stored) return
  setItemCount(stored.item_count)
}

function changeItemCount(by: number) {
  setItemCount((watchlist.value?.item_count ?? 0) + by)
  // A number that was loaded beside the change may include it already.
  if (countLoads > 0) void loadItemCount()
}

function setItemCount(item_count: number) {
  if (watchlist.value) watchlist.value = { ...watchlist.value, item_count }
}

function formatIdentifier(item: WatchlistItemEntry): string {
  if (item.item_type === 'package') {
    return `${item.ecosystem}/${item.package_name}`
  }
  if (item.item_type === 'cve') {
    return item.cve_id ?? ''
  }
  return item.cpe_normalized ?? ''
}

function formatDate(dateStr: string): string {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

onMounted(async () => {
  await fetchWatchlist()
  if (watchlist.value) {
    await fetchItems()
  }
})

watch(
  () => auth.activeOrgId,
  () => {
    addDialogOpen.value = false
    router.push('/watchlists')
  },
)
</script>

<template>
  <div class="space-y-6">
    <div aria-live="polite" class="space-y-6">
      <!-- Loading state -->
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading watchlist...
      </div>

      <!-- Not found state -->
      <div v-else-if="notFound" class="py-16 text-center">
        <h2 class="text-lg font-semibold">Watchlist not found</h2>
        <p class="text-muted-foreground mt-2 text-sm">
          The watchlist you're looking for doesn't exist or you don't have access.
        </p>
        <RouterLink to="/watchlists" class="text-primary mt-4 inline-block text-sm underline">
          Back to Watchlists
        </RouterLink>
      </div>

      <!-- Error state -->
      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <!-- Loaded state -->
      <template v-else-if="watchlist">
      <!-- Back link -->
      <RouterLink
        to="/watchlists"
        class="text-muted-foreground hover:text-foreground inline-flex items-center text-sm"
      >
        <ArrowLeft class="mr-1 size-4" aria-hidden="true" />
        Back to Watchlists
      </RouterLink>

      <!-- Header -->
      <div class="space-y-2">
        <!-- Name display / edit -->
        <div v-if="!editingName" class="flex items-center gap-2">
          <h1 class="min-w-0 text-2xl font-semibold tracking-tight wrap-anywhere" data-testid="watchlist-name">
            {{ watchlist.name }}
          </h1>
          <Button
            v-if="canEdit"
            variant="ghost"
            size="sm"
            aria-label="Edit watchlist name"
            data-testid="edit-name-btn"
            @click="startEditName"
          >
            <Pencil class="size-4" />
          </Button>
        </div>

        <!-- Name edit mode -->
        <div v-else class="space-y-3">
          <div class="flex items-center gap-2">
            <Input
              v-model="editName"
              maxlength="255"
              data-testid="edit-name-input"
              aria-label="Watchlist name"
              class="max-w-sm text-lg font-semibold"
              :disabled="saving"
            />
            <Button
              variant="ghost"
              size="sm"
              aria-label="Save name"
              data-testid="save-name-btn"
              :disabled="saving"
              @click="saveName"
            >
              <Check class="size-4" />
            </Button>
            <Button
              variant="ghost"
              size="sm"
              aria-label="Cancel editing"
              data-testid="cancel-name-btn"
              :disabled="saving"
              @click="cancelEditName"
            >
              <X class="size-4" />
            </Button>
          </div>
          <Input
            v-model="editDescription"
            :maxlength="MAX_DESCRIPTION"
            data-testid="edit-description-input"
            aria-label="Watchlist description"
            placeholder="Description (optional)"
            class="max-w-sm"
            :disabled="saving"
          />
        </div>

        <!-- Save error display -->
        <p v-if="saveError" class="text-sm text-destructive" role="alert">{{ saveError }}</p>

        <!-- Description display -->
        <p
          v-if="!editingName && watchlist.description"
          class="text-muted-foreground text-sm wrap-anywhere"
          data-testid="watchlist-description"
        >
          {{ watchlist.description }}
        </p>
      </div>

      <!-- Items section -->
      <div class="flex items-center justify-between">
        <h2 ref="itemsHeading" tabindex="-1" class="text-lg font-medium">Items</h2>
        <Button
          v-if="canEdit"
          data-testid="add-item-btn-trigger"
          size="sm"
          @click="addDialogOpen = true"
        >
          <Plus class="mr-1 size-4" aria-hidden="true" />
          Add Item
        </Button>
      </div>

      <!-- Items error -->
      <p v-if="itemsError" class="text-sm text-destructive" role="alert">
        {{ itemsError }}{{ items.length > 0 ? ' The list below may be incomplete or out of date.' : '' }}
      </p>
      <p v-if="deleteError" class="text-sm text-destructive" role="alert">{{ deleteError }}</p>

      <!-- Empty items state -->
      <Card v-if="!itemsError && items.length === 0 && !itemsNextCursor" class="py-12">
        <CardContent class="flex flex-col items-center text-center">
          <Package class="text-muted-foreground mb-4 size-10" aria-hidden="true" />
          <p class="font-medium">No items in this watchlist</p>
          <p v-if="canEdit" class="text-muted-foreground mt-1 text-sm">
            Add packages or CPE patterns to monitor
          </p>
        </CardContent>
      </Card>

      <!-- Items table -->
      <Table v-if="items.length > 0">
        <TableHeader>
          <TableRow>
            <TableHead class="w-24">Type</TableHead>
            <TableHead>Identifier</TableHead>
            <TableHead class="w-36">Added</TableHead>
            <TableHead v-if="canEdit" class="w-16">
              <span class="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="item in items" :key="item.id" :data-testid="`item-row-${item.id}`">
            <TableCell>
              <Badge
                :variant="item.item_type === 'package' ? 'default' : 'secondary'"
                data-testid="item-type-badge"
              >
                <Package v-if="item.item_type === 'package'" class="mr-1 size-3" aria-hidden="true" />
                <ShieldAlert v-else-if="item.item_type === 'cve'" class="mr-1 size-3" aria-hidden="true" />
                <Cpu v-else class="mr-1 size-3" aria-hidden="true" />
                {{ item.item_type }}
              </Badge>
            </TableCell>
            <TableCell class="font-mono text-sm">
              <span data-testid="item-identifier">{{ formatIdentifier(item) }}</span>
              <p
                v-if="item.namespace"
                class="text-muted-foreground font-sans text-xs whitespace-normal"
                data-testid="item-namespace-note"
              >
                Namespace {{ item.namespace }} is not used for matching.
              </p>
            </TableCell>
            <TableCell class="text-muted-foreground text-sm">
              {{ formatDate(item.created_at) }}
            </TableCell>
            <TableCell v-if="canEdit">
              <Button
                variant="ghost"
                size="sm"
                aria-label="Remove item"
                data-testid="delete-item-btn"
                :disabled="deletingItemIds.includes(item.id)"
                @click="deleteItem(item.id)"
              >
                <Trash2 class="size-4 text-destructive" />
              </Button>
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>

      <div v-if="itemsNextCursor" class="flex flex-col items-center gap-2 pt-4">
        <p class="text-muted-foreground text-sm" data-testid="items-partial-note">
          Showing {{ items.length }} of {{ watchlist.item_count }} items.
        </p>
        <p v-if="loadMoreError" class="text-sm text-destructive" role="alert">{{ loadMoreError }}</p>
        <Button
          variant="outline"
          data-testid="load-more-btn"
          :disabled="loadingMore || reloading"
          @click="fetchItems(itemsNextCursor)"
        >
          <Loader2 v-if="loadingMore" class="mr-2 size-4 animate-spin" aria-hidden="true" />
          Load More
        </Button>
      </div>
    </template>
    </div>

    <!-- Add Item Dialog -->
    <AddItemDialog
      :open="addDialogOpen"
      :watchlist-id="(route.params.id as string)"
      @update:open="addDialogOpen = $event"
      @added="onItemAdded"
      @unconfirmed="reloadItems"
    />
  </div>
</template>
