<!-- ABOUTME: Site admin delivery management — list failed/stale deliveries with retry actions. -->
<!-- ABOUTME: Follows MembersView pattern — data table with status filter and bulk retry. -->

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { operations } from '@/lib/api/schema'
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
import { Loader2, RotateCcw } from 'lucide-vue-next'
import { toast } from 'vue-sonner'

type DeliveryStatus = NonNullable<
  NonNullable<operations['admin-list-deliveries']['parameters']['query']>['status']
>

interface DeliveryEntry {
  id: string
  org_id: string
  kind: string
  status: string
  attempt_count: number
  last_error?: string
  created_at: string
}

const deliveries = ref<DeliveryEntry[]>([])
const loading = ref(true)
const loadingMore = ref(false)
const error = ref('')
// A failed next page, reported below the rows already loaded.
const loadMoreError = ref('')
const nextCursor = ref<string | undefined>()
const statusFilter = ref<DeliveryStatus | 'all'>('failed')
const retrying = ref<string | null>(null)
const bulkRetrying = ref(false)
// Identifies the latest request, so an answer that another request has
// superseded is dropped.
let fetchId = 0

const STATUS_LABELS: Record<DeliveryStatus, string> = {
  failed: 'Failed',
  pending: 'Pending',
  processing: 'Processing',
  succeeded: 'Succeeded',
  cancelled: 'Cancelled',
}

const statusBadgeVariant: Record<string, 'default' | 'destructive' | 'secondary'> = {
  succeeded: 'default',
  failed: 'destructive',
}

async function fetchDeliveries(cursor?: string) {
  const id = ++fetchId
  loading.value = !cursor
  loadingMore.value = !!cursor
  if (!cursor) nextCursor.value = undefined
  error.value = ''
  loadMoreError.value = ''
  const failed = (problem?: unknown) => {
    if (cursor) loadMoreError.value = problemMessage(problem, 'Failed to load more deliveries.')
    else error.value = problemMessage(problem, 'Failed to load deliveries.')
  }

  try {
    const status = statusFilter.value === 'all' ? undefined : statusFilter.value
    const { data, error: fetchError } = await client.GET('/admin/deliveries', {
      params: { query: { limit: 50, status, cursor } },
    })
    if (id !== fetchId) return
    if (fetchError) {
      failed(fetchError)
      return
    }

    if (cursor) {
      deliveries.value = [...deliveries.value, ...data.items]
    } else {
      deliveries.value = data.items
    }
    nextCursor.value = data.next_cursor
  } catch {
    if (id === fetchId) failed()
  } finally {
    if (id === fetchId) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

async function retryDelivery(id: string) {
  const fallback = 'Failed to retry delivery'
  if (retrying.value) return
  retrying.value = id

  try {
    const { error: fetchError } = await client.POST('/admin/deliveries/{id}/retry', {
      params: { path: { id } },
    })
    if (!fetchError) {
      toast.success('Delivery retry enqueued')
      await fetchDeliveries()
    } else if (fetchError.status === 409) {
      toast.info('Delivery is not in a retryable state')
    } else {
      toast.error(problemMessage(fetchError, fallback))
    }
  } catch {
    toast.error(fallback)
  } finally {
    retrying.value = null
  }
}

async function bulkRetryFailed() {
  const fallback = 'Failed to bulk retry deliveries'
  if (bulkRetrying.value) return
  bulkRetrying.value = true

  try {
    const { data, error: fetchError } = await client.POST('/admin/deliveries/retry-failed')
    if (!fetchError) {
      toast.success(`${data?.rows_affected ?? 0} deliveries retried`)
      await fetchDeliveries()
    } else {
      toast.error(problemMessage(fetchError, fallback))
    }
  } catch {
    toast.error(fallback)
  } finally {
    bulkRetrying.value = false
  }
}

function formatDate(dateStr: string): string {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function onStatusChange(val: DeliveryStatus | 'all') {
  statusFilter.value = val
  fetchDeliveries()
}

onMounted(fetchDeliveries)
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 class="text-2xl font-bold tracking-tight">Deliveries</h1>
        <p class="text-muted-foreground">Monitor and retry notification deliveries</p>
      </div>
      <div class="flex items-center gap-2">
        <Select :model-value="statusFilter" @update:model-value="(val) => onStatusChange(val as DeliveryStatus | 'all')">
          <SelectTrigger class="w-32" aria-label="Status">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem v-for="(label, status) in STATUS_LABELS" :key="status" :value="status">
              {{ label }}
            </SelectItem>
            <SelectItem value="all">All</SelectItem>
          </SelectContent>
        </Select>
        <Button
          variant="outline"
          :disabled="bulkRetrying"
          @click="bulkRetryFailed"
        >
          <Loader2
            v-if="bulkRetrying"
            class="mr-2 size-4 animate-spin"
            aria-hidden="true"
          />
          <RotateCcw v-else class="mr-2 size-4" aria-hidden="true" />
          Retry All Failed
        </Button>
      </div>
    </div>

    <div aria-live="polite">
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading deliveries...
      </div>

      <div v-else-if="error" class="py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ error }}</p>
      </div>

      <div v-else-if="deliveries.length === 0" class="py-16 text-center">
        <p class="text-muted-foreground">No deliveries found.</p>
      </div>

      <Table v-else>
        <TableHeader>
          <TableRow>
            <TableHead>Kind</TableHead>
            <TableHead class="w-28">Status</TableHead>
            <TableHead class="w-24">Failed Tries</TableHead>
            <TableHead>Last Error</TableHead>
            <TableHead class="w-40">Created</TableHead>
            <TableHead class="w-20">
              <span class="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="d in deliveries" :key="d.id">
            <TableCell class="font-medium">{{ d.kind }}</TableCell>
            <TableCell>
              <Badge :variant="statusBadgeVariant[d.status] ?? 'secondary'">
                {{ d.status }}
              </Badge>
            </TableCell>
            <TableCell class="text-muted-foreground">{{ d.attempt_count }}</TableCell>
            <TableCell class="max-w-sm min-w-40 break-words whitespace-normal text-sm text-muted-foreground">
              {{ d.last_error || '—' }}
            </TableCell>
            <TableCell class="text-muted-foreground">{{ formatDate(d.created_at) }}</TableCell>
            <TableCell>
              <Button
                v-if="d.status === 'failed'"
                variant="ghost"
                size="sm"
                :disabled="retrying === d.id"
                :aria-label="`Retry ${d.kind} delivery created ${formatDate(d.created_at)}`"
                @click="retryDelivery(d.id)"
              >
                <Loader2
                  v-if="retrying === d.id"
                  class="size-4 animate-spin"
                  aria-hidden="true"
                />
                <RotateCcw v-else class="size-4" aria-hidden="true" />
              </Button>
            </TableCell>
          </TableRow>
        </TableBody>
      </Table>

      <p v-if="loadMoreError" class="pt-4 text-center text-sm text-destructive" role="alert">
        {{ loadMoreError }}
      </p>

      <div v-if="nextCursor && !loading" class="flex justify-center pt-4">
        <Button variant="outline" :disabled="loadingMore" @click="fetchDeliveries(nextCursor)">
          <Loader2 v-if="loadingMore" class="mr-2 size-4 animate-spin" aria-hidden="true" />
          Load More
        </Button>
      </div>
    </div>
  </div>
</template>
