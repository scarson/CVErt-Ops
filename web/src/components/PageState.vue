<!-- ABOUTME: Shows the loading, empty, refused or failed state of a page or section in place of its content. -->
<!-- ABOUTME: Announces every state politely; the content itself stays outside the live region. -->

<script setup lang="ts">
import { computed, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import { Loader2 } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import { Button } from '@/components/ui/button'
import type { ResourceStatus } from '@/composables/useOrgResource'

const props = defineProps<{
  status: ResourceStatus
  message: string
  loadingText: string
  /** The load succeeded and there is nothing to list. */
  empty?: boolean
  /** The last refresh failed, so the content may be out of date. */
  stale?: boolean
  /** Where to go when the page has nothing to show the caller. */
  back?: { label: string; to: string }
}>()

const emit = defineEmits<{ retry: [] }>()

const region = useTemplateRef('region')

// The button goes away while the page loads, so focus moves to what stays.
function retry() {
  region.value?.focus()
  emit('retry')
}

// The slots other than the default one are inside the live region: a form belongs beside this
// component, where typing in it is not announced.
defineSlots<{
  default?: () => unknown
  empty?: () => unknown
  notFound?: () => unknown
}>()

const REFUSAL_TITLES: Partial<Record<ResourceStatus, string>> = {
  notFound: 'Not found',
  suspended: 'Organization suspended',
  upgrade: 'Not included in your tier',
  forbidden: 'You do not have access to this page',
}

const refusalTitle = computed(() => REFUSAL_TITLES[props.status])
const showsBack = computed(
  () => props.back !== undefined && (props.status === 'notFound' || props.status === 'forbidden'),
)
</script>

<template>
  <div>
    <div ref="region" aria-live="polite" tabindex="-1" class="outline-none">
      <div
        v-if="status === 'loading'"
        class="flex items-center justify-center py-16 text-muted-foreground"
      >
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        {{ loadingText }}
      </div>

      <div v-else-if="status === 'error'" class="flex flex-col items-center gap-4 py-16 text-center">
        <p class="text-sm text-destructive" role="alert">{{ message }}</p>
        <Button type="button" variant="outline" data-testid="retry" @click="retry">
          Try again
        </Button>
      </div>

      <slot v-else-if="status === 'notFound' && $slots.notFound" name="notFound" />

      <EmptyState v-else-if="refusalTitle" :title="refusalTitle" :description="message">
        <template v-if="showsBack" #action>
          <Button as-child variant="outline">
            <RouterLink :to="back!.to">{{ back!.label }}</RouterLink>
          </Button>
        </template>
      </EmptyState>

      <template v-else>
        <p v-if="stale" class="mb-4 text-sm text-muted-foreground" data-testid="stale">
          This could not be refreshed and may be out of date.
        </p>
        <slot v-if="empty" name="empty" />
      </template>
    </div>

    <slot v-if="status === 'ready' && !empty" />
  </div>
</template>
