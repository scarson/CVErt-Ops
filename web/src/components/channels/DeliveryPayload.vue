<!-- ABOUTME: The payload of one delivery, loaded when its row is opened. -->
<!-- ABOUTME: Shown as text: it quotes advisories, whose content nobody here controls. -->

<script setup lang="ts">
import PageState from '@/components/PageState.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import client from '@/lib/api/client'

const props = defineProps<{ deliveryId: string }>()

const { data, status, message, reload } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/deliveries/{id}', {
      params: { path: { org_id: orgId, id: props.deliveryId } },
      signal,
    }),
  {
    fallback: 'Failed to load the payload. Please try again.',
    // The delivery belongs to the org that was active.
    onOrgChange: () => {},
  },
)
</script>

<template>
  <PageState :status="status" :message="message" loading-text="Loading payload..." @retry="reload">
    <pre
      tabindex="0"
      role="region"
      aria-label="Payload"
      class="max-h-96 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs break-words whitespace-pre-wrap focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
    >{{ JSON.stringify(data?.payload, null, 2) }}</pre>
  </PageState>
</template>
