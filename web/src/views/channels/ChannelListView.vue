<!-- ABOUTME: The organization's notification channels, with the creation of a channel for admins. -->
<!-- ABOUTME: A new webhook channel's signing secret is shown once, if its receiver can check it, before the channel's page opens. -->

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Plus } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import OneTimeSecretDialog from '@/components/OneTimeSecretDialog.vue'
import PageState from '@/components/PageState.vue'
import CreateChannelDialog from '@/components/channels/CreateChannelDialog.vue'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import { channelDestination, channelTypeLabel, unsignedReceiver } from '@/lib/channels'
import { formatRelativeTime } from '@/lib/dates'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()
const { atLeast } = useOrgRole()

const createOpen = ref(false)
// The channel just created, while its signing secret is on screen.
const created = ref<{ id: string; secret: string } | null>(null)

const { data, status, message, stale, reload, refresh } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/channels', { params: { path: { org_id: orgId } }, signal }),
  {
    fallback: 'Failed to load channels. Please try again.',
    onOrgChange: () => {
      createOpen.value = false
      void reload()
    },
  },
)

// Sign-out clears the active org too, before the page is left.
watch(
  () => auth.activeOrgId,
  () => {
    created.value = null
  },
)

const channels = computed(() => data.value?.items ?? [])
const canCreate = computed(() => status.value === 'ready' && atLeast('admin'))

function onCreated(channel: components['schemas']['ChannelCreateEntry']) {
  createOpen.value = false
  if (channel.signing_secret && !unsignedReceiver(channel)) {
    created.value = { id: channel.id, secret: channel.signing_secret }
  } else {
    void router.push(`/settings/channels/${channel.id}`)
  }
}

function onSecretSaved() {
  const id = created.value?.id
  created.value = null
  if (id) void router.push(`/settings/channels/${id}`)
}
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Notification Channels</h1>
        <p class="text-sm text-muted-foreground">Where alert rules and reports send their notifications</p>
      </div>
      <Button v-if="canCreate" data-testid="new-channel" @click="createOpen = true">
        <Plus class="mr-2 size-4" aria-hidden="true" />
        New channel
      </Button>
    </div>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      loading-text="Loading channels..."
      :empty="channels.length === 0"
      @retry="reload"
    >
      <template #empty>
        <EmptyState
          title="No notification channels yet"
          :description="
            canCreate
              ? 'Create a webhook or email channel, then add it to alert rules and reports.'
              : 'An admin of this organization can create one. Alert rules and reports send their notifications there.'
          "
        />
      </template>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Destination</TableHead>
            <TableHead>Last updated</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="channel in channels" :key="channel.id">
            <TableCell class="max-w-xs min-w-32 font-medium break-words whitespace-normal">
              <RouterLink
                :to="`/settings/channels/${channel.id}`"
                class="underline underline-offset-4 hover:text-foreground"
              >
                {{ channel.name }}
              </RouterLink>
            </TableCell>
            <TableCell>{{ channelTypeLabel(channel) }}</TableCell>
            <TableCell class="max-w-xs truncate text-muted-foreground">{{ channelDestination(channel) }}</TableCell>
            <TableCell class="text-muted-foreground">{{ formatRelativeTime(channel.updated_at) }}</TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </PageState>

    <CreateChannelDialog
      v-if="auth.activeOrgId"
      :key="auth.activeOrgId"
      v-model:open="createOpen"
      :org-id="auth.activeOrgId"
      @created="onCreated"
      @unconfirmed="refresh"
    />

    <OneTimeSecretDialog
      :secret="created?.secret ?? null"
      title="Channel created"
      description="Receivers use this secret to check that a delivery came from CVErt Ops."
      label="Signing secret"
      @close="onSecretSaved"
    />
  </div>
</template>
