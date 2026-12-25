<!-- ABOUTME: Page of one notification channel: its settings, signing, test and deliveries. -->
<!-- ABOUTME: Admins can change it and delete it; a rotated signing secret is shown here once. -->

<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { ArrowLeft } from 'lucide-vue-next'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import OneTimeSecretDialog from '@/components/OneTimeSecretDialog.vue'
import PageState from '@/components/PageState.vue'
import ChannelForm from '@/components/channels/ChannelForm.vue'
import ChannelSigning from '@/components/channels/ChannelSigning.vue'
import ChannelTest from '@/components/channels/ChannelTest.vue'
import DeliveryLog from '@/components/channels/DeliveryLog.vue'
import TeamsNotes from '@/components/channels/TeamsNotes.vue'
import { Button } from '@/components/ui/button'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import { dropUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { webhookDraft } from '@/lib/channelConfig'
import { CHANNEL_FORMATS, channelDestination, unsignedReceiver } from '@/lib/channels'
import { formatDateTime } from '@/lib/dates'
import { useAuthStore } from '@/stores/auth'

const LIST = '/settings/channels'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const { atLeast } = useOrgRole()

const {
  data: channel,
  status,
  message,
  stale,
  reload,
  refresh,
} = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/channels/{id}', {
      params: { path: { org_id: orgId, id: route.params.id as string } },
      signal,
    }),
  {
    fallback: 'Failed to load the channel. Please try again.',
    onOrgChange: () => void router.push(LIST),
  },
)

const canEdit = computed(() => atLeast('admin'))

const editing = ref(false)
const settingsStatus = ref('')
const deleteOpen = ref(false)
// A rotated signing secret, until its dialog is closed.
const secret = ref<string | null>(null)

// Runs after rendering: leaving the page also changes the parameter, and removes this view.
watch(
  () => route.params.id,
  () => {
    editing.value = false
    settingsStatus.value = ''
    deleteOpen.value = false
    secret.value = null
    void reload()
  },
  { flush: 'post' },
)

// Leaving the page can take a moment, on an org change and on sign-out, which clears the org.
watch(
  () => auth.activeOrgId,
  () => {
    deleteOpen.value = false
    secret.value = null
  },
)

// ── Settings ─────────────────────────────────────────────────────

const editId = useId()

const webhookSettings = computed(() => {
  if (channel.value?.type !== 'webhook') return null
  const { format, headers } = webhookDraft(channel.value.config)
  return {
    // Without a format, deliveries are sent as JSON.
    format: CHANNEL_FORMATS.find((f) => f.value === (format || 'json'))?.label ?? format,
    headers: headers.map((header) => header.name),
  }
})

function edit() {
  settingsStatus.value = ''
  editing.value = true
}

async function closeForm() {
  editing.value = false
  await nextTick()
  document.getElementById(editId)?.focus()
}

function onSaved(saved: components['schemas']['ChannelEntry']) {
  channel.value = saved
  settingsStatus.value = 'Settings saved.'
  void closeForm()
}

// ── Deleting ─────────────────────────────────────────────────────

const deleteText = computed(() =>
  channel.value?.type === 'webhook'
    ? 'The signing secret is lost. Past deliveries stay in the delivery log.'
    : 'Past deliveries stay in the delivery log.',
)

async function deleteChannel(): Promise<string | null> {
  if (!channel.value) return null
  const { error, response } = await client.DELETE('/orgs/{org_id}/channels/{id}', {
    params: { path: { org_id: channel.value.org_id, id: channel.value.id } },
  })
  if (response.ok || response.status === 404) return null
  const reason = problemMessage(error, 'Could not delete the channel. Please try again.')
  return response.status === 409 ? `${reason}. Remove the channel from them first.` : reason
}

function onDeleted() {
  // Its form may still be open.
  dropUnsavedChanges()
  void router.push(LIST)
}
</script>

<template>
  <div class="space-y-6">
    <div class="space-y-2">
      <RouterLink
        :to="LIST"
        class="inline-flex items-center text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft class="mr-1 size-4" aria-hidden="true" />
        Back to channels
      </RouterLink>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h1 class="min-w-0 text-2xl font-semibold tracking-tight break-words">
          {{ channel?.name ?? 'Notification Channel' }}
        </h1>
        <Button
          v-if="channel && canEdit"
          type="button"
          variant="outline"
          class="text-destructive"
          data-testid="delete-channel"
          @click="deleteOpen = true"
        >
          Delete channel
        </Button>
      </div>
    </div>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      loading-text="Loading channel..."
      :back="{ label: 'Go to channels', to: LIST }"
      @retry="reload"
    >
      <div v-if="channel" :key="channel.id" class="space-y-10">
        <section class="max-w-2xl space-y-3" data-testid="channel-settings">
          <div class="flex items-center justify-between gap-3">
            <h2 class="text-lg font-medium">Settings</h2>
            <Button
              v-if="canEdit && !editing"
              :id="editId"
              type="button"
              variant="outline"
              size="sm"
              data-testid="edit-channel"
              @click="edit"
            >
              Edit
            </Button>
          </div>

          <ChannelForm
            v-if="editing && canEdit"
            :org-id="channel.org_id"
            :channel="channel"
            @saved="onSaved"
            @cancel="closeForm"
          />
          <dl v-else class="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[10rem_1fr] sm:gap-y-3 [&>dd]:mb-2 sm:[&>dd]:mb-0">
            <dt class="text-muted-foreground">Type</dt>
            <dd>{{ channel.type === 'email' ? 'Email' : 'Webhook' }}</dd>
            <template v-if="webhookSettings">
              <dt class="text-muted-foreground">URL</dt>
              <dd class="min-w-0 font-mono break-all">{{ channelDestination(channel) }}</dd>
              <dt class="text-muted-foreground">Format</dt>
              <dd>{{ webhookSettings.format }}</dd>
              <dt class="text-muted-foreground">Custom headers</dt>
              <dd class="min-w-0 break-all">
                <template v-if="webhookSettings.headers.length === 0">None</template>
                <span v-for="name in webhookSettings.headers" :key="name" class="block font-mono">{{ name }}</span>
              </dd>
            </template>
            <template v-else>
              <dt class="text-muted-foreground">Recipients</dt>
              <dd class="min-w-0 break-words">{{ channelDestination(channel) }}</dd>
            </template>
            <dt class="text-muted-foreground">Last updated</dt>
            <dd>{{ formatDateTime(channel.updated_at) }}</dd>
          </dl>
          <p
            role="status"
            class="text-sm"
            :class="{ 'sr-only': !settingsStatus }"
            data-testid="settings-status"
          >{{ settingsStatus }}</p>
        </section>

        <ChannelSigning
          v-if="channel.type === 'webhook'"
          class="max-w-2xl"
          :channel="channel"
          :can-edit="canEdit"
          @rotated="secret = $event"
          @changed="refresh"
        />

        <TeamsNotes v-if="unsignedReceiver(channel) === 'Microsoft Teams'" class="max-w-2xl" />

        <ChannelTest v-if="canEdit" class="max-w-2xl" :channel="channel" />

        <section class="space-y-3">
          <h2 class="text-lg font-medium">Deliveries</h2>
          <DeliveryLog :channel-id="channel.id" />
        </section>
      </div>
    </PageState>

    <ConfirmDialog
      v-model:open="deleteOpen"
      title="Delete this channel?"
      :description="deleteText"
      confirm-label="Delete channel"
      pending-label="Deleting..."
      :action="deleteChannel"
      @done="onDeleted"
    />
    <OneTimeSecretDialog
      :secret="secret"
      title="Signing secret rotated"
      description="Give this secret to every receiver of the channel, then clear the previous one."
      label="Signing secret"
      @close="secret = null"
    />
  </div>
</template>
