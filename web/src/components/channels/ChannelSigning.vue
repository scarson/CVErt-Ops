<!-- ABOUTME: How a receiver checks the signature of a webhook channel's deliveries (PLAN.md §11.3). -->
<!-- ABOUTME: Admins can rotate the signing secret, and clear the previous one once receivers have changed. -->

<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { Button } from '@/components/ui/button'
import client from '@/lib/api/client'
import { isUnconfirmed, problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { unsignedReceiver } from '@/lib/channels'

const props = defineProps<{
  channel: components['schemas']['ChannelEntry']
  canEdit: boolean
}>()

const emit = defineEmits<{
  /** With the secret that no later request returns. */
  rotated: [secret: string]
  /** The channel may differ from the one shown. */
  changed: []
}>()

const rotateId = useId()
const rotateOpen = ref(false)
const clearOpen = ref(false)

const unsigned = computed(() => unsignedReceiver(props.channel))

const request = computed(() => ({
  params: { path: { org_id: props.channel.org_id, id: props.channel.id } },
}))

const rotateText = computed(() => {
  const consequence =
    'The present secret keeps signing deliveries as the previous one until you clear it, so receivers have time to change.'
  return props.channel.has_secondary_secret
    ? `${consequence} The previous secret that is still in use stops now.`
    : consequence
})

const UNCONFIRMED_ROTATION =
  'No answer came back. The secret may have been rotated all the same, and the one it was replaced with cannot be shown any more. In that case another rotation shows you a secret, but stops the one your receivers have.'

// Both load the channel again after a failure too, because the answer can be lost once the server
// has done its work. The rotation dialog then warns that another rotation stops the secret
// receivers have, and the dialog for clearing closes if there is nothing left to clear.
async function rotate(): Promise<string | null> {
  try {
    const { data, error, response } = await client.POST('/orgs/{org_id}/channels/{id}/rotate-secret', request.value)
    if (data) {
      emit('rotated', data.signing_secret)
      return null
    }
    if (isUnconfirmed(response)) return UNCONFIRMED_ROTATION
    return problemMessage(error, 'Could not rotate the secret. Please try again.')
  } catch {
    return UNCONFIRMED_ROTATION
  } finally {
    emit('changed')
  }
}

async function clearPrevious(): Promise<string | null> {
  try {
    const { error, response } = await client.POST('/orgs/{org_id}/channels/{id}/clear-secondary', request.value)
    return response.ok ? null : problemMessage(error, 'Could not clear the previous secret. Please try again.')
  } finally {
    emit('changed')
  }
}

// The button that cleared the secret goes away with it. Focus is then on nothing, or still in
// the dialog while that fades out.
watch(
  () => props.channel.has_secondary_secret,
  async (inUse) => {
    if (inUse) return
    clearOpen.value = false
    await nextTick()
    const focused = document.activeElement
    if (focused === document.body || focused?.closest('[role="alertdialog"]')) {
      document.getElementById(rotateId)?.focus()
    }
  },
  { flush: 'post' },
)
</script>

<template>
  <section class="space-y-3" data-testid="channel-signing">
    <h2 class="text-lg font-medium">Signing</h2>
    <p v-if="unsigned" class="text-sm">
      {{ unsigned }} does not check signatures. Its URL is the secret: whoever has it can post there. If you change this
      channel to a receiver that checks signatures, rotate the secret to see one.
    </p>
    <template v-else>
      <p class="text-sm">
        Every request is signed with the channel's secret, so that the receiver can check that it came from CVErt
        Ops, was not changed and is not a repeat of an earlier one.
      </p>
      <dl class="space-y-3 text-sm">
        <div>
          <dt class="font-mono text-xs break-all">X-CVErt-Timestamp</dt>
          <dd class="text-muted-foreground">When the request was sent, in Unix seconds.</dd>
        </div>
        <div>
          <dt class="font-mono text-xs break-all">X-CVErtOps-Signature</dt>
          <dd class="text-muted-foreground">
            <code class="font-mono text-xs">sha256=&lt;hex&gt;</code>: the HMAC-SHA-256 of
            <code class="font-mono text-xs">timestamp + "." + body</code>, with the secret as text for its key and the
            body as it was received.
          </dd>
        </div>
        <div>
          <dt class="font-mono text-xs break-all">X-CVErtOps-Signature-Secondary</dt>
          <dd class="text-muted-foreground">
            The same with the previous secret. Sent after a rotation, until the previous secret is cleared.
          </dd>
        </div>
      </dl>
      <p class="text-sm">
        The receiver should refuse a request whose signature differs, and one whose timestamp is missing or more than
        5 minutes from its own clock, in either direction.
      </p>
    </template>

    <p role="status" class="text-sm" :class="{ 'sr-only': !channel.has_secondary_secret }">{{
      channel.has_secondary_secret ? 'The previous secret is still in use beside the present one.' : ''
    }}</p>

    <template v-if="canEdit">
      <div class="flex flex-wrap gap-2">
        <Button
          :id="rotateId"
          type="button"
          variant="outline"
          data-testid="rotate-secret"
          @click="rotateOpen = true"
        >
          Rotate secret
        </Button>
        <Button
          v-if="channel.has_secondary_secret"
          type="button"
          variant="outline"
          data-testid="clear-secret"
          @click="clearOpen = true"
        >
          Clear previous secret
        </Button>
      </div>

      <ConfirmDialog
        v-model:open="rotateOpen"
        title="Rotate the signing secret?"
        :description="rotateText"
        confirm-label="Rotate secret"
        pending-label="Rotating..."
        :action="rotate"
      />
      <ConfirmDialog
        v-model:open="clearOpen"
        title="Clear the previous secret?"
        description="A receiver that still checks the previous secret will reject deliveries."
        confirm-label="Clear previous secret"
        pending-label="Clearing..."
        :action="clearPrevious"
      />
    </template>
  </section>
</template>
