<!-- ABOUTME: Sends a test notification through a channel and shows the outcome in place. -->
<!-- ABOUTME: A failed delivery is an answer about the channel and not a failed request. -->

<script setup lang="ts">
import { ref } from 'vue'
import { Button } from '@/components/ui/button'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { rememberFocus } from '@/lib/focus'

type TestChannelResult = components['schemas']['TestChannelResult']

const props = defineProps<{ channel: components['schemas']['ChannelEntry'] }>()

const FALLBACK = 'Could not test the channel. Please try again.'

const testing = ref(false)
const result = ref('')

// A 502 of the test has a result as its body. One from a proxy in between does not.
function isTestResult(body: unknown): body is TestChannelResult {
  return typeof body === 'object' && body !== null && 'success' in body
}

function describe(error: unknown, status: number): string {
  if (isTestResult(error)) {
    return error.error
      ? `The test notification was not delivered: ${error.error}`
      : 'The test notification was not delivered.'
  }
  if (status === 409) {
    return 'Nothing was sent: the signing secret of this channel is missing or cannot be read. Rotate the secret, then test again.'
  }
  return problemMessage(error, FALLBACK)
}

async function test() {
  if (testing.value) return
  const returnFocus = rememberFocus()
  testing.value = true
  result.value = ''
  try {
    const { data, error, response } = await client.POST('/orgs/{org_id}/channels/{id}/test', {
      params: { path: { org_id: props.channel.org_id, id: props.channel.id } },
    })
    // A note says what the server knows about the send beyond that it was accepted.
    result.value = data ? (data.note ?? 'The test notification was sent.') : describe(error, response.status)
  } catch {
    result.value = FALLBACK
  } finally {
    testing.value = false
  }
  await returnFocus()
}
</script>

<template>
  <section class="space-y-3">
    <h2 class="text-lg font-medium">Test</h2>
    <p class="text-sm text-muted-foreground">Sends one test notification through this channel, as it is saved.</p>
    <Button type="button" variant="outline" data-testid="test-channel" :disabled="testing" @click="test">
      {{ testing ? 'Sending...' : 'Send test notification' }}
    </Button>
    <p role="status" class="min-h-5 text-sm break-words" data-testid="test-result">{{ result }}</p>
  </section>
</template>
