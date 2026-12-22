<!-- ABOUTME: Form that creates a notification channel, or changes the one it is given. -->
<!-- ABOUTME: A change sends the name only if it changed, and the whole config if anything in it did. -->

<script setup lang="ts">
import { computed, nextTick, onMounted, ref, useId, useTemplateRef, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import EmailConfigFields from './EmailConfigFields.vue'
import WebhookConfigFields from './WebhookConfigFields.vue'
import client from '@/lib/api/client'
import { isUnconfirmed } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import {
  channelErrors,
  emailConfig,
  emailDraft,
  emailErrors,
  webhookConfig,
  webhookDraft,
  webhookErrors,
  type ChannelFieldErrors,
} from '@/lib/channelConfig'
import { rememberFocus } from '@/lib/focus'

type ChannelEntry = components['schemas']['ChannelEntry']
type ChannelType = ChannelEntry['type']

const TYPES: { value: ChannelType; label: string }[] = [
  { value: 'webhook', label: 'Webhook' },
  { value: 'email', label: 'Email' },
]

const props = defineProps<{
  orgId: string
  /** The channel to change. Without it, the form creates one. */
  channel?: ChannelEntry
}>()

const emit = defineEmits<{
  /** With the server's answer. For a webhook channel just created it holds the signing secret. */
  saved: [channel: components['schemas']['ChannelCreateEntry']]
  cancel: []
  /** No answer to a creation came back, so the channel may be there. */
  unconfirmed: []
}>()

/** True while a request is running, when what holds the form must not close it. */
const saving = defineModel<boolean>('saving', { default: false })

const id = useId()
const form = useTemplateRef('form')

const name = ref(props.channel?.name ?? '')
const type = ref<ChannelType>(props.channel?.type ?? 'webhook')
const webhook = ref(webhookDraft(props.channel?.config))
const email = ref(emailDraft(props.channel?.config))

// A dialog focuses its first field itself.
onMounted(() => {
  if (props.channel) document.getElementById(`${id}-name`)?.focus()
})

const fields = ref<ChannelFieldErrors>({})
const summary = ref('')

// "Choose a format" would contradict the format just chosen.
watch(
  () => webhook.value.format,
  () => {
    delete fields.value.format
  },
)

const config = computed(() =>
  type.value === 'email' ? emailConfig(email.value) : webhookConfig(webhook.value),
)
const loadedConfig = JSON.stringify(config.value)

function missingFields(): ChannelFieldErrors {
  return {
    ...(name.value.trim() === '' && { name: 'Enter a name.' }),
    ...(type.value === 'email' ? emailErrors(email.value) : webhookErrors(webhook.value)),
  }
}

function changes() {
  return {
    ...(name.value !== props.channel?.name && { name: name.value.trim() }),
    ...(JSON.stringify(config.value) !== loadedConfig && { config: config.value }),
  }
}

function send(body: ReturnType<typeof changes>) {
  if (props.channel) {
    return client.PATCH('/orgs/{org_id}/channels/{id}', {
      params: { path: { org_id: props.orgId, id: props.channel.id } },
      body,
    })
  }
  return client.POST('/orgs/{org_id}/channels', {
    params: { path: { org_id: props.orgId } },
    body: { name: name.value.trim(), type: type.value, config: config.value },
  })
}

async function focusFirstInvalid(): Promise<boolean> {
  await nextTick()
  const control = form.value?.querySelector<HTMLElement>('[aria-invalid="true"]')
  control?.focus()
  return !!control
}

// Creating again would find the name in use, or make a second channel under another one.
function reportUnconfirmed() {
  summary.value =
    'No answer came back, so the channel may have been created all the same. Look for it in the list before you try again.'
  emit('unconfirmed')
}

async function save() {
  if (saving.value) return
  summary.value = ''
  fields.value = missingFields()
  if (Object.keys(fields.value).length > 0) {
    await focusFirstInvalid()
    return
  }
  const body = changes()
  if (props.channel && Object.keys(body).length === 0) {
    emit('cancel')
    return
  }

  const fallback = `Could not ${props.channel ? 'save' : 'create'} the channel. Please try again.`
  const returnFocus = rememberFocus()
  saving.value = true
  try {
    const result = await send(body)
    if (result.data) {
      emit('saved', result.data)
      return
    }
    if (!props.channel && isUnconfirmed(result.response)) {
      reportUnconfirmed()
    } else {
      const errors = channelErrors(result, fallback)
      fields.value = errors.fields
      summary.value = errors.rest.join('; ')
    }
  } catch {
    if (props.channel) summary.value = fallback
    else reportUnconfirmed()
  } finally {
    saving.value = false
  }
  if (!(await focusFirstInvalid())) await returnFocus()
}
</script>

<template>
  <form ref="form" class="space-y-4" novalidate @submit.prevent="save">
    <div class="space-y-1.5">
      <label :for="`${id}-name`" class="block text-sm font-medium">Name</label>
      <Input
        :id="`${id}-name`"
        v-model="name"
        maxlength="255"
        autocomplete="off"
        required
        data-testid="channel-name"
        :disabled="saving"
        :aria-invalid="!!fields.name || undefined"
        :aria-describedby="fields.name ? `${id}-name-error` : undefined"
      />
      <p v-if="fields.name" :id="`${id}-name-error`" class="text-sm text-destructive" role="alert">
        {{ fields.name }}
      </p>
    </div>

    <fieldset v-if="!channel" class="space-y-1.5" :disabled="saving">
      <legend class="mb-1.5 text-sm font-medium">Type</legend>
      <div class="flex gap-6">
        <label v-for="option in TYPES" :key="option.value" class="flex items-center gap-2 text-sm">
          <input
            v-model="type"
            type="radio"
            class="size-4 accent-primary"
            :name="`${id}-type`"
            :value="option.value"
            :data-testid="`type-${option.value}`"
            :aria-invalid="!!fields.type || undefined"
            :aria-describedby="fields.type ? `${id}-type-error` : undefined"
          />
          {{ option.label }}
        </label>
      </div>
      <p v-if="fields.type" :id="`${id}-type-error`" class="text-sm text-destructive" role="alert">
        {{ fields.type }}
      </p>
    </fieldset>

    <EmailConfigFields v-if="type === 'email'" v-model="email" :errors="fields" :disabled="saving" />
    <WebhookConfigFields v-else v-model="webhook" :errors="fields" :disabled="saving" />

    <p v-if="summary" class="text-sm text-destructive" role="alert" data-testid="form-error">{{ summary }}</p>

    <div class="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
      <Button
        type="button"
        variant="outline"
        data-testid="cancel-channel"
        :disabled="saving"
        @click="emit('cancel')"
      >
        Cancel
      </Button>
      <Button type="submit" data-testid="save-channel" :disabled="saving">
        <template v-if="channel">{{ saving ? 'Saving...' : 'Save' }}</template>
        <template v-else>{{ saving ? 'Creating...' : 'Create' }}</template>
      </Button>
    </div>
  </form>
</template>
