<!-- ABOUTME: Form that creates a notification channel, or changes the one it is given. -->
<!-- ABOUTME: A change sends the name only if it changed, and the whole config if anything in it did. -->

<script setup lang="ts">
import { computed, onMounted, ref, useId, useTemplateRef, watch } from 'vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import EmailConfigFields from './EmailConfigFields.vue'
import WebhookConfigFields from './WebhookConfigFields.vue'
import { useFormSave } from '@/composables/useFormSave'
import { mayLoseChanges, useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import { isUnconfirmed, maybeCreated } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import {
  CHANNEL_LOCATIONS,
  emailConfig,
  emailDraft,
  emailErrors,
  webhookConfig,
  webhookDraft,
  webhookErrors,
  type ChannelField,
  type ChannelFieldErrors,
} from '@/lib/channelConfig'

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
const savingModel = defineModel<boolean>('saving', { default: false })

const id = useId()
const form = useTemplateRef<HTMLFormElement>('form')
const { saving, errors, summary, show, save, focusError } = useFormSave<ChannelField>({
  form,
  locations: CHANNEL_LOCATIONS,
  fallback: `Could not ${props.channel ? 'save' : 'create'} the channel. Please try again.`,
  // The one conflict of both requests is a name in use.
  conflict: 'name',
})
// At once, since the form can be gone before a later flush.
watch(saving, (value) => (savingModel.value = value), { flush: 'sync' })

const name = ref(props.channel?.name ?? '')
const type = ref<ChannelType>(props.channel?.type ?? 'webhook')
const webhook = ref(webhookDraft(props.channel?.config))
const email = ref(emailDraft(props.channel?.config))

// The first field is the name. A dialog focuses it itself.
onMounted(() => {
  if (props.channel) form.value?.querySelector('input')?.focus()
})

// "Choose a format" would contradict the format just chosen.
watch(
  () => webhook.value.format,
  () => {
    errors.value = { ...errors.value, format: undefined }
  },
)

const config = computed(() =>
  type.value === 'email' ? emailConfig(email.value) : webhookConfig(webhook.value),
)
const loadedConfig = JSON.stringify(config.value)

const { release } = useUnsavedChanges(
  () =>
    name.value !== (props.channel?.name ?? '') ||
    type.value !== (props.channel?.type ?? 'webhook') ||
    JSON.stringify(config.value) !== loadedConfig,
)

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

function reportUnconfirmed() {
  show({}, maybeCreated('channel'))
  emit('unconfirmed')
}

async function submit() {
  if (saving.value) return
  const missing = missingFields()
  if (Object.keys(missing).length > 0) {
    show(missing)
    await focusError()
    return
  }
  const body = changes()
  if (props.channel && Object.keys(body).length === 0) {
    emit('cancel')
    return
  }

  let answered = false
  const saved = await save(async () => {
    const result = await send(body)
    answered = !isUnconfirmed(result.response)
    return result
  })
  if (saved) {
    release()
    emit('saved', saved)
    return
  }
  if (!props.channel && !answered) reportUnconfirmed()
  await focusError()
}

async function cancel() {
  if (await mayLoseChanges()) emit('cancel')
}
</script>

<template>
  <form ref="form" class="space-y-4" novalidate @submit.prevent="submit">
    <SettingsField v-slot="field" label="Name" testid="channel-name" :error="errors.name">
      <Input v-bind="field" v-model="name" maxlength="255" autocomplete="off" required :disabled="saving" />
    </SettingsField>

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
            :aria-invalid="!!errors.type || undefined"
            :aria-describedby="errors.type ? `${id}-type-error` : undefined"
          />
          {{ option.label }}
        </label>
      </div>
      <p v-if="errors.type" :id="`${id}-type-error`" class="text-sm text-destructive" role="alert">
        {{ errors.type }}
      </p>
    </fieldset>

    <EmailConfigFields v-if="type === 'email'" v-model="email" :errors="errors" :disabled="saving" />
    <WebhookConfigFields v-else v-model="webhook" :errors="errors" :disabled="saving" />

    <p v-if="summary" class="text-sm text-destructive" role="alert" data-testid="form-error">{{ summary }}</p>

    <div class="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
      <Button
        type="button"
        variant="outline"
        data-testid="cancel-channel"
        :disabled="saving"
        @click="cancel"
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
