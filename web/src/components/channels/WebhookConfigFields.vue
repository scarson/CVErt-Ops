<!-- ABOUTME: The form fields of a webhook channel: its URL, payload format and custom headers. -->
<!-- ABOUTME: Shows stored secrets as unchanged, and asks for them again when the address leaves their host. -->

<script setup lang="ts">
import { computed, nextTick, useId } from 'vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import {
  addressChanges,
  effectiveUrl,
  isPowerAutomateUrl,
  keepsValue,
  newHeader,
  type ChannelFieldErrors,
  type HeaderDraft,
  type WebhookDraft,
} from '@/lib/channelConfig'
import { CHANNEL_FORMATS } from '@/lib/channels'

const draft = defineModel<WebhookDraft>({ required: true })
defineProps<{ errors: ChannelFieldErrors; disabled: boolean }>()

const id = useId()
const element = (part: string) => document.getElementById(`${id}-${part}`)

async function focus(part: string) {
  await nextTick()
  element(part)?.focus()
}

function changeUrl() {
  draft.value.url = ''
  void focus('url')
}

function keepUrl() {
  draft.value.url = null
  void focus('change-url')
}

const unlistedFormat = computed(() => {
  const { format } = draft.value
  return format !== '' && !CHANNEL_FORMATS.some((f) => f.value === format) ? format : ''
})

const formatHint = computed(() => {
  const { format } = draft.value
  if (format === 'teams') {
    return 'Use the webhook URL of a Teams workflow that Anyone can trigger. Do not add an Authorization header: Microsoft would refuse the request.'
  }
  if (format === 'json' && isPowerAutomateUrl(effectiveUrl(draft.value))) {
    return 'A Teams workflow accepts JSON but posts nothing. Keep JSON only for a flow of your own that reads it.'
  }
  return ''
})

const valuesNeeded = computed(() => addressChanges(draft.value) && draft.value.headers.length > 0)

function isBlank(header: HeaderDraft, part: 'name' | 'value'): boolean {
  return header[part].trim() === ''
}

function isUnfinished(header: HeaderDraft): boolean {
  if (keepsValue(draft.value, header)) return false
  const blanks = [isBlank(header, 'name'), isBlank(header, 'value')]
  return blanks.includes(true) && (header.masked !== null || blanks.includes(false))
}

// The message is about the unfinished rows if there are any. Otherwise it is the server's
// about one of the rows, which its text names.
function isInvalid(header: HeaderDraft, part: 'name' | 'value'): boolean {
  if (draft.value.headers.some(isUnfinished)) return isUnfinished(header) && isBlank(header, part)
  return true
}

function addHeader() {
  draft.value.headers.push(newHeader())
  void focus(`header-name-${draft.value.headers.length - 1}`)
}

function removeHeader(index: number) {
  draft.value.headers.splice(index, 1)
  const last = draft.value.headers.length - 1
  void focus(last < 0 ? 'add-header' : `remove-header-${Math.min(index, last)}`)
}

function replaceValue(header: HeaderDraft, index: number) {
  header.masked = null
  void focus(`header-value-${index}`)
}

function editHeader(header: HeaderDraft, part: 'name' | 'value', text: string | number) {
  header[part] = String(text)
  header.masked = null
}
</script>

<template>
  <div class="space-y-4">
    <div v-if="draft.url === null" class="space-y-1.5">
      <p class="text-sm font-medium">URL</p>
      <div class="flex flex-wrap items-center gap-2">
        <span class="min-w-0 font-mono text-sm break-all" data-testid="stored-url">{{ draft.storedUrl }}</span>
        <Button
          :id="`${id}-change-url`"
          type="button"
          variant="outline"
          size="sm"
          data-testid="change-url"
          :disabled="disabled"
          @click="changeUrl"
        >
          Change URL
        </Button>
      </div>
      <p class="text-xs text-muted-foreground">The path is hidden, because it can hold a secret.</p>
    </div>

    <div v-else class="space-y-1.5">
      <label :for="`${id}-url`" class="block text-sm font-medium">URL</label>
      <Input
        :id="`${id}-url`"
        v-model="draft.url"
        inputmode="url"
        autocomplete="off"
        spellcheck="false"
        autocapitalize="off"
        required
        data-testid="webhook-url"
        :disabled="disabled"
        :aria-invalid="!!errors.url || undefined"
        :aria-describedby="errors.url ? `${id}-url-error` : undefined"
      />
      <p v-if="errors.url" :id="`${id}-url-error`" class="text-sm text-destructive" role="alert">{{ errors.url }}</p>
      <Button
        v-if="draft.storedUrl !== ''"
        type="button"
        variant="ghost"
        size="sm"
        class="h-auto min-h-8 max-w-full text-left break-all whitespace-normal"
        data-testid="keep-url"
        :disabled="disabled"
        @click="keepUrl"
      >
        Keep {{ draft.storedUrl }}
      </Button>
    </div>

    <div class="space-y-1.5">
      <label :for="`${id}-format`" class="block text-sm font-medium">Format</label>
      <NativeSelect
        :id="`${id}-format`"
        v-model="draft.format"
        data-testid="webhook-format"
        :disabled="disabled"
        :aria-invalid="!!errors.format || undefined"
        :aria-describedby="errors.format ? `${id}-format-error ${id}-format-hint` : `${id}-format-hint`"
      >
        <option value="">Detect from the URL</option>
        <option v-for="format in CHANNEL_FORMATS" :key="format.value" :value="format.value">
          {{ format.label }}
        </option>
        <option v-if="unlistedFormat" :value="unlistedFormat">{{ unlistedFormat }}</option>
      </NativeSelect>
      <p v-if="errors.format" :id="`${id}-format-error`" class="text-sm text-destructive" role="alert">
        {{ errors.format }}
      </p>
      <p
        :id="`${id}-format-hint`"
        role="status"
        class="text-xs text-muted-foreground"
        :class="{ 'sr-only': !formatHint }"
        data-testid="format-hint"
      >{{ formatHint }}</p>
    </div>

    <fieldset
      class="min-w-0 space-y-3"
      :aria-describedby="errors.headers ? `${id}-headers-error` : undefined"
    >
      <legend class="mb-1.5 text-sm font-medium">Custom headers</legend>
      <p class="text-xs text-muted-foreground">
        Sent with every request. Values are hidden once they are saved.
      </p>
      <p
        role="status"
        class="text-sm"
        :class="{ 'sr-only': !valuesNeeded }"
        data-testid="headers-note"
      >{{
        valuesNeeded
          ? 'The stored header values stay with the stored address. Enter each value again for this one.'
          : ''
      }}</p>

      <div
        v-for="(header, index) in draft.headers"
        :key="header.key"
        role="group"
        :aria-label="`Header ${index + 1}`"
        class="flex flex-col gap-2 rounded-md border p-3 sm:flex-row sm:items-end sm:border-0 sm:p-0"
        :data-testid="`header-${index}`"
      >
        <template v-if="keepsValue(draft, header)">
          <span class="min-w-0 flex-1 self-start font-mono text-sm break-all sm:self-center">{{ header.name }}</span>
          <span class="flex-1 self-start text-sm text-muted-foreground sm:self-center">Unchanged</span>
        </template>
        <template v-else>
          <div class="min-w-0 flex-1 space-y-1">
            <label :for="`${id}-header-name-${index}`" class="block text-xs">Name</label>
            <Input
              :id="`${id}-header-name-${index}`"
              :model-value="header.name"
              autocomplete="off"
              spellcheck="false"
              autocapitalize="off"
              required
              :data-testid="`header-name-${index}`"
              :disabled="disabled"
              :aria-invalid="(!!errors.headers && isInvalid(header, 'name')) || undefined"
              @update:model-value="editHeader(header, 'name', $event)"
            />
          </div>
          <div class="min-w-0 flex-1 space-y-1">
            <label :for="`${id}-header-value-${index}`" class="block text-xs">Value</label>
            <Input
              :id="`${id}-header-value-${index}`"
              :model-value="header.value"
              autocomplete="off"
              spellcheck="false"
              autocapitalize="off"
              required
              :data-testid="`header-value-${index}`"
              :disabled="disabled"
              :aria-invalid="(!!errors.headers && isInvalid(header, 'value')) || undefined"
              @update:model-value="editHeader(header, 'value', $event)"
            />
          </div>
        </template>
        <div class="flex gap-2">
          <Button
            v-if="keepsValue(draft, header)"
            type="button"
            variant="outline"
            size="sm"
            class="sm:h-9"
            :aria-label="`Replace the value of ${header.name}`"
            :data-testid="`replace-header-${index}`"
            :disabled="disabled"
            @click="replaceValue(header, index)"
          >
            Replace
          </Button>
          <Button
            :id="`${id}-remove-header-${index}`"
            type="button"
            variant="outline"
            size="sm"
            class="sm:h-9"
            :aria-label="`Remove header ${header.name || index + 1}`"
            :data-testid="`remove-header-${index}`"
            :disabled="disabled"
            @click="removeHeader(index)"
          >
            Remove
          </Button>
        </div>
      </div>

      <p
        v-if="errors.headers"
        :id="`${id}-headers-error`"
        class="text-sm text-destructive"
        role="alert"
        data-testid="headers-error"
      >
        {{ errors.headers }}
      </p>
      <Button
        :id="`${id}-add-header`"
        type="button"
        variant="outline"
        size="sm"
        data-testid="add-header"
        :disabled="disabled"
        @click="addHeader"
      >
        Add header
      </Button>
    </fieldset>
  </div>
</template>
