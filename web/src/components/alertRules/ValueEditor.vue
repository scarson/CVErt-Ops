<!-- ABOUTME: Edits the value of one condition with the control that suits its field and operator. -->
<!-- ABOUTME: Works on the text typed so far, so that an unfinished value is a normal state. -->

<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import EcosystemListEditor from './EcosystemListEditor.vue'
import EcosystemPicker from './EcosystemPicker.vue'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import { Textarea } from '@/components/ui/textarea'
import { editorKind } from '@/lib/alertRules/draft'
import { fieldSpec } from '@/lib/alertRules/labels'
import type { FieldName, Operator } from '@/lib/alertRules/vocabulary.gen'

const props = defineProps<{
  field: FieldName
  operator: Operator
  invalid?: boolean
  describedby?: string
}>()

const text = defineModel<string>('text', { required: true })
const items = defineModel<string[]>('items', { required: true })

const kind = computed(() => editorKind(props.field, props.operator))
const choices = computed(() => fieldSpec(props.field).values ?? [])
const isProduct = computed(() => fieldSpec(props.field).type === 'product')

const valueId = useId()
const labelId = useId()
const hintId = useId()

const describedBy = computed(
  () => [isProduct.value && hintId, props.describedby].filter(Boolean).join(' ') || undefined,
)

// What a control of any kind needs to be found, labelled and marked.
const control = computed(() => ({
  id: valueId,
  'data-testid': 'condition-value',
  'aria-invalid': props.invalid || undefined,
  'aria-describedby': describedBy.value,
}))

// The input of type number gives a number, and '' while what is typed is not one.
const number = computed({
  get: () => (text.value === '' ? '' : Number(text.value)),
  set: (value: string | number) => (text.value = String(value)),
})

// The picker cannot hold an offset, a fraction of a second or the year 0, so a stored date with
// one of them is edited as text, until it is cleared. It does not change under the caret while
// it is typed.
const UTC_SECONDS = /^((?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z$/
const usesPicker = ref(text.value === '' || UTC_SECONDS.test(text.value))

watch(text, async (value) => {
  if (value !== '' || usesPicker.value) return
  const hadFocus = document.activeElement?.id === valueId
  usesPicker.value = true
  await nextTick()
  if (hadFocus) document.getElementById(valueId)?.focus()
})

const pickedDate = computed({
  get: () => text.value.replace(UTC_SECONDS, '$1'),
  // The input may leave out seconds that are zero, or add a fraction of zero.
  set: (value: string | number) => {
    const local = String(value).slice(0, 19)
    text.value = local === '' ? '' : `${local.length === 16 ? `${local}:00` : local}Z`
  },
})

function toggle(value: string, checked: boolean) {
  items.value = checked ? [...items.value, value] : items.value.filter((item) => item !== value)
}

const exhaustive = (unknown: never) => unknown
</script>

<template>
  <EcosystemPicker
    v-if="kind === 'ecosystem'"
    v-model="text"
    :invalid="invalid"
    :describedby="describedby"
  />
  <EcosystemListEditor
    v-else-if="kind === 'ecosystems'"
    v-model="items"
    :invalid="invalid"
    :describedby="describedby"
  />

  <div
    v-else-if="kind === 'choices'"
    role="group"
    class="space-y-1"
    :aria-labelledby="labelId"
    :aria-describedby="describedby"
  >
    <span :id="labelId" class="block text-xs text-muted-foreground">Values</span>
    <div class="flex min-h-9 flex-wrap items-center gap-x-4 gap-y-2">
      <label v-for="value in choices" :key="value" class="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          class="size-4 shrink-0 accent-primary"
          :value="value"
          :checked="items.includes(value)"
          :aria-invalid="invalid || undefined"
          @change="toggle(value, ($event.target as HTMLInputElement).checked)"
        />
        {{ value }}
      </label>
    </div>
  </div>

  <div v-else-if="kind === 'boolean' || kind === 'choice'" class="space-y-1">
    <label :for="valueId" class="block text-xs text-muted-foreground">Value</label>
    <NativeSelect v-model="text" v-bind="control">
      <option value="">Choose...</option>
      <template v-if="kind === 'boolean'">
        <option value="true">Yes</option>
        <option value="false">No</option>
      </template>
      <option v-for="value in choices" v-else :key="value" :value="value">{{ value }}</option>
    </NativeSelect>
  </div>

  <div v-else-if="kind === 'lines'" class="space-y-1">
    <label :for="valueId" class="block text-xs text-muted-foreground">Values, one per line</label>
    <Textarea v-model="text" v-bind="control" rows="3" spellcheck="false" />
    <p v-if="isProduct" :id="hintId" class="text-xs text-muted-foreground">
      Written as vendor:product, for example apache:log4j
    </p>
  </div>

  <div v-else-if="kind === 'datetime'" class="space-y-1">
    <label :for="valueId" class="block text-xs text-muted-foreground">Date and time (UTC)</label>
    <Input
      v-if="usesPicker"
      v-model="pickedDate"
      v-bind="control"
      type="datetime-local"
      step="1"
      max="9999-12-31T23:59:59"
    />
    <Input v-else v-model="text" v-bind="control" type="text" autocomplete="off" spellcheck="false" />
  </div>

  <div v-else-if="kind === 'number'" class="space-y-1">
    <label :for="valueId" class="block text-xs text-muted-foreground">Value</label>
    <Input v-model="number" v-bind="control" type="number" step="any" />
  </div>

  <div v-else-if="kind === 'text'" class="space-y-1">
    <label :for="valueId" class="block text-xs text-muted-foreground">Value</label>
    <Input v-model="text" v-bind="control" type="text" autocomplete="off" spellcheck="false" />
    <p v-if="isProduct" :id="hintId" class="text-xs text-muted-foreground">
      Written as vendor:product, for example apache:log4j
    </p>
  </div>

  <template v-else>{{ exhaustive(kind) }}</template>
</template>
