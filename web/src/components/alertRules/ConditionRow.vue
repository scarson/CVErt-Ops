<!-- ABOUTME: One condition of a query: its field, operator and value, and the messages about it. -->
<!-- ABOUTME: Another field starts the condition over; another operator keeps a value it can still hold. -->

<script setup lang="ts">
import { computed, useId } from 'vue'
import { Trash2 } from 'lucide-vue-next'
import ValueEditor from './ValueEditor.vue'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import { editorKind, emptyCondition, type ConditionDraft } from '@/lib/alertRules/draft'
import { FIELD_GROUPS, FIELD_LABELS, fieldSpec, operatorLabel } from '@/lib/alertRules/labels'
import type { ConditionMessage } from '@/lib/alertRules/messages'

const props = defineProps<{
  /** The condition's number in the list, from 1. */
  number: number
  messages: readonly ConditionMessage[]
  /** The messages follow an attempt to save, so they are read out at once. */
  urgent?: boolean
}>()

const emit = defineEmits<{ remove: [] }>()

const condition = defineModel<ConditionDraft>({ required: true })

const fieldId = useId()
const operatorId = useId()
const messagesId = useId()

const field = computed({
  get: () => condition.value.field,
  set: (field) => (condition.value = { ...emptyCondition(field), key: condition.value.key }),
})

const operator = computed({
  get: () => condition.value.operator,
  set: (operator) => {
    const { field, operator: before } = condition.value
    const kept = editorKind(field, operator) === editorKind(field, before)
    condition.value = { ...condition.value, operator, ...(!kept && { text: '', items: [] }) }
  },
})

const operators = computed(() => fieldSpec(condition.value.field).operators)
const invalid = computed(() => props.messages.some((m) => m.severity === 'error'))
</script>

<template>
  <fieldset
    data-testid="condition"
    class="min-w-0 rounded-md border p-3"
    :class="invalid && 'border-destructive'"
    :data-invalid="invalid || undefined"
  >
    <legend class="sr-only">Condition {{ number }}</legend>
    <div class="flex items-start gap-3">
      <div class="grid min-w-0 flex-1 gap-3 @md:grid-cols-2 @3xl:grid-cols-[13rem_13rem_minmax(0,1fr)]">
        <div class="space-y-1">
          <label :for="fieldId" class="block text-xs text-muted-foreground">Field</label>
          <NativeSelect :id="fieldId" v-model="field" data-testid="condition-field">
            <optgroup v-for="group in FIELD_GROUPS" :key="group.label" :label="group.label">
              <option v-for="name in group.fields" :key="name" :value="name">
                {{ FIELD_LABELS[name] }}
              </option>
            </optgroup>
          </NativeSelect>
        </div>
        <div class="space-y-1">
          <label :for="operatorId" class="block text-xs text-muted-foreground">Operator</label>
          <NativeSelect :id="operatorId" v-model="operator" data-testid="condition-operator">
            <option v-for="name in operators" :key="name" :value="name">
              {{ operatorLabel(condition.field, name) }}
            </option>
          </NativeSelect>
        </div>
        <div data-value class="min-w-0 @md:col-span-2 @3xl:col-span-1">
          <ValueEditor
            :field="condition.field"
            :operator="condition.operator"
            :text="condition.text"
            :items="condition.items"
            :invalid="invalid"
            :describedby="messages.length > 0 ? messagesId : undefined"
            @update:text="condition = { ...condition, text: $event }"
            @update:items="condition = { ...condition, items: $event }"
          />
        </div>
      </div>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        class="mt-5 shrink-0"
        data-testid="remove-condition"
        :aria-label="`Remove condition ${number}`"
        @click="emit('remove')"
      >
        <Trash2 class="size-4 text-destructive" aria-hidden="true" />
      </Button>
    </div>
    <div :id="messagesId" aria-live="polite" data-testid="condition-messages">
      <p
        v-for="({ severity, message }, index) in messages"
        :key="index"
        class="mt-2 text-sm wrap-anywhere"
        :class="severity === 'error' && 'text-destructive'"
        :role="urgent && severity === 'error' ? 'alert' : undefined"
      >
        <template v-if="severity === 'warning'">Warning: </template>{{ message }}
      </p>
    </div>
  </fieldset>
</template>
