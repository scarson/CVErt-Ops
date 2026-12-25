<!-- ABOUTME: Edits a query as a list of conditions, all or any of which must hold. -->
<!-- ABOUTME: Moves keyboard focus and announces the change when a condition is added or removed. -->

<script setup lang="ts">
import { nextTick, ref, useId, useTemplateRef } from 'vue'
import { Plus } from 'lucide-vue-next'
import ConditionRow from './ConditionRow.vue'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import { emptyCondition, type ConditionDraft, type QueryDraft } from '@/lib/alertRules/draft'
import type { ConditionMessage } from '@/lib/alertRules/messages'
import { MAX_CONDITIONS } from '@/lib/alertRules/vocabulary.gen'

defineProps<{
  /** The messages about each condition, by its key. */
  messages: ReadonlyMap<number, readonly ConditionMessage[]>
  /** The messages follow an attempt to save, so they are read out at once. */
  urgent?: boolean
}>()

const draft = defineModel<QueryDraft>({ required: true })

const NO_MESSAGES: readonly ConditionMessage[] = []

const logicId = useId()
const root = useTemplateRef('root')
const status = ref('')

function setConditions(conditions: ConditionDraft[]) {
  draft.value = { ...draft.value, conditions }
}

function replace(index: number, condition: ConditionDraft) {
  setConditions(draft.value.conditions.map((c, i) => (i === index ? condition : c)))
}

function controls(testid: string): NodeListOf<HTMLElement> {
  return root.value!.querySelectorAll<HTMLElement>(`[data-testid="${testid}"]`)
}

async function add() {
  const conditions = [...draft.value.conditions, emptyCondition()]
  setConditions(conditions)
  status.value = `Condition ${conditions.length} added`
  await nextTick()
  const fields = controls('condition-field')
  fields[fields.length - 1]?.focus()
}

async function remove(index: number) {
  const conditions = draft.value.conditions.filter((_, i) => i !== index)
  setConditions(conditions)
  // The count makes two removals at the same place differ, so that both are read out.
  status.value = `Condition ${index + 1} removed, ${conditions.length} left`
  await nextTick()
  const buttons = controls('remove-condition')
  const next = buttons[Math.min(index, buttons.length - 1)] ?? controls('add-condition')[0]
  next?.focus()
}
</script>

<template>
  <div ref="root" class="@container space-y-3">
    <div class="flex flex-wrap items-center gap-2 text-sm">
      <label :for="logicId">Match</label>
      <NativeSelect
        :id="logicId"
        :model-value="draft.logic"
        class="w-20"
        data-testid="query-logic"
        aria-label="Match all or any of these conditions"
        @update:model-value="draft = { ...draft, logic: $event === 'or' ? 'or' : 'and' }"
      >
        <option value="and">all</option>
        <option value="or">any</option>
      </NativeSelect>
      <span>of these conditions</span>
    </div>

    <ConditionRow
      v-for="(condition, index) in draft.conditions"
      :key="condition.key"
      :model-value="condition"
      :number="index + 1"
      :messages="messages.get(condition.key) ?? NO_MESSAGES"
      :urgent="urgent"
      @update:model-value="replace(index, $event)"
      @remove="remove(index)"
    />

    <div class="flex flex-wrap items-center gap-3">
      <Button
        type="button"
        variant="outline"
        size="sm"
        data-testid="add-condition"
        :disabled="draft.conditions.length >= MAX_CONDITIONS"
        @click="add"
      >
        <Plus class="mr-1 size-4" aria-hidden="true" />
        Add condition
      </Button>
      <p v-if="draft.conditions.length >= MAX_CONDITIONS" class="text-sm text-muted-foreground">
        A query holds at most {{ MAX_CONDITIONS }} conditions.
      </p>
    </div>
    <p class="sr-only" aria-live="polite" data-testid="condition-status">{{ status }}</p>
  </div>
</template>
