<!-- ABOUTME: Edits the query of an alert rule or a saved search, as a list of conditions or as JSON. -->
<!-- ABOUTME: Checks it with the server while it is edited, and tells the page the query and whether errors block saving it. -->

<script setup lang="ts">
import { computed, nextTick, onMounted, ref, shallowRef, useId, useTemplateRef, watch, type Ref } from 'vue'
import { refDebounced } from '@vueuse/core'
import ConditionBuilder from './ConditionBuilder.vue'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import { useQueryValidation } from '@/composables/useQueryValidation'
import { checkQuery } from '@/lib/alertRules/check'
import {
  draftFromQuery,
  emptyCondition,
  isComplete,
  parseQueryText,
  queryFromDraft,
  type EditedQuery,
  type QueryDraft,
  type RuleQuery,
} from '@/lib/alertRules/draft'
import {
  messageAt,
  messageKey,
  missingValues,
  type ConditionMessage,
  type QueryMessage,
} from '@/lib/alertRules/messages'
import type { FieldError } from '@/lib/api/problems'

// `initial` is read once: the page mounts the editor when the record is loaded, and gives it the
// record's ID as its key. `submitErrors` are those of a failed save, located relative to the query.
const props = defineProps<{
  initial: RuleQuery | null
  watchlistIds?: string[]
  submitErrors?: FieldError[]
}>()

// While the query is `blocked`, the page sends nothing and calls focusFirstError.
const emit = defineEmits<{ change: [state: EditedQuery] }>()

type View = 'builder' | 'json'

const jsonId = useId()
const hintId = useId()
const jsonErrorId = useId()
const messagesId = useId()
const root = useTemplateRef('root')

const formatted = (query: RuleQuery) => JSON.stringify(query, null, 2)

// ── The query, in either view ────────────────────────────────────────────────

function openInitial(): { view: View; draft: QueryDraft; text: string } {
  const empty: QueryDraft = { logic: 'and', conditions: [emptyCondition()] }
  if (props.initial === null) return { view: 'builder', draft: empty, text: '' }
  const result = draftFromQuery(props.initial)
  if (result.ok) return { view: 'builder', draft: result.draft, text: '' }
  return { view: 'json', draft: empty, text: formatted(props.initial) }
}

const opened = openInitial()
const view = ref<View>(opened.view)
const draft = shallowRef(opened.draft)
const text = ref(opened.text)
// The text as the draft gave it. While it is unedited the draft is still what it stands for.
let textOfDraft: string | null = null

// The keys of a query's conditions in the draft it was built from.
const keysOf = new WeakMap<RuleQuery, number[]>()

// What the user sees and can change, whichever view it is in.
const content = computed(() =>
  view.value === 'json' && text.value !== textOfDraft
    ? text.value
    : JSON.stringify([draft.value.logic, draft.value.conditions.map((condition) => ({ ...condition, key: 0 }))]),
)
const openedContent = content.value
const touched = computed(() => content.value !== openedContent)

const parsed = computed(() => parseQueryText(text.value))

const query = computed<RuleQuery | null>(() => {
  if (view.value === 'json') return parsed.value.ok ? parsed.value.query : null
  if (!isComplete(draft.value)) return null
  const built = queryFromDraft(draft.value)
  keysOf.set(built, draft.value.conditions.map((condition) => condition.key))
  return built
})

// ── Messages ─────────────────────────────────────────────────────────────────

// What the server is known to refuse in the text. The builder makes no such query. The server is
// asked about the rest once these are gone.
const refusedHere = computed<QueryMessage[]>(() =>
  view.value === 'json' && query.value ? checkQuery(query.value) : [],
)

const NO_IDS: string[] = []
const { errors, warnings, state, checkedQuery } = useQueryValidation(
  computed(() => (refusedHere.value.length > 0 ? null : query.value)),
  computed(() => props.watchlistIds ?? NO_IDS),
)

const submitted = shallowRef<{ query: RuleQuery; errors: QueryMessage[] } | null>(null)
let editedSinceSubmit = false

// Set by an attempt to save or to change the view: messages are then read out at once, until
// the next edit.
const urgent = ref(false)
// The conditions that an attempt to save found unfinished.
const attemptedKeys = shallowRef<ReadonlySet<number>>(new Set())
const attemptedEmpty = ref(false)

watch(
  () => props.submitErrors,
  (list) => {
    submitted.value =
      list && list.length > 0 && query.value ? { query: query.value, errors: list.map(messageAt) } : null
    editedSinceSubmit = false
    if (submitted.value) urgent.value = true
  },
)

watch([query, () => props.watchlistIds], () => (editedSinceSubmit = true))
watch(state, (now) => {
  if (now === 'checked' && editedSinceSubmit) submitted.value = null
})
watch([draft, text], () => (urgent.value = false))

interface Placed extends ConditionMessage {
  index: number
  /** The condition in the builder; null for the query as a whole. */
  key: number | null
}

// The messages that still apply to what is on screen. In the JSON view they keep the index the
// server gave them; in the builder each goes to its condition, wherever that is by now.
function place(source: RuleQuery | null, messages: QueryMessage[], severity: Placed['severity']): Placed[] {
  if (source === null) return []
  return messages.flatMap((message) => {
    if (view.value === 'json') return [{ ...message, severity, key: null }]
    const key = messageKey(message, source, keysOf.get(source) ?? [], draft.value)
    return key === undefined ? [] : [{ ...message, severity, key }]
  })
}

// What is said about the text can change with every key, so it waits for a pause in typing,
// unless it answers an attempt to save or to change the view.
function settled<T extends string | unknown[]>(said: Ref<T>) {
  const later = refDebounced(said, 500)
  return computed(() => (said.value.length === 0 || urgent.value ? said.value : later.value))
}

const checkErrors = computed(() => place(checkedQuery.value, errors.value, 'error'))
const refusedHereShown = settled(refusedHere)
const shown = computed(() => {
  if (refusedHere.value.length > 0) return place(query.value, refusedHereShown.value, 'error')
  return [
    ...(submitted.value ? place(submitted.value.query, submitted.value.errors, 'error') : checkErrors.value),
    ...place(checkedQuery.value, warnings.value, 'warning'),
  ]
})

const conditionMessages = computed(() => {
  const byKey = new Map<number, ConditionMessage[]>()
  const add = (key: number, message: ConditionMessage) =>
    byKey.set(key, [...(byKey.get(key) ?? []), message])
  for (const { key, severity, message } of shown.value) if (key !== null) add(key, { severity, message })
  for (const [key, message] of missingValues(draft.value)) {
    if (attemptedKeys.value.has(key)) add(key, { severity: 'error', message })
  }
  return byKey
})

const queryMessages = computed<ConditionMessage[]>(() => {
  if (view.value === 'json') {
    return shown.value.map(({ index, severity, message }) => ({
      severity,
      message: index < 0 ? message : `Condition ${index + 1}: ${message}`,
    }))
  }
  const missing = attemptedEmpty.value && draft.value.conditions.length === 0
  return [
    ...(missing ? [{ severity: 'error' as const, message: 'Add at least one condition.' }] : []),
    ...shown.value.filter((message) => message.key === null),
  ]
})
const hasQueryError = computed(() => queryMessages.value.some((m) => m.severity === 'error'))

const parseError = computed(() =>
  view.value === 'json' && !parsed.value.ok ? parsed.value.message : '',
)
const jsonError = settled(parseError)

// ── What the page is told ────────────────────────────────────────────────────

// While a changed query waits for its check, the errors of the last one do not block it: saving
// checks it too.
const blocked = computed(
  () =>
    query.value === null ||
    refusedHere.value.length > 0 ||
    (state.value === 'checked' && checkErrors.value.length > 0),
)

function emitState() {
  emit('change', { query: query.value, blocked: blocked.value, touched: touched.value })
}
onMounted(emitState)
watch([query, blocked, touched], emitState)

/** Shows every error, those of unfinished conditions included, and focuses the first. */
async function focusFirstError() {
  attemptedKeys.value = new Set(missingValues(draft.value).keys())
  attemptedEmpty.value = true
  urgent.value = true
  await nextTick()
  const first =
    view.value === 'json'
      ? '[data-testid="query-json"]'
      : draft.value.conditions.length === 0
        ? '[data-testid="add-condition"]'
        : hasQueryError.value
          ? '[data-testid="query-messages"]'
          : '[data-invalid] [data-value] :is(input, select, textarea)'
  root.value?.querySelector<HTMLElement>(first)?.focus()
}
defineExpose({ focusFirstError })

// ── Switching views ──────────────────────────────────────────────────────────

const explainsRefusal = ref(opened.view === 'json')
const refusalReason = computed(() => {
  if (view.value !== 'json' || !explainsRefusal.value || !parsed.value.ok) return ''
  const result = draftFromQuery(parsed.value.query)
  if (result.ok) return ''
  const what = result.index === null ? 'this query' : `condition ${result.index + 1}`
  return `The builder cannot show ${what}: ${result.reason}. You can edit it here.`
})
const refusal = settled(refusalReason)

function openJson() {
  text.value = textOfDraft = formatted(queryFromDraft(draft.value))
  explainsRefusal.value = false
  view.value = 'json'
}

function openBuilder() {
  if (text.value !== textOfDraft) {
    if (!parsed.value.ok) {
      urgent.value = true
      return
    }
    const result = draftFromQuery(parsed.value.query)
    if (!result.ok) {
      explainsRefusal.value = true
      urgent.value = true
      return
    }
    draft.value = result.draft
  }
  view.value = 'builder'
}

function switchView(next: string | number) {
  if (next === view.value) return
  if (next === 'json') openJson()
  else openBuilder()
}
</script>

<template>
  <div ref="root">
    <Tabs :model-value="view" @update:model-value="switchView">
      <TabsList aria-label="Ways to edit the query">
        <TabsTrigger value="builder" data-testid="tab-builder">Builder</TabsTrigger>
        <TabsTrigger value="json" data-testid="tab-json">JSON</TabsTrigger>
      </TabsList>

      <div aria-live="polite">
        <p
          v-if="refusal"
          class="rounded-md border p-3 text-sm break-words"
          data-testid="builder-refusal"
        >
          {{ refusal }}
        </p>
        <p v-if="state === 'failed'" class="text-sm text-muted-foreground" data-testid="check-failed">
          The query could not be checked just now. You can still save it: saving checks it too.
        </p>
        <div
          :id="messagesId"
          tabindex="-1"
          :class="queryMessages.length > 0 && 'p-2'"
          class="space-y-1 rounded-md text-sm outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
          data-testid="query-messages"
        >
          <p
            v-for="({ severity, message }, index) in queryMessages"
            :key="index"
            class="break-words"
            :class="severity === 'error' && 'text-destructive'"
            :role="urgent && severity === 'error' ? 'alert' : undefined"
          >
            <template v-if="severity === 'warning'">Warning: </template>{{ message }}
          </p>
        </div>
      </div>

      <TabsContent value="builder" tabindex="-1">
        <ConditionBuilder v-model="draft" :messages="conditionMessages" :urgent="urgent" />
      </TabsContent>

      <TabsContent value="json" tabindex="-1" class="space-y-2">
        <label :for="jsonId" class="block text-sm">Query as JSON</label>
        <Textarea
          :id="jsonId"
          v-model="text"
          class="min-h-64 font-mono"
          rows="14"
          spellcheck="false"
          autocomplete="off"
          data-testid="query-json"
          :aria-invalid="parseError !== '' || refusedHere.length > 0 || hasQueryError || undefined"
          :aria-describedby="`${hintId} ${jsonErrorId} ${messagesId}`"
        />
        <p :id="hintId" class="text-xs text-muted-foreground">
          An object with "logic" ("and" or "or") and "conditions", as the API takes it.
        </p>
        <p
          :id="jsonErrorId"
          aria-live="polite"
          :role="urgent && jsonError ? 'alert' : undefined"
          class="text-sm break-words text-destructive"
          data-testid="json-error"
        >
          {{ jsonError }}
        </p>
      </TabsContent>
    </Tabs>
  </div>
</template>
