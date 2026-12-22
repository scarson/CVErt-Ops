<!-- ABOUTME: The form that creates an alert rule or edits one, with a preview of what it matches. -->
<!-- ABOUTME: An edit sends only what changed, because the API scans again for any query or watchlists it is sent. -->

<script setup lang="ts">
import { computed, nextTick, onScopeDispose, ref, shallowRef, useId, useTemplateRef } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import DryRunPanel from './DryRunPanel.vue'
import QueryEditor from './QueryEditor.vue'
import WatchlistPicker from './WatchlistPicker.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import client from '@/lib/api/client'
import { errorsUnder, problemDetail, splitFieldErrors, type FieldError } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { sameQuery, type RuleQuery } from '@/lib/alertRules/draft'
import { rememberFocus } from '@/lib/focus'
import { sameWatchlists } from '@/lib/watchlists'
import { useAuthStore } from '@/stores/auth'

type AlertRule = components['schemas']['AlertRuleEntry']

// Read once: the page gives the form the rule's ID as its key.
const props = defineProps<{ rule: AlertRule | null }>()

const FAILED = 'Could not save the rule. Please try again.'

const auth = useAuthStore()
const router = useRouter()

const nameId = useId()
const nameErrorId = useId()
const editor = useTemplateRef('editor')

function storedQuery({ logic, conditions }: AlertRule): RuleQuery {
  return { logic, conditions: Array.isArray(conditions) ? conditions : [] }
}

const stored = props.rule && {
  id: props.rule.id,
  name: props.rule.name,
  status: props.rule.status,
  query: storedQuery(props.rule),
  watchlistIds: props.rule.watchlist_ids,
}
const back = stored ? `/alert-rules/${stored.id}` : '/alert-rules'

const name = ref(stored?.name ?? '')
const watchlistIds = ref<string[]>([...(stored?.watchlistIds ?? [])])
const edited = shallowRef<{ query: RuleQuery | null; blocked: boolean }>({ query: null, blocked: true })

const queryChanged = computed(() => {
  const { query } = edited.value
  return !stored || !query || !sameQuery(query, stored.query)
})
const watchlistsChanged = computed(() => !stored || !sameWatchlists(watchlistIds.value, stored.watchlistIds))
const scansAgain = computed(() => stored?.status === 'active' && (queryChanged.value || watchlistsChanged.value))

// The check reads only whether there are watchlists, and is a request for each change of these.
const checkedWatchlistIds = computed<string[]>((before) => {
  if (watchlistIds.value.length === 0) return []
  return before?.length ? before : watchlistIds.value.slice(0, 1)
})

const nameError = ref('')
const watchlistError = ref('')
const formError = ref('')
const queryErrors = shallowRef<FieldError[]>([])

const saving = ref(false)
let left = false
onScopeDispose(() => (left = true))

function send(enabled: boolean, query: RuleQuery | null) {
  const org_id = auth.activeOrgId!
  if (!stored) {
    return client.POST('/orgs/{org_id}/alert-rules', {
      params: { path: { org_id } },
      body: { name: name.value, ...query!, watchlist_ids: watchlistIds.value, enabled },
    })
  }
  return client.PATCH('/orgs/{org_id}/alert-rules/{id}', {
    params: { path: { org_id, id: stored.id } },
    body: {
      ...(name.value !== stored.name && { name: name.value }),
      ...(queryChanged.value && query),
      ...(watchlistsChanged.value && { watchlist_ids: watchlistIds.value }),
    },
  })
}

// The rule on the server when it was loaded, or when the user was told of a change to it.
let seen = stored && { query: stored.query, watchlistIds: stored.watchlistIds }

// Why the changed query or watchlists should not be sent now, or ''. The API would replace a
// change made elsewhere without a word, so the user is told of each such change once.
function obstacle(current: AlertRule): string {
  if (current.status === 'activating') {
    return 'This rule is being scanned. Nothing was saved: save again when the scan has finished.'
  }
  const now = { query: storedQuery(current), watchlistIds: current.watchlist_ids }
  const before = seen!
  seen = now
  const lost = [
    queryChanged.value &&
      !sameQuery(now.query, before.query) &&
      !sameQuery(now.query, edited.value.query!) &&
      'conditions',
    watchlistsChanged.value &&
      !sameWatchlists(now.watchlistIds, before.watchlistIds) &&
      !sameWatchlists(now.watchlistIds, watchlistIds.value) &&
      'watchlists',
  ].filter((part) => part !== false)
  if (lost.length === 0) return ''
  return `The ${lost.join(' and ')} of this rule were changed elsewhere while you were editing. Nothing was saved. Open the rule in another tab to see that change, or save again to replace it with yours.`
}

// Resolves to the ID of the saved rule, or to null when the form shows why it was not saved.
async function trySave(enabled: boolean): Promise<string | null> {
  if (stored && (queryChanged.value || watchlistsChanged.value)) {
    const params = { path: { org_id: auth.activeOrgId!, id: stored.id } }
    const { data: current, error, response } = await client.GET('/orgs/{org_id}/alert-rules/{id}', { params })
    if (left) return null
    if (current) formError.value = obstacle(current)
    else showRefusal(error, response.status)
    if (!current || formError.value) return null
  }
  const { data, error, response } = await send(enabled, edited.value.query)
  if (data) return data.id
  showRefusal(error, response.status)
  return null
}

// `enabled` is for a new rule: an edit leaves the rule running or not, as it is.
async function save(enabled: boolean) {
  if (saving.value) return
  nameError.value = name.value.trim() === '' ? 'Enter a name.' : ''
  // An unchanged query is not sent, so its errors do not stop a new name.
  const queryBlocked = queryChanged.value && edited.value.blocked
  if (queryBlocked) await editor.value?.focusFirstError()
  if (nameError.value) document.getElementById(nameId)?.focus()
  if (nameError.value || queryBlocked) return

  if (stored && name.value === stored.name && !queryChanged.value && !watchlistsChanged.value) {
    void router.push(back)
    return
  }

  const returnFocus = rememberFocus()
  saving.value = true
  watchlistError.value = ''
  formError.value = ''
  queryErrors.value = []
  try {
    const id = await trySave(enabled)
    if (left) return
    if (id) {
      void router.push(`/alert-rules/${id}`)
      return
    }
  } catch {
    if (left) return
    formError.value = FAILED
  }
  saving.value = false
  await nextTick()
  if (nameError.value) document.getElementById(nameId)?.focus()
  else if (queryErrors.value.length > 0) await editor.value?.focusFirstError()
  else await returnFocus()
}

function showRefusal(error: unknown, status: number) {
  // The other conflict is a change of the query while the rule is being scanned. Both have the
  // same problem type.
  if (status === 409 && problemDetail(error, '').includes('name already exists')) {
    nameError.value = problemDetail(error, FAILED)
    return
  }
  const { fields, rest } = splitFieldErrors(
    error,
    {
      'body.name': 'name',
      'body.watchlist_ids': 'watchlists',
      'body.conditions': 'query',
      'body.logic': 'query',
    },
    FAILED,
  )
  nameError.value = fields.name ?? ''
  watchlistError.value = fields.watchlists ?? ''
  formError.value = rest.join('; ')
  queryErrors.value = errorsUnder(error, 'body', ['conditions', 'logic'])
}

async function showPreviewErrors(errors: FieldError[]) {
  if (errors.length > 0) queryErrors.value = errors
  await nextTick()
  await editor.value?.focusFirstError()
}
</script>

<template>
  <div class="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
    <form novalidate data-testid="rule-form" @submit.prevent="save(false)">
      <fieldset :disabled="saving" class="min-w-0 space-y-8">
        <p v-if="stored?.status === 'activating'" class="text-sm text-muted-foreground">
          This rule is being scanned. Only its name can be changed until the scan has finished.
        </p>

        <div class="space-y-2">
          <label :for="nameId" class="block text-sm font-medium">Name</label>
          <Input
            :id="nameId"
            v-model="name"
            maxlength="255"
            autocomplete="off"
            data-testid="rule-name"
            :aria-invalid="nameError !== '' || undefined"
            :aria-describedby="nameError ? nameErrorId : undefined"
            @update:model-value="nameError = ''"
          />
          <p
            v-if="nameError"
            :id="nameErrorId"
            class="text-sm break-words text-destructive"
            role="alert"
            data-testid="name-error"
          >
            {{ nameError }}
          </p>
        </div>

        <section aria-labelledby="rule-query-heading" class="space-y-3">
          <h2 id="rule-query-heading" class="text-lg font-semibold">Conditions</h2>
          <QueryEditor
            ref="editor"
            :initial="stored?.query ?? null"
            :watchlist-ids="checkedWatchlistIds"
            :submit-errors="queryErrors"
            @change="edited = $event"
          />
        </section>

        <WatchlistPicker v-model="watchlistIds" :error="watchlistError" data-testid="watchlist-section" />

        <div class="space-y-3">
          <p role="status" class="text-sm empty:hidden">
            <template v-if="scansAgain">
              After saving, the existing CVEs will be scanned again. Matches found by that scan send no notification.
            </template>
          </p>
          <p v-if="formError" class="text-sm break-words text-destructive" role="alert" data-testid="form-error">
            {{ formError }}
          </p>
          <div class="flex flex-wrap gap-2">
            <template v-if="stored">
              <Button type="submit" data-testid="save">{{ saving ? 'Saving...' : 'Save' }}</Button>
            </template>
            <template v-else>
              <Button type="button" data-testid="save-active" @click="save(true)">Save and activate</Button>
              <Button type="submit" variant="outline" data-testid="save-draft">Save as draft</Button>
            </template>
            <Button as-child variant="ghost">
              <RouterLink :to="back">Cancel</RouterLink>
            </Button>
          </div>
        </div>
      </fieldset>
    </form>

    <DryRunPanel
      :query="edited.query"
      :blocked="edited.blocked"
      :watchlist-ids="watchlistIds"
      @refused="showPreviewErrors"
    />
  </div>
</template>
