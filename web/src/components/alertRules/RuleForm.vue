<!-- ABOUTME: The form that creates an alert rule or edits one, with a preview of what it matches. -->
<!-- ABOUTME: An edit sends only what changed, because the API scans again for any query or watchlists it is sent. -->

<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import DryRunPanel from './DryRunPanel.vue'
import QueryEditor from './QueryEditor.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import WatchlistPicker from '@/components/watchlist/WatchlistPicker.vue'
import type { ApiResult } from '@/composables/useOrgResource'
import { changedElsewhere, refusedWith, trackStored, useQueryForm } from '@/composables/useQueryForm'
import client from '@/lib/api/client'
import {
  PROBLEM_ALERT_RULE_NAME_TAKEN,
  isUnconfirmed,
  maybeCreated,
  problemDetail,
  problemType,
  type FieldError,
} from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import type { RuleQuery } from '@/lib/alertRules/draft'
import { sameWatchlists } from '@/lib/watchlists'
import { useAuthStore } from '@/stores/auth'

type AlertRule = components['schemas']['AlertRuleEntry']

// Read once: the page gives the form the rule's ID as its key.
const props = defineProps<{ rule: AlertRule | null }>()

const LIST = '/alert-rules'
const FAILED = 'Could not save the rule. Please try again.'

const auth = useAuthStore()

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
const back = stored ? `${LIST}/${stored.id}` : LIST

// As the server is known to have them, which decides whether a save sends them. Undefined while a
// save of them may or may not have been made.
const knownWatchlistIds = shallowRef<string[] | undefined>(stored?.watchlistIds ?? [])
const watchlistIds = ref<string[]>([...(stored?.watchlistIds ?? [])])
const watchlistsChanged = computed(
  () => !knownWatchlistIds.value || !sameWatchlists(watchlistIds.value, knownWatchlistIds.value),
)

const editor = useTemplateRef('editor')
const {
  name,
  nameChanged,
  edited,
  queryChanged,
  queryErrors,
  lostParts,
  errors,
  formError,
  busy,
  follow,
  sendChange,
  save,
} = useQueryForm({
  stored,
  form: useTemplateRef('form'),
  editor,
  back,
  queryAt: 'body',
  locations: { 'body.watchlist_ids': 'watchlists' },
  fallback: FAILED,
  otherChanges: () => watchlistsChanged.value,
})

const scansAgain = computed(() => stored?.status === 'active' && (queryChanged.value || watchlistsChanged.value))

// The check reads only whether there are watchlists, and is a request for each change of these.
const checkedWatchlistIds = computed<string[]>((before) => {
  if (watchlistIds.value.length === 0) return []
  return before?.length ? before : watchlistIds.value.slice(0, 1)
})

async function create(org_id: string, enabled: boolean): Promise<ApiResult<AlertRule>> {
  const result = await client.POST('/orgs/{org_id}/alert-rules', {
    params: { path: { org_id } },
    body: { name: name.value, ...edited.value.query!, watchlist_ids: watchlistIds.value, enabled },
  })
  return isUnconfirmed(result.response) ? refusedWith(maybeCreated('rule')) : result
}

const storedWatchlists = trackStored(stored?.watchlistIds ?? [], sameWatchlists)

// Why the changed query or watchlists should not be sent, or ''.
function obstacle(current: AlertRule): string {
  if (current.status === 'activating') {
    return 'This rule is being scanned. Nothing was saved: save again when the scan has finished.'
  }
  const lost = lostParts({ name: current.name, query: storedQuery(current) })
  if (watchlistsChanged.value && storedWatchlists.replaces(current.watchlist_ids, watchlistIds.value)) lost.push('watchlists')
  return lost.length === 0 ? '' : changedElsewhere(lost, 'rule')
}

function followRule(current: AlertRule | null) {
  follow(current && { name: current.name, query: storedQuery(current) })
  if (current && !watchlistsChanged.value) watchlistIds.value = [...current.watchlist_ids]
  if (current || watchlistsChanged.value) knownWatchlistIds.value = current?.watchlist_ids
  if (!current || !watchlistsChanged.value) storedWatchlists.expect(watchlistIds.value)
}

async function change(org_id: string, id: string): Promise<ApiResult<AlertRule>> {
  const params = { path: { org_id, id } }
  const result = await sendChange({
    replaces: queryChanged.value || watchlistsChanged.value,
    read: () => client.GET('/orgs/{org_id}/alert-rules/{id}', { params }),
    obstacle,
    followRecord: followRule,
    request: () =>
      client.PATCH('/orgs/{org_id}/alert-rules/{id}', {
        params,
        body: {
          ...(nameChanged.value && { name: name.value }),
          ...(queryChanged.value && edited.value.query),
          ...(watchlistsChanged.value && { watchlist_ids: watchlistIds.value }),
        },
      }),
  })
  const { error, response } = result
  // The other conflict is a change of the query while the rule is being scanned.
  return response.status === 409 && problemType(error) !== PROBLEM_ALERT_RULE_NAME_TAKEN
    ? refusedWith(problemDetail(error, FAILED))
    : result
}

// `enabled` is for a new rule: an edit leaves the rule running or not, as it is.
function submit(enabled: boolean) {
  const org_id = auth.activeOrgId!
  return save(
    () => (stored ? change(org_id, stored.id) : create(org_id, enabled)),
    (rule) => `${LIST}/${rule.id}`,
  )
}

async function showPreviewErrors(found: FieldError[]) {
  if (found.length > 0) queryErrors.value = found
  await nextTick()
  await editor.value?.focusFirstError()
}
</script>

<template>
  <div class="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
    <form ref="form" novalidate data-testid="rule-form" @submit.prevent="submit(false)">
      <fieldset :disabled="busy" class="min-w-0 space-y-8">
        <p v-if="stored?.status === 'activating'" class="text-sm text-muted-foreground">
          This rule is being scanned. Only its name can be changed until the scan has finished.
        </p>

        <SettingsField v-slot="attributes" label="Name" testid="rule-name" :error="errors.name">
          <Input
            v-bind="attributes"
            v-model="name"
            maxlength="255"
            autocomplete="off"
            @update:model-value="errors = { ...errors, name: undefined }"
          />
        </SettingsField>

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

        <WatchlistPicker v-model="watchlistIds" :error="errors.watchlists" data-testid="watchlist-section">
          <template #hint>
            With watchlists selected, only CVEs that affect an item of one of them match. This applies in addition to
            the conditions, even when any one condition is enough. With none selected, the conditions alone decide.
          </template>
          <template #deleted>
            The deleted watchlists no longer match any CVE. Uncheck them before you preview the rule or save another
            selection.
          </template>
        </WatchlistPicker>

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
              <Button type="submit" data-testid="save">{{ busy ? 'Saving...' : 'Save' }}</Button>
            </template>
            <template v-else>
              <Button type="button" data-testid="save-active" @click="submit(true)">Save and activate</Button>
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
