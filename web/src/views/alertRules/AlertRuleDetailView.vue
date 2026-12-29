<!-- ABOUTME: Alert rule page: the rule in words, its activation, its channels and the CVEs it matched. -->
<!-- ABOUTME: While an activation scan runs it loads the rule again until the scan has ended. -->

<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ArrowLeft, Pencil, Trash2 } from 'lucide-vue-next'
import ChannelBindings from '@/components/ChannelBindings.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import PageState from '@/components/PageState.vue'
import RuleMatches from '@/components/alertRules/RuleMatches.vue'
import RuleStatusBadge from '@/components/alertRules/RuleStatusBadge.vue'
import { Button } from '@/components/ui/button'
import WatchlistLinks from '@/components/watchlist/WatchlistLinks.vue'
import { useActivationPolling } from '@/composables/useActivationPolling'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { isUnconfirmed, problemMessage } from '@/lib/api/problems'
import { describeConditions } from '@/lib/alertRules/describe'
import { storedQueryFaults } from '@/lib/alertRules/messages'
import { isRunning, type RuleStatus } from '@/lib/alertRules/status'
import { formatDateTime } from '@/lib/dates'
import { rememberFocus } from '@/lib/focus'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{ id: string }>()

const LIST = '/alert-rules'

const auth = useAuthStore()
const router = useRouter()
const { atLeast } = useOrgRole()
const canEdit = computed(() => atLeast('member'))

function ruleParams() {
  return { path: { org_id: auth.activeOrgId!, id: props.id } }
}

const {
  data: rule,
  status,
  message,
  stale,
  reload,
  refresh,
} = useOrgResource(
  (_orgId, signal) => client.GET('/orgs/{org_id}/alert-rules/{id}', { params: ruleParams(), signal }),
  {
    fallback: 'Failed to load the alert rule. Please try again.',
    onOrgChange: () => {
      void router.push(LIST)
    },
  },
)

watch(
  () => props.id,
  () => {
    dialog.value = null
    actionError.value = ''
    void reload()
  },
)

useActivationPolling(
  computed(() => rule.value?.status),
  refresh,
)

const STATUS_TEXTS: Record<RuleStatus, string> = {
  draft: 'This rule is not running yet.',
  activating: 'Scanning existing CVEs. Matches found by this scan are recorded and send no notification.',
  active: 'This rule is running.',
  error:
    'This rule is not running. Its scan failed, or the server could not evaluate its conditions. Activate it again to retry.',
  disabled: 'This rule is not running.',
}

const conditions = computed(() => describeConditions(rule.value?.conditions))
// The matches name items of the rule's watchlists, so they are loaded again for other ones.
const watchlistsKey = computed(() => [...(rule.value?.watchlist_ids ?? [])].sort().join())
const running = computed(() => rule.value !== null && isRunning(rule.value.status))

const dialog = ref<'disable' | 'delete' | null>(null)
const activating = ref(false)
const actionError = ref('')

let left = false
onScopeDispose(() => (left = true))

// Resolves to null when the rule has the new state, or to the error to show.
async function setEnabled(enabled: boolean): Promise<string | null> {
  const fallback = `Could not ${enabled ? 'activate' : 'disable'} the rule. Please try again.`
  const params = ruleParams()
  // Another rule or organization is on screen, or about to be.
  const elsewhere = () => left || params.path.id !== props.id || params.path.org_id !== auth.activeOrgId
  let failure = fallback
  try {
    const { data, error, response } = await client.PATCH('/orgs/{org_id}/alert-rules/{id}', {
      params,
      body: { enabled },
    })
    if (data) {
      if (elsewhere()) return null
      const mayBePolling = rule.value?.status === 'activating'
      rule.value = data
      // Overtakes a poll that was answered before the change.
      if (mayBePolling) void refresh()
      return null
    }
    const faults = storedQueryFaults(error, 'rule')
    failure = faults
      ? `This rule cannot run as it is saved. ${faults}. Edit the rule to correct it.`
      : problemMessage(error, fallback)
    if (!isUnconfirmed(response)) return failure
  } catch {
    // Without an answer either.
  }
  if (elsewhere()) return null
  // The change may have been made all the same, which the rule says once it is loaded again.
  await refresh()
  if (elsewhere() || !rule.value) return null
  return running.value === enabled ? null : failure
}

async function activate() {
  if (activating.value) return
  const returnFocus = rememberFocus()
  const { id } = props
  activating.value = true
  actionError.value = ''
  const failure = await setEnabled(true)
  activating.value = false
  if (id !== props.id) return
  actionError.value = failure ?? ''
  await returnFocus()
}

function toggle() {
  if (running.value) dialog.value = 'disable'
  else void activate()
}

async function deleteRule(): Promise<string | null> {
  const fallback = 'Could not delete the rule. Please try again.'
  try {
    const { error, response } = await client.DELETE('/orgs/{org_id}/alert-rules/{id}', { params: ruleParams() })
    // A rule that is gone already is what was asked for.
    return response.ok || response.status === 404 ? null : problemMessage(error, fallback)
  } catch {
    return fallback
  }
}

function onDeleted() {
  if (!left) void router.push(LIST)
}
</script>

<template>
  <div class="space-y-6">
    <RouterLink
      :to="LIST"
      class="inline-flex items-center text-sm text-muted-foreground hover:text-foreground"
    >
      <ArrowLeft class="mr-1 size-4" aria-hidden="true" />
      Back to alert rules
    </RouterLink>

    <div class="flex flex-wrap items-start justify-between gap-4">
      <h1 class="min-w-0 text-2xl font-semibold tracking-tight break-words">{{ rule?.name ?? 'Alert Rule' }}</h1>
      <div v-if="rule && canEdit" class="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" data-testid="toggle-rule" :disabled="activating" @click="toggle">
          {{ running ? 'Disable' : activating ? 'Activating...' : 'Activate' }}
        </Button>
        <Button v-if="rule.status !== 'activating'" as-child variant="outline">
          <RouterLink :to="`${LIST}/${rule.id}/edit`" data-testid="edit-rule">
            <Pencil class="mr-1 size-4" aria-hidden="true" />
            Edit
          </RouterLink>
        </Button>
        <Button type="button" variant="outline" data-testid="delete-rule" @click="dialog = 'delete'">
          <Trash2 class="mr-1 size-4 text-destructive" aria-hidden="true" />
          Delete
        </Button>
      </div>
    </div>
    <p v-if="actionError" class="text-sm wrap-anywhere text-destructive" role="alert" data-testid="action-error">
      {{ actionError }}
    </p>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      :back="{ label: 'Back to alert rules', to: LIST }"
      loading-text="Loading the alert rule..."
      @retry="reload"
    >
      <div v-if="rule" class="space-y-8">
        <div class="space-y-2">
          <div role="status" class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <RuleStatusBadge :status="rule.status" />
            <span>{{ STATUS_TEXTS[rule.status] }}</span>
          </div>
          <p v-if="canEdit && rule.status === 'activating'" class="text-sm text-muted-foreground">
            It can be edited when the scan has finished.
          </p>
          <p class="text-sm text-muted-foreground">Last updated {{ formatDateTime(rule.updated_at) }}</p>
        </div>

        <section aria-labelledby="rule-conditions-heading" class="space-y-3" data-testid="rule-conditions">
          <h2 id="rule-conditions-heading" class="text-lg font-semibold">Conditions</h2>
          <p class="text-sm">
            Matches a CVE when
            <template v-if="conditions.length === 1">this is true:</template>
            <template v-else-if="rule.logic === 'or'">any of these is true:</template>
            <template v-else>all of these are true:</template>
          </p>
          <ul class="list-disc space-y-1 pl-5 text-sm">
            <li v-for="(condition, index) in conditions" :key="index" class="break-words">{{ condition }}</li>
          </ul>
        </section>

        <section
          v-if="rule.watchlist_ids.length > 0"
          aria-labelledby="rule-watchlists-heading"
          class="space-y-3"
          data-testid="rule-watchlists"
        >
          <h2 id="rule-watchlists-heading" class="text-lg font-semibold">Watchlists</h2>
          <p class="text-sm">Only CVEs that affect an item of one of these watchlists:</p>
          <WatchlistLinks :ids="rule.watchlist_ids">
            <template #allDeleted>
              No watchlist is left, so this rule matches no CVE until other watchlists are chosen for it, or none.
            </template>
          </WatchlistLinks>
        </section>

        <section aria-labelledby="rule-channels-heading" class="space-y-3">
          <h2 id="rule-channels-heading" class="text-lg font-semibold">Channels</h2>
          <ChannelBindings
            :id="rule.id"
            resource="alert-rules"
            :can-edit="canEdit"
            :empty-warning="
              canEdit
                ? 'This rule notifies nobody until you add a channel.'
                : 'This rule has no channels, so it notifies nobody.'
            "
          />
        </section>

        <section aria-labelledby="rule-matches-heading" class="space-y-3">
          <h2 id="rule-matches-heading" class="text-lg font-semibold">Matches</h2>
          <p v-if="rule.status === 'draft'" class="text-sm text-muted-foreground">
            This rule has not run yet, so it has no matches.
          </p>
          <RuleMatches
            v-else
            :key="watchlistsKey"
            :rule-id="rule.id"
            :rule-status="rule.status"
            :has-watchlists="rule.watchlist_ids.length > 0"
          />
        </section>
      </div>
    </PageState>

    <template v-if="rule">
      <ConfirmDialog
        :open="dialog === 'disable'"
        title="Disable this rule?"
        description="CVEs that start to match while it is disabled send no notification, also after it is activated again."
        confirm-label="Disable"
        pending-label="Disabling..."
        :action="() => setEnabled(false)"
        @update:open="dialog = $event ? 'disable' : null"
      />
      <ConfirmDialog
        :open="dialog === 'delete'"
        title="Delete this rule?"
        :description="
          running
            ? 'Notifications stop. This cannot be undone.'
            : 'This cannot be undone.'
        "
        confirm-label="Delete"
        pending-label="Deleting..."
        :phrase="running ? rule.name : undefined"
        :action="deleteRule"
        @update:open="dialog = $event ? 'delete' : null"
        @done="onDeleted"
      />
    </template>
  </div>
</template>
