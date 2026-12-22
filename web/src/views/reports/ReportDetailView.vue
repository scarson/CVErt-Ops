<!-- ABOUTME: Page of one scheduled report: its settings, its runs, its watchlists and the channels it is sent to. -->
<!-- ABOUTME: Members can edit, pause, resume and delete it. -->

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ArrowLeft, Pencil, Trash2 } from 'lucide-vue-next'
import ChannelBindings from '@/components/ChannelBindings.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import PageState from '@/components/PageState.vue'
import ReportFormDialog from '@/components/reports/ReportFormDialog.vue'
import ReportStatusBadge from '@/components/reports/ReportStatusBadge.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import WatchlistLinks from '@/components/watchlist/WatchlistLinks.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { isUnconfirmed, problemMessage } from '@/lib/api/problems'
import { formatDateTime } from '@/lib/dates'
import { rememberFocus } from '@/lib/focus'
import {
  coveredSince,
  FAILURE_LABELS,
  failureText,
  nextRunText,
  scheduleText,
  SEVERITY_LABELS,
  type Report,
} from '@/lib/reports'

const props = defineProps<{ id: string }>()

const LIST = '/reports'

const router = useRouter()
const { atLeast } = useOrgRole()
const canEdit = computed(() => atLeast('member'))

const {
  data: report,
  status,
  message,
  stale,
  reload,
  refresh,
} = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/reports/{id}', {
      params: { path: { org_id: orgId, id: props.id } },
      signal,
    }),
  {
    fallback: 'Failed to load the report. Please try again.',
    onOrgChange: () => {
      closeDialogs()
      void router.push(LIST)
    },
  },
)

const editOpen = ref(false)
const deleteOpen = ref(false)
const toggling = ref(false)
// What the last change did, and why the last one from a button failed.
const outcome = ref('')
const actionError = ref('')

// Without its text, an equal outcome of the next change is announced too.
function openEdit() {
  outcome.value = ''
  actionError.value = ''
  editOpen.value = true
}

function closeDialogs() {
  editOpen.value = false
  deleteOpen.value = false
}

watch(
  () => props.id,
  () => {
    closeDialogs()
    outcome.value = ''
    actionError.value = ''
    void reload()
  },
)

// Shows a report after a change, with the next run if it is another than before.
function showChange(before: Report, changed: Report, text: string) {
  const nextRun = nextRunText(changed)
  const moved = changed.status === 'active' && nextRun !== nextRunText(before)
  outcome.value = moved ? `${text} Next run: ${nextRun}.` : text
  actionError.value = ''
  report.value = changed
}

function onSaved(saved: Report) {
  if (report.value) showChange(report.value, saved, 'Report saved.')
  editOpen.value = false
}

// Resolves to null when the report has the status, or to the error to show.
async function setStatus(before: Report, active: boolean): Promise<string | null> {
  const { org_id, id } = before
  const wanted = active ? 'active' : 'paused'
  const done = active ? 'Report resumed.' : 'Report paused.'
  const fallback = `Could not ${active ? 'resume' : 'pause'} the report. Please try again.`
  let failure = fallback
  try {
    const { data, error, response } = await client.PATCH('/orgs/{org_id}/reports/{id}', {
      params: { path: { org_id, id } },
      body: { status: wanted },
    })
    // Another report is on screen, or none.
    if (report.value?.id !== id) return null
    if (data) {
      showChange(before, data, done)
      return null
    }
    if (response.status === 404) return 'This report no longer exists.'
    failure = problemMessage(error, fallback)
    if (!isUnconfirmed(response)) return failure
  } catch {
    if (report.value?.id !== id) return null
  }
  // The change may have been made all the same, which the report says once it is loaded again.
  await refresh()
  const latest = report.value
  if (latest?.id !== id) return null
  if (latest.status !== wanted) return failure
  showChange(before, latest, done)
  return null
}

async function toggle() {
  if (toggling.value || !report.value) return
  const returnFocus = rememberFocus()
  toggling.value = true
  outcome.value = ''
  actionError.value = ''
  const failure = await setStatus(report.value, report.value.status === 'paused')
  toggling.value = false
  if (failure) actionError.value = failure
  await returnFocus()
}

async function deleteReport(): Promise<string | null> {
  if (!report.value) return null
  const fallback = 'Could not delete the report. Please try again.'
  try {
    const { error, response } = await client.DELETE('/orgs/{org_id}/reports/{id}', {
      params: { path: { org_id: report.value.org_id, id: report.value.id } },
    })
    // A report that is gone already is what was asked for.
    return response.ok || response.status === 404 ? null : problemMessage(error, fallback)
  } catch {
    return fallback
  }
}
</script>

<template>
  <div class="space-y-6">
    <RouterLink
      :to="LIST"
      class="inline-flex items-center text-sm text-muted-foreground hover:text-foreground"
    >
      <ArrowLeft class="mr-1 size-4" aria-hidden="true" />
      Back to reports
    </RouterLink>

    <div class="space-y-2">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <h1 class="min-w-0 text-2xl font-semibold tracking-tight break-words">{{ report?.name ?? 'Report' }}</h1>
        <div v-if="report && canEdit" class="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" data-testid="toggle-report" :disabled="toggling" @click="toggle">
            <template v-if="report.status === 'paused'">{{ toggling ? 'Resuming...' : 'Resume' }}</template>
            <template v-else>{{ toggling ? 'Pausing...' : 'Pause' }}</template>
          </Button>
          <Button type="button" variant="outline" data-testid="edit-report" :disabled="toggling" @click="openEdit">
            <Pencil class="mr-1 size-4" aria-hidden="true" />
            Edit
          </Button>
          <Button type="button" variant="outline" data-testid="delete-report" :disabled="toggling" @click="deleteOpen = true">
            <Trash2 class="mr-1 size-4 text-destructive" aria-hidden="true" />
            Delete
          </Button>
        </div>
      </div>
      <!-- An open dialog hides the page from screen readers, except what has aria-live. -->
      <p
        role="status"
        aria-live="polite"
        class="text-sm"
        :class="{ 'sr-only': !outcome }"
        data-testid="report-status"
      >
        {{ outcome }}
      </p>
      <p v-if="actionError" class="text-sm break-words text-destructive" role="alert" data-testid="action-error">
        {{ actionError }}
      </p>
    </div>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      loading-text="Loading report..."
      :back="{ label: 'Go to reports', to: LIST }"
      @retry="reload"
    >
      <div v-if="report" :key="report.id" class="space-y-8">
        <section aria-labelledby="report-settings-heading" class="space-y-3">
          <h2 id="report-settings-heading" class="text-lg font-semibold">Settings</h2>
          <dl class="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[10rem_1fr] sm:gap-y-3 [&>dd]:mb-2 sm:[&>dd]:mb-0">
            <dt class="text-muted-foreground">Status</dt>
            <dd><ReportStatusBadge :status="report.status" /></dd>
            <dt class="text-muted-foreground">Schedule</dt>
            <dd class="min-w-0 break-words">{{ scheduleText(report) }}</dd>
            <dt class="text-muted-foreground">Next run</dt>
            <dd>{{ nextRunText(report) }}</dd>
            <dt class="text-muted-foreground">Last run</dt>
            <dd>{{ report.last_run_at ? formatDateTime(report.last_run_at, report.timezone) : 'Never' }}</dd>
            <template v-if="report.last_failure">
              <dt class="text-muted-foreground">Last failure</dt>
              <dd class="min-w-0 space-y-1" data-testid="report-failure">
                <p class="flex flex-wrap items-center gap-2">
                  {{ formatDateTime(report.last_failure.at, report.timezone) }}
                  <Badge variant="destructive">Run failed</Badge>
                </p>
                <p>{{ FAILURE_LABELS[report.last_failure.cause] }} {{ failureText(report) }}</p>
              </dd>
            </template>
            <dt class="text-muted-foreground">Severity</dt>
            <dd>{{ SEVERITY_LABELS[report.severity_threshold ?? ''] }}</dd>
            <dt class="text-muted-foreground">Empty digest</dt>
            <dd>{{ report.send_on_empty ? 'Sent' : 'Not sent' }}</dd>
          </dl>
        </section>

        <section
          aria-labelledby="report-watchlists-heading"
          class="space-y-3"
          data-testid="report-watchlists-section"
        >
          <h2 id="report-watchlists-heading" class="text-lg font-semibold">Watchlists</h2>
          <p v-if="report.watchlist_ids.length === 0" class="text-sm">Digests of this report cover all CVEs.</p>
          <template v-else>
            <p class="text-sm">Digests of this report list only CVEs that affect an item of one of these watchlists:</p>
            <WatchlistLinks :ids="report.watchlist_ids">
              <template #allDeleted>
                No watchlist is left, so no CVE can match this report until other watchlists are chosen for it, or none.
                Until then, {{ report.send_on_empty ? 'its digests only say so' : 'it sends nothing' }}.
              </template>
            </WatchlistLinks>
            <p class="text-sm text-muted-foreground">
              Adding an item to a watchlist does not list CVEs that did not change since {{ coveredSince(report) }}.
            </p>
          </template>
        </section>

        <section aria-labelledby="report-channels-heading" class="space-y-3">
          <h2 id="report-channels-heading" class="text-lg font-semibold">Channels</h2>
          <ChannelBindings
            :id="report.id"
            resource="reports"
            :can-edit="canEdit"
            :empty-warning="
              canEdit
                ? 'This report is sent to nobody until you add a channel.'
                : 'This report has no channels, so it is sent to nobody.'
            "
          />
        </section>
      </div>
    </PageState>

    <template v-if="report">
      <ReportFormDialog
        :key="report.id"
        v-model:open="editOpen"
        :org-id="report.org_id"
        :report="report"
        @saved="onSaved"
        @outdated="refresh"
      />
      <ConfirmDialog
        v-model:open="deleteOpen"
        title="Delete this report?"
        description="Its digests stop. This cannot be undone."
        confirm-label="Delete"
        pending-label="Deleting..."
        :action="deleteReport"
        @done="router.push(LIST)"
      />
    </template>
  </div>
</template>
