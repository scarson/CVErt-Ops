<!-- ABOUTME: Form that creates a scheduled report, or changes the one it is given. -->
<!-- ABOUTME: A change sends only the fields that differ, so that a new name leaves the next run as it is planned. -->

<script setup lang="ts">
import { computed, onScopeDispose, reactive, useId, useTemplateRef, watch } from 'vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import WatchlistPicker from '@/components/watchlist/WatchlistPicker.vue'
import { useFormSave } from '@/composables/useFormSave'
import { changedElsewhere, refusedWith, trackStored } from '@/composables/useQueryForm'
import { mayLoseChanges, useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import { isUnconfirmed, maybeCreated } from '@/lib/api/problems'
import {
  changedFields,
  createBody,
  FREQUENCY_LABELS,
  patchBody,
  reportDraft,
  SEVERITY_LABELS,
  WEEKDAY_LABELS,
  type Report,
} from '@/lib/reports'
import { timeZoneOptions } from '@/lib/timeZones'
import { sameWatchlists } from '@/lib/watchlists'

const props = defineProps<{
  orgId: string
  /** The report to change. Without it, the form creates one. */
  report?: Report
}>()

const emit = defineEmits<{
  /** With the server's answer. */
  saved: [report: Report]
  cancel: []
  /** The page may show old values: no answer came back, or the report was changed elsewhere. */
  outdated: []
}>()

/** True while a request is running, when what holds the form must not close it. */
const running = defineModel<boolean>('saving', { default: false })

const fallback = `Could not ${props.report ? 'save' : 'create'} the report. Please try again.`

const { saving, errors, summary, show, save, focusError } = useFormSave({
  form: useTemplateRef<HTMLFormElement>('form'),
  locations: {
    'body.name': 'name',
    'body.frequency': 'frequency',
    'body.weekday': 'weekday',
    'body.scheduled_time': 'time',
    'body.timezone': 'timezone',
    'body.severity_threshold': 'severity',
    'body.watchlist_ids': 'watchlists',
  },
  fallback,
  conflict: 'name',
})
watch(saving, (value) => (running.value = value))

const sendOnEmptyId = useId()

// The values the server is known to have, which decide what a change sends.
const stored = reactive(reportDraft(props.report))
const draft = reactive({ ...stored })
const { release } = useUnsavedChanges(() => Object.keys(patchBody(stored, draft)).length > 0)

// A report that is loaded again while the form is open may already have what was sent. Only what
// still differs is sent the next time, and what the user did not edit follows the server.
function follow(report?: Report) {
  const latest = reportDraft(report)
  const edited = changedFields(stored, draft)
  // The day shown with another frequency was chosen with it.
  if (edited.includes('frequency')) edited.push('weekday')
  const kept = Object.fromEntries(edited.map((key) => [key, draft[key]]))
  Object.assign(stored, latest)
  Object.assign(draft, latest, kept)
  // Watchlists that the form shows are no change the user has yet to hear of.
  if (sameWatchlists(stored.watchlistIds, draft.watchlistIds)) replacesWatchlists(stored.watchlistIds, draft.watchlistIds)
}
watch(() => props.report, follow)

const replacesWatchlists = trackStored(stored.watchlistIds, sameWatchlists)
const widensToAll = computed(() => stored.watchlistIds.length > 0 && draft.watchlistIds.length === 0)

const zones = computed(() => timeZoneOptions(stored.timezone))
// A stored time with seconds keeps them in view, and they can be edited.
const timeStep = computed(() => (stored.time.length > 5 ? 1 : undefined))

function missingFields() {
  return {
    ...(draft.name.trim() === '' && { name: 'Enter a name.' }),
    ...(draft.time === '' && { time: 'Enter a time.' }),
  }
}

let left = false
onScopeDispose(() => (left = true))

// Sends the change. One of the watchlists replaces them all, which the API does without a word about
// a change made meanwhile, so the report is read first.
async function sendChange(id: string, body: ReturnType<typeof patchBody>) {
  const params = { path: { org_id: props.orgId, id } }
  if (body.watchlist_ids) {
    const current = await client.GET('/orgs/{org_id}/reports/{id}', { params })
    if (left) return refusedWith('')
    if (!current.data) return current
    if (replacesWatchlists(current.data.watchlist_ids, body.watchlist_ids)) {
      // The next save is a change of these, so that selecting the earlier ones again is one too.
      follow(current.data)
      return refusedWith(changedElsewhere(['watchlists'], 'report'))
    }
  }
  return client.PATCH('/orgs/{org_id}/reports/{id}', { params, body })
}

async function submit() {
  if (saving.value) return
  const missing = missingFields()
  show(missing)
  if (Object.keys(missing).length > 0) {
    await focusError()
    return
  }
  const change = patchBody(stored, draft)
  if (props.report && Object.keys(change).length === 0) {
    emit('cancel')
    return
  }

  let status = 0
  let answered = false
  const report = await save(async () => {
    const result = await (props.report
      ? sendChange(props.report.id, change)
      : client.POST('/orgs/{org_id}/reports', {
          params: { path: { org_id: props.orgId } },
          body: createBody(draft),
        }))
    status = result.response.status
    answered = !isUnconfirmed(result.response)
    return result
  })
  if (report) {
    release()
    emit('saved', report)
    return
  }

  if (!answered) {
    if (!props.report) show({}, maybeCreated('report'))
    emit('outdated')
  } else if (status === 404) {
    show({}, 'This report no longer exists.')
  } else if (props.report && errors.value.weekday && !change.frequency) {
    // A weekday alone is refused only for a daily report, and would be each time it is sent.
    stored.frequency = 'daily'
    show({ weekday: 'This report was changed to daily elsewhere. Save again to make it weekly.' })
    emit('outdated')
  }
  await focusError()
}

async function cancel() {
  if (await mayLoseChanges()) emit('cancel')
}
</script>

<template>
  <form ref="form" class="space-y-4" novalidate @submit.prevent="submit">
    <SettingsField v-slot="field" label="Name" testid="report-name" :error="errors.name">
      <Input
        v-bind="field"
        v-model="draft.name"
        maxlength="255"
        autocomplete="off"
        required
        :disabled="saving"
      />
    </SettingsField>

    <div class="grid gap-4 sm:grid-cols-2">
      <SettingsField v-slot="field" label="Frequency" testid="report-frequency" :error="errors.frequency">
        <NativeSelect v-bind="field" v-model="draft.frequency" :disabled="saving">
          <option v-for="(label, value) in FREQUENCY_LABELS" :key="value" :value="value">{{ label }}</option>
        </NativeSelect>
      </SettingsField>
      <SettingsField
        v-if="draft.frequency === 'weekly'"
        v-slot="field"
        label="Day"
        testid="report-weekday"
        :error="errors.weekday"
      >
        <NativeSelect v-bind="field" v-model="draft.weekday" :disabled="saving">
          <option v-for="(label, value) in WEEKDAY_LABELS" :key="value" :value="value">{{ label }}</option>
        </NativeSelect>
      </SettingsField>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
      <SettingsField v-slot="field" label="Time" testid="report-time" :error="errors.time">
        <Input v-bind="field" v-model="draft.time" type="time" required :step="timeStep" :disabled="saving" />
      </SettingsField>
      <SettingsField v-slot="field" label="Time zone" testid="report-timezone" :error="errors.timezone">
        <NativeSelect v-bind="field" v-model="draft.timezone" :disabled="saving">
          <option v-for="zone in zones" :key="zone" :value="zone">{{ zone }}</option>
        </NativeSelect>
      </SettingsField>
    </div>

    <SettingsField
      v-slot="field"
      label="Severity"
      testid="report-severity"
      hint="A minimum also leaves out CVEs that have no severity yet."
      :error="errors.severity"
    >
      <NativeSelect v-bind="field" v-model="draft.severity" :disabled="saving">
        <option v-for="(label, value) in SEVERITY_LABELS" :key="value" :value="value">{{ label }}</option>
      </NativeSelect>
    </SettingsField>

    <div class="space-y-2">
      <WatchlistPicker
        v-model="draft.watchlistIds"
        compact
        :error="errors.watchlists"
        :disabled="saving"
        data-testid="report-watchlists"
      >
        <template #hint>
          With watchlists selected, the report covers only CVEs that affect an item of one of them. With none selected,
          it covers all CVEs. Adding an item to a watchlist does not list CVEs that did not change since the last run.
        </template>
        <template #deleted>
          The deleted watchlists no longer match any CVE. Uncheck them before you save another selection.
        </template>
      </WatchlistPicker>
      <p role="status" class="text-sm font-medium" data-testid="report-covers-all">
        <template v-if="widensToAll">No watchlist is selected. Digests will cover all CVEs.</template>
      </p>
    </div>

    <div class="flex items-center gap-2 text-sm">
      <input
        :id="sendOnEmptyId"
        v-model="draft.sendOnEmpty"
        type="checkbox"
        class="size-4 shrink-0 accent-primary"
        data-testid="report-send-on-empty"
        :disabled="saving"
      />
      <label :for="sendOnEmptyId">Send even when there is nothing to report</label>
    </div>

    <p v-if="summary" class="text-sm text-destructive" role="alert" data-testid="form-error">{{ summary }}</p>

    <div class="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
      <Button
        type="button"
        variant="outline"
        data-testid="cancel-report"
        :disabled="saving"
        @click="cancel"
      >
        Cancel
      </Button>
      <Button type="submit" data-testid="save-report" :disabled="saving">
        <template v-if="report">{{ saving ? 'Saving...' : 'Save' }}</template>
        <template v-else>{{ saving ? 'Creating...' : 'Create' }}</template>
      </Button>
    </div>
  </form>
</template>
