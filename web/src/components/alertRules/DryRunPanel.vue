<!-- ABOUTME: Estimates, on request, how many recently published CVEs match the rule being edited. -->
<!-- ABOUTME: Its counts are CVEs that match on current data, not a number of notifications. -->

<script setup lang="ts">
import { computed, nextTick, onScopeDispose, ref, shallowRef, useId } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import client from '@/lib/api/client'
import {
  errorsUnder,
  PROBLEM_DRY_RUN_BUSY,
  problemDetail,
  problemType,
  retryAfterSeconds,
  splitFieldErrors,
  type FieldError,
} from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { sameQuery, type RuleQuery } from '@/lib/alertRules/draft'
import { sameWatchlists } from '@/lib/watchlists'
import { formatCalendarDate } from '@/lib/dates'
import { rememberFocus } from '@/lib/focus'
import { useAuthStore } from '@/stores/auth'

type Lookback = components['schemas']['DryRunLookback']

const props = defineProps<{ query: RuleQuery | null; blocked: boolean; watchlistIds: string[] }>()

// The query cannot be previewed: the page shows these messages at their conditions, or with
// none, those it has already.
const emit = defineEmits<{ refused: [errors: FieldError[]] }>()

const auth = useAuthStore()

const headingId = useId()
const windowId = useId()
const daysId = useId()
const daysErrorId = useId()

const lookbackWindow = ref<'7' | '30' | '90' | 'other'>('30')
const otherDays = ref('')
const daysRefused = ref(false)
const pending = ref(false)
const failure = ref('')
const result = shallowRef<{ query: RuleQuery; watchlistIds: string[]; lookback: Lookback } | null>(null)

const days = computed(() => {
  const text = lookbackWindow.value === 'other' ? otherDays.value.trim() : lookbackWindow.value
  const number = /^\d{1,3}$/.test(text) ? Number(text) : 0
  return number >= 1 && number <= 365 ? number : null
})
const daysError = computed(() =>
  daysRefused.value && days.value === null ? 'Enter a whole number from 1 to 365.' : '',
)

const outdated = computed(() => {
  if (!result.value) return false
  const { query, watchlistIds } = result.value
  return !props.query || !sameQuery(props.query, query) || !sameWatchlists(props.watchlistIds, watchlistIds)
})

const formatCount = (count: number) => count.toLocaleString('en-US')

const count = computed(() => {
  const lookback = result.value?.lookback
  return lookback && !lookback.partial ? (lookback.total ?? 0) : null
})
const countRest = computed(() => {
  const period = result.value?.lookback.days === 1 ? 'day' : `${result.value?.lookback.days} days`
  return count.value === 1
    ? `CVE published in the last ${period} matches this rule.`
    : `CVEs published in the last ${period} match this rule.`
})

const severities = computed(() => {
  const by = result.value?.lookback.by_severity
  if (!by) return []
  const { critical, high, medium, low, none, unknown } = by
  return [
    { label: 'Critical', count: critical },
    { label: 'High', count: high },
    { label: 'Medium', count: medium },
    { label: 'Low', count: low },
    { label: 'None', count: none },
    { label: 'Not rated', count: unknown },
  ]
})

const abort = new AbortController()
onScopeDispose(() => abort.abort())

const MAX_WAIT_SECONDS = 10

function retryDelay(response: Response): Promise<void> {
  const seconds = retryAfterSeconds(response) ?? 1
  return new Promise((resolve) => setTimeout(resolve, Math.min(seconds, MAX_WAIT_SECONDS) * 1000))
}

async function run() {
  if (pending.value) return
  if (days.value === null) {
    daysRefused.value = true
    await nextTick()
    document.getElementById(daysId)?.focus()
    return
  }
  daysRefused.value = false
  if (props.blocked || !props.query) {
    emit('refused', [])
    return
  }

  const { query, watchlistIds } = props
  const lookbackDays = days.value
  const orgId = auth.activeOrgId!
  const request = () =>
    client.POST('/orgs/{org_id}/alert-rules/dry-run', {
      params: { path: { org_id: orgId } },
      body: { ...query, watchlist_ids: watchlistIds, lookback_days: lookbackDays },
      signal: abort.signal,
    })

  const returnFocus = rememberFocus()
  pending.value = true
  failure.value = ''
  try {
    let answer = await request()
    if (problemType(answer.error) === PROBLEM_DRY_RUN_BUSY) {
      await retryDelay(answer.response)
      if (abort.signal.aborted) return
      answer = await request()
    }
    if (abort.signal.aborted) return
    result.value = answer.data?.lookback ? { query, watchlistIds, lookback: answer.data.lookback } : null
    if (!result.value) reportFailure(answer.error)
  } catch {
    if (abort.signal.aborted) return
    result.value = null
    failure.value = 'Estimate unavailable. Please try again.'
  }
  pending.value = false
  await returnFocus()
}

function reportFailure(error: unknown) {
  if (problemType(error) === PROBLEM_DRY_RUN_BUSY) {
    failure.value = 'Estimate unavailable: the server is busy. Try again in a moment.'
    return
  }
  const refusals = errorsUnder(error, 'body', ['conditions', 'logic'])
  if (refusals.length > 0) emit('refused', refusals)
  const { rest } = splitFieldErrors(
    error,
    { 'body.conditions': 'query', 'body.logic': 'query' },
    problemDetail(error, 'Please try again.'),
  )
  failure.value = `Estimate unavailable: ${rest.length > 0 ? rest.join('; ') : 'the query has errors.'}`
}
</script>

<template>
  <section :aria-labelledby="headingId" class="space-y-4 rounded-xl border p-4">
    <div>
      <h2 :id="headingId" class="text-lg font-semibold">Preview</h2>
      <p class="text-sm text-muted-foreground">
        Counts the recently published CVEs that match the rule as it is on this page, saved or not.
      </p>
    </div>

    <form class="flex flex-wrap items-end gap-3" novalidate data-testid="preview-form" @submit.prevent="run">
      <div class="space-y-1">
        <label :for="windowId" class="block text-xs text-muted-foreground">Published in the last</label>
        <NativeSelect :id="windowId" v-model="lookbackWindow" class="w-32" data-testid="preview-window">
          <option value="7">7 days</option>
          <option value="30">30 days</option>
          <option value="90">90 days</option>
          <option value="other">Other...</option>
        </NativeSelect>
      </div>
      <div v-if="lookbackWindow === 'other'" class="space-y-1">
        <label :for="daysId" class="block text-xs text-muted-foreground">Days, 1 to 365</label>
        <Input
          :id="daysId"
          v-model="otherDays"
          class="w-24"
          inputmode="numeric"
          autocomplete="off"
          data-testid="preview-days"
          :aria-invalid="daysError !== '' || undefined"
          :aria-describedby="daysErrorId"
        />
      </div>
      <Button type="submit" variant="outline" data-testid="preview-run" :disabled="pending">
        {{ pending ? 'Counting...' : 'Preview' }}
      </Button>
      <p :id="daysErrorId" class="basis-full text-sm text-destructive empty:hidden">{{ daysError }}</p>
    </form>

    <div aria-live="polite" class="space-y-1 text-sm empty:hidden">
      <p v-if="failure" class="break-words" data-testid="preview-summary">{{ failure }}</p>
      <template v-else-if="result">
        <p v-if="count === null" data-testid="preview-summary">This rule is too broad to estimate.</p>
        <p v-else data-testid="preview-summary">
          <strong class="font-semibold">{{ formatCount(count) }}</strong> {{ countRest }}
        </p>
        <p v-if="outdated" class="text-muted-foreground">The rule has changed since this preview.</p>
      </template>
    </div>

    <div v-if="result && !failure && count !== null" class="space-y-4 text-sm" data-testid="preview-details">
      <p class="text-muted-foreground">
        Counted on what is known of each CVE today. CVEs without a publication date are left out.
      </p>
      <dl class="grid grid-cols-[1fr_auto] gap-y-1">
        <template v-for="severity in severities" :key="severity.label">
          <dt>{{ severity.label }}</dt>
          <dd class="text-right tabular-nums">{{ formatCount(severity.count) }}</dd>
        </template>
        <dt class="border-t pt-1">In the CISA KEV catalog</dt>
        <dd class="border-t pt-1 text-right tabular-nums">{{ formatCount(result.lookback.in_cisa_kev ?? 0) }}</dd>
      </dl>
      <div
        v-if="result.lookback.per_week?.length"
        class="max-h-56 overflow-y-auto"
        role="region"
        aria-label="Matching CVEs per week"
        tabindex="0"
      >
        <table class="w-full">
          <caption class="sr-only">Matching CVEs per week</caption>
          <thead class="text-left text-muted-foreground">
            <tr>
              <th scope="col" class="font-medium">Week of</th>
              <th scope="col" class="text-right font-medium">CVEs</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="week in result.lookback.per_week" :key="week.week_start">
              <td>{{ formatCalendarDate(week.week_start) }}</td>
              <td class="text-right tabular-nums">{{ formatCount(week.count) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="result.lookback.samples?.length" class="space-y-1">
        <h3 class="text-muted-foreground">Newest of them (each opens in a new tab)</h3>
        <ul class="flex flex-wrap gap-x-4 gap-y-1">
          <li v-for="cve in result.lookback.samples" :key="cve">
            <RouterLink :to="`/cves/${cve}`" target="_blank" class="underline underline-offset-4">{{ cve }}</RouterLink>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>
