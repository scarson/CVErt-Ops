<!-- ABOUTME: Fix status of one CVE per Linux distribution release, grouped by distribution. -->
<!-- ABOUTME: Shows each package's status, fixed version, and fix date with where the date comes from. -->

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { components } from '@/lib/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Loader2 } from 'lucide-vue-next'

type CVEFixStatus = components['schemas']['CVEFixStatus']
type CVEFixStatusRelease = components['schemas']['CVEFixStatusRelease']
type CVEFixStatusPackage = components['schemas']['CVEFixStatusPackage']
type FixStatus = CVEFixStatusPackage['status']
type FixSource = CVEFixStatusPackage['source']

interface DistributionGroup {
  distribution: string
  releases: CVEFixStatusRelease[]
  listsFixesOnly: boolean
}

const props = defineProps<{
  fixStatus: CVEFixStatus | null
  loading: boolean
  failed: boolean
}>()

// Above this many releases the list starts collapsed to a per-distribution summary.
const COLLAPSE_THRESHOLD = 10

const STATUS_LABELS: Record<FixStatus, string> = {
  fixed: 'Fixed',
  fixed_version_unknown: 'Fixed (version unknown)',
  affected_no_fix: 'Affected, no fix',
  not_affected: 'Not affected',
  fix_deferred: 'Fix deferred',
  will_not_fix: 'Will not fix',
  out_of_support: 'Out of support',
  under_investigation: 'Under investigation',
}

const SOURCE_LABELS: Record<FixSource, string> = {
  osv: 'OSV',
  redhat: 'Red Hat',
}

const expanded = ref(false)

// A different CVE starts collapsed again.
watch(
  () => props.fixStatus?.cve_id,
  () => {
    expanded.value = false
  },
)

const releases = computed(() => props.fixStatus?.releases ?? [])
const sourcesUnavailable = computed(() => props.fixStatus?.sources_unavailable ?? [])
const collapsible = computed(() => releases.value.length > COLLAPSE_THRESHOLD)
const showReleases = computed(() => !collapsible.value || expanded.value)

// The API orders releases by distribution, so consecutive releases share a group.
const groups = computed<DistributionGroup[]>(() => {
  const result: DistributionGroup[] = []
  for (const release of releases.value) {
    const last = result.at(-1)
    if (last && last.distribution === release.distribution) {
      last.releases.push(release)
      last.listsFixesOnly ||= release.lists_fixes_only
    } else {
      result.push({
        distribution: release.distribution,
        releases: [release],
        listsFixesOnly: release.lists_fixes_only,
      })
    }
  }
  return result
})

function statusVariant(status: FixStatus): 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'affected_no_fix':
    case 'under_investigation':
    case 'fix_deferred':
      return 'destructive'
    case 'will_not_fix':
    case 'out_of_support':
      return 'outline'
    default:
      return 'secondary'
  }
}

function releaseName(release: CVEFixStatusRelease): string {
  return release.release || release.ecosystem
}

function packageSourceLabel(pkg: CVEFixStatusPackage): string {
  return `${SOURCE_LABELS[pkg.source]}, ${pkg.package_kind} package`
}

// Formats the fix date in UTC: advisory dates are calendar days stored as 00:00 UTC,
// and local formatting would show the previous day in time zones west of UTC.
function formatDate(dateStr: string): string {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    timeZone: 'UTC',
  })
}

function fixedAtLabel(pkg: CVEFixStatusPackage): string {
  if (!pkg.fixed_at) return 'date unknown'
  switch (pkg.fixed_at_source) {
    case 'distribution_advisory':
      return `${formatDate(pkg.fixed_at)} (distribution advisory)`
    case 'first_seen':
      return `${formatDate(pkg.fixed_at)} (first seen by CVErt Ops)`
    default:
      return 'date unknown'
  }
}

function releaseCount(count: number): string {
  return count === 1 ? '1 release' : `${count} releases`
}
</script>

<template>
  <div class="space-y-4">
    <div v-if="loading" class="flex items-center justify-center py-8 text-muted-foreground">
      <Loader2 class="mr-2 size-4 animate-spin" aria-hidden="true" />
      Loading fix status...
    </div>

    <div v-else-if="failed" class="text-sm text-muted-foreground italic">
      Fix status could not be loaded.
    </div>

    <template v-else>
      <p
        v-if="sourcesUnavailable.length > 0"
        data-testid="sources-unavailable"
        class="text-sm text-muted-foreground"
      >
        Data from {{ sourcesUnavailable.map((s) => SOURCE_LABELS[s]).join(' and ') }} could not be
        read for this CVE; entries from that data are not shown.
      </p>

      <div v-if="releases.length === 0" class="text-sm text-muted-foreground italic">
        No distribution fix data for this CVE.
      </div>

      <template v-else>
        <ul v-if="!showReleases" data-testid="fix-status-summary" class="space-y-1 text-sm">
          <li v-for="group in groups" :key="group.distribution">
            <span class="font-medium">{{ group.distribution }}</span
            >:
            {{ releaseCount(group.releases.length) }}
          </li>
        </ul>

        <template v-else>
          <div
            v-for="group in groups"
            :key="group.distribution"
            data-testid="fix-status-distribution"
            class="space-y-3"
          >
            <h3 class="text-base font-semibold">{{ group.distribution }}</h3>
            <p
              v-if="group.listsFixesOnly"
              data-testid="fixes-only-note"
              class="text-xs text-muted-foreground"
            >
              This distribution's data lists fixed packages only; a release or package missing here
              is not evidence that it is unaffected.
            </p>

            <div
              v-for="release in group.releases"
              :key="release.ecosystem"
              data-testid="fix-status-release"
              class="rounded-md border px-4 py-3 text-sm"
            >
              <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span data-testid="release-name" class="font-mono font-medium">
                  {{ releaseName(release) }}
                </span>
                <Badge
                  data-testid="release-status"
                  :variant="statusVariant(release.status)"
                  class="text-xs"
                >
                  {{ STATUS_LABELS[release.status] }}
                </Badge>
                <span
                  v-if="release.days_unfixed != null"
                  data-testid="days-unfixed"
                  class="text-xs text-muted-foreground"
                >
                  not fixed, day {{ release.days_unfixed }}
                </span>
              </div>

              <Table class="mt-2">
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Fixed version</TableHead>
                    <TableHead>Fixed on</TableHead>
                    <TableHead>Advisories</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TableRow
                    v-for="(pkg, idx) in release.packages"
                    :key="idx"
                    data-testid="fix-status-package"
                  >
                    <TableCell data-testid="package-name" class="font-mono">
                      <span v-if="pkg.name">{{ pkg.name }}</span>
                      <span v-else class="font-sans text-muted-foreground italic"
                        >(package not named)</span
                      >
                    </TableCell>
                    <TableCell data-testid="package-source" class="text-muted-foreground">
                      {{ packageSourceLabel(pkg) }}
                    </TableCell>
                    <TableCell data-testid="package-status">{{
                      STATUS_LABELS[pkg.status]
                    }}</TableCell>
                    <TableCell class="font-mono">{{ pkg.fixed_version ?? '' }}</TableCell>
                    <TableCell>
                      <span v-if="pkg.status === 'fixed'" data-testid="fixed-at">
                        {{ fixedAtLabel(pkg) }}
                      </span>
                    </TableCell>
                    <TableCell class="font-mono text-xs">{{
                      pkg.advisory_ids.join(', ')
                    }}</TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </div>
          </div>
        </template>

        <Button
          v-if="collapsible"
          data-testid="fix-status-toggle"
          variant="outline"
          size="sm"
          :aria-expanded="expanded"
          @click="expanded = !expanded"
        >
          {{ expanded ? 'Hide releases' : `Show all ${releases.length} releases` }}
        </Button>
      </template>
    </template>
  </div>
</template>
