<!-- ABOUTME: Affected products of one CVE: package ranges, NVD's CPE matches, and the list its CNA or vendor published. -->
<!-- ABOUTME: CPEs that sources only name are kept apart, because some of them are not vulnerable. -->

<script setup lang="ts">
import { computed } from 'vue'
import type { components } from '@/lib/api/schema'
import { safeHref } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'

type AffectedPackage = components['schemas']['AffectedPackageResponse']
type AffectedCPE = components['schemas']['AffectedCPEResponse']
type CPEMatch = components['schemas']['CPEMatchResponse']
type CNAAffected = components['schemas']['CNAAffectedResponse']
type CNAVersion = components['schemas']['CNAVersionResponse']

interface VersionBounds {
  startIncluding?: string
  startExcluding?: string
  endIncluding?: string
  endExcluding?: string
}

const props = defineProps<{
  packages: AffectedPackage[]
  cpeMatches: CPEMatch[]
  cnaAffected: CNAAffected[]
  cpes: AffectedCPE[]
}>()

const noneListed = computed(
  () =>
    props.packages.length === 0 &&
    props.cpeMatches.length === 0 &&
    props.cnaAffected.length === 0,
)

// A CPE 2.3 string whose version field is *; a backslash escapes a colon inside a field.
const ANY_VERSION_CPE = /^cpe:2\.3:[^:]*:(?:\\.|[^:\\])*:(?:\\.|[^:\\])*:\*:/

// NVD repeats a CPE with a different range per release branch.
const rangesByCpe = computed(() => {
  const ranges = new Map<string, string[]>()
  for (const match of props.cpeMatches) {
    const range =
      describeRange({
        startIncluding: match.version_start_including,
        startExcluding: match.version_start_excluding,
        endIncluding: match.version_end_including,
        endExcluding: match.version_end_excluding,
      }) || (ANY_VERSION_CPE.test(match.cpe) ? 'All versions' : '')
    ranges.set(match.cpe, [...(ranges.get(match.cpe) ?? []), ...(range ? [range] : [])])
  }
  return ranges
})

// Returns '' when there are no bounds.
function describeRange(bounds: VersionBounds): string {
  const parts: string[] = []
  if (bounds.startIncluding) parts.push(`from ${bounds.startIncluding}`)
  else if (bounds.startExcluding) parts.push(`after ${bounds.startExcluding}`)
  if (bounds.endExcluding) parts.push(`up to, but not including, ${bounds.endExcluding}`)
  else if (bounds.endIncluding) parts.push(`up to and including ${bounds.endIncluding}`)
  const text = parts.join(' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

// In a CVE record * stands for every version, and as an upper bound for no bound.
function bounded(bound: string | undefined): string | undefined {
  return bound === '*' ? undefined : bound
}

function describeCnaVersion(entry: CNAVersion): string {
  const isRange = !!entry.less_than || !!entry.less_than_or_equal
  const versions = isRange
    ? describeRange({
        startIncluding: bounded(entry.version),
        endExcluding: bounded(entry.less_than),
        endIncluding: bounded(entry.less_than_or_equal),
      }) || 'All versions'
    : describeSingleVersion(entry.version)
  const changes = (entry.changes ?? []).map(
    (change) => `${change.status ?? 'unknown'} from ${change.at ?? 'an unstated version'}`,
  )
  return [versions, ...changes].join('; ')
}

function describeSingleVersion(version: string | undefined): string {
  return version === '*' ? 'All versions' : (version ?? 'Version not stated')
}

function cnaName(entry: CNAAffected): string {
  const product = [entry.vendor, entry.product].filter(Boolean).join(' ')
  return product || entry.package_name || 'Unnamed product'
}

function statusVariant(status: string | undefined): 'destructive' | 'secondary' | 'outline' {
  if (status === 'affected') return 'destructive'
  return status === 'unaffected' ? 'secondary' : 'outline'
}
</script>

<template>
  <div class="space-y-4">
    <div v-if="noneListed" class="text-sm text-muted-foreground italic">
      {{
        cpes.length > 0
          ? 'The sources name products without saying which versions are affected'
          : 'No affected products listed'
      }}
    </div>

    <div v-if="packages.length > 0" class="space-y-2">
      <div
        v-for="(pkg, idx) in packages"
        :key="idx"
        data-testid="affected-package"
        class="rounded-md border px-4 py-3 text-sm"
      >
        <div class="font-mono font-medium wrap-anywhere">{{ pkg.package_name }}</div>
        <div class="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span>Ecosystem: {{ pkg.ecosystem }}</span>
          <span v-if="pkg.introduced">Introduced: {{ pkg.introduced }}</span>
          <span v-if="pkg.fixed">Fixed: {{ pkg.fixed }}</span>
          <span v-if="pkg.last_affected">Last affected: {{ pkg.last_affected }}</span>
          <span v-if="!pkg.introduced && !pkg.fixed && !pkg.last_affected"
            >Affected versions: not stated</span
          >
          <span v-if="pkg.namespace">Namespace: {{ pkg.namespace }}</span>
        </div>
      </div>
    </div>

    <div v-if="rangesByCpe.size > 0" class="space-y-2">
      <h3 class="text-sm font-medium">Affected according to NVD</h3>
      <div
        v-for="[cpe, ranges] in rangesByCpe"
        :key="cpe"
        data-testid="cpe-match"
        class="rounded-md border px-4 py-3 text-sm"
      >
        <div class="font-mono text-xs font-medium wrap-anywhere">{{ cpe }}</div>
        <ul v-if="ranges.length > 0" class="mt-1 space-y-1 text-xs text-muted-foreground">
          <li v-for="(range, idx) in ranges" :key="idx" class="wrap-anywhere">{{ range }}</li>
        </ul>
      </div>
    </div>

    <div v-if="cnaAffected.length > 0" class="space-y-2">
      <h3 class="text-sm font-medium">Published by the CVE Numbering Authority or the vendor</h3>
      <div
        v-for="(entry, idx) in cnaAffected"
        :key="idx"
        data-testid="cna-affected"
        class="rounded-md border px-4 py-3 text-sm"
      >
        <div class="font-medium wrap-anywhere">{{ cnaName(entry) }}</div>
        <div
          v-if="entry.package_name || entry.collection_url"
          class="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs wrap-anywhere text-muted-foreground"
        >
          <span v-if="entry.package_name">Package: {{ entry.package_name }}</span>
          <span v-if="entry.collection_url">
            Collection:
            <a
              v-if="safeHref(entry.collection_url) !== '#'"
              :href="entry.collection_url"
              target="_blank"
              rel="noopener noreferrer"
              class="underline underline-offset-4 hover:text-foreground"
              >{{ entry.collection_url }}</a
            >
            <template v-else>{{ entry.collection_url }}</template>
          </span>
        </div>
        <ul v-if="entry.versions.length > 0" class="mt-2 space-y-1 text-xs">
          <li
            v-for="(version, versionIdx) in entry.versions"
            :key="versionIdx"
            data-testid="cna-version"
            class="flex items-start gap-2"
          >
            <Badge :variant="statusVariant(version.status)" class="text-xs">
              {{ version.status ?? 'unknown' }}
            </Badge>
            <span class="py-0.5 wrap-anywhere">{{ describeCnaVersion(version) }}</span>
          </li>
        </ul>
        <p class="mt-2 text-xs text-muted-foreground">
          {{ entry.versions.length > 0 ? 'All other versions' : 'All versions' }}:
          {{ entry.default_status ?? 'unknown' }}
        </p>
      </div>
    </div>

    <details v-if="cpes.length > 0" data-testid="named-cpes" :open="noneListed" class="text-sm">
      <summary class="cursor-pointer text-muted-foreground">
        All CPEs the sources name ({{ cpes.length }})
      </summary>
      <p class="mt-2 text-xs text-muted-foreground">
        This list can include platforms that are not vulnerable, such as the operating system an
        affected application runs on.
      </p>
      <ul class="mt-2 space-y-1 font-mono text-xs">
        <li v-for="(entry, idx) in cpes" :key="idx" class="wrap-anywhere">{{ entry.cpe }}</li>
      </ul>
    </details>
  </div>
</template>
