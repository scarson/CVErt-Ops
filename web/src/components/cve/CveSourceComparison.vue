<!-- ABOUTME: Tabbed view showing per-source normalized data for cross-source comparison. -->
<!-- ABOUTME: Each tab displays one feed source's metadata and normalized JSON payload. -->

<script setup lang="ts">
import { computed } from 'vue'
import type { components } from '@/lib/api/schema'
import { safeHref } from '@/lib/utils'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Loader2 } from 'lucide-vue-next'

type CVESourceResponse = components['schemas']['CVESourceResponse']

const props = defineProps<{
  sources: CVESourceResponse[]
  loading: boolean
  failed: boolean
}>()

const KNOWN_UPPERCASE = new Set(['nvd', 'mitre', 'ghsa', 'osv', 'kev', 'epss'])

function formatSourceName(name: string): string {
  if (KNOWN_UPPERCASE.has(name.toLowerCase())) {
    return name.toUpperCase()
  }
  return name.charAt(0).toUpperCase() + name.slice(1)
}

function formatDate(dateStr: string | undefined): string {
  if (!dateStr) return '\u2014'
  const date = new Date(dateStr)
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function extractHostname(url: string | undefined): string {
  if (!url) return ''
  try {
    return new URL(url).hostname
  } catch {
    return url
  }
}

function formatJson(data: unknown): string {
  if (data == null) return '{}'
  return JSON.stringify(data, null, 2)
}

function sourceTabValue(source: CVESourceResponse): string {
  return `${source.source_name}:${source.source_id ?? ''}`
}

function sourceTabLabel(source: CVESourceResponse): string {
  const name = formatSourceName(source.source_name)
  const repeated = props.sources.filter((s) => s.source_name === source.source_name).length > 1
  return repeated && source.source_id ? `${name} ${source.source_id}` : name
}

const defaultTab = computed(() =>
  props.sources.length > 0 ? sourceTabValue(props.sources[0]!) : '',
)
</script>

<template>
  <div>
    <div v-if="loading" class="flex items-center justify-center py-8 text-muted-foreground">
      <Loader2 class="mr-2 size-4 animate-spin" aria-hidden="true" />
      Loading sources...
    </div>

    <div v-else-if="failed" class="text-sm text-muted-foreground italic">
      Source data could not be loaded.
    </div>

    <div
      v-else-if="sources.length === 0"
      class="py-8 text-center text-sm text-muted-foreground"
    >
      No source data available
    </div>

    <Tabs v-else :default-value="defaultTab">
      <!-- A CVE can have a dozen advisories, whose tabs wrap instead of widening the page. -->
      <TabsList class="h-auto max-w-full flex-wrap justify-start">
        <TabsTrigger
          v-for="source in sources"
          :key="sourceTabValue(source)"
          :value="sourceTabValue(source)"
          class="max-w-full flex-none wrap-anywhere whitespace-normal"
        >
          {{ sourceTabLabel(source) }}
        </TabsTrigger>
      </TabsList>

      <TabsContent
        v-for="source in sources"
        :key="sourceTabValue(source)"
        :value="sourceTabValue(source)"
        class="mt-4 space-y-4"
      >
        <div class="flex flex-wrap gap-x-6 gap-y-1 text-sm text-muted-foreground">
          <span v-if="source.source_url">
            Source:
            <a
              :href="safeHref(source.source_url ?? '')"
              target="_blank"
              rel="noopener noreferrer"
              class="underline underline-offset-4 hover:text-foreground"
            >
              {{ extractHostname(source.source_url) }}
            </a>
          </span>
          <span v-if="source.source_date_modified">
            Modified: {{ formatDate(source.source_date_modified) }}
          </span>
          <span>
            Ingested: {{ formatDate(source.ingested_at) }}
          </span>
        </div>

        <pre class="overflow-auto rounded-md border bg-muted/50 p-4 text-xs leading-relaxed">{{ formatJson(source.normalized_json) }}</pre>
      </TabsContent>
    </Tabs>
  </div>
</template>
