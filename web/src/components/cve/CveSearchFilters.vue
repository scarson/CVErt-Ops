<!-- ABOUTME: Search input, severity filter and CISA KEV filters for the CVE search page. -->
<!-- ABOUTME: Emits a 'search' event with { query, severity, kevOnly, ransomwareOnly } when the user submits. -->

<script setup lang="ts">
import { ref, watch } from 'vue'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Search } from 'lucide-vue-next'
import { MAX_SEARCH } from '@/lib/textLimits'

const props = defineProps<{
  query: string
  severity: string
  kevOnly: boolean
  ransomwareOnly: boolean
}>()

const emit = defineEmits<{
  search: [filters: { query: string; severity: string; kevOnly: boolean; ransomwareOnly: boolean }]
}>()

const localQuery = ref(props.query)
const localSeverity = ref(props.severity)
const localKevOnly = ref(props.kevOnly)
const localRansomwareOnly = ref(props.ransomwareOnly)

watch(() => props.query, (val) => { localQuery.value = val })
watch(() => props.severity, (val) => { localSeverity.value = val })
watch(() => props.kevOnly, (val) => { localKevOnly.value = val })
watch(() => props.ransomwareOnly, (val) => { localRansomwareOnly.value = val })

function onSubmit() {
  emit('search', {
    query: localQuery.value,
    severity: localSeverity.value,
    kevOnly: localKevOnly.value,
    ransomwareOnly: localRansomwareOnly.value,
  })
}
</script>

<template>
  <form class="flex flex-wrap items-end gap-3" @submit.prevent="onSubmit">
    <div class="min-w-60 flex-1">
      <label for="cve-search" class="sr-only">Search CVEs</label>
      <div class="relative">
        <Search class="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <Input
          id="cve-search"
          v-model="localQuery"
          :maxlength="MAX_SEARCH"
          type="search"
          placeholder="Search CVEs (e.g. log4j, apache, CWE-79)..."
          class="pl-9"
        />
      </div>
    </div>

    <div>
      <label for="severity-filter" class="text-sm font-medium text-muted-foreground">Severity</label>
      <select
        id="severity-filter"
        v-model="localSeverity"
        class="flex h-9 w-36 items-center rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
      >
        <option value="">All</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="none">None</option>
      </select>
    </div>

    <div class="flex h-9 items-center gap-4">
      <label class="flex items-center gap-2 text-sm">
        <input id="kev-only-filter" v-model="localKevOnly" type="checkbox" class="size-4 accent-primary" />
        <span>KEV only</span>
      </label>
      <label class="flex items-center gap-2 text-sm">
        <input
          id="ransomware-only-filter"
          v-model="localRansomwareOnly"
          type="checkbox"
          class="size-4 accent-primary"
        />
        <span>Ransomware-linked only</span>
      </label>
    </div>

    <Button type="submit" size="default">
      <Search class="mr-2 size-4" aria-hidden="true" />
      Search
    </Button>
  </form>
</template>
