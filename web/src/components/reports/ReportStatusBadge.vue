<!-- ABOUTME: A report's status as a badge, and a second one when its last try to run failed. -->
<!-- ABOUTME: Both are always written out; the look of a badge only supports it. -->

<script setup lang="ts">
import { Badge } from '@/components/ui/badge'
import { STATUS_LABELS, type Report } from '@/lib/reports'

defineProps<{ report: Report }>()
</script>

<template>
  <span class="inline-flex flex-wrap gap-1">
    <Badge :variant="report.status === 'active' ? 'default' : 'outline'">{{ STATUS_LABELS[report.status] }}</Badge>
    <Badge v-if="report.last_failure" variant="destructive">Run failed</Badge>
  </span>
</template>
