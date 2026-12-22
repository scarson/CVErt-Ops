<!-- ABOUTME: A report's status as a badge. -->
<!-- ABOUTME: The status is always written out; the badge's look only supports it. -->

<script setup lang="ts">
import { Badge } from '@/components/ui/badge'
import { STATUS_LABELS, type Report } from '@/lib/reports'

defineProps<{ status: Report['status'] }>()
</script>

<template>
  <Badge :variant="status === 'active' ? 'default' : 'outline'">{{ STATUS_LABELS[status] }}</Badge>
</template>
