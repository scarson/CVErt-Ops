<!-- ABOUTME: An alert rule's status as a badge. -->
<!-- ABOUTME: The status is always written out; the badge's look only supports it. -->

<script setup lang="ts">
import { Badge, type BadgeVariants } from '@/components/ui/badge'
import { STATUS_LABELS, type RuleStatus } from '@/lib/alertRules/status'

defineProps<{ status: RuleStatus }>()

const VARIANTS: Record<RuleStatus, BadgeVariants['variant']> = {
  draft: 'outline',
  activating: 'secondary',
  active: 'default',
  error: 'destructive',
  disabled: 'outline',
}
</script>

<template>
  <Badge :variant="VARIANTS[status]">{{ STATUS_LABELS[status] }}</Badge>
</template>
