<!-- ABOUTME: Compact card displaying a single metric (CVSS, EPSS, KEV, etc.) with severity coloring. -->
<!-- ABOUTME: Accepts label, value, optional sublabel, and optional severity for color coding. -->

<script setup lang="ts">
import { computed } from 'vue'
import { Card } from '@/components/ui/card'
import { severityTextClass, type SeverityLevel } from '@/lib/severity'

const props = withDefaults(
  defineProps<{
    label: string
    value?: string
    sublabel?: string
    severity?: SeverityLevel
  }>(),
  {
    value: undefined,
    sublabel: undefined,
    severity: undefined,
  },
)

const displayValue = computed(() => props.value ?? 'N/A')
</script>

<template>
  <Card data-testid="score-card" class="px-4 py-3 gap-1">
    <span class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
      {{ label }}
    </span>
    <span
      data-testid="score-value"
      :class="['text-2xl font-bold tabular-nums', severityTextClass(severity)]"
    >
      {{ displayValue }}
    </span>
    <span
      v-if="sublabel"
      class="text-xs text-muted-foreground"
    >
      {{ sublabel }}
    </span>
  </Card>
</template>
