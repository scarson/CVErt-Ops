<!-- ABOUTME: Explains the watchlists that a stored report lists, on the report's page. -->
<!-- ABOUTME: A report without watchlists gets no note. -->

<script setup lang="ts">
defineProps<{ watchlistIds: string[] }>()
</script>

<template>
  <p v-if="watchlistIds.length > 0" class="text-sm text-muted-foreground" data-testid="report-watchlists-note">
    This report lists watchlists, but digests cover all CVEs.
  </p>
</template>
