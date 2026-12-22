<!-- ABOUTME: Says on a report's page that its watchlists limit its digests. -->
<!-- ABOUTME: A report without watchlists gets no note. -->

<script setup lang="ts">
defineProps<{ watchlistIds: string[] }>()
</script>

<template>
  <p v-if="watchlistIds.length > 0" class="text-sm text-muted-foreground" data-testid="report-watchlists-note">
    Digests of this report list only CVEs that match its watchlists.
  </p>
</template>
