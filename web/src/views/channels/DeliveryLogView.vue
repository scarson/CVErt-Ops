<!-- ABOUTME: Page with the deliveries of all the organization's notification channels. -->
<!-- ABOUTME: The list and its filters are DeliveryLog, which a channel's page shows too. -->

<script setup lang="ts">
import DeliveryLog from '@/components/channels/DeliveryLog.vue'
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-semibold tracking-tight">Delivery Log</h1>
      <p class="text-sm text-muted-foreground">Notifications sent through this organization's channels</p>
    </div>
    <DeliveryLog />
  </div>
</template>
