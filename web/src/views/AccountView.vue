<!-- ABOUTME: Account settings page for the signed-in user: email address, password and two-factor authentication. -->
<!-- ABOUTME: A forced password reset never reaches this page: the router ends such a session for a new sign-in. -->

<script setup lang="ts">
import ChangePasswordCard from '@/components/account/ChangePasswordCard.vue'
import EmailCard from '@/components/account/EmailCard.vue'
import MfaSettingsCard from '@/components/account/MfaSettingsCard.vue'
</script>

<template>
  <div class="max-w-3xl space-y-6">
    <h1 class="text-2xl font-semibold">Account</h1>

    <EmailCard />
    <ChangePasswordCard />
    <MfaSettingsCard />
  </div>
</template>
