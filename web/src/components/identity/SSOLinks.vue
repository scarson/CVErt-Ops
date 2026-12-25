<!-- ABOUTME: The addresses members need for single sign-on, and a way to try the connection. -->
<!-- ABOUTME: Shown only for an enabled connection, since the server refuses both addresses otherwise. -->

<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import CopyField from '@/components/CopyField.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Button } from '@/components/ui/button'
import type { components } from '@/lib/api/schema'
import { ssoLinkPath, ssoLinkUrl, ssoSignInUrl } from '@/lib/identityUrls'

const props = defineProps<{ orgId: string; connection: components['schemas']['SsoResponse'] }>()

const { origin } = window.location
const linkAddress = computed(() => ssoLinkUrl(origin, props.orgId))
const signInAddress = computed(() => ssoSignInUrl(origin, props.connection.id))
</script>

<template>
  <SettingsSection
    title="Member sign-in"
    description="Single sign-on does not create accounts or match them by email address. Each member links their account once, while signed in."
  >
    <p v-if="!connection.enabled" class="text-sm text-muted-foreground">
      Enable the connection and save it to get the addresses for your members.
    </p>
    <template v-else>
      <CopyField label="Address for linking an account" :value="linkAddress" testid="sso-link-address" />
      <CopyField label="Address for signing in" :value="signInAddress" testid="sso-sign-in-address" />
      <p class="text-xs text-muted-foreground">
        Give both to your members: the login page does not offer single sign-on. The first one leads to a
        page that tells them what linking gives and asks them to confirm it. Opening the sign-in address ends the session in that browser, so try it in a private window.
      </p>

      <div class="space-y-3 border-t pt-4">
        <h3 class="text-sm font-medium">Check the connection</h3>
        <p class="text-sm text-muted-foreground">
          Link your own account to see whether the connection works. You come back to the page you start
          from when it does. Any other page or text gives the reason it failed.
        </p>
        <Button as-child variant="outline">
          <RouterLink :to="ssoLinkPath(orgId)" data-testid="sso-link-account">
            Link my account
          </RouterLink>
        </Button>
      </div>
    </template>
  </SettingsSection>
</template>
