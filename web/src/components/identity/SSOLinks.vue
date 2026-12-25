<!-- ABOUTME: The addresses members need for single sign-on, and a way to try the connection. -->
<!-- ABOUTME: Shown only for an enabled connection, since the server refuses both addresses otherwise. -->

<script setup lang="ts">
import { computed } from 'vue'
import { ExternalLink } from 'lucide-vue-next'
import CopyField from '@/components/CopyField.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Button } from '@/components/ui/button'
import type { components } from '@/lib/api/schema'
import { ssoLinkUrl, ssoSignInUrl } from '@/lib/identityUrls'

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
        Give both to your members: the login page does not offer single sign-on. Opening the sign-in
        address ends the session in that browser, so try it in a private window.
      </p>

      <div class="space-y-3 border-t pt-4">
        <h3 class="text-sm font-medium">Check the connection</h3>
        <p class="text-sm text-muted-foreground">
          Link your own account to see whether the connection works. It ends on a page that shows
          <code class="break-words">{"status":"linked"}</code>. Any other text is the reason it failed. If
          that is "unauthorized", reload CVErt Ops and open the link again.
        </p>
        <Button as-child variant="outline">
          <a :href="linkAddress" target="_blank" rel="noopener" data-testid="sso-link-account">
            Link my account
            <ExternalLink class="size-4" aria-hidden="true" />
            <span class="sr-only">(opens in a new tab)</span>
          </a>
        </Button>
      </div>
    </template>
  </SettingsSection>
</template>
