<!-- ABOUTME: Button that sends the signed-in user a verification email, with what the server answers. -->
<!-- ABOUTME: Emits 'answered' after each answer that is not a refusal: an email sent, or an address already verified. -->

<script setup lang="ts">
import { ref } from 'vue'
import client from '@/lib/api/client'
import { useFormSave } from '@/composables/useFormSave'
import { Button } from '@/components/ui/button'

const emit = defineEmits<{ answered: [] }>()

const { saving, summary, save } = useFormSave({
  locations: {},
  fallback: 'The email could not be sent. Please try again.',
})
const answer = ref('')

async function send() {
  answer.value = ''
  const sent = await save(() => client.POST('/auth/resend-verification'))
  if (!sent) return
  answer.value = sent.message
  emit('answered')
}
</script>

<template>
  <div>
    <Button :disabled="saving" @click="send">
      {{ saving ? 'Sending...' : 'Send verification email' }}
    </Button>
    <p v-if="summary" class="mt-4 text-sm text-destructive" role="alert">{{ summary }}</p>
    <p class="text-sm text-muted-foreground" :class="{ 'mt-4': answer }" role="status">{{ answer }}</p>
  </div>
</template>
