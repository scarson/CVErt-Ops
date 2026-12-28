// ABOUTME: Component stubs shared by the specs that mock vue-router or the MFA enrollment flow.
// ABOUTME: Loaded from inside each spec's own vi.mock factory or mount options.

import { defineComponent, h } from 'vue'

// Renders RouterLink as a plain anchor so a spec can assert the target in href.
export const RouterLinkAnchor = {
  name: 'RouterLink',
  props: ['to'],
  template: '<a :href="to"><slot /></a>',
}

export const MfaEnrollmentStub = defineComponent({
  name: 'MfaEnrollment',
  props: { enrolledMethods: { type: Array, required: true }, requirePassword: Boolean },
  emits: ['enrolled', 'session-expired', 'recent-sign-in-required'],
  setup() {
    return () => h('div', { 'data-testid': 'mfa-enrollment' })
  },
})
