// ABOUTME: The text that tells an admin that the email of an invitation did not go out.
// ABOUTME: Shown after creating an invitation and after sending its email again.
import type { components } from '@/lib/api/schema'

/** Returns why nobody got the invitation's link and what to do, or '' if the email went out. */
export function noInvitationEmail(invitation: components['schemas']['MailedInvitation']): string {
  if (!invitation.email_error) return ''
  return (
    `The invitation for ${invitation.email} is stored, but no email went out: ${invitation.email_error}. ` +
    'Only that email holds the link to join. Check the address, or ask the administrator of this ' +
    'server to check its mail server. Then send the email again under Pending Invitations.'
  )
}
