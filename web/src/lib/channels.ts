// ABOUTME: Labels for a notification channel's type and destination, and what its receiver does with a signature.
// ABOUTME: Reads the channel's config, whose shape depends on its type, without assuming it is valid.

import type { components } from '@/lib/api/schema'

type ChannelEntry = components['schemas']['ChannelEntry']

/** The payload formats of a webhook channel: the name in a format choice, and as a channel type. */
export const CHANNEL_FORMATS = [
  { value: 'json', label: 'JSON', typeLabel: 'Webhook' },
  { value: 'slack', label: 'Slack', typeLabel: 'Slack' },
  { value: 'teams', label: 'Microsoft Teams', typeLabel: 'Microsoft Teams' },
] as const

function configField(entry: ChannelEntry, key: string): unknown {
  const { config } = entry
  return typeof config === 'object' && config !== null ? (config as Record<string, unknown>)[key] : undefined
}

export function channelTypeLabel(entry: ChannelEntry): string {
  if (entry.type === 'email') return 'Email'
  const format = configField(entry, 'format')
  return CHANNEL_FORMATS.find((f) => f.value === format)?.typeLabel ?? 'Webhook'
}

/** Where the channel delivers: its URL as the server masks it, or its recipients. */
export function channelDestination(entry: ChannelEntry): string {
  if (entry.type === 'email') {
    const recipients = configField(entry, 'recipients')
    return Array.isArray(recipients) ? recipients.filter((r) => typeof r === 'string').join(', ') : ''
  }
  const url = configField(entry, 'url')
  return typeof url === 'string' ? url : ''
}

/** The service behind a webhook channel that checks no signature, or null for a receiver that can. */
export function unsignedReceiver(entry: ChannelEntry): 'Microsoft Teams' | 'Slack' | null {
  const format = configField(entry, 'format')
  if (format === 'teams') return 'Microsoft Teams'
  // Other services take Slack's messages too, and can check who sent them.
  const isSlack = /^https?:\/\/hooks\.slack\.com[:/]/i.test(channelDestination(entry))
  return format === 'slack' && isSlack ? 'Slack' : null
}
