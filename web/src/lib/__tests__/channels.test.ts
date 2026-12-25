// ABOUTME: Tests for how a notification channel's type and destination are shown.
// ABOUTME: Covers each format, email, and a config of an unexpected shape.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { channelDestination, channelTypeLabel, unsignedReceiver } from '@/lib/channels'
import { makeChannel, makeEmailChannel } from '@/__tests__/fixtures'

describe('channelTypeLabel', () => {
  it.each([
    [{ format: 'json' }, 'Webhook'],
    [{ format: 'slack' }, 'Slack'],
    [{ format: 'teams' }, 'Microsoft Teams'],
    [{ format: 'carrier-pigeon' }, 'Webhook'],
    [{}, 'Webhook'],
    [null, 'Webhook'],
  ])('names a webhook channel with config %o %s', (config, expected) => {
    expect(channelTypeLabel(makeChannel({ config }))).toBe(expected)
  })

  it('names an email channel', () => {
    expect(channelTypeLabel(makeEmailChannel())).toBe('Email')
  })
})

describe('unsignedReceiver', () => {
  it.each([
    [{ format: 'teams', url: 'https://a.logic.azure.com/***' }, 'Microsoft Teams'],
    [{ format: 'slack', url: 'https://hooks.slack.com/***' }, 'Slack'],
    [{ format: 'slack', url: 'https://HOOKS.slack.com/***' }, 'Slack'],
    // A service that takes Slack's messages can check the signature.
    [{ format: 'slack', url: 'https://chat.example.com/***' }, null],
    [{ format: 'json', url: 'https://hooks.example.com/***' }, null],
    [null, null],
  ])('is, for a webhook channel with config %o, %s', (config, expected) => {
    expect(unsignedReceiver(makeChannel({ config }))).toBe(expected)
  })
})

describe('channelDestination', () => {
  it('gives the masked URL of a webhook channel', () => {
    expect(channelDestination(makeChannel())).toBe('https://hooks.example.com/***')
  })

  it('gives the recipients of an email channel', () => {
    const config = { recipients: ['a@example.com', 'b@example.com'] }
    expect(channelDestination(makeEmailChannel({ config }))).toBe('a@example.com, b@example.com')
  })

  it.each([null, 'text', {}, { url: 42 }, { recipients: 'a@example.com' }, { recipients: [42] }])(
    'is empty for config %o',
    (config) => {
      expect(channelDestination(makeChannel({ config }))).toBe('')
      expect(channelDestination(makeEmailChannel({ config }))).toBe('')
    },
  )
})
