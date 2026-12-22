// ABOUTME: Tests for turning a channel's config into form fields and back.
// ABOUTME: Covers masked values, a changed destination, header rows and what the form refuses.

import { describe, it, expect } from 'vitest'
import {
  addressChanges,
  channelErrors,
  emailConfig,
  emailDraft,
  emailErrors,
  isPowerAutomateUrl,
  newHeader,
  sameDestination,
  webhookConfig,
  webhookDraft,
  webhookErrors,
} from '@/lib/channelConfig'
import { problem } from '@/__tests__/fixtures'

const MASKED = {
  url: 'https://hooks.example.com/***',
  format: 'json',
  custom_headers: { 'X-Api-Key': '[REDACTED]', 'X-Team': '[REDACTED]' },
}

const header = (name: string, value: string) => ({ ...newHeader(), name, value })

describe('webhook config', () => {
  it('goes back exactly as read when nothing changed', () => {
    expect(webhookConfig(webhookDraft(MASKED))).toEqual(MASKED)
  })

  it.each([
    ['without a format', { url: 'https://hooks.example.com/***', custom_headers: { A: '[REDACTED]' } }],
    ['without headers', { url: 'https://hooks.example.com/***', format: 'slack' }],
    ['with a format this app does not list', { url: 'https://hooks.example.com/***', format: 'other' }],
  ])('goes back as read %s', (_case, config) => {
    expect(webhookConfig(webhookDraft(config))).toEqual(config)
  })

  it.each([[undefined], [null], ['text'], [[]], [{ url: 7, format: null, custom_headers: 'x' }]])(
    'reads %j as an empty draft',
    (config) => {
      expect(webhookDraft(config)).toMatchObject({ storedUrl: '', url: '', format: '', headers: [] })
    },
  )

  it('leaves the format out when the server is to detect it', () => {
    const draft = webhookDraft(undefined)
    draft.url = ' https://hooks.slack.com/services/T0/B0/x '

    expect(webhookConfig(draft)).toEqual({ url: 'https://hooks.slack.com/services/T0/B0/x' })
  })

  it('sends a typed URL, a chosen format and the headers that have content', () => {
    const draft = webhookDraft(undefined)
    draft.url = 'https://hooks.example.com/a'
    draft.format = 'json'
    draft.headers = [header(' X-Token ', 'abc'), newHeader()]

    expect(webhookConfig(draft)).toEqual({
      url: 'https://hooks.example.com/a',
      format: 'json',
      custom_headers: { 'X-Token': 'abc' },
    })
  })

  it('keeps a header with the name of an object member', () => {
    const draft = webhookDraft(undefined)
    draft.url = 'https://hooks.example.com/a'
    draft.headers = [header('__proto__', 'abc')]

    expect(JSON.stringify(webhookConfig(draft))).toContain('"__proto__":"abc"')
  })

  it('keeps masked header values for another path of the same host', () => {
    const draft = webhookDraft(MASKED)
    draft.url = 'https://hooks.example.com/other'

    expect(addressChanges(draft)).toBe(false)
    expect(webhookConfig(draft)).toEqual({ ...MASKED, url: 'https://hooks.example.com/other' })
    expect(webhookErrors(draft)).toEqual({})
  })

  it('empties the header values for another host, and takes them back with the address', () => {
    const draft = webhookDraft(MASKED)
    draft.url = 'https://elsewhere.example/a'

    expect(addressChanges(draft)).toBe(true)
    expect(webhookConfig(draft).custom_headers).toEqual({ 'X-Api-Key': '', 'X-Team': '' })
    expect(webhookErrors(draft).headers).toBe('Every header needs a name and a value.')

    draft.url = null
    expect(addressChanges(draft)).toBe(false)
    expect(webhookConfig(draft)).toEqual(MASKED)
  })

  it('does not take an address that is still empty for another one', () => {
    const draft = webhookDraft(MASKED)
    draft.url = ' '

    expect(addressChanges(draft)).toBe(false)
  })
})

describe('webhookErrors', () => {
  const withUrl = (url: string) => ({ ...webhookDraft(MASKED), url })

  it.each([
    ['', 'Enter the URL.'],
    ['https://hooks.example.com/***', 'This address is masked. Enter the whole URL.'],
    ['https://elsewhere.example/***', 'This address is masked. Enter the whole URL.'],
    ['hooks.example.com/a', 'Enter a whole URL, starting with https://.'],
    ['ftp://hooks.example.com/a', 'Enter a whole URL, starting with https://.'],
    ['https:///a', 'Enter a whole URL, starting with https://.'],
  ])('refuses %j', (url, message) => {
    expect(webhookErrors(withUrl(url)).url).toBe(message)
  })

  it('accepts the stored address, though it is masked', () => {
    expect(webhookErrors(webhookDraft(MASKED))).toEqual({})
  })

  it.each([
    ['a name without a value', [header('X-A', '')], 'Every header needs a name and a value.'],
    ['a value without a name', [header(' ', 'v')], 'Every header needs a name and a value.'],
    ['two names that differ in letter case', [header('X-A', '1'), header('x-a', '2')], 'Two headers are named x-a.'],
  ])('refuses %s', (_case, headers, message) => {
    const draft = { ...withUrl('https://hooks.example.com/a'), headers }

    expect(webhookErrors(draft)).toEqual({ headers: message })
  })

  it('needs a chosen format for a Power Automate address, whose kind of flow the URL does not tell', () => {
    const draft = withUrl('https://prod-1.westeurope.logic.azure.com/workflows/a?sig=b')

    expect(webhookErrors({ ...draft, format: '', headers: [] })).toEqual({
      format: 'Choose a format: Microsoft Teams for a Teams workflow, or JSON for a flow of your own that reads it.',
    })
    expect(webhookErrors({ ...draft, format: 'teams', headers: [] })).toEqual({})
    expect(webhookErrors({ ...draft, format: 'json', headers: [] })).toEqual({})
  })

  it('needs it too when a stored Power Automate address is kept', () => {
    const draft = webhookDraft({ url: 'https://prod-1.westeurope.logic.azure.com/***', format: 'teams' })

    expect(webhookErrors(draft)).toEqual({})
    expect(Object.keys(webhookErrors({ ...draft, format: '' }))).toEqual(['format'])
  })

  it('ignores a row left empty', () => {
    expect(webhookErrors({ ...withUrl('https://hooks.example.com/a'), headers: [newHeader()] })).toEqual({})
  })
})

// The pairs follow notify.RedactURL: the scheme without letter case, the host and port as written.
describe('sameDestination', () => {
  it.each([
    ['https://a.example/x', 'https://a.example/***', true],
    ['HTTPS://a.example/x', 'https://a.example/***', true],
    ['https://a.example', 'https://a.example/***', true],
    ['https://a.example?q=1', 'https://a.example/***', true],
    ['https://user:p@ss@a.example/x', 'https://a.example/***', true],
    ['https://A.example/x', 'https://a.example/***', false],
    ['https://a.example:443/x', 'https://a.example/***', false],
    ['http://a.example/x', 'https://a.example/***', false],
    ['https://a.example.org/x', 'https://a.example/***', false],
    ['https://a.example@b.example/x', 'https://a.example/***', false],
    ['a.example/x', 'a.example/x', false],
  ])('%s and %s: %s', (a, b, same) => {
    expect(sameDestination(a, b)).toBe(same)
  })
})

// The pairs follow isPowerAutomateHost in internal/api/channels.go.
describe('isPowerAutomateUrl', () => {
  it.each([
    ['https://prod-1.westeurope.logic.azure.com/workflows/a?sig=b', true],
    ['https://PROD-1.Logic.Azure.com:443/a', true],
    ['https://prod-1.logic.azure.com./a', true],
    ['https://abc.12.environment.api.powerplatform.com/powerautomate/a', true],
    ['https://logic.azure.com/a', false],
    ['https://logic.azure.com.example.org/a', false],
    ['https://hooks.example.com/x.logic.azure.com', false],
    ['prod-1.logic.azure.com', false],
    ['', false],
  ])('%s: %s', (url, expected) => {
    expect(isPowerAutomateUrl(url)).toBe(expected)
  })
})

describe('email config', () => {
  it('goes back as read when nothing changed', () => {
    const config = { recipients: ['a@example.com', '"Ops, team" <ops@example.com>'] }

    expect(emailConfig(emailDraft(config))).toEqual(config)
  })

  it('takes one recipient per line, without blank lines', () => {
    expect(emailConfig({ recipients: ' a@example.com \n\n b@example.com\r\n' })).toEqual({
      recipients: ['a@example.com', 'b@example.com'],
    })
  })

  it.each([[undefined], [null], [{ recipients: 'a@example.com' }], [{ recipients: [7] }]])(
    'reads %j as no recipients',
    (config) => {
      expect(emailDraft(config)).toEqual({ recipients: '' })
    },
  )

  it('needs 1 to 50 recipients', () => {
    const lines = (n: number) => ({
      recipients: Array.from({ length: n }, (_, i) => `u${i}@example.com`).join('\n'),
    })

    expect(emailErrors({ recipients: ' \n' })).toEqual({ recipients: 'Enter at least one recipient.' })
    expect(emailErrors(lines(50))).toEqual({})
    expect(emailErrors(lines(51))).toEqual({ recipients: 'Enter at most 50 recipients.' })
  })
})

describe('channelErrors', () => {
  const invalid = (location: string, message = 'wrong') =>
    problem(422, undefined, 'validation failed', { errors: [{ location, message }] })

  it.each([
    ['body.name', 'name'],
    ['body.type', 'type'],
    ['body.config.url', 'url'],
    ['body.config.format', 'format'],
    ['body.config.custom_headers', 'headers'],
    ['body.config.custom_headers.X-A', 'headers'],
    ['body.config.custom_headers["a.b"]', 'headers'],
    ['body.config.recipients', 'recipients'],
  ])('puts a message at %s with the field %s', (location, field) => {
    expect(channelErrors(invalid(location), 'Failed.')).toEqual({ fields: { [field]: 'wrong' }, rest: [] })
  })

  it('keeps a message about the config as a whole', () => {
    expect(channelErrors(invalid('body.config'), 'Failed.')).toEqual({ fields: {}, rest: ['wrong'] })
  })

  it('puts a name conflict with the name', () => {
    const conflict = problem(409, undefined, 'a channel with this name already exists')

    expect(channelErrors(conflict, 'Failed.')).toEqual({
      fields: { name: 'a channel with this name already exists' },
      rest: [],
    })
  })

  it('shows the detail of any other problem, or the fallback', () => {
    expect(channelErrors(problem(403, undefined, 'not allowed'), 'Failed.').rest).toEqual(['not allowed'])
    expect(channelErrors(problem(500, undefined, ''), 'Failed.').rest).toEqual(['Failed.'])
  })
})
