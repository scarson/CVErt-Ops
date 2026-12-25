// ABOUTME: Tests for RFC 9457 problem helpers.
// ABOUTME: Verifies problem type and detail extraction from API client errors.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { errorsUnder, isUnconfirmed, problemDetail, problemMessage, problemType, splitFieldErrors, PROBLEM_INVALID_CODE } from '../problems'
import type { components } from '../schema'

type ErrorModel = components['schemas']['ErrorModel']

describe('problemType', () => {
  it('returns the type of a typed problem', () => {
    expect(problemType({ type: PROBLEM_INVALID_CODE, status: 401 })).toBe(PROBLEM_INVALID_CODE)
  })

  it('returns undefined for untyped problems and non-objects', () => {
    expect(problemType({ type: 'about:blank', status: 401 })).toBeUndefined()
    expect(problemType({ status: 401 })).toBeUndefined()
    expect(problemType(undefined)).toBeUndefined()
    expect(problemType('boom')).toBeUndefined()
  })
})

describe('problemDetail', () => {
  it('returns the detail when present', () => {
    expect(problemDetail({ detail: 'invalid verification code' }, 'fallback')).toBe('invalid verification code')
  })

  it('returns the fallback when there is no detail', () => {
    expect(problemDetail({}, 'fallback')).toBe('fallback')
    expect(problemDetail(undefined, 'fallback')).toBe('fallback')
  })

  it('returns the fallback for a fault of the server, which its detail does not describe', () => {
    expect(problemDetail({ status: 500, detail: 'internal error' }, 'fallback')).toBe('fallback')
  })

  it('returns the fallback for a 404 that does not say what is missing', () => {
    expect(problemDetail({ status: 404, detail: 'not found' }, 'fallback')).toBe('fallback')
    expect(problemDetail({ status: 404, detail: 'group not found' }, 'fallback')).toBe('group not found')
  })

  it.each(['forbidden', 'forbidden: site admin required'])('puts "%s" in a sentence', (detail) => {
    expect(problemDetail({ status: 403, detail }, 'fallback')).toBe('You do not have permission to do this.')
  })
})

describe('isUnconfirmed', () => {
  it.each([
    [502, true],
    [503, true],
    [504, true],
    [500, false],
    [429, false],
    [403, false],
  ])('for status %i: %s', (status, expected) => {
    expect(isUnconfirmed(new Response(null, { status }))).toBe(expected)
  })
})

describe('problemMessage', () => {
  const invalid = (errors: ErrorModel['errors']): ErrorModel => ({
    type: 'about:blank',
    status: 422,
    detail: 'validation failed',
    errors,
  })

  it('returns the messages of a 422', () => {
    expect(problemMessage(invalid([{ message: 'name is required' }]), 'fallback')).toBe('name is required')
    expect(problemMessage(invalid([{ message: 'a' }, { location: 'body' }, { message: 'b' }]), 'fallback')).toBe('a; b')
  })

  it('returns the detail of a 422 that carries no message', () => {
    expect(problemMessage(invalid([]), 'fallback')).toBe('validation failed')
    expect(problemMessage(invalid([{ location: 'body' }]), 'fallback')).toBe('validation failed')
    expect(problemMessage(invalid(undefined), 'fallback')).toBe('validation failed')
  })

  it.each([
    ['an object', {}],
    ['a string', 'name is required'],
    ['a list of nulls', [null]],
    ['a list with a numeric message', [{ message: 42 }]],
  ])('returns the detail of a 422 whose errors is %s', (_name, errors) => {
    expect(problemMessage({ status: 422, detail: 'validation failed', errors }, 'fallback')).toBe('validation failed')
  })

  it('keeps the well-formed messages of a partly malformed 422', () => {
    expect(problemMessage({ status: 422, errors: [null, { message: 'a' }] }, 'fallback')).toBe('a')
  })

  it('ignores errors[] on other statuses', () => {
    const error: ErrorModel = {
      type: 'about:blank',
      status: 400,
      detail: 'invalid request body',
      errors: [{ message: 'invalid JSON: jsontext: unexpected EOF', location: 'body' }],
    }
    expect(problemMessage(error, 'fallback')).toBe('invalid request body')
  })

  it('returns the fallback when there is neither message nor detail', () => {
    expect(problemMessage({ status: 422, errors: [] }, 'fallback')).toBe('fallback')
    expect(problemMessage({ status: 500, detail: '' }, 'fallback')).toBe('fallback')
    expect(problemMessage(undefined, 'fallback')).toBe('fallback')
  })
})

describe('splitFieldErrors', () => {
  const locations = { 'body.name': 'name', 'body.config': 'config', 'body.config.url': 'url' }
  const invalid = (errors: ErrorModel['errors']): ErrorModel => ({
    type: 'about:blank',
    status: 422,
    detail: 'validation failed',
    errors,
  })
  const split = (error: unknown) => splitFieldErrors(error, locations, 'fallback')

  it('puts each message at the field of its location', () => {
    expect(
      split(
        invalid([
          { location: 'body.name', message: 'name is required' },
          { location: 'body.config.recipients[2]', message: 'not an address' },
          { location: 'body.config[0]', message: 'not an object' },
        ]),
      ),
    ).toEqual({ fields: { name: 'name is required', config: 'not an address; not an object' }, rest: [] })
  })

  it('prefers the longest matching location', () => {
    expect(split(invalid([{ location: 'body.config.url', message: 'must be https' }])).fields).toEqual({
      url: 'must be https',
    })
  })

  it('matches whole path segments only', () => {
    expect(split(invalid([{ location: 'body.configuration', message: 'unknown' }]))).toEqual({
      fields: {},
      rest: ['unknown'],
    })
  })

  it('keeps every message that matches no field', () => {
    expect(split(invalid([{ message: 'a' }, { location: 'body', message: 'b' }]))).toEqual({
      fields: {},
      rest: ['a', 'b'],
    })
  })

  it.each([
    ['no errors[]', invalid(undefined)],
    ['errors[] without a message', invalid([{ location: 'body.name' }])],
    ['another status', { status: 400, detail: 'validation failed', errors: [{ location: 'body.name', message: 'EOF' }] }],
  ])('gives the detail of a problem with %s', (_name, error) => {
    expect(split(error)).toEqual({ fields: {}, rest: ['validation failed'] })
  })

  it('gives the fallback when there is no detail either', () => {
    expect(split(undefined)).toEqual({ fields: {}, rest: ['fallback'] })
  })
})

describe('errorsUnder', () => {
  const problem = (base: string): ErrorModel => ({
    type: 'about:blank',
    status: 422,
    detail: 'validation failed',
    errors: [
      { location: `${base}.name`, message: 'name is required' },
      { location: `${base}.conditions`, message: 'at least one condition is required' },
      { location: `${base}.conditions[2].value`, message: 'must be a number' },
      { location: `${base}.conditions_note`, message: 'unknown' },
      { location: `${base}.logic`, message: 'must be and or or' },
      { location: base, message: 'query is invalid' },
      { message: 'no location' },
    ],
  })

  it.each(['body', 'body.query_json'])('gives the messages of the named members, located from %s', (base) => {
    expect(errorsUnder(problem(base), base, ['logic', 'conditions'])).toEqual([
      { location: 'conditions', message: 'at least one condition is required' },
      { location: 'conditions[2].value', message: 'must be a number' },
      { location: 'logic', message: 'must be and or or' },
    ])
  })

  it('gives none for another status', () => {
    expect(errorsUnder({ ...problem('body'), status: 400 }, 'body', ['conditions'])).toEqual([])
  })
})
