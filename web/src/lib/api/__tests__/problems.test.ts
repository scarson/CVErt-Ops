// ABOUTME: Tests for RFC 9457 problem helpers.
// ABOUTME: Verifies problem type and detail extraction from API client errors.
// @vitest-environment node

import { describe, it, expect } from 'vitest'
import { problemDetail, problemMessage, problemType, PROBLEM_INVALID_CODE } from '../problems'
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
