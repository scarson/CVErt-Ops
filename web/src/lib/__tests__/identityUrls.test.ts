// ABOUTME: Tests for the addresses an identity provider and the members need for SSO and SCIM.
// ABOUTME: States each address in full, as the server's routes serve it.

import { describe, it, expect } from 'vitest'
import {
  isWebAddress,
  sameOrigin,
  scimBaseUrl,
  ssoLinkUrl,
  ssoRedirectUris,
  ssoSignInUrl,
} from '@/lib/identityUrls'

const ORIGIN = 'https://cvert.example.com'

describe('identity addresses', () => {
  it('gives both redirect URIs of an organization', () => {
    expect(ssoRedirectUris(ORIGIN, 'org-1')).toEqual({
      signIn: 'https://cvert.example.com/api/v1/auth/oidc/org-1/callback',
      link: 'https://cvert.example.com/api/v1/auth/oidc/org-1/link-callback',
    })
  })

  it('gives the sign-in address of a connection', () => {
    expect(ssoSignInUrl(ORIGIN, 'conn-1')).toBe(
      'https://cvert.example.com/api/v1/auth/oidc/conn-1/login',
    )
  })

  it('gives the link address of an organization', () => {
    expect(ssoLinkUrl(ORIGIN, 'org-1')).toBe('https://cvert.example.com/orgs/org-1/sso/link')
  })

  it('gives the SCIM base URL of an organization', () => {
    expect(scimBaseUrl(ORIGIN, 'org-1')).toBe('https://cvert.example.com/api/v1/orgs/org-1/scim/v2')
  })
})

describe('isWebAddress', () => {
  it.each([
    ['https://idp.example.com/authorize?state=s', true],
    ['http://192.168.1.10:8080/authorize', true],
    ['javascript:alert(1)//', false],
    ['data:text/html,x', false],
    ['/authorize', false],
    ['', false],
  ])('%s: %s', (address, expected) => {
    expect(isWebAddress(address)).toBe(expected)
  })
})

describe('sameOrigin', () => {
  it.each([
    ['https://idp.example.com', 'https://idp.example.com/tenant', true],
    ['HTTPS://IdP.Example.com', 'https://idp.example.com', true],
    ['https://idp.example.com:443', 'https://idp.example.com', true],
    ['http://idp.example.com', 'https://idp.example.com', false],
    ['https://other.example.com', 'https://idp.example.com', false],
    ['https://idp.example.com:8443', 'https://idp.example.com', false],
    ['not a url', 'https://idp.example.com', false],
    ['', '', false],
  ])('%s and %s: %s', (a, b, expected) => {
    expect(sameOrigin(a, b)).toBe(expected)
  })
})
