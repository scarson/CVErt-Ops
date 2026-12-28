# Restore the checks the shared-fixtures change dropped

A review of the shared-helper refactor of the web specs found three places
where a spec checked less than before, or less than its title says.

- `CveResultsTable` "truncates long descriptions" again asserts that the full
  description appears nowhere in the table, next to the exact-cell check.
- `auth` "returns success and fetches user on successful login" now signs in
  twice: once with the body the API schema describes (`pending: []`), and once
  with no body, which is what the fixture sent before and what exercises the
  `data?.pending ?? []` fallback in `stores/auth.ts`.
- `MfaEnrollment` "restarts setup with a new QR code when the enrollment
  expired" requires the second image to be an SVG data URL, so an emptied
  `src` no longer passes.

The case set is unchanged. Targeted run of the three specs: 51 pass.
