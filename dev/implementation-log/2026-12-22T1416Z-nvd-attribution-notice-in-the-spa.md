# NVD attribution notice in the SPA

> **Date:** 2026-12-22
> **Commits:** `227d2c11` on `claude/nvd-attribution`

## What was built

| Feature | Files | Description |
|---|---|---|
| NVD notice (PLAN.md §3.2) | `web/src/layouts/AuthenticatedLayout.vue` | A `<footer>` with the wording the NVD terms of use require, on every signed-in page |

## Key implementation decisions

- **In the column below `<main>`, not fixed or sticky**: `<main>` is the scrolling element, so the footer stays visible and takes its own space. It cannot cover page content, and outside `<main>` it is a `contentinfo` landmark.
- **Layout height is `100dvh`**: with `100vh`, a phone browser's address bar pushes the bottom of the layout, where the footer is, out of view.
- **Signed-in pages only**: the public pages (sign-in, registration, password reset) show no vulnerability data.

## Quality checks

- **Frontend:** lint, type-check and build pass; 699 unit tests in 51 files pass
- **Go (comment change in the NVD adapter):** `go build ./...`, and `go vet`, `golangci-lint` and the tests of `internal/feed/nvd` pass
- **Chromium, at 1280x800, 390x844, 320x568 and 640x400, dark and light:** no overlap with `<main>`, no horizontal overflow, contrast 7.66:1 (dark) and 4.74:1 (light)
