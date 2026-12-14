# Correct the web test plan after review

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md`

## Gotchas discovered

- **`findComponent(X).vm` is a new proxy on every call** for a `<script setup>` component. To assert that a view was reused and not remounted, compare `vm.$`.
- **Replacing a test's inputs to reach a new branch can drop what it already covers.** The title-guard tests check the real routes' titles, so the synthetic route is appended to them.
- **Two optimisations measured together can hide a regression in one.** The pre-bundling decision is measured with the node annotations present in both arms.
