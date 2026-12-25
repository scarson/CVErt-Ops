# postcss-selector-parser 7.2.1

- `web/package-lock.json`: `postcss-selector-parser` 7.1.7 → 7.2.1, for GHSA-67xj-gfww-g738 (parsing a crafted selector takes quadratic time; fixed in 7.1.8). `cssesc` goes, since 7.2.1 no longer depends on it.
- Exposure: none. In the lock file only `eslint-plugin-vue` uses the package, on this repository's own files. `vite` and `@vue/compiler-sfc` carry bundled copies, which this does not change and which also read only our own files.
- Only the two entries were edited. `npm update` with the npm of this environment also drops the `libc` fields of unrelated packages, without which npm installs the glibc and the musl builds of an optional package side by side.
- `npm audit` also names `glob` 10.5.0 (GHSA-3g3m-2fjr-6pw4), through `@vue/test-utils` → `js-beautify` 1.15.4. `@vue/test-utils` 2.6.0 with `js-beautify` 2.0.3 would bring `glob` 13.0.7, which has that fix but falls under GHSA-qxr8-q827-836c (fixed in 14.0.6). The audit is clean once `js-beautify` accepts such a version. `js-beautify` uses `glob` only in its command-line tool, which nothing here runs.

Checks: `npm ci`, `npm run lint`, `npm run type-check`, `npm run test:unit`.
