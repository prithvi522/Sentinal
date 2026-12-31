# React Router v7 security upgrade

**Verified:** 2026-12-31

## Dependency and advisory status

The frontend now resolves `react-router-dom` and its `react-router` dependency
to **7.18.8**. The frontend manifest declares `react-router-dom` as
`^7.18.8`; `react-router` is not a direct dependency. `npm ls` reports a single,
aligned 7.18.8 installation for both packages. React and React DOM remain
18.3.1; Vite and `@vitejs/plugin-react` remain 8.4.6 and 6.4.0.

The requested stable release was checked against npm on the verification date;
7.18.8 was the `latest` release. Both official GitHub advisories list 7.18.3
as the patched v7 release, so 7.18.8 is beyond both patched-version
thresholds:

- [GHSA-7m2v-44vx-v55w](https://github.com/advisories/GHSA-7m2v-44vx-v55w):
  open redirect through tab-character URL normalization in redirect handling.
- [GHSA-x8j4-g9rr-8j87](https://github.com/advisories/GHSA-x8j4-g9rr-8j87):
  polynomial-time route matching with malformed/trailing-slash paths.

`npm install react-router-dom@7.18.8` was run through the frontend package;
the lockfile resolves both router packages to 7.18.8. No force install,
React/React DOM upgrade, or React Router 8 migration was used.

The requested audits also exposed two patched PostCSS selector-parser
advisories. The lockfile-only transitive dependency update moved
`postcss-selector-parser` from 6.1.4 to 6.1.6, within the existing Tailwind and
postcss-nested ranges. Version 6.1.6 is patched per
[GHSA-rj75-hqrm-r3gf](https://github.com/advisories/GHSA-rj75-hqrm-r3gf) and
[GHSA-67xj-gfww-g738](https://github.com/advisories/GHSA-67xj-gfww-g738);
no package override or audit exclusion was added.

## Routing review and migration

The app uses a single **data router** (`createBrowserRouter` and
`RouterProvider`) with direct route entries. It does not use `BrowserRouter`,
declarative `Routes`/`Route`, or framework routing. The only splat is the
existing top-level `*` fallback; there are no nested route trees or relative
route/navigation patterns. The router already enables the v7 relative-splat
and transition future flags.

Navigation uses `Link`, `NavLink`, `useNavigate`, and static route definitions.
Authentication redirects use internal role-to-login/dashboard paths; no
redirect destination is sourced from a query parameter or other user input.
No application routing, authentication, UI, CSS, asset, or scroll-restoration
code needed migration changes.

The added `frontend/tests/reactRouterSecurity.test.js` regression coverage
checks all registered direct route paths (including all 13 feature paths),
malformed and bounded long path matching to the existing fallback, nested
splat matching, and rejection of the tab-character protocol-relative redirect
bypass.

## Verification results

| Check | Result |
| --- | --- |
| `npm ls react-router react-router-dom` | Pass; one `react-router-dom@7.18.8` and one aligned `react-router@7.18.8` |
| `npm audit` | Pass; 0 vulnerabilities |
| `npm audit --omit=dev` | Pass; 0 vulnerabilities |
| `npm test` | Pass; **97 tests, 97 passed, 0 failed** |
| `npm run build` | Pass; Vite 8.4.6 transformed 2,934 modules |
| `git diff --check` | Pass |
| Feature route/auth/scroll regressions | Pass; route inventory, portal/role guards, login redirect, history-entry scroll restoration |
| Browser direct URL/history smoke check | Pass; Feature 1 deep link and query survived refresh and Back/Forward navigation |
| Vite/HMR | Pass; Vite 8.4.6 served the app, HMR client, and HMR WebSocket |
| API proxy | Pass; `/api/v1/probe` reached a local mock backend through Vite |
| WebSocket proxy | Pass; `/api/v1/probe` upgrade reached the mock backend and returned a WebSocket message |
| Frontend Docker build | Pass; image built and production bundle compiled using the current frontend lockfile |

The existing `npm run dev` attempt found another Vite process holding the
project command lock and was not allowed to stop it. The independent Vite
verification therefore used an isolated port with Vite's `--bypass-lock`
option; the existing server was left untouched. The Dockerfile and Nginx
configuration were already absent from the worktree before this task, so the
Docker check used their committed versions without restoring those files.
Temporary validation files, servers, and the test image were cleaned up.
An initial install command was mistakenly issued at the repository root before
being rerun with the frontend prefix; the root manifest and lockfile were
returned to their original worktree state. The resulting root `node_modules`
content was left intact rather than deleting any `node_modules` directory.

Authentication behavior is covered by the existing automated portal and
role-guard tests. No real account credentials or live backend session were
available for an end-to-end sign-in/sign-out transaction. The browser
feature-page history check used synthetic API responses; those responses are
not representative of production feature payloads, so this was not treated as
a data-functionality test. In particular, the generic mock omitted the
`configured_cidrs` field expected by Network Features and that page surfaced a
payload error; no feature code was changed, and that route's data rendering
still needs a valid backend fixture.

No before-upgrade screenshot baseline was available. The SentinelAI landing
page and Feature 1 were rendered in the browser after the upgrade; no
component, stylesheet, or asset files were changed.

## Remaining risks

No npm audit findings remain. The live authentication transaction and
data-backed behavior of every feature still require validation against the
real backend and appropriate test accounts; this router-only change did not
alter those flows.
