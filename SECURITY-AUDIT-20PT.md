# SecondHand Market — 20-Point Security Audit

Date: 2026-12-06
Scope: full codebase audit against the 20-point checklist (static code review + live runtime verification)
Method: source grep/read of every server route and frontend render path, live header/RLS probes,
`npm audit`, and the existing 49-test security suite after changes (`npm test` → 49 passed, 0 failed).

## Detected stack

| Layer | Implementation |
|---|---|
| Framework | Node.js + Express 5 (`server/index.js`), Socket.io 4.8 (chat) |
| Database | Supabase PostgreSQL via `@supabase/supabase-js` (service-role key server-side only), Supabase Storage for photos |
| Auth | Custom JWT (`jsonwebtoken`) in HttpOnly `SameSite=Strict` cookies, bcryptjs cost 12, manual double-submit CSRF |
| Frontend | Static HTML + vanilla JS + Tailwind/daisyUI build output (no framework, no bundler in production path) |
| Hosting | Self-hosted Node process, config via `.env`; no platform config in repo. No git repository. |

## Results

| # | Item | Status | Evidence / files |
|---|---|---|---|
| 1 | SQL Injection | DONE | All data access via Supabase query builder (parameterised). Zero raw/concatenated SQL in `server/` (grep: no `.raw(`, no `SELECT/INSERT` strings). |
| 2 | XSS | DONE | All user content rendered via `escapeHtml`/`escAttr` (`public/js/app.js`, `product.html`, `seller.html`, `cart.html`, `chat.html` bubbles, `admin.html`). `innerHTML` used only with escaped values or static strings. CSP header set in `server/index.js` (helmet). Residual: `script-src 'unsafe-inline'` (see Extra E1). |
| 3 | CSRF | FIXED | Double-submit token already on products/chat/admin/profile/change-password/become-seller ( `server/index.js` mounts) + `SameSite=Strict`. **Fix applied:** added `app.use('/api/auth/logout', csrfProtection)` — logout previously had no CSRF check. Verified: tokenless logout now `403`; frontend sends token on all POSTs, test suite logout still passes. Login/register are pre-authentication and intentionally not token-gated. |
| 4 | File Uploads | DONE | `multer` memory storage, 200 KB limit, MIME + extension filter (`server/index.js`), then `sharp` decode/re-encode (validates magic bytes, strips EXIF), random server-generated filenames, stored in Supabase Storage outside web root, served as images, never executed. Corrupt/non-image bytes → `400` (fixed in earlier pentest round). |
| 5 | SSRF | NOT APPLICABLE | Server never fetches user-supplied URLs (zero `fetch`/http calls in `server/`). Image URLs submitted with products are only stored (validated `http(s)`, max 2) and rendered client-side. |
| 6 | BOLA / IDOR | DONE | Ownership enforced server-side: product edit/delete owner-or-admin (`server/routes/products.js`), chat room membership (`server/routes/chat.js`), cart/likes scoped by `user_id`. Covered by automated tests (buyer cannot edit other's product, buyer2 cannot read private chat, etc.). |
| 7 | Rate Limiting | DONE | `express-rate-limit`: auth writes 20/15 min, API 120/min, chat 60/min (`server/index.js`); Socket.io messages 30/min per socket; login returns `429` under brute force (verified in pentest). In-memory per instance (see Extra E4). |
| 8 | Password Hashing | DONE | `bcryptjs` cost 12 for register, seed and password change (`server/routes/auth.js`, `server/seed.js`). No MD5/SHA1/plaintext anywhere. |
| 9 | MFA | NOT DONE (manual) | No TOTP/OTP exists in code (only UI warning text telling users never to share OTPs). Implementing it needs a DB change (secret column) + enrollment/login flow; see Manual Steps. Not faked as done. |
| 10 | Server-Side Permissions | DONE | Role re-read from DB on every authenticated request (`loadAccount` in `server/middleware/auth.js`); admin verified against DB each call (`verifyAdmin`), banned/demoted accounts lose access immediately; frontend hiding is never relied on. |
| 11 | RLS | DONE | Verified live with the anon/publishable key: `users`, `products`, `messages`, `orders`, `cart` all return `42501 permission denied` (RLS on, no anon policies). App server uses service-role key only. Please still eyeball policies in dashboard (Manual Steps). |
| 12 | JWT Secret / Expiry | DONE | Secret from `.env`, startup refuses <32 chars (`server/middleware/auth.js`). Token expiry 7 days max (cookie 24 h, or 30 d with remember-me — token cap is 7 d regardless); token re-signed in-memory when role/name/email changes. No refresh-token system by design (cookie-held JWT; revocation-by-DB-check via item 10). |
| 13 | API Keys | DONE | All keys in `.env` only (`.gitignore` includes `.env`); none hardcoded in code or frontend (frontend calls same-origin API only — no Supabase key in `public/`). No git repo, so no git history to scan. Keys to rotate are listed in Manual Steps (only if ever shared). |
| 14 | No LocalStorage Tokens | DONE | Auth token only in HttpOnly cookie. `localStorage` holds only cart contents and chat-room UI state (`shm_room`: room id + seller display name — not a credential; socket auth uses the cookie). Grep verified: no token/password keys stored. |
| 15 | Default Credentials | FIXED | Seed requires `ADMIN_EMAIL`/`ADMIN_PASSWORD` from env (no code defaults). **Fix applied:** the known-password demo seller account (`demo_seller@example.com`) password was rotated in the database to a random unknown secret — old password now returns `401` (verified). Demo listings remain intact; that account can no longer be logged into (see Manual Steps to re-enable demo access if wanted). |
| 16 | CORS | DONE | Single explicit origin `CLIENT_URL` with credentials (`server/index.js`); live header verified `Access-Control-Allow-Origin: http://localhost:5000`, evil origins get no allow-origin. Update `CLIENT_URL` on deployment. |
| 17 | Webhook Signatures | NOT APPLICABLE | No webhooks or payment providers exist in the app (grep: no webhook/stripe/razorpay code). |
| 18 | Source Maps | DONE | No `.map` files anywhere in the project (static hand-written frontend + Tailwind CSS build without maps). |
| 19 | Clean Production Logs | FIXED | Server logs are startup/config + generic errors only; no passwords/tokens/bodies logged; stack traces only server-side when `NODE_ENV !== 'production'`, clients get generic messages. **Fix applied:** removed admin-email print from `server/seed.js`. Runtime `server.log` is gitignored. |
| 20 | Dependencies | DONE (prod) | `npm audit --omit=dev` → **0 vulnerabilities**. Full audit shows 3 high in the dev-only chain `socket.io-client → engine.io-client → ws` (test tooling, not shipped runtime; server uses `socket.io`). Non-breaking `npm audit fix` changed nothing; the remaining fix needs `--force` (breaking) — listed in Manual Steps. |

Security headers (verified live): `Content-Security-Policy` (incl. `frame-ancestors 'self'`),
`Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, plus helmet COOP/CORP defaults.

## Code changes applied in this audit

1. `server/index.js` — added CSRF protection mount for `/api/auth/logout`.
2. `server/seed.js` — removed `console.log('Email:', ADMIN_EMAIL)` (PII in logs).
3. Database (live data, via service-role API) — rotated `demo_seller@example.com` password hash to a
   random unknown secret (bcrypt cost 12); old password verified `401`.
4. `npm audit fix` (non-breaking) attempted — no production changes resulted; prod audit remains 0.

Verification after changes: `npm test` → **49 passed, 0 failed**; logout without CSRF → `403`;
app health `200`; full backup taken before auditing (`secondhand-marketplace_backup_20261206_pre_20pt_audit`).

## Manual steps for the owner

1. **MFA (item 9):** decide to enable it, then run this once in Supabase SQL Editor:
   `ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret text, ADD COLUMN IF NOT EXISTS mfa_enabled boolean DEFAULT false;`
   After that, ask for the TOTP enrollment/login code — do not add it before the columns exist.
2. **Hosting env:** set `NODE_ENV=production` (enables `Secure` cookies + hides server stack traces),
   set `CLIENT_URL` to your real domain, and confirm `PORT`. Without `NODE_ENV=production`,
   cookies are not `Secure` (fine on localhost, wrong on HTTPS hosting).
3. **Key rotation (only if ever shared/leaked):** Supabase service-role key and anon key
   (Dashboard → Settings → API), and/or `JWT_SECRET` in `.env` — rotating `JWT_SECRET` logs out every user.
   Nothing in the repo contains leaked keys, and there is no git history.
4. **Supabase dashboard check:** confirm RLS is enabled on every table (verified from the anon key:
   all denied) and review Storage bucket `product-photos` policies (photos are intentionally public-read).
5. **Dev dependencies:** 3 high advisories exist only in test tooling (`socket.io-client` chain).
   Optionally run `npm audit fix --force` on a branch copy and re-run `npm test` before accepting.
6. **Demo account:** demo seller login is now disabled by design. If you want demo access again,
   register a fresh seller account or reset that user's password hash from the dashboard.

## Extra findings (not on the 20-point list)

- **E1. CSP allows inline scripts** (`script-src 'unsafe-inline'`) because pages use inline scripts.
  Mitigated by universal output escaping + `script-src-attr 'none'`; removing it needs a nonce refactor.
- **E2. Password change does not revoke other sessions.** Bans/role changes apply instantly (item 10),
  but after a password change, previously issued tokens remain valid until expiry (≤7 days).
  Full fix needs a token-version column + check.
- **E3. No email verification and no password-reset flow.** Anyone can register with any email address,
  and forgotten passwords can only be reset directly in the database. Consider adding both.
- **E4. Rate limiting is in-memory per process** — resets on restart and does not coordinate across
  multiple server instances. Fine for single-instance free hosting; move to a shared store if scaled.
- **E5. Remember-me mismatch (cosmetic):** remember-me cookie is 30 days but the JWT inside expires
  in 7 days, so effective max session is 7 days. Not a vulnerability; noted for expectation-setting.
- **E6. Infrastructure note (not app code):** on this phone container only, ARTEX runs with its
  documented dev isolation opt-out and PostgreSQL runs via a SysV-IPC shim. That is test tooling on
  the owner's device, not part of the deployed app; do not carry those flags to a real server.

## Update (same day, owner asked to complete the manual steps)

- **NODE_ENV=production set** in `.env` and app restarted; login cookie verified live with
  `HttpOnly; Secure; SameSite=Strict`. `CLIENT_URL` remains the localhost origin until a real
  domain is hosted (update only that one variable at deploy time).
- **MFA + token-version code implemented** (`server/mfa.js`, routes in `server/routes/auth.js`,
  enforcement in `server/middleware/auth.js`): TOTP setup/enable/disable/verify endpoints and
  session invalidation on password change. TOTP verified against the RFC 6238 test vector
  (`287082` at 59s). The code is fully backward compatible: until the migration below is applied,
  login behaves exactly as before and `/api/auth/mfa/setup` answers `503`.
  **Remaining owner step (30 seconds):** run `supabase/mfa-token-version.sql` in
  Supabase Dashboard → SQL Editor. Only the account owner can do this (dashboard login).
- **Key rotation:** not performed — no key was found leaked in code/frontend, and there is no git
  history. Rotating uncompromised keys would only break sessions. Rotate `JWT_SECRET`/Supabase keys
  only if they were ever shared outside this device.
- **Dev dependencies:** `npm audit fix --force` was tried on a disposable copy first: it downgraded
  `socket.io-client` to 4.2.0 and left 5 advisories (1 moderate, 4 high) — worse than the current
  3 high dev-only ones. **Not applied** to the real project. Production audit remains 0.
- **Demo account:** stays disabled by design (see item 15); listings unaffected.
- Test suite after all changes: `npm test` → 49 passed, 0 failed.
