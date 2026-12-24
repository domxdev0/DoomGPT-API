# DoomGPT API

Text-AI developer API platform (Grok-API style): developers sign up,
generate an API key (`sk-doom-…`), and call an OpenAI-compatible chat
completions endpoint from their own apps. Red + black design, prominent
sign-up. Text-based AI only — no image or voice endpoints.

## What's inside

- **Landing + docs** — hero, prominent beginner **How to use the DoomGPT
  API** guide (nav link + `#/how-to-use` section: sign up → generate key →
  copy-paste curl/JavaScript/Python examples → read the response → check
  credits/models, plus error table and tips), models, pricing, FAQ, and
  the full endpoint reference under Docs.
- **Auth** — email/password signup & login (PBKDF2-HMAC-SHA256, 100k
  iterations, per-user salt; session cookie HttpOnly/Secure/SameSite=Lax,
  only the token hash stored; generic errors; auth rate limiting; CSRF
  origin checks). Anti-fake-email signup: disposable-domain blocklist,
  typo-domain suggestions, MX/A DNS check (fail-open), Gmail canonical
  dedupe, 5 signups/IP/hour. Email verification (6-digit code, 15-min
  expiry, 5 attempts, resend 1/60s max 5/hour) when a provider is
  configured — existing accounts are grandfathered verified, and with
  no provider configured signup auto-verifies (no-break rule).
  Password reset by 6-digit email code; logged-in users change their
  password from the profile menu (`POST /api/change-password`, current
  password verified, other sessions invalidated).
- **Developer console** — credits balance, usage totals, recent request
  log (no prompt content stored), API key management (generate with
  one-time secret display, only SHA-256 hash stored, revoke, last-used),
  and a playground.
- **Public API** (Bearer `sk-doom-…`, CORS enabled, OpenAI-style errors):
  - `POST /v1/chat/completions` — `{model, messages, temperature?,
    max_tokens?, stream?, stream_options?}` → OpenAI-shaped completion
    + `usage`. `stream:true` returns OpenAI-style SSE
    `chat.completion.chunk` events ending in `data: [DONE]`
    (`stream_options.include_usage` adds a final usage chunk); errors
    stay JSON and credits charge once, only on success.
  - `GET /v1/models` — `doomgpt-1`, `doomgpt-1-mini`.
  - `GET /v1/usage` — credits remaining + totals for the key's account.
- **Credits** — new accounts start at 0 credits and can generate an API key for free, but API calls need credits (402 `insufficient_credits` at 0 — buy a pack before first API call); 1 credit = 1,000 total tokens,
  minimum 1 credit per successful request; charged only on success
  (upstream failure/timeout = no charge); balance never negative;
  402 when out of credits. Paid pricing: $0.01/credit
  ($10 per 1,000 credits / 1M tokens). Credit packs: 10 / 50 / 100 /
  500 / 1,000 / 5,000 credits, paid by bank transfer in Nigeria
  (₦150 / ₦750 / ₦1,500 / ₦7,500 / ₦15,000 / ₦75,000 at
  NGN_PER_USD=1500) or by USDT worldwide
  (0.10 / 0.50 / 1 / 5 / 10 / 50 USDT — same USD price).
- **Promo code (one week only)** — code `00875`, entered on the API
  keys page (`#/keys`), grants **10 free credits once per account**
  (`POST /api/promo/redeem`, signed-in + verified; balance only, not
  marked Paid). Ends end of **Sunday 2026-12-27 Africa/Lagos**
  (last valid instant `2026-12-27T22:59:59Z`); after that the panel
  shows "This promo has ended." and redemption returns
  `PROMO_EXPIRED`. Once-per-account is enforced server-side in D1
  (`promo_redemptions`, primary key user + code; the claim row is the
  lock, so double-submits can't grant twice). The code is a
  server-side constant in `_worker.js` only — never in `index.html`.
  Promo status (`active` / `redeemed`) rides on `GET /api/me` and
  `GET /api/keys`.
- **Limits** — 20 requests/minute per API key; max 50 messages; max
  32,000 message chars; `max_tokens` default 512, max 2,048;
  temperature 0–2 (accepted/validated; effect depends on the upstream
  model). `doomgpt-1-mini` currently routes to the same upstream engine
  as `doomgpt-1`.

## Upstream (owner configuration)

The platform calls the owner's upstream text API server-side; its URL is
never exposed in the frontend, docs, or API responses, so API keys and
credits remain the gate.

- `UPSTREAM_BASE_URL` (wrangler `[vars]`, default
  `<owner upstream URL — see wrangler.toml [vars]>`) — adapter POSTs `{messages}` to
  `{UPSTREAM_BASE_URL}/` and parses `{response}`; developer messages and
  the response content pass through **as-is** (no injected system prompt,
  no persona filtering — the owner manages the upstream prompt).
  60s timeout; failure → 502 with no credit charge. Token usage is
  estimated from text length (upstream returns none).
- `BREVO_API_KEY` (preferred) or `RESEND_API_KEY` — optional **secrets**
  enabling email verification + email password reset, with
  `EMAIL_FROM` (e.g. `DoomGPT <you@example.com>`) as the sender. Set via
  Cloudflare Pages secrets, never in code/`wrangler.toml`. Until one is
  set, signup auto-verifies and `/api/health` reports
  `email_configured:false`.
- `USDT_ADDRESS` + `USDT_NETWORK` (e.g. `TRC20`, `BEP20`) — **secrets**
  enabling USDT checkout (Cloudflare Pages secrets, never in
  code/`wrangler.toml`). Until both are set, the console shows USDT as
  coming soon and USDT order creation returns 503
  `USDT_NOT_CONFIGURED`; bank transfer is unaffected. Buyers send the
  exact USDT amount on that network, then submit tx hash (optional)
  and/or a screenshot; AI auto-approves when amount + receiving wallet
  match, otherwise the admin confirms manually.
- `UPSTREAM_API_KEY` — optional **secret** (Cloudflare dashboard or
  `wrangler pages secret put UPSTREAM_API_KEY`); sent as Bearer auth when
  set. **Important:** the upstream is currently unauthenticated and
  public — anyone who learns its URL can bypass DoomGPT API billing.
  Add auth to the upstream worker and set this secret.
- `UPSTREAM_BASE_URL=workers-ai` — config-only fallback using the
  Workers AI binding instead of the owner's upstream.

## Stack & deploy

Single-page `index.html` + `_worker.js` (Cloudflare Pages advanced mode:
`/api/*` and `/v1/*` in the worker, everything else via `env.ASSETS`) +
D1 (`DB` binding) + Workers AI (`AI` binding, fallback only). No build
step. Tables auto-create on first API use. `GET /api/health` reports
version and binding presence.

Deploy steps (not yet done):
1. Create a GitHub repo and push these `deploy/` files to its root.
2. Create the free D1 database `doomgpt-api-db`; put its id in
   `wrangler.toml` replacing `REPLACE_WITH_D1_DATABASE_ID`.
3. Create a Cloudflare Pages project `doomgpt-api` from the repo
   (production branch `main`, no framework, no build command, output
   directory = repo root). Bindings come from `wrangler.toml`
   (D1 `DB`, Workers AI `AI`); add them in dashboard Settings → Bindings
   if a git deploy doesn't apply them.
4. Optionally set the `UPSTREAM_API_KEY` secret (see above).
5. Verify `/api/health`, then signup → generate key →
   `POST /v1/chat/completions` with the key.

## Local tests

From the project folder (parent of `deploy/`):
`node --test tests/backend.test.mjs` — backend suite with a D1 stub on
real SQLite and mocked upstream/AI. Frontend harness + mock server are in
`tests/` (see `screenshots/TEST-NOTES.md`).
