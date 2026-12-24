// DoomGPT API v1 — Cloudflare Pages advanced-mode worker.
//
// Routing: /api/* (console, session-cookie auth) and /v1/* (public,
// Bearer API-key auth, OpenAI-compatible) are handled here; everything
// else is served from the static assets binding (env.ASSETS).
//
// Bindings expected (see wrangler.toml):
//   env.DB     — D1 database "doomgpt-api-db" (tables auto-created)
//   env.AI     — Workers AI (config-only fallback upstream, see below)
//   env.ASSETS — Pages static assets (automatic in advanced mode)
// Upstream (the owner's own text API; server config only — its URL and
// model id must NEVER appear in frontend/docs/public responses):
//   env.UPSTREAM_BASE_URL   — upstream base URL; defaults to
//                             DEFAULT_UPSTREAM_BASE_URL below when unset.
//                             Set to exactly "workers-ai" to use the
//                             Workers AI fallback (env.AI) instead.
//   env.UPSTREAM_API_KEY    — optional SECRET, sent as a Bearer token if
//                             set; set via dashboard/wrangler secret,
//                             never in code or wrangler.toml
// Email verification / reset (provider-ready; ALL values are secrets set
// in Cloudflare, never committed):
//   env.BREVO_API_KEY       — preferred provider (Brevo transactional API)
//   env.RESEND_API_KEY      — fallback provider (Resend API)
//   env.EMAIL_FROM          — sender, e.g. "DoomGPT <you@example.com>"
// If neither key is configured, signup auto-verifies (no-break rule) so
// deploying before the key is set cannot lock anyone out.
//
// No imports, no dependencies, no secrets in code. Contract: ../CONTRACT.md.

const VERSION = "v1";
const SESSION_COOKIE = "doom_session";
const SESSION_MAX_AGE_S = 30 * 24 * 60 * 60; // 30 days
const PBKDF2_ITERATIONS = 100000;
const MAX_BODY_BYTES = 128 * 1024;
const STARTING_CREDITS = 0; // pay as you enter: no free signup credits
// One-week promo (owner direction 2026-12-24): entering this code on the
// API keys page grants PROMO_CREDITS once per account. The code lives
// ONLY here, server-side — it must never appear in index.html or any
// public response. Ends end of Sunday 2026-12-27 Africa/Lagos
// (UTC+1), i.e. the last valid instant is 2026-12-27T22:59:59Z.
const PROMO_CODE = "00875";
const PROMO_CREDITS = 10;
const PROMO_EXPIRES_AT_MS = Date.parse("2026-12-27T22:59:59Z");
const MAX_ACTIVE_KEYS = 10;
const KEY_PREFIX = "sk-doom-";
const RATE_LIMIT_PER_MINUTE = 20;
const AUTH_MAX_FAILURES = 10;
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const SIGNUP_MAX_PER_IP_PER_HOUR = 5;
const SIGNUP_WINDOW_MS = 60 * 60 * 1000;
const EMAIL_CODE_TTL_MS = 15 * 60 * 1000;
const EMAIL_CODE_MAX_ATTEMPTS = 5;
const EMAIL_RESEND_COOLDOWN_MS = 60 * 1000;
const EMAIL_MAX_SENDS_PER_HOUR = 5;
const MAX_MESSAGES = 50;
const MAX_MESSAGE_CHARS = 32000;
const DEFAULT_MAX_TOKENS = 512;
const MAX_MAX_TOKENS = 2048;
const UPSTREAM_TIMEOUT_MS = 60000;

// Default upstream: the owner's own text API. Server-side only — this URL
// must never be exposed in frontend/docs/public API responses, errors, or
// health. Override with env UPSTREAM_BASE_URL (wrangler [vars]); setting
// it to exactly "workers-ai" selects the Workers AI fallback instead.
const DEFAULT_UPSTREAM_BASE_URL = "https://doomapi.2gpt.workers.dev";

// Public model id -> Workers AI model id (config-only fallback upstream,
// used only when UPSTREAM_BASE_URL is exactly "workers-ai"). By default
// both public models route to the same custom upstream above.
// Verified against Cloudflare docs 2026-12-17:
// - flagship @cf/meta/llama-3.1-8b-instruct-fast remains active (the -fast
//   variants were explicitly kept in the 2026 deprecation rounds).
// - the smaller Llama instruct models (@cf/meta/llama-3.2-1b/3b-instruct)
//   were deprecated 2026-11-20 and now return 410 Gone, so doomgpt-1-mini
//   maps to the verified-active, cheaper @cf/ibm-granite/granite-4.0-h-micro
//   ($0.017/$0.112 per M input/output tokens vs ~$0.045/$0.384 flagship).
const MODELS = {
  "doomgpt-1": "@cf/meta/llama-3.1-8b-instruct-fast",
  "doomgpt-1-mini": "@cf/ibm-granite/granite-4.0-h-micro",
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

// Console (/api) error shape: { error: string, code: string }
function apiErrorResponse(status, error, code, extra = {}) {
  return jsonResponse(status, { error, ...(code ? { code } : {}), ...extra });
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
};

// Public (/v1) error shape: OpenAI-style { error: { message, type, code } }
function v1ErrorResponse(status, message, code, type) {
  const types = {
    400: "invalid_request_error",
    401: "authentication_error",
    402: "insufficient_credits",
    404: "invalid_request_error",
    405: "invalid_request_error",
    429: "rate_limit_error",
    502: "api_error",
    503: "api_error",
  };
  return jsonResponse(
    status,
    { error: { message, type: type || types[status] || "api_error", code } },
    CORS_HEADERS
  );
}

function bytesToBase64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Password hashing: PBKDF2-HMAC-SHA256 via WebCrypto, per-user salt.
// pass_hash is self-describing: "pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>"
// (the salt is also stored in its own column per the contract schema).
// ---------------------------------------------------------------------------

async function pbkdf2(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256
  );
  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return {
    passHash: `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`,
    salt: bytesToBase64(salt),
  };
}

async function verifyPassword(password, stored) {
  try {
    const [scheme, iterStr, saltB64, hashB64] = String(stored).split("$");
    if (scheme !== "pbkdf2-sha256") return false;
    const iterations = Number.parseInt(iterStr, 10);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 10000000) return false;
    const expected = base64ToBytes(hashB64);
    const actual = await pbkdf2(password, base64ToBytes(saltB64), iterations);
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// Fixed dummy hash so login for an unknown email still pays the PBKDF2 cost,
// blunting timing-based account enumeration. Not a secret; never matches.
const DUMMY_PASSWORD_HASH =
  "pbkdf2-sha256$100000$ZG9vbWdwdC1kdW1teS1zYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

// Constant-time-ish hex hash comparison (email codes).
function hashEquals(a, b) {
  const enc = new TextEncoder();
  return timingSafeEqual(enc.encode(String(a)), enc.encode(String(b)));
}

// ---------------------------------------------------------------------------
// Schema — auto-created on first API use, cached per DB binding (per isolate
// in production; a WeakMap keeps separate DBs in tests from sharing state).
// No prompt/response content is ever stored: usage_log holds counts only.
// ---------------------------------------------------------------------------

const schemaPromises = new WeakMap();

function ensureSchema(db) {
  let pending = schemaPromises.get(db);
  if (!pending) {
    pending = (async () => {
      await db.batch([
        db.prepare(`CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          pass_hash TEXT NOT NULL,
          salt TEXT NOT NULL,
          credits INTEGER NOT NULL DEFAULT ${STARTING_CREDITS},
          created_at INTEGER NOT NULL,
          banned_at INTEGER,
          subscription_status TEXT,
          subscription_credits INTEGER NOT NULL DEFAULT 0,
          subscribed_at INTEGER,
          recovery_code_hash TEXT, -- legacy column, no longer used
          canonical_email TEXT,
          email_verified_at INTEGER
        )`),
        db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
          token_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          expires_at INTEGER NOT NULL
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS api_keys (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          name TEXT NOT NULL,
          key_hash TEXT NOT NULL UNIQUE,
          prefix TEXT NOT NULL,
          last4 TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER,
          revoked_at INTEGER
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id, created_at DESC)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS usage_log (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          key_id TEXT REFERENCES api_keys(id),
          model TEXT NOT NULL,
          status TEXT NOT NULL,
          latency_ms INTEGER NOT NULL DEFAULT 0,
          prompt_tokens INTEGER NOT NULL DEFAULT 0,
          completion_tokens INTEGER NOT NULL DEFAULT 0,
          credits_charged INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_usage_user_time ON usage_log(user_id, created_at DESC)`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_usage_key_time ON usage_log(key_id, created_at DESC)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS auth_attempts (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          ip_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_auth_attempts_lookup ON auth_attempts(email, ip_hash, created_at)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS signup_log (
          id TEXT PRIMARY KEY,
          ip_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_signup_log_ip_time ON signup_log(ip_hash, created_at)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS email_codes (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          purpose TEXT NOT NULL,
          code_hash TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          last_sent_at INTEGER,
          created_at INTEGER NOT NULL,
          UNIQUE(user_id, purpose)
        )`),
        db.prepare(`CREATE TABLE IF NOT EXISTS email_sends (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          purpose TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_email_sends_user ON email_sends(user_id, purpose, created_at)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS payment_orders (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id),
          reference TEXT NOT NULL UNIQUE,
          pack_credits INTEGER NOT NULL,
          amount_usd_cents INTEGER NOT NULL,
          amount_ngn INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          sender_name TEXT,
          sender_bank TEXT,
          transfer_reference TEXT,
          method TEXT,
          currency TEXT,
          tx_hash TEXT,
          sender_wallet TEXT,
          proof_image TEXT,
          ai_status TEXT,
          ai_detail TEXT,
          created_at INTEGER NOT NULL,
          submitted_at INTEGER,
          decided_at INTEGER
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_user ON payment_orders(user_id, created_at DESC)`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_status ON payment_orders(status, created_at DESC)`),
        db.prepare(`CREATE TABLE IF NOT EXISTS promo_redemptions (
          id TEXT NOT NULL UNIQUE,
          user_id TEXT NOT NULL REFERENCES users(id),
          code TEXT NOT NULL,
          credits_granted INTEGER NOT NULL,
          redeemed_at INTEGER NOT NULL,
          PRIMARY KEY (user_id, code)
        )`),
      ]);
      // Migration for DBs created before proof/AI columns existed:
      // CREATE TABLE IF NOT EXISTS does not add columns to an existing table.
      try {
        const { results } = await db.prepare("PRAGMA table_info(payment_orders)").all();
        const cols = new Set((results || []).map((r) => r.name));
        for (const col of ["proof_image", "ai_status", "ai_detail", "method", "currency", "tx_hash", "sender_wallet"]) {
          if (!cols.has(col)) {
            await db.prepare(`ALTER TABLE payment_orders ADD COLUMN ${col} TEXT`).run();
          }
        }
      } catch {
        for (const col of ["proof_image", "ai_status", "ai_detail", "method", "currency", "tx_hash", "sender_wallet"]) {
          try { await db.prepare(`ALTER TABLE payment_orders ADD COLUMN ${col} TEXT`).run(); } catch { /* already exists */ }
        }
      }
      // Orders created before USDT checkout existed are bank transfer / NGN.
      try {
        await db.prepare("UPDATE payment_orders SET method = 'bank' WHERE method IS NULL OR method = ''").run();
        await db.prepare("UPDATE payment_orders SET currency = 'ngn' WHERE currency IS NULL OR currency = ''").run();
      } catch { /* columns race: another isolate migrated first */ }
      // Migration for admin account actions (ban / subscription).
      const userCols = [
        ["banned_at", "INTEGER"],
        ["subscription_status", "TEXT"],
        ["subscription_credits", "INTEGER NOT NULL DEFAULT 0"],
        ["subscribed_at", "INTEGER"],
        ["recovery_code_hash", "TEXT"],
        ["canonical_email", "TEXT"],
        ["email_verified_at", "INTEGER"],
      ];
      let emailVerifiedColNew = false;
      try {
        const { results } = await db.prepare("PRAGMA table_info(users)").all();
        const cols = new Set((results || []).map((r) => r.name));
        emailVerifiedColNew = !cols.has("email_verified_at") && cols.size > 0;
        for (const [col, type] of userCols) {
          if (!cols.has(col)) await db.prepare(`ALTER TABLE users ADD COLUMN ${col} ${type}`).run();
        }
      } catch {
        for (const [col, type] of userCols) {
          try { await db.prepare(`ALTER TABLE users ADD COLUMN ${col} ${type}`).run(); } catch { /* already exists */ }
        }
      }
      // Grandfathering: accounts that existed before email verification
      // are verified. This runs ONLY in the migration that first adds
      // the column — later pending (unverified) users are untouched.
      if (emailVerifiedColNew) {
        try {
          await db
            .prepare("UPDATE users SET email_verified_at = COALESCE(created_at, ?) WHERE email_verified_at IS NULL")
            .bind(Date.now())
            .run();
        } catch { /* column race: another isolate migrated first */ }
      }
      // Backfill canonical_email for pre-existing accounts (Gmail
      // dot/+tag dedupe), then enforce uniqueness. If legacy duplicates
      // already exist the index creation fails and is skipped — the
      // signup-time canonical check still blocks new duplicates.
      try {
        const { results } = await db
          .prepare("SELECT id, email FROM users WHERE canonical_email IS NULL")
          .all();
        for (const row of results || []) {
          await db
            .prepare("UPDATE users SET canonical_email = ? WHERE id = ?")
            .bind(canonicalEmail(row.email), row.id)
            .run();
        }
        await db
          .prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_canonical_email ON users(canonical_email)")
          .run();
      } catch { /* legacy duplicates: signup check still applies */ }
    })();
    // Don't cache a failed init — the next request should retry.
    pending.catch(() => schemaPromises.delete(db));
    schemaPromises.set(db, pending);
  }
  return pending;
}

// ---------------------------------------------------------------------------
// Request plumbing
// ---------------------------------------------------------------------------

// One error type for both surfaces; renderers map it to {error,code} on /api
// and OpenAI-style on /v1. `code` is the machine code (lowercase on /v1
// contract paths, e.g. insufficient_credits; console codes are uppercase).
class HttpError extends Error {
  constructor(status, message, code, extra) {
    super(message);
    this.status = status;
    this.messageText = message;
    this.code = code;
    this.extra = extra;
  }
}

async function readJsonBody(request, maxBytes = MAX_BODY_BYTES) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > maxBytes) {
    throw new HttpError(413, "Request body too large.", "BODY_TOO_LARGE");
  }
  const text = await request.text();
  if (text.length > maxBytes) {
    throw new HttpError(413, "Request body too large.", "BODY_TOO_LARGE");
  }
  if (!text.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, "Request body must be valid JSON.", "INVALID_JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Request body must be a JSON object.", "INVALID_JSON");
  }
  return parsed;
}

// CSRF layer 2 (SameSite=Lax is layer 1): if an Origin header is present on a
// state-changing console request, its host must match the request host.
// (/v1 uses Bearer keys, no cookies, so no CSRF surface there.)
function checkCsrf(request, url) {
  if (request.method === "GET" || request.method === "HEAD") return;
  const origin = request.headers.get("origin");
  if (!origin) return;
  let originHost;
  try {
    originHost = new URL(origin).host;
  } catch {
    throw new HttpError(403, "Cross-origin request blocked.", "CSRF");
  }
  if (originHost !== url.host) {
    throw new HttpError(403, "Cross-origin request blocked.", "CSRF");
  }
}

function parseCookies(request) {
  const header = request.headers.get("cookie") || "";
  const cookies = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    cookies[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  return cookies;
}

function sessionCookieHeader(token) {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MAX_AGE_S}`;
}

function clearedCookieHeader() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

async function createSession(db, userId) {
  const token = bytesToBase64Url(randomBytes(32));
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  await db
    .prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(tokenHash, userId, now + SESSION_MAX_AGE_S * 1000)
    .run();
  return token;
}

// Returns the user row for a valid session cookie, else null.
// Expired sessions are rejected and deleted on sight.
async function getSessionUser(request, db) {
  const token = parseCookies(request)[SESSION_COOKIE];
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await db
    .prepare(
      `SELECT u.id, u.email, u.credits, u.created_at, u.banned_at, u.subscription_status, u.subscription_credits, u.subscribed_at, u.email_verified_at, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .bind(tokenHash)
    .first();
  if (!row) return null;
  if (row.expires_at <= Date.now()) {
    await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }
  return row;
}

async function requireUser(request, db) {
  const user = await getSessionUser(request, db);
  if (!user) throw new HttpError(401, "Please log in first.", "LOGIN_REQUIRED");
  if (user.banned_at != null) {
    throw new HttpError(403, "This account has been banned.", "ACCOUNT_BANNED");
  }
  return user;
}

function isAdminUser(user, env) {
  const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
  return !!adminEmail && !!user && String(user.email || "").toLowerCase() === adminEmail;
}

// ---------------------------------------------------------------------------
// Email verification + email password reset (provider-ready).
// Secrets (Cloudflare only, never committed): BREVO_API_KEY (preferred)
// or RESEND_API_KEY, plus EMAIL_FROM. NO-BREAK RULE: with no provider
// key configured, signup auto-verifies exactly as before.
// ---------------------------------------------------------------------------

function emailProvider(env) {
  if (env && String(env.BREVO_API_KEY || "").trim()) return "brevo";
  if (env && String(env.RESEND_API_KEY || "").trim()) return "resend";
  return null;
}
function emailConfigured(env) {
  return emailProvider(env) !== null;
}
function isEmailVerified(user, env) {
  if (!user) return false;
  if (isAdminUser(user, env)) return true; // admin always verified
  return user.email_verified_at != null;
}

async function requireVerifiedUser(request, env) {
  const user = await requireUser(request, env.DB);
  if (!isEmailVerified(user, env)) {
    throw new HttpError(
      403,
      "Verify your email first — enter the 6-digit code we sent you.",
      "EMAIL_NOT_VERIFIED"
    );
  }
  return user;
}

function parseEmailFrom(env) {
  const raw = String((env && env.EMAIL_FROM) || "").trim();
  const match = /^(.*?)<([^<>]+)>$/.exec(raw);
  if (match) return { name: match[1].trim() || "DoomGPT", email: match[2].trim() };
  if (raw) return { name: "DoomGPT", email: raw };
  return { name: "DoomGPT", email: "" };
}

function emailHtml({ heading, intro, code, footer }) {
  return `<!doctype html><html><body style="margin:0;background:#000;font-family:Arial,Helvetica,sans-serif;color:#f5f5f5">
<div style="max-width:520px;margin:0 auto;padding:40px 24px">
<div style="font-size:22px;font-weight:800;letter-spacing:-.02em"><span style="color:#e50914">&gt;_</span> DoomGPT <span style="color:#e50914;font-size:13px;letter-spacing:.14em">API</span></div>
<h1 style="font-size:28px;margin:32px 0 12px">${heading}</h1>
<p style="color:#a3a3a3;font-size:16px;line-height:1.6;margin:0 0 28px">${intro}</p>
<div style="background:#111;border:1px solid #333;border-top:3px solid #e50914;border-radius:12px;padding:28px;text-align:center">
<div style="font-size:44px;font-weight:800;letter-spacing:.35em;color:#fff">${code}</div>
<div style="color:#a3a3a3;font-size:13px;margin-top:10px">This code expires in 15 minutes.</div>
</div>
<p style="color:#737373;font-size:13px;line-height:1.6;margin:28px 0 0">${footer}</p>
</div></body></html>`;
}

// Sends one email via Brevo (preferred) or Resend. Never throws:
// returns { ok, provider } so callers can offer resend on failure.
async function sendEmail(env, { to, subject, heading, intro, code, footer }) {
  const provider = emailProvider(env);
  if (!provider) return { ok: false, provider: null };
  const from = parseEmailFrom(env);
  const html = emailHtml({ heading, intro, code, footer });
  const text = `${heading}\n\n${intro}\n\nYour code: ${code}\nIt expires in 15 minutes.\n\n${footer}`;
  const doFetch = env && typeof env.EMAIL_FETCH === "function" ? env.EMAIL_FETCH : fetch;
  try {
    let res;
    if (provider === "brevo") {
      res = await doFetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "api-key": String(env.BREVO_API_KEY).trim(),
          "Content-Type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          sender: { name: from.name, email: from.email },
          to: [{ email: to }],
          subject,
          htmlContent: html,
          textContent: text,
        }),
      });
    } else {
      res = await doFetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${String(env.RESEND_API_KEY).trim()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: from.email ? `${from.name} <${from.email}>` : from.name,
          to: [to],
          subject,
          html,
          text,
        }),
      });
    }
    return { ok: !!(res && res.ok), provider };
  } catch {
    return { ok: false, provider };
  }
}

function generateEmailCode() {
  // Rejection sampling for an unbiased 000000-999999.
  for (;;) {
    const n = new DataView(randomBytes(4).buffer).getUint32(0);
    if (n < 4294000000) return String(n % 1000000).padStart(6, "0");
  }
}

async function emailCodeHash(userId, purpose, code) {
  return sha256Hex(`${userId}:${purpose}:${code}`);
}

// Creates (or replaces) a code and emails it. Records the send only on
// provider success, so a failed send can be retried immediately.
async function issueEmailCode(env, user, purpose) {
  const db = env.DB;
  const code = generateEmailCode();
  const now = Date.now();
  await db
    .prepare(
      `INSERT INTO email_codes (id, user_id, purpose, code_hash, expires_at, attempts, last_sent_at, created_at)
       VALUES (?, ?, ?, ?, ?, 0, NULL, ?)
       ON CONFLICT(user_id, purpose) DO UPDATE SET
         code_hash = excluded.code_hash, expires_at = excluded.expires_at,
         attempts = 0, created_at = excluded.created_at`
    )
    .bind(crypto.randomUUID(), user.id, purpose, await emailCodeHash(user.id, purpose, code), now + EMAIL_CODE_TTL_MS, now)
    .run();
  const isVerify = purpose === "verify";
  const sent = await sendEmail(env, {
    to: user.email,
    subject: isVerify ? `${code} is your DoomGPT verification code` : `${code} is your DoomGPT password reset code`,
    heading: isVerify ? "Verify your email" : "Reset your password",
    intro: isVerify
      ? "Enter this code to finish creating your DoomGPT API account."
      : "Enter this code to set a new password for your DoomGPT API account.",
    code,
    footer: isVerify
      ? "If you didn't create a DoomGPT account, you can ignore this email."
      : "If you didn't ask to reset your password, you can ignore this email — your password stays the same.",
  });
  if (sent.ok) {
    await db.batch([
      db.prepare("UPDATE email_codes SET last_sent_at = ? WHERE user_id = ? AND purpose = ?").bind(now, user.id, purpose),
      db.prepare("INSERT INTO email_sends (id, user_id, purpose, created_at) VALUES (?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, purpose, now),
      db.prepare("DELETE FROM email_sends WHERE created_at <= ?").bind(now - 60 * 60 * 1000),
    ]);
  }
  return { sent: sent.ok, provider: sent.provider };
}

// Send-rate gate shared by resend + forgot-password: 1 per 60s,
// max 5 sends per hour per user+purpose. Returns retry seconds or 0.
async function emailSendRetryAfter(db, userId, purpose) {
  const now = Date.now();
  const codeRow = await db
    .prepare("SELECT last_sent_at FROM email_codes WHERE user_id = ? AND purpose = ?")
    .bind(userId, purpose)
    .first();
  if (codeRow && codeRow.last_sent_at && now - codeRow.last_sent_at < EMAIL_RESEND_COOLDOWN_MS) {
    return Math.ceil((EMAIL_RESEND_COOLDOWN_MS - (now - codeRow.last_sent_at)) / 1000);
  }
  const sends = await db
    .prepare("SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM email_sends WHERE user_id = ? AND purpose = ? AND created_at > ?")
    .bind(userId, purpose, now - 60 * 60 * 1000)
    .first();
  if (sends && sends.n >= EMAIL_MAX_SENDS_PER_HOUR) {
    return Math.max(1, Math.ceil(((sends.oldest || now) + 60 * 60 * 1000 - now) / 1000));
  }
  return 0;
}

// Checks a presented code. Returns "ok" | "expired" | "invalid" |
// "too_many_attempts". Wrong guesses count toward the 5-attempt cap;
// hitting it destroys the code so a new one must be requested.
async function checkEmailCode(db, userId, purpose, presented) {
  const row = await db
    .prepare("SELECT code_hash, expires_at, attempts FROM email_codes WHERE user_id = ? AND purpose = ?")
    .bind(userId, purpose)
    .first();
  const code = typeof presented === "string" ? presented.trim() : "";
  const presentedHash = await emailCodeHash(userId, purpose, /^\d{6}$/.test(code) ? code : "------");
  if (!row) return "invalid";
  if (row.expires_at <= Date.now()) return "expired";
  if (row.attempts >= EMAIL_CODE_MAX_ATTEMPTS) return "too_many_attempts";
  if (/^\d{6}$/.test(code) && hashEquals(presentedHash, row.code_hash)) {
    await db.prepare("DELETE FROM email_codes WHERE user_id = ? AND purpose = ?").bind(userId, purpose).run();
    return "ok";
  }
  const attempts = row.attempts + 1;
  if (attempts >= EMAIL_CODE_MAX_ATTEMPTS) {
    await db.prepare("DELETE FROM email_codes WHERE user_id = ? AND purpose = ?").bind(userId, purpose).run();
    return "too_many_attempts";
  }
  await db
    .prepare("UPDATE email_codes SET attempts = ? WHERE user_id = ? AND purpose = ?")
    .bind(attempts, userId, purpose)
    .run();
  return "invalid";
}

// Generating an API key is free for any signed-in, email-verified
// account — no payment or credit balance required (owner direction
// 2026-12-24, reversing the 2026-12-20 pay-first key gate). Credits
// gate API *calls* instead: runCompletion returns 402
// insufficient_credits at a 0 balance until the user buys a pack.
async function canGenerateKey(db, user, env) {
  return isEmailVerified(user, env);
}

// ---------------------------------------------------------------------------
// Auth rate limiting: D1-backed failure counter keyed by email + IP hash.
// Only the SHA-256 of the IP is stored — never the raw IP.
// ---------------------------------------------------------------------------

async function authIpHash(request) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  return sha256Hex(ip);
}

async function checkAuthRateLimit(db, email, ipHash) {
  const since = Date.now() - AUTH_WINDOW_MS;
  const row = await db
    .prepare(
      "SELECT COUNT(*) AS n FROM auth_attempts WHERE email = ? AND ip_hash = ? AND created_at > ?"
    )
    .bind(email, ipHash, since)
    .first();
  if (row && row.n >= AUTH_MAX_FAILURES) {
    throw new HttpError(
      429,
      "Too many failed attempts. Please wait 15 minutes and try again.",
      "RATE_LIMITED"
    );
  }
}

async function recordAuthFailure(db, email, ipHash) {
  const now = Date.now();
  await db.batch([
    db
      .prepare("INSERT INTO auth_attempts (id, email, ip_hash, created_at) VALUES (?, ?, ?, ?)")
      .bind(crypto.randomUUID(), email, ipHash, now),
    // Opportunistic cleanup so the table doesn't grow unbounded.
    db.prepare("DELETE FROM auth_attempts WHERE created_at <= ?").bind(now - AUTH_WINDOW_MS),
  ]);
}

async function clearAuthFailures(db, email, ipHash) {
  await db
    .prepare("DELETE FROM auth_attempts WHERE email = ? AND ip_hash = ?")
    .bind(email, ipHash)
    .run();
}

// ---------------------------------------------------------------------------
// Anti-fake-email signup protections. Credits already block API use
// without payment (keys themselves are free to generate); these stop
// throwaway accounts being created at all:
// disposable-domain blocklist, typo-domain suggestions, an MX/A DNS
// check (fail-open on lookup errors), Gmail canonical dedupe, and a
// per-IP signup rate limit.
// ---------------------------------------------------------------------------

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  "mailinator.com", "tempmail.com", "temp-mail.org", "temp-mail.com",
  "temp-mail.io", "tempmail.io", "tempmailo.com", "tempmail.plus",
  "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
  "guerrillamail.info", "guerrillamail.biz", "guerrillamail.de",
  "guerrillamailblock.com", "grr.la", "sharklasers.com", "pokemail.net",
  "10minutemail.com", "10minutemail.net", "10minutemail.org",
  "yopmail.com", "yopmail.net", "yopmail.fr", "yopmail.gq",
  "throwaway.email", "throwawaymail.com", "fakeinbox.com",
  "getnada.com", "nada.email", "disposablemail.com", "maildrop.cc",
  "trashmail.com", "trashmail.net", "trashmail.org", "trashmail.de",
  "trash-mail.com", "trash-mail.de", "mailnesia.com", "mailcatch.com",
  "mintemail.com", "mohmal.com", "emailondeck.com", "tempinbox.com",
  "tmpmail.org", "tmpmail.net", "burnermail.io", "spam4.me",
  "dispostable.com", "mailnull.com", "mytrashmail.com", "tempemail.com",
  "tempemail.net", "temporaryemail.net", "temporaryinbox.com",
  "inboxbear.com", "harakirimail.com", "jetable.org", "mailexpire.com",
  "mailsac.com", "meltmail.com", "oneoffemail.com", "pookmail.com",
  "quickinbox.com", "spambog.com", "spambox.us", "spamex.com",
  "spamfree24.org", "spamgourmet.com", "spamhole.com", "spaml.com",
  "tempe-mail.com", "tempmail.eu", "tempmail.it", "tempmailer.com",
  "tempmails.com", "tmail.ws", "tmailinator.com", "trashinbox.com",
  "trashmailer.com", "trashymail.com", "wegwerfmail.de",
  "wegwerfmail.net", "wegwerfmail.org", "zehnminutenmail.de",
  "zippymail.info", "mail-temp.com", "mailtemp.com", "tempmailaddress.com",
  "fakemail.net", "fakemailgenerator.com", "emailfake.com",
  "generator.email", "inboxkitten.com", "mailpoof.com", "minuteinbox.com",
  "moakt.com", "mvrht.com", "mytemp.email", "owlymail.com",
  "tempail.com", "tempinbox.xyz", "tempmail.dev", "tempmail.ninja",
  "tempmail.space", "tempmail.website", "tempmailer.net",
  "throwawaymail.net", "trashmail.io", "yopmail.info",
]);

const TYPO_EMAIL_DOMAINS = {
  "gmail.co": "gmail.com",
  "gmial.com": "gmail.com",
  "gamil.com": "gmail.com",
  "gmail.con": "gmail.com",
  "gmail.cm": "gmail.com",
  "gmal.com": "gmail.com",
  "googlemail.co": "gmail.com",
  "yahooo.com": "yahoo.com",
  "yaho.com": "yahoo.com",
  "yahoo.co": "yahoo.com",
  "hotmial.com": "hotmail.com",
  "hotmal.com": "hotmail.com",
  "hotmail.co": "hotmail.com",
  "outlok.com": "outlook.com",
  "outlook.co": "outlook.com",
  "icloud.co": "icloud.com",
  "protonmail.co": "protonmail.com",
};

// Gmail ignores dots in the local part and everything after '+', and
// googlemail.com is the same mailbox as gmail.com — canonicalise so one
// Gmail inbox can't register many accounts.
function canonicalEmail(email) {
  const normalized = String(email || "").trim().toLowerCase();
  const at = normalized.lastIndexOf("@");
  if (at === -1) return normalized;
  let local = normalized.slice(0, at);
  let domain = normalized.slice(at + 1);
  if (domain === "gmail.com" || domain === "googlemail.com") {
    local = local.split("+")[0].replace(/\./g, "");
    domain = "gmail.com";
  }
  return `${local}@${domain}`;
}

function emailDomain(email) {
  const at = String(email).lastIndexOf("@");
  return at === -1 ? "" : String(email).slice(at + 1).toLowerCase();
}

function isDisposableDomain(domain) {
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) return true;
  // Subdomains of a disposable provider are disposable too.
  const parts = domain.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    if (DISPOSABLE_EMAIL_DOMAINS.has(parts.slice(i).join("."))) return true;
  }
  return false;
}

// DNS-over-HTTPS MX check with A-record fallback. Returns true when the
// domain can plausibly receive mail. Lookup errors fail OPEN (a DNS
// outage must not block real signups); only a definitive "no MX and no
// A" (or NXDOMAIN) rejects. env.EMAIL_DNS_LOOKUP may inject a lookup
// function (domain, type) -> { Status, Answer } for tests.
async function emailDomainCanReceiveMail(env, domain) {
  const lookup = async (type) => {
    if (env && typeof env.EMAIL_DNS_LOOKUP === "function") {
      return env.EMAIL_DNS_LOOKUP(domain, type);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`,
        { headers: { accept: "application/dns-json" }, signal: controller.signal }
      );
      if (!res.ok) throw new Error("dns lookup failed");
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  };
  const hasAnswer = (data, typeNum) =>
    !!data && Array.isArray(data.Answer) && data.Answer.some((a) => a && a.type === typeNum);
  try {
    const mx = await lookup("MX");
    if (mx && mx.Status === 3) return false; // NXDOMAIN
    if (hasAnswer(mx, 15)) return true;
    const a = await lookup("A");
    if (a && a.Status === 3) return false;
    if (hasAnswer(a, 1)) return true;
    // Both lookups answered definitively with nothing: can't receive mail.
    if (mx && a && mx.Status === 0 && a.Status === 0) return false;
    return true; // anything ambiguous fails open
  } catch {
    return true; // fail open
  }
}

// Throws HttpError when the signup email looks fake. Order: typo ->
// disposable -> DNS, so the most helpful message wins.
async function checkSignupEmail(env, email) {
  const domain = emailDomain(email);
  const suggestion = TYPO_EMAIL_DOMAINS[domain];
  if (suggestion) {
    throw new HttpError(
      400,
      `Did you mean ${email.slice(0, email.lastIndexOf("@") + 1)}${suggestion}? Check your email address and try again.`,
      "INVALID_EMAIL"
    );
  }
  if (isDisposableDomain(domain)) {
    throw new HttpError(
      400,
      "Use a real email address — temporary/disposable emails are not allowed.",
      "DISPOSABLE_EMAIL"
    );
  }
  if (!(await emailDomainCanReceiveMail(env, domain))) {
    throw new HttpError(
      400,
      "That email domain can't receive mail. Check your email address and try again.",
      "INVALID_EMAIL_DOMAIN"
    );
  }
}

async function checkSignupRateLimit(db, ipHash) {
  const since = Date.now() - SIGNUP_WINDOW_MS;
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM signup_log WHERE ip_hash = ? AND created_at > ?")
    .bind(ipHash, since)
    .first();
  if (row && row.n >= SIGNUP_MAX_PER_IP_PER_HOUR) {
    throw new HttpError(
      429,
      "Too many accounts created from this connection. Please wait an hour and try again.",
      "SIGNUP_RATE_LIMITED"
    );
  }
}

async function recordSignup(db, ipHash) {
  const now = Date.now();
  await db.batch([
    db.prepare("INSERT INTO signup_log (id, ip_hash, created_at) VALUES (?, ?, ?)").bind(crypto.randomUUID(), ipHash, now),
    db.prepare("DELETE FROM signup_log WHERE created_at <= ?").bind(now - SIGNUP_WINDOW_MS),
  ]);
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function validateCredentials(body) {
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, "Please enter a valid email address.", "INVALID_EMAIL");
  }
  if (password.length < 8 || password.length > 128) {
    throw new HttpError(400, "Password must be between 8 and 128 characters.", "INVALID_PASSWORD");
  }
  return { email, password };
}

// Validates a chat-completions request body. Throws HttpError with
// OpenAI-style lowercase codes; the console renderer uppercases where the
// contract expects console codes (playground keeps the same codes — they
// are still {error, code} shaped).
function validateChatBody(body) {
  if (body.stream !== undefined && typeof body.stream !== "boolean") {
    throw new HttpError(400, "stream must be a boolean.", "invalid_request");
  }
  const stream = body.stream === true;
  let includeUsage = false;
  if (body.stream_options !== undefined) {
    if (!body.stream_options || typeof body.stream_options !== "object" || Array.isArray(body.stream_options)) {
      throw new HttpError(400, "stream_options must be an object.", "invalid_request");
    }
    if (body.stream_options.include_usage !== undefined) {
      if (typeof body.stream_options.include_usage !== "boolean") {
        throw new HttpError(400, "stream_options.include_usage must be a boolean.", "invalid_request");
      }
      includeUsage = body.stream_options.include_usage;
    }
  }
  const model = typeof body.model === "string" ? body.model.trim() : "";
  if (!model || !Object.prototype.hasOwnProperty.call(MODELS, model)) {
    throw new HttpError(
      400,
      `Unknown model "${model || ""}". Available models: ${Object.keys(MODELS).join(", ")}.`,
      "model_not_found"
    );
  }
  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    throw new HttpError(400, "messages must be a non-empty array.", "invalid_request");
  }
  if (body.messages.length > MAX_MESSAGES) {
    throw new HttpError(400, `At most ${MAX_MESSAGES} messages per request.`, "invalid_request");
  }
  const messages = [];
  let totalChars = 0;
  for (const entry of body.messages) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new HttpError(400, "Each message must be an object with role and content.", "invalid_request");
    }
    let role = typeof entry.role === "string" ? entry.role.trim().toLowerCase() : "";
    if (role === "developer") role = "system"; // OpenAI alias
    if (!["system", "user", "assistant"].includes(role)) {
      throw new HttpError(
        400,
        "Message role must be one of: system, user, assistant.",
        "invalid_request"
      );
    }
    if (typeof entry.content !== "string") {
      throw new HttpError(400, "Message content must be a string.", "invalid_request");
    }
    totalChars += entry.content.length;
    messages.push({ role, content: entry.content });
  }
  if (totalChars > MAX_MESSAGE_CHARS) {
    throw new HttpError(
      400,
      `Messages are too long: at most ${MAX_MESSAGE_CHARS} characters total.`,
      "invalid_request"
    );
  }

  let temperature = 0.7;
  if (body.temperature !== undefined) {
    if (
      typeof body.temperature !== "number" ||
      !Number.isFinite(body.temperature) ||
      body.temperature < 0 ||
      body.temperature > 2
    ) {
      throw new HttpError(400, "temperature must be a number between 0 and 2.", "invalid_request");
    }
    temperature = body.temperature;
  }

  let maxTokens = DEFAULT_MAX_TOKENS;
  const rawMax = body.max_tokens !== undefined ? body.max_tokens : body.max_completion_tokens;
  if (rawMax !== undefined) {
    if (!Number.isInteger(rawMax) || rawMax < 1 || rawMax > MAX_MAX_TOKENS) {
      throw new HttpError(
        400,
        `max_tokens must be an integer between 1 and ${MAX_MAX_TOKENS}.`,
        "invalid_request"
      );
    }
    maxTokens = rawMax;
  }

  return { model, messages, temperature, maxTokens, promptChars: totalChars, stream, includeUsage };
}

// ---------------------------------------------------------------------------
// Upstream adapter
// ---------------------------------------------------------------------------

// Resolved upstream base: env override if set (non-empty), else the
// default owner API. The literal "workers-ai" selects the fallback.
function upstreamBaseUrl(env) {
  const configured =
    typeof env.UPSTREAM_BASE_URL === "string" ? env.UPSTREAM_BASE_URL.trim() : "";
  return configured || DEFAULT_UPSTREAM_BASE_URL;
}

function upstreamMode(env) {
  return upstreamBaseUrl(env) === "workers-ai" ? "workers-ai" : "custom";
}

function estimateTokens(chars) {
  return Math.max(1, Math.ceil(chars / 4));
}

function sanitiseTokenCount(value, fallback) {
  return Number.isInteger(value) && value >= 0 ? value : fallback;
}

// Calls the configured upstream. Returns { content, promptTokens,
// completionTokens }. Throws HttpError 502 on any upstream failure —
// callers must not charge credits in that case.
//
// Custom upstream contract (verified 2026-12-17): POST {base}/ with JSON
// {"messages":[{role,content}]} -> 200 {"response":"...","model":"..."}.
// The developer's messages are forwarded exactly as provided (no injected
// system instruction) and the response text is returned as-is; the
// upstream "model" field is deliberately dropped so it never leaks into
// public responses. temperature/max_tokens are validated at our API
// surface but not forwarded — the upstream contract takes messages only.
// Both doomgpt-1 and doomgpt-1-mini route to this same upstream.
// The upstream returns no token usage, so usage is estimated ceil(chars/4).
async function callUpstream(env, { model, messages, temperature, maxTokens, promptChars }) {
  const fail = () =>
    new HttpError(502, "The model provider failed to respond. Please try again.", "upstream_error");

  let content = null;
  let usage = null;

  if (upstreamMode(env) === "custom") {
    const base = upstreamBaseUrl(env).replace(/\/+$/, "");
    const headers = { "Content-Type": "application/json" };
    if (env.UPSTREAM_API_KEY) headers.Authorization = `Bearer ${env.UPSTREAM_API_KEY}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
    let res;
    try {
      res = await fetch(`${base}/`, {
        method: "POST",
        headers,
        body: JSON.stringify({ messages }),
        signal: controller.signal,
      });
    } catch {
      throw fail();
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) throw fail();
    let data;
    try {
      data = await res.json();
    } catch {
      throw fail();
    }
    content = data && typeof data.response === "string" ? data.response : null;
    // No usage from this upstream: leave null so tokens are estimated.
  } else {
    if (!env.AI || typeof env.AI.run !== "function") throw fail();
    let result;
    let timer;
    try {
      // Workers AI binding has no AbortSignal; race a timeout so a hung
      // model still surfaces as a 502 instead of hanging the request.
      result = await Promise.race([
        env.AI.run(MODELS[model], { messages, max_tokens: maxTokens, temperature }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error("upstream timeout")), UPSTREAM_TIMEOUT_MS);
        }),
      ]);
    } catch {
      throw fail();
    } finally {
      clearTimeout(timer);
    }
    if (result && typeof result.response === "string") {
      content = result.response;
    } else if (
      result &&
      Array.isArray(result.choices) &&
      result.choices[0] &&
      result.choices[0].message &&
      typeof result.choices[0].message.content === "string"
    ) {
      content = result.choices[0].message.content;
    }
    usage = result && result.usage && typeof result.usage === "object" ? result.usage : null;
  }

  if (typeof content !== "string" || content.length === 0) throw fail();

  const promptTokens = sanitiseTokenCount(
    usage && usage.prompt_tokens,
    estimateTokens(promptChars)
  );
  const completionTokens = sanitiseTokenCount(
    usage && usage.completion_tokens,
    estimateTokens(content.length)
  );
  return { content, promptTokens, completionTokens };
}

// ---------------------------------------------------------------------------
// Shared completion pipeline (public API + playground):
// balance check -> per-key (or per-user for playground) rate limit ->
// upstream -> charge on success only (atomic, never negative) -> log.
// Returns the OpenAI-shaped completion plus billing extras for the caller.
// ---------------------------------------------------------------------------

async function runCompletion(env, { userId, keyId, chat }) {
  const db = env.DB;

  const userRow = await db
    .prepare("SELECT credits FROM users WHERE id = ?")
    .bind(userId)
    .first();
  if (!userRow) throw new HttpError(401, "Account not found.", "invalid_api_key");
  if (userRow.credits <= 0) {
    throw new HttpError(
      402,
      "Insufficient credits. Your balance is 0 — add credits to continue.",
      "insufficient_credits"
    );
  }

  // 20 requests/minute per API key; playground (key_id null) is limited
  // per user instead. Counted from usage_log (successes and upstream
  // errors both log a row; 402/429 rejections do not, so a 429 window
  // always drains).
  const since = Date.now() - 60 * 1000;
  const rateRow = keyId
    ? await db
        .prepare("SELECT COUNT(*) AS n FROM usage_log WHERE key_id = ? AND created_at > ?")
        .bind(keyId, since)
        .first()
    : await db
        .prepare(
          "SELECT COUNT(*) AS n FROM usage_log WHERE user_id = ? AND key_id IS NULL AND created_at > ?"
        )
        .bind(userId, since)
        .first();
  if (rateRow && rateRow.n >= RATE_LIMIT_PER_MINUTE) {
    throw new HttpError(
      429,
      `Rate limit exceeded: at most ${RATE_LIMIT_PER_MINUTE} requests per minute.`,
      "rate_limit_exceeded"
    );
  }

  const started = Date.now();
  let outcome;
  try {
    outcome = await callUpstream(env, chat);
  } catch (err) {
    // Log the failed attempt (counts toward the rate limit), charge nothing.
    await db
      .prepare(
        `INSERT INTO usage_log
           (id, user_id, key_id, model, status, latency_ms, prompt_tokens,
            completion_tokens, credits_charged, created_at)
         VALUES (?, ?, ?, ?, 'error', ?, 0, 0, 0, ?)`
      )
      .bind(crypto.randomUUID(), userId, keyId, chat.model, Date.now() - started, Date.now())
      .run()
      .catch(() => {});
    throw err;
  }
  const latencyMs = Date.now() - started;

  const totalTokens = outcome.promptTokens + outcome.completionTokens;
  const charge = Math.max(1, Math.ceil(totalTokens / 1000));

  // Atomic deduction clamped at zero — balance can never go negative even
  // if concurrent requests race. credits_charged records what was
  // actually deducted (charge capped at the balance we just read).
  const balanceRow = await db
    .prepare("SELECT credits FROM users WHERE id = ?")
    .bind(userId)
    .first();
  const actualCharge = Math.min(charge, Math.max(0, balanceRow ? balanceRow.credits : 0));
  const updated = await db
    .prepare("UPDATE users SET credits = MAX(credits - ?, 0) WHERE id = ? RETURNING credits")
    .bind(actualCharge, userId)
    .first();
  const creditsRemaining = updated ? updated.credits : 0;

  await db
    .prepare(
      `INSERT INTO usage_log
         (id, user_id, key_id, model, status, latency_ms, prompt_tokens,
          completion_tokens, credits_charged, created_at)
       VALUES (?, ?, ?, ?, 'success', ?, ?, ?, ?, ?)`
    )
    .bind(
      crypto.randomUUID(),
      userId,
      keyId,
      chat.model,
      latencyMs,
      outcome.promptTokens,
      outcome.completionTokens,
      actualCharge,
      Date.now()
    )
    .run()
    .catch((err) => console.error("DoomGPT usage log insert failed:", err));

  if (keyId) {
    await db
      .prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?")
      .bind(Date.now(), keyId)
      .run()
      .catch(() => {});
  }

  return {
    completion: {
      id: `chatcmpl-${bytesToBase64Url(randomBytes(18))}`,
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model: chat.model,
      choices: [
        {
          index: 0,
          message: { role: "assistant", content: outcome.content },
          finish_reason: "stop",
        },
      ],
      usage: {
        prompt_tokens: outcome.promptTokens,
        completion_tokens: outcome.completionTokens,
        total_tokens: totalTokens,
      },
    },
    creditsRemaining,
    creditsCharged: actualCharge,
  };
}

// ---------------------------------------------------------------------------
// Streaming (SSE): the upstream returns the full reply at once, so the
// completed text is split into small pieces and emitted progressively as
// OpenAI chat.completion.chunk events. Billing/usage already happened in
// runCompletion before this is built — errors never start a stream.
// ---------------------------------------------------------------------------

function splitStreamPieces(content) {
  const words = content.match(/\S+\s*|\s+/g) || [content];
  const MAX_PIECES = 120;
  if (words.length <= MAX_PIECES) return words;
  const group = Math.ceil(words.length / MAX_PIECES);
  const pieces = [];
  for (let i = 0; i < words.length; i += group) pieces.push(words.slice(i, i + group).join(""));
  return pieces;
}

function streamCompletionResponse(completion, { includeUsage = false, extra = null, cors = false } = {}) {
  const content = completion.choices[0].message.content;
  const pieces = splitStreamPieces(content);
  // ~20ms between pieces, total added delay capped around 2s.
  const delayMs = pieces.length > 1 ? Math.min(20, Math.floor(2000 / pieces.length)) : 0;
  const encoder = new TextEncoder();
  const chunk = (choices, usage) => {
    const body = {
      id: completion.id,
      object: "chat.completion.chunk",
      created: completion.created,
      model: completion.model,
      choices,
    };
    if (includeUsage) body.usage = usage;
    return encoder.encode(`data: ${JSON.stringify(body)}\n\n`);
  };
  const stream = new ReadableStream({
    async start(controller) {
      try {
        controller.enqueue(
          chunk([{ index: 0, delta: { role: "assistant", content: "" }, finish_reason: null }], null)
        );
        for (const piece of pieces) {
          if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
          controller.enqueue(
            chunk([{ index: 0, delta: { content: piece }, finish_reason: null }], null)
          );
        }
        controller.enqueue(chunk([{ index: 0, delta: {}, finish_reason: "stop" }], null));
        if (includeUsage) {
          const usageBody = {
            id: completion.id,
            object: "chat.completion.chunk",
            created: completion.created,
            model: completion.model,
            choices: [],
            usage: completion.usage,
            ...(extra || {}),
          };
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(usageBody)}\n\n`));
        }
        controller.enqueue(encoder.encode("data: [DONE]\n\n"));
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Accel-Buffering": "no",
      "X-Content-Type-Options": "nosniff",
      ...(cors ? CORS_HEADERS : {}),
    },
  });
}

// ---------------------------------------------------------------------------
// Console handlers (/api)
// ---------------------------------------------------------------------------

async function handleSignup(request, env) {
  const body = await readJsonBody(request);
  const { email, password } = validateCredentials(body);
  const db = env.DB;
  const ipHash = await authIpHash(request);
  const canonical = canonicalEmail(email);
  await checkAuthRateLimit(db, canonical, ipHash);
  await checkSignupRateLimit(db, ipHash);
  await checkSignupEmail(env, email);
  // One mailbox, one account (Gmail dots/+tags/googlemail included).
  const existing = await db
    .prepare("SELECT id FROM users WHERE canonical_email = ? OR email = ? LIMIT 1")
    .bind(canonical, email)
    .first();
  if (existing) {
    await recordAuthFailure(db, canonical, ipHash);
    throw new HttpError(
      409,
      "An account with this email may already exist — try logging in.",
      "EMAIL_TAKEN"
    );
  }

  const id = crypto.randomUUID();
  const { passHash, salt } = await hashPassword(password);
  // NO-BREAK RULE: no email provider configured -> auto-verify,
  // exactly as before verification existed.
  const needsVerification = emailConfigured(env) && !isAdminUser({ email }, env);
  const now = Date.now();
  try {
    await db
      .prepare(
        "INSERT INTO users (id, email, pass_hash, salt, credits, created_at, canonical_email, email_verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      )
      .bind(id, email, passHash, salt, STARTING_CREDITS, now, canonical, needsVerification ? null : now)
      .run();
  } catch (err) {
    if (String(err && err.message).includes("UNIQUE")) {
      await recordAuthFailure(db, canonical, ipHash);
      throw new HttpError(
        409,
        "An account with this email may already exist — try logging in.",
        "EMAIL_TAKEN"
      );
    }
    throw err;
  }
  await clearAuthFailures(db, canonical, ipHash);
  await recordSignup(db, ipHash);
  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
  const token = await createSession(db, id);
  let emailSent = false;
  if (needsVerification) {
    const issued = await issueEmailCode(env, { id, email }, "verify");
    emailSent = issued.sent;
  }
  return jsonResponse(
    201,
    {
      user: {
        id, email, credits: STARTING_CREDITS,
        can_generate_key: !needsVerification,
        email_verified: !needsVerification,
      },
      needs_verification: needsVerification,
      email_sent: emailSent,
      email_configured: emailConfigured(env),
    },
    { "Set-Cookie": sessionCookieHeader(token) }
  );
}

async function handleLogin(request, env) {
  const body = await readJsonBody(request);
  const { email, password } = validateCredentials(body);
  const db = env.DB;
  const ipHash = await authIpHash(request);
  const canonical = canonicalEmail(email);
  await checkAuthRateLimit(db, canonical, ipHash);

  const user = await db
    .prepare("SELECT id, email, pass_hash, credits, banned_at, subscription_status, email_verified_at FROM users WHERE canonical_email = ? OR email = ?")
    .bind(canonical, email)
    .first();

  // Always run a PBKDF2 verify (dummy hash for unknown emails) so response
  // timing doesn't reveal whether the account exists.
  const ok = await verifyPassword(password, user ? user.pass_hash : DUMMY_PASSWORD_HASH);
  if (!user || !ok) {
    await recordAuthFailure(db, canonical, ipHash);
    throw new HttpError(401, "Email or password is incorrect.", "BAD_CREDENTIALS");
  }
  if (user.banned_at != null) {
    throw new HttpError(403, "This account has been banned.", "ACCOUNT_BANNED");
  }
  await clearAuthFailures(db, canonical, ipHash);
  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(Date.now()).run();
  const token = await createSession(db, user.id);
  return jsonResponse(
    200,
    { user: { id: user.id, email: user.email, credits: user.credits, can_generate_key: await canGenerateKey(db, user, env), email_verified: isEmailVerified(user, env) }, needs_verification: !isEmailVerified(user, env), email_configured: emailConfigured(env) },
    { "Set-Cookie": sessionCookieHeader(token) }
  );
}

// POST /api/change-password {current_password, new_password} — session
// required (CSRF origin check runs in the router for all /api writes).
// Verifies the current password (PBKDF2), shares the auth failure rate
// limit, and invalidates every OTHER session so a password change logs
// out other devices while this one stays signed in.
async function handleChangePassword(request, env) {
  const db = env.DB;
  const sessionUser = await requireUser(request, db);
  const body = await readJsonBody(request);
  const currentPassword =
    typeof body.current_password === "string" ? body.current_password
    : typeof body.password === "string" ? body.password : "";
  const newPassword =
    typeof body.new_password === "string" ? body.new_password : "";
  if (newPassword.length < 8 || newPassword.length > 128) {
    throw new HttpError(400, "New password must be between 8 and 128 characters.", "INVALID_PASSWORD");
  }
  if (newPassword === currentPassword) {
    throw new HttpError(400, "New password must be different from your current password.", "SAME_PASSWORD");
  }
  const ipHash = await authIpHash(request);
  await checkAuthRateLimit(db, sessionUser.email, ipHash);
  const user = await db
    .prepare("SELECT id, email, pass_hash, credits, banned_at, subscription_status, email_verified_at FROM users WHERE id = ?")
    .bind(sessionUser.id)
    .first();
  const ok = await verifyPassword(currentPassword, user ? user.pass_hash : DUMMY_PASSWORD_HASH);
  if (!user || !ok) {
    await recordAuthFailure(db, sessionUser.email, ipHash);
    throw new HttpError(401, "Current password is incorrect.", "BAD_CREDENTIALS");
  }
  const { passHash, salt } = await hashPassword(newPassword);
  await db
    .prepare("UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?")
    .bind(passHash, salt, user.id)
    .run();
  // Keep this session, invalidate all others.
  const token = parseCookies(request)[SESSION_COOKIE] || "";
  const tokenHash = await sha256Hex(token);
  await db
    .prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
    .bind(user.id, tokenHash)
    .run();
  await clearAuthFailures(db, sessionUser.email, ipHash);
  return jsonResponse(200, {
    ok: true,
    user: publicAuthUser(user, env, await canGenerateKey(db, user, env)),
    email_configured: emailConfigured(env),
  });
}

function publicAuthUser(user, env, canGenerate) {
  return {
    id: user.id,
    email: user.email,
    credits: user.credits,
    can_generate_key: canGenerate,
    email_verified: isEmailVerified(user, env),
  };
}

// POST /api/auth/verify-email {code} — session required (issued at
// signup/login).
async function handleVerifyEmail(request, env) {
  const db = env.DB;
  const sessionUser = await requireUser(request, db);
  const body = await readJsonBody(request);
  const user = await db
    .prepare("SELECT id, email, credits, banned_at, subscription_status, email_verified_at FROM users WHERE id = ?")
    .bind(sessionUser.id)
    .first();
  if (!user) throw new HttpError(401, "Please log in first.", "LOGIN_REQUIRED");
  if (isEmailVerified(user, env)) {
    return jsonResponse(200, {
      ok: true, already_verified: true,
      user: publicAuthUser(user, env, await canGenerateKey(db, user, env)),
      email_configured: emailConfigured(env),
    });
  }
  // Provider removed after signup: never lock the account out.
  if (emailConfigured(env)) {
    const result = await checkEmailCode(db, user.id, "verify", body.code);
    if (result === "expired") {
      throw new HttpError(400, "That code has expired. Request a new one.", "CODE_EXPIRED");
    }
    if (result === "too_many_attempts") {
      throw new HttpError(400, "Too many wrong attempts. Request a new code.", "CODE_ATTEMPTS_EXCEEDED");
    }
    if (result !== "ok") {
      throw new HttpError(401, "That code is incorrect. Check the 6 digits and try again.", "INVALID_CODE");
    }
  }
  const now = Date.now();
  await db.prepare("UPDATE users SET email_verified_at = ? WHERE id = ?").bind(now, user.id).run();
  user.email_verified_at = now;
  return jsonResponse(200, {
    ok: true,
    user: publicAuthUser(user, env, await canGenerateKey(db, user, env)),
    email_configured: emailConfigured(env),
  });
}

// POST /api/auth/resend-verification — 1 per 60s, max 5/hour.
async function handleResendVerification(request, env) {
  const db = env.DB;
  const sessionUser = await requireUser(request, db);
  if (isEmailVerified(sessionUser, env)) {
    return jsonResponse(200, { ok: true, already_verified: true });
  }
  if (!emailConfigured(env)) {
    // No provider: auto-verify rather than strand the account.
    return handleVerifyEmail(
      new Request(request.url, { method: "POST", headers: request.headers, body: "{}" }),
      env
    );
  }
  const retryAfter = await emailSendRetryAfter(db, sessionUser.id, "verify");
  if (retryAfter > 0) {
    throw new HttpError(
      429,
      `Please wait ${retryAfter} seconds before requesting another code.`,
      "RESEND_TOO_SOON",
      { retry_after_seconds: retryAfter }
    );
  }
  const issued = await issueEmailCode(env, sessionUser, "verify");
  return jsonResponse(200, { ok: true, email_sent: issued.sent });
}

// POST /api/auth/forgot-password {email} — ALWAYS the same generic
// response, whether or not the account exists (no enumeration).
async function handleForgotPassword(request, env) {
  const body = await readJsonBody(request);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const generic = () =>
    jsonResponse(200, {
      ok: true,
      message: "If an account exists for that email, a reset code is on its way.",
      email_configured: emailConfigured(env),
    });
  if (!email || !emailConfigured(env)) return generic();
  const db = env.DB;
  const user = await db
    .prepare("SELECT id, email, banned_at FROM users WHERE canonical_email = ? OR email = ?")
    .bind(canonicalEmail(email), email)
    .first();
  if (!user || user.banned_at != null) return generic();
  if ((await emailSendRetryAfter(db, user.id, "reset")) > 0) return generic();
  await issueEmailCode(env, user, "reset");
  return generic();
}

// POST /api/auth/reset-password-email {email, code, new_password}
async function handleResetPasswordEmail(request, env) {
  const body = await readJsonBody(request);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const newPassword =
    typeof body.new_password === "string" ? body.new_password
    : typeof body.password === "string" ? body.password : "";
  if (newPassword.length < 8 || newPassword.length > 128) {
    throw new HttpError(400, "New password must be between 8 and 128 characters.", "INVALID_PASSWORD");
  }
  const db = env.DB;
  const ipHash = await authIpHash(request);
  const canonical = canonicalEmail(email);
  await checkAuthRateLimit(db, canonical, ipHash);
  const generic = () =>
    new HttpError(401, "That email and code don't match. Check both and try again.", "BAD_RESET_CODE");
  const user = email
    ? await db
        .prepare("SELECT id, email, credits, banned_at, subscription_status, email_verified_at FROM users WHERE canonical_email = ? OR email = ?")
        .bind(canonical, email)
        .first()
    : null;
  if (!user || user.banned_at != null) {
    await recordAuthFailure(db, canonical, ipHash);
    throw generic();
  }
  const result = await checkEmailCode(db, user.id, "reset", body.code);
  if (result === "expired") {
    throw new HttpError(400, "That code has expired. Request a new one.", "CODE_EXPIRED");
  }
  if (result === "too_many_attempts") {
    throw new HttpError(400, "Too many wrong attempts. Request a new code.", "CODE_ATTEMPTS_EXCEEDED");
  }
  if (result !== "ok") {
    await recordAuthFailure(db, canonical, ipHash);
    throw generic();
  }
  const { passHash, salt } = await hashPassword(newPassword);
  const now = Date.now();
  await db
    .prepare("UPDATE users SET pass_hash = ?, salt = ?, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?")
    .bind(passHash, salt, now, user.id)
    .run();
  user.email_verified_at = user.email_verified_at ?? now;
  await db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id).run();
  await clearAuthFailures(db, canonical, ipHash);
  const token = await createSession(db, user.id);
  return jsonResponse(
    200,
    {
      ok: true,
      user: publicAuthUser(user, env, await canGenerateKey(db, user, env)),
      email_configured: emailConfigured(env),
    },
    { "Set-Cookie": sessionCookieHeader(token) }
  );
}

async function handleLogout(request, env) {
  // Idempotent: always succeeds and clears the cookie, even with no session
  // or no DB binding yet. Deletes the server-side session row when possible.
  const token = parseCookies(request)[SESSION_COOKIE];
  if (token && env.DB) {
    try {
      await ensureSchema(env.DB);
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    } catch {
      // Cookie is cleared regardless; an orphaned row expires on its own.
    }
  }
  return jsonResponse(200, { ok: true }, { "Set-Cookie": clearedCookieHeader() });
}

async function handleMe(request, env) {
  const user = await getSessionUser(request, env.DB);
  const active = user && user.banned_at == null ? user : null;
  return jsonResponse(200, {
    email_configured: emailConfigured(env),
    user: active
      ? {
          id: active.id,
          email: active.email,
          credits: active.credits,
          created_at: active.created_at,
          can_generate_key: await canGenerateKey(env.DB, active, env),
          email_verified: isEmailVerified(active, env),
          promo: await promoStatus(env.DB, active.id, env),
        }
      : null,
  });
}

function publicKey(row) {
  return {
    id: row.id,
    name: row.name,
    prefix: row.prefix,
    last4: row.last4,
    created_at: row.created_at,
    last_used_at: row.last_used_at ?? null,
    revoked: row.revoked_at != null,
  };
}

// ---------------------------------------------------------------------------
// Promo code: one-week, once-per-account free credits (see PROMO_* above).
// env.PROMO_NOW_MS is a test-only clock override (same injection pattern
// as EMAIL_FETCH / EMAIL_DNS_LOOKUP); it is never set in production.
// ---------------------------------------------------------------------------

function promoNow(env) {
  const override = Number(env && env.PROMO_NOW_MS);
  return Number.isFinite(override) && override > 0 ? override : Date.now();
}

// Public promo state for the keys page. Never includes the code itself.
async function promoStatus(db, userId, env) {
  const row = await db
    .prepare("SELECT redeemed_at FROM promo_redemptions WHERE user_id = ? AND code = ?")
    .bind(userId, PROMO_CODE)
    .first();
  return {
    active: promoNow(env) <= PROMO_EXPIRES_AT_MS,
    redeemed: !!row,
    credits: PROMO_CREDITS,
    ends_at: new Date(PROMO_EXPIRES_AT_MS).toISOString(),
  };
}

// POST /api/promo/redeem {code} — signed-in, verified users (admin
// included; banned accounts are rejected by requireUser). Grants
// exactly PROMO_CREDITS once per account: the redemption row is the
// lock, claimed with INSERT OR IGNORE under PRIMARY KEY (user_id,
// code), and the balance update only fires when THIS request's claim
// row (unique id) is the one in the table — a double-submit or race
// can never grant twice. Balance only: the user is not marked Paid
// and purchased/subscription credits are untouched.
async function handleRedeemPromo(request, env) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const body = await readJsonBody(request);
  const code = typeof body.code === "string" ? body.code.trim() : "";
  // Wrong guesses share the auth failure limiter (10 per 15 min per
  // account + IP) so the short code can't be brute-forced.
  const ipHash = await authIpHash(request);
  const attemptKey = `promo:${user.id}`;
  await checkAuthRateLimit(db, attemptKey, ipHash);
  if (code !== PROMO_CODE) {
    await recordAuthFailure(db, attemptKey, ipHash);
    throw new HttpError(
      400,
      "That promo code is not valid. Check the code and try again.",
      "PROMO_INVALID"
    );
  }
  const now = promoNow(env);
  if (now > PROMO_EXPIRES_AT_MS) {
    throw new HttpError(
      400,
      "This promo has ended. The code was only valid until Sunday, Dec 27.",
      "PROMO_EXPIRED",
      { promo: await promoStatus(db, user.id, env) }
    );
  }
  const claimId = crypto.randomUUID();
  const results = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO promo_redemptions
           (id, user_id, code, credits_granted, redeemed_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .bind(claimId, user.id, PROMO_CODE, PROMO_CREDITS, now),
    db
      .prepare(
        `UPDATE users SET credits = credits + ? WHERE id = ?
         AND EXISTS (SELECT 1 FROM promo_redemptions
                     WHERE id = ? AND user_id = ? AND code = ?)`
      )
      .bind(PROMO_CREDITS, user.id, claimId, user.id, PROMO_CODE),
  ]);
  const granted = !!(results && results[1] && results[1].meta && results[1].meta.changes === 1);
  const row = await db.prepare("SELECT credits FROM users WHERE id = ?").bind(user.id).first();
  const credits = row ? row.credits : user.credits;
  if (!granted) {
    throw new HttpError(
      409,
      "You have already used this promo code. It can only be used once per account.",
      "PROMO_ALREADY_REDEEMED",
      { credits, promo: await promoStatus(db, user.id, env) }
    );
  }
  await clearAuthFailures(db, attemptKey, ipHash);
  return jsonResponse(200, {
    ok: true,
    credits_granted: PROMO_CREDITS,
    credits,
    promo: await promoStatus(db, user.id, env),
  });
}

async function handleListKeys(request, env) {
  const user = await requireVerifiedUser(request, env);
  const { results } = await env.DB
    .prepare(
      `SELECT id, name, prefix, last4, created_at, last_used_at, revoked_at
       FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, rowid DESC`
    )
    .bind(user.id)
    .all();
  return jsonResponse(200, {
    keys: results.map(publicKey),
    promo: await promoStatus(env.DB, user.id, env),
  });
}

async function handleCreateKey(request, env) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  // Free to generate: no payment/credit check here. A 0-credit key
  // simply gets 402 insufficient_credits when it calls the API.
  const body = await readJsonBody(request);
  let name = "API key";
  if (body.name !== undefined) {
    if (typeof body.name !== "string") {
      throw new HttpError(400, "Key name must be a string.", "INVALID_NAME");
    }
    name = body.name.trim().slice(0, 60) || "API key";
  }

  const countRow = await db
    .prepare("SELECT COUNT(*) AS n FROM api_keys WHERE user_id = ? AND revoked_at IS NULL")
    .bind(user.id)
    .first();
  if (countRow.n >= MAX_ACTIVE_KEYS) {
    throw new HttpError(
      403,
      `You can have at most ${MAX_ACTIVE_KEYS} active API keys. Revoke one first.`,
      "KEY_LIMIT"
    );
  }

  // 30 random bytes -> exactly 40 url-safe base64 chars.
  const secret = KEY_PREFIX + bytesToBase64Url(randomBytes(30));
  const keyHash = await sha256Hex(secret);
  const id = crypto.randomUUID();
  const now = Date.now();
  const last4 = secret.slice(-4);
  await db
    .prepare(
      `INSERT INTO api_keys
         (id, user_id, name, key_hash, prefix, last4, created_at, last_used_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`
    )
    .bind(id, user.id, name, keyHash, KEY_PREFIX, last4, now)
    .run();
  // The plaintext secret is returned exactly once, here; only its SHA-256
  // hash is stored.
  return jsonResponse(201, {
    key: { id, name, prefix: KEY_PREFIX, last4, created_at: now },
    secret,
  });
}

async function handleRevokeKey(request, env, keyId) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const row = await db
    .prepare("SELECT id, revoked_at FROM api_keys WHERE id = ? AND user_id = ?")
    .bind(keyId, user.id)
    .first();
  // Another user's key is indistinguishable from a missing one.
  if (!row) throw new HttpError(404, "API key not found.", "KEY_NOT_FOUND");
  if (row.revoked_at == null) {
    await db
      .prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
      .bind(Date.now(), keyId, user.id)
      .run();
  }
  return jsonResponse(200, { ok: true });
}

async function handleDeleteKey(request, env, keyId) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const row = await db
    .prepare("SELECT id, revoked_at FROM api_keys WHERE id = ? AND user_id = ?")
    .bind(keyId, user.id)
    .first();
  if (!row) throw new HttpError(404, "API key not found.", "KEY_NOT_FOUND");
  if (row.revoked_at == null) {
    throw new HttpError(409, "Revoke the key before deleting it.", "KEY_NOT_REVOKED");
  }
  // Keep usage history/totals, just detach it from the deleted key.
  await db.prepare("UPDATE usage_log SET key_id = NULL WHERE key_id = ? AND user_id = ?").bind(keyId, user.id).run();
  await db.prepare("DELETE FROM api_keys WHERE id = ? AND user_id = ? AND revoked_at IS NOT NULL").bind(keyId, user.id).run();
  return jsonResponse(200, { ok: true, deleted: true });
}

// ---------------------------------------------------------------------------
// Payments: OPay bank transfer (NGN) + USDT crypto (manual/AI confirmation)
// ---------------------------------------------------------------------------

const CREDIT_PACKS = { 10: 10, 50: 50, 100: 100, 500: 500, 1000: 1000, 5000: 5000 }; // credits -> USD cents ($0.01/credit)

function bankDetails(env) {
  const bank = {
    bank_name: String(env.BANK_NAME || "").trim(),
    account_number: String(env.BANK_ACCOUNT_NUMBER || "").trim(),
  };
  // Account name is kept server-side only (BANK_ACCOUNT_NAME secret) for
  // admin verification; buyers see only bank + account number.
  return bank.bank_name && bank.account_number ? bank : null;
}

// USDT receiving wallet. Both secrets must be set (Cloudflare Pages
// encrypted secrets, never committed): USDT_ADDRESS is the wallet
// address buyers send to, USDT_NETWORK its chain (e.g. TRC20, BEP20).
// Until both exist the USDT option stays disabled — bank transfer is
// unaffected.
function usdtDetails(env) {
  const address = String(env.USDT_ADDRESS || "").trim();
  const network = String(env.USDT_NETWORK || "").trim();
  return address && network ? { address, network } : null;
}

function ngnPerUsd(env) {
  const n = Number(env.NGN_PER_USD);
  return Number.isFinite(n) && n > 0 ? n : 1500;
}

function publicOrder(row, env, { includeBank = false, userEmail = null, includeProof = false } = {}) {
  const method = row.method === "usdt" ? "usdt" : "bank";
  const order = {
    id: row.id,
    reference: row.reference,
    method,
    currency: row.currency || (method === "usdt" ? "usdt" : "ngn"),
    pack_credits: row.pack_credits,
    amount_usd_cents: row.amount_usd_cents,
    amount_usd: row.amount_usd_cents / 100,
    amount_usdt: row.amount_usd_cents / 100,
    amount_ngn: row.amount_ngn,
    status: row.status,
    sender_name: row.sender_name ?? null,
    sender_bank: row.sender_bank ?? null,
    transfer_reference: row.transfer_reference ?? null,
    tx_hash: row.tx_hash ?? null,
    sender_wallet: row.sender_wallet ?? null,
    network: method === "usdt" && usdtDetails(env) ? usdtDetails(env).network : null,
    created_at: row.created_at,
    submitted_at: row.submitted_at ?? null,
    decided_at: row.decided_at ?? null,
    has_proof: !!row.proof_image,
    ai_status: row.ai_status ?? null,
    ai_detail: row.ai_detail ?? null,
  };
  if (includeProof) order.proof_image = row.proof_image ?? null;
  if (userEmail) order.user_email = userEmail;
  if (includeBank) {
    if (method === "usdt") {
      const usdt = usdtDetails(env);
      order.usdt = usdt
        ? { address: usdt.address, network: usdt.network, amount_usdt: row.amount_usd_cents / 100 }
        : null;
      order.instructions = usdt
        ? `Send exactly ${(row.amount_usd_cents / 100).toFixed(2)} USDT on the ${usdt.network} network only ` +
          `to the wallet address above. Wrong network or wrong amount can lose your funds. ` +
          `Then submit your transaction hash and screenshot here (reference ${row.reference}) ` +
          `so we can confirm and add ${row.pack_credits} credits.`
        : "USDT payments are not configured yet — please use bank transfer.";
    } else {
      order.bank = bankDetails(env);
      order.instructions =
        `Transfer NGN ${row.amount_ngn.toLocaleString("en-NG")} to the account above and use ` +
        `${row.reference} as the transfer narration/reference. Then submit your sender details ` +
        `here so we can confirm manually and add ${row.pack_credits} credits.`;
    }
  }
  return order;
}

function paymentReference() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = randomBytes(6);
  let code = "";
  for (const b of bytes) code += alphabet[b % alphabet.length];
  return `DOOM-${code}`;
}

async function handleCreatePaymentOrder(request, env) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const body = await readJsonBody(request);
  const credits = body.credits;
  if (!Number.isInteger(credits) || !(credits in CREDIT_PACKS)) {
    throw new HttpError(400, "Choose a credit pack: 10, 50, 100, 500, 1000, or 5000 credits.", "INVALID_PACK");
  }
  const method = body.method === undefined || body.method === null || body.method === ""
    ? "bank" : String(body.method).toLowerCase();
  if (method !== "bank" && method !== "usdt") {
    throw new HttpError(400, "Choose a payment method: bank transfer or USDT.", "INVALID_METHOD");
  }
  if (method === "usdt" && !usdtDetails(env)) {
    throw new HttpError(
      503,
      "USDT payments are coming soon — please pay by bank transfer for now.",
      "USDT_NOT_CONFIGURED"
    );
  }
  if (method === "bank" && !bankDetails(env)) {
    throw new HttpError(
      503,
      "Bank-transfer payments are not configured yet. Please try again later.",
      "PAYMENTS_NOT_CONFIGURED"
    );
  }
  const amountUsdCents = CREDIT_PACKS[credits];
  const amountNgn = Math.round((amountUsdCents / 100) * ngnPerUsd(env));
  const now = Date.now();
  // Retry on the (very unlikely) reference collision.
  for (let attempt = 0; attempt < 5; attempt++) {
    const id = crypto.randomUUID();
    const reference = paymentReference();
    try {
      await db
        .prepare(
          `INSERT INTO payment_orders
             (id, user_id, reference, pack_credits, amount_usd_cents, amount_ngn, status, method, currency, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
        )
        .bind(id, user.id, reference, credits, amountUsdCents, amountNgn, method,
          method === "usdt" ? "usdt" : "ngn", now)
        .run();
      const row = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(id).first();
      return jsonResponse(201, { order: publicOrder(row, env, { includeBank: true }) });
    } catch (err) {
      if (!String(err && err.message).toLowerCase().includes("unique")) throw err;
    }
  }
  throw new HttpError(500, "Could not create payment order. Please try again.", "ORDER_FAILED");
}

async function handleListPaymentOrders(request, env) {
  const user = await requireVerifiedUser(request, env);
  const { results } = await env.DB
    .prepare("SELECT * FROM payment_orders WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 50")
    .bind(user.id)
    .all();
  return jsonResponse(200, {
    orders: results.map((row) => publicOrder(row, env, { includeBank: row.status === "pending" || row.status === "submitted" })),
    packs: Object.entries(CREDIT_PACKS).map(([credits, cents]) => ({
      credits: Number(credits),
      amount_usd: cents / 100,
      amount_usdt: cents / 100,
      amount_ngn: Math.round((cents / 100) * ngnPerUsd(env)),
    })),
    payments_configured: !!bankDetails(env),
    bank_configured: !!bankDetails(env),
    usdt_configured: !!usdtDetails(env),
    usdt_network: usdtDetails(env) ? usdtDetails(env).network : null,
  });
}

function cleanField(value, label, max = 120) {
  if (typeof value !== "string" || !value.trim()) {
    throw new HttpError(400, `${label} is required.`, "INVALID_PAYMENT_SUBMISSION");
  }
  return value.trim().slice(0, max);
}

const MAX_PROOF_BYTES = Math.floor(1.5 * 1024 * 1024);
// Workers AI vision models. Per Cloudflare's ImageTextToText schema the
// `image` field is a base64-encoded string (no data: prefix), usable
// with `prompt` or `messages`. Sending a byte array instead is silently
// ignored by llama-3.2-11b-vision — the model then sees no image and
// returns JSON with every field null. Llama 4 Scout takes OpenAI-style
// messages with an image_url data URL. Llava (deprecated 2026-11-20)
// is kept only as a last resort and takes a byte array.
const VISION_MODELS = [
  "@cf/meta/llama-3.2-11b-vision-instruct",
  "@cf/meta/llama-4-scout-17b-16e-instruct",
  "@cf/llava-hf/llava-1.5-7b-hf",
];

function validateProofImage(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw new HttpError(400, "Proof screenshot must be an image.", "INVALID_PROOF");
  }
  const match = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(value.trim());
  if (!match) {
    throw new HttpError(400, "Proof screenshot must be a PNG, JPEG, or WebP image.", "INVALID_PROOF");
  }
  const b64 = match[2];
  const padding = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  const decodedBytes = Math.floor((b64.length * 3) / 4) - padding;
  if (decodedBytes <= 0 || decodedBytes > MAX_PROOF_BYTES) {
    throw new HttpError(400, "Proof screenshot is too large (max 1.5 MB).", "INVALID_PROOF");
  }
  return value.trim();
}

function digitsOnly(v) {
  return String(v ?? "").replace(/\D/g, "");
}

function parseAmount(v) {
  if (typeof v === "number" && Number.isFinite(v)) return Math.round(v);
  if (typeof v === "string") {
    const n = Number(v.replace(/[^0-9.]/g, ""));
    return Number.isFinite(n) && n > 0 ? Math.round(n) : null;
  }
  return null;
}

function extractJsonObject(text) {
  if (typeof text !== "string") return null;
  const cleaned = text.replace(/```(?:json)?/gi, "").trim();
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const parsed = JSON.parse(cleaned.slice(start, end + 1));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function aiResponseText(result) {
  if (!result) return null;
  if (typeof result.response === "string") return result.response;
  if (result.response && typeof result.response === "object") return JSON.stringify(result.response);
  if (typeof result.result === "string") return result.result;
  const choice = Array.isArray(result.choices) ? result.choices[0] : null;
  if (choice && choice.message) {
    const content = choice.message.content;
    if (typeof content === "string") return content;
    if (Array.isArray(content)) {
      const text = content.map((part) => (part && typeof part.text === "string" ? part.text : "")).join("");
      if (text) return text;
    }
  }
  if (choice && typeof choice.text === "string") return choice.text;
  return null;
}

function withTimeout(promise, ms) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("ai timeout")), ms); }),
  ]).finally(() => clearTimeout(timer));
}

function aiErrorCategory(err) {
  const msg = String((err && err.message) || err || "").toLowerCase();
  if (msg.includes("timeout") || msg.includes("timed out")) return "timeout";
  if (msg.includes("license") || msg.includes("agree") || msg.includes("terms")) return "license";
  return "model error";
}

// Run one vision attempt. Meta models on Workers AI are license-gated:
// the first call on an account fails asking to agree to the license, and
// succeeds after a one-off run with the prompt "agree". Handle that by
// agreeing once and retrying the original input.
async function runVisionAttempt(env, attempt) {
  try {
    return await withTimeout(env.AI.run(attempt.model, attempt.input), 25000);
  } catch (err) {
    if (aiErrorCategory(err) !== "license") throw err;
    await withTimeout(env.AI.run(attempt.model, attempt.agreeInput), 25000);
    return withTimeout(env.AI.run(attempt.model, attempt.input), 25000);
  }
}

function nameTokens(v) {
  return String(v ?? "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().split(" ")
    .filter((t) => t.length >= 2);
}

// Name match tolerant of ordering / extra middle names / initials dropped:
// full normalized containment, or at least two shared name tokens
// (one shared token is enough when the expected name has only one).
function nameMatches(read, expected) {
  const readTokens = nameTokens(read);
  const expectedTokens = nameTokens(expected);
  if (!readTokens.length || !expectedTokens.length) return false;
  const readNorm = readTokens.join(" ");
  const expectedNorm = expectedTokens.join(" ");
  if (readNorm.includes(expectedNorm) || expectedNorm.includes(readNorm)) return true;
  const readSet = new Set(readTokens);
  const shared = expectedTokens.filter((t) => readSet.has(t)).length;
  return shared >= Math.min(2, expectedTokens.length);
}

// Account match tolerant of masking: OPay receipts often show only part
// of the recipient account (e.g. "0123****6789" or just the last 4).
// A full-length number must match exactly; a shorter digit run (>= 4)
// matches if it is the expected account's prefix or suffix, and a masked
// value matches if its visible head/tail groups line up.
function accountMatches(readValues, expectedAccount) {
  if (!expectedAccount) return false;
  for (const raw of readValues) {
    if (raw === null || raw === undefined || raw === "") continue;
    const text = String(raw);
    const groups = text.match(/\d+/g) || [];
    const digits = groups.join("");
    if (!digits) continue;
    if (digits === expectedAccount) return true;
    const masked = /[*•·xX]/.test(text);
    if (masked && groups.length >= 2 && digits.length >= 4 &&
        expectedAccount.startsWith(groups[0]) &&
        expectedAccount.endsWith(groups[groups.length - 1])) {
      return true;
    }
    if (digits.length >= 4 && digits.length < expectedAccount.length &&
        (expectedAccount.startsWith(digits) || expectedAccount.endsWith(digits))) {
      return true;
    }
  }
  return false;
}

// A parseable JSON reply is not enough: a model that never saw the image
// happily returns every field null. Only stop trying formats/models once
// at least one key field actually came back.
function hasKeyField(parsed) {
  if (!parsed) return false;
  if (parseAmount(parsed.amount_ngn ?? parsed.amount) !== null) return true;
  if (digitsOnly(parsed.recipient_account_number ?? parsed.account_number)) return true;
  if (digitsOnly(parsed.masked_account_digits)) return true;
  for (const key of ["recipient_name", "reference", "narration", "transaction_id", "sender_name"]) {
    if (String(parsed[key] ?? "").trim()) return true;
  }
  return false;
}

// Fill null/empty fields of `base` from `extra` (OCR transcription parse
// supplementing a partial JSON extraction). Returns true if anything
// was filled in.
function mergeParsed(base, extra) {
  if (!extra) return false;
  let filled = false;
  for (const [key, value] of Object.entries(extra)) {
    if (value === null || value === undefined || value === "") continue;
    const current = base[key];
    if (current === null || current === undefined || current === "") {
      base[key] = value;
      filled = true;
    }
  }
  return filled;
}

function normalizedText(v) {
  return String(v ?? "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().replace(/\s+/g, " ");
}

// Deterministically pull transfer fields out of an OCR transcription of
// the receipt. Used when the JSON extraction comes back all-null (model
// saw no image / refused structured output) and to supplement null JSON
// fields. Returns a parsed-like object; never throws.
function parseTranscription(text, env, order, senderName) {
  const out = {};
  if (typeof text !== "string" || !text.trim()) return out;
  const expectedAccount = digitsOnly(env.BANK_ACCOUNT_NUMBER);

  // Amount: currency/labelled candidates, preferring one equal to the
  // order amount when present.
  const candidates = [];
  const amountPatterns = [
    /(?:₦|NGN)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/gi,
    /(?:amount|total|sent|transfer(?:red)?|debit(?:ed)?|paid)\b[^\d₦]{0,30}?([0-9][0-9,]*(?:\.[0-9]{1,2})?)/gi,
  ];
  for (const pattern of amountPatterns) {
    for (const match of text.matchAll(pattern)) {
      const value = parseAmount(match[1]);
      if (value !== null && value >= 100 && value <= 10_000_000) candidates.push(value);
    }
  }
  const formattedOrderAmount = Number(order.amount_ngn).toLocaleString("en-NG");
  if (text.includes(formattedOrderAmount) || new RegExp(`(?<![0-9,])${order.amount_ngn}(?![0-9])`).test(text)) {
    candidates.unshift(order.amount_ngn);
  }
  if (candidates.length) {
    out.amount_ngn = candidates.includes(order.amount_ngn) ? order.amount_ngn : candidates[0];
  }

  // Recipient account: exact expected number (allowing spaces/dashes),
  // else a masked value, else a labelled / standalone 10-digit number.
  if (expectedAccount &&
      new RegExp(expectedAccount.split("").join("[\\s-]*")).test(text)) {
    out.recipient_account_number = expectedAccount;
  } else {
    const masked = text.match(/\d[\d ]{1,}[*•·xX]{2,}[\d ]*\d|\*{2,}[\d ]*\d{4}/);
    if (masked && digitsOnly(masked[0]).length >= 4) {
      out.masked_account_digits = masked[0].replace(/\s+/g, "");
    } else {
      const labelled = text.match(/account(?:\s*(?:number|no\.?))?\s*[:\-]?\s*([0-9][0-9\s-]{8,}[0-9])/i);
      const standalone = [...text.matchAll(/(?<!\d)\d{10}(?!\d)/g)].map((m) => m[0]);
      const labelledDigits = labelled ? digitsOnly(labelled[1]) : "";
      const pick = [labelledDigits, ...standalone].find((d) => d.length === 10 &&
        (!expectedAccount || d === expectedAccount ||
         expectedAccount.startsWith(d.slice(0, 4)) || expectedAccount.endsWith(d.slice(-4)))) ||
        (labelledDigits.length >= 4 ? labelledDigits : standalone[0]);
      if (pick) out.recipient_account_number = pick;
    }
  }

  // Reference: the order reference first, then any DOOM-XXXXXX, then the
  // buyer-submitted transfer reference appearing verbatim.
  const upper = text.toUpperCase();
  if (upper.includes(String(order.reference).toUpperCase())) {
    out.reference = order.reference;
  } else {
    const doom = upper.match(/DOOM-[A-Z0-9]{6}/);
    const submittedRef = String(order.transfer_reference ?? "").trim();
    if (doom) out.reference = doom[0];
    else if (submittedRef.length >= 4 && upper.includes(submittedRef.toUpperCase())) {
      out.reference = submittedRef;
    }
  }

  // Recipient / sender names: exact expected name appearing in the text,
  // else a labelled line.
  const norm = ` ${normalizedText(text)} `;
  const expectedName = String(env.BANK_ACCOUNT_NAME ?? "").trim();
  const expectedTokens = nameTokens(expectedName);
  const sharedNameTokens = expectedTokens.filter((t) => norm.includes(` ${t} `)).length;
  if (expectedName && (norm.includes(` ${normalizedText(expectedName)} `) ||
      sharedNameTokens >= Math.min(2, expectedTokens.length))) {
    out.recipient_name = expectedName;
  } else {
    const labelled = text.match(/(?:recipient|beneficiary|receiver|account name)\s*[:\-]\s*([^\n\r]+)/i);
    if (labelled) out.recipient_name = labelled[1].trim().slice(0, 80);
  }
  if (senderName && norm.includes(` ${normalizedText(senderName)} `)) {
    out.sender_name = senderName;
  } else {
    const labelled = text.match(/(?:sender|debited from|from)\s*[:\-]\s*([^\n\r]+)/i);
    if (labelled) out.sender_name = labelled[1].trim().slice(0, 80);
  }

  if (/\b(failed|declined|reversed|unsuccessful)\b/i.test(text)) out.success = false;
  else if (/\b(successful|success|completed|complete|sent successfully)\b/i.test(text)) out.success = true;
  if (/\bopay\b/i.test(text)) out.recipient_bank = "OPay";
  return out;
}


// --- USDT screenshot verification -------------------------------------------
// Same style as bank transfer: auto-approve only when the AI reads the
// exact USDT amount AND our receiving wallet address (full, or a
// truncated head…tail form as wallet apps display it) with no failure
// shown. Anything else stays for the admin. The address comes from the
// USDT_ADDRESS secret, never hardcoded.

function parseUsdtAmount(v) {
  if (typeof v === "number" && Number.isFinite(v)) return v > 0 ? v : null;
  if (typeof v === "string") {
    const n = Number(v.replace(/[^0-9.]/g, ""));
    return Number.isFinite(n) && n > 0 ? n : null;
  }
  return null;
}

function normalizeWallet(v) {
  return String(v ?? "").replace(/\s+/g, "");
}

// Wallet match tolerant of truncation: full address (case-insensitive —
// EVM checksums vary in case), a head…tail / head...tail / head***tail
// display whose visible ends line up (>= 4 chars each), or a long
// prefix/suffix (>= 8 chars) of the expected address.
function walletMatches(readValues, expected) {
  const exp = normalizeWallet(expected);
  if (!exp) return false;
  const expLower = exp.toLowerCase();
  for (const raw of readValues) {
    if (raw === null || raw === undefined || raw === "") continue;
    const text = normalizeWallet(raw);
    if (!text) continue;
    if (text.toLowerCase() === expLower) return true;
    const parts = text.split(/(?:\.{2,}|…|\*{2,})/).filter(Boolean);
    if (parts.length >= 2) {
      const head = parts[0].toLowerCase();
      const tail = parts[parts.length - 1].toLowerCase();
      if (head.length >= 4 && tail.length >= 4 &&
          expLower.startsWith(head) && expLower.endsWith(tail)) return true;
      continue;
    }
    const lower = text.toLowerCase();
    if (lower.length >= 8 && lower.length < expLower.length &&
        (expLower.startsWith(lower) || expLower.endsWith(lower))) return true;
  }
  return false;
}

function hasUsdtKeyField(parsed) {
  if (!parsed) return false;
  if (parseUsdtAmount(parsed.amount_usdt ?? parsed.amount) !== null) return true;
  for (const key of ["recipient_wallet", "wallet_address", "to_address", "tx_hash", "transaction_hash"]) {
    if (String(parsed[key] ?? "").trim()) return true;
  }
  return false;
}

// Pull USDT fields out of an OCR transcription of a wallet screenshot.
function parseUsdtTranscription(text, env, order) {
  const out = {};
  if (typeof text !== "string" || !text.trim()) return out;
  const expected = normalizeWallet(env.USDT_ADDRESS);
  const expectedAmount = order.amount_usd_cents / 100;

  const candidates = [];
  const amountPatterns = [
    /([0-9][0-9,]*(?:\.[0-9]+)?)\s*USDT/gi,
    /USDT\s*([0-9][0-9,]*(?:\.[0-9]+)?)/gi,
    /(?:amount|sent|transfer(?:red)?|paid|total)\b[^\d$]{0,30}?\$?\s*([0-9][0-9,]*(?:\.[0-9]+)?)/gi,
  ];
  for (const pattern of amountPatterns) {
    for (const match of text.matchAll(pattern)) {
      const value = parseUsdtAmount(String(match[1]).replace(/,/g, ""));
      if (value !== null && value <= 100000) candidates.push(value);
    }
  }
  if (candidates.length) {
    out.amount_usdt = candidates.find((c) => Math.round(c * 100) === order.amount_usd_cents) ?? candidates[0];
  } else if (new RegExp(`(?<![0-9.])${expectedAmount.toFixed(2).replace(".", "\\.")}(?![0-9])`).test(text)) {
    out.amount_usdt = expectedAmount;
  }

  // Recipient wallet: exact expected address in the text, else a
  // truncated head…tail token, else a labelled address-like token.
  const compact = text.replace(/\s+/g, "");
  if (expected && compact.toLowerCase().includes(expected.toLowerCase())) {
    out.recipient_wallet = expected;
  } else {
    const truncated = text.match(/[A-Za-z0-9]{4,}(?:\.{2,}|…|\*{2,})[A-Za-z0-9]{4,}/);
    if (truncated) {
      out.recipient_wallet = truncated[0];
    } else {
      const labelled = text.match(/(?:to|recipient|wallet(?:\s*address)?|address)\s*[:\-]?\s*([A-Za-z0-9]{20,})/i);
      if (labelled) out.recipient_wallet = labelled[1];
    }
  }

  const tx = text.match(/\b(?:0x)?[a-fA-F0-9]{64}\b/);
  if (tx) out.tx_hash = tx[0];
  const network = String(env.USDT_NETWORK ?? "").trim();
  if (network && new RegExp(network.replace(/[^a-z0-9]/gi, ""), "i").test(text.replace(/[^a-z0-9]/gi, ""))) {
    out.network = network;
  }
  if (/\b(failed|declined|reversed|unsuccessful|rejected)\b/i.test(text)) out.success = false;
  else if (/\b(successful|success|completed|complete|confirmed|sent successfully)\b/i.test(text)) out.success = true;
  return out;
}

async function verifyUsdtProofWithAi(env, order, proofImage) {
  const network = String(env.USDT_NETWORK ?? "").trim();
  const prompt =
    "This is a crypto wallet screenshot of a USDT transfer" +
    (network ? ` (expected network: ${network})` : "") +
    ". Extract the transfer details and reply with ONLY a JSON object, no other text: " +
    '{"amount_usdt": number or null, "recipient_wallet": string or null, ' +
    '"sender_wallet": string or null, "tx_hash": string or null, ' +
    '"network": string or null, "date": string or null, "success": boolean}. ' +
    "amount_usdt is the USDT amount sent. recipient_wallet is the destination wallet address " +
    "exactly as shown, including any truncation characters (for example TAbc1234...wxyz7890), " +
    "or null if not shown. tx_hash is the transaction hash/ID if shown. " +
    "success is true only if the screenshot shows a successful/completed/confirmed transfer.";
  const b64 = proofImage.split(",")[1] || "";
  let imageBytes = null;
  try {
    const bin = atob(b64);
    imageBytes = Array.from(bin, (c) => c.charCodeAt(0));
  } catch { /* base64 formats below still work */ }
  const attempts = [
    { model: VISION_MODELS[0], label: "llama-3.2-11b-vision",
      input: { image: b64, prompt, max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
    { model: VISION_MODELS[0], label: "llama-3.2-11b-vision",
      input: { image: b64, messages: [{ role: "user", content: prompt }], max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
    { model: VISION_MODELS[1], label: "llama-4-scout",
      input: { messages: [{ role: "user", content: [
        { type: "text", text: prompt },
        { type: "image_url", image_url: { url: proofImage } },
      ] }], max_tokens: 1024 },
      agreeInput: { messages: [{ role: "user", content: "agree" }] } },
    { model: VISION_MODELS[2], label: "llava-1.5-7b",
      input: { image: imageBytes, prompt, max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
  ];
  let parsed = null;
  let parsedModel = null;
  let fallbackParsed = null;
  let freeText = null;
  let anyResponse = false;
  let lastErrorCategory = null;
  for (const attempt of attempts) {
    if (attempt.input.image === null || attempt.input.image === "") continue;
    try {
      const result = await runVisionAttempt(env, attempt);
      const text = aiResponseText(result);
      if (text) anyResponse = true;
      const candidate = extractJsonObject(text);
      if (candidate && hasUsdtKeyField(candidate)) {
        parsed = candidate;
        parsedModel = attempt.label;
        break;
      }
      if (candidate && !fallbackParsed) fallbackParsed = candidate;
      if (!candidate && text && text.trim().length > 20 && !freeText) freeText = text;
    } catch (err) {
      lastErrorCategory = aiErrorCategory(err);
    }
  }
  if (!parsed) parsed = fallbackParsed;

  const amountOf = (p) => (p ? parseUsdtAmount(p.amount_usdt ?? p.amount) : null);
  const walletOf = (p) => (p ? (p.recipient_wallet ?? p.wallet_address ?? p.to_address) : null);
  const needsSupplement = () => {
    if (!parsed || !hasUsdtKeyField(parsed)) return true;
    const amt = amountOf(parsed);
    if (amt !== null && Math.round(amt * 100) !== order.amount_usd_cents) return false;
    return amt === null || !walletMatches([walletOf(parsed)], env.USDT_ADDRESS);
  };
  if (needsSupplement()) {
    let ocrFields = freeText ? parseUsdtTranscription(freeText, env, order) : null;
    if (!hasUsdtKeyField(ocrFields)) {
      const ocrPrompt =
        "Transcribe ALL text in this crypto wallet screenshot exactly as shown, line by line. " +
        "Preserve amounts, wallet addresses (including any truncation characters), " +
        "transaction hashes, network names and dates. Output only the transcribed text.";
      try {
        const result = await runVisionAttempt(env, {
          model: VISION_MODELS[0],
          input: { image: b64, prompt: ocrPrompt, max_tokens: 1024 },
          agreeInput: { prompt: "agree" },
        });
        const text = aiResponseText(result);
        if (text) anyResponse = true;
        ocrFields = parseUsdtTranscription(text, env, order);
      } catch (err) {
        lastErrorCategory = aiErrorCategory(err);
      }
    }
    if (hasUsdtKeyField(ocrFields)) {
      if (!parsed) parsed = {};
      if (mergeParsed(parsed, ocrFields)) {
        parsedModel = parsedModel ? `${parsedModel}+OCR` : "llama-3.2-11b-vision OCR";
      }
    }
  }
  if (!parsed) {
    return anyResponse
      ? { ai_status: "unreadable", ai_detail: "AI could not read the screenshot — admin to confirm manually.", autoApprove: false }
      : { ai_status: "unavailable",
          ai_detail: `AI check unavailable (${lastErrorCategory || "model error"}) — admin to confirm manually.`,
          autoApprove: false };
  }
  const amount = amountOf(parsed);
  const walletRead = walletOf(parsed);
  const amountMatch = amount !== null && Math.round(amount * 100) === order.amount_usd_cents;
  const walletMatch = walletMatches([walletRead], env.USDT_ADDRESS);
  const successRaw = parsed.success;
  const successOk = !(successRaw === false ||
    (typeof successRaw === "string" && /^(false|failed|pending|declined)$/i.test(successRaw.trim())));
  const txRead = String(parsed.tx_hash ?? parsed.transaction_hash ?? "").trim();
  const read = `AI read amount ${amount === null ? "?" : amount.toFixed(2) + " USDT"}` +
    `, wallet ${walletRead ? "…" + normalizeWallet(walletRead).slice(-6) : "?"}` +
    `${txRead ? ", tx …" + txRead.slice(-8) : ""}` +
    `${parsed.network ? ", network " + String(parsed.network).slice(0, 20) : ""}` +
    `${parsedModel ? ` (via ${parsedModel})` : ""}.`;
  if (amountMatch && walletMatch && successOk) {
    return {
      ai_status: "verified",
      ai_detail: read + " Amount and wallet address match — auto-approved by AI.",
      autoApprove: true,
    };
  }
  if (amountMatch && successOk && !walletRead) {
    return {
      ai_status: "verified",
      ai_detail: read + " Amount matches; wallet address not visible — admin to approve.",
      autoApprove: false,
    };
  }
  if (amount === null && !walletRead) {
    return { ai_status: "unreadable", ai_detail: read + " Key fields missing — admin to confirm manually.", autoApprove: false };
  }
  const problems = [];
  if (!amountMatch) problems.push(`amount does not match ${(order.amount_usd_cents / 100).toFixed(2)} USDT`);
  if (!walletMatch) problems.push("recipient wallet does not match");
  if (!successOk) problems.push("screenshot does not show success");
  return { ai_status: "mismatch", ai_detail: read + " Mismatch: " + problems.join("; ") + ".", autoApprove: false };
}

// Ask a vision model to read the transfer screenshot. Returns
// { ai_status, ai_detail, autoApprove } — never throws.
async function verifyProofWithAi(env, order, proofImage, senderName) {
  if (!env.AI || typeof env.AI.run !== "function") {
    return { ai_status: "unavailable", ai_detail: "AI check unavailable (no AI binding) — admin to confirm manually.", autoApprove: false };
  }
  if (order.method === "usdt") return verifyUsdtProofWithAi(env, order, proofImage);
  const prompt =
    "This is a bank transfer receipt screenshot (often from OPay or another Nigerian bank app). " +
    "Extract the transfer details and reply with ONLY a JSON object, no other text: " +
    '{"amount_ngn": number or null, "recipient_account_number": string or null, ' +
    '"masked_account_digits": string or null, "recipient_name": string or null, ' +
    '"recipient_bank": string or null, "reference": string or null, "narration": string or null, ' +
    '"transaction_id": string or null, "sender_name": string or null, "sender_bank": string or null, ' +
    '"date": string or null, "success": boolean}. ' +
    "amount_ngn is the amount transferred in naira. masked_account_digits is the recipient account " +
    "number exactly as shown, including any masking characters (for example 0123****6789), or null if " +
    "the full number is shown in recipient_account_number. reference/narration is any payment reference " +
    "or narration text shown; transaction_id is the bank/OPay transaction ID or session ID if shown. " +
    "success is true only if the receipt shows a successful/completed transfer.";
  const b64 = proofImage.split(",")[1] || "";
  let imageBytes = null;
  try {
    const bin = atob(b64);
    imageBytes = Array.from(bin, (c) => c.charCodeAt(0));
  } catch { /* base64 formats below still work */ }
  // ImageTextToText schema: image is the base64 string itself (no data:
  // prefix). A byte array here is ignored and the model answers with
  // all-null JSON, which is exactly the failure this ordering fixes.
  const attempts = [
    { model: VISION_MODELS[0], label: "llama-3.2-11b-vision",
      input: { image: b64, prompt, max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
    { model: VISION_MODELS[0], label: "llama-3.2-11b-vision",
      input: { image: b64, messages: [{ role: "user", content: prompt }], max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
    // Llama 4 Scout accepts OpenAI-style messages with image_url.
    { model: VISION_MODELS[1], label: "llama-4-scout",
      input: { messages: [{ role: "user", content: [
        { type: "text", text: prompt },
        { type: "image_url", image_url: { url: proofImage } },
      ] }], max_tokens: 1024 },
      agreeInput: { messages: [{ role: "user", content: "agree" }] } },
    // Deprecated llava, byte-array format, last resort only.
    { model: VISION_MODELS[2], label: "llava-1.5-7b",
      input: { image: imageBytes, prompt, max_tokens: 1024 },
      agreeInput: { prompt: "agree" } },
  ];
  let parsed = null;
  let parsedModel = null;
  let fallbackParsed = null; // parseable but all-null JSON
  let freeText = null; // non-JSON reply, may itself be a transcription
  let anyResponse = false;
  let lastErrorCategory = null;
  for (const attempt of attempts) {
    if (attempt.input.image === null || attempt.input.image === "") continue;
    try {
      const result = await runVisionAttempt(env, attempt);
      const text = aiResponseText(result);
      if (text) anyResponse = true;
      const candidate = extractJsonObject(text);
      if (candidate && hasKeyField(candidate)) {
        parsed = candidate;
        parsedModel = attempt.label;
        break;
      }
      if (candidate && !fallbackParsed) fallbackParsed = candidate;
      if (!candidate && text && text.trim().length > 20 && !freeText) freeText = text;
    } catch (err) {
      lastErrorCategory = aiErrorCategory(err);
    }
  }
  if (!parsed) parsed = fallbackParsed;

  // Two-step fallback: when fields are missing (above all the all-null
  // reply), transcribe the receipt and parse the text deterministically,
  // supplementing any null JSON fields. Also runs when the extraction
  // lacks corroboration, since the transcription may show the reference
  // or sender the JSON pass missed. Skipped when the amount already
  // clearly mismatches — supplementing nulls cannot change that verdict.
  const needsSupplement = () => {
    if (!parsed || !hasKeyField(parsed)) return true;
    const amt = parseAmount(parsed.amount_ngn ?? parsed.amount);
    if (amt !== null && amt !== order.amount_ngn) return false;
    // Amount + recipient account name is enough to auto-approve on its
    // own, so no OCR supplement is needed in that case.
    if (amt === order.amount_ngn && nameMatches(parsed.recipient_name, env.BANK_ACCOUNT_NAME)) return false;
    const hasRecipient = !!(digitsOnly(parsed.recipient_account_number ?? parsed.account_number) ||
      digitsOnly(parsed.masked_account_digits) || String(parsed.recipient_name ?? "").trim());
    const hasCorroboration = !!(String(parsed.reference ?? "").trim() ||
      String(parsed.narration ?? "").trim() || String(parsed.sender_name ?? "").trim() ||
      (digitsOnly(parsed.recipient_account_number ?? parsed.account_number) ||
       digitsOnly(parsed.masked_account_digits)) && String(parsed.recipient_name ?? "").trim());
    return amt === null || !hasRecipient || !hasCorroboration;
  };
  if (needsSupplement()) {
    let ocrFields = freeText ? parseTranscription(freeText, env, order, senderName) : null;
    if (!hasKeyField(ocrFields)) {
      const ocrPrompt =
        "Transcribe ALL text in this receipt exactly as shown, line by line. " +
        "Preserve amounts, account numbers (including any masking characters), " +
        "names, references and dates. Output only the transcribed text.";
      try {
        const result = await runVisionAttempt(env, {
          model: VISION_MODELS[0],
          input: { image: b64, prompt: ocrPrompt, max_tokens: 1024 },
          agreeInput: { prompt: "agree" },
        });
        const text = aiResponseText(result);
        if (text) anyResponse = true;
        ocrFields = parseTranscription(text, env, order, senderName);
      } catch (err) {
        lastErrorCategory = aiErrorCategory(err);
      }
    }
    if (hasKeyField(ocrFields)) {
      if (!parsed) parsed = {};
      if (mergeParsed(parsed, ocrFields)) {
        parsedModel = parsedModel ? `${parsedModel}+OCR` : "llama-3.2-11b-vision OCR";
      }
    }
  }
  if (!parsed) {
    return anyResponse
      ? { ai_status: "unreadable", ai_detail: "AI could not read the screenshot — admin to confirm manually.", autoApprove: false }
      : { ai_status: "unavailable",
          ai_detail: `AI check unavailable (${lastErrorCategory || "model error"}) — admin to confirm manually.`,
          autoApprove: false };
  }
  const amount = parseAmount(parsed.amount_ngn ?? parsed.amount);
  const accountRead = parsed.recipient_account_number ?? parsed.account_number;
  const maskedRead = parsed.masked_account_digits;
  const accountDigits = digitsOnly(accountRead) || digitsOnly(maskedRead);
  const expectedAccount = digitsOnly(env.BANK_ACCOUNT_NUMBER);
  const recipientName = String(parsed.recipient_name ?? "").trim();
  const refText = `${parsed.reference ?? ""} ${parsed.narration ?? ""} ${parsed.transaction_id ?? ""}`.toUpperCase();
  const amountMatch = amount !== null && amount === order.amount_ngn;
  const accountMatch = accountMatches([accountRead, maskedRead], expectedAccount);
  const nameMatch = nameMatches(recipientName, env.BANK_ACCOUNT_NAME);
  const submittedRef = String(order.transfer_reference ?? "").trim().toUpperCase();
  const refMatch = refText.includes(String(order.reference).toUpperCase()) ||
    (submittedRef.length >= 4 && refText.includes(submittedRef));
  const senderRead = String(parsed.sender_name ?? "").trim();
  const senderMatch = nameMatches(senderRead, senderName);
  const successRaw = parsed.success;
  const successOk = !(successRaw === false ||
    (typeof successRaw === "string" && /^(false|failed|pending|declined)$/i.test(successRaw.trim())));
  const read = `AI read amount ${amount === null ? "?" : "NGN " + amount.toLocaleString("en-NG")}` +
    `, account ${accountDigits ? "…" + accountDigits.slice(-4) : "?"}` +
    `${recipientName ? ", recipient " + recipientName : ""}` +
    `, reference ${refMatch ? order.reference : (parsed.reference || parsed.narration || parsed.transaction_id || "?")}` +
    `${senderRead ? ", sender " + senderRead : ""}` +
    `${parsedModel ? ` (via ${parsedModel})` : ""}.`;
  // Owner rule: if the AI sees the recipient account name (the hidden
  // BANK_ACCOUNT_NAME secret) with the right amount and no failure shown,
  // approve — no reference/account/sender corroboration needed. The
  // account-number path still needs one corroborating signal (order
  // reference or sender name), since receipts mask the account and a
  // partial digit match alone is weaker.
  const autoApprove = amountMatch && successOk &&
    (nameMatch || (accountMatch && (refMatch || senderMatch)));
  if (autoApprove) {
    return {
      ai_status: "verified",
      ai_detail: read + (nameMatch
        ? " Amount and recipient name match — auto-approved by AI."
        : " Amount and recipient match — auto-approved by AI."),
      autoApprove: true,
    };
  }
  if (amountMatch && successOk && accountMatch) {
    return {
      ai_status: "verified",
      ai_detail: read + " Amount and recipient match; no reference/sender corroboration — admin to approve.",
      autoApprove: false,
    };
  }
  if (amount === null && !accountDigits && !recipientName) {
    return { ai_status: "unreadable", ai_detail: read + " Key fields missing — admin to confirm manually.", autoApprove: false };
  }
  const problems = [];
  if (!amountMatch) problems.push(`amount does not match NGN ${order.amount_ngn.toLocaleString("en-NG")}`);
  if (!accountMatch && !nameMatch) problems.push("recipient account/name does not match");
  if (!successOk) problems.push("receipt does not show success");
  return { ai_status: "mismatch", ai_detail: read + " Mismatch: " + problems.join("; ") + ".", autoApprove: false };
}

// Store an AI verdict. Owner rule: a rejected screenshot (mismatch or
// unreadable) is deleted, not kept; approved/verified/unavailable keep
// the image (unavailable may still be re-checked once AI recovers).
async function storeAiVerdict(db, orderId, verdict, statuses) {
  const deleteProof = verdict.ai_status === "mismatch" || verdict.ai_status === "unreadable";
  const placeholders = statuses.map(() => "?").join(", ");
  await db
    .prepare(
      `UPDATE payment_orders SET ai_status = ?, ai_detail = ?${deleteProof ? ", proof_image = NULL" : ""}
       WHERE id = ? AND status IN (${placeholders})`
    )
    .bind(verdict.ai_status, verdict.ai_detail, orderId, ...statuses)
    .run();
}

// Claim + credit exactly once (status transition is the lock).
async function approveOrder(db, row, now) {
  await db.batch([
    db.prepare(
      "UPDATE payment_orders SET status = 'approved', decided_at = ? WHERE id = ? AND status IN ('pending', 'submitted')"
    ).bind(now, row.id),
    db.prepare(
      `UPDATE users SET credits = credits + ? WHERE id = ?
       AND EXISTS (SELECT 1 FROM payment_orders WHERE id = ? AND status = 'approved' AND decided_at = ?)`
    ).bind(row.pack_credits, row.user_id, row.id, now),
  ]);
}

async function handleSubmitPaymentOrder(request, env, orderId) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const body = await readJsonBody(request, 2_400_000);
  const proofImage = validateProofImage(body.proof_image);
  const row = await db
    .prepare("SELECT * FROM payment_orders WHERE id = ? AND user_id = ?")
    .bind(orderId, user.id)
    .first();
  if (!row) throw new HttpError(404, "Payment order not found.", "ORDER_NOT_FOUND");
  if (row.status === "approved" || row.status === "rejected") {
    throw new HttpError(409, `This order has already been ${row.status}.`, "ORDER_DECIDED");
  }
  const optionalField = (value, max = 200) =>
    typeof value === "string" && value.trim() ? value.trim().slice(0, max) : null;
  let senderName = null;
  if (row.method === "usdt") {
    // Tx hash / sender wallet are optional; the screenshot drives AI
    // confirmation, and the admin can verify the tx hash on-chain.
    const txHash = optionalField(body.tx_hash ?? body.transfer_reference);
    const senderWallet = optionalField(body.sender_wallet);
    await db
      .prepare(
        `UPDATE payment_orders
         SET status = 'submitted', tx_hash = COALESCE(?, tx_hash),
             transfer_reference = COALESCE(?, transfer_reference),
             sender_wallet = COALESCE(?, sender_wallet),
             proof_image = COALESCE(?, proof_image), submitted_at = ?
         WHERE id = ? AND user_id = ? AND status IN ('pending', 'submitted')`
      )
      .bind(txHash, txHash, senderWallet, proofImage, Date.now(), orderId, user.id)
      .run();
  } else {
    senderName = cleanField(body.sender_name, "Sender name");
    const senderBank = cleanField(body.sender_bank, "Sender bank");
    const transferReference = cleanField(body.transfer_reference, "Transfer reference");
    await db
      .prepare(
        `UPDATE payment_orders
         SET status = 'submitted', sender_name = ?, sender_bank = ?, transfer_reference = ?,
             proof_image = COALESCE(?, proof_image), submitted_at = ?
         WHERE id = ? AND user_id = ? AND status IN ('pending', 'submitted')`
      )
      .bind(senderName, senderBank, transferReference, proofImage, Date.now(), orderId, user.id)
      .run();
  }
  let updated = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  if (proofImage && updated && updated.status === "submitted") {
    // AI confirmation must never fail the submit.
    try {
      const verdict = await verifyProofWithAi(env, updated, proofImage, senderName);
      await storeAiVerdict(db, orderId, verdict, ["submitted"]);
      if (verdict.autoApprove) await approveOrder(db, updated, Date.now());
    } catch {
      try {
        await db.prepare("UPDATE payment_orders SET ai_status = 'unavailable', ai_detail = ? WHERE id = ? AND status = 'submitted'")
          .bind("AI check unavailable — admin to confirm manually.", orderId).run();
      } catch { /* ignore */ }
    }
    updated = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  }
  return jsonResponse(200, { order: publicOrder(updated, env, { includeBank: true }) });
}

async function requireAdmin(request, env) {
  const user = await requireUser(request, env.DB);
  if (!isAdminUser(user, env)) {
    // Hide admin surface from non-admins.
    throw new HttpError(404, "Not found.", "NOT_FOUND");
  }
  return user;
}

async function handleAdminListPayments(request, env) {
  await requireAdmin(request, env);
  const { results } = await env.DB
    .prepare(
      `SELECT o.*, u.email AS user_email FROM payment_orders o
       JOIN users u ON u.id = o.user_id
       ORDER BY CASE o.status WHEN 'submitted' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,
                o.created_at DESC, o.rowid DESC
       LIMIT 100`
    )
    .all();
  return jsonResponse(200, {
    orders: results.map((row) => publicOrder(row, env, { userEmail: row.user_email, includeProof: true })),
  });
}

async function handleAdminDecidePayment(request, env, orderId, decision) {
  await requireAdmin(request, env);
  const db = env.DB;
  const row = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  if (!row) throw new HttpError(404, "Payment order not found.", "ORDER_NOT_FOUND");
  if (row.status === "approved" || row.status === "rejected") {
    // Idempotent: deciding again never double-credits.
    return jsonResponse(200, { order: publicOrder(row, env), already_decided: true });
  }
  const now = Date.now();
  if (decision === "approved") {
    await approveOrder(db, row, now);
  } else {
    await db
      .prepare(
        // Rejected orders do not keep the buyer's screenshot.
        "UPDATE payment_orders SET status = 'rejected', decided_at = ?, proof_image = NULL WHERE id = ? AND status IN ('pending', 'submitted')"
      )
      .bind(now, orderId)
      .run();
  }
  const updated = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  const buyer = await db.prepare("SELECT email, credits FROM users WHERE id = ?").bind(row.user_id).first();
  return jsonResponse(200, {
    order: publicOrder(updated, env, { userEmail: buyer ? buyer.email : null }),
    buyer_credits: buyer ? buyer.credits : null,
  });
}

// Re-run the AI screenshot check on an order that is still awaiting a
// decision (e.g. stuck after an AI outage or a matching fix). Updates the
// stored verdict and auto-approves if the new verdict passes.
async function handleAdminRecheckPaymentAi(request, env, orderId) {
  await requireAdmin(request, env);
  const db = env.DB;
  const row = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  if (!row) throw new HttpError(404, "Payment order not found.", "ORDER_NOT_FOUND");
  if (row.status === "approved" || row.status === "rejected") {
    return jsonResponse(200, { order: publicOrder(row, env), already_decided: true });
  }
  if (!row.proof_image) {
    throw new HttpError(400, "This order has no screenshot to re-check.", "NO_PROOF");
  }
  const verdict = await verifyProofWithAi(env, row, row.proof_image, row.sender_name);
  await storeAiVerdict(db, orderId, verdict, ["pending", "submitted"]);
  if (verdict.autoApprove) await approveOrder(db, row, Date.now());
  const updated = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  const buyer = await db.prepare("SELECT email, credits FROM users WHERE id = ?").bind(row.user_id).first();
  return jsonResponse(200, {
    order: publicOrder(updated, env, { userEmail: buyer ? buyer.email : null, includeProof: true }),
    buyer_credits: buyer ? buyer.credits : null,
    auto_approved: !!verdict.autoApprove && updated.status === "approved",
  });
}

async function handleAdminListUsers(request, env) {
  await requireAdmin(request, env);
  const { results } = await env.DB
    .prepare(
      `SELECT u.id, u.email, u.credits, u.created_at, u.banned_at, u.subscription_status, u.subscription_credits, u.subscribed_at,
              COALESCE(SUM(CASE WHEN o.status = 'approved' THEN o.pack_credits ELSE 0 END), 0) AS total_credits_purchased,
              COALESCE(SUM(CASE WHEN o.status = 'approved' AND (o.method IS NULL OR o.method <> 'usdt') THEN o.amount_ngn ELSE 0 END), 0) AS total_paid_ngn,
              COALESCE(SUM(CASE WHEN o.status = 'approved' AND o.method = 'usdt' THEN o.amount_usd_cents ELSE 0 END), 0) AS total_paid_usdt_cents,
              COUNT(CASE WHEN o.status = 'approved' THEN 1 END) AS payments_count,
              MAX(CASE WHEN o.status = 'approved' THEN COALESCE(o.decided_at, o.created_at) END) AS last_payment_at,
              COALESCE((SELECT SUM(l.credits_charged) FROM usage_log l WHERE l.user_id = u.id), 0) AS credits_used,
              (SELECT COUNT(*) FROM usage_log l WHERE l.user_id = u.id) AS api_requests,
              COALESCE((SELECT SUM(l.prompt_tokens + l.completion_tokens) FROM usage_log l WHERE l.user_id = u.id), 0) AS total_tokens,
              (SELECT MAX(l.created_at) FROM usage_log l WHERE l.user_id = u.id) AS last_api_used_at,
              (SELECT COUNT(*) FROM api_keys k WHERE k.user_id = u.id) AS api_keys_total,
              (SELECT COUNT(*) FROM api_keys k WHERE k.user_id = u.id AND k.revoked_at IS NULL) AS api_keys_active
       FROM users u LEFT JOIN payment_orders o ON o.user_id = u.id
       GROUP BY u.id
       ORDER BY u.created_at DESC, u.rowid DESC
       LIMIT 500`
    )
    .all();
  const users = results.map((r) => ({
    id: r.id,
    email: r.email,
    credits: r.credits,
    created_at: r.created_at,
    total_credits_purchased: r.total_credits_purchased || 0,
    total_paid_ngn: r.total_paid_ngn || 0,
    total_paid_usdt: (r.total_paid_usdt_cents || 0) / 100,
    payments_count: r.payments_count || 0,
    last_payment_at: r.last_payment_at ?? null,
    banned: r.banned_at != null,
    banned_at: r.banned_at ?? null,
    subscription_status: r.subscription_status ?? null,
    subscription_credits: r.subscription_credits || 0,
    subscribed_at: r.subscribed_at ?? null,
    credits_used: r.credits_used || 0,
    api_requests: r.api_requests || 0,
    total_tokens: r.total_tokens || 0,
    api_keys_total: r.api_keys_total || 0,
    api_keys_active: r.api_keys_active || 0,
    last_api_used_at: r.last_api_used_at ?? null,
    paid: (r.payments_count || 0) > 0 || r.subscription_status === "active",
    email_verified: r.email_verified_at != null || isAdminUser({ email: r.email }, env),
  }));
  return jsonResponse(200, {
    users,
    totals: {
      total_users: users.length,
      paid_users: users.filter((u) => u.paid).length,
      free_users: users.filter((u) => !u.paid).length,
      revenue_ngn: users.reduce((sum, u) => sum + u.total_paid_ngn, 0),
      revenue_usdt: users.reduce((sum, u) => sum + u.total_paid_usdt, 0),
      total_credits_used: users.reduce((sum, u) => sum + u.credits_used, 0),
      total_api_requests: users.reduce((sum, u) => sum + u.api_requests, 0),
      total_api_keys: users.reduce((sum, u) => sum + u.api_keys_total, 0),
      unverified_users: users.filter((u) => !u.email_verified).length,
    },
    email_configured: emailConfigured(env),
  });
}


async function getAdminTargetUser(db, admin, userId, { forbidSelf = false } = {}) {
  const row = await db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  if (!row) throw new HttpError(404, "User not found.", "USER_NOT_FOUND");
  if (forbidSelf && row.id === admin.id) {
    throw new HttpError(400, "You cannot do that to your own admin account.", "ADMIN_SELF_ACTION");
  }
  return row;
}

function adminUserSummary(row) {
  return {
    id: row.id,
    email: row.email,
    credits: row.credits,
    banned: row.banned_at != null,
    subscription_status: row.subscription_status ?? null,
    subscription_credits: row.subscription_credits || 0,
    subscribed_at: row.subscribed_at ?? null,
  };
}

async function handleAdminBanUser(request, env, userId, ban) {
  const admin = await requireAdmin(request, env);
  const db = env.DB;
  await getAdminTargetUser(db, admin, userId, { forbidSelf: ban });
  await db
    .prepare("UPDATE users SET banned_at = ? WHERE id = ?")
    .bind(ban ? Date.now() : null, userId)
    .run();
  const updated = await db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  return jsonResponse(200, { ok: true, user: adminUserSummary(updated) });
}

async function handleAdminSubscribeUser(request, env, userId) {
  const admin = await requireAdmin(request, env);
  const db = env.DB;
  await getAdminTargetUser(db, admin, userId);
  const body = await readJsonBody(request);
  const credits = body.credits === undefined ? 1000 : body.credits;
  if (!Number.isInteger(credits) || credits < 1 || credits > 100000) {
    throw new HttpError(400, "Credits must be a whole number between 1 and 100,000.", "INVALID_CREDITS");
  }
  const now = Date.now();
  await db
    .prepare(
      `UPDATE users
       SET credits = credits + ?, subscription_status = 'active',
           subscription_credits = COALESCE(subscription_credits, 0) + ?, subscribed_at = ?
       WHERE id = ?`
    )
    .bind(credits, credits, now, userId)
    .run();
  const updated = await db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  return jsonResponse(200, { ok: true, user: adminUserSummary(updated) });
}

async function handleAdminCancelSubscription(request, env, userId) {
  const admin = await requireAdmin(request, env);
  const db = env.DB;
  const row = await getAdminTargetUser(db, admin, userId);
  if (row.subscription_status !== "active") {
    throw new HttpError(409, "This user has no active subscription.", "NO_ACTIVE_SUBSCRIPTION");
  }
  const remove = Math.min(row.credits || 0, row.subscription_credits || 0);
  await db
    .prepare(
      `UPDATE users
       SET credits = MAX(credits - ?, 0), subscription_status = 'cancelled',
           subscription_credits = 0
       WHERE id = ? AND subscription_status = 'active'`
    )
    .bind(remove, userId)
    .run();
  const updated = await db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  return jsonResponse(200, { ok: true, credits_removed: remove, user: adminUserSummary(updated) });
}

async function handleAdminDeleteUser(request, env, userId) {
  const admin = await requireAdmin(request, env);
  const db = env.DB;
  const row = await getAdminTargetUser(db, admin, userId, { forbidSelf: true });
  await db.batch([
    db.prepare("DELETE FROM usage_log WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM payment_orders WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM api_keys WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM email_codes WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM email_sends WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM promo_redemptions WHERE user_id = ?").bind(userId),
    db.prepare("DELETE FROM users WHERE id = ?").bind(userId),
  ]);
  return jsonResponse(200, { ok: true, deleted: true, email: row.email });
}

async function usageTotals(db, userId) {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS total_requests,
              COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens,
              COALESCE(SUM(credits_charged), 0) AS total_credits_used
       FROM usage_log WHERE user_id = ?`
    )
    .bind(userId)
    .first();
  return {
    total_requests: row ? row.total_requests : 0,
    total_tokens: row ? row.total_tokens : 0,
    total_credits_used: row ? row.total_credits_used : 0,
  };
}

async function handleUsage(request, env) {
  const db = env.DB;
  const user = await requireVerifiedUser(request, env);
  const totals = await usageTotals(db, user.id);
  const { results } = await db
    .prepare(
      `SELECT l.id, l.model, l.status, l.latency_ms, l.prompt_tokens,
              l.completion_tokens, l.credits_charged, l.created_at,
              k.last4 AS key_last4
       FROM usage_log l LEFT JOIN api_keys k ON k.id = l.key_id
       WHERE l.user_id = ?
       ORDER BY l.created_at DESC, l.rowid DESC
       LIMIT 20`
    )
    .bind(user.id)
    .all();
  return jsonResponse(200, {
    credits: user.credits,
    ...totals,
    recent: results.map((r) => ({ ...r, key_last4: r.key_last4 ?? null })),
  });
}

async function handlePlayground(request, env) {
  const user = await requireVerifiedUser(request, env);
  const body = await readJsonBody(request);
  const chat = validateChatBody(body);
  const { completion, creditsRemaining, creditsCharged } = await runCompletion(env, {
    userId: user.id,
    keyId: null,
    chat,
  });
  if (chat.stream) {
    return streamCompletionResponse(completion, {
      includeUsage: true,
      extra: { credits_remaining: creditsRemaining, credits_charged: creditsCharged },
    });
  }
  return jsonResponse(200, {
    ...completion,
    credits_remaining: creditsRemaining,
    credits_charged: creditsCharged,
  });
}

function handleHealth(env) {
  // Cheap and never 500s: reports binding presence only, no DB query.
  return jsonResponse(200, {
    ok: true,
    version: VERSION,
    bindings: { db: !!env.DB, ai: !!env.AI, assets: !!env.ASSETS },
    upstream: upstreamMode(env),
    email_configured: emailConfigured(env),
  });
}

// ---------------------------------------------------------------------------
// Public API handlers (/v1)
// ---------------------------------------------------------------------------

// Resolves the Bearer key to { keyId, userId } or throws 401. Only the
// SHA-256 hash of the presented secret is ever looked up.
async function requireApiKey(request, env) {
  const db = env.DB;
  const header = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  const secret = match ? match[1].trim() : "";
  if (!secret) {
    throw new HttpError(
      401,
      "Missing API key. Send it as: Authorization: Bearer sk-doom-...",
      "invalid_api_key"
    );
  }
  const keyHash = await sha256Hex(secret);
  const row = await db
    .prepare(
      `SELECT k.id, k.user_id, k.revoked_at, u.banned_at, u.email, u.email_verified_at
       FROM api_keys k JOIN users u ON u.id = k.user_id
       WHERE k.key_hash = ?`
    )
    .bind(keyHash)
    .first();
  if (!row || row.revoked_at != null) {
    throw new HttpError(401, "Invalid or revoked API key.", "invalid_api_key");
  }
  if (row.banned_at != null) {
    throw new HttpError(403, "This account has been banned.", "account_banned");
  }
  if (!isEmailVerified(row, env)) {
    throw new HttpError(403, "Verify your email before using the API.", "email_not_verified");
  }
  return { keyId: row.id, userId: row.user_id };
}

async function handleChatCompletions(request, env) {
  const { keyId, userId } = await requireApiKey(request, env);
  let body;
  try {
    body = await readJsonBody(request);
  } catch (err) {
    if (err instanceof HttpError && err.code === "INVALID_JSON") {
      throw new HttpError(400, err.messageText, "invalid_request");
    }
    throw err;
  }
  const chat = validateChatBody(body);
  const { completion } = await runCompletion(env, { userId, keyId, chat });
  if (chat.stream) {
    return streamCompletionResponse(completion, { includeUsage: chat.includeUsage, cors: true });
  }
  return jsonResponse(200, completion, CORS_HEADERS);
}

function handleModels() {
  return jsonResponse(
    200,
    {
      object: "list",
      data: Object.keys(MODELS).map((id) => ({ id, object: "model", owned_by: "doomgpt" })),
    },
    CORS_HEADERS
  );
}

async function handleV1Usage(request, env) {
  const { userId } = await requireApiKey(request, env);
  const userRow = await env.DB
    .prepare("SELECT credits FROM users WHERE id = ?")
    .bind(userId)
    .first();
  const totals = await usageTotals(env.DB, userId);
  return jsonResponse(
    200,
    {
      object: "usage",
      credits_remaining: userRow ? userRow.credits : 0,
      total_requests: totals.total_requests,
      total_tokens: totals.total_tokens,
    },
    CORS_HEADERS
  );
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const API_ROUTES = [
  { method: "POST", pattern: /^\/api\/auth\/signup$/, handler: handleSignup, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/login$/, handler: handleLogin, needsDb: true },
  { method: "POST", pattern: /^\/api\/change-password$/, handler: handleChangePassword, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/change-password$/, handler: handleChangePassword, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/verify-email$/, handler: handleVerifyEmail, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/resend-verification$/, handler: handleResendVerification, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/forgot-password$/, handler: handleForgotPassword, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/reset-password-email$/, handler: handleResetPasswordEmail, needsDb: true },
  { method: "POST", pattern: /^\/api\/auth\/logout$/, handler: handleLogout, needsDb: false },
  { method: "GET", pattern: /^\/api\/me$/, handler: handleMe, needsDb: true },
  { method: "GET", pattern: /^\/api\/keys$/, handler: handleListKeys, needsDb: true },
  { method: "POST", pattern: /^\/api\/promo\/redeem$/, handler: handleRedeemPromo, needsDb: true },
  { method: "POST", pattern: /^\/api\/keys$/, handler: handleCreateKey, needsDb: true },
  {
    method: "DELETE",
    pattern: /^\/api\/keys\/([^/]+)\/delete$/,
    handler: (request, env, match) => handleDeleteKey(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  {
    method: "DELETE",
    pattern: /^\/api\/keys\/([^/]+)$/,
    handler: (request, env, match) => handleRevokeKey(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  { method: "POST", pattern: /^\/api\/payments\/orders$/, handler: handleCreatePaymentOrder, needsDb: true },
  { method: "GET", pattern: /^\/api\/payments\/orders$/, handler: handleListPaymentOrders, needsDb: true },
  {
    method: "POST",
    pattern: /^\/api\/payments\/orders\/([^/]+)\/submit$/,
    handler: (request, env, match) => handleSubmitPaymentOrder(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  { method: "GET", pattern: /^\/api\/admin\/payments$/, handler: handleAdminListPayments, needsDb: true },
  { method: "GET", pattern: /^\/api\/admin\/users$/, handler: handleAdminListUsers, needsDb: true },
  {
    method: "POST",
    pattern: /^\/api\/admin\/users\/([^/]+)\/ban$/,
    handler: (request, env, match) => handleAdminBanUser(request, env, decodeURIComponent(match[1]), true),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/users\/([^/]+)\/unban$/,
    handler: (request, env, match) => handleAdminBanUser(request, env, decodeURIComponent(match[1]), false),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/users\/([^/]+)\/subscribe$/,
    handler: (request, env, match) => handleAdminSubscribeUser(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/users\/([^/]+)\/cancel-subscription$/,
    handler: (request, env, match) => handleAdminCancelSubscription(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  {
    method: "DELETE",
    pattern: /^\/api\/admin\/users\/([^/]+)$/,
    handler: (request, env, match) => handleAdminDeleteUser(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/payments\/([^/]+)\/approve$/,
    handler: (request, env, match) => handleAdminDecidePayment(request, env, decodeURIComponent(match[1]), "approved"),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/payments\/([^/]+)\/reject$/,
    handler: (request, env, match) => handleAdminDecidePayment(request, env, decodeURIComponent(match[1]), "rejected"),
    needsDb: true,
  },
  {
    method: "POST",
    pattern: /^\/api\/admin\/payments\/([^/]+)\/recheck-ai$/,
    handler: (request, env, match) => handleAdminRecheckPaymentAi(request, env, decodeURIComponent(match[1])),
    needsDb: true,
  },
  { method: "GET", pattern: /^\/api\/usage$/, handler: handleUsage, needsDb: true },
  { method: "POST", pattern: /^\/api\/playground$/, handler: handlePlayground, needsDb: true },
  { method: "GET", pattern: /^\/api\/health$/, handler: (request, env) => handleHealth(env), needsDb: false },
];

const V1_ROUTES = [
  { method: "POST", pattern: /^\/v1\/chat\/completions$/, handler: handleChatCompletions, needsDb: true },
  { method: "GET", pattern: /^\/v1\/models$/, handler: () => handleModels(), needsDb: false },
  { method: "GET", pattern: /^\/v1\/usage$/, handler: handleV1Usage, needsDb: true },
];

async function dispatch(request, env, url, routes, surface) {
  const pathMatches = routes
    .map((route) => ({ route, match: route.pattern.exec(url.pathname) }))
    .filter((entry) => entry.match);
  if (pathMatches.length === 0) {
    return surface === "v1"
      ? v1ErrorResponse(404, "Not found.", "not_found")
      : apiErrorResponse(404, "Not found.", "NOT_FOUND");
  }
  const found = pathMatches.find((entry) => entry.route.method === request.method);
  if (!found) {
    const allow = pathMatches.map((entry) => entry.route.method).join(", ");
    if (surface === "v1") {
      const res = v1ErrorResponse(405, "Method not allowed.", "method_not_allowed");
      res.headers.set("Allow", allow);
      return res;
    }
    return jsonResponse(
      405,
      { error: "Method not allowed.", code: "METHOD_NOT_ALLOWED" },
      { Allow: allow }
    );
  }
  const { route, match } = found;
  if (route.needsDb) {
    if (!env.DB) {
      // Lets clients degrade gracefully before D1 is provisioned/bound.
      return surface === "v1"
        ? v1ErrorResponse(503, "Database not configured yet.", "db_unavailable")
        : apiErrorResponse(503, "Database not configured yet.", "DB_UNAVAILABLE");
    }
    await ensureSchema(env.DB);
  }
  return route.handler(request, env, match);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isApi = url.pathname === "/api" || url.pathname.startsWith("/api/");
    const isV1 = url.pathname === "/v1" || url.pathname.startsWith("/v1/");

    if (isV1 && request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (isApi || isV1) {
      try {
        if (isApi) checkCsrf(request, url);
        return await dispatch(request, env, url, isApi ? API_ROUTES : V1_ROUTES, isApi ? "api" : "v1");
      } catch (err) {
        if (err instanceof HttpError) {
          if (isV1) {
            const code =
              err.code === "BODY_TOO_LARGE" ? "invalid_request" : err.code;
            return v1ErrorResponse(err.status, err.messageText, code);
          }
          return apiErrorResponse(err.status, err.messageText, err.code, err.extra);
        }
        // Never leak internals; details go to the worker log only.
        console.error("DoomGPT API error:", err);
        return isV1
          ? v1ErrorResponse(500, "Something went wrong. Please try again.", "internal_error", "api_error")
          : apiErrorResponse(500, "Something went wrong. Please try again.", "INTERNAL");
      }
    }
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Not found", { status: 404 });
  },
};
