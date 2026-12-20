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
//
// No imports, no dependencies, no secrets in code. Contract: ../CONTRACT.md.

const VERSION = "v1";
const SESSION_COOKIE = "doom_session";
const SESSION_MAX_AGE_S = 30 * 24 * 60 * 60; // 30 days
const PBKDF2_ITERATIONS = 100000;
const MAX_BODY_BYTES = 128 * 1024;
const FREE_CREDITS = 100;
const MAX_ACTIVE_KEYS = 10;
const KEY_PREFIX = "sk-doom-";
const RATE_LIMIT_PER_MINUTE = 20;
const AUTH_MAX_FAILURES = 10;
const AUTH_WINDOW_MS = 15 * 60 * 1000;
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
          credits INTEGER NOT NULL DEFAULT ${FREE_CREDITS},
          created_at INTEGER NOT NULL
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
          created_at INTEGER NOT NULL,
          submitted_at INTEGER,
          decided_at INTEGER
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_user ON payment_orders(user_id, created_at DESC)`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_status ON payment_orders(status, created_at DESC)`),
      ]);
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
// contract paths, e.g. stream_not_supported; console codes are uppercase).
class HttpError extends Error {
  constructor(status, message, code, extra) {
    super(message);
    this.status = status;
    this.messageText = message;
    this.code = code;
    this.extra = extra;
  }
}

async function readJsonBody(request) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BODY_BYTES) {
    throw new HttpError(413, "Request body too large.", "BODY_TOO_LARGE");
  }
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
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
      `SELECT u.id, u.email, u.credits, u.created_at, s.expires_at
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
  return user;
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
  if (body.stream === true) {
    throw new HttpError(
      400,
      "Streaming is not supported yet. Send stream:false or omit it.",
      "stream_not_supported"
    );
  }
  if (body.stream !== undefined && typeof body.stream !== "boolean") {
    throw new HttpError(400, "stream must be a boolean.", "invalid_request");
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

  return { model, messages, temperature, maxTokens, promptChars: totalChars };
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
// Console handlers (/api)
// ---------------------------------------------------------------------------

async function handleSignup(request, env) {
  const body = await readJsonBody(request);
  const { email, password } = validateCredentials(body);
  const db = env.DB;
  const ipHash = await authIpHash(request);
  await checkAuthRateLimit(db, email, ipHash);

  const id = crypto.randomUUID();
  const { passHash, salt } = await hashPassword(password);
  const now = Date.now();
  try {
    await db
      .prepare(
        "INSERT INTO users (id, email, pass_hash, salt, credits, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .bind(id, email, passHash, salt, FREE_CREDITS, now)
      .run();
  } catch (err) {
    if (String(err && err.message).includes("UNIQUE")) {
      await recordAuthFailure(db, email, ipHash);
      throw new HttpError(
        409,
        "An account with this email may already exist — try logging in.",
        "EMAIL_TAKEN"
      );
    }
    throw err;
  }
  await clearAuthFailures(db, email, ipHash);
  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
  const token = await createSession(db, id);
  return jsonResponse(
    201,
    { user: { id, email, credits: FREE_CREDITS } },
    { "Set-Cookie": sessionCookieHeader(token) }
  );
}

async function handleLogin(request, env) {
  const body = await readJsonBody(request);
  const { email, password } = validateCredentials(body);
  const db = env.DB;
  const ipHash = await authIpHash(request);
  await checkAuthRateLimit(db, email, ipHash);

  const user = await db
    .prepare("SELECT id, email, pass_hash, credits FROM users WHERE email = ?")
    .bind(email)
    .first();

  // Always run a PBKDF2 verify (dummy hash for unknown emails) so response
  // timing doesn't reveal whether the account exists.
  const ok = await verifyPassword(password, user ? user.pass_hash : DUMMY_PASSWORD_HASH);
  if (!user || !ok) {
    await recordAuthFailure(db, email, ipHash);
    throw new HttpError(401, "Email or password is incorrect.", "BAD_CREDENTIALS");
  }
  await clearAuthFailures(db, email, ipHash);
  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(Date.now()).run();
  const token = await createSession(db, user.id);
  return jsonResponse(
    200,
    { user: { id: user.id, email: user.email, credits: user.credits } },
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
  return jsonResponse(200, {
    user: user
      ? { id: user.id, email: user.email, credits: user.credits, created_at: user.created_at }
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

async function handleListKeys(request, env) {
  const user = await requireUser(request, env.DB);
  const { results } = await env.DB
    .prepare(
      `SELECT id, name, prefix, last4, created_at, last_used_at, revoked_at
       FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, rowid DESC`
    )
    .bind(user.id)
    .all();
  return jsonResponse(200, { keys: results.map(publicKey) });
}

async function handleCreateKey(request, env) {
  const db = env.DB;
  const user = await requireUser(request, db);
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
  const user = await requireUser(request, db);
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
  const user = await requireUser(request, db);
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
// Bank-transfer payments (manual confirmation by admin)
// ---------------------------------------------------------------------------

const CREDIT_PACKS = { 500: 500, 1000: 1000, 5000: 5000 }; // credits -> USD cents

function bankDetails(env) {
  const bank = {
    bank_name: String(env.BANK_NAME || "").trim(),
    account_number: String(env.BANK_ACCOUNT_NUMBER || "").trim(),
  };
  // Account name is kept server-side only (BANK_ACCOUNT_NAME secret) for
  // admin verification; buyers see only bank + account number.
  return bank.bank_name && bank.account_number ? bank : null;
}

function ngnPerUsd(env) {
  const n = Number(env.NGN_PER_USD);
  return Number.isFinite(n) && n > 0 ? n : 1500;
}

function publicOrder(row, env, { includeBank = false, userEmail = null } = {}) {
  const order = {
    id: row.id,
    reference: row.reference,
    pack_credits: row.pack_credits,
    amount_usd_cents: row.amount_usd_cents,
    amount_usd: row.amount_usd_cents / 100,
    amount_ngn: row.amount_ngn,
    status: row.status,
    sender_name: row.sender_name ?? null,
    sender_bank: row.sender_bank ?? null,
    transfer_reference: row.transfer_reference ?? null,
    created_at: row.created_at,
    submitted_at: row.submitted_at ?? null,
    decided_at: row.decided_at ?? null,
  };
  if (userEmail) order.user_email = userEmail;
  if (includeBank) {
    order.bank = bankDetails(env);
    order.instructions =
      `Transfer NGN ${row.amount_ngn.toLocaleString("en-NG")} to the account above and use ` +
      `${row.reference} as the transfer narration/reference. Then submit your sender details ` +
      `here so we can confirm manually and add ${row.pack_credits} credits.`;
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
  const user = await requireUser(request, db);
  const body = await readJsonBody(request);
  const credits = body.credits;
  if (!Number.isInteger(credits) || !(credits in CREDIT_PACKS)) {
    throw new HttpError(400, "Choose a credit pack: 500, 1000, or 5000 credits.", "INVALID_PACK");
  }
  if (!bankDetails(env)) {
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
             (id, user_id, reference, pack_credits, amount_usd_cents, amount_ngn, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`
        )
        .bind(id, user.id, reference, credits, amountUsdCents, amountNgn, now)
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
  const user = await requireUser(request, env.DB);
  const { results } = await env.DB
    .prepare("SELECT * FROM payment_orders WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 50")
    .bind(user.id)
    .all();
  return jsonResponse(200, {
    orders: results.map((row) => publicOrder(row, env, { includeBank: row.status === "pending" || row.status === "submitted" })),
    packs: Object.entries(CREDIT_PACKS).map(([credits, cents]) => ({
      credits: Number(credits),
      amount_usd: cents / 100,
      amount_ngn: Math.round((cents / 100) * ngnPerUsd(env)),
    })),
    payments_configured: !!bankDetails(env),
  });
}

function cleanField(value, label, max = 120) {
  if (typeof value !== "string" || !value.trim()) {
    throw new HttpError(400, `${label} is required.`, "INVALID_PAYMENT_SUBMISSION");
  }
  return value.trim().slice(0, max);
}

async function handleSubmitPaymentOrder(request, env, orderId) {
  const db = env.DB;
  const user = await requireUser(request, db);
  const body = await readJsonBody(request);
  const senderName = cleanField(body.sender_name, "Sender name");
  const senderBank = cleanField(body.sender_bank, "Sender bank");
  const transferReference = cleanField(body.transfer_reference, "Transfer reference");
  const row = await db
    .prepare("SELECT * FROM payment_orders WHERE id = ? AND user_id = ?")
    .bind(orderId, user.id)
    .first();
  if (!row) throw new HttpError(404, "Payment order not found.", "ORDER_NOT_FOUND");
  if (row.status === "approved" || row.status === "rejected") {
    throw new HttpError(409, `This order has already been ${row.status}.`, "ORDER_DECIDED");
  }
  await db
    .prepare(
      `UPDATE payment_orders
       SET status = 'submitted', sender_name = ?, sender_bank = ?, transfer_reference = ?, submitted_at = ?
       WHERE id = ? AND user_id = ? AND status IN ('pending', 'submitted')`
    )
    .bind(senderName, senderBank, transferReference, Date.now(), orderId, user.id)
    .run();
  const updated = await db.prepare("SELECT * FROM payment_orders WHERE id = ?").bind(orderId).first();
  return jsonResponse(200, { order: publicOrder(updated, env, { includeBank: true }) });
}

async function requireAdmin(request, env) {
  const user = await requireUser(request, env.DB);
  const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
  if (!adminEmail || user.email.toLowerCase() !== adminEmail) {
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
    orders: results.map((row) => publicOrder(row, env, { userEmail: row.user_email })),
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
    // One transaction: claim the order (status transition is the lock) and
    // credit the buyer only if this decision claimed it (decided_at match).
    await db.batch([
      db
        .prepare(
          "UPDATE payment_orders SET status = 'approved', decided_at = ? WHERE id = ? AND status IN ('pending', 'submitted')"
        )
        .bind(now, orderId),
      db
        .prepare(
          `UPDATE users SET credits = credits + ? WHERE id = ?
           AND EXISTS (SELECT 1 FROM payment_orders WHERE id = ? AND status = 'approved' AND decided_at = ?)`
        )
        .bind(row.pack_credits, row.user_id, orderId, now),
    ]);
  } else {
    await db
      .prepare(
        "UPDATE payment_orders SET status = 'rejected', decided_at = ? WHERE id = ? AND status IN ('pending', 'submitted')"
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
  const user = await requireUser(request, db);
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
  const user = await requireUser(request, env.DB);
  const body = await readJsonBody(request);
  const chat = validateChatBody(body);
  const { completion, creditsRemaining, creditsCharged } = await runCompletion(env, {
    userId: user.id,
    keyId: null,
    chat,
  });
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
  });
}

// ---------------------------------------------------------------------------
// Public API handlers (/v1)
// ---------------------------------------------------------------------------

// Resolves the Bearer key to { keyId, userId } or throws 401. Only the
// SHA-256 hash of the presented secret is ever looked up.
async function requireApiKey(request, db) {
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
    .prepare("SELECT id, user_id, revoked_at FROM api_keys WHERE key_hash = ?")
    .bind(keyHash)
    .first();
  if (!row || row.revoked_at != null) {
    throw new HttpError(401, "Invalid or revoked API key.", "invalid_api_key");
  }
  return { keyId: row.id, userId: row.user_id };
}

async function handleChatCompletions(request, env) {
  const { keyId, userId } = await requireApiKey(request, env.DB);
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
  const { userId } = await requireApiKey(request, env.DB);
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
  { method: "POST", pattern: /^\/api\/auth\/logout$/, handler: handleLogout, needsDb: false },
  { method: "GET", pattern: /^\/api\/me$/, handler: handleMe, needsDb: true },
  { method: "GET", pattern: /^\/api\/keys$/, handler: handleListKeys, needsDb: true },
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
