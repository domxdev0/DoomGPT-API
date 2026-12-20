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
const STARTING_CREDITS = 0; // pay as you enter: no free signup credits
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
          credits INTEGER NOT NULL DEFAULT ${STARTING_CREDITS},
          created_at INTEGER NOT NULL,
          banned_at INTEGER,
          subscription_status TEXT,
          subscription_credits INTEGER NOT NULL DEFAULT 0,
          subscribed_at INTEGER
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
          proof_image TEXT,
          ai_status TEXT,
          ai_detail TEXT,
          created_at INTEGER NOT NULL,
          submitted_at INTEGER,
          decided_at INTEGER
        )`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_user ON payment_orders(user_id, created_at DESC)`),
        db.prepare(`CREATE INDEX IF NOT EXISTS idx_payment_orders_status ON payment_orders(status, created_at DESC)`),
      ]);
      // Migration for DBs created before proof/AI columns existed:
      // CREATE TABLE IF NOT EXISTS does not add columns to an existing table.
      try {
        const { results } = await db.prepare("PRAGMA table_info(payment_orders)").all();
        const cols = new Set((results || []).map((r) => r.name));
        for (const col of ["proof_image", "ai_status", "ai_detail"]) {
          if (!cols.has(col)) {
            await db.prepare(`ALTER TABLE payment_orders ADD COLUMN ${col} TEXT`).run();
          }
        }
      } catch {
        for (const col of ["proof_image", "ai_status", "ai_detail"]) {
          try { await db.prepare(`ALTER TABLE payment_orders ADD COLUMN ${col} TEXT`).run(); } catch { /* already exists */ }
        }
      }
      // Migration for admin account actions (ban / subscription).
      const userCols = [
        ["banned_at", "INTEGER"],
        ["subscription_status", "TEXT"],
        ["subscription_credits", "INTEGER NOT NULL DEFAULT 0"],
        ["subscribed_at", "INTEGER"],
      ];
      try {
        const { results } = await db.prepare("PRAGMA table_info(users)").all();
        const cols = new Set((results || []).map((r) => r.name));
        for (const [col, type] of userCols) {
          if (!cols.has(col)) await db.prepare(`ALTER TABLE users ADD COLUMN ${col} ${type}`).run();
        }
      } catch {
        for (const [col, type] of userCols) {
          try { await db.prepare(`ALTER TABLE users ADD COLUMN ${col} ${type}`).run(); } catch { /* already exists */ }
        }
      }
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
      `SELECT u.id, u.email, u.credits, u.created_at, u.banned_at, u.subscription_status, u.subscription_credits, u.subscribed_at, u.banned_at, s.expires_at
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

// API keys are for paid accounts only: an approved payment, an active
// subscription, or a positive credit balance (e.g. admin-granted) counts
// as paid. The admin account is exempt so the owner can always test.
async function canGenerateKey(db, user, env) {
  if (!user) return false;
  if (isAdminUser(user, env)) return true;
  if ((user.credits || 0) > 0) return true;
  if (user.subscription_status === "active") return true;
  const row = await db
    .prepare("SELECT id FROM payment_orders WHERE user_id = ? AND status = 'approved' LIMIT 1")
    .bind(user.id)
    .first();
  return !!row;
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
      .bind(id, email, passHash, salt, STARTING_CREDITS, now)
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
    { user: { id, email, credits: STARTING_CREDITS, can_generate_key: isAdminUser({ email }, env) } },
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
    .prepare("SELECT id, email, pass_hash, credits, banned_at, subscription_status FROM users WHERE email = ?")
    .bind(email)
    .first();

  // Always run a PBKDF2 verify (dummy hash for unknown emails) so response
  // timing doesn't reveal whether the account exists.
  const ok = await verifyPassword(password, user ? user.pass_hash : DUMMY_PASSWORD_HASH);
  if (!user || !ok) {
    await recordAuthFailure(db, email, ipHash);
    throw new HttpError(401, "Email or password is incorrect.", "BAD_CREDENTIALS");
  }
  if (user.banned_at != null) {
    throw new HttpError(403, "This account has been banned.", "ACCOUNT_BANNED");
  }
  await clearAuthFailures(db, email, ipHash);
  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(Date.now()).run();
  const token = await createSession(db, user.id);
  return jsonResponse(
    200,
    { user: { id: user.id, email: user.email, credits: user.credits, can_generate_key: await canGenerateKey(db, user, env) } },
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
    user: active
      ? {
          id: active.id,
          email: active.email,
          credits: active.credits,
          created_at: active.created_at,
          can_generate_key: await canGenerateKey(env.DB, active, env),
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
  if (!(await canGenerateKey(db, user, env))) {
    throw new HttpError(403, "Buy credits before generating an API key.", "PAYMENT_REQUIRED");
  }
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

function publicOrder(row, env, { includeBank = false, userEmail = null, includeProof = false } = {}) {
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
    has_proof: !!row.proof_image,
    ai_status: row.ai_status ?? null,
    ai_detail: row.ai_detail ?? null,
  };
  if (includeProof) order.proof_image = row.proof_image ?? null;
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

// Ask a vision model to read the transfer screenshot. Returns
// { ai_status, ai_detail, autoApprove } — never throws.
async function verifyProofWithAi(env, order, proofImage, senderName) {
  if (!env.AI || typeof env.AI.run !== "function") {
    return { ai_status: "unavailable", ai_detail: "AI check unavailable (no AI binding) — admin to confirm manually.", autoApprove: false };
  }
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
  const user = await requireUser(request, db);
  const body = await readJsonBody(request, 2_400_000);
  const senderName = cleanField(body.sender_name, "Sender name");
  const senderBank = cleanField(body.sender_bank, "Sender bank");
  const transferReference = cleanField(body.transfer_reference, "Transfer reference");
  const proofImage = validateProofImage(body.proof_image);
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
       SET status = 'submitted', sender_name = ?, sender_bank = ?, transfer_reference = ?,
           proof_image = COALESCE(?, proof_image), submitted_at = ?
       WHERE id = ? AND user_id = ? AND status IN ('pending', 'submitted')`
    )
    .bind(senderName, senderBank, transferReference, proofImage, Date.now(), orderId, user.id)
    .run();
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
              COALESCE(SUM(CASE WHEN o.status = 'approved' THEN o.amount_ngn ELSE 0 END), 0) AS total_paid_ngn,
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
  }));
  return jsonResponse(200, {
    users,
    totals: {
      total_users: users.length,
      paid_users: users.filter((u) => u.paid).length,
      free_users: users.filter((u) => !u.paid).length,
      revenue_ngn: users.reduce((sum, u) => sum + u.total_paid_ngn, 0),
      total_credits_used: users.reduce((sum, u) => sum + u.credits_used, 0),
      total_api_requests: users.reduce((sum, u) => sum + u.api_requests, 0),
      total_api_keys: users.reduce((sum, u) => sum + u.api_keys_total, 0),
    },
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
    .prepare(
      `SELECT k.id, k.user_id, k.revoked_at, u.banned_at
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
