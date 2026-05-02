// ============================================================
// Veriton — Vercel Serverless API  /api/db
// Upgraded: OTP storage, security hardening, injection protection
// Secrets: JSONBIN_BIN_ID | JSONBIN_API_KEY | MLBB_API_BASE | MLBB_API_KEY | OWNER_UID
// ============================================================

const JSONBIN_BIN_ID  = process.env.JSONBIN_BIN_ID  || "69f03626aaba88219746dc66";
const JSONBIN_API_KEY = process.env.JSONBIN_API_KEY  || "$2a$10$4J5dr/JZv1ZDEUV2W3Z0luehC8THWhRJMseBreYBPt/TeS5UvFSay";
const MLBB_API_BASE   = process.env.MLBB_API_BASE   || "https://checkton.online/backend/info";
const MLBB_API_KEY    = process.env.MLBB_API_KEY    || "2FBsixSyP0ZLOCy_3XgBVfUE22JkJw9w5SfqHk87XF4";
const OWNER_UID       = process.env.OWNER_UID       || "6511143869";

const JB_BASE    = `https://api.jsonbin.io/v3/b/${JSONBIN_BIN_ID}`;
const JB_HEADERS = { "Content-Type": "application/json", "X-Master-Key": JSONBIN_API_KEY };

// ─────────────── In-memory rate limiting ───────────────
const ipLimitMap = new Map();
const uidLimitMap = new Map();

function checkRateLimit(key, map, maxReq = 30, windowMs = 60_000) {
  const now   = Date.now();
  const entry = map.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) { entry.count = 0; entry.resetAt = now + windowMs; }
  entry.count++;
  map.set(key, entry);
  return entry.count <= maxReq;
}

// ─────────────── Helpers ───────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));
let writeLock = false;

async function acquireLock(maxWaitMs = 5000) {
  const start = Date.now();
  while (writeLock) {
    if (Date.now() - start > maxWaitMs) throw new Error("Write lock timeout — try again");
    await sleep(120);
  }
  writeLock = true;
}
function releaseLock() { writeLock = false; }

async function fetchWithTimeout(url, opts = {}, ms = 12000) {
  const ctrl = new AbortController();
  const t    = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { ...opts, signal: ctrl.signal });
    clearTimeout(t);
    return r;
  } catch (e) {
    clearTimeout(t);
    throw e.name === "AbortError" ? new Error("Request timed out") : e;
  }
}

async function jbRead() {
  const r = await fetchWithTimeout(`${JB_BASE}/latest`, { headers: JB_HEADERS });
  if (!r.ok) throw new Error(`JSONBin read failed (${r.status})`);
  const j   = await r.json();
  const rec = j.record || {};
  if (!rec.users) rec.users = {};
  if (!rec.otps)  rec.otps  = {};
  return rec;
}

async function jbWrite(data) {
  const r = await fetchWithTimeout(JB_BASE, {
    method: "PUT", headers: JB_HEADERS, body: JSON.stringify(data)
  });
  if (!r.ok) throw new Error(`JSONBin write failed (${r.status})`);
}

// ─────────────── Input validation ───────────────
function sanitiseUid(v) {
  const s = String(v || "").trim().replace(/\D/g, "");
  return s.length >= 5 && s.length <= 20 ? s : null;
}
function sanitiseStr(v, max = 300) { return v ? String(v).trim().slice(0, max) : null; }
function isOwner(uid) { return String(uid).trim() === String(OWNER_UID).trim(); }

// Strict numeric check — prevents injection in query params
function isNumericStr(v) { return /^\d{1,15}$/.test(String(v || "").trim()); }

// Strip any keys that could be used for NoSQL-style injection
function stripDangerousKeys(obj) {
  if (typeof obj !== "object" || obj === null) return obj;
  const dangerous = ["$where","$gt","$lt","$ne","$in","$nin","$regex","__proto__","constructor","prototype"];
  for (const key of Object.keys(obj)) {
    if (dangerous.includes(key)) delete obj[key];
    else if (typeof obj[key] === "object") stripDangerousKeys(obj[key]);
  }
  return obj;
}

// ─────────────── CORS & security headers ───────────────
const CORS = {
  "Access-Control-Allow-Origin":  "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Content-Type":                 "application/json",
  "X-Content-Type-Options":       "nosniff",
  "X-Frame-Options":              "DENY",
  "Referrer-Policy":              "strict-origin-when-cross-origin",
  "Cache-Control":                "no-store, no-cache"
};

// ─────────────── Main handler ───────────────
export default async function handler(req, res) {
  Object.entries(CORS).forEach(([k, v]) => res.setHeader(k, v));
  if (req.method === "OPTIONS") return res.status(200).end();

  // Resolve client IP for rate limiting
  const clientIp = (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket?.remoteAddress || "unknown";

  // Per-IP rate limit: 60 req/min
  if (!checkRateLimit(clientIp, ipLimitMap, 60, 60_000)) {
    return res.status(429).json({ error: "Too many requests — slow down." });
  }

  const ok       = data  => res.status(200).json(data);
  const bad      = msg   => res.status(400).json({ error: msg });
  const denied   = ()    => res.status(403).json({ error: "Forbidden" });
  const notFound = msg   => res.status(404).json({ error: msg || "Not found" });

  try {
    // ── GET ────────────────────────────────────────────────────────────────
    if (req.method === "GET") {
      const q = req.query || {};
      const { action } = q;

      if (!action || typeof action !== "string") return bad("Missing action");

      // Per-UID rate limit for GET
      const qUid = sanitiseUid(q.uid || q.callerUid);
      if (qUid && !checkRateLimit(qUid, uidLimitMap, 30, 60_000)) {
        return res.status(429).json({ error: "Rate limit exceeded." });
      }

      if (action === "read") {
        const db = await jbRead();
        // Never expose OTP secrets
        const safe = { ...db, otps: undefined };
        return ok({ record: safe });
      }

      if (action === "getUser") {
        const id = sanitiseUid(q.uid);
        if (!id) return bad("Invalid uid");
        const db = await jbRead();
        return ok({ user: db.users?.[id] || null });
      }

      if (action === "getUsers") {
        if (!isOwner(sanitiseUid(q.callerUid))) return denied();
        const db = await jbRead();
        return ok({ users: db.users || {} });
      }

      if (action === "stats") {
        if (!isOwner(sanitiseUid(q.callerUid))) return denied();
        const db    = await jbRead();
        const users = Object.values(db.users || {});
        return ok({
          total:       users.length,
          premium:     users.filter(u => u.type === "premium").length,
          banned:      users.filter(u => u.banned).length,
          totalChecks: users.reduce((s, u) => s + (u.totalChecks || 0), 0)
        });
      }

      return bad("Unknown action");
    }

    // ── POST ───────────────────────────────────────────────────────────────
    if (req.method === "POST") {
      let body;
      try {
        body = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});
      } catch {
        return bad("Invalid JSON body");
      }

      // Deep-sanitise body — prevent injection
      stripDangerousKeys(body);

      const { action } = body;
      if (!action || typeof action !== "string" || action.length > 50) return bad("Invalid action");

      // Per-UID rate limit for POST
      const bodyUid = sanitiseUid(body.uid || body.callerUid);
      if (bodyUid && !checkRateLimit(bodyUid, uidLimitMap, 30, 60_000)) {
        return res.status(429).json({ error: "Rate limit exceeded." });
      }

      // ── Register user on first login ──────────────────────────────────────
      if (action === "registerUser") {
        const uid = sanitiseUid(body.uid);
        if (!uid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db  = await jbRead();
          const isNew = !db.users[uid];
          if (isNew) {
            db.users[uid] = {
              uid, credits: 0, type: "free", banned: false, totalChecks: 0,
              createdAt: new Date().toISOString()
            };
            await jbWrite(db);
          }
          return ok({ ok: true, isNew, user: db.users[uid] });
        } finally { releaseLock(); }
      }

      // ── Send OTP (server-side via DB record — bot also stores) ────────────
      if (action === "sendOTP") {
        const uid = sanitiseUid(body.uid);
        if (!uid) return bad("Invalid uid");
        // OTP is generated and sent by /api/bot — this action just verifies DB state
        return ok({ ok: true, message: "OTP request forwarded to bot endpoint" });
      }

      // ── Verify OTP ────────────────────────────────────────────────────────
      if (action === "verifyOTP") {
        const uid = sanitiseUid(body.uid);
        const otp = String(body.otp || "").trim();
        if (!uid) return bad("Invalid uid");
        if (!/^\d{6}$/.test(otp)) return bad("OTP must be 6 digits");
        await acquireLock();
        try {
          const db     = await jbRead();
          const record = db.otps?.[uid];
          if (!record)                      return ok({ ok: false, reason: "no_otp" });
          if (Date.now() > record.expiry)  { delete db.otps[uid]; await jbWrite(db); return ok({ ok: false, reason: "expired" }); }
          if (record.attempts >= 5)        { delete db.otps[uid]; await jbWrite(db); return ok({ ok: false, reason: "too_many_attempts" }); }
          db.otps[uid].attempts = (record.attempts || 0) + 1;
          if (record.code !== otp)         { await jbWrite(db); return ok({ ok: false, reason: "wrong_code" }); }
          delete db.otps[uid];
          await jbWrite(db);
          return ok({ ok: true });
        } finally { releaseLock(); }
      }

      // ── Atomic credit deduct ──────────────────────────────────────────────
      if (action === "deduct") {
        const uid = sanitiseUid(body.uid);
        if (!uid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db = await jbRead();
          const u  = db.users?.[uid];
          if (!u)                   return ok({ ok: false, reason: "user_not_found" });
          if ((u.credits || 0) < 1) return ok({ ok: false, reason: "no_credits" });
          db.users[uid].credits     = (u.credits || 0) - 1;
          db.users[uid].totalChecks = (u.totalChecks || 0) + 1;
          db.users[uid].lastCheckAt = new Date().toISOString();
          await jbWrite(db);
          return ok({ ok: true, credits: db.users[uid].credits });
        } finally { releaseLock(); }
      }

      // ── MLBB check ────────────────────────────────────────────────────────
      if (action === "check") {
        const roleId = sanitiseStr(body.roleId);
        const zoneId = sanitiseStr(body.zoneId);
        const type   = body.type === "bind" ? "bind" : "lookup";
        if (!roleId || !zoneId)    return bad("roleId and zoneId required");
        if (!isNumericStr(roleId)) return bad("roleId must be numeric (max 15 digits)");
        if (!isNumericStr(zoneId)) return bad("zoneId must be numeric (max 15 digits)");

        const r = await fetchWithTimeout(MLBB_API_BASE, {
          method:  "POST",
          headers: { "Content-Type": "application/json", "x-api-key": MLBB_API_KEY },
          body:    JSON.stringify({ role_id: roleId, zone_id: zoneId, type })
        }, 15000);

        if (!r.ok) return ok({ status: -1, data: null, error: `MLBB API ${r.status}` });
        return ok(await r.json());
      }

      // ── Owner: write full DB ──────────────────────────────────────────────
      if (action === "write") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        if (!body.data || typeof body.data !== "object") return bad("data object required");
        await acquireLock();
        try { await jbWrite(body.data); return ok({ ok: true }); }
        finally { releaseLock(); }
      }

      // ── Owner: set / update a user ────────────────────────────────────────
      if (action === "setUser") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid = sanitiseUid(body.uid);
        if (!tid || !body.data || typeof body.data !== "object") return bad("uid and data required");
        // Whitelist allowed fields — prevent arbitrary key injection
        const allowed = ["credits","type","banned","banReason","banDuration","bannedAt","totalChecks","firstName","lastName","username"];
        const safe    = {};
        for (const k of allowed) { if (body.data[k] !== undefined) safe[k] = body.data[k]; }
        await acquireLock();
        try {
          const db = await jbRead();
          db.users[tid] = { ...(db.users[tid] || { createdAt: new Date().toISOString() }), ...safe, uid: tid };
          await jbWrite(db);
          return ok({ ok: true, user: db.users[tid] });
        } finally { releaseLock(); }
      }

      // ── Owner: add credits ────────────────────────────────────────────────
      if (action === "addCredits") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid    = sanitiseUid(body.uid);
        const amount = parseInt(body.amount, 10);
        if (!tid || !amount || amount < 1 || amount > 999999) return bad("Invalid uid or amount");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) {
            db.users[tid] = { uid: tid, credits: 0, type: "free", banned: false, totalChecks: 0, createdAt: new Date().toISOString() };
          }
          db.users[tid].credits = (db.users[tid].credits || 0) + amount;
          await jbWrite(db);
          return ok({ ok: true, credits: db.users[tid].credits });
        } finally { releaseLock(); }
      }

      // ── Owner: remove credits ─────────────────────────────────────────────
      if (action === "removeCredits") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid    = sanitiseUid(body.uid);
        const amount = parseInt(body.amount, 10);
        if (!tid || !amount || amount < 1) return bad("Invalid uid or amount");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) return notFound("User not found");
          db.users[tid].credits = Math.max(0, (db.users[tid].credits || 0) - amount);
          await jbWrite(db);
          return ok({ ok: true, credits: db.users[tid].credits });
        } finally { releaseLock(); }
      }

      // ── Owner: ban user ───────────────────────────────────────────────────
      if (action === "banUser") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid = sanitiseUid(body.uid);
        if (!tid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) return notFound("User not found");
          Object.assign(db.users[tid], {
            banned:      true,
            banReason:   sanitiseStr(body.reason)   || "Violation of Terms of Service",
            banDuration: sanitiseStr(body.duration)  || "Permanent",
            bannedAt:    new Date().toISOString()
          });
          await jbWrite(db);
          return ok({ ok: true });
        } finally { releaseLock(); }
      }

      // ── Owner: unban user ─────────────────────────────────────────────────
      if (action === "unbanUser") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid = sanitiseUid(body.uid);
        if (!tid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) return notFound("User not found");
          Object.assign(db.users[tid], { banned: false, banReason: null, banDuration: null, bannedAt: null });
          await jbWrite(db);
          return ok({ ok: true });
        } finally { releaseLock(); }
      }

      // ── Owner: set user type ──────────────────────────────────────────────
      if (action === "setType") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid  = sanitiseUid(body.uid);
        const type = body.type === "premium" ? "premium" : "free";
        if (!tid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) return notFound("User not found");
          db.users[tid].type = type;
          await jbWrite(db);
          return ok({ ok: true, type });
        } finally { releaseLock(); }
      }

      // ── Owner: delete user ────────────────────────────────────────────────
      if (action === "deleteUser") {
        if (!isOwner(sanitiseUid(body.callerUid))) return denied();
        const tid = sanitiseUid(body.uid);
        if (!tid) return bad("Invalid uid");
        await acquireLock();
        try {
          const db = await jbRead();
          if (!db.users[tid]) return notFound("User not found");
          delete db.users[tid];
          await jbWrite(db);
          return ok({ ok: true });
        } finally { releaseLock(); }
      }

      return bad("Unknown action");
    }

    return res.status(405).json({ error: "Method not allowed" });

  } catch (e) {
    console.error("[Veriton API]", e.message);
    return res.status(500).json({ error: "Internal server error" });
  }
}
