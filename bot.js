// ============================================================
// Veriton — Telegram Bot Webhook Handler  /api/bot
// Handles: handleUser, handleRequest, handleOTP, handleUsage
// Secrets: BOT_TOKEN, JSONBIN_BIN_ID, JSONBIN_API_KEY, OWNER_UID
// Deploy this as a Vercel serverless function.
// Set webhook: https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://your-domain.vercel.app/api/bot
// ============================================================

const BOT_TOKEN       = process.env.BOT_TOKEN       || "8204001401:AAE5NakcNpX-8-OwlVLe_Qf5YF_WcHrYTqI";
const JSONBIN_BIN_ID  = process.env.JSONBIN_BIN_ID  || "69f03626aaba88219746dc66";
const JSONBIN_API_KEY = process.env.JSONBIN_API_KEY  || "$2a$10$4J5dr/JZv1ZDEUV2W3Z0luehC8THWhRJMseBreYBPt/TeS5UvFSay";
const MLBB_API_BASE   = process.env.MLBB_API_BASE   || "https://checkton.online/backend/info";
const MLBB_API_KEY    = process.env.MLBB_API_KEY    || "2FBsixSyP0ZLOCy_3XgBVfUE22JkJw9w5SfqHk87XF4";
const OWNER_UID       = process.env.OWNER_UID       || "6511143869";
const WEBHOOK_SECRET  = process.env.WEBHOOK_SECRET  || "";   // optional extra security

const TG_API   = `https://api.telegram.org/bot${BOT_TOKEN}`;
const JB_BASE  = `https://api.jsonbin.io/v3/b/${JSONBIN_BIN_ID}`;
const JB_HDRS  = { "Content-Type": "application/json", "X-Master-Key": JSONBIN_API_KEY };

// ─────────────── Rate limiting (in-memory, resets on cold start) ───────────────
const rateLimitMap = new Map(); // uid -> { count, resetAt }
const RATE_LIMIT   = 10;        // max requests per window
const RATE_WINDOW  = 60_000;    // 1 minute

function checkRateLimit(uid) {
  const now = Date.now();
  const entry = rateLimitMap.get(uid) || { count: 0, resetAt: now + RATE_WINDOW };
  if (now > entry.resetAt) { entry.count = 0; entry.resetAt = now + RATE_WINDOW; }
  entry.count++;
  rateLimitMap.set(uid, entry);
  return entry.count <= RATE_LIMIT;
}

// ─────────────── JSONBin helpers ───────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));
let writeLock = false;

async function acquireLock(maxMs = 6000) {
  const t = Date.now();
  while (writeLock) {
    if (Date.now() - t > maxMs) throw new Error("Write lock timeout");
    await sleep(120);
  }
  writeLock = true;
}
function releaseLock() { writeLock = false; }

async function jbRead() {
  const r = await fetch(`${JB_BASE}/latest`, { headers: JB_HDRS });
  if (!r.ok) throw new Error(`JSONBin read ${r.status}`);
  const j = await r.json();
  const rec = j.record || {};
  if (!rec.users) rec.users = {};
  if (!rec.otps)  rec.otps  = {};
  return rec;
}

async function jbWrite(data) {
  const r = await fetch(JB_BASE, {
    method: "PUT", headers: JB_HDRS, body: JSON.stringify(data)
  });
  if (!r.ok) throw new Error(`JSONBin write ${r.status}`);
}

// ─────────────── Telegram helpers ───────────────
async function tgSend(chatId, text, extra = {}) {
  await fetch(`${TG_API}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text, parse_mode: "HTML", ...extra })
  });
}

async function tgAnswer(cbId, text = "") {
  await fetch(`${TG_API}/answerCallbackQuery`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ callback_query_id: cbId, text, show_alert: false })
  });
}

// ─────────────── Input sanitisation ───────────────
function sanitiseUid(v) {
  const s = String(v || "").trim().replace(/\D/g, "");
  return s.length >= 5 && s.length <= 20 ? s : null;
}
function sanitiseStr(v, max = 300) { return v ? String(v).trim().slice(0, max) : ""; }
function isOwner(uid) { return String(uid).trim() === String(OWNER_UID).trim(); }
function isNumeric(v) { return /^\d+$/.test(String(v || "").trim()); }

// ─────────────── OTP generator (6-digit) ───────────────
function genOTP() { return String(Math.floor(100000 + Math.random() * 900000)); }

// ─────────────── MLBB API call ───────────────
async function mlbbCheck(roleId, zoneId, type = "lookup") {
  const r = await fetch(MLBB_API_BASE, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-api-key": MLBB_API_KEY },
    body: JSON.stringify({ role_id: roleId, zone_id: zoneId, type })
  });
  if (!r.ok) return null;
  const j = await r.json();
  return j.data || null;
}

// ─────────────── handleUser — register / fetch user ───────────────
async function handleUser(uid, firstName, lastName, username) {
  await acquireLock();
  try {
    const db   = await jbRead();
    const isNew = !db.users[uid];
    if (isNew) {
      db.users[uid] = {
        uid,
        credits:     0,
        type:        "free",
        banned:      false,
        totalChecks: 0,
        createdAt:   new Date().toISOString(),
        firstName:   sanitiseStr(firstName, 60),
        lastName:    sanitiseStr(lastName, 60),
        username:    sanitiseStr(username, 60)
      };
      await jbWrite(db);
    } else {
      // Refresh name/username silently
      const u = db.users[uid];
      db.users[uid] = {
        ...u,
        firstName: sanitiseStr(firstName, 60),
        lastName:  sanitiseStr(lastName, 60),
        username:  sanitiseStr(username, 60),
        lastSeen:  new Date().toISOString()
      };
      await jbWrite(db);
    }
    return { isNew, user: db.users[uid] };
  } finally { releaseLock(); }
}

// ─────────────── handleOTP — send & verify OTP via bot ───────────────
async function handleOTP(uid, action, otp = null) {
  // action: "send" | "verify"
  if (action === "send") {
    const code    = genOTP();
    const expiry  = Date.now() + 5 * 60 * 1000;   // 5 min
    await acquireLock();
    try {
      const db = await jbRead();
      db.otps[uid] = { code, expiry, attempts: 0 };
      await jbWrite(db);
    } finally { releaseLock(); }
    await tgSend(uid,
      `🔐 <b>VERITON LOGIN OTP</b>\n\n` +
      `Your one-time password:\n\n<code>${code}</code>\n\n` +
      `⏳ Expires in <b>5 minutes</b>\n` +
      `🚫 Do not share this code.\n\n— Veriton System`
    );
    return { ok: true };
  }

  if (action === "verify") {
    if (!otp || !/^\d{6}$/.test(otp)) return { ok: false, reason: "invalid_format" };
    await acquireLock();
    try {
      const db     = await jbRead();
      const record = db.otps?.[uid];
      if (!record)                       return { ok: false, reason: "no_otp" };
      if (Date.now() > record.expiry)   { delete db.otps[uid]; await jbWrite(db); return { ok: false, reason: "expired" }; }
      if (record.attempts >= 5)         { delete db.otps[uid]; await jbWrite(db); return { ok: false, reason: "too_many_attempts" }; }
      db.otps[uid].attempts++;
      if (record.code !== otp)          { await jbWrite(db); return { ok: false, reason: "wrong_code" }; }
      delete db.otps[uid];
      await jbWrite(db);
      return { ok: true };
    } finally { releaseLock(); }
  }

  return { ok: false, reason: "unknown_action" };
}

// ─────────────── handleRequest — MLBB check (deduct credit) ───────────────
async function handleRequest(uid, roleId, zoneId, type = "lookup") {
  if (!isNumeric(roleId) || !isNumeric(zoneId)) return { ok: false, reason: "invalid_ids" };

  // Deduct credit atomically
  await acquireLock();
  let dbUser;
  try {
    const db = await jbRead();
    const u  = db.users?.[uid];
    if (!u)                   return { ok: false, reason: "user_not_found" };
    if (u.banned)             return { ok: false, reason: "banned" };
    if ((u.credits || 0) < 1) return { ok: false, reason: "no_credits" };
    db.users[uid].credits     = (u.credits || 0) - 1;
    db.users[uid].totalChecks = (u.totalChecks || 0) + 1;
    db.users[uid].lastCheckAt = new Date().toISOString();
    await jbWrite(db);
    dbUser = db.users[uid];
  } finally { releaseLock(); }

  // Call MLBB API
  const data = await mlbbCheck(roleId, zoneId, type);
  if (!data) return { ok: false, reason: "mlbb_error", credits: dbUser.credits };

  return { ok: true, data, credits: dbUser.credits };
}

// ─────────────── handleUsage — bot usage / stats ───────────────
async function handleUsage(uid) {
  const db   = await jbRead();
  const user = db.users?.[uid];
  if (!user) return { ok: false, reason: "user_not_found" };
  const allUsers = Object.values(db.users || {});
  return {
    ok:          true,
    credits:     user.credits     || 0,
    totalChecks: user.totalChecks || 0,
    type:        user.type        || "free",
    rank:        allUsers.filter(u => (u.totalChecks || 0) > (user.totalChecks || 0)).length + 1,
    totalUsers:  allUsers.length
  };
}

// ─────────────── Format MLBB lookup into Telegram message ───────────────
function fmtLookup(d, roleId, zoneId, creditsLeft) {
  const sv = v => (!v || ["none","null","","n/a","unknown","-","--"].includes(String(v).toLowerCase())) ? "—" : String(v);
  const top3  = (d.top_3_hero_details || []).map((h, i) => `  #${i+1} ${sv(h.hero)} · ${sv(h.matches)} matches · ${sv(h.win_rate)} WR`).join("\n");
  const lmd   = d.last_match_data || {};
  return [
    `⚡ <b>VERITON LOOKUP RESULT</b>`,
    ``,
    `👤 <b>IDENTITY</b>`,
    `• Role ID:  <code>${sv(d.role_id||roleId)}</code>`,
    `• Zone ID:  <code>${sv(d.zone_id||zoneId)}</code>`,
    `• Name:     <b>${sv(d.name)}</b>`,
    `• Level:    ${sv(d.level)}   Tier: ${sv(d.current_tier)}`,
    `• Created:  ${sv(d.ttl)}`,
    ``,
    `🎭 <b>COLLECTION</b>`,
    `• Heroes: ${sv(d.hero_count)}   Skins: ${sv(d.skin_count)}`,
    `• Supreme: ${sv(d.supreme_skins)}  Grand: ${sv(d.grand_skins)}  Exquisite: ${sv(d.exquisite_skins)}`,
    `• Collector Lv: ${sv(d.collector_level)} — ${sv(d.collector_title)}`,
    ``,
    `🏆 <b>BATTLE RECORDS</b>`,
    `• Total Matches: ${sv(d.total_match_played)}   Wins: ${sv(d.total_wins)}`,
    `• Win Rate: ${sv(d.overall_win_rate)}   KDA: ${sv(d.kda)}`,
    `• Savage: ${sv(d.savage_kill)}  Maniac: ${sv(d.maniac_kill)}  Legendary: ${sv(d.legendary_kill)}`,
    `• Win Streak: ${sv(d.longest_win_streak)}   Total MVP: ${sv(d.total_mvp)}`,
    ``,
    `🦸 <b>TOP 3 HEROES</b>`,
    top3 || "  No data",
    ``,
    `⚔️ <b>LAST MATCH</b>`,
    `• Hero: ${sv(lmd.hero_name)}   K/D/A: ${sv(lmd.kills)}/${sv(lmd.deaths)}/${sv(lmd.assists)}`,
    `• Gold: ${sv(lmd.gold)}   Damage: ${sv(lmd.hero_damage)}`,
    ``,
    `📍 <b>LOCATION</b>`,
    `• Last Login: ${sv(d.last_login)}   Country: ${sv(d.last_country_logged)}`,
    ``,
    `💳 Credits remaining: <b>${creditsLeft}</b>`,
    `━━━━━━━━━━━━━━━━`,
    `Powered by <b>Veriton</b>`
  ].join("\n");
}

function fmtBind(d, roleId, zoneId, creditsLeft) {
  const sv = v => (!v || ["none","null","","n/a","unknown","-","--"].includes(String(v).toLowerCase())) ? "—" : String(v);
  const icons = { Moonton:"🎮",VK:"🌐",Google:"🟢",TikTok:"🎵",Facebook:"📘",Apple:"🍎","Game Center":"🎯",Telegram:"✈️",WhatsApp:"💬" };
  const accounts = (d.bind_accounts || []).map(acc => {
    const icon = icons[acc.platform] || "🔗";
    return `  ${icon} ${acc.platform}: ${acc.connected && acc.details ? acc.details : "Not connected"}`;
  }).join("\n");
  const dev = d.devices || {};
  return [
    `🔗 <b>VERITON BIND RESULT</b>`,
    ``,
    `👤 <b>IDENTITY</b>`,
    `• Role ID:  <code>${sv(d.role_id||roleId)}</code>`,
    `• Zone ID:  <code>${sv(d.zone_id||zoneId)}</code>`,
    `• Name:     <b>${sv(d.nickname)}</b>`,
    `• Year Created: ${sv(d.creation_year)}`,
    ``,
    `🔐 <b>BIND ACCOUNTS</b>`,
    accounts || "  No bind data",
    ``,
    `📱 <b>DEVICES</b>`,
    `• Android — Total: ${dev.android?.total||0}  Active: ${dev.android?.active||0}`,
    `• iOS     — Total: ${dev.ios?.total||0}  Active: ${dev.ios?.active||0}`,
    `• Total Devices: ${dev.total_devices||0}`,
    ``,
    `💳 Credits remaining: <b>${creditsLeft}</b>`,
    `━━━━━━━━━━━━━━━━`,
    `Powered by <b>Veriton</b>`
  ].join("\n");
}

// ─────────────── Command dispatcher ───────────────
async function dispatch(msg) {
  const chatId   = msg.chat?.id;
  const uid      = String(msg.from?.id || chatId);
  const text     = (msg.text || "").trim();
  const firstName= msg.from?.first_name || "";
  const lastName = msg.from?.last_name  || "";
  const username = msg.from?.username   || "";

  if (!chatId || !uid) return;

  // Rate limit
  if (!checkRateLimit(uid)) {
    await tgSend(chatId, "⚠️ <b>Rate limit</b> — Too many requests. Please wait 1 minute.");
    return;
  }

  // Register / refresh user on every message
  const { user } = await handleUser(uid, firstName, lastName, username).catch(() => ({ user: null }));

  // Check ban
  if (user?.banned) {
    await tgSend(chatId,
      `🚫 <b>ACCOUNT BANNED</b>\n\nReason: ${user.banReason||"Violation of ToS"}\nDuration: ${user.banDuration||"Permanent"}\n\nContact admin on Telegram.`
    );
    return;
  }

  const parts = text.split(/\s+/);
  const cmd   = parts[0].toLowerCase();

  // /start
  if (cmd === "/start") {
    await tgSend(chatId,
      `🎮 <b>Welcome to Veriton Bot!</b>\n\n` +
      `The most powerful MLBB account intelligence tool.\n\n` +
      `<b>Commands:</b>\n` +
      `/check [role_id] [zone_id] — Lookup account info\n` +
      `/bind [role_id] [zone_id]  — Check bind accounts\n` +
      `/credits                   — View your balance\n` +
      `/usage                     — Your usage stats\n` +
      `/help                      — All commands\n\n` +
      `💳 Credits: <b>${user?.credits || 0}</b>`,
      { reply_markup: { inline_keyboard: [[
        { text: "🌐 Open Web App", url: "https://veriton.vercel.app" },
        { text: "❓ Help", callback_data: "help" }
      ]]}}
    );
    return;
  }

  // /help
  if (cmd === "/help") {
    await tgSend(chatId,
      `📖 <b>VERITON COMMANDS</b>\n\n` +
      `/check [role_id] [zone_id]\n  → Full player profile lookup\n\n` +
      `/bind [role_id] [zone_id]\n  → Bind accounts & device info\n\n` +
      `/credits\n  → Your current credit balance\n\n` +
      `/usage\n  → Your usage statistics\n\n` +
      `/buy\n  → Purchase credits\n\n` +
      `/help\n  → This help message\n\n` +
      `━━━━━━━━━━━━━━━━\n` +
      `💳 Your credits: <b>${user?.credits || 0}</b>`
    );
    return;
  }

  // /credits
  if (cmd === "/credits") {
    await tgSend(chatId,
      `💳 <b>YOUR CREDITS</b>\n\n` +
      `Balance: <b>${user?.credits || 0}</b> credits\n` +
      `Type: <b>${user?.type || "free"}</b>\n` +
      `Total Checks: <b>${user?.totalChecks || 0}</b>\n\n` +
      `To purchase more credits, use /buy`
    );
    return;
  }

  // /usage
  if (cmd === "/usage") {
    const stats = await handleUsage(uid).catch(() => null);
    if (!stats?.ok) { await tgSend(chatId, "❌ Could not fetch usage stats."); return; }
    await tgSend(chatId,
      `📊 <b>YOUR USAGE STATS</b>\n\n` +
      `💳 Credits:      <b>${stats.credits}</b>\n` +
      `🔍 Total Checks: <b>${stats.totalChecks}</b>\n` +
      `⭐ Account Type: <b>${stats.type}</b>\n` +
      `🏆 Rank:         <b>#${stats.rank}</b> of ${stats.totalUsers} users\n\n` +
      `━━━━━━━━━━━━━━━━\nPowered by <b>Veriton</b>`
    );
    return;
  }

  // /buy
  if (cmd === "/buy") {
    await tgSend(chatId,
      `💰 <b>PURCHASE CREDITS</b>\n\n` +
      `To buy credits, contact the admin:\n\n` +
      `👤 Admin: @VeritonAdmin\n` +
      `Available packages are negotiated directly.\n\n` +
      `Current balance: <b>${user?.credits || 0}</b> credits`
    );
    return;
  }

  // /check [role_id] [zone_id]
  if (cmd === "/check") {
    const roleId = parts[1], zoneId = parts[2];
    if (!roleId || !zoneId || !isNumeric(roleId) || !isNumeric(zoneId)) {
      await tgSend(chatId, "❌ Usage: <code>/check [role_id] [zone_id]</code>\nExample: <code>/check 123456789 2201</code>"); return;
    }
    await tgSend(chatId, "⏳ <b>Fetching player data...</b>");
    const result = await handleRequest(uid, roleId, zoneId, "lookup");
    if (!result.ok) {
      const msgs = { no_credits: "❌ Not enough credits! Use /buy to purchase more.", banned: "🚫 Your account is banned.", user_not_found: "❌ User not found. Send /start first.", mlbb_error: "❌ MLBB API error. Try again later.", invalid_ids: "❌ Invalid Role ID or Zone ID." };
      await tgSend(chatId, msgs[result.reason] || "❌ Error: " + (result.reason || "unknown"));
      return;
    }
    await tgSend(chatId, fmtLookup(result.data, roleId, zoneId, result.credits));
    return;
  }

  // /bind [role_id] [zone_id]
  if (cmd === "/bind") {
    const roleId = parts[1], zoneId = parts[2];
    if (!roleId || !zoneId || !isNumeric(roleId) || !isNumeric(zoneId)) {
      await tgSend(chatId, "❌ Usage: <code>/bind [role_id] [zone_id]</code>\nExample: <code>/bind 123456789 2201</code>"); return;
    }
    await tgSend(chatId, "⏳ <b>Checking bind info...</b>");
    const result = await handleRequest(uid, roleId, zoneId, "bind");
    if (!result.ok) {
      const msgs = { no_credits: "❌ Not enough credits! Use /buy to purchase more.", banned: "🚫 Your account is banned.", user_not_found: "❌ User not found. Send /start first.", mlbb_error: "❌ MLBB API error. Try again later.", invalid_ids: "❌ Invalid Role ID or Zone ID." };
      await tgSend(chatId, msgs[result.reason] || "❌ Error: " + (result.reason || "unknown"));
      return;
    }
    await tgSend(chatId, fmtBind(result.data, roleId, zoneId, result.credits));
    return;
  }

  // ─── Owner-only admin commands ───────────────────────────────────
  if (!isOwner(uid)) {
    // Unknown command for non-owner
    if (text.startsWith("/")) {
      await tgSend(chatId, `❓ Unknown command. Send /help for a list of commands.`);
    }
    return;
  }

  // /addcredits [uid] [amount]
  if (cmd === "/addcredits") {
    const tid = sanitiseUid(parts[1]), amount = parseInt(parts[2], 10);
    if (!tid || !amount || amount < 1) { await tgSend(chatId, "Usage: /addcredits [uid] [amount]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      db.users[tid].credits = (db.users[tid].credits || 0) + amount;
      await jbWrite(db);
      await tgSend(chatId, `✅ Added <b>${amount}</b> credits to <code>${tid}</code>.\nNew balance: <b>${db.users[tid].credits}</b>`);
    } finally { releaseLock(); }
    return;
  }

  // /removecredits [uid] [amount]
  if (cmd === "/removecredits") {
    const tid = sanitiseUid(parts[1]), amount = parseInt(parts[2], 10);
    if (!tid || !amount || amount < 1) { await tgSend(chatId, "Usage: /removecredits [uid] [amount]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      db.users[tid].credits = Math.max(0, (db.users[tid].credits || 0) - amount);
      await jbWrite(db);
      await tgSend(chatId, `✅ Removed credits from <code>${tid}</code>.\nNew balance: <b>${db.users[tid].credits}</b>`);
    } finally { releaseLock(); }
    return;
  }

  // /ban [uid] [reason]
  if (cmd === "/ban") {
    const tid = sanitiseUid(parts[1]);
    const reason = parts.slice(2).join(" ") || "Violation of Terms of Service";
    if (!tid) { await tgSend(chatId, "Usage: /ban [uid] [reason]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      Object.assign(db.users[tid], { banned: true, banReason: sanitiseStr(reason), banDuration: "Permanent", bannedAt: new Date().toISOString() });
      await jbWrite(db);
      await tgSend(chatId, `🚫 User <code>${tid}</code> banned.\nReason: ${reason}`);
    } finally { releaseLock(); }
    return;
  }

  // /unban [uid]
  if (cmd === "/unban") {
    const tid = sanitiseUid(parts[1]);
    if (!tid) { await tgSend(chatId, "Usage: /unban [uid]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      Object.assign(db.users[tid], { banned: false, banReason: null, banDuration: null, bannedAt: null });
      await jbWrite(db);
      await tgSend(chatId, `✅ User <code>${tid}</code> unbanned.`);
    } finally { releaseLock(); }
    return;
  }

  // /setpremium [uid]
  if (cmd === "/setpremium") {
    const tid = sanitiseUid(parts[1]);
    if (!tid) { await tgSend(chatId, "Usage: /setpremium [uid]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      db.users[tid].type = "premium";
      await jbWrite(db);
      await tgSend(chatId, `⭐ User <code>${tid}</code> set to <b>PREMIUM</b>.`);
    } finally { releaseLock(); }
    return;
  }

  // /setfree [uid]
  if (cmd === "/setfree") {
    const tid = sanitiseUid(parts[1]);
    if (!tid) { await tgSend(chatId, "Usage: /setfree [uid]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      db.users[tid].type = "free";
      await jbWrite(db);
      await tgSend(chatId, `✅ User <code>${tid}</code> set to <b>FREE</b>.`);
    } finally { releaseLock(); }
    return;
  }

  // /stats
  if (cmd === "/stats") {
    const db    = await jbRead();
    const users = Object.values(db.users || {});
    await tgSend(chatId,
      `📊 <b>VERITON STATS</b>\n\n` +
      `👥 Total Users:   <b>${users.length}</b>\n` +
      `⭐ Premium:       <b>${users.filter(u=>u.type==="premium").length}</b>\n` +
      `🚫 Banned:        <b>${users.filter(u=>u.banned).length}</b>\n` +
      `🔍 Total Checks:  <b>${users.reduce((s,u)=>s+(u.totalChecks||0),0)}</b>`
    );
    return;
  }

  // /deleteuser [uid]
  if (cmd === "/deleteuser") {
    const tid = sanitiseUid(parts[1]);
    if (!tid) { await tgSend(chatId, "Usage: /deleteuser [uid]"); return; }
    await acquireLock();
    try {
      const db = await jbRead();
      if (!db.users[tid]) { await tgSend(chatId, "❌ User not found."); return; }
      delete db.users[tid];
      await jbWrite(db);
      await tgSend(chatId, `🗑 User <code>${tid}</code> deleted.`);
    } finally { releaseLock(); }
    return;
  }

  // /getuser [uid]
  if (cmd === "/getuser") {
    const tid = sanitiseUid(parts[1]);
    if (!tid) { await tgSend(chatId, "Usage: /getuser [uid]"); return; }
    const db   = await jbRead();
    const u    = db.users?.[tid];
    if (!u) { await tgSend(chatId, "❌ User not found."); return; }
    await tgSend(chatId,
      `👤 <b>USER INFO</b>\n\n` +
      `UID:      <code>${u.uid}</code>\n` +
      `Name:     ${u.firstName||"—"} ${u.lastName||""}\n` +
      `Username: ${u.username ? "@"+u.username : "—"}\n` +
      `Credits:  <b>${u.credits||0}</b>\n` +
      `Type:     <b>${u.type||"free"}</b>\n` +
      `Checks:   <b>${u.totalChecks||0}</b>\n` +
      `Banned:   <b>${u.banned?"YES":"NO"}</b>\n` +
      `Joined:   ${u.createdAt ? new Date(u.createdAt).toLocaleString() : "—"}`
    );
    return;
  }

  if (text.startsWith("/")) {
    await tgSend(chatId,
      `📖 <b>OWNER COMMANDS</b>\n\n` +
      `/addcredits [uid] [amount]\n/removecredits [uid] [amount]\n/ban [uid] [reason]\n/unban [uid]\n/setpremium [uid]\n/setfree [uid]\n/stats\n/getuser [uid]\n/deleteuser [uid]`
    );
  }
}

// ─────────────── Callback query handler ───────────────
async function handleCallback(cb) {
  const chatId = cb.message?.chat?.id;
  const data   = cb.data;
  await tgAnswer(cb.id);
  if (data === "help") {
    await tgSend(chatId,
      `📖 <b>VERITON COMMANDS</b>\n\n` +
      `/check [role_id] [zone_id] — Lookup player\n` +
      `/bind [role_id] [zone_id]  — Check binds\n` +
      `/credits                   — Your balance\n` +
      `/usage                     — Usage stats\n` +
      `/buy                       — Purchase credits\n` +
      `/help                      — This help`
    );
  }
}

// ─────────────── CORS & security headers ───────────────
const SECURE_HEADERS = {
  "Content-Type":             "application/json",
  "X-Content-Type-Options":   "nosniff",
  "X-Frame-Options":          "DENY",
  "Cache-Control":            "no-store"
};

// ─────────────── OTP endpoint (called by web frontend) ───────────────
// POST /api/bot with body { _botAction: "sendOTP"|"verifyOTP", uid, otp? }
async function handleBotAction(body, res) {
  const { _botAction, uid, otp } = body;
  const cleanUid = sanitiseUid(uid);
  if (!cleanUid) return res.status(400).json({ error: "Invalid uid" });

  if (_botAction === "sendOTP") {
    const result = await handleOTP(cleanUid, "send");
    return res.status(200).json(result);
  }

  if (_botAction === "verifyOTP") {
    const result = await handleOTP(cleanUid, "verify", otp);
    return res.status(200).json(result);
  }

  return res.status(400).json({ error: "Unknown bot action" });
}

// ─────────────── Main Vercel handler ───────────────
export default async function handler(req, res) {
  Object.entries(SECURE_HEADERS).forEach(([k, v]) => res.setHeader(k, v));

  if (req.method === "OPTIONS") return res.status(200).end();

  // Validate webhook secret if configured
  if (WEBHOOK_SECRET) {
    const secret = req.headers["x-telegram-bot-api-secret-token"];
    if (secret !== WEBHOOK_SECRET) return res.status(403).json({ error: "Forbidden" });
  }

  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});

    // Internal bot actions from the web frontend (OTP send/verify)
    if (body._botAction) return handleBotAction(body, res);

    // Telegram webhook update
    if (body.message)        await dispatch(body.message);
    if (body.callback_query) await handleCallback(body.callback_query);

    return res.status(200).json({ ok: true });
  } catch (e) {
    console.error("[Veriton Bot]", e.message);
    return res.status(500).json({ error: "Internal error" });
  }
}
