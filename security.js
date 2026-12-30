import crypto from 'crypto';
import { M_auth } from './core.js';
import { M_banRegistry } from './core.js';
import { M_tg } from './core.js';

// ───── shield ─────
export const M_shield = (() => {
const {verifyTelegramInit} = M_auth;
const {tgSend} = M_tg;
// FILE PATH: lib/shield.js
// 🛡 SHIELD: rate limit + auto-block + webhook protection. Keeps a hacker's "unlimited calls" from crashing the server.
// Layers (all in memory, ZERO database calls, so it costs almost no CPU):
//   1) Telegram webhook (/api/bot): must carry the secret token (env WEBHOOK_SECRET), otherwise rejected at once.
//   2) Per IP: LIMITS.ipPerMin calls per minute (high on purpose: Bangladeshi mobile carriers share one IP between many phones).
//   3) Per verified Telegram user: max 100 calls per minute in total + a smaller limit per route (withdraw POST = 6 per minute).
//   4) Fake / invalid sessions (junk requests): max 30 per minute per IP, and a global budget. Real users are never affected by it.
//   5) 3 strikes in 10 minutes -> temporary block (10 min) + an alert to the admin (max 1 alert per hour per key).

const MIN = 60_000;
const num = (v, d) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : d);

// ===== EDIT HERE =====
const LIMITS = {
  userPerMin: num(process.env.RL_USER_PER_MIN, 100),   // ALL calls of one user, per minute
  ipPerMin: num(process.env.RL_IP_PER_MIN, 600),       // all calls of one IP, per minute (shared carrier IPs!)
  badSessionPerMin: 30,                                // invalid-session calls per IP per minute
  badGlobalPerMin: 1500,                               // invalid-session calls from everyone, per minute (circuit breaker)
  routePerMin: { user: 30, garden: 40, ads: 40, tasks: 60, daily: 15, payments: 40, withdraw: 30, human: 20 },
  withdrawPostPerMin: 6,                               // creating a withdrawal / wallet change
  strikesToBlock: 3,
  strikeWindowMs: 10 * MIN,
  blockMs: 10 * MIN,
};
// =====================

const ADMIN_ID = process.env.ADMIN_ID;
const counters = new Map(); // key -> { n, reset }
const blocks = new Map();   // key -> until (ms)
const alerted = new Map();  // key -> last alert (ms)
const MAX_KEYS = 200_000;

function hit(key, limit, windowMs = MIN) {
  const now = Date.now();
  let c = counters.get(key);
  if (!c || c.reset <= now) { c = { n: 0, reset: now + windowMs }; counters.set(key, c); }
  c.n++;
  return { ok: c.n <= limit, n: c.n, retry: Math.max(1, Math.ceil((c.reset - now) / 1000)) };
}
const blockedFor = (key) => { const u = blocks.get(key); if (!u) return 0; if (u <= Date.now()) { blocks.delete(key); return 0; } return Math.ceil((u - Date.now()) / 1000); };

setInterval(() => {                       // housekeeping: forget old counters so memory never grows
  const now = Date.now();
  for (const [k, c] of counters) if (c.reset <= now) counters.delete(k);
  for (const [k, u] of blocks) if (u <= now) blocks.delete(k);
  for (const [k, t] of alerted) if (now - t > 3600_000) alerted.delete(k);
  if (counters.size > MAX_KEYS) counters.clear(); // spoofed-key flood: drop everything rather than run out of memory
}, MIN).unref();

const safeEq = (a, b) => {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};

// Cloudflare (Render sits behind it) sets cf-connecting-ip and a client cannot fake it; else fall back to the first x-forwarded-for.
function clientIp(req) {
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function deny(res, retry, error = 'rate_limited') {
  res.set('Retry-After', String(retry));
  return res.status(429).json({ ok: false, success: false, error, retryAfter: retry });
}

function alertAdmin(key, text, markup) {
  if (!ADMIN_ID) return;
  const last = alerted.get(key) || 0;
  if (Date.now() - last < 3600_000) return;
  alerted.set(key, Date.now());
  tgSend(ADMIN_ID, text, markup ? { reply_markup: markup } : {}).catch(() => {});
}

// one strike; the 3rd strike inside 10 minutes blocks the key and tells the admin
function strike(key, label, userId) {
  const s = hit('st:' + key, LIMITS.strikesToBlock, LIMITS.strikeWindowMs);
  if (s.n < LIMITS.strikesToBlock) return;
  blocks.set(key, Date.now() + LIMITS.blockMs);
  const mins = Math.round(LIMITS.blockMs / MIN);
  if (userId) {
    alertAdmin(key,
      `🛡 <b>Shield: user blocked for ${mins} min</b>\n\n👤 <code>${userId}</code> sent far too many requests (more than ${LIMITS.userPerMin}/min). Possible script / hacker.\nHe gets "429 Too many requests" until the block ends. Nothing else was changed.`,
      { inline_keyboard: [[{ text: '🔎 Review', callback_data: `lookup_${userId}` }, { text: '🔒 Lock', callback_data: `lock_${userId}` }], [{ text: '🚨 Scam: Reject + Zero + Ban', callback_data: `scam_${userId}` }]] });
  } else {
    alertAdmin(key, `🛡 <b>Shield: IP blocked for ${mins} min</b>\n\n${label}\nIP: <code>${key.replace(/^ip:/, '')}</code>`);
  }
}

// ── 1st layer: before the body is read. Webhook secret + per-IP limit ──
function shieldIp(req, res, next) {
  const p = req.path;
  if (p === '/health') return next();
  const ip = clientIp(req);
  req.shieldIp = ip;

  if (p === '/api/bot') {                                    // only Telegram knows the secret token
    const secret = process.env.WEBHOOK_SECRET;
    if (secret && !safeEq(req.headers['x-telegram-bot-api-secret-token'] || '', secret)) {
      const b = hit('badbot:' + ip, 20);
      if (!b.ok) blocks.set('ip:' + ip, Date.now() + LIMITS.blockMs);
      return res.status(403).json({ ok: false });
    }
    return next();
  }
  const key = 'ip:' + ip;
  const left = blockedFor(key);
  if (left) return deny(res, left, 'temporarily_blocked');
  const r = hit(key, LIMITS.ipPerMin);
  if (!r.ok) { strike(key, `One IP made more than ${LIMITS.ipPerMin} requests in a minute.`); return deny(res, r.retry); }
  next();
}

// ── 2nd layer: after the body is read. Per verified user + fake-session limit ──
function shieldUser(req, res, next) {
  const m = /^\/api\/([a-z]+)\/?$/.exec(req.path);
  if (!m) return next();
  const name = m[1];
  if (name === 'bot' || name === 'cron' || name === 'logo') return next();
  if (name === 'ads' && req.query?.s2s) return next();            // Adsgram server callback (has its own secret)
  if (name === 'payments' && req.query?.cron) return next();      // cron (has its own secret)

  const src = req.method === 'GET' ? req.query : (req.body || {});
  const initData = typeof src?.initData === 'string' ? src.initData : (typeof req.query?.initData === 'string' ? req.query.initData : '');
  const tg = initData ? verifyTelegramInit(initData) : null;
  const ip = req.shieldIp || clientIp(req);

  if (!tg || !tg.id) {                                           // junk / fake session: the handler will answer 403, we only count it
    const g = hit('badglobal', LIMITS.badGlobalPerMin);
    const b = hit('bad:' + ip, LIMITS.badSessionPerMin);
    if (!b.ok) {
      blocks.set('ip:' + ip, Date.now() + LIMITS.blockMs);
      alertAdmin('ip:' + ip, `🛡 <b>Shield: IP blocked for ${Math.round(LIMITS.blockMs / MIN)} min</b>\n\n${LIMITS.badSessionPerMin}+ requests with a fake Telegram session in one minute.\nIP: <code>${ip}</code>`);
      return deny(res, b.retry);
    }
    if (!g.ok) return deny(res, g.retry);
    return next();
  }

  const uid = String(tg.id), key = 'u:' + uid;
  const left = blockedFor(key);
  if (left) return deny(res, left, 'temporarily_blocked');
  const routeName = name === 'withdraw' && req.method === 'POST' ? 'withdraw:post' : name;
  const routeLimit = routeName === 'withdraw:post' ? LIMITS.withdrawPostPerMin : (LIMITS.routePerMin[name] || LIMITS.userPerMin);
  const all = hit(key, LIMITS.userPerMin);
  const rt = hit(`${key}:${routeName}`, routeLimit);
  if (!all.ok || !rt.ok) { strike(key, '', uid); return deny(res, Math.max(all.ok ? 0 : all.retry, rt.ok ? 0 : rt.retry) || 1); }
  req.shieldUserId = uid;
  next();
}
return { LIMITS, clientIp, shieldIp, shieldUser };
})();

// ───── ipRegistry ─────
export const M_ipRegistry = (() => {
const {tgSend} = M_tg;
// FILE PATH: lib/ipRegistry.js
// (GitHub repo te ei path e file ta rakhbe: lib/ipRegistry.js)
// One-account-per-DEVICE gate (ported from NEWTUBE Season 4). Keyed by the device fingerprint,
// with raw IP only as a soft fallback (Bangladeshi mobile carriers share one IP between many phones,
// so a pure IP gate blocks real people).

const IP_SIGNUP_VELOCITY_WINDOW_MS = 3 * 60 * 1000; // 3 minutes
const IP_SIGNUP_VELOCITY_THRESHOLD = 15;            // 15+ new accounts from one IP inside the window -> locked

function getClientIp(req) {
  // Cloudflare sets cf-connecting-ip itself and a client cannot fake it. The first x-forwarded-for value CAN be faked
  // (a hacker sends his own header), which would let him dodge the IP signup lock and the shared-IP checks, so it is only the fallback.
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  if (req.headers['x-real-ip']) return String(req.headers['x-real-ip']).trim();
  return req.socket?.remoteAddress || 'unknown';
}

async function recordSignupAndCheckVelocity(db, ip) {
  if (!ip || ip === 'unknown') return { count: 0 };
  const r = await db.collection('ipSignupVelocity').findOneAndUpdate(
    { _id: ip },
    { $push: { recentSignups: { $each: [new Date()], $slice: -50 } }, $set: { updatedAt: new Date() } },
    { upsert: true, returnDocument: 'after' }
  );
  const entry = r?.value !== undefined ? r.value : r;
  const start = Date.now() - IP_SIGNUP_VELOCITY_WINDOW_MS;
  return { count: (entry?.recentSignups || []).filter(t => new Date(t).getTime() >= start).length };
}

function registryKey(fingerprint, ip) {
  if (fingerprint && typeof fingerprint === 'string' && fingerprint.length >= 16) return fingerprint;
  if (ip && ip !== 'unknown') return `ip:${ip}`;
  return null;
}

// { blocked:false } free / already yours.  { blocked:true, ownerId } a DIFFERENT account owns this device.
async function checkDevice(db, fingerprint, ip, tgId) {
  const key = registryKey(fingerprint, ip);
  if (!key) return { blocked: false, key: null };
  const entry = await db.collection('ipRegistry').findOne({ _id: key });
  if (!entry) return { blocked: false, unclaimed: true, key };
  if (entry.userId === tgId) {
    // lastSeenAt only feeds the 120-day cleanup, so once an hour is plenty (saves a DB write on every app open)
    if (!entry.lastSeenAt || Date.now() - new Date(entry.lastSeenAt).getTime() > 3600000) db.collection('ipRegistry').updateOne({ _id: key }, { $set: { lastSeenAt: new Date() } }).catch(() => {});
    return { blocked: false, key };
  }
  if (key.startsWith('ip:')) return { blocked: false, fallbackCollision: true, ownerId: entry.userId, key }; // soft
  return { blocked: true, ownerId: entry.userId, key };
}

async function claimDevice(db, key, tgId) {
  if (!key) return;
  await db.collection('ipRegistry').updateOne(
    { _id: key },
    { $set: { userId: tgId, claimedAt: new Date(), lastSeenAt: new Date() } },
    { upsert: true }
  );
}

// "Switch account": force-claim a device owned by someone else, at the cost of wiping this account's balance.
// Same device can only be force-switched once per 24h.
const SWITCH_COOLDOWN_HOURS = 24;
async function claimDeviceForUser(db, key, tgId) {
  if (!key) return { ok: true };
  const registry = db.collection('ipRegistry');
  const entry = await registry.findOne({ _id: key });
  if (entry?.lastSwitchAt) {
    const wait = SWITCH_COOLDOWN_HOURS * 3600000 - (Date.now() - new Date(entry.lastSwitchAt).getTime());
    if (wait > 0) return { ok: false, retryAfterMs: wait };
  }
  const updated = await registry.findOneAndUpdate(
    { _id: key },
    { $set: { userId: tgId, claimedAt: new Date(), lastSeenAt: new Date(), lastSwitchAt: new Date() }, $inc: { switchCount: 1 } },
    { upsert: true, returnDocument: 'after' }
  );
  await db.collection('users').updateOne(
    { telegramId: tgId },
    { $set: { egBalance: 0, lastAccountSwitchAt: new Date() }, $inc: { accountSwitchCount: 1 } }
  );
  const n = updated?.switchCount ?? updated?.value?.switchCount;
  if ((n === 5 || n === 15 || n === 50) && process.env.ADMIN_ID) {
    tgSend(process.env.ADMIN_ID, `🚩 <b>Device switched ${n}× (no action taken)</b>\n\nOne device was force-switched to a different account ${n} times. Latest account: <code>${tgId}</code>`).catch(() => {});
  }
  return { ok: true };
}

async function getOwnerPublicInfo(db, ownerId) {
  const o = await db.collection('users').findOne({ telegramId: ownerId }, { projection: { firstName: 1, username: 1 } });
  return { telegramId: ownerId, firstName: o?.firstName || 'User', username: o?.username || null };
             }
return { IP_SIGNUP_VELOCITY_WINDOW_MS, IP_SIGNUP_VELOCITY_THRESHOLD, getClientIp, recordSignupAndCheckVelocity, registryKey, checkDevice, claimDevice, claimDeviceForUser, getOwnerPublicInfo };
})();

// ───── velocity ─────
export const M_velocity = (() => {
const {tgSend} = M_tg;
const {IP_SIGNUP_VELOCITY_THRESHOLD, IP_SIGNUP_VELOCITY_WINDOW_MS} = M_ipRegistry;
// FILE PATH: lib/velocity.js
// Velocity checks (ported from NEWTUBE). "Velocity" = too many signups, too fast.
//   1) Referral velocity: one referrer gets REFERRAL_VELOCITY_THRESHOLD+ signups inside REFERRAL_VELOCITY_WINDOW_MS.
//      Real promotion never delivers signups this fast. ALERT-ONLY: nothing is blocked, the admin decides.
//   2) IP signup velocity: lives in lib/ipRegistry.js (accounts from one IP are auto-locked); the alert is sent from here.

// ===== EDIT HERE =====
const REFERRAL_VELOCITY_WINDOW_MS = 2 * 60 * 1000; // 2 minutes
const REFERRAL_VELOCITY_THRESHOLD = 20;            // 20+ signups under one referrer inside that window
// =====================

const ADMIN_ID = process.env.ADMIN_ID;

// Call with the referrer document AFTER the new signup was pushed onto `recentReferralSignups`.
async function checkReferralVelocity(db, referrerDoc) {
  if (!referrerDoc || referrerDoc.accountLocked || referrerDoc.velocityFlaggedAt) return;
  const start = Date.now() - REFERRAL_VELOCITY_WINDOW_MS;
  const recent = (referrerDoc.recentReferralSignups || []).filter((t) => new Date(t).getTime() >= start).length;
  if (recent < REFERRAL_VELOCITY_THRESHOLD) return;

  // Atomic guard: only the first signup that crosses the line flags the account and sends the alert.
  const r = await db.collection('users').updateOne(
    { telegramId: referrerDoc.telegramId, velocityFlaggedAt: { $exists: false } },
    { $set: { velocityFlaggedAt: new Date(), velocityFlaggedReason: 'referral_velocity' } }
  );
  if (r.modifiedCount > 0 && ADMIN_ID) {
    const minutes = Math.round(REFERRAL_VELOCITY_WINDOW_MS / 60000);
    tgSend(ADMIN_ID,
      `🚩 <b>Referral velocity alert (no action taken)</b>\n\n` +
      `Referrer <code>${referrerDoc.telegramId}</code> just got <b>${REFERRAL_VELOCITY_THRESHOLD}+</b> signups within <b>${minutes} minutes</b>. Real promotion is never this fast.\n\n` +
      `Nothing is blocked. Check the account, then Lock it if it looks fake, or Clear the flag if it is a real promotion.`,
      { reply_markup: { inline_keyboard: [
        [{ text: '🔎 Review', callback_data: `lookup_${referrerDoc.telegramId}` }, { text: '🔒 Lock', callback_data: `lock_${referrerDoc.telegramId}` }],
        [{ text: '✅ Clear flag', callback_data: `vclear_${referrerDoc.telegramId}` }],
      ] } }
    ).catch(() => {});
  }
}

// Admin alert for the IP signup lock. Sent when the threshold is first crossed, then on every 10th signup (not spam).
function alertIpSignupVelocity(ip, count, newTgId) {
  if (!ADMIN_ID || count < IP_SIGNUP_VELOCITY_THRESHOLD) return;
  if (!(count === IP_SIGNUP_VELOCITY_THRESHOLD || count % 10 === 0)) return;
  const minutes = Math.round(IP_SIGNUP_VELOCITY_WINDOW_MS / 60000);
  tgSend(ADMIN_ID,
    `🔒 <b>IP signup velocity: accounts auto-locked</b>\n\n` +
    `<b>${count}</b> new accounts from one IP in <b>${minutes} minutes</b>. New accounts are locked (no withdraw, no ad rewards) until you review them.\n\n` +
    `IP: <code>${ip}</code>\nLatest account: <code>${newTgId}</code>`,
    { reply_markup: { inline_keyboard: [[
      { text: '🔎 Review latest', callback_data: `lookup_${newTgId}` },
      { text: '🔓 Unlock latest', callback_data: `unlock_${newTgId}` },
    ]] } }
  ).catch(() => {});
                                                          }
return { REFERRAL_VELOCITY_WINDOW_MS, REFERRAL_VELOCITY_THRESHOLD, checkReferralVelocity, alertIpSignupVelocity };
})();

// ───── humanCheck ─────
export const M_humanCheck = (() => {
const {tgSend} = M_tg;
// FILE PATH: lib/humanCheck.js
// 🧑 HUMAN CHECK ("bot fighter"): a tiny "Tap the Apple" test that a real person solves in 2 seconds.
// When is it asked?
//   • Withdraw: the user must have passed the check in the last 7 days (humanOkAt).
//   • Ads / Garden claims: only when botGuard found a suspicious pattern (user.humanRequired = true).
// How it works (ZERO extra database reads for making a question, the question is signed, not stored):
//   1) GET  /api/human            -> server makes a signed question + 6 emoji options
//   2) POST /api/human {verify}   -> server checks the signature, the time (not too fast, not too slow) and the answer
//   3) pass  -> humanOkAt = now, humanRequired removed       fail -> humanFails + 1; 5 fails in a row -> account locked + admin alert

// ===== EDIT HERE =====
const HUMAN = {
  VALID_MS: 7 * 24 * 3600 * 1000,   // a passed check counts for 7 days (withdraw)
  SKIP_BOTGUARD_MS: 6 * 3600 * 1000, // after a pass, botGuard does not ask again for 6 hours
  MIN_SOLVE_MS: 1200,               // answered faster than this = a script
  MAX_SOLVE_MS: 120 * 1000,         // question expires after 2 minutes
  LOCK_AFTER_FAILS: 5,              // wrong answers in a row before the account is locked
};
// =====================

const ITEMS = [['🍎', 'Apple'], ['🍌', 'Banana'], ['🍇', 'Grapes'], ['🍓', 'Strawberry'], ['🍊', 'Orange'], ['🍉', 'Watermelon'],
  ['🍒', 'Cherries'], ['🥕', 'Carrot'], ['🌽', 'Corn'], ['🐶', 'Dog'], ['🐱', 'Cat'], ['🐸', 'Frog'], ['🐟', 'Fish'], ['⭐', 'Star'], ['🚗', 'Car'], ['⚽', 'Ball']];

const key = () => crypto.createHash('sha256').update('human:' + process.env.BOT_TOKEN).digest();
const sign = (s) => crypto.createHmac('sha256', key()).update(s).digest('hex');
const esc = (v) => String(v ?? '').replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

// Does this user have to pass the check right now?  kind: 'withdraw' | 'claim'
function humanNeeded(user, kind) {
  if (user.humanRequired) return true;
  if (kind === 'withdraw') {
    const t = user.humanOkAt ? new Date(user.humanOkAt).getTime() : 0;
    return Date.now() - t > HUMAN.VALID_MS;
  }
  return false;
}

// Make a signed question. Nothing is saved anywhere.
function makeChallenge(tgId) {
  const pool = [...ITEMS].sort(() => crypto.randomInt(3) - 1).slice(0, 6);
  const [emoji, name] = pool[crypto.randomInt(pool.length)];
  const body = Buffer.from(JSON.stringify({ u: String(tgId), n: crypto.randomBytes(6).toString('hex'), t: Date.now(), e: emoji })).toString('base64url');
  return { token: `${body}.${sign(body)}`, question: `Tap the ${name}`, options: pool.map((p) => p[0]) };
}

// Check an answer. Returns { ok, reason, nonce }. reason: bad_token | expired | too_fast | wrong
function checkAnswer(tgId, token, answer) {
  try {
    const [body, sig] = String(token || '').split('.');
    if (!body || !sig) return { ok: false, reason: 'bad_token' };
    const a = Buffer.from(sign(body)), b = Buffer.from(sig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: 'bad_token' };
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (p.u !== String(tgId)) return { ok: false, reason: 'bad_token' };
    const age = Date.now() - p.t;
    if (age > HUMAN.MAX_SOLVE_MS || age < 0) return { ok: false, reason: 'expired' };
    if (age < HUMAN.MIN_SOLVE_MS) return { ok: false, reason: 'too_fast', nonce: p.n };
    if (String(answer) !== p.e) return { ok: false, reason: 'wrong', nonce: p.n };
    return { ok: true, nonce: p.n };
  } catch {
    return { ok: false, reason: 'bad_token' };
  }
}

// Too many wrong answers: lock the account (admin can Unlock) and tell the admin.
async function lockForHumanFail(db, user) {
  const tgId = String(user.telegramId);
  const r = await db.collection('users').updateOne(
    { telegramId: tgId, accountLocked: { $ne: true }, isBanned: { $ne: true } },
    { $set: { accountLocked: true, accountLockedAt: new Date(), accountLockedReason: 'human_fail' } }
  );
  const adminId = process.env.ADMIN_ID;
  if (r.modifiedCount > 0 && adminId) {
    tgSend(adminId,
      `🧑‍🔧 <b>Human check failed ${HUMAN.LOCK_AFTER_FAILS}× — account LOCKED</b>\n\nUser: <code>${esc(tgId)}</code>${user.username ? ' (@' + esc(user.username) + ')' : ''}\n💰 Balance: <b>${(user.egBalance || 0).toLocaleString()} 🌸</b>\n\n<i>A real person passes "Tap the Apple" at once. This is most likely a script.</i>`,
      { reply_markup: { inline_keyboard: [[{ text: '🔓 Unlock', callback_data: `unlock_${tgId}` }, { text: '🚫 Ban User', callback_data: `ban_${tgId}` }]] } }).catch(() => {});
  }
  return r.modifiedCount > 0;
}
return { HUMAN, humanNeeded, makeChallenge, checkAnswer, lockForHumanFail };
})();

// ───── botGuard ─────
export const M_botGuard = (() => {
const {tgSend} = M_tg;
const {HUMAN} = M_humanCheck;
// FILE PATH: lib/botGuard.js
// (GitHub repo te ei path e file ta rakhbe: lib/botGuard.js)
// Anti-script guard for ad claims (ported from NEWTUBE lib/botGuard.js).
// samples = [{ s: adStartMs, c: claimMs, w: tap->claim seconds, v: on-screen seconds }]

const SAMPLE = 5, MAX_IDLE = 1.5, METRO_SAMPLES = 8, CYCLE_SPREAD = 1, CYCLE_MAX = 40, WATCH_SPREAD = 0.3, GAP_SPREAD = 0.3, GAP_MAX = 20;
const AD_CLAIM_HISTORY_KEEP = 8;
const REVIEW_THROTTLE_MS = 24 * 3600 * 1000;

function detectBotPattern(samples) {
  const n = samples.length;
  if (n >= SAMPLE) {
    const last = samples.slice(-SAMPLE);
    if (last.every((x, i) => i === 0 || (x.s - last[i - 1].c) / 1000 <= MAX_IDLE))
      return { rule: 'A', detail: `${SAMPLE} ads in a row, each started ≤${MAX_IDLE}s after the previous claim` };
    const ws = last.map(x => x.w);
    if (Math.max(...ws) - Math.min(...ws) <= WATCH_SPREAD)
      return { rule: 'C', detail: `${SAMPLE} ads with near-identical watch time (${Math.min(...ws).toFixed(1)}–${Math.max(...ws).toFixed(1)}s)` };
    const gaps = last.slice(1).map((x, i) => (x.s - last[i].c) / 1000);
    if (Math.max(...gaps) <= GAP_MAX && Math.max(...gaps) - Math.min(...gaps) <= GAP_SPREAD)
      return { rule: 'E', detail: `${SAMPLE} ads with metronome-like pauses (${Math.min(...gaps).toFixed(1)}–${Math.max(...gaps).toFixed(1)}s)` };
  }
  if (n >= METRO_SAMPLES) {
    const last = samples.slice(-METRO_SAMPLES);
    const cycles = last.slice(1).map((x, i) => (x.c - last[i].c) / 1000);
    if (Math.max(...cycles) <= CYCLE_MAX && Math.max(...cycles) - Math.min(...cycles) <= CYCLE_SPREAD)
      return { rule: 'B', detail: `${METRO_SAMPLES} ads with a metronome-like cycle (${Math.min(...cycles).toFixed(1)}–${Math.max(...cycles).toFixed(1)}s apart)` };
  }
  return null;
}

// Returns true if the account is now locked (caller must reject the claim),
// 'human' if the user must first pass the human check (caller answers human_check_required), false if nothing is needed.
async function lockForBotPattern(db, tgId, hit, extra = '', samples = []) {
  const users = db.collection('users');
  const adminId = process.env.ADMIN_ID;
  const u = await users.findOne({ telegramId: tgId });
  if (!u) return false;
  if (u.accountLocked || u.isBanned) return true;
  await users.updateOne({ telegramId: tgId }, { $inc: { botSuspectCount: 1 }, $set: { botSuspectAt: new Date() } }).catch(() => {});

  const ageDays = u.createdAt ? Math.floor((Date.now() - new Date(u.createdAt).getTime()) / 86400000) : 0;
  const wCount = u.withdrawalCount || 0;
  let script = 0, real = 0;
  if (hit.rule === 'A') script += 3;
  if (ageDays < 2) script += 1;
  if (wCount === 0 && (u.totalAdsWatched || 0) > 80 && ageDays < 3) script += 1;
  if (ageDays >= 7) real += 1;
  if (wCount > 0) real += 1;
  if ((u.totalReferred || 0) > 0) real += 1;
  if (hit.rule === 'B') real += 1;
  const likelyScript = script >= 3 && script > real;
  const hint = likelyScript ? '🔴 Likely script' : (real >= 3 && real > script ? '🟢 Likely real user' : '🟡 Unclear — check profile');
  const evidence = `\n<b>Evidence</b>\nName: ${u.firstName || '—'} (@${u.username || 'none'})\nAge: ${ageDays}d · Balance: ${u.egBalance || 0} 🌸\nWithdrawals: ${wCount} · Referred: ${u.totalReferred || 0} · Ads lifetime: ${u.totalAdsWatched || 0}\nMulti-account flag: ${u.multiAccountFlag ? 'YES 🚩' : 'No'}\nHint: <b>${hint}</b> (script ${script} / real ${real})\n`;

  if (likelyScript) {
    const r = await users.findOneAndUpdate(
      { telegramId: tgId, accountLocked: { $ne: true } },
      { $set: { accountLocked: true, accountLockedAt: new Date(), accountLockedReason: 'bot_pattern' } }
    );
    if (r && adminId) {
      tgSend(adminId, `🤖 <b>Bot / script pattern detected (ads)</b>\n\nUser: <code>${tgId}</code>\nRule ${hit.rule}: ${hit.detail}\n${extra}\n${evidence}\nThe account is now 🔒 locked (no withdraw, no ad rewards).`,
        { reply_markup: { inline_keyboard: [[{ text: '🔓 Unlock', callback_data: `unlock_${tgId}` }, { text: '🚫 Ban User', callback_data: `ban_${tgId}` }]] } }).catch(() => {});
    }
    return !!r;
  }
  // 🧑 not clearly a script: ask for the human check (skipped for 6h after the user passed it)
  const okAt = u.humanOkAt ? new Date(u.humanOkAt).getTime() : 0;
  const askHuman = Date.now() - okAt > HUMAN.SKIP_BOTGUARD_MS;
  if (askHuman) await users.updateOne({ telegramId: tgId }, { $set: { humanRequired: true, humanRequiredAt: new Date() } }).catch(() => {});
  const mark = await users.updateOne(
    { telegramId: tgId, $or: [{ botReviewAt: { $exists: false } }, { botReviewAt: { $lt: new Date(Date.now() - REVIEW_THROTTLE_MS) } }] },
    { $set: { botReviewAt: new Date() } }
  );
  if (mark.modifiedCount > 0 && adminId) {
    tgSend(adminId, `⚠️ <b>Suspicious ad pattern — NOT locked</b>\n\nUser: <code>${tgId}</code>\nRule ${hit.rule}: ${hit.detail}\n${extra}\n${evidence}\nNothing was blocked.`,
      { reply_markup: { inline_keyboard: [[{ text: '🔒 Lock', callback_data: `lock_${tgId}` }, { text: '🚫 Ban User', callback_data: `ban_${tgId}` }]] } }).catch(() => {});
  }
  return askHuman ? 'human' : false;
      }
return { AD_CLAIM_HISTORY_KEEP, detectBotPattern, lockForBotPattern };
})();

// ───── fingerprintCheck ─────
export const M_fingerprintCheck = (() => {
const {tgSend} = M_tg;
// FILE PATH: lib/fingerprintCheck.js
// (GitHub repo te ei path e file ta rakhbe: lib/fingerprintCheck.js)
// Multi-account guard (ported from NEWTUBE, now AUTO-LOCKING):
// same device fingerprint seen on more than one account -> the ORIGINAL account (the oldest one, by createdAt)
// stays untouched, every other account on that device is locked automatically (accountLockedReason: 'multi_account').
// A locked account can not withdraw, claim garden/daily/ad/task rewards, and never pays its referrer (see accountLocked checks).
// Admin can still unlock a wrongly locked account from the user lookup (🔓 Unlock Account).
// Accounts the admin unlocked / cleared (multiAccountCleared) are never auto-locked again.
// Accounts that used the official "Switch account" (ipSwitchCount > 0) are not locked: that flow already wipes their balance.


const esc = (v) => String(v ?? '').replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

// What happens to a COPY account (everything is reversible by the admin: 🔓 Unlock gives the balance back):
//   1. pending withdrawals are rejected (no payout)
//   2. the balance is set to 0 and kept in multiAccountBalanceBackup (restored if the admin unlocks the account)
//   3. if the copy was invited by the original / another account of the same device (self-referral), the referral bonus is taken back
//   4. the copy gets a Telegram message that only the original account stays active
async function punishCopy(db, id, ids) {
  const users = db.collection('users'), wds = db.collection('withdrawals');
  let rejected = 0, pendingMm = 0;
  const pend = await wds.find({ telegramId: id, status: 'pending', payoutStatus: { $ne: 'sending' } }).toArray();
  for (const w of pend) {
    const c = await wds.updateOne({ _id: w._id, status: 'pending', payoutStatus: { $ne: 'sending' } }, { $set: { status: 'rejected', processedAt: new Date(), rejectReason: 'multi_account' } });
    if (c.modifiedCount) { rejected++; pendingMm += w.egAmount || 0; }
  }
  const r = await users.findOneAndUpdate({ telegramId: id }, [{ $set: {
    multiAccountBalanceBackup: { $add: [{ $ifNull: ['$multiAccountBalanceBackup', 0] }, { $ifNull: ['$egBalance', 0] }, pendingMm] },
    egBalance: 0, withdrawPending: false, multiAccountPunishedAt: new Date(),
  } }], { returnDocument: 'before' });
  const before = r?.value !== undefined ? r.value : r;
  const zeroed = (before?.egBalance || 0) + pendingMm;
  let clawed = 0;
  if (before?.referredBy && ids.includes(String(before.referredBy)) && (before.refBonusGenerated || 0) > 0) {
    const ref = await users.findOne({ telegramId: String(before.referredBy) }, { projection: { egBalance: 1 } });
    const take = Math.min(before.refBonusGenerated, ref?.egBalance || 0);
    if (take > 0) { const c = await users.updateOne({ telegramId: String(before.referredBy), egBalance: { $gte: take } }, { $inc: { egBalance: -take } }); if (c.modifiedCount) clawed = take; }
  }
  tgSend(id, '🚫 <b>Account suspended</b>\n\nWe found more than one account on your device. Only your first (original) account stays active. This account can not withdraw or earn.\n\nIf this is a mistake (for example a shared family phone), contact support.').catch(() => {});
  return { id, zeroed, rejected, clawed, username: before?.username || '' };
}

async function lockDuplicateAccounts(db, ids, fingerprint) {
  const users = db.collection('users');
  const docs = await users.find(
    { telegramId: { $in: ids } },
    { projection: { telegramId: 1, createdAt: 1, ipSwitchCount: 1, accountLocked: 1, accountLockedReason: 1, isBanned: 1, multiAccountCleared: 1 } }
  ).toArray();
  if (docs.length < 2) return { original: docs[0]?.telegramId || null, locked: [] };
  const t = (u) => (u.createdAt ? new Date(u.createdAt).getTime() : Number.MAX_SAFE_INTEGER);
  // the original = oldest account; tie -> smaller Telegram ID
  docs.sort((a, b) => t(a) - t(b) || (BigInt(a.telegramId) < BigInt(b.telegramId) ? -1 : 1));
  const original = docs[0].telegramId;
  const toLock = docs.slice(1).filter(u => !u.accountLocked && !u.isBanned && !(u.ipSwitchCount > 0) && !u.multiAccountCleared).map(u => u.telegramId);
  if (toLock.length) {
    await users.updateMany(
      { telegramId: { $in: toLock }, accountLocked: { $ne: true } },
      { $set: { accountLocked: true, accountLockedAt: new Date(), accountLockedReason: 'multi_account', multiAccountOriginal: original, multiAccountFingerprint: fingerprint, multiAccountFlag: true } }
    );
    // extra actions against the copies + one summary for the admin
    const done = [];
    for (const id of toLock) { try { done.push(await punishCopy(db, id, ids.map(String))); } catch (e) { console.error('punishCopy failed:', e.message); } }
    if (process.env.ADMIN_ID && done.length) {
      tgSend(process.env.ADMIN_ID,
        `🕵️ <b>MULTI-ACCOUNT: ${done.length} copy account(s) suspended</b>\n\n` +
        `✅ Original (stays active): <code>${esc(original)}</code>\n\n` +
        done.map((d) => `🚫 <code>${esc(d.id)}</code>${d.username ? ' @' + esc(d.username) : ''}: balance zeroed <b>${Math.round(d.zeroed).toLocaleString()} 🌸</b>${d.rejected ? ` · ${d.rejected} withdrawal(s) rejected` : ''}${d.clawed ? ` · ${d.clawed} 🌸 referral bonus taken back` : ''}`).join('\n') +
        `\n\n<i>Same device fingerprint on all of them. Wrong (shared family phone)? Tap Unlock: the balance is given back.</i>`,
        { reply_markup: { inline_keyboard: [
          [{ text: '👤 Original', callback_data: `lookup_${original}` }],
          ...done.slice(0, 4).map((d) => [{ text: `🔓 Unlock + restore ${d.id}`, callback_data: `unlock_${d.id}` }, { text: '🚨 Scam+Ban', callback_data: `scam_${d.id}` }]),
        ] } }
      ).catch(() => {});
    }
  }
  // the original keeps working, but remember it has copies (shown in admin user lookup)
  await users.updateOne({ telegramId: original }, { $set: { multiAccountFlag: true, multiAccountSiblings: docs.slice(1).map(u => u.telegramId), multiAccountFingerprint: fingerprint } });
  return { original, locked: toLock };
}

async function checkAndRecordFingerprint(db, tgId, fingerprint) {
  if (!fingerprint || typeof fingerprint !== 'string' || fingerprint.length < 16) return { flagged: false };
  const col = db.collection('fingerprints');
  let doc;
  const run = () => col.findOneAndUpdate(
    { _id: fingerprint },
    { $addToSet: { userIds: tgId }, $set: { lastSeenAt: new Date() }, $setOnInsert: { firstSeenAt: new Date() } },
    { upsert: true, returnDocument: 'before' }
  );
  try { doc = await run(); } catch (e) { if (e?.code === 11000) doc = await run(); else throw e; }
  const d = doc?.value !== undefined ? doc.value : doc;
  const siblings = (d?.userIds || []).filter(id => id !== tgId);
  if (siblings.length) {
    await db.collection('users').updateOne(
      { telegramId: tgId },
      { $set: { multiAccountFlag: true, multiAccountSiblings: siblings, multiAccountFingerprint: fingerprint } }
    );
    const r = await lockDuplicateAccounts(db, [tgId, ...siblings], fingerprint);
    return { flagged: true, siblings, original: r.original, locked: r.locked };
  }
  return { flagged: false };
       }
return { lockDuplicateAccounts, checkAndRecordFingerprint };
})();

// ───── signupBursts ─────
export const M_signupBursts = (() => {
const {markBanned} = M_banRegistry;
// FILE PATH: lib/signupBursts.js
// (GitHub repo te ei path e file ta rakhbe: lib/signupBursts.js)
// Ported from NEWTUBE; adapted to Blossom Tree users (telegramId, totalAdsWatched, dailyClaimLast, gardenHarvests).
// lib/signupBursts.js
//
// 18 Oct 2026 — 🆕 SIGNUP BURSTS for the NEWTUBE admin panel (ported from the Fruit Cut admin bot: lib/adminSecurity.js "Signup Bursts").
//
// Kaj: onek account EKSATHE (kichu second-er gap-e gap-e) toiri hole seta "burst". Eta bot-garden-er sobcheye boro lokkhon.
// Admin panel → 🆕 Signup Bursts → last 1 ghonta / 24 ghonta / 7 din-er burst-er list, prottek burst-er jonno:
//   • koyta account, kon shomoy theke kon shomoy (Bangladesh time), minute-e koyta
//   • koyta ek-i signup IP theke · koyta ek-i referrer-er link diye · koyta kokhono kichu kore ni ("dead")
//   • ekta verdict (🔴 bot garden / 🟠 very likely fake / 🟡 suspicious / 🟢 probably real)
//   • buttons: 👁 Members (ID + data) · 🔒 Lock all · 🚫 Ban all (always asks first, valid 2 min) · ✅ Real users — unlock
//
// NOTE: Fruit Cut-er original `signupBursts.scanBursts()` file amar kache chhilo na — tai oi scanner ami NEWTUBE-er jonno nijei likhechi,
// Fruit Cut-er screen/button/verdict-er moto kore. Number gulo (MIN, GAP_MS …) niche CFG-te bodlano jay.
//
// Buttons (callback_data) ei file handle kore:  a_signups · sb_scan_<hours> · sb_view|page|lock|clear|banask|banok_<burstId>
//
// DATA: users.createdAt (join time), users.referredBy, users.signupIp (NOTUN: api/user.js ekhon notun account-er signup IP rakhe —
// ager account-er IP chhilo na, tai purano burst-e "IP: not recorded" dekhabe, referrer ar "dead" hishab thik thakbe).
// Burst-er member-list `adminClusters` collection-e 7 din rakha hoy (button-e chapar jonno), tarpor nijei muche jay (TTL).


const CFG = {
    MIN: 8,            // koyta account hole "burst" (ekta chain-e) — 8+
    GAP_MS: 20000,     // chain: prottek account ager account-er 20 second-er moddhe join korle
    MAX_SHOWN: 5,      // ekbare sobcheye boro koyta burst dekhabe
    SCAN_LIMIT: 30000, // max koyta notun user pora hobe
};

const DHAKA_MS = 6 * 60 * 60 * 1000;
const hx = (t) => String(t == null ? '' : t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const dhakaClock = (ms) => new Date(ms + DHAKA_MS).toISOString().slice(5, 19).replace('T', ' ');
const dhakaHms = (ms) => new Date(ms + DHAKA_MS).toISOString().slice(11, 19);
const spanText = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60}s` : `${s}s`; };
const rangeLabel = (h) => (h >= 168 ? '7 days' : h >= 24 ? `${Math.round(h / 24)} day${h >= 48 ? 's' : ''}` : `${h} hour${h > 1 ? 's' : ''}`);

// ── "dead" = ei account kokhono kichu kore ni (ek WTC-o earn kore ni, task/ad/channel-verify kichu na) ──
const isDead = (u) => !(u.totalAdsWatched > 0) && !((u.completedTasks || []).length) && !(u.tasksDoneTotal > 0) && !(u.gardenClaims > 0) && !(u.loginBonus && u.loginBonus.lastDay) && !u.dailyClaimLast && !(u.gardenHarvests > 0);

function topOf(list) {
    const m = new Map();
    for (const v of list) if (v) m.set(v, (m.get(v) || 0) + 1);
    let best = null, n = 0;
    for (const [k, c] of m) if (c > n) { best = k; n = c; }
    return { value: best, n };
}

function makeInfo(members) {
    const ip = topOf(members.map(u => u.signupIp));
    const ref = topOf(members.map(u => u.referredBy));
    const dead = members.filter(isDead).length;
    return {
        ipN: ip.n, topIp: ip.value, ipKnown: members.filter(u => u.signupIp).length,
        refN: ref.n, topRef: ref.value,
        dead,
        banned: members.filter(u => u.isBanned).length,
        locked: members.filter(u => u.accountLocked).length,
    };
}

function verdictOf(size, inf) {
    const ip = inf.ipN / size, rf = inf.refN / size, dd = inf.dead / size;
    if (ip >= 0.6 || rf >= 0.6) return '🔴 Looks like a BOT GARDEN — most accounts share one IP or one referrer.';
    if (dd >= 0.8) return '🟠 Very likely FAKE — almost all of them never did anything in the app.';
    if (ip >= 0.3 || rf >= 0.3 || dd >= 0.5) return '🟡 Suspicious — open 👁 Members and check before you act.';
    return '🟢 Probably real people (different IPs / referrers and many used the app) — maybe a channel post or a viral link.';
}

// ── SCAN ─────────────────────────────────────────────────────────
async function scanBursts(db, hours) {
    const since = new Date(Date.now() - hours * 3600 * 1000);
    const rows = await db.collection('users').find(
        { createdAt: { $gte: since } },
        { projection: { telegramId: 1, createdAt: 1, referredBy: 1, signupIp: 1, isBanned: 1, accountLocked: 1, totalAdsWatched: 1, completedTasks: 1, dailyClaimLast: 1, gardenHarvests: 1, tasksDoneTotal: 1, gardenClaims: 1, loginBonus: 1 } }
    ).sort({ createdAt: 1 }).limit(CFG.SCAN_LIMIT).toArray();

    // 1) chains: prottek account ager-ta-r CFG.GAP_MS-er moddhe
    const chains = [];
    let cur = [];
    for (const u of rows) {
        const t = new Date(u.createdAt).getTime();
        if (cur.length && t - cur[cur.length - 1]._t > CFG.GAP_MS) { if (cur.length >= CFG.MIN) chains.push(cur); cur = []; }
        cur.push(Object.assign({}, u, { _t: t }));
    }
    if (cur.length >= CFG.MIN) chains.push(cur);

    // 2) bystander: jodi chain-e ekta shared IP/referrer sobcheye boro hoy, tahole ja "real-looking" (onno IP + onno referrer + app e kaj korechhe)
    //    sheigulo bad — tara shudhu ek-i minute-e join korechhilo
    const bursts = [];
    for (const ch of chains) {
        const first = makeInfo(ch);
        let members = ch, bystanders = 0;
        const dominant = first.ipN >= ch.length * 0.4 || first.refN >= ch.length * 0.4;
        if (dominant) {
            members = ch.filter(u => (first.topIp && u.signupIp === first.topIp) || (first.topRef && u.referredBy === first.topRef) || isDead(u));
            bystanders = ch.length - members.length;
        }
        if (members.length < CFG.MIN) continue;
        const info = makeInfo(members);
        info.bystanders = bystanders;
        info.verdict = verdictOf(members.length, info);
        bursts.push({
            ids: members.map(u => String(u.telegramId)),
            size: members.length,
            start: members[0]._t,
            end: members[members.length - 1]._t,
            info,
        });
    }
    bursts.sort((a, b) => b.size - a.size);
    return { total: rows.length, bursts };
}

// ── saved member-lists (so the buttons work later) ───────────────
let clusterIndexReady = false;
async function saveCluster(db, ids, kind = 'signup') {
    const col = db.collection('adminClusters');
    if (!clusterIndexReady) {
        clusterIndexReady = true;
        await col.createIndex({ createdAt: 1 }, { expireAfterSeconds: 7 * 24 * 3600 }).catch(() => {});
    }
    const cid = crypto.randomBytes(4).toString('hex');
    await col.insertOne({ _id: cid, ids: ids.slice(0, 2000), kind, createdAt: new Date() });
    return cid;
}
async function loadCluster(db, cid) {
    return db.collection('adminClusters').findOne({ _id: cid });
}

// ── actions ──────────────────────────────────────────────────────
async function lockMany(db, ids) {
    const r = await db.collection('users').updateMany(
        { telegramId: { $in: ids }, isBanned: { $ne: true }, accountLocked: { $ne: true } },
        { $set: { accountLocked: true, accountLockedAt: new Date(), accountLockedReason: 'signup_burst' } }
    );
    return r.modifiedCount || 0;
}
async function unlockMany(db, ids) {
    // shudhu jegulo "signup_burst" hishebe lock hoyechhilo — onno karone lock kora account ke ei button chhuy na
    const r = await db.collection('users').updateMany(
        { telegramId: { $in: ids }, accountLocked: true, accountLockedReason: 'signup_burst' },
        { $set: { accountLocked: false }, $unset: { accountLockedAt: '', accountLockedReason: '' } }
    );
    return r.modifiedCount || 0;
}
async function banMany(db, ids) {
    const now = new Date();
    const fresh = await db.collection('users').find({ telegramId: { $in: ids }, isBanned: { $ne: true } }, { projection: { telegramId: 1 } }).toArray();
    const freshIds = fresh.map(u => u.telegramId);
    if (freshIds.length) {
        await db.collection('users').updateMany(
            { telegramId: { $in: freshIds } },
            { $set: { isBanned: true, bannedAt: now, bannedReason: 'admin_signup_burst', appealBlocked: true } }
        );
    }
    for (let i = 0; i < ids.length; i += 1000) await markBanned(db, ids.slice(i, i + 1000)); // permanent registry (re-signup bondho)
    // NEWTUBE-er niyom (banall_ er moto): pending withdrawal auto-reject hoy na — shudhu sonkha janay, admin nijei decide kore
    const pendingWd = await db.collection('withdrawals').countDocuments({ telegramId: { $in: ids }, status: 'pending' });
    return { banned: freshIds.length, already: ids.length - freshIds.length, pendingWd };
}

const tsNow36 = () => Math.floor(Date.now() / 1000).toString(36);
const tsFresh = (t36) => { const t = parseInt(t36, 36); return Number.isFinite(t) && Date.now() / 1000 - t >= 0 && Date.now() / 1000 - t <= 120; };

// ── SCREENS ──────────────────────────────────────────────────────
function burstButtons(cid, n) {
    return { inline_keyboard: [
        [{ text: '👁 Members (IDs + data)', callback_data: `sb_view_${cid}` }],
        [{ text: `🔒 Lock all ${n}`, callback_data: `sb_lock_${cid}` }, { text: `🚫 Ban all ${n}`, callback_data: `sb_banask_${cid}` }],
        [{ text: '✅ Real users — unlock', callback_data: `sb_clear_${cid}` }],
    ] };
}

async function runSignupScan(ctx, hours) {
    const { db, chatId, msgId, send, edit } = ctx;
    await edit(chatId, msgId, `🆕 Scanning sign-ups of the last ${rangeLabel(hours)}...`);
    const res = await scanBursts(db, hours);
    const top = res.bursts.slice(0, CFG.MAX_SHOWN);
    const inBursts = res.bursts.reduce((a, b) => a + b.size, 0);
    const rangeKb = { inline_keyboard: [
        [{ text: (hours === 1 ? '• ' : '') + '1 hour', callback_data: 'sb_scan_1' }, { text: (hours === 24 ? '• ' : '') + '24 hours', callback_data: 'sb_scan_24' }, { text: (hours === 168 ? '• ' : '') + '7 days', callback_data: 'sb_scan_168' }],
        [{ text: '◀️ Back to Menu', callback_data: 'a_menu' }],
    ] };
    await edit(chatId, msgId,
        `🆕 <b>Signup Bursts</b> — last ${rangeLabel(hours)} <i>(Bangladesh time)</i>\n\n` +
        `New accounts: <b>${res.total.toLocaleString('en-US')}</b>\n` +
        `Bursts found: <b>${res.bursts.length}</b> · accounts inside bursts: <b>${inBursts.toLocaleString('en-US')}</b>\n\n` +
        `<i>Burst = ${CFG.MIN}+ accounts where each one joined within ${CFG.GAP_MS / 1000}s of the previous one.</i>\n` +
        (res.bursts.length ? (res.bursts.length > top.length ? `\nShowing the ${top.length} biggest ↓` : '\nDetails ↓') : '\n🟢 No burst found in this period.'),
        { reply_markup: rangeKb });

    let i = 0;
    for (const b of top) {
        i++;
        const cid = await saveCluster(db, b.ids, 'signup');
        const inf = b.info || {};
        const dur = b.end - b.start;
        const perMin = dur >= 30000 ? ` · ~${Math.round(b.size / (dur / 60000))} accounts/min` : '';
        const pct = (x) => `${x}/${b.size} (${Math.round((100 * x) / b.size)}%)`;
        await send(chatId,
            `🆕 <b>Burst #${i} — ${b.size} accounts</b>\n` +
            `🕐 ${dhakaClock(b.start)} → ${dhakaHms(b.end)} <i>(${spanText(dur)}${perMin})</i>\n\n` +
            (inf.ipKnown
                ? `🌐 Same signup IP: <b>${pct(inf.ipN || 0)}</b>${inf.topIp ? ` — <code>${hx(inf.topIp)}</code>` : ''}\n`
                : `🌐 Signup IP: <i>not recorded (only accounts created after this update store their IP)</i>\n`) +
            `🔗 Same referrer: <b>${pct(inf.refN || 0)}</b>${inf.topRef ? ` — <code>${hx(inf.topRef)}</code>` : ''}\n` +
            `💀 Never did anything: <b>${pct(inf.dead || 0)}</b>\n` +
            `🚫 Already banned: ${inf.banned || 0} · 🔒 locked: ${inf.locked || 0}\n` +
            (inf.bystanders ? `🧍 ${inf.bystanders} real-looking account(s) that joined in the same minute were left out of this list (different IP + referrer, and they really used the app).\n` : '') + '\n' +
            `<b>${inf.verdict || ''}</b>`,
            { reply_markup: burstButtons(cid, b.size) });
    }
}

// ctx: { db, chatId, msgId, send, edit, backKb }  → true = handled
async function handleSignupCallback(data, ctx) {
    const { db, chatId, msgId, send, edit, backKb } = ctx;
    if (data === 'a_signups') { await runSignupScan(ctx, 24); return true; }
    if (data.startsWith('sb_scan_')) { const h = parseInt(data.slice(8), 10); await runSignupScan(ctx, [1, 24, 168].includes(h) ? h : 24); return true; }
    if (!data.startsWith('sb_')) return false;

    const m = /^sb_(view|page|lock|clear|banask|banok)_([0-9a-f]{8})(?:_([0-9a-z]+))?$/.exec(data);
    if (!m) return false;
    const [, act, cid, arg] = m;
    const cl = await loadCluster(db, cid);
    if (!cl) { await send(chatId, '⚠️ This list is too old (saved for 7 days) — open 🆕 Signup Bursts again.', { reply_markup: backKb }); return true; }
    const ids = cl.ids;

    if (act === 'view' || act === 'page') {
        const per = 20;
        const page = act === 'page' ? Math.max(0, parseInt(arg, 10) || 0) : 0;
        const rows = (await db.collection('users').find({ telegramId: { $in: ids } }).limit(600).toArray())
            .sort((a, b) => new Date(a.createdAt || 0) - new Date(b.createdAt || 0));
        const slice = rows.slice(page * per, page * per + per);
        const lines = slice.map((u) =>
            `${u.isBanned ? '🚫' : u.accountLocked ? '🔒' : '•'} ${u.createdAt ? dhakaHms(new Date(u.createdAt).getTime()) : '—'} ${hx(u.firstName || 'User')}${u.username ? ' @' + hx(u.username) : ''} <code>${u.telegramId}</code> · ${u.egBalance || 0} 🌸 · 📺${u.totalAdsWatched || 0} · ✅${(u.completedTasks || []).length}` +
            `${u.referredBy ? ` · ref <code>${hx(u.referredBy)}</code>` : ''}${u.signupIp ? ` · ${hx(u.signupIp)}` : ''}`);
        const nav = [];
        if (page > 0) nav.push({ text: '◀️ Prev', callback_data: `sb_page_${cid}_${page - 1}` });
        if ((page + 1) * per < rows.length) nav.push({ text: 'Next ▶️', callback_data: `sb_page_${cid}_${page + 1}` });
        const kb = [];
        if (nav.length) kb.push(nav);
        kb.push([{ text: `🔒 Lock all ${ids.length}`, callback_data: `sb_lock_${cid}` }, { text: `🚫 Ban all ${ids.length}`, callback_data: `sb_banask_${cid}` }]);
        kb.push([{ text: '◀️ Back to Menu', callback_data: 'a_menu' }]);
        await send(chatId,
            `👁 <b>Accounts of this burst</b> — ${page * per + 1}–${page * per + slice.length} of ${rows.length}\n<i>time (BD) · name · ID · 🌸 · ads · tasks · referrer · IP</i>\n\n${lines.join('\n') || '—'}`,
            { reply_markup: { inline_keyboard: kb } });
        return true;
    }
    if (act === 'lock') {
        const n = await lockMany(db, ids);
        await send(chatId, `🔒 Locked <b>${n}</b> of ${ids.length} accounts.\nThey cannot withdraw and earn no referral rewards; the app still opens. If some are real people, tap ✅ Real users — unlock on the burst.`, { reply_markup: backKb });
        return true;
    }
    if (act === 'clear') {
        const n = await unlockMany(db, ids);
        await send(chatId, `✅ Unlocked <b>${n}</b> account(s) that were locked as a signup burst.`, { reply_markup: backKb });
        return true;
    }
    if (act === 'banask') {
        await edit(chatId, msgId,
            `⚠️ <b>Ban ${ids.length} accounts for good?</b>\n\n` +
            `• They can never sign up again (permanent ban record) and cannot appeal\n• Their pending withdrawals are NOT auto-rejected — you will get the count and decide\n• This cannot be undone from here\n\n` +
            `Open 👁 Members first if you are not sure — a real person among them would be banned too.\n\n<i>This confirmation expires in 2 minutes.</i>`,
            { reply_markup: { inline_keyboard: [
                [{ text: '❌ No, cancel', callback_data: `sb_view_${cid}` }],
                [{ text: `✅ Yes, ban all ${ids.length}`, callback_data: `sb_banok_${cid}_${tsNow36()}` }],
            ] } });
        return true;
    }
    if (act === 'banok') {
        if (!tsFresh(arg)) { await edit(chatId, msgId, '⌛ Confirmation expired. Open the burst again if you still want to ban.', { reply_markup: backKb }); return true; }
        const r = await banMany(db, ids);
        await edit(chatId, msgId,
            `🚫 <b>Done.</b> ${r.banned} banned (${r.already} were already banned).` +
            (r.pendingWd ? `\n\n⚠️ <b>${r.pendingWd}</b> pending withdrawal(s) from these accounts still need a manual Reject / Ban &amp; Wipe.` : ''),
            { reply_markup: backKb });
        return true;
    }
    return false;
                                       }
return { CFG, scanBursts, saveCluster, loadCluster, handleSignupCallback };
})();

// ───── fraudScans ─────
export const M_fraudScans = (() => {
const {saveCluster} = M_signupBursts;
// FILE PATH: lib/fraudScans.js
// Two more admin scanners in the same style as "Signup Bursts" (alert + buttons, nothing is blocked automatically):
//   💳 Shared Wallets  - one withdrawal wallet used by 2+ different accounts (the classic multi-account cash-out)
//   🧬 Referral Rings  - a referrer whose recent friends are mostly "dead" (never did anything) or share one signup IP
// The Lock / Ban / Members / Unlock buttons are the SAME ones as Signup Bursts (sb_* in lib/signupBursts.js) because
// every result is saved as a "cluster" of account IDs. Admin only; each scan = 1 aggregation, so it costs nothing until you tap it.

const hx = (t) => String(t == null ? '' : t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const FS = {
  WALLET_DAYS: 30, RING_DAYS: 7, RING_MIN: 5, SHOW: 6,
  IP_DAYS: 7, IP_MIN: 5,            // 🌐 one signup IP with 5+ accounts (Bangladesh carriers share IPs, so it is only flagged with more evidence)
  FAST_HOURS: 24, FAST_DAYS: 7,     // ⚡ withdrew within 24 h of signing up (last 7 days)
  SYNC_HOURS: 24, SYNC_BUCKET_MS: 10000, SYNC_MIN: 10, // 🎯 10+ accounts claiming a garden inside the same 10 seconds
  MAX_CLAIMS_PER_DAY: 52,           // 🧮 most garden claims a person can physically make per day (old + new timers), with a margin
  TRAP_DAYS: 14,
};

// "alive" = did anything at all in the app (ads, tasks, garden claims, login bonus)
const ALIVE = { $or: [
  { $gt: [{ $ifNull: ['$totalAdsWatched', 0] }, 0] },
  { $gt: [{ $ifNull: ['$gardenClaims', 0] }, 0] },
  { $gt: [{ $ifNull: ['$tasksDoneTotal', 0] }, 0] },
  { $gt: [{ $size: { $ifNull: ['$completedTasks', []] } }, 0] },
  { $ne: [{ $ifNull: ['$loginBonus.lastDay', null] }, null] },
] };

// ── 💳 Shared wallets ─────────────────────────────────────────
async function scanSharedWallets(db, days = FS.WALLET_DAYS) {
  const since = new Date(Date.now() - days * 86400000);
  return db.collection('withdrawals').aggregate([
    { $match: { createdAt: { $gte: since }, status: { $in: ['pending', 'approved'] } } },
    { $group: { _id: '$address', ids: { $addToSet: '$telegramId' }, n: { $sum: 1 }, usd: { $sum: '$gramAmount' } } },
    { $match: { 'ids.1': { $exists: true } } },       // 2 or more DIFFERENT accounts
    { $sort: { n: -1 } },
    { $limit: FS.SHOW },
  ]).toArray();
}

// ── 🧬 Referral rings ─────────────────────────────────────────
async function scanReferralRings(db, days = FS.RING_DAYS) {
  const since = new Date(Date.now() - days * 86400000);
  const rows = await db.collection('users').aggregate([
    { $match: { createdAt: { $gte: since }, referredBy: { $nin: [null, ''] } } },
    { $group: { _id: '$referredBy', n: { $sum: 1 }, dead: { $sum: { $cond: [ALIVE, 0, 1] } }, ips: { $push: '$signupIp' }, ids: { $push: '$telegramId' } } },
    { $match: { n: { $gte: FS.RING_MIN } } },
  ]).toArray();
  const out = [];
  for (const r of rows) {
    const cnt = new Map();
    for (const ip of r.ips) if (ip) cnt.set(ip, (cnt.get(ip) || 0) + 1);
    let topIp = null, ipN = 0;
    for (const [ip, c] of cnt) if (c > ipN) { topIp = ip; ipN = c; }
    const deadPct = r.dead / r.n, ipPct = ipN / r.n;
    if (deadPct < 0.5 && ipPct < 0.4) continue;              // looks healthy: do not bother the admin
    out.push({ referrer: String(r._id), n: r.n, dead: r.dead, topIp, ipN, ids: r.ids.map(String).slice(0, 1500),
      verdict: deadPct >= 0.8 || ipPct >= 0.6 ? '🔴 Looks like a referral garden' : '🟡 Suspicious: check the members first' });
  }
  out.sort((a, b) => b.n - a.n);
  return out.slice(0, FS.SHOW);
}


// ── 🌐 IP clusters (not only bursts: also slow "drip" signups from one IP) ──
async function scanIpClusters(db, days = FS.IP_DAYS) {
  const since = new Date(Date.now() - days * 86400000);
  const rows = await db.collection('users').aggregate([
    { $match: { createdAt: { $gte: since }, signupIp: { $type: 'string' } } },
    { $group: { _id: '$signupIp', n: { $sum: 1 }, dead: { $sum: { $cond: [ALIVE, 0, 1] } }, refs: { $push: '$referredBy' }, ids: { $push: '$telegramId' } } },
    { $match: { n: { $gte: FS.IP_MIN } } },
    { $sort: { n: -1 } }, { $limit: 25 },
  ]).toArray();
  const out = [];
  for (const r of rows) {
    const cnt = new Map();
    for (const x of r.refs) if (x) cnt.set(x, (cnt.get(x) || 0) + 1);
    let topRef = null, refN = 0;
    for (const [k, c] of cnt) if (c > refN) { topRef = k; refN = c; }
    const deadPct = r.dead / r.n, refPct = refN / r.n;
    if (deadPct < 0.5 && refPct < 0.5 && r.n < 15) continue;   // many real people on one carrier IP: stay quiet
    out.push({ ip: String(r._id), n: r.n, dead: r.dead, topRef, refN, ids: r.ids.map(String).slice(0, 1500),
      verdict: deadPct >= 0.8 || refPct >= 0.8 || r.n >= 30 ? '🔴 Looks like one person with many accounts' : '🟡 Suspicious: check the members first' });
  }
  return out.slice(0, FS.SHOW);
}

// ── ⚡ Fast cash-out: asked for a withdrawal within hours of signing up ──
async function scanFastCashout(db, days = FS.FAST_DAYS, hours = FS.FAST_HOURS) {
  const since = new Date(Date.now() - days * 86400000);
  const rows = await db.collection('withdrawals').aggregate([
    { $match: { createdAt: { $gte: since }, status: { $in: ['pending', 'approved'] } } },
    { $lookup: { from: 'users', localField: 'telegramId', foreignField: 'telegramId', as: 'u' } },
    { $unwind: '$u' },
    { $addFields: { ageH: { $divide: [{ $subtract: ['$createdAt', '$u.createdAt'] }, 3600000] } } },
    { $match: { ageH: { $gte: 0, $lte: hours } } },
    { $sort: { createdAt: -1 } }, { $limit: 40 },
    { $project: { telegramId: 1, egAmount: 1, gramAmount: 1, status: 1, ageH: 1, address: 1, 'u.referredBy': 1, 'u.signupIp': 1, 'u.username': 1 } },
  ]).toArray();
  return rows;
}

// ── 🎯 Claim sync: many accounts claiming a garden in the SAME 10 seconds (one script driving many accounts) ──
async function scanClaimSync(db, hours = FS.SYNC_HOURS) {
  const since = Date.now() - hours * 3600000;
  const rows = await db.collection('users').aggregate([
    { $match: { lastAdClaimAt: { $gte: new Date(since) }, gardenClaimTimes: { $exists: true } } },
    { $project: { telegramId: 1, t: '$gardenClaimTimes' } },
    { $unwind: '$t' },
    { $match: { t: { $gte: since } } },
    { $group: { _id: { $floor: { $divide: ['$t', FS.SYNC_BUCKET_MS] } }, ids: { $addToSet: '$telegramId' } } },
    { $addFields: { n: { $size: '$ids' } } },
    { $match: { n: { $gte: FS.SYNC_MIN } } },
    { $sort: { n: -1 } }, { $limit: 30 },
  ]).toArray();
  // merge buckets that share most members (the same group claiming again and again) so the admin sees ONE group, not 30 lines
  const groups = [];
  for (const r of rows) {
    const set = new Set(r.ids.map(String));
    const g = groups.find((x) => { let hit = 0; for (const id of set) if (x.set.has(id)) hit++; return hit >= Math.min(set.size, x.set.size) * 0.6; });
    if (g) { for (const id of set) g.set.add(id); g.times++; g.last = Math.max(g.last, r._id * FS.SYNC_BUCKET_MS); g.maxN = Math.max(g.maxN, r.n); }
    else groups.push({ set, times: 1, last: r._id * FS.SYNC_BUCKET_MS, maxN: r.n });
  }
  return groups.slice(0, FS.SHOW).map((g) => ({ ids: [...g.set].slice(0, 1500), size: g.set.size, times: g.times, last: g.last, maxN: g.maxN }));
}

// ── 🧮 Impossible earners: more garden claims than a human can make since the account was created (replay / exploit / script) ──
async function scanImpossible(db) {
  const now = new Date();
  return db.collection('users').aggregate([
    { $match: { gardenClaims: { $gt: 20 }, isBanned: { $ne: true } } },
    { $addFields: { ageDays: { $divide: [{ $subtract: [now, '$createdAt'] }, 86400000] } } },
    { $addFields: { maxClaims: { $multiply: [{ $add: ['$ageDays', 1] }, FS.MAX_CLAIMS_PER_DAY] } } },
    { $match: { $expr: { $gt: ['$gardenClaims', '$maxClaims'] } } },
    { $sort: { gardenClaims: -1 } }, { $limit: FS.SHOW },
    { $project: { telegramId: 1, gardenClaims: 1, ageDays: 1, maxClaims: 1, egBalance: 1, username: 1 } },
  ]).toArray();
}

// ── 🪤 Trap hits (lib/traps.js) ──
async function scanTrapHits(db, days = FS.TRAP_DAYS) {
  const since = new Date(Date.now() - days * 86400000);
  const users = await db.collection('users').find({ trapHits: { $gt: 0 }, lastTrapAt: { $gte: since } },
    { projection: { telegramId: 1, username: 1, trapHits: 1, trapLog: 1, lastTrapAt: 1, accountLocked: 1, isBanned: 1, egBalance: 1 } }).sort({ lastTrapAt: -1 }).limit(8).toArray();
  const honey = await db.collection('trapEvents').countDocuments({ kind: 'honeypot_url', at: { $gte: since } });
  return { users, honey };
}

// ── screens ──────────────────────────────────────────────────
const clusterKb = (cid, n) => ({ inline_keyboard: [
  [{ text: '👁 Members (IDs + data)', callback_data: `sb_view_${cid}` }],
  [{ text: `🔒 Lock all ${n}`, callback_data: `sb_lock_${cid}` }, { text: `🚫 Ban all ${n}`, callback_data: `sb_banask_${cid}` }],
  [{ text: '✅ Real users — unlock', callback_data: `sb_clear_${cid}` }],
] });

// ctx: { db, chatId, msgId, send, edit, backKb }  → true = handled
async function handleFraudCallback(data, ctx) {
  const { db, chatId, msgId, send, edit, backKb } = ctx;
  const menu = { inline_keyboard: [
    [{ text: '💳 Shared Wallets', callback_data: 'fs_wallet' }, { text: '🧬 Referral Rings', callback_data: 'fs_ring' }],
    [{ text: '🌐 IP Clusters', callback_data: 'fs_ip' }, { text: '⚡ Fast Cash-out', callback_data: 'fs_fast' }],
    [{ text: '🎯 Claim Sync', callback_data: 'fs_sync' }, { text: '🧮 Impossible Earners', callback_data: 'fs_imp' }],
    [{ text: '🪤 Trap Hits', callback_data: 'fs_trap' }, { text: '🆕 Signup Bursts', callback_data: 'a_signups' }],
    [{ text: '◀️ Back to Menu', callback_data: 'a_menu' }],
  ] };
  if (data === 'a_fraud') {
    await edit(chatId, msgId, '🕵️ <b>Fraud Scans</b>\n\n💳 <b>Shared Wallets</b>: one wallet cashing out for several accounts.\n🧬 <b>Referral Rings</b>: a referrer whose friends are fake or from one IP.\n🌐 <b>IP Clusters</b>: many accounts signed up from one IP (also slowly, not only in a burst).\n⚡ <b>Fast Cash-out</b>: withdrew within 24h of signing up.\n🎯 <b>Claim Sync</b>: many accounts claiming a garden in the same 10 seconds (one script, many accounts).\n🧮 <b>Impossible Earners</b>: more garden claims than a human can make = exploit or script.\n🪤 <b>Trap Hits</b>: people who sent requests the real app can never send.\n🆕 <b>Signup Bursts</b>: many accounts created at once.\n\n<i>Nothing is blocked by these scans. You decide with the buttons.</i>', { reply_markup: menu });
    return true;
  }
  if (data === 'fs_ip') {
    await edit(chatId, msgId, '🌐 Scanning signup IPs of the last 7 days...');
    const rows = await scanIpClusters(db);
    await edit(chatId, msgId, `🌐 <b>IP Clusters</b> (last ${FS.IP_DAYS} days, ${FS.IP_MIN}+ accounts per IP)\n\n${rows.length ? `Found <b>${rows.length}</b> suspicious IP(s) ↓` : '🟢 No suspicious IP found.'}`, { reply_markup: menu });
    for (const r of rows) {
      const cid = await saveCluster(db, r.ids, 'ip');
      await send(chatId, `🌐 <b>IP</b> <code>${hx(r.ip)}</code> · <b>${r.n}</b> accounts\n💀 Never did anything: <b>${r.dead}/${r.n}</b> (${Math.round((100 * r.dead) / r.n)}%)\n🔗 Same referrer: <b>${r.refN}/${r.n}</b>${r.topRef ? ` (<code>${hx(r.topRef)}</code>)` : ''}\n\n<b>${r.verdict}</b>\n<i>Mobile carriers share one IP between many real people: open Members before you ban.</i>`, { reply_markup: clusterKb(cid, r.ids.length) });
    }
    return true;
  }
  if (data === 'fs_fast') {
    await edit(chatId, msgId, '⚡ Scanning withdrawals of the last 7 days...');
    const rows = await scanFastCashout(db);
    await edit(chatId, msgId, `⚡ <b>Fast Cash-out</b> (withdrew within ${FS.FAST_HOURS}h of signing up, last ${FS.FAST_DAYS} days)\n\n${rows.length ? `Found <b>${rows.length}</b> withdrawal(s) ↓` : '🟢 Nobody cashed out that fast.'}`, { reply_markup: menu });
    if (rows.length) {
      const ids = [...new Set(rows.map((r) => String(r.telegramId)))];
      const cid = await saveCluster(db, ids, 'fast');
      const lines = rows.slice(0, 15).map((r) => `• <code>${r.telegramId}</code>${r.u?.username ? ' @' + hx(r.u.username) : ''} · ${r.egAmount} 🌸 · <b>${r.ageH.toFixed(1)}h</b> after signup · ${r.status}${r.u?.referredBy ? ` · ref <code>${hx(r.u.referredBy)}</code>` : ''}`).join('\n');
      await send(chatId, `⚡ <b>${ids.length} account(s) cashed out within ${FS.FAST_HOURS}h of joining</b>\n\n${lines}${rows.length > 15 ? `\n… and ${rows.length - 15} more` : ''}\n\n<i>A real new user can do this too (garden 3 times + enough 🌸 is easy with referrals). Check Members, then Lock the bad ones.</i>`, { reply_markup: clusterKb(cid, ids.length) });
    }
    return true;
  }
  if (data === 'fs_sync') {
    await edit(chatId, msgId, '🎯 Scanning garden claim times of the last 24 hours...');
    const rows = await scanClaimSync(db);
    await edit(chatId, msgId, `🎯 <b>Claim Sync</b> (${FS.SYNC_MIN}+ accounts claiming inside the same ${FS.SYNC_BUCKET_MS / 1000}s, last ${FS.SYNC_HOURS}h)\n\n${rows.length ? `Found <b>${rows.length}</b> group(s) ↓` : '🟢 No synchronized claiming found.'}`, { reply_markup: menu });
    for (const r of rows) {
      const cid = await saveCluster(db, r.ids, 'sync');
      await send(chatId, `🎯 <b>${r.size} accounts claim gardens at the same moment</b>\n⏱ Up to <b>${r.maxN}</b> accounts inside one ${FS.SYNC_BUCKET_MS / 1000}s window · seen <b>${r.times}</b> time(s)\n\n<b>${r.size >= 25 || r.times >= 3 ? '🔴 Very likely one script driving many accounts.' : '🟡 Could be a push notification peak: open Members and check.'}</b>`, { reply_markup: clusterKb(cid, r.ids.length) });
    }
    return true;
  }
  if (data === 'fs_imp') {
    await edit(chatId, msgId, '🧮 Checking claim counts...');
    const rows = await scanImpossible(db);
    await edit(chatId, msgId, `🧮 <b>Impossible Earners</b>\n\n${rows.length ? `Found <b>${rows.length}</b> account(s) with more garden claims than possible ↓` : '🟢 Nobody has more garden claims than a human can make.'}`, { reply_markup: menu });
    if (rows.length) {
      const ids = rows.map((r) => String(r.telegramId));
      const cid = await saveCluster(db, ids, 'impossible');
      const lines = rows.map((r) => `• <code>${r.telegramId}</code>${r.username ? ' @' + hx(r.username) : ''} · <b>${r.gardenClaims}</b> claims in ${r.ageDays.toFixed(1)} days (max possible ~${Math.floor(r.maxClaims)}) · ${Math.round(r.egBalance || 0)} 🌸`).join('\n');
      await send(chatId, `🧮 <b>More claims than humanly possible</b>\n\n${lines}\n\n<b>🔴 A bug, a replay exploit or a script. Check each account before the next withdrawal.</b>`, { reply_markup: clusterKb(cid, ids.length) });
    }
    return true;
  }
  if (data === 'fs_trap') {
    await edit(chatId, msgId, '🪤 Reading trap log...');
    const t = await scanTrapHits(db);
    await edit(chatId, msgId, `🪤 <b>Trap Hits</b> (last ${FS.TRAP_DAYS} days)\n\nUsers who hit a trap: <b>${t.users.length}</b>${t.users.length === 8 ? '+' : ''}\nHoney-pot URL hits (scanners): <b>${t.honey}</b>\n\n<i>A trap = a request the real app can never send. 3 hits = account auto-locked.</i>`, { reply_markup: menu });
    if (t.users.length) {
      const ids = t.users.map((u) => String(u.telegramId));
      const cid = await saveCluster(db, ids, 'trap');
      const lines = t.users.map((u) => `${u.isBanned ? '🚫' : u.accountLocked ? '🔒' : '•'} <code>${u.telegramId}</code>${u.username ? ' @' + hx(u.username) : ''} · <b>${u.trapHits}</b> hit(s) · ${Math.round(u.egBalance || 0)} 🌸\n     ${(u.trapLog || []).slice(-3).map((x) => hx(x.k) + (x.d ? ` (${hx(x.d)})` : '')).join(' · ')}`).join('\n');
      await send(chatId, `🪤 <b>Latest trap hits</b>\n\n${lines}`, { reply_markup: clusterKb(cid, ids.length) });
    }
    return true;
  }
  if (data === 'fs_wallet') {
    await edit(chatId, msgId, '💳 Scanning withdrawal wallets of the last 30 days...');
    const rows = await scanSharedWallets(db);
    await edit(chatId, msgId, `💳 <b>Shared Wallets</b> (last ${FS.WALLET_DAYS} days)\n\n${rows.length ? `Found <b>${rows.length}</b> wallet(s) used by 2+ accounts ↓` : '🟢 No wallet is used by more than one account.'}`, { reply_markup: menu });
    for (const r of rows) {
      const ids = r.ids.map(String);
      const cid = await saveCluster(db, ids, 'wallet');
      await send(chatId, `💳 <b>One wallet, ${ids.length} accounts</b>\n📍 <code>${hx(r._id)}</code>\n💸 ${r.n} withdrawals · ${(r.usd || 0).toFixed(2)} GRAM total\n👤 ${ids.map((i) => `<code>${i}</code>`).join(', ')}\n\n<b>${ids.length >= 3 ? '🔴 Very likely one person with many accounts.' : '🟡 Could be family or friends: open Members and check.'}</b>`, { reply_markup: clusterKb(cid, ids.length) });
    }
    return true;
  }
  if (data === 'fs_ring') {
    await edit(chatId, msgId, '🧬 Scanning referrals of the last 7 days...');
    const rows = await scanReferralRings(db);
    await edit(chatId, msgId, `🧬 <b>Referral Rings</b> (last ${FS.RING_DAYS} days, ${FS.RING_MIN}+ friends)\n\n${rows.length ? `Found <b>${rows.length}</b> suspicious referrer(s) ↓` : '🟢 No suspicious referrer found.'}`, { reply_markup: menu });
    for (const r of rows) {
      const cid = await saveCluster(db, [r.referrer, ...r.ids], 'ring');
      await send(chatId, `🧬 <b>Referrer</b> <code>${hx(r.referrer)}</code> · <b>${r.n}</b> friends\n💀 Never did anything: <b>${r.dead}/${r.n}</b> (${Math.round((100 * r.dead) / r.n)}%)\n🌐 Same signup IP: <b>${r.ipN}/${r.n}</b>${r.topIp ? ` (<code>${hx(r.topIp)}</code>)` : ''}\n\n<b>${r.verdict}</b>\n<i>Lock/Ban below affects the referrer AND all ${r.n} friends.</i>`, { reply_markup: clusterKb(cid, r.ids.length + 1) });
    }
    return true;
  }
  return false;
     }
return { FS, scanSharedWallets, scanReferralRings, scanIpClusters, scanFastCashout, scanClaimSync, scanImpossible, scanTrapHits, handleFraudCallback };
})();

// ───── wdBurst ─────
export const M_wdBurst = (() => {
const {tgSend} = M_tg;
// FILE PATH: lib/wdBurst.js
// (GitHub repo te ei path e file ta rakhbe: lib/wdBurst.js)
//
// 🌊 WITHDRAW BURST detector.
// api/withdraw.js calls `await checkWithdrawBurst(db)` right after a new withdraw request is saved.
//
// Rule: BURST_MIN (5) withdraw requests back-to-back, where every request came within
// GAP_MS (2 minutes) of the previous one = a burst.
// On a burst:  1) one alert to the admin   2) 🚩 multiAccountFlag on every account in it
//
// SAFETY: this function NEVER throws (a failure here must not break a user's withdraw request),
// and the same burst is alerted only once (dedupe in the `adminAlerts` collection).

const CFG = {
  BURST_MIN: 5,              // how many requests in one chain make a burst
  GAP_MS: 2 * 60 * 1000,     // each request must be within 2 min of the previous one
  LOOKBACK_MS: 30 * 60 * 1000, // only the last 30 min of requests are looked at
  SCAN_LIMIT: 200,
  ALERT_TTL_DAYS: 7,         // dedupe records are removed after this
};

const hx = (t) => String(t == null ? '' : t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const DHAKA_MS = 6 * 60 * 60 * 1000;
const dhakaHms = (ms) => new Date(ms + DHAKA_MS).toISOString().slice(11, 19);

let alertIndexReady = false;

async function checkWithdrawBurst(db) {
  try {
    const since = new Date(Date.now() - CFG.LOOKBACK_MS);
    const rows = await db.collection('withdrawals')
      .find({ createdAt: { $gte: since } }, { projection: { telegramId: 1, createdAt: 1, egAmount: 1, address: 1 } })
      .sort({ createdAt: -1 })
      .limit(CFG.SCAN_LIMIT)
      .toArray();
    if (rows.length < CFG.BURST_MIN) return null;

    // newest → oldest: walk back while each gap is within GAP_MS
    const chain = [rows[0]];
    for (let i = 1; i < rows.length; i++) {
      const gap = new Date(chain[chain.length - 1].createdAt).getTime() - new Date(rows[i].createdAt).getTime();
      if (gap > CFG.GAP_MS) break;
      chain.push(rows[i]);
    }
    if (chain.length < CFG.BURST_MIN) return null;

    // the burst is identified by the OLDEST request in the chain, so it is alerted only once while it grows
    const oldest = chain[chain.length - 1];
    const burstKey = crypto.createHash('sha1').update(String(oldest._id)).digest('hex').slice(0, 16);

    const alerts = db.collection('adminAlerts');
    if (!alertIndexReady) {
      alertIndexReady = true;
      alerts.createIndex({ createdAt: 1 }, { expireAfterSeconds: CFG.ALERT_TTL_DAYS * 86400 }).catch(() => {});
    }
    const first = await alerts.updateOne(
      { _id: `wdburst_${burstKey}` },
      { $setOnInsert: { createdAt: new Date(), kind: 'withdraw_burst' } },
      { upsert: true }
    );
    const isNew = first.upsertedCount > 0;

    const ids = [...new Set(chain.map((r) => String(r.telegramId)))];
    // 🚩 flag everyone in the burst (every time the chain grows, so late joiners are flagged too)
    await db.collection('users').updateMany(
      { telegramId: { $in: ids }, multiAccountFlag: { $ne: true } },
      { $set: { multiAccountFlag: true, wdBurstFlag: true, wdBurstFlaggedAt: new Date() } }
    );

    if (!isNew) return { burst: true, size: chain.length, alerted: false };

    const adminId = process.env.ADMIN_ID;
    if (adminId) {
      const newest = new Date(chain[0].createdAt).getTime();
      const oldestT = new Date(oldest.createdAt).getTime();
      const addrs = new Set(chain.map((r) => r.address).filter(Boolean));
      const total = chain.reduce((s, r) => s + (r.egAmount || 0), 0);
      await tgSend(adminId,
        `🌊 <b>Withdraw Burst</b>\n\n` +
        `<b>${chain.length}</b> withdraw requests back-to-back (each within ${Math.round(CFG.GAP_MS / 60000)} min of the previous one)\n` +
        `🕒 ${dhakaHms(oldestT)} → ${dhakaHms(newest)} (BD time)\n` +
        `👥 ${ids.length} account(s) · 📍 ${addrs.size} different wallet(s)\n` +
        `💰 Total: <b>${total.toLocaleString()} 🌸</b>\n\n` +
        `🚩 These accounts were flagged.\n` +
        ids.slice(0, 10).map((x) => `• <code>${hx(x)}</code>`).join('\n') +
        (ids.length > 10 ? `\n… and ${ids.length - 10} more` : '')
      ).catch(() => {});
    }
    return { burst: true, size: chain.length, alerted: true };
  } catch (e) {
    console.error('checkWithdrawBurst failed:', e);
    return null;
  }
}
return { CFG, checkWithdrawBurst };
})();

export const { shieldIp, shieldUser } = M_shield;
export const { IP_SIGNUP_VELOCITY_THRESHOLD, checkDevice, claimDevice, claimDeviceForUser, getClientIp, getOwnerPublicInfo, recordSignupAndCheckVelocity, registryKey } = M_ipRegistry;
export const { alertIpSignupVelocity, checkReferralVelocity } = M_velocity;
export const { HUMAN, checkAnswer, humanNeeded, lockForHumanFail, makeChallenge } = M_humanCheck;
export const { AD_CLAIM_HISTORY_KEEP, detectBotPattern, lockForBotPattern } = M_botGuard;
export const { checkAndRecordFingerprint } = M_fingerprintCheck;
export const { handleSignupCallback } = M_signupBursts;
export const { handleFraudCallback } = M_fraudScans;
export const { checkWithdrawBurst } = M_wdBurst;

// ───── traps ─────
export const HONEYPOT_PATHS = ['admin', 'config', 'debug', 'mint', 'addbalance', 'setbalance', 'reward', 'claim'];
const DECOYS = ['reward', 'balance', 'egBalance', 'isAdmin', 'bypass', 'skipAd'];
export const decoyFieldsIn = (body) => DECOYS.filter((k) => body && Object.prototype.hasOwnProperty.call(body, k));
export async function trapHit(db, telegramId, kind, detail = '') {
  const at = new Date();
  try {
    await db.collection('trapEvents').insertOne({ telegramId, kind, detail, at });
    if (telegramId) await db.collection('users').updateOne({ telegramId }, { $inc: { trapHits: 1 }, $set: { lastTrapAt: at }, $push: { trapLog: { $each: [{ kind, detail, at }], $slice: -20 } } });
  } catch { /* logging must never break a request */ }
}
export const honeypotHit = (db, req, name, telegramId) => trapHit(db, telegramId, 'honeypot_url', name);
