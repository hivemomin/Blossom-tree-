import crypto from 'crypto';
import { MongoClient } from 'mongodb';

// ───── auth ─────
export const M_auth = (() => {

// FILE PATH: lib/auth.js
// (GitHub repo te ei path e file ta rakhbe: lib/auth.js)
// Telegram initData verification (ported from NEWTUBE lib/telegramAuth.js).
// Upgrades: (1) session expires after 24h (replay protection), (2) timing-safe compare.

const MAX_AUTH_AGE_SECONDS = 86400;

function verifyTelegramInit(initData) {
  try {
    if (!initData || typeof initData !== 'string' || !process.env.BOT_TOKEN) return null;
    const params = new URLSearchParams(initData);
    const hash = params.get('hash');
    if (!hash) return null;
    params.delete('hash');
    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join('\n');
    const secretKey = crypto.createHmac('sha256', 'WebAppData').update(process.env.BOT_TOKEN).digest();
    const expected = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
    const a = Buffer.from(expected), b = Buffer.from(hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

    const authDate = parseInt(params.get('auth_date'), 10);
    const age = Math.floor(Date.now() / 1000) - authDate;
    if (isNaN(authDate) || age > MAX_AUTH_AGE_SECONDS || age < -60) return null;

    return JSON.parse(params.get('user') || '{}');
  } catch {
    return null;
  }
}
return { verifyTelegramInit };
})();

// ───── cronAuth ─────
export const M_cronAuth = (() => {

// FILE PATH: lib/cronAuth.js
// (GitHub repo te ei path e file ta rakhbe: lib/cronAuth.js)
// Protects cron endpoints. Needs env CRON_SECRET (long random string). Fail-closed.
// Accepts header  Authorization: Bearer <CRON_SECRET>  or  ?secret=<CRON_SECRET>

function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function isCronAuthorized(req) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return false;
  const bearer = String(req.headers?.['authorization'] || '');
  const q = String(req.query?.secret || '');
  return safeEq(bearer, `Bearer ${secret}`) || safeEq(q, secret);
}
return { isCronAuthorized };
})();

// ───── tg ─────
export const M_tg = (() => {

// FILE PATH: lib/tg.js
// (GitHub repo te ei path e file ta rakhbe: lib/tg.js)
async function tgSend(chatId, text, extra = {}) {
  const r = await fetch(`https://api.telegram.org/bot${process.env.BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text, parse_mode: 'HTML', ...extra }),
  });
  return r.json();
}

// ── more Telegram helpers (ported from NEWTUBE lib/telegram.js) ─────────────
async function tgApi(method, params = {}) {
  const r = await fetch(`https://api.telegram.org/bot${process.env.BOT_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return r.json();
}

// Is this user a member of the channel/group? Used by Channel/Group Join tasks (the bot must be admin there).
async function memberStatus(userId, chat) {
  try {
    const r = await tgApi('getChatMember', { chat_id: chat, user_id: Number(userId) });
    if (!r?.ok) return { ok: false };
    return { ok: true, status: r.result?.status };
  } catch { return { ok: false }; }
}
async function isMember(userId, chat) {
  let r = await memberStatus(userId, chat);
  if (!r.ok) { await new Promise((x) => setTimeout(x, 500)); r = await memberStatus(userId, chat); } // one retry
  if (!r.ok) return false;                                                                           // fail closed
  return ['member', 'administrator', 'creator'].includes(r.status);
}

// Is OUR bot an admin of this channel/group? Checked before an API task is created (nobody pays for a task that can never be verified).
let __botId = null;
async function getBotId() {
  if (__botId) return __botId;
  try { const r = await tgApi('getMe', {}); if (r?.ok) __botId = r.result.id; } catch { /* ignore */ }
  return __botId;
}
async function checkBotAdmin(chat) {
  const botId = await getBotId();
  if (!botId) return { ok: false, error: 'server_error' };
  let r;
  try { r = await tgApi('getChatMember', { chat_id: chat, user_id: botId }); } catch { return { ok: false, error: 'server_error' }; }
  if (!r?.ok || !['administrator', 'creator'].includes(r.result?.status)) return { ok: false, error: 'bot_not_admin' };
  let title = null;
  try { const c = await tgApi('getChat', { chat_id: chat }); if (c?.ok) title = c.result?.title || null; } catch { /* ignore */ }
  return { ok: true, title };
}
return { tgSend, tgApi, isMember, checkBotAdmin };
})();

// ───── dateUtils ─────
export const M_dateUtils = (() => {

// FILE PATH: lib/dateUtils.js
//
// This file was missing from the repo — api/ads.js and api/withdraw.js both
// `import { bdTodayKey } from '../lib/dateUtils.js'`, but the file never
// existed. That makes those two serverless functions fail to load at all
// (Vercel can't resolve the import), which is why "Ads Earn" showed
// "Couldn't load ads" — every request to /api/ads was erroring before it
// ever reached the handler code. Withdraw's daily-ads-watched check
// (api/withdraw.js line ~17) was broken the same way.

// Returns today's date as YYYY-MM-DD in Bangladesh time (UTC+6), used as a
// per-day bucket key — e.g. user.adTasks[bdTodayKey()] — so daily limits
// reset at Bangladesh midnight regardless of the server's own timezone.
// Bangladesh has no daylight-saving shift, so a fixed +6h offset is exact.
function bdTodayKey(date = new Date()) {
  const bd = new Date(date.getTime() + 6 * 60 * 60 * 1000);
  return bd.toISOString().slice(0, 10); // "2026-07-31"
}
return { bdTodayKey };
})();

// ───── publicUser ─────
export const M_publicUser = (() => {

// FILE PATH: lib/publicUser.js
// What the APP is allowed to see of a user. /api/user used to send the WHOLE database document
// (fraud flags, signupIp, click history, trapLog ...): 3-5 KB per call, and internal data on the phone.
// Now only the fields the app really draws are sent (~0.4 KB). Smaller answers = less Render bandwidth.
// If you add a new field to the app UI that reads userData.xxx, add it here too.
function publicUser(u) {
  if (!u) return u;
  return {
    telegramId: u.telegramId,
    username: u.username || '',
    firstName: u.firstName || '',
    egBalance: u.egBalance || 0,
    referCode: u.referCode,
    totalReferred: u.totalReferred || 0,
    totalRefEarnedEG: u.totalRefEarnedEG || 0,
    loginBonus: u.loginBonus || null,
    gardenClaims: u.gardenClaims || 0,
    // the profile page needs only the NUMBER of finished tasks, not the whole completedTasks list
    tasksDone: u.tasksDoneTotal ?? (u.completedTasks || []).length,
    withdrawalsApproved: u.withdrawalsApproved || 0,
    createdAt: u.createdAt,
  };
}
return { publicUser };
})();

// ───── indexes ─────
export const M_indexes = (() => {

// FILE PATH: lib/indexes.js
// All database indexes in one place, including the TTL (auto-delete) ones. Ported from NEWTUBE's setup-indexes.
// Runs by itself in the background the first time the server connects (see lib/mongodb.js).
// createIndex is safe to run again and again: if the index already exists, MongoDB does nothing.
//
// TTL = MongoDB deletes the document by itself after the time. Keeps the free database small.
const DAY = 86400;
const MIN_WITHDRAW_EG = 3000; // same as api/withdraw.js

async function ensureAllIndexes(db) {
  const c = (name) => db.collection(name);
  const steps = [
    // ── users ──
    ['users.telegramId (unique)',        () => c('users').createIndex({ telegramId: 1 }, { unique: true })],
    ['users.referCode',                  () => c('users').createIndex({ referCode: 1 })],
    ['users.createdAt',                  () => c('users').createIndex({ createdAt: -1 })],
    // referral list (Invite tab): find by referrer, newest first, page by page. Without this index every open scans ALL users.
    ['users.referredBy+createdAt',       () => c('users').createIndex({ referredBy: 1, createdAt: -1, _id: -1 })],
    ['users.accountLocked (partial)',    () => c('users').createIndex({ accountLocked: 1 }, { partialFilterExpression: { accountLocked: true } })],
    ['users.multiAccountFlag (partial)', () => c('users').createIndex({ multiAccountFlag: 1 }, { partialFilterExpression: { multiAccountFlag: true } })],
    // banned users are deleted 60 days after the ban (the permanent bannedTelegramIds list keeps them from re-joining)
    ['users.bannedAt (TTL 60d, banned only)', () => c('users').createIndex({ bannedAt: 1 }, { expireAfterSeconds: 60 * DAY, partialFilterExpression: { isBanned: true } })],
    // dead accounts: 90 days without opening the app → deleted. Only accounts that could not withdraw anyway (balance under the minimum).
    ['users.lastActive (TTL 90d, balance < min withdraw)', () => c('users').createIndex({ lastActive: 1 }, { expireAfterSeconds: 90 * DAY, partialFilterExpression: { egBalance: { $lt: MIN_WITHDRAW_EG } } })],

    // ── withdrawals ──
    ['withdrawals.telegramId+createdAt', () => c('withdrawals').createIndex({ telegramId: 1, createdAt: -1 })],
    ['withdrawals.address',              () => c('withdrawals').createIndex({ address: 1 })],
    ['withdrawals.status+createdAt',     () => c('withdrawals').createIndex({ status: 1, createdAt: 1 })],
    ['withdrawals.processedAt (TTL 90d, rejected only)', () => c('withdrawals').createIndex({ processedAt: 1 }, { expireAfterSeconds: 90 * DAY, partialFilterExpression: { status: 'rejected' } })],

    // ── security data ──
    ['trapEvents.at (TTL 14d)',          () => c('trapEvents').createIndex({ at: 1 }, { expireAfterSeconds: 14 * DAY })],
    ['users.trapHits (partial)',         () => c('users').createIndex({ trapHits: 1 }, { partialFilterExpression: { trapHits: { $gt: 0 } } })],
    ['users.signupIp (partial)',         () => c('users').createIndex({ signupIp: 1 }, { partialFilterExpression: { signupIp: { $type: 'string' } } })],
    // one wallet = one account, enforced by the database itself (the check in api/withdraw.js alone can be beaten by two parallel requests)
    ['users.lockedWalletAddress (unique)', () => c('users').createIndex({ lockedWalletAddress: 1 }, { unique: true, partialFilterExpression: { lockedWalletAddress: { $type: 'string' } } })],
    ['fingerprints.lastSeenAt (TTL 180d)', () => c('fingerprints').createIndex({ lastSeenAt: 1 }, { expireAfterSeconds: 180 * DAY })],
    ['ipRegistry.lastSeenAt (TTL 120d)',   () => c('ipRegistry').createIndex({ lastSeenAt: 1 }, { expireAfterSeconds: 120 * DAY })],
    ['ipSignupVelocity.updatedAt (TTL 1d)', () => c('ipSignupVelocity').createIndex({ updatedAt: 1 }, { expireAfterSeconds: 1 * DAY })],

    // Adsgram S2S credits (api/ads.js + api/garden.js look up by user+network+unused): without this every ad claim scanned the collection
    ['adsgramS2S.telegramId+network+used+at', () => c('adsgramS2S').createIndex({ telegramId: 1, network: 1, used: 1, at: 1 })],

    // daily ads archive (written by lib/adCleanup.js): 1 tiny row per day+network. Kept 400 days, then removed by itself.
    ['adStatsDaily.archivedAt (TTL 400d)', () => c('adStatsDaily').createIndex({ archivedAt: 1 }, { expireAfterSeconds: 400 * DAY })],

    // ── promos / tasks / payments ──
    ['promos.code (unique)',             () => c('promos').createIndex({ code: 1 }, { unique: true })],
    ['promos.expiresAt (TTL)',           () => c('promos').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 })],
    ['tasks.id',                         () => c('tasks').createIndex({ id: 1 })],
    ['tasks.active+_id (task list pages)', () => c('tasks').createIndex({ active: 1, _id: -1 })],
    ['tasks.active+category+_id (task tabs)', () => c('tasks').createIndex({ active: 1, category: 1, _id: -1 })],
    ['tasks.completedAt (TTL 5d, user-created only)', () => c('tasks').createIndex({ completedAt: 1 }, { expireAfterSeconds: 5 * DAY, partialFilterExpression: { isUserCreated: true } })],
    ['tasks.createdBy+isUserCreated+createdAt', () => c('tasks').createIndex({ createdBy: 1, isUserCreated: 1, createdAt: -1 })],
    ['tasks.reviewStatus+createdAt',     () => c('tasks').createIndex({ reviewStatus: 1, createdAt: 1 })],
    ['taskCreateOrders.memo',            () => c('taskCreateOrders').createIndex({ memo: 1 })],
    ['taskCreateOrders.userId+status',   () => c('taskCreateOrders').createIndex({ userId: 1, status: 1 })],
    // expired orders can still be paid late for 7 days (api/payments.js), so they are deleted only after 30 days
    ['taskCreateOrders.expiredAt (TTL 30d, expired only)', () => c('taskCreateOrders').createIndex({ expiredAt: 1 }, { expireAfterSeconds: 30 * DAY, partialFilterExpression: { status: 'expired' } })],
  ];

  const results = [];
  for (const [name, fn] of steps) {
    try { await fn(); results.push({ index: name, ok: true }); }
    catch (e) { results.push({ index: name, ok: false, error: e.message }); }
  }
  // old ipSignupVelocity rows have no updatedAt, so the TTL above would never delete them: remove them once (they only hold 3-minute counters)
  try { await c('ipSignupVelocity').deleteMany({ updatedAt: { $exists: false } }); } catch (e) { /* not important */ }

  const failed = results.filter((r) => !r.ok);
  if (failed.length) console.error('ensureAllIndexes: some indexes failed:', failed);
  return results;
     }
return { ensureAllIndexes };
})();

// ───── mongodb ─────
export const M_mongodb = (() => {
const {ensureAllIndexes} = M_indexes;
// FILE PATH: lib/mongodb.js
// One shared MongoDB connection for the whole server. Every api/*.js file does:  import { getDb } from '../lib/mongodb.js';
// Needs the env var MONGODB_URI (Render -> Environment). Database name: tonedge

const DB_NAME = 'blossomtree';

let clientPromise = null;
let indexesStarted = false;

async function getDb() {
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is not set');
  if (!clientPromise) {
    const client = new MongoClient(process.env.MONGODB_URI, { maxPoolSize: 10, serverSelectionTimeoutMS: 8000, socketTimeoutMS: 30000 });
    clientPromise = client.connect().catch((err) => { clientPromise = null; throw err; }); // retry on next call if the first connect fails
  }
  const client = await clientPromise;
  const db = client.db(DB_NAME);
  if (!indexesStarted) {
    indexesStarted = true;
    ensureAllIndexes(db).catch((e) => console.error('ensureAllIndexes failed:', e.message)); // background, never blocks a request
  }
  return db;
}
return { getDb };
})();

// ───── settings ─────
export const M_settings = (() => {

// FILE PATH: lib/settings.js
// Settings the ADMIN can change from the Telegram admin panel (⚙️ Settings) — no code edit, no restart.
// Saved in MongoDB (collection "settings", one document _id "app"). If nothing is saved yet, DEFAULTS below are used.
// Cached for 15 seconds, so a change reaches every user within ~15 seconds.
const DEFAULTS = {
  egPerUsd: 50000,     // how many 🌸 = 1 GRAM
  feePercent: 10,      // withdraw fee (%)
  minWithdraw: 2000,   // minimum withdraw (🌸)
  gardenClaims: 3,       // garden claims needed since the last withdrawal
  tasks: 10,           // tasks needed (lifetime). 0 = off
  ads: 1,              // AdsGram ads needed inside the last `adsHours` hours. 0 = off
  adsHours: 24,
  ref2: 2,             // hidden rule: total referrals needed for the 2nd 15,000 🌸-step (0.30–0.60 GRAM at default rate)
  ref3: 5,             // …and for the 3rd step
  gardenRewards: [30, 50, 100, 200, 300, 500],   // 🌸 per claim for Garden 1..6
  popupSec: 120,       // popup ads (AdsGram interstitial): 0 = off, anything else = on. Timing is fixed in index.html
  adCfg: {},           // per-ad overrides set in the admin panel (📺 Ad Rewards): { network: { reward, limit } }. Empty = the numbers written in api/ads.js
};

// field → [label, min, max, integer?]  (also used by the admin panel to validate what the admin types)
const LIMITS = {
  egPerUsd: ['🌸 per 1 GRAM', 1000, 10000000, true],
  feePercent: ['Withdraw fee %', 0, 90, false],
  minWithdraw: ['Minimum withdraw (🌸)', 1, 100000000, true],
  gardenClaims: ['Garden claims required', 0, 100, true],
  tasks: ['Tasks required', 0, 1000, true],
  ads: ['AdsGram ads required', 0, 50, true],
  adsHours: ['Ads time window (hours)', 1, 720, true],
  popupSec: ['Popup ads (0 = off, 1 = on)', 0, 3600, true],
  ref2: ['Referrals needed (step 2)', 0, 1000, true],
  ref3: ['Referrals needed (step 3)', 0, 1000, true],
};
const GARDEN_REWARD_LIMIT = [0, 100000000];

let cache = null, cacheAt = 0;

function clean(raw) {
  const out = { ...DEFAULTS, gardenRewards: [...DEFAULTS.gardenRewards] };
  if (!raw || typeof raw !== 'object') return out;
  for (const k of Object.keys(LIMITS)) {
    const v = Number(raw[k]);
    const [, lo, hi, int] = LIMITS[k];
    if (Number.isFinite(v) && v >= lo && v <= hi) out[k] = int ? Math.floor(v) : v;
  }
  out.adCfg = {};
  if (raw.adCfg && typeof raw.adCfg === 'object') {
    for (const [net, v] of Object.entries(raw.adCfg)) {
      if (!/^[a-z0-9_]{3,40}$/.test(net) || !v || typeof v !== 'object') continue;
      const o = {};
      const rw = Number(v.reward), lm = Number(v.limit);
      if (Number.isFinite(rw) && rw >= 0 && rw <= 1000000) o.reward = Math.floor(rw);
      if (Number.isFinite(lm) && lm >= 0 && lm <= 1000) o.limit = Math.floor(lm);
      if (Object.keys(o).length) out.adCfg[net] = o;
    }
  }
  if (Array.isArray(raw.gardenRewards)) {
    out.gardenRewards = DEFAULTS.gardenRewards.map((d, i) => {
      const v = Number(raw.gardenRewards[i]);
      return Number.isFinite(v) && v >= GARDEN_REWARD_LIMIT[0] && v <= GARDEN_REWARD_LIMIT[1] ? Math.floor(v) : d;
    });
  }
  return out;
}

async function getCfg(db) {
  if (cache && Date.now() - cacheAt < 15000) return cache;
  try {
    const doc = await db.collection('settings').findOne({ _id: 'app' });
    cache = clean(doc);
  } catch (e) {
    console.error('settings read failed, using last/default:', e?.message || e);
    cache = cache || clean(null);
  }
  cacheAt = Date.now();
  return cache;
}

// field = one of LIMITS keys, or 'garden1'..'garden6'. Returns { ok, error?, cfg? }
async function setCfg(db, field, value) {
  const v = Number(value);
  if (!Number.isFinite(v)) return { ok: false, error: 'Please send a number.' };
  let $set;
  const m = /^garden([1-6])$/.exec(field);
  const am = /^ad:([a-z0-9_]{3,40}):(reward|limit)$/.exec(field);
  if (am) {   // ad reward / daily limit, e.g. "ad:adsun_reward:reward"
    const max = am[2] === 'reward' ? 1000000 : 1000;
    if (v < 0 || v > max) return { ok: false, error: `Allowed: 0 to ${max}.` };
    $set = { [`adCfg.${am[1]}.${am[2]}`]: Math.floor(v) };
  } else if (m) {
    if (v < GARDEN_REWARD_LIMIT[0] || v > GARDEN_REWARD_LIMIT[1]) return { ok: false, error: 'Number out of range.' };
    $set = { [`gardenRewards.${Number(m[1]) - 1}`]: Math.floor(v) };
    const cur = await db.collection('settings').findOne({ _id: 'app' }, { projection: { gardenRewards: 1 } });
    if (!cur || !Array.isArray(cur.gardenRewards)) $set = { gardenRewards: DEFAULTS.gardenRewards.map((d, i) => (i === Number(m[1]) - 1 ? Math.floor(v) : d)) };
  } else if (LIMITS[field]) {
    const [label, lo, hi, int] = LIMITS[field];
    if (v < lo || v > hi) return { ok: false, error: `${label}: allowed ${lo} to ${hi}.` };
    $set = { [field]: int ? Math.floor(v) : v };
  } else return { ok: false, error: 'Unknown setting.' };
  await db.collection('settings').updateOne({ _id: 'app' }, { $set }, { upsert: true });
  cache = null;
  return { ok: true, cfg: await getCfg(db) };
}

// ── 🖼 Popup poster (made in the admin panel → "🖼 Popup Poster") ─────────────
// One active poster: { pid, fileId, btnText, btnUrl, maxViews }. Stored in settings document _id "poster".
let pCache, pAt = 0;
async function getPoster(db) {
  if (pCache !== undefined && Date.now() - pAt < 15000) return pCache;
  try { pCache = (await db.collection('settings').findOne({ _id: 'poster' })) || null; }
  catch (e) { console.error('poster read failed:', e?.message || e); if (pCache === undefined) pCache = null; }
  pAt = Date.now();
  return pCache;
}
async function savePoster(db, doc) {
  await db.collection('settings').updateOne({ _id: 'poster' }, { $set: { ...doc, createdAt: new Date() } }, { upsert: true });
  pCache = undefined;
}
async function deletePoster(db) {
  await db.collection('settings').deleteOne({ _id: 'poster' });
  pCache = undefined;
}
return { DEFAULTS, LIMITS, GARDEN_REWARD_LIMIT, clean, getCfg, setCfg, getPoster, savePoster, deletePoster };
})();

// ───── wdSerial ─────
export const M_wdSerial = (() => {

// FILE PATH: lib/wdSerial.js
// Every withdrawal gets a running number: #01, #02 ... #99, #100 ... (one atomic counter, 1 tiny write per request).
// Shown to the admin, in the payment-proof channel and to the user, so you can count payouts per week / month.
const wdNo = (w) => (w && w.serial ? `#${String(w.serial).padStart(2, '0')}` : '');

async function nextWithdrawSerial(db) {
  const r = await db.collection('botSettings').findOneAndUpdate(
    { _id: 'withdrawSerial' },
    { $inc: { seq: 1 } },
    { upsert: true, returnDocument: 'after' }
  );
  return (r?.value || r)?.seq || null;
}
return { wdNo, nextWithdrawSerial };
})();

// ───── adCleanup ─────
export const M_adCleanup = (() => {
const {bdTodayKey} = M_dateUtils;
// FILE PATH: lib/adCleanup.js
// 🧹 15-DAY CLEAN SYSTEM for ads data.
//
// Where ads data lives:
//   1) users.adTasks.<YYYY-MM-DD>.<network> = how many ads a user watched that day (needed only for "today")
//   2) adsgramS2S credits  → real MongoDB TTL index, auto-deleted after 1 day (see api/ads.js + lib/indexes.js)
//   3) users.recentAdClaims / adsgramClaimTimes / gardenClaimTimes → capped arrays ($slice), cannot grow
//
// (1) is a key INSIDE the user document, and a MongoDB TTL index can only delete WHOLE documents. So this job does the same
// thing in two safe steps, once a day (called from api/cron.js → job=maintenance):
//   A) ARCHIVE: add up the days that are about to expire into adStatsDaily  (1 tiny row per day+network, kept 400 days)
//   B) PRUNE:   remove adTasks day-keys older than AD_KEEP_DAYS (15) from every user
// If A fails, B does NOT run (nothing is deleted before it is archived). Safe to run twice.

const AD_KEEP_DAYS = 15;      // the daily job keeps this many days
const AD_SAFETY_DAYS = 20;    // api/ads.js + api/garden.js prune at 20 days as a fallback if the daily job is not set up yet
const DAY_MS = 86400000;

const adCutoffKey = (days = AD_KEEP_DAYS) => bdTodayKey(new Date(Date.now() - days * DAY_MS)); // keys < this are expired

async function archiveAndPruneAds(db, days = AD_KEEP_DAYS) {
  const users = db.collection('users');
  const stats = db.collection('adStatsDaily');
  const cutoff = adCutoffKey(days);
  const hasStale = { $expr: { $gt: [{ $size: { $filter: { input: { $objectToArray: { $ifNull: ['$adTasks', {}] } }, cond: { $lt: ['$$this.k', cutoff] } } } }, 0] } };

  // A) ARCHIVE the expiring days (one row per day+network: how many ads, how many users)
  const rows = await users.aggregate([
    { $match: { adTasks: { $type: 'object' } } },
    { $project: { _id: 0, d: { $filter: { input: { $objectToArray: '$adTasks' }, cond: { $lt: ['$$this.k', cutoff] } } } } },
    { $unwind: '$d' },
    { $project: { day: '$d.k', nets: { $objectToArray: { $ifNull: ['$d.v', {}] } } } },
    { $unwind: '$nets' },
    { $group: { _id: { day: '$day', network: '$nets.k' }, ads: { $sum: '$nets.v' }, users: { $sum: 1 } } },
  ], { allowDiskUse: true }).toArray();

  if (rows.length) {
    await stats.bulkWrite(rows.map((r) => ({
      updateOne: {
        filter: { _id: `${r._id.day}|${r._id.network}` },
        // $max: running this twice (or after some users were already pruned) can never make an archived number smaller
        update: { $max: { ads: r.ads, users: r.users }, $set: { day: r._id.day, network: r._id.network, archivedAt: new Date() } },
        upsert: true,
      },
    })), { ordered: false });
  }

  // B) PRUNE: one pipeline update, only users that really have an old key (everyone else is not touched)
  const r = await users.updateMany(
    { adTasks: { $type: 'object' }, ...hasStale },
    [{ $set: { adTasks: { $arrayToObject: { $filter: { input: { $objectToArray: '$adTasks' }, cond: { $gte: ['$$this.k', cutoff] } } } } } }]
  );
  return { cutoff, archivedRows: rows.length, usersCleaned: r.modifiedCount };
}
return { AD_KEEP_DAYS, AD_SAFETY_DAYS, adCutoffKey, archiveAndPruneAds };
})();

// ───── banRegistry ─────
export const M_banRegistry = (() => {

// FILE PATH: lib/banRegistry.js
// (GitHub repo te ei path e file ta rakhbe: lib/banRegistry.js)
// Permanent ban list (ported from NEWTUBE). A tiny `bannedTelegramIds` collection that is
// checked before a NEW account is created, so a banned Telegram ID can never re-register.
async function markBanned(db, ids) {
  const list = ids.filter(Boolean).map(String);
  if (!list.length) return;
  const now = new Date();
  await db.collection('bannedTelegramIds').bulkWrite(
    list.map(id => ({ updateOne: { filter: { _id: id }, update: { $set: { bannedAt: now } }, upsert: true } }))
  );
}
async function markUnbanned(db, ids) {
  const list = ids.filter(Boolean).map(String);
  if (!list.length) return;
  await db.collection('bannedTelegramIds').deleteMany({ _id: { $in: list } });
}
async function isRegistryBanned(db, id) {
  return !!(await db.collection('bannedTelegramIds').findOne({ _id: String(id) }));
}
return { markBanned, markUnbanned, isRegistryBanned };
})();

export const { verifyTelegramInit } = M_auth;
export const { isCronAuthorized } = M_cronAuth;
export const { checkBotAdmin, isMember, tgApi, tgSend } = M_tg;
export const { bdTodayKey } = M_dateUtils;
export const { publicUser } = M_publicUser;
export const { ensureAllIndexes } = M_indexes;
export const { getDb } = M_mongodb;
export const { LIMITS, deletePoster, getCfg, getPoster, savePoster, setCfg } = M_settings;
export const { nextWithdrawSerial, wdNo } = M_wdSerial;
export const { AD_SAFETY_DAYS } = M_adCleanup;
export const { isRegistryBanned, markBanned, markUnbanned } = M_banRegistry;
