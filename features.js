import { BSON } from 'mongodb';
import zlib from 'zlib';

// ───── cycleStats ─────
export const M_cycleStats = (() => {

// FILE PATH: lib/cycleStats.js
// 📊 CYCLE REPORT ("since last withdraw" counters) — ported from NEWTUBE.
//
// Every time a user earns 🌸 (garden claim, ad, task, login bonus, promo, referral ...) a small counter on users.cy goes up.
// The admin sees it in the User Lookup panel and on every withdraw request: "since the last withdraw this user got X from Y".
// When a withdrawal is APPROVED the counters are copied into the withdrawal doc (snapshot) and users.cy is cleared.
//
// users.cy shape (all optional):  { since: Date, <key>N: <how many times>, <key>W: <how much 🌸> }   e.g. gardenN / gardenW, taskN / taskW
//   • In an update:  $inc: { ...cyInc('garden', 30) }   +   $min: cyMin()
//
// ⚠ cyMin() uses $min on 'cy.since': a missing field always counts as "smaller", so it is only set the first time in a cycle.

const BD_MS = 6 * 3600 * 1000;
const pad = (n) => String(n).padStart(2, '0');
// Bangladesh time (UTC+6), same as the rest of the app
function fmtBDDate(d) {
  if (!d) return '—';
  const x = new Date(new Date(d).getTime() + BD_MS);
  return `${x.getUTCFullYear()}-${pad(x.getUTCMonth() + 1)}-${pad(x.getUTCDate())}`;
}
function fmtBDDateTime(d) {
  if (!d) return '—';
  const x = new Date(new Date(d).getTime() + BD_MS);
  return `${fmtBDDate(d)} ${pad(x.getUTCHours())}:${pad(x.getUTCMinutes())}`;
}

// key -> label shown to the admin. Unknown keys fall back to the raw key, so a new source never breaks the report.
const LABELS = {
  garden: '🌸 Garden claims',
  gigapub: '🎬 GigaPub', adsgram_init: '📺 AdsGram',
  daily_gigapub: '🎬 Daily GigaPub', daily_adsgram: '📺 Daily Adsgram', daily_adsgram_task: '📋 Adsgram Task',
  task: '✅ Tasks', login: '📅 Login bonus', promo: '🎟 Promo', adminGift: '💰 Admin gift',
  refJoin: '👥 Referral joins', refStep: '🪜 Referral steps', refMilestone: '🏆 Ref milestones', refCommission: '💸 Ref commission',
};
const ORDER = Object.keys(LABELS);
const label = (k) => LABELS[k] || k;
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const fmt = (n) => Math.round(num(n) * 100) / 100;
const isCountKey = (k) => /N$/.test(k) && k.length > 1;
const esc = (v) => String(v ?? '').replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

function cyInc(key, amount = 0) { return { [`cy.${key}N`]: 1, [`cy.${key}W`]: num(amount) }; }
function cyMin() { return { 'cy.since': new Date() }; }

function rowsFrom(cy = {}) {
  const rows = [];
  for (const k of Object.keys(cy)) {
    if (!isCountKey(k)) continue;
    const key = k.slice(0, -1);
    const n = num(cy[k]), w = num(cy[`${key}W`]);
    if (n <= 0 && w <= 0) continue;
    rows.push({ key, label: label(key), n, w });
  }
  rows.sort((a, b) => {
    const ia = ORDER.indexOf(a.key), ib = ORDER.indexOf(b.key);
    return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib) || b.w - a.w;
  });
  return rows;
}

// report for one user — never throws (a report problem must not break a withdraw / admin screen)
async function buildCycleReport(db, user) {
  const cy = (user && user.cy) || {};
  const rows = rowsFrom(cy);
  let lastWithdrawAt = null;
  try {
    if (db && user?.telegramId !== undefined) {
      const last = await db.collection('withdrawals').find({ telegramId: String(user.telegramId) }, { projection: { createdAt: 1 } }).sort({ createdAt: -1 }).limit(1).toArray();
      lastWithdrawAt = last[0]?.createdAt || null;
    }
  } catch { /* ignore */ }
  return { since: cy.since || null, lastWithdrawAt, rows, totalN: rows.reduce((a, r) => a + r.n, 0), totalW: rows.reduce((a, r) => a + r.w, 0) };
}

const sinceText = (rep) => rep.since ? fmtBDDateTime(rep.since) : (rep.lastWithdrawAt ? `${fmtBDDateTime(rep.lastWithdrawAt)} (last withdraw)` : 'start');

// short block (withdraw request + user lookup)
function renderCycleShort(rep) {
  if (!rep || !rep.rows.length) return '📊 <b>Since last withdraw:</b> no counted earnings yet';
  const top = rep.rows.slice(0, 8).map((r) => `   ${r.label}: <b>${r.n}</b> · ${fmt(r.w)} 🌸`).join('\n');
  return `📊 <b>Since last withdraw</b> (from ${sinceText(rep)})\n${top}\n   Σ <b>${rep.totalN}</b> actions · <b>${fmt(rep.totalW)}</b> 🌸`;
}

// full screen (📊 Cycle Report button)
function renderCycleFull(user, rep) {
  const head = `📊 <b>Cycle Report</b>\nUser: <code>${user?.telegramId}</code> · ${esc(user?.firstName || '')}\n` +
    `Cycle start: <b>${rep ? sinceText(rep) : 'start'}</b>\nBalance now: <b>${fmt(user?.egBalance)} 🌸</b>\n\n`;
  if (!rep || !rep.rows.length) return head + 'No counted earnings yet (new cycle, or earned before the counters were added).';
  const lines = rep.rows.map((r) => `${r.label}: <b>${r.n}</b> × · <b>${fmt(r.w)}</b> 🌸`).join('\n');
  return head + lines + `\n\nΣ Total: <b>${rep.totalN}</b> actions · <b>${fmt(rep.totalW)}</b> 🌸`;
}

// compact snapshot copied into the withdrawal doc (right before `cy` is reset)
function makeCycleSnapshot(rep) {
  const rows = (rep && rep.rows) || [];
  return {
    cy: rows.reduce((o, r) => { o[r.key] = { n: r.n, w: fmt(r.w) }; return o; }, {}),
    cySince: (rep && rep.since) || null,
    cyTotalN: (rep && rep.totalN) || 0,
    cyTotalW: fmt(rep && rep.totalW),
  };
}

// one line for 💸 Withdraw History
function renderCycleSnapshotLine(cycle) {
  const cy = cycle?.cy || {};
  const parts = Object.keys(cy)
    .sort((a, b) => (ORDER.indexOf(a) < 0 ? 999 : ORDER.indexOf(a)) - (ORDER.indexOf(b) < 0 ? 999 : ORDER.indexOf(b)))
    .map((k) => `${label(k)} ${cy[k].n}×(${cy[k].w})`);
  return parts.length ? `📋 that cycle: ${parts.join(' · ')} → Σ ${cycle.cyTotalW || 0} 🌸` : '📋 that cycle: no counted earnings';
}
return { fmtBDDate, fmtBDDateTime, cyInc, cyMin, buildCycleReport, renderCycleShort, renderCycleFull, makeCycleSnapshot, renderCycleSnapshotLine };
})();

// ───── refReward ─────
export const M_refReward = (() => {
const {cyInc, cyMin} = M_cycleStats;
// FILE PATH: lib/refReward.js
// NEW REFERRAL SYSTEM (replaces the old signup / first-claim / 15% rules)
//
//  1st generation (the people YOU invited) -> milestone rewards paid to you, each ONCE per friend:
//     join                      +50 🌸   (paid at signup in api/user.js)
//     10 tasks completed        +200
//     3 garden claims in one day  +200
//     10 Adsgram tasks          +250
//     5 gardens unlocked          +500      (Garden 1 is free and counts)
//  (No 2nd generation: friends of your friends pay nothing. Only the direct referrer earns.)
//
// CPU / DB safety: refCheck() works only on the user document the caller ALREADY has (the result of its own update),
// so a normal event costs 0 extra DB calls. DB is touched only when a milestone is newly reached:
// 1 write on the friend (flags) + 1 write on the referrer (🌸). Once all 5 are done, refProg.done stops every check.

const REF = { join: 50, tasks: 200, garden3: 200, ads: 250, unlock: 500 };
const GEN1_PCT = 0.15; // % of a direct friend's approved withdrawal paid to you

// REFERRAL MILESTONES (bonus for the referrer): n = ACTIVE friends needed, reward = 🌸. A friend is "active" after their first garden claim.
// Total if all 10 are reached: 14,500 🌸. To change, edit this list only (keep n rising).
const MILESTONES = [
  { n: 1, reward: 100 }, { n: 3, reward: 150 }, { n: 5, reward: 250 }, { n: 10, reward: 400 }, { n: 20, reward: 600 },
  { n: 35, reward: 900 }, { n: 50, reward: 1400 }, { n: 75, reward: 2200 }, { n: 100, reward: 3500 }, { n: 150, reward: 5000 },
];

// A friend just became ACTIVE (first garden claim): count it once on the referrer, pay the milestone if one is reached.
// DB cost: once per friend in a lifetime = 1 flag write (friend) + 1 counter write (referrer) + 1 payout write only on a milestone.
async function refActive(db, u) {
  const users = db.collection('users');
  const flag = await users.findOneAndUpdate(
    { telegramId: u.telegramId, 'refProg.active': { $ne: true } },
    { $set: { 'refProg.active': true } }
  );
  if (!(flag?.value || (flag && flag._id))) return;
  const r = await users.findOneAndUpdate(
    { telegramId: u.referredBy, isBanned: { $ne: true }, accountLocked: { $ne: true } },
    { $inc: { activeReferrals: 1 } },
    { returnDocument: 'after' }
  );
  const ref = r?.value || r;
  if (!ref || !ref._id) return;
  const paid = ref.refMsPaid || 0;
  let idx = 0;
  while (idx < MILESTONES.length && (ref.activeReferrals || 0) >= MILESTONES[idx].n) idx++;
  if (idx <= paid) return;
  const reward = MILESTONES.slice(paid, idx).reduce((s, m) => s + m.reward, 0);
  // refMsPaid in the filter makes the payout atomic: a double event can never pay the same milestone twice
  await users.updateOne(
    { telegramId: ref.telegramId, refMsPaid: paid === 0 ? { $in: [0, null] } : paid },
    { $inc: { egBalance: reward, totalRefEarnedEG: reward, 'refStats.ms.n': idx - paid, 'refStats.ms.mm': reward, ...cyInc('refMilestone', reward) }, $min: cyMin(), $set: { refMsPaid: idx } }
  );
}
const NEED = { tasks: 10, garden3: 3, ads: 10, unlock: 5 };

const BD_MS = 6 * 3600 * 1000; // Bangladesh day (UTC+6), same as lib/dateUtils.js
const gardenClaimsToday = (u) => {
  const day = Math.floor((Date.now() + BD_MS) / 86400000);
  let n = 0;
  for (const t of u.gardenClaimTimes || []) if (Math.floor((Number(t) + BD_MS) / 86400000) === day) n++;
  return n;
};
const unlockedGardens = (u) => (u.garden2?.slots || []).reduce((n, s) => n + (s?.unlocked ? 1 : 0), 0);

// u = the friend's user document AFTER the event (tasks / ads / garden claim / garden unlock)
async function refCheck(db, u) {
  try {
    const p = u?.refProg;                       // only friends who joined under the new system have refProg
    if (!p || !u.referredBy || u.accountLocked || u.isBanned) return;   // fake / locked friends never pay the referrer
    if (!p.active && (u.gardenClaims || 0) >= 1) await refActive(db, u);   // milestone system: friend became active
    if (p.done) return;
    const hit = [];
    if (!p.tasks && (u.tasksDoneTotal || 0) >= NEED.tasks) hit.push('tasks');
    if (!p.garden3 && gardenClaimsToday(u) >= NEED.garden3) hit.push('garden3');
    if (!p.ads && (u.adsgramTaskTotal || 0) >= NEED.ads) hit.push('ads');
    if (!p.unlock && unlockedGardens(u) >= NEED.unlock) hit.push('unlock');
    if (!hit.length) return;                    // nothing new: zero DB calls

    const users = db.collection('users');
    const total = hit.reduce((s, m) => s + REF[m], 0);
    const set = {};
    for (const m of hit) set[`refProg.${m}`] = true;
    const allDone = ['tasks', 'garden3', 'ads', 'unlock'].every((m) => p[m] || hit.includes(m));
    if (allDone) set['refProg.done'] = true;

    // flip the flags first (atomic, so a double event can never pay twice), then pay
    const flag = await users.findOneAndUpdate(
      { telegramId: u.telegramId, $and: hit.map((m) => ({ [`refProg.${m}`]: { $ne: true } })) },
      { $set: set, $inc: { refBonusGenerated: total } }
    );
    if (!(flag?.value || (flag && flag._id))) return;
    const inc = { egBalance: total, totalRefEarnedEG: total, ...cyInc('refStep', total) };
    for (const m of hit) { inc[`refStats.${m}.n`] = 1; inc[`refStats.${m}.mm`] = REF[m]; }   // Invite page: friends done + 🌸 per step
    await users.updateOne(
      { telegramId: u.referredBy, isBanned: { $ne: true }, accountLocked: { $ne: true } },
      { $inc: inc, $min: cyMin() }
    );
  } catch (e) { console.error('refCheck failed:', e); }
}
return { REF, GEN1_PCT, MILESTONES, refCheck };
})();

// ───── wdInfo ─────
export const M_wdInfo = (() => {

// FILE PATH: lib/wdInfo.js
// Two facts the admin wants on every withdrawal card: WHEN the user joined and HOW MUCH he was already paid in total.
// One query for the joined dates + one grouped query for the paid totals, for a whole page of cards at once (no query per card).
const BD = 6 * 3600 * 1000;
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n) => String(n).padStart(2, '0');
// Full Bangladesh time (UTC+6), 12-hour clock, e.g. "13 Nov 2026, 07:12:54 PM"  (never uses the server's own timezone)
const fmtBDFull = (d) => {
  if (!d) return 'unknown';
  const x = new Date(new Date(d).getTime() + BD);
  if (isNaN(x.getTime())) return 'unknown';
  const h = x.getUTCHours(), h12 = h % 12 || 12;
  return `${x.getUTCDate()} ${MON[x.getUTCMonth()]} ${x.getUTCFullYear()}, ${p2(h12)}:${p2(x.getUTCMinutes())}:${p2(x.getUTCSeconds())} ${h < 12 ? 'AM' : 'PM'}`;
};
const fmtDate = (d) => { const x = new Date(new Date(d).getTime() + BD); return `${x.getUTCDate()} ${MON[x.getUTCMonth()]} ${x.getUTCFullYear()}`; };

// ids: array of telegramId strings  ->  Map(telegramId -> { joinedAt, n, usd, mm })
async function loadWdInfo(db, ids) {
  const list = [...new Set(ids.map(String))];
  const map = new Map(list.map((id) => [id, { joinedAt: null, n: 0, usd: 0, mm: 0, refs: 0, refsReal: 0, refsActive: 0 }]));
  if (!list.length) return map;
  try {
    const us = await db.collection('users').find({ telegramId: { $in: list } }, { projection: { telegramId: 1, createdAt: 1, totalReferred: 1, activeReferrals: 1 } }).toArray();
    for (const u of us) { const m = map.get(String(u.telegramId)); if (m) { m.joinedAt = u.createdAt || null; m.refs = u.totalReferred || 0; m.refsActive = u.activeReferrals || 0; } }
    // real count straight from the users collection (the stored counter can be stale / reset), whole page in one grouped query
    const rc = await db.collection('users').aggregate([
      { $match: { referredBy: { $in: list } } },
      { $group: { _id: '$referredBy', n: { $sum: 1 } } },
    ]).toArray();
    for (const r of rc) { const m = map.get(String(r._id)); if (m) m.refsReal = r.n; }
    const paid = await db.collection('withdrawals').aggregate([
      { $match: { telegramId: { $in: list }, status: 'approved' } },
      { $group: { _id: '$telegramId', n: { $sum: 1 }, usd: { $sum: '$gramAmount' }, mm: { $sum: '$egAmount' } } },
    ]).toArray();
    for (const p of paid) { const m = map.get(String(p._id)); if (m) { m.n = p.n; m.usd = p.usd || 0; m.mm = p.mm || 0; } }
  } catch (e) { console.error('loadWdInfo failed:', e.message); }
  return map;
}

// two lines for the card (HTML)
function renderWdInfo(info) {
  const i = info || { joinedAt: null, n: 0, usd: 0, mm: 0, refs: 0, refsReal: 0, refsActive: 0 };
  const joined = i.joinedAt
    ? `${fmtDate(i.joinedAt)} (${Math.max(0, Math.floor((Date.now() - new Date(i.joinedAt).getTime()) / 86400000))} days ago)`
    : 'unknown';
  const paid = i.n ? `<b>${i.n}</b> time${i.n === 1 ? '' : 's'} · <b>${i.usd.toFixed(2)} GRAM</b> (${Math.round(i.mm).toLocaleString()} 🌸)` : '<b>none yet</b> (first withdrawal)';
  const refTotal = Math.max(i.refs || 0, i.refsReal || 0); // never show less than the real number of invited users
  const refs = `<b>${refTotal}</b> total${i.refsActive ? ` · ${i.refsActive} active` : ''}`;
  return `📆 Joined: <b>${joined}</b>\n👥 Total refer: ${refs}\n💸 Total withdrawn (paid): ${paid}\n`;
}
return { fmtBDFull, loadWdInfo, renderWdInfo };
})();

// ───── backup ─────
export const M_backup = (() => {

// FILE PATH: lib/backup.js
// 💾 DAILY BACKUP → sent to the admin's Telegram as one small .ndjson.gz file.
// Why Telegram: the free Atlas cluster (M0) has NO backups, and Render's free disk is wiped on every restart.
// Telegram keeps the file for free, forever, outside both. Restore with:  node api/scripts/restore-backup.js <file>
//
// Only data that CANNOT be re-created is saved (money, wallets, referrals, withdrawals, tasks, promos, bans, ad stats).
// Throw-away data (fraud traps, IP/device registry, S2S credits, order counters) is NOT saved: it expires by TTL anyway.
// User rows keep ~20 small fields (not the whole document) so the file stays tiny: ~0.5 KB per user before gzip.
const { EJSON } = BSON;

const USER_FIELDS = ['telegramId', 'username', 'firstName', 'egBalance', 'referCode', 'referredBy', 'totalReferred', 'totalRefEarned', 'totalRefEarnedEG',
  'lockedWalletAddress', 'garden2', 'gardenClaims', 'totalAdsWatched', 'tasksDoneTotal', 'adsgramTaskTotal', 'withdrawalsApproved', 'totalWithdrawnMM',
  'loginBonus', 'isBanned', 'bannedAt', 'accountLocked', 'createdAt', 'lastActive'];
const userProjection = { _id: 0, ...Object.fromEntries(USER_FIELDS.map((f) => [f, 1])) };  // users are matched by telegramId on restore

const PLAN = [
  { c: 'users',             q: {}, p: userProjection },
  { c: 'withdrawals',       q: {} },
  { c: 'tasks',             q: { isUserCreated: { $ne: true } } },   // admin tasks only (user-made tasks delete themselves after 5 days)
  { c: 'promos',            q: {} },
  { c: 'bannedTelegramIds', q: {} },
  { c: 'adStatsDaily',      q: {} },
  { c: 'botSettings',       q: { _id: { $ne: 'dailyNotify' } } },
];
const MAX_FILE_MB = 45;   // Telegram bots can send files up to 50 MB

async function buildBackup(db) {
  const gz = zlib.createGzip({ level: 6 });
  const chunks = []; let bytes = 0;
  gz.on('data', (b) => { chunks.push(b); bytes += b.length; });
  const done = new Promise((res, rej) => { gz.on('end', res); gz.on('error', rej); });
  const counts = {};
  for (const { c, q, p } of PLAN) {
    let n = 0;
    try {
      const cur = db.collection(c).find(q, p ? { projection: p } : {}).batchSize(500);
      for await (const doc of cur) {
        if (!gz.write(EJSON.stringify({ c, d: doc }, { relaxed: false }) + '\n')) await new Promise((r) => gz.once('drain', r));
        n++;
      }
    } catch (e) { counts[c] = `ERR ${String(e.message).slice(0, 40)}`; continue; }
    counts[c] = n;
  }
  gz.end(); await done;
  return { buf: Buffer.concat(chunks), counts };
}

async function sendBackupToTelegram(buf, counts) {
  const chatId = process.env.ADMIN_ID;
  if (!chatId || !process.env.BOT_TOKEN) throw new Error('ADMIN_ID / BOT_TOKEN missing');
  const mb = buf.length / 1048576;
  if (mb > MAX_FILE_MB) throw new Error(`backup is ${mb.toFixed(1)} MB (> ${MAX_FILE_MB} MB Telegram limit)`);
  const day = new Date(Date.now() + 6 * 3600000).toISOString().slice(0, 10);
  const form = new FormData();
  form.append('chat_id', String(chatId));
  form.append('caption', `💾 Backup ${day} · ${mb.toFixed(2)} MB\n` + Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(' · '));
  form.append('disable_notification', 'true');
  form.append('document', new Blob([buf], { type: 'application/gzip' }), `gef-backup-${day}.ndjson.gz`);
  const r = await fetch(`https://api.telegram.org/bot${process.env.BOT_TOKEN}/sendDocument`, { method: 'POST', body: form });
  const j = await r.json();
  if (!j.ok) throw new Error(`telegram: ${j.description || r.status}`);
  return { mb: Number(mb.toFixed(2)) };
}

async function runBackup(db) {
  const { buf, counts } = await buildBackup(db);
  const sent = await sendBackupToTelegram(buf, counts);
  return { ...sent, counts };
}
return { MAX_FILE_MB, buildBackup, sendBackupToTelegram, runBackup };
})();

// ───── dbHealth ─────
export const M_dbHealth = (() => {

// FILE PATH: lib/dbHealth.js
// 🗄 Database Health (admin bot): shows how full the free MongoDB (512 MB) is and PROVES whether the TTL auto-delete works.
// "Overdue" = documents that should already have been deleted by their TTL index. If that number is not 0 the TTL is NOT working.
// 🔧 Fix = repairs the TTL indexes only (never touches your data directly). Keep TTL_SPECS in sync with lib/indexes.js.
const DAY = 86400;
const MIN_WITHDRAW_EG = 3000;
const FREE_LIMIT_MB = 512;

// col, key (the date field), secs (expireAfterSeconds), partial (partialFilterExpression), overdue (query for documents that must be gone)
const TTL_SPECS = [
  { col: 'users', key: 'bannedAt', secs: 60 * DAY, partial: { isBanned: true }, label: 'banned users (60d)',
    overdue: (t) => ({ isBanned: true, bannedAt: { $lt: t(60 * DAY) } }) },
  { col: 'users', key: 'lastActive', secs: 90 * DAY, partial: { egBalance: { $lt: MIN_WITHDRAW_EG } }, label: 'inactive small accounts (90d)',
    overdue: (t) => ({ egBalance: { $lt: MIN_WITHDRAW_EG }, lastActive: { $lt: t(90 * DAY) } }) },
  { col: 'withdrawals', key: 'processedAt', secs: 90 * DAY, partial: { status: 'rejected' }, label: 'rejected withdrawals (90d)',
    overdue: (t) => ({ status: 'rejected', processedAt: { $lt: t(90 * DAY) } }) },
  { col: 'fingerprints', key: 'lastSeenAt', secs: 180 * DAY, label: 'device fingerprints (180d)', overdue: (t) => ({ lastSeenAt: { $lt: t(180 * DAY) } }) },
  { col: 'ipRegistry', key: 'lastSeenAt', secs: 120 * DAY, label: 'IP registry (120d)', overdue: (t) => ({ lastSeenAt: { $lt: t(120 * DAY) } }) },
  { col: 'ipSignupVelocity', key: 'updatedAt', secs: 1 * DAY, label: 'IP signup counters (1d)', overdue: (t) => ({ updatedAt: { $lt: t(1 * DAY) } }) },
  { col: 'promos', key: 'expiresAt', secs: 0, label: 'expired promo codes', overdue: (t) => ({ expiresAt: { $lt: t(0) } }) },
  { col: 'tasks', key: 'completedAt', secs: 5 * DAY, partial: { isUserCreated: true }, label: 'finished user tasks (5d)',
    overdue: (t) => ({ isUserCreated: true, completedAt: { $lt: t(5 * DAY) } }) },
  { col: 'taskCreateOrders', key: 'expiredAt', secs: 30 * DAY, partial: { status: 'expired' }, label: 'expired payment orders (30d)',
    overdue: (t) => ({ status: 'expired', expiredAt: { $lt: t(30 * DAY) } }) },
  { col: 'adsgramS2S', key: 'at', secs: 1 * DAY, label: 'Adsgram S2S credits (1d)', lazy: true, overdue: (t) => ({ at: { $lt: t(1 * DAY) } }) },
  { col: 'adStatsDaily', key: 'archivedAt', secs: 400 * DAY, label: 'ads daily archive (400d)', lazy: true, overdue: (t) => ({ archivedAt: { $lt: t(400 * DAY) } }) },
  { col: 'adminClusters', key: 'createdAt', secs: 7 * DAY, label: 'saved burst lists (7d)', lazy: true, overdue: (t) => ({ createdAt: { $lt: t(7 * DAY) } }) },
];

const same = (a, b) => JSON.stringify(a || null) === JSON.stringify(b || null);

// pure: what is the state of ONE TTL index?  → 'ok' | 'missing' | 'no_ttl' | 'wrong'
function judgeIndex(spec, indexes) {
  const ix = (indexes || []).find((i) => Object.keys(i.key || {}).length === 1 && i.key[spec.key] === 1);
  if (!ix) return { state: 'missing' };
  if (ix.expireAfterSeconds == null) return { state: 'no_ttl', name: ix.name };
  if (ix.expireAfterSeconds !== spec.secs || !same(ix.partialFilterExpression, spec.partial)) return { state: 'wrong', name: ix.name, has: ix.expireAfterSeconds };
  return { state: 'ok', name: ix.name };
}

const mb = (n) => (n / 1048576);
const fmtMb = (n) => (mb(n) >= 10 ? mb(n).toFixed(0) : mb(n).toFixed(1)) + ' MB';

async function dbHealthReport(db) {
  const now = Date.now();
  const t = (secs) => new Date(now - secs * 1000 - 2 * 3600 * 1000);   // 2 hours of grace for MongoDB's 60-second TTL sweeper
  const lines = [];
  let bad = 0;

  // storage
  let used = 0;
  try {
    const st = await db.command({ dbStats: 1 });
    used = (st.storageSize || 0) + (st.indexSize || 0);
    const pct = Math.round((100 * mb(used)) / FREE_LIMIT_MB);
    lines.push(`💾 <b>Storage:</b> ${fmtMb(used)} of ${FREE_LIMIT_MB} MB (<b>${pct}%</b>) ${pct >= 80 ? '🔴' : pct >= 50 ? '🟡' : '🟢'}\n<i>data ${fmtMb(st.storageSize || 0)} · indexes ${fmtMb(st.indexSize || 0)}</i>`);
  } catch (e) { lines.push('💾 Storage: could not read (' + String(e.message).slice(0, 60) + ')'); }

  // biggest collections
  const names = [...new Set(['users', 'withdrawals', 'tasks', 'adsgramS2S', 'adStatsDaily', 'ipRegistry', 'fingerprints', 'adminClusters', 'taskCreateOrders', 'promos', 'bannedTelegramIds', 'ipSignupVelocity', 'botSettings'])];
  const sizes = [];
  for (const n of names) {
    try { const s = await db.command({ collStats: n }); sizes.push({ n, size: (s.storageSize || 0) + (s.totalIndexSize || 0), count: s.count || 0 }); } catch { /* collection does not exist yet */ }
  }
  sizes.sort((a, b) => b.size - a.size);
  if (sizes.length) lines.push('📚 <b>Biggest:</b>\n' + sizes.slice(0, 5).map((s) => `• ${s.n}: ${fmtMb(s.size)} · ${s.count.toLocaleString('en')} docs`).join('\n'));

  // TTL health
  const ttl = [];
  for (const sp of TTL_SPECS) {
    let st = { state: 'missing' }, over = 0, note = '';
    try {
      const idx = await db.collection(sp.col).listIndexes().toArray();
      st = judgeIndex(sp, idx);
    } catch { st = { state: sp.lazy ? 'lazy' : 'missing' }; }
    try { over = await db.collection(sp.col).countDocuments(sp.overdue(t)); } catch { /* ignore */ }
    let icon = '✅';
    if (st.state === 'lazy') { icon = '⚪'; note = 'not created yet (made on first use)'; }
    else if (st.state === 'missing') { icon = '❌'; note = sp.lazy ? 'missing (made on first use)' : 'index missing'; if (!sp.lazy) bad++; }
    else if (st.state === 'no_ttl') { icon = '❌'; note = 'index exists but has NO auto-delete'; bad++; }
    else if (st.state === 'wrong') { icon = '⚠️'; note = `wrong time (${Math.round((st.has || 0) / DAY)}d)`; bad++; }
    if (over > 0) { icon = '🔴'; note = `${over.toLocaleString('en')} overdue, should already be deleted` + (note ? ' · ' + note : ''); bad++; }
    ttl.push(`${icon} ${sp.label}${note ? ' — ' + note : ''}`);
  }
  lines.push('🧹 <b>TTL auto-delete</b>\n' + ttl.join('\n'));
  lines.push(bad === 0
    ? '🟢 <b>TTL is working.</b> Nothing overdue, every index is correct.'
    : `🔴 <b>${bad} problem(s).</b> Tap 🔧 Fix TTL indexes, then 🔄 Refresh after a few minutes.`);
  return { text: '🗄 <b>Database Health</b>\n\n' + lines.join('\n\n'), bad, usedMb: mb(used) };
}

// repair: create / retime / recreate the TTL indexes. Only indexes are touched.
async function repairTtl(db) {
  const out = [];
  for (const sp of TTL_SPECS) {
    try {
      const col = db.collection(sp.col);
      let idx = [];
      try { idx = await col.listIndexes().toArray(); } catch { if (sp.lazy) { out.push(`⚪ ${sp.col}.${sp.key}: skipped (no collection yet)`); continue; } }
      const j = judgeIndex(sp, idx);
      const opts = { expireAfterSeconds: sp.secs, ...(sp.partial ? { partialFilterExpression: sp.partial } : {}) };
      if (j.state === 'ok') { out.push(`✅ ${sp.col}.${sp.key}: already correct`); continue; }
      if (j.state === 'wrong' && same(idx.find((i) => i.name === j.name)?.partialFilterExpression, sp.partial)) {
        await db.command({ collMod: sp.col, index: { name: j.name, expireAfterSeconds: sp.secs } });
        out.push(`🔧 ${sp.col}.${sp.key}: time corrected`); continue;
      }
      if (j.state === 'wrong' || j.state === 'no_ttl') await col.dropIndex(j.name);
      await col.createIndex({ [sp.key]: 1 }, opts);
      out.push(`🔧 ${sp.col}.${sp.key}: ${j.state === 'missing' ? 'created' : 'recreated'}`);
    } catch (e) { out.push(`❌ ${sp.col}.${sp.key}: ${String(e.message).slice(0, 80)}`); }
  }
  return out;
}

// ctx: { db, chatId, msgId, send, edit, backKb }  → true = handled
async function handleDbHealthCallback(data, ctx) {
  const { db, chatId, msgId, edit, backKb } = ctx;
  const kb = (bad) => ({ inline_keyboard: [
    ...(bad ? [[{ text: '🔧 Fix TTL indexes', callback_data: 'dbh_fix' }]] : []),
    [{ text: '🔄 Refresh', callback_data: 'a_dbh' }],
    ...backKb.inline_keyboard,
  ] });
  if (data === 'a_dbh') {
    await edit(chatId, msgId, '🗄 Checking the database...');
    const r = await dbHealthReport(db);
    await edit(chatId, msgId, r.text, { reply_markup: kb(r.bad) });
    return true;
  }
  if (data === 'dbh_fix') {
    await edit(chatId, msgId, '🔧 Repairing TTL indexes...');
    const out = await repairTtl(db);
    await edit(chatId, msgId, `🔧 <b>TTL repair</b>\n\n${out.join('\n')}\n\n<i>MongoDB deletes old data within a few minutes after this. Tap Refresh later.</i>`, { reply_markup: kb(false) });
    return true;
  }
  return false;
    }
return { FREE_LIMIT_MB, TTL_SPECS, judgeIndex, dbHealthReport, repairTtl, handleDbHealthCallback };
})();

// ───── tonPay ─────
export const M_tonPay = (() => {

// FILE PATH: lib/tonPay.js
// (GitHub repo te ei path e file ta rakhbe: lib/tonPay.js)
// TON deposit helpers (ported from NEWTUBE lib/tonPay.js).
// Env: TON_RECEIVE_ADDRESS (your wallet that receives deposits), TONCENTER_API_KEY (optional, free).
const TON_RECEIVE_ADDRESS = process.env.TON_RECEIVE_ADDRESS;
const TONCENTER_API_KEY = process.env.TONCENTER_API_KEY;

const randomTonMemo = (prefix) => prefix + Math.random().toString(36).slice(2, 8).toUpperCase();

// Tonkeeper universal link (works inside Telegram's WebView, unlike ton://).
const buildTonDeepLink = (amountNanoTon, memo) =>
  `https://app.tonkeeper.com/transfer/${TON_RECEIVE_ADDRESS}?amount=${amountNanoTon}&text=${encodeURIComponent(memo)}`;

// Newest-first recent transactions of the receiving wallet. Retries on TonCenter hiccups (429/5xx).
async function fetchRecentTonTransactions(limit = 100) {
  const headers = TONCENTER_API_KEY ? { 'X-API-Key': TONCENTER_API_KEY } : {};
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const url = new URL('https://toncenter.com/api/v2/getTransactions');
      url.searchParams.set('address', TON_RECEIVE_ADDRESS);
      url.searchParams.set('limit', String(limit));
      if (attempt < 2) url.searchParams.set('archival', 'false');
      const r = await fetch(url.toString(), { headers });
      if (r.ok) {
        const data = await r.json();
        if (data.ok) return data.result || [];
        lastErr = new Error(`TonCenter error: ${JSON.stringify(data).slice(0, 200)}`);
      } else {
        lastErr = new Error(`TonCenter HTTP ${r.status}`);
        if (r.status >= 400 && r.status < 500 && r.status !== 429) throw lastErr;
      }
    } catch (e) {
      lastErr = e;
      if (/TonCenter HTTP 4\d\d/.test(String(e?.message)) && !/429/.test(String(e?.message))) throw e;
    }
    if (attempt < 2) await new Promise(r => setTimeout(r, 700 * (attempt + 1)));
  }
  throw lastErr || new Error('TonCenter unreachable');
}
return { TON_RECEIVE_ADDRESS, TONCENTER_API_KEY, randomTonMemo, buildTonDeepLink, fetchRecentTonTransactions };
})();

export const { buildCycleReport, cyInc, cyMin, fmtBDDate, fmtBDDateTime, makeCycleSnapshot, renderCycleFull, renderCycleShort, renderCycleSnapshotLine } = M_cycleStats;
export const { GEN1_PCT, MILESTONES, REF, refCheck } = M_refReward;
export const { fmtBDFull, loadWdInfo, renderWdInfo } = M_wdInfo;
export const { handleDbHealthCallback } = M_dbHealth;
export const { TON_RECEIVE_ADDRESS, buildTonDeepLink, fetchRecentTonTransactions, randomTonMemo } = M_tonPay;
