// FILE PATH: api/garden.js
// Gardening: 6 gardens, each pays a fixed 🌸 reward once per cycle.
// Garden 1 is free, gardens 2-6 are bought with 🌸. Every claim needs one ad (GigaPub / AdsGram).
import { cyInc, cyMin } from '../lib/features.js';
import crypto from 'crypto';
import { getDb } from '../lib/core.js';
import { verifyTelegramInit } from '../lib/core.js';
import { bdTodayKey } from '../lib/core.js';
import { refCheck } from '../lib/features.js';
import { detectBotPattern, lockForBotPattern, AD_CLAIM_HISTORY_KEEP } from '../lib/security.js';
import { trapHit, decoyFieldsIn } from '../lib/security.js';
import { humanNeeded } from '../lib/security.js';
import { AD_SAFETY_DAYS } from '../lib/core.js';
import { getCfg } from '../lib/core.js';

// ===== EDIT HERE: garden settings (50,000 🌸 = 1 GRAM) =====
// hours = how often you can claim, reward = 🌸 per claim, price = 🌸 to buy (0 = free)
const GARDENS = [
  { name: 'Sakura', hours: 2,  reward: 30,  price: 0 },
  { name: 'Daisy', hours: 4,  reward: 50,  price: 400 },
  { name: 'Lotus', hours: 8,  reward: 100, price: 1000 },
  { name: 'Rose', hours: 12, reward: 200, price: 2500 },
  { name: 'Orchid', hours: 16, reward: 300, price: 6000 },
  { name: 'Moon Blossom', hours: 24, reward: 500, price: 15000 },
];
const AD_NETWORKS = ['adsgram_block', 'gigapub', 'adsgram_init'];
// Which ad a garden claim needs:
//   Garden 1-3 (small gardens)  → a short interstitial ("init") ad:  AdsGram
//   Garden 4-6 (big gardens)    → a big rewarded video ad: AdsGram block (S2S) or GigaPub (an interstitial is only the fallback when no video ad exists)
const SMALL_GARDENS = 3;
const NETWORKS_FOR = (slot) => (slot < SMALL_GARDENS ? ['adsgram_init'] : ['adsgram_block', 'gigapub', 'adsgram_init']);
const minWatchFor = () => MIN_WATCH_SECONDS;
// AdsGram block ad = S2S: paid only after AdsGram's own server confirmed the ad (credit saved by api/ads.js, network 'daily_adsgram')
const S2S_NETWORK = 'daily_adsgram';
const s2sOn = (network) => network === 'adsgram_block' && !!process.env.ADSGRAM_S2S_SECRET;
// ======================================================

// Ad anti-cheat (same rules as api/ads.js)
const MIN_WATCH_SECONDS = 10;
const VIEW_TOLERANCE_SECONDS = 1.5;
const COOLDOWN_SECONDS = 10;
const TOKEN_MAX_AGE_SECONDS = 300;
const signStart = (tgId, key, t) =>
  crypto.createHmac('sha256', crypto.createHash('sha256').update('adtoken:' + process.env.BOT_TOKEN).digest()).update(`${tgId}:${key}:${t}`).digest('hex');

const N = GARDENS.length;

const freshSlots = (old) =>
  GARDENS.map((f, i) => ({
    // users who bought a plot in the old plot system keep the matching garden unlocked
    unlocked: f.price === 0 || !!old?.[i]?.unlocked,
    nextClaimAt: null, // null = ready to claim now
  }));

// rewards = per-garden 🌸 reward from the admin settings (⚙️ Settings in the admin panel); the numbers in GARDENS above are only the fallback
const view = (garden, rewards) => ({
  now: Date.now(),
  gardens: GARDENS.map((f, i) => {
    const s = garden.slots[i] || {};
    return {
      id: i,
      name: f.name,
      hours: f.hours,
      reward: (rewards && rewards[i] != null ? rewards[i] : f.reward),
      price: f.price,
      unlocked: !!s.unlocked,
      readyAt: s.nextClaimAt ? new Date(s.nextClaimAt).getTime() : 0,
    };
  }),
});

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') return res.status(200).end();

  const telegramId = req.query?.telegramId || req.body?.telegramId;
  const initData = req.query?.initData || req.body?.initData || '';
  if (!telegramId) return res.status(400).json({ error: 'telegramId required' });
  const tgUser = verifyTelegramInit(initData);
  if (!tgUser || String(tgUser.id) !== String(telegramId)) return res.status(403).json({ error: 'Invalid Telegram session' });

  const tgId = String(telegramId);
  const db = await getDb();
  const users = db.collection('users');
  let user = await users.findOne({ telegramId: tgId });
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.isBanned) return res.status(403).json({ error: 'Account banned' });

  if (!user.garden2?.slots || user.garden2.slots.length !== N) {
    await users.updateOne(
      { telegramId: tgId, $or: [{ 'garden2.slots': { $exists: false } }, { 'garden2.slots': { $size: 0 } }] },
      { $set: { garden2: { slots: freshSlots(user.garden?.slots) } } }
    );
    user = await users.findOne({ telegramId: tgId });
  }
  if (req.method === 'GET') return res.status(200).json({ success: true, garden: view(user.garden2, (await getCfg(db)).gardenRewards) });
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { action } = req.body || {};
  // 🪤 trap: the real app never sends reward/price/hours/balance fields, so this is a hand-edited request
  const decoys = decoyFieldsIn(req.body);
  if (decoys.length) { await trapHit(db, tgId, 'tampered_request', `garden: ${decoys.join(',')}`); return res.status(400).json({ error: 'Bad request' }); }
  const i = parseInt(req.body?.slot, 10);
  if (!(i >= 0 && i < N)) { await trapHit(db, tgId, 'bad_garden_slot', String(req.body?.slot)); return res.status(400).json({ error: 'Invalid flower' }); }
  const C = await getCfg(db);
  const cfg = { ...GARDENS[i], reward: C.gardenRewards[i] ?? GARDENS[i].reward };
  const p = `garden2.slots.${i}`;

  // ── buy a garden ──────────────────────────────────────────────
  if (action === 'unlock') {
    if (cfg.price <= 0) return res.status(400).json({ error: 'This flower is already planted' });
    const r = await users.updateOne(
      { telegramId: tgId, [`${p}.unlocked`]: { $ne: true }, egBalance: { $gte: cfg.price } },
      { $inc: { egBalance: -cfg.price }, $set: { [`${p}.unlocked`]: true, [`${p}.nextClaimAt`]: null } }
    );
    if (!r.modifiedCount) return res.status(400).json({ error: 'Not enough 🌸 (or already planted)' });
    user = await users.findOne({ telegramId: tgId });
    await refCheck(db, user); // referral milestone: friend unlocked 5 gardens
    return res.status(200).json({ success: true, balance: user.egBalance, garden: view(user.garden2, (await getCfg(db)).gardenRewards) });
  }

  // ── claim step 1: tap → server checks the garden is ready and signs a start token ──
  if (action === 'start' || action === 'claim') {
    if (user.accountLocked) return res.status(403).json({ error: 'account_locked' });
    if (humanNeeded(user, 'claim')) return res.status(403).json({ error: 'human_check_required' }); // 🧑 bot fighter
    const slot = user.garden2.slots[i];
    if (!slot?.unlocked) return res.status(400).json({ error: 'Plant this flower first' });
    const readyAt = slot.nextClaimAt ? new Date(slot.nextClaimAt).getTime() : 0;
    if (Date.now() < readyAt) return res.status(400).json({ error: 'Not ready yet' });

    const network = req.body?.network;
    if (!AD_NETWORKS.includes(network) || !NETWORKS_FOR(i).includes(network)) return res.status(400).json({ error: 'Invalid network' });
    const tokenKey = `garden${i}:${network}`;

    if (action === 'start') {
      const t = Date.now();
      return res.status(200).json({ success: true, startTime: t, signature: signStart(tgId, tokenKey, t) });
    }

    // ── claim step 2: verify the ad token + timing, then pay ──
    const { startTime, signature, viewMs } = req.body;
    if (!startTime || !signature) return res.status(400).json({ error: 'missing_ad_token' });
    const startNum = Number(startTime);
    if (signStart(tgId, tokenKey, startNum) !== signature) return res.status(400).json({ error: 'invalid_ad_token' });
    const elapsed = (Date.now() - startNum) / 1000;
    if (!(elapsed >= 0)) return res.status(400).json({ error: 'invalid_ad_token' });
    if (elapsed > TOKEN_MAX_AGE_SECONDS) return res.status(400).json({ error: 'ad_token_expired' });
    const MINW = minWatchFor(network);
    if (elapsed < MINW) return res.status(400).json({ error: 'watch_time_too_short' });
    const viewSec = Number(viewMs) / 1000;
    if (!Number.isFinite(viewSec) || viewSec < MINW) return res.status(400).json({ error: 'watch_time_too_short' });
    if (viewSec > elapsed + VIEW_TOLERANCE_SECONDS) return res.status(400).json({ error: 'invalid_view_time' });
    if (user.lastAdClaimAt && Date.now() - new Date(user.lastAdClaimAt).getTime() < COOLDOWN_SECONDS * 1000)
      return res.status(400).json({ error: 'ad_cooldown' });

    const sample = { s: startNum, c: Date.now(), w: Math.round(elapsed * 10) / 10, v: Math.round(viewSec * 10) / 10 };
    const hit = detectBotPattern([...(user.recentAdClaims || []), sample]);
    if (hit) {
      const lk = await lockForBotPattern(db, tgId, hit, `Garden ${i + 1} · ${network}`, [...(user.recentAdClaims || []), sample]);
      if (lk === true) return res.status(403).json({ error: 'account_locked' });
      if (lk === 'human') return res.status(403).json({ error: 'human_check_required' });
    }

    // AdsGram S2S: reserve one confirmed credit for this user, or tell the app to ask again in a moment
    let credit = null;
    if (s2sOn(network)) {
      const r = await db.collection('adsgramS2S').findOneAndUpdate(
        { telegramId: tgId, network: S2S_NETWORK, used: false, at: { $gte: new Date(startNum - 3000) } },
        { $set: { used: true, usedAt: new Date() } },
        { sort: { at: 1 } }
      );
      credit = r?.value || r;
      if (!credit || !credit._id) return res.status(409).json({ error: 's2s_pending' });
    }
    const releaseCredit = () => (credit ? db.collection('adsgramS2S').updateOne({ _id: credit._id }, { $set: { used: false } }).catch(() => {}) : null);

    const now = new Date();
    const today = bdTodayKey();
    // Atomic: pays only if the garden is still unlocked + ready, and the ad token was never used before.
    const result = await users.findOneAndUpdate(
      {
        telegramId: tgId,
        [`${p}.unlocked`]: true,
        $and: [
          { $or: [{ [`${p}.nextClaimAt`]: null }, { [`${p}.nextClaimAt`]: { $lte: now } }] },
          { $or: [{ lastAdStartUsed: { $exists: false } }, { lastAdStartUsed: { $lt: startNum } }] },
        ],
      },
      {
        // adTasks counter keeps the "ads watched today" number used by the withdraw requirement
        $inc: { egBalance: cfg.reward, gardenClaims: 1, totalAdsWatched: 1, [`adTasks.${today}.${network}`]: 1, ...cyInc('garden', cfg.reward) },
        $min: cyMin(), // cycle report: "since last withdraw" counters (lib/cycleStats.js)
        $set: { [`${p}.nextClaimAt`]: new Date(now.getTime() + cfg.hours * 3600 * 1000), lastAdClaimAt: now, lastAdStartUsed: startNum },
        // gardenClaimTimes = exact time of each garden claim (log only). api/withdraw.js counts gardenClaims since the last withdrawal
        $push: { recentAdClaims: { $each: [sample], $slice: -AD_CLAIM_HISTORY_KEEP }, gardenClaimTimes: { $each: [Date.now()], $slice: -20 }, ...(/adsgram/.test(network) ? { adsgramClaimTimes: { $each: [Date.now()], $slice: -30 } } : {}) },
      },
      { returnDocument: 'after' }
    );
    const updated = result?.value || result;
    if (!updated) { await releaseCredit(); return res.status(400).json({ error: 'Already claimed or not ready' }); }

    await refCheck(db, updated); // referral milestone: friend made 3 garden claims today

    // drop day-counters older than 30 days so the object does not grow forever
    const cutoffKey = new Date(Date.now() - AD_SAFETY_DAYS * 86400000).toISOString().slice(0, 10);
    const stale = Object.keys(updated.adTasks || {}).filter((k) => k < cutoffKey);
    if (stale.length) {
      const unset = {};
      for (const k of stale) unset[`adTasks.${k}`] = '';
      await users.updateOne({ telegramId: tgId }, { $unset: unset });
    }
    return res.status(200).json({ success: true, reward: cfg.reward, balance: updated.egBalance, garden: view(updated.garden2, C.gardenRewards) });
  }

  await trapHit(db, tgId, 'unknown_action', `garden: ${String(action).slice(0, 40)}`); // 🪤 the app only sends unlock / start / claim
  return res.status(400).json({ error: 'Unknown action' });
                                                      }
