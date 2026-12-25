const express = require('express'), mongoose = require('mongoose'), crypto = require('crypto'), path = require('path');
const env = k => (process.env[k] || '').trim().replace(/^["']|["']$/g, '');
const BOT_TOKEN = env('BOT_TOKEN'), MONGODB_URI = env('MONGODB_URI'), ADMIN_ID = env('ADMIN_ID'), PORT = process.env.PORT || 3000;
const APP_URL = (env('APP_URL') || env('RENDER_EXTERNAL_URL')).replace(/\/+$/, '');
// Telegram secret-e shudhu A-Z a-z 0-9 _ - chole, tai hash kora holo
const WEBHOOK_SECRET = crypto.createHash('sha256').update(env('WEBHOOK_SECRET') || BOT_TOKEN).digest('hex');
let BOT_USERNAME = env('BOT_USERNAME').replace('@', '');
let problem = 'Starting...';

// ===== Settings (নিজের মতো বদলান) =====
let HOURS = 4, PER_HOUR = 25, MAX_LEVEL = 10, UPGRADE = 500, REF_BONUS = 200, MIN_WITHDRAW = 5000;
let RATE = 50000, FEE = 0.05;            // RATE petals = 1 TON, FEE = 5%
const TREES = [['Sakura',2,30,0],['Peach',4,50,400],['Plum',8,100,1000],['Magnolia',12,200,2500],['Jacaranda',16,300,6000],['Golden Blossom',24,500,15000]]
  .map(([name, hours, reward, price]) => ({ name, hours, reward, price }));
const PACKAGES = [{ users: 100, ton: 0.5 }, { users: 500, ton: 2 }, { users: 1000, ton: 3.5 }];
let USER_REWARD = 100, MAINTENANCE = 0, WITHDRAW_ON = 1;
const TON_ADDRESS = (process.env.TON_ADDRESS || '').trim();
const TASKS = [
  { id: 'channel', title: 'Join our channel', reward: 300, url: 'https://t.me/your_channel', chat: '@your_channel' },
  { id: 'group', title: 'Join our community', reward: 200, url: 'https://t.me/your_group', chat: '@your_group' },
  { id: 'site', title: 'Visit our partner', reward: 100, url: 'https://example.com' }
];

const User = mongoose.model('User', new mongoose.Schema({
  tgId: { type: Number, unique: true }, name: String, balance: { type: Number, default: 0 },
  level: { type: Number, default: 1 }, mineStart: { type: Date, default: Date.now },
  trees: { type: Map, of: Date }, locked: { type: Boolean, default: false }, ref: Number, refPaid: { type: Boolean, default: false }, done: [String]
}, { timestamps: true }));
const Withdraw = mongoose.model('Withdraw', new mongoose.Schema({
  tgId: Number, amount: Number, address: String, status: { type: String, default: 'pending' }
}, { timestamps: true }));

const Task = mongoose.model('Task', new mongoose.Schema({
  title: String, url: String, chat: String, max: Number, count: { type: Number, default: 0 }, owner: Number, status: String
}, { timestamps: true }));
const Order = mongoose.model('Order', new mongoose.Schema({
  tgId: Number, memo: { type: String, unique: true }, nano: Number, users: Number, title: String, url: String, chat: String,
  status: { type: String, default: 'pending' }
}, { timestamps: true }));
const allTasks = async () => [...TASKS, ...(await Task.find({ status: 'active', $expr: { $lt: ['$count', '$max'] } }).limit(50).lean())
  .map(t => ({ id: String(t._id), title: t.title, url: t.url, chat: t.chat, reward: USER_REWARD, db: true }))];
const bonus = level => 1 + (level - 1) / 10;

async function checkPayments() {
  if (!TON_ADDRESS) return;
  const pending = await Order.find({ status: 'pending', createdAt: { $gt: new Date(Date.now() - 864e5) } });
  if (!pending.length) return;
  const r = await fetch(`https://toncenter.com/api/v2/getTransactions?address=${TON_ADDRESS}&limit=100`).then(x => x.json());
  for (const o of pending) {
    if (!r.result?.some(t => t.in_msg?.source && t.in_msg.message?.trim() === o.memo && Number(t.in_msg.value) >= o.nano)) continue;
    if (!await Order.findOneAndUpdate({ _id: o._id, status: 'pending' }, { status: 'paid' })) continue;
    await Task.create({ title: o.title, url: o.url, chat: o.chat, max: o.users, owner: o.tgId, status: 'review' });
    if (ADMIN_ID) await tg('sendMessage', { chat_id: ADMIN_ID, text: 'New paid task is waiting for review: ' + o.title });
  }
}
setInterval(() => mongoose.connection.readyState === 1 && checkPayments().catch(e => console.error(e.message)), 60000);

const Setting = mongoose.model('Setting', new mongoose.Schema({ key: { type: String, unique: true }, value: Number }));
const settings = () => ({ RATE, FEE, MIN_WITHDRAW, REF_BONUS, USER_REWARD, MAINTENANCE, WITHDRAW_ON });
function apply(k, v) {
  if (!Number.isFinite(v) || v < 0 || (k === 'RATE' && v < 1) || (k === 'FEE' && v > 0.9)) return false;
  if (k === 'RATE') RATE = v; else if (k === 'FEE') FEE = v; else if (k === 'MIN_WITHDRAW') MIN_WITHDRAW = v;
  else if (k === 'REF_BONUS') REF_BONUS = v; else if (k === 'USER_REWARD') USER_REWARD = v;
  else if (k === 'MAINTENANCE') MAINTENANCE = v; else if (k === 'WITHDRAW_ON') WITHDRAW_ON = v; else return false;
  return true;
}

const tg = (method, body) => fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
}).then(r => r.json());

function verify(initData = '') {
  const p = new URLSearchParams(initData), hash = p.get('hash'); p.delete('hash');
  const data = [...p].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  const key = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  if (crypto.createHmac('sha256', key).update(data).digest('hex') !== hash) return null;
  if (Date.now() / 1000 - p.get('auth_date') > 86400) return null;
  return JSON.parse(p.get('user'));
}
const upsert = (u, ref) => User.findOneAndUpdate({ tgId: u.id },
  { $set: { name: u.first_name }, $setOnInsert: ref && ref !== u.id ? { ref } : {} },
  { upsert: true, new: true });

async function state(id) {
  const u = await User.findOne({ tgId: id }).lean();
  const friends = await User.find({ ref: id }).sort({ createdAt: -1 }).limit(50).select('name refPaid -_id').lean();
  return {
    user: u, friends, friendCount: await User.countDocuments({ ref: id }),
    history: await Withdraw.find({ tgId: id }).sort({ createdAt: -1 }).limit(10).lean(),
    tasks: await allTasks(), now: Date.now(), rate: RATE, fee: FEE, packages: PACKAGES,
    trees: TREES.map((t, i) => ({ ...t, reward: Math.round(t.reward * bonus(u.level)), start: u.trees?.[i] || (i ? null : u.mineStart) })),
    admin: String(id) === ADMIN_ID, orders: await Order.find({ tgId: id, status: 'pending' }).sort({ createdAt: -1 }).limit(3).lean(), address: TON_ADDRESS,
    upgradeCost: u.level < MAX_LEVEL ? u.level * UPGRADE : null,
    refBonus: REF_BONUS, minWithdraw: MIN_WITHDRAW,
    refLink: `https://t.me/${BOT_USERNAME}?start=${id}`
  };
}

const app = express();
app.use(express.json({ limit: '20kb' }));
app.get(['/', '/index.html'], (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error. Try again.' }); });
const api = (route, fn) => app.post('/api/' + route, wrap(async (req, res) => {
  if (mongoose.connection.readyState !== 1) return res.status(503).json({ error: 'Database not connected. Check /health' });
  const me = verify(req.get('x-init-data'));
  if (!me) return res.status(401).json({ error: 'Open this app from the Telegram bot.' });
  if (MAINTENANCE && String(me.id) !== ADMIN_ID) return res.status(503).json({ error: 'Maintenance. Please come back soon.' });
  if ((await upsert(me)).locked) return res.status(403).json({ error: 'Your account is locked. Contact support.' });
  const error = await fn(me.id, req.body);
  if (error) return res.status(400).json({ error });
  res.json(await state(me.id));
}));

api('me', async () => {});
api('claim', async (id, { slot }) => {
  const t = TREES[slot = Number(slot)];
  if (!t) return 'Tree not found.';
  const u = await User.findOne({ tgId: id }), key = 'trees.' + slot, limit = new Date(Date.now() - t.hours * 3600e3);
  if (slot === 0 && !u.trees?.get('0')) await User.updateOne({ tgId: id, [key]: null }, { [key]: u.mineStart });
  const ok = await User.findOneAndUpdate({ tgId: id, [key]: { $lte: limit } },
    { $set: { [key]: new Date() }, $inc: { balance: Math.round(t.reward * bonus(u.level)) } });
  if (!ok) return 'The tree is still blooming.';
  const first = await User.findOneAndUpdate({ tgId: id, ref: { $ne: null }, refPaid: false }, { refPaid: true });
  if (first) await User.updateOne({ tgId: first.ref }, { $inc: { balance: REF_BONUS } });
});
api('buy', async (id, { slot }) => {
  const t = TREES[slot = Number(slot)];
  if (!t?.price) return 'Tree not found.';
  const ok = await User.findOneAndUpdate({ tgId: id, balance: { $gte: t.price }, ['trees.' + slot]: null },
    { $set: { ['trees.' + slot]: new Date() }, $inc: { balance: -t.price } });
  if (!ok) return 'Not enough petals.';
});
api('order', async (id, b) => {
  const pkg = PACKAGES[Number(b.pack)], title = String(b.title || '').trim().slice(0, 60), url = String(b.url || '').trim().slice(0, 200);
  if (!TON_ADDRESS) return 'Payments are not set up yet.';
  if (!pkg || title.length < 3 || !/^https:\/\/\S+$/.test(url)) return 'Enter a title and an https link.';
  const name = url.match(/^https:\/\/t\.me\/([A-Za-z]\w{3,})\/?$/)?.[1], chat = name ? '@' + name : undefined;
  if (chat && !(await tg('getChatMember', { chat_id: chat, user_id: id })).ok) return 'Add the bot as admin in your channel first.';
  await Order.create({ tgId: id, memo: 'BT' + crypto.randomBytes(5).toString('hex'), nano: Math.round(pkg.ton * 1e9), users: pkg.users, title, url, chat });
});
api('paid', async () => { await checkPayments(); });
api('upgrade', async id => {
  const { level } = await User.findOne({ tgId: id });
  if (level >= MAX_LEVEL) return 'Your tree is at max level.';
  const ok = await User.findOneAndUpdate({ tgId: id, level, balance: { $gte: level * UPGRADE } },
    { $inc: { level: 1, balance: -level * UPGRADE } });
  if (!ok) return 'Not enough petals yet.';
});
api('task', async (id, { taskId }) => {
  const t = (await allTasks()).find(x => x.id === taskId);
  if (!t) return 'Task not found.';
  if (t.chat) {
    const r = await tg('getChatMember', { chat_id: t.chat, user_id: id });
    if (!['member', 'administrator', 'creator'].includes(r.result?.status)) return 'Join first, then check again.';
  }
  const r = await User.updateOne({ tgId: id, done: { $ne: t.id } }, { $push: { done: t.id }, $inc: { balance: t.reward } });
  if (t.db && r.modifiedCount) await Task.updateOne({ _id: t.id }, { $inc: { count: 1 } });
});
api('withdraw', async (id, body) => {
  const amount = Math.floor(Number(body.amount)), address = String(body.address || '').trim().slice(0, 100);
  if (!WITHDRAW_ON) return 'Withdraw is paused now.';
  if (!(amount >= MIN_WITHDRAW)) return `Minimum is ${MIN_WITHDRAW} petals.`;
  if (address.length < 10) return 'Enter a valid wallet address.';
  const ok = await User.findOneAndUpdate({ tgId: id, balance: { $gte: amount } }, { $inc: { balance: -amount } });
  if (!ok) return 'Not enough petals.';
  await Withdraw.create({ tgId: id, amount, address });
  if (ADMIN_ID) await tg('sendMessage', { chat_id: ADMIN_ID, text: `Withdraw request\nUser: ${id}\nAmount: ${amount}\nAddress: ${address}` });
});

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.post('/admin/api', wrap(async (req, res) => {
  const me = verify(req.get('x-init-data'));
  if (!me || String(me.id) !== ADMIN_ID) return res.status(403).json({ error: 'Admin only.' });
  const { tab, act, id, q, data = {} } = req.body;
  const user = () => User.findOne({ tgId: Number(id) });
  if (act === 'lock') { const u = await user(); if (u) await u.updateOne({ locked: !u.locked }); }
  if (act === 'lockRefs') await User.updateMany({ $or: [{ tgId: Number(id) }, { ref: Number(id) }], tgId: { $ne: me.id } }, { locked: true });
  if (act === 'balance') {
    const n = Math.trunc(Number(data.amount));
    if (n) await User.updateOne({ tgId: Number(id), balance: { $gte: -n } }, { $inc: { balance: n } });
  }
  if (act === 'paid' || act === 'reject') {
    const w = await Withdraw.findOneAndUpdate({ _id: id, status: 'pending' }, { status: act === 'paid' ? 'paid' : 'rejected' });
    if (w && act === 'reject') await User.updateOne({ tgId: w.tgId }, { $inc: { balance: w.amount } });
    if (w) await tg('sendMessage', { chat_id: w.tgId, text: act === 'paid' ? 'Your withdraw was paid.' : 'Your withdraw was rejected. Petals returned.' });
  }
  const next = { approve: 'active', decline: 'rejected', pause: 'paused', resume: 'active' }[act];
  if (next) await Task.updateOne({ _id: id }, { status: next });
  if (act === 'delete') await Task.deleteOne({ _id: id });
  if (act === 'create') {
    const title = String(data.title || '').trim(), url = String(data.url || '').trim(), max = Math.floor(Number(data.max));
    if (!title || !url.startsWith('https://') || !(max > 0)) return res.json({ message: 'Fill title, https link and user limit.' });
    const name = url.match(/^https:\/\/t\.me\/([A-Za-z]\w{3,})\/?$/)?.[1];
    await Task.create({ title, url, max, chat: data.check && name ? '@' + name : undefined, owner: me.id, status: 'active' });
  }
  if (act === 'broadcast' && data.text?.trim()) {
    const all = await User.find({ locked: { $ne: true } }).select('tgId').lean();
    (async () => { for (const u of all) { await tg('sendMessage', { chat_id: u.tgId, text: data.text }).catch(() => {}); await new Promise(r => setTimeout(r, 60)); } })();
    return res.json({ message: `Sending to ${all.length} users.` });
  }
  if (act === 'save') for (const [k, v] of Object.entries(data)) if (v !== '' && apply(k, Number(v))) await Setting.updateOne({ key: k }, { value: Number(v) }, { upsert: true });

  if (tab === 'users') {
    const find = !q ? {} : Number(q) ? { tgId: Number(q) } : { name: new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i') };
    const list = await User.find(find).sort({ createdAt: -1 }).limit(20).lean();
    for (const u of list) u.friends = await User.countDocuments({ ref: u.tgId });
    return res.json({ list });
  }
  if (tab === 'withdraws') return res.json({ rate: RATE, fee: FEE, pending: await Withdraw.find({ status: 'pending' }).limit(50).lean(),
    history: await Withdraw.find({ status: { $ne: 'pending' } }).sort({ updatedAt: -1 }).limit(20).lean() });
  if (tab === 'tasks') return res.json({ list: await Task.find().sort({ createdAt: -1 }).limit(50).lean() });
  if (tab === 'settings') return res.json({ settings: settings() });
  if (tab === 'broadcast') return res.json({});
  const [users, today, locked, sum, pending, review, paid, top] = await Promise.all([
    User.countDocuments(), User.countDocuments({ createdAt: { $gt: new Date(Date.now() - 864e5) } }), User.countDocuments({ locked: true }),
    User.aggregate([{ $group: { _id: null, b: { $sum: '$balance' } } }]), Withdraw.countDocuments({ status: 'pending' }),
    Task.countDocuments({ status: 'review' }), Order.aggregate([{ $match: { status: 'paid' } }, { $group: { _id: null, n: { $sum: '$nano' } } }]),
    User.aggregate([{ $match: { ref: { $ne: null } } }, { $group: { _id: '$ref', n: { $sum: 1 } } }, { $sort: { n: -1 } }, { $limit: 10 }])]);
  res.json({ stats: { 'Total users': users, 'New (24h)': today, Locked: locked, 'Total petals': sum[0]?.b || 0,
    'Pending withdraws': pending, 'Tasks to review': review, 'TON received': (paid[0]?.n || 0) / 1e9 }, top });
}));

app.post('/webhook', wrap(async (req, res) => {
  if (req.get('x-telegram-bot-api-secret-token') !== WEBHOOK_SECRET) return res.sendStatus(403);
  const m = req.body.message;
  if (m?.chat.type === 'private' && m.text?.startsWith('/start')) {
    await upsert(m.from, Number(m.text.split(' ')[1]) || undefined);
    await tg('sendMessage', { chat_id: m.chat.id, text: '🌸 Welcome to Blossom Tree!\nGrow your tree and collect petals.',
      reply_markup: { inline_keyboard: [[{ text: '🌳 Open Blossom Tree', web_app: { url: APP_URL } }]] } });
  }
  if (m?.text === '/admin' && String(m.from.id) === ADMIN_ID) await tg('sendMessage', { chat_id: m.chat.id, text: 'Admin panel',
    reply_markup: { inline_keyboard: [[{ text: 'Open admin', web_app: { url: APP_URL + '/admin' } }]] } });
  res.sendStatus(200);
}));
app.get('/health', (req, res) => {
  const db = mongoose.connection.readyState === 1;
  res.json({ server: 'ok', database: db ? 'connected' : 'not connected', problem: db ? null : problem, bot: BOT_USERNAME || null });
});

async function setupBot() {
  const me = await tg('getMe', {});
  if (!me.ok) return console.error('BOT_TOKEN bhul:', me.description);
  BOT_USERNAME = me.result.username;
  const hook = await tg('setWebhook', { url: APP_URL + '/webhook', secret_token: WEBHOOK_SECRET });
  console.log('Webhook:', hook.description);
  const menu = await tg('setChatMenuButton', { menu_button: { type: 'web_app', text: 'Open', web_app: { url: APP_URL } } });
  console.log('Menu button:', menu.ok ? 'set' : menu.description);
}

async function connectDB() {
  try {
    await mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
    console.log('MongoDB connected');
    for (const x of await Setting.find()) apply(x.key, x.value);
  } catch (e) {
    problem = e.name + ': ' + e.message.replace(/mongodb(\+srv)?:\/\/\S+/g, '[uri]');
    console.error('MongoDB error:', problem);
    setTimeout(connectDB, 15000);
  }
}

app.listen(PORT, '0.0.0.0', () => {
  console.log('Running on', PORT);
  const missing = Object.entries({ BOT_TOKEN, MONGODB_URI, APP_URL }).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) { problem = 'Missing env: ' + missing.join(', '); return console.error(problem); }
  setupBot().catch(e => console.error('Bot setup error:', e.message));
  connectDB();
});
