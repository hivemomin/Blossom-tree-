const express = require('express'), mongoose = require('mongoose'), crypto = require('crypto'), path = require('path');
const env = k => (process.env[k] || '').trim().replace(/^["']|["']$/g, '');
const BOT_TOKEN = env('BOT_TOKEN'), MONGODB_URI = env('MONGODB_URI'), ADMIN_ID = env('ADMIN_ID'), PORT = process.env.PORT || 3000;
const APP_URL = (env('APP_URL') || env('RENDER_EXTERNAL_URL')).replace(/\/+$/, '');
// Telegram secret-e shudhu A-Z a-z 0-9 _ - chole, tai hash kora holo
const WEBHOOK_SECRET = crypto.createHash('sha256').update(env('WEBHOOK_SECRET') || BOT_TOKEN).digest('hex');
let BOT_USERNAME = env('BOT_USERNAME').replace('@', '');
let problem = 'Starting...';

// ===== Settings (নিজের মতো বদলান) =====
const HOURS = 4, PER_HOUR = 25, MAX_LEVEL = 10, UPGRADE = 500, REF_BONUS = 200, MIN_WITHDRAW = 5000;
const TASKS = [
  { id: 'channel', title: 'Join our channel', reward: 300, url: 'https://t.me/your_channel', chat: '@your_channel' },
  { id: 'group', title: 'Join our community', reward: 200, url: 'https://t.me/your_group', chat: '@your_group' },
  { id: 'site', title: 'Visit our partner', reward: 100, url: 'https://example.com' }
];

const User = mongoose.model('User', new mongoose.Schema({
  tgId: { type: Number, unique: true }, name: String, balance: { type: Number, default: 0 },
  level: { type: Number, default: 1 }, mineStart: { type: Date, default: Date.now },
  ref: Number, refPaid: { type: Boolean, default: false }, done: [String]
}, { timestamps: true }));
const Withdraw = mongoose.model('Withdraw', new mongoose.Schema({
  tgId: Number, amount: Number, address: String, status: { type: String, default: 'pending' }
}, { timestamps: true }));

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
    tasks: TASKS, now: Date.now(), duration: HOURS * 3600e3, reward: u.level * PER_HOUR * HOURS,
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
  await upsert(me);
  const error = await fn(me.id, req.body);
  if (error) return res.status(400).json({ error });
  res.json(await state(me.id));
}));

api('me', async () => {});
api('claim', async id => {
  const u = await User.findOne({ tgId: id });
  const ok = await User.findOneAndUpdate(
    { tgId: id, level: u.level, mineStart: { $lte: new Date(Date.now() - HOURS * 3600e3) } },
    { $set: { mineStart: new Date() }, $inc: { balance: u.level * PER_HOUR * HOURS } });
  if (!ok) return 'The tree is still blooming.';
  const first = await User.findOneAndUpdate({ tgId: id, ref: { $ne: null }, refPaid: false }, { refPaid: true });
  if (first) await User.updateOne({ tgId: first.ref }, { $inc: { balance: REF_BONUS } });
});
api('upgrade', async id => {
  const { level } = await User.findOne({ tgId: id });
  if (level >= MAX_LEVEL) return 'Your tree is at max level.';
  const ok = await User.findOneAndUpdate({ tgId: id, level, balance: { $gte: level * UPGRADE } },
    { $inc: { level: 1, balance: -level * UPGRADE } });
  if (!ok) return 'Not enough petals yet.';
});
api('task', async (id, { taskId }) => {
  const t = TASKS.find(x => x.id === taskId);
  if (!t) return 'Task not found.';
  if (t.chat) {
    const r = await tg('getChatMember', { chat_id: t.chat, user_id: id });
    if (!['member', 'administrator', 'creator'].includes(r.result?.status)) return 'Join first, then check again.';
  }
  await User.updateOne({ tgId: id, done: { $ne: t.id } }, { $push: { done: t.id }, $inc: { balance: t.reward } });
});
api('withdraw', async (id, body) => {
  const amount = Math.floor(Number(body.amount)), address = String(body.address || '').trim().slice(0, 100);
  if (!(amount >= MIN_WITHDRAW)) return `Minimum is ${MIN_WITHDRAW} petals.`;
  if (address.length < 10) return 'Enter a valid wallet address.';
  const ok = await User.findOneAndUpdate({ tgId: id, balance: { $gte: amount } }, { $inc: { balance: -amount } });
  if (!ok) return 'Not enough petals.';
  await Withdraw.create({ tgId: id, amount, address });
  if (ADMIN_ID) await tg('sendMessage', { chat_id: ADMIN_ID, text: `Withdraw request\nUser: ${id}\nAmount: ${amount}\nAddress: ${address}` });
});

app.post('/webhook', wrap(async (req, res) => {
  if (req.get('x-telegram-bot-api-secret-token') !== WEBHOOK_SECRET) return res.sendStatus(403);
  const m = req.body.message;
  if (m?.chat.type === 'private' && m.text?.startsWith('/start')) {
    await upsert(m.from, Number(m.text.split(' ')[1]) || undefined);
    await tg('sendMessage', { chat_id: m.chat.id, text: '🌸 Welcome to Blossom Tree!\nGrow your tree and collect petals.',
      reply_markup: { inline_keyboard: [[{ text: '🌳 Open Blossom Tree', web_app: { url: APP_URL } }]] } });
  }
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
