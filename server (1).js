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
    orders: await Order.find({ tgId: id, status: 'pending' }).sort({ createdAt: -1 }).limit(3).lean(), address: TON_ADDRESS,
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

// ===== Telegram admin panel =====
const waiting = new Map();
const isAdmin = id => String(id) === ADMIN_ID;
const B = (text, callback_data) => ({ text, callback_data });
const back = [B('◀️ Back to Menu', 'menu')];
function show(chat, text, rows = [], msgId) {
  return tg(msgId ? 'editMessageText' : 'sendMessage', { chat_id: chat, message_id: msgId, text: text.slice(0, 4000), reply_markup: { inline_keyboard: [...rows, back] } });
}
const menu = (chat, msgId) => tg(msgId ? 'editMessageText' : 'sendMessage', { chat_id: chat, message_id: msgId, text: '🌸 Blossom Admin Panel', reply_markup: { inline_keyboard: [
  [B('📊 Dashboard', 'dash'), B('👤 User Lookup', 'ask:find')], [B('👥 All Users', 'users:0'), B('🏆 Top Referrers', 'top')],
  [B('💸 Withdrawals', 'wd'), B('🧾 Withdraw History', 'wh')], [B('📋 Tasks', 'tasks'), B('➕ Create Task', 'ask:task')],
  [B('📢 Broadcast', 'ask:cast'), B('⚙️ Settings', 'set')]] } });

async function userCard(chat, id, msgId) {
  const u = await User.findOne({ tgId: id }).lean();
  if (!u) return show(chat, 'User not found.', [], msgId);
  const [friends, wds] = await Promise.all([User.countDocuments({ ref: id }), Withdraw.countDocuments({ tgId: id })]);
  return show(chat, `👤 ${u.name}\nID: ${u.tgId}\nBalance: ${u.balance}\nLevel: ${u.level}\nFriends: ${friends}\nTasks done: ${u.done.length}\nWithdraw requests: ${wds}\nReferred by: ${u.ref || '-'}\nStatus: ${u.locked ? '🔒 Locked' : '✅ Active'}`,
    [[B(u.locked ? '✅ Unlock' : '🔒 Lock', 'lock:' + id), B('☠️ Lock + Referrals', 'lockall:' + id)],
     [B('💰 Add / Remove', 'ask:bal:' + id), B('💸 Confiscate', 'zero:' + id)]], msgId);
}

async function onButton(chat, msgId, data) {
  const [act, a, b] = data.split(':');
  waiting.delete(chat);
  if (act === 'menu') return menu(chat, msgId);
  if (act === 'ask') {
    waiting.set(chat, { kind: a, id: b });
    const help = { find: 'Send Telegram ID or name.', bal: 'Send amount. Example: 500 or -200', cast: 'Send the message for all users.',
      task: 'Send one line: Title | https://link | user limit\nAdd | check at the end to verify channel join.', cfg: `Send new value for ${b}.` };
    return show(chat, help[a] + '\n/cancel to stop', [], msgId);
  }
  if (act === 'lock') { const u = await User.findOne({ tgId: a }); if (u) await u.updateOne({ locked: !u.locked }); return userCard(chat, Number(a), msgId); }
  if (['lockall', 'zero'].includes(act)) return show(chat, `${act === 'zero' ? 'Remove all petals of' : 'Lock all referrals of'} ${a}?`, [[B('✅ Yes', `yes${act}:${a}`), B('❌ No', 'u:' + a)]], msgId);
  if (act === 'yeslockall') { await User.updateMany({ $or: [{ tgId: Number(a) }, { ref: Number(a) }], tgId: { $ne: chat } }, { locked: true }); return userCard(chat, Number(a), msgId); }
  if (act === 'yeszero') { await User.updateOne({ tgId: a }, { balance: 0 }); return userCard(chat, Number(a), msgId); }
  if (act === 'u') return userCard(chat, Number(a), msgId);
  if (act === 'users') {
    const page = Number(a), list = await User.find().sort({ createdAt: -1 }).skip(page * 8).limit(8).lean();
    const nav = [page && B('◀️ Prev', 'users:' + (page - 1)), list.length === 8 && B('Next ▶️', 'users:' + (page + 1))].filter(Boolean);
    return show(chat, `👥 All users (page ${page + 1})`, [...list.map(u => [B(`${u.locked ? '🔒 ' : ''}${u.name} · ${u.balance}`, 'u:' + u.tgId)]), nav], msgId);
  }
  if (act === 'dash') {
    const [users, today, locked, sum, pending, review, paid] = await Promise.all([
      User.countDocuments(), User.countDocuments({ createdAt: { $gt: new Date(Date.now() - 864e5) } }), User.countDocuments({ locked: true }),
      User.aggregate([{ $group: { _id: null, n: { $sum: '$balance' } } }]), Withdraw.countDocuments({ status: 'pending' }),
      Task.countDocuments({ status: 'review' }), Order.aggregate([{ $match: { status: 'paid' } }, { $group: { _id: null, n: { $sum: '$nano' } } }])]);
    return show(chat, `📊 Dashboard\n\nUsers: ${users}\nNew (24h): ${today}\nLocked: ${locked}\nTotal petals: ${sum[0]?.n || 0}\nPending withdraws: ${pending}\nTasks to review: ${review}\nTON received: ${(paid[0]?.n || 0) / 1e9}`, [[B('🔄 Refresh', 'dash')]], msgId);
  }
  if (act === 'top') {
    const top = await User.aggregate([{ $match: { ref: { $ne: null } } }, { $group: { _id: '$ref', n: { $sum: 1 } } }, { $sort: { n: -1 } }, { $limit: 10 }]);
    return show(chat, '🏆 Top referrers', top.map(t => [B(`${t._id} · ${t.n} friends`, 'u:' + t._id)]), msgId);
  }
  if (act === 'wpaid' || act === 'wrej') {
    const w = await Withdraw.findOneAndUpdate({ _id: a, status: 'pending' }, { status: act === 'wpaid' ? 'paid' : 'rejected' });
    if (w && act === 'wrej') await User.updateOne({ tgId: w.tgId }, { $inc: { balance: w.amount } });
    if (w) await tg('sendMessage', { chat_id: w.tgId, text: act === 'wpaid' ? 'Your withdraw was paid.' : 'Your withdraw was rejected. Petals returned.' });
  }
  if (['wd', 'wpaid', 'wrej'].includes(act)) {
    const w = await Withdraw.findOne({ status: 'pending' }).sort({ createdAt: 1 }).lean();
    if (!w) return show(chat, 'No pending withdraw.', [], msgId);
    return show(chat, `💸 Withdraw (${await Withdraw.countDocuments({ status: 'pending' })} pending)\n\nUser: ${w.tgId}\nPetals: ${w.amount}\nSend: ${(w.amount / RATE * (1 - FEE)).toFixed(4)} TON\nWallet: ${w.address}`,
      [[B('✅ Mark paid', 'wpaid:' + w._id), B('❌ Reject', 'wrej:' + w._id)], [B('👤 View User', 'u:' + w.tgId)]], msgId);
  }
  if (act === 'wh') {
    const list = await Withdraw.find({ status: { $ne: 'pending' } }).sort({ updatedAt: -1 }).limit(20).lean();
    return show(chat, '🧾 History\n\n' + (list.map(w => `${w.tgId} · ${w.amount} · ${w.status}`).join('\n') || 'Empty'), [], msgId);
  }
  const next = { approve: 'active', decline: 'rejected', pause: 'paused', resume: 'active' }[act];
  if (next) await Task.updateOne({ _id: a }, { status: next });
  if (act === 'del') await Task.deleteOne({ _id: a });
  if (act === 't' || next) {
    const t = await Task.findById(a).lean();
    if (!t) return show(chat, 'Task not found.', [], msgId);
    const main = t.status === 'review' ? [B('✅ Approve', 'approve:' + a), B('❌ Reject', 'decline:' + a)] : t.status === 'active' ? [B('⏸ Pause', 'pause:' + a)] : [B('▶️ Resume', 'resume:' + a)];
    return show(chat, `📋 ${t.title}\n${t.url}\nDone: ${t.count}/${t.max}\nStatus: ${t.status}`, [main, [B('🗑 Delete', 'del:' + a), B('◀️ Tasks', 'tasks')]], msgId);
  }
  if (act === 'tasks' || act === 'del') {
    const list = await Task.find().sort({ createdAt: -1 }).limit(20).lean();
    return show(chat, list.length ? '📋 Tasks' : 'No tasks yet.', list.map(t => [B(`${t.status} · ${t.title}`, 't:' + t._id)]), msgId);
  }
  if (act === 'tog') { const v = settings()[a] ? 0 : 1; apply(a, v); await Setting.updateOne({ key: a }, { value: v }, { upsert: true }); }
  if (act === 'set' || act === 'tog') return show(chat, '⚙️ Settings\nFEE 0.05 = 5%', Object.entries(settings()).map(([k, v]) =>
    [['MAINTENANCE', 'WITHDRAW_ON'].includes(k) ? B(`${k}: ${v ? 'ON' : 'OFF'}`, 'tog:' + k) : B(`${k}: ${v}`, 'ask:cfg:' + k)]), msgId);
}

async function onReply(chat, { kind, id }, text) {
  waiting.delete(chat);
  if (kind === 'find') {
    if (Number(text)) return userCard(chat, Number(text));
    const list = await User.find({ name: new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i') }).limit(10).lean();
    return show(chat, list.length ? 'Results' : 'User not found.', list.map(u => [B(`${u.name} · ${u.tgId}`, 'u:' + u.tgId)]));
  }
  if (kind === 'bal') {
    const n = Math.trunc(Number(text));
    if (n) await User.updateOne({ tgId: id, balance: { $gte: -n } }, { $inc: { balance: n } });
    return userCard(chat, Number(id));
  }
  if (kind === 'cfg') {
    const v = Number(text);
    if (!apply(id, v)) return show(chat, 'Wrong value.', [[B('⚙️ Settings', 'set')]]);
    await Setting.updateOne({ key: id }, { value: v }, { upsert: true });
    return show(chat, `Saved: ${id} = ${v}`, [[B('⚙️ Settings', 'set')]]);
  }
  if (kind === 'task') {
    const [title, url, max, check] = text.split('|').map(x => x.trim());
    if (!title || !url?.startsWith('https://') || !(Number(max) > 0)) return show(chat, 'Wrong format.', [[B('➕ Try again', 'ask:task')]]);
    const name = url.match(/^https:\/\/t\.me\/([A-Za-z]\w{3,})\/?$/)?.[1];
    await Task.create({ title, url, max: Math.floor(max), chat: check === 'check' && name ? '@' + name : undefined, owner: chat, status: 'active' });
    return show(chat, '✅ Task created.', [[B('📋 Tasks', 'tasks')]]);
  }
  if (kind === 'cast') { waiting.set(chat, { kind: 'send', text }); return show(chat, 'Preview:\n\n' + text, [[B('✅ Send to all', 'cast')]]); }
}

async function broadcast(chat, text) {
  let sent = 0;
  for (const u of await User.find({ locked: { $ne: true } }).select('tgId').lean()) {
    if ((await tg('sendMessage', { chat_id: u.tgId, text }).catch(() => ({}))).ok) sent++;
    await new Promise(r => setTimeout(r, 60));
  }
  await show(chat, `📢 Sent to ${sent} users.`);
}

app.post('/webhook', wrap(async (req, res) => {
  if (req.get('x-telegram-bot-api-secret-token') !== WEBHOOK_SECRET) return res.sendStatus(403);
  const m = req.body.message;
  const c = req.body.callback_query;
  if (c) {
    await tg('answerCallbackQuery', { callback_query_id: c.id });
    if (isAdmin(c.from.id)) {
      const w = waiting.get(c.from.id);
      if (c.data === 'cast') { waiting.delete(c.from.id); if (w?.kind === 'send') broadcast(c.from.id, w.text).catch(e => console.error(e.message)); }
      else await onButton(c.from.id, c.message.message_id, c.data).catch(e => console.error(e.message));
    }
    return res.sendStatus(200);
  }
  if (m?.chat.type === 'private' && isAdmin(m.from.id) && m.text) {
    if (m.text === '/admin') { waiting.delete(m.from.id); await menu(m.chat.id); return res.sendStatus(200); }
    if (m.text === '/cancel') { waiting.delete(m.from.id); await menu(m.chat.id); return res.sendStatus(200); }
    const w = waiting.get(m.from.id);
    if (w && !m.text.startsWith('/')) { await onReply(m.from.id, w, m.text).catch(e => console.error(e.message)); return res.sendStatus(200); }
  }
  if (m?.chat.type === 'private' && m.text?.startsWith('/start')) {
    await upsert(m.from, Number(m.text.split(' ')[1]) || undefined);
    await tg('sendMessage', { chat_id: m.chat.id, text: '🌸 Welcome to Blossom Tree!\nGrow your tree and collect petals.',
      reply_markup: { inline_keyboard: [[{ text: '🌳 Open Blossom Tree', web_app: { url: APP_URL } }], ...(isAdmin(m.from.id) ? [[B('🛠 Admin Panel', 'menu')]] : [])] } });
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
  const hook = await tg('setWebhook', { url: APP_URL + '/webhook', secret_token: WEBHOOK_SECRET, allowed_updates: ['message', 'callback_query'] });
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
