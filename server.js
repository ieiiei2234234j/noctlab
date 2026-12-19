import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '10mb' }));

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const ADMIN_IDS = new Set(
  (process.env.ADMIN_IDS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

// Временное хранилище (при холодном старте Vercel сбрасывается — под Redis заменим эти Map)
const ordersByCode = new Map(); // 'NC-48291' -> order
const userOrders = new Map();   // tgUserId -> [codes]
let noctCatalogState = {
  version: Date.now(),
  items: null,
  spots: null
};
function verifyTelegramInitData(initData) {
  if (!initData || !BOT_TOKEN) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');

  const checkString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(BOT_TOKEN)
    .digest();

  const computedHash = crypto
    .createHmac('sha256', secretKey)
    .update(checkString)
    .digest('hex');

  if (computedHash !== hash) return null;

  const userRaw = params.get('user');
  if (!userRaw) return null;

  try {
    return JSON.parse(userRaw);
  } catch {
    return null;
  }
}

function requireTgUser(req, res, next) {
  const initData = req.headers['x-telegram-init-data'] || req.body?.initData;
  const user = verifyTelegramInitData(initData);
  if (!user?.id) {
    return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
  }
  req.tgUser = user;
  next();
}

function requireAdmin(req, res, next) {
  const id = String(req.tgUser?.id || '');
  if (!ADMIN_IDS.has(id)) {
    return res.status(403).json({ ok: false, error: 'FORBIDDEN' });
  }
  next();
}

function normalizeCode(input) {
  const raw = String(input || '').trim().toUpperCase();
  if (!raw) return '';
  if (raw.startsWith('NOCTLAB:ORDER:')) {
    return raw.replace('NOCTLAB:ORDER:', '').trim();
  }
  if (raw.startsWith('NC-')) return raw;
  return `NC-${raw}`;
}

function generateOrderCode() {
  let code = '';
  do {
    code = `NC-${crypto.randomInt(10000, 99999)}`;
  } while (ordersByCode.has(code));
  return code;
}

// Авторизация и проверка прав админа
app.post('/api/auth', requireTgUser, (req, res) => {
  const uid = String(req.tgUser.id);
  const codes = userOrders.get(uid) || [];
  const primaryCode = codes[0] || '';

  res.json({
    ok: true,
    user: {
      id: uid,
      username: req.tgUser.username || '',
      first_name: req.tgUser.first_name || '',
    },
    isAdmin: ADMIN_IDS.has(uid),
    codeFull: primaryCode,
    activeCodes: codes,
  });
});

// Проверка админки отдельно (если фронту нужен быстрый пинг)
app.get('/api/admin/check', requireTgUser, requireAdmin, (req, res) => {
  res.json({ ok: true, isAdmin: true, id: String(req.tgUser.id) });
});

// Создание заказа с уникальным кодом и QR payload
app.post('/api/orders', requireTgUser, (req, res) => {
  const uid = String(req.tgUser.id);
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length) {
    return res.status(400).json({ ok: false, error: 'EMPTY_CART' });
  }

  const code = generateOrderCode();
  const order = {
    code,
    qrPayload: `NOCTLAB:ORDER:${code}`,
    ownerId: uid,
    ownerUsername: req.tgUser.username || '',
    items,
    status: 'PENDING_PICKUP',
    createdAt: Date.now(),
  };

  ordersByCode.set(code, order);
  const list = userOrders.get(uid) || [];
  list.unshift(code);
  userOrders.set(uid, list);

  res.json({ ok: true, order });
});

// Поиск заказа по коду или QR (только админ)
app.get('/api/admin/orders/:code', requireTgUser, requireAdmin, (req, res) => {
  const normalized = normalizeCode(req.params.code);
  const order = ordersByCode.get(normalized);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
  }
  res.json({ ok: true, order });
});

// Отметка выдачи заказа (только админ)
app.post('/api/admin/orders/:code/complete', requireTgUser, requireAdmin, (req, res) => {
  const normalized = normalizeCode(req.params.code);
  const order = ordersByCode.get(normalized);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
  }
  order.status = 'COMPLETED';
  order.completedAt = Date.now();
  res.json({ ok: true, order });
});
app.get('/api/catalog', (req, res) => {
  const since = Number(req.query.since || 0);
  if (since && since === noctCatalogState.version) {
    return res.json({ unchanged: true, version: noctCatalogState.version });
  }
  return res.json(noctCatalogState);
});

const handleCatalogSave = (req, res) => {
  const { items, spots } = req.body || {};
  if (Array.isArray(items)) noctCatalogState.items = items;
  if (Array.isArray(spots)) noctCatalogState.spots = spots;
  noctCatalogState.version = Date.now();
  return res.json(noctCatalogState);
};

app.put('/api/catalog', requireTgUser, requireAdmin, handleCatalogSave);
app.post('/api/catalog', requireTgUser, requireAdmin, handleCatalogSave);
// Статика для локального запуска (на Vercel роутинг идёт через vercel.json + api/index.js)
app.use(express.static(path.join(__dirname, 'public')));

if (!process.env.VERCEL) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => {
    console.log(`NOCT Lab server running on :${port}`);
  });
}

export default app;
