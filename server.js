import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';

const app = express();
app.use(express.json());

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '9163188322:AAHzuqQ0MmSoqr5gaqeYoj6P2WJCZJkTP-E';
const ADMIN_TG_ID = Number(process.env.ADMIN_TG_ID || 6276597458);
const UPSTASH_URL = process.env.UPSTASH_REDIS_REST_URL || '';
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';

const memUsersByTgId = new Map();
const memUsedCodes = new Set();

function verifyTelegramInitData(initData) {
  if (!initData || !BOT_TOKEN) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');
  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const expectedHash = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { return JSON.parse(params.get('user')); } catch { return null; }
}

async function redisCmd(command) {
  if (!UPSTASH_URL || !UPSTASH_TOKEN) return null;
  const res = await fetch(UPSTASH_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${UPSTASH_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(command)
  });
  return res.ok ? (await res.json()).result : null;
}

function random5Digits() {
  return String(crypto.randomInt(10000, 100000));
}

async function getOrCreateClientCode(tgId) {
  const key = String(tgId);
  if (UPSTASH_URL && UPSTASH_TOKEN) {
    const existing = await redisCmd(['GET', `user_code:${key}`]);
    if (existing && /^\d{5}$/.test(String(existing))) return String(existing);
    for (let i = 0; i < 30; i++) {
      const code = random5Digits();
      if ((await redisCmd(['SADD', 'used_codes', code])) === 1) {
        await redisCmd(['SET', `user_code:${key}`, code]);
        await redisCmd(['SET', `code_owner:${code}`, key]);
        return code;
      }
    }
    throw new Error('Не удалось сгенерировать код');
  }
  if (memUsersByTgId.has(key)) return memUsersByTgId.get(key);
  let code = random5Digits();
  while (memUsedCodes.has(code)) code = random5Digits();
  memUsedCodes.add(code);
  memUsersByTgId.set(key, code);
  return code;
}

function requireTelegramUser(req, res, next) {
  const initData = req.headers['x-telegram-init-data'] || req.body?.initData || '';
  const tgUser = verifyTelegramInitData(initData);
  if (!tgUser || !tgUser.id) return res.status(401).json({ ok: false, error: 'Невалидный Telegram' });
  req.tgUser = tgUser;
  req.isAdmin = ADMIN_TG_ID > 0 && Number(tgUser.id) === ADMIN_TG_ID;
  next();
}

app.post('/api/auth', requireTelegramUser, async (req, res) => {
  try {
    const codeDigits = await getOrCreateClientCode(req.tgUser.id);
    return res.json({
      ok: true,
      tgId: req.tgUser.id,
      firstName: req.tgUser.first_name || '',
      codeDigits,
      codeFull: `NC-${codeDigits}`,
      isAdmin: req.isAdmin
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/admin/check', requireTelegramUser, async (req, res) => {
  if (!req.isAdmin) return res.status(403).json({ ok: false, error: 'Нет доступа' });
  const digits = String(req.body?.codeDigits || '').replace(/\D/g, '').slice(0, 5);
  if (digits.length !== 5) return res.status(400).json({ ok: false, error: 'Нужно 5 цифр' });
  let ownerTgId = UPSTASH_URL && UPSTASH_TOKEN ? await redisCmd(['GET', `code_owner:${digits}`]) : null;
  if (!ownerTgId) {
    for (const [id, code] of memUsersByTgId.entries()) if (code === digits) ownerTgId = id;
  }
  return res.json({ ok: true, codeFull: `NC-${digits}`, exists: Boolean(ownerTgId), ownerTgId });
});

app.use(express.static(path.join(process.cwd(), 'public')));
app.get('/', (req, res) => {
  res.sendFile(path.join(process.cwd(), 'public', 'index.html'));
});

if (process.env.VERCEL !== '1') {
  app.listen(Number(process.env.PORT || 3000), () => console.log('Server running on http://localhost:3000'));
}

export default app;
