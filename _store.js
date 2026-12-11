import crypto from 'node:crypto';

// Server-side ONLY private key (set PRIVATE_KEY in Vercel Environment Variables)
const SERVER_PRIVATE_KEY = process.env.PRIVATE_KEY || 'Gu92UP4op3ciEENdh&QgfWk9L4cLgz&fzch#bFYu4V74U^hZYFot3rzyHsCmpMyw';

// Admin SHA-256 hashes (vely242 & zero242, 62-char passwords)
const ADMIN_HASHES = {
  vely242: '57ec62ff9b18f240827073eb98180775be89b83ee93d390118bae0dd64654fa6',
  zero242: 'ef3a3239a1783d28d948a0f3e10d9130f59d9be140f9e12c888d7b78df006c99'
};

// In-memory fallback (for local/preview before Vercel KV / Upstash is linked)
const mem = globalThis.__certifyMem || (globalThis.__certifyMem = {
  serverStatus: 'server_on',
  users: {}
});

async function kvCmd(cmd) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) return null;
  const res = await fetch(url, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  if (!res.ok) return null;
  const data = await res.json();
  return data.result;
}

export async function getServerStatus() {
  const val = await kvCmd(['GET', 'certify:server_status']);
  if (val === 'server_on' || val === 'server_off') return val;
  return mem.serverStatus;
}

export async function setServerStatus(status) {
  const clean = status === 'server_off' ? 'server_off' : 'server_on';
  mem.serverStatus = clean;
  await kvCmd(['SET', 'certify:server_status', clean]);
  return clean;
}

export async function getAllUsers() {
  const raw = await kvCmd(['GET', 'certify:users']);
  if (raw) {
    try { return JSON.parse(raw); } catch {}
  }
  return mem.users;
}

export async function saveAllUsers(users) {
  mem.users = users;
  await kvCmd(['SET', 'certify:users', JSON.stringify(users)]);
}

export function sha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

export function verifyAdmin(user, pass) {
  if (!user || !pass) return false;
  const expected = ADMIN_HASHES[user.trim()];
  if (!expected) return false;
  const actual = sha256(`${user.trim()}:${pass}`);
  return crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
}

export function signSession(username) {
  const exp = Date.now() + 1000 * 60 * 60 * 12;
  const payload = Buffer.from(JSON.stringify({ u: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySession(cookieHeader) {
  if (!cookieHeader) return null;
  const match = cookieHeader.match(/(?:^|;\s*)certify_sid=([^;]+)/);
  if (!match) return null;
  const parts = match[1].split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SERVER_PRIVATE_KEY).update(payload).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected)))
    return null;
  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!obj.u || Date.now() > obj.exp) return null;
    return obj.u;
  } catch {
    return null;
  }
}

export function generateRandomPassword(len = 32) {
  const clamped = Math.max(32, Math.min(62, Number(len) || 32));
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-';
  const bytes = crypto.randomBytes(clamped);
  let out = '';
  for (let i = 0; i < clamped; i++) out += chars[bytes[i] % chars.length];
  return out;
}

export function generateRandomUsername() {
  const bytes = crypto.randomBytes(4).toString('hex');
  return `usr_${bytes}`;
}
