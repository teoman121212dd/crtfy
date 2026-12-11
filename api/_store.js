import crypto from 'node:crypto';
import { createClient } from 'redis';

// Server-side ONLY private key (set PRIVATE_KEY in Vercel Environment Variables)
const SERVER_PRIVATE_KEY = process.env.PRIVATE_KEY || 'Gu92UP4op3ciEENdh&QgfWk9L4cLgz&fzch#bFYu4V74U^hZYFot3rzyHsCmpMyw';

// Admin SHA-256 hashes (vely242 & zero242, 62-char passwords)
const ADMIN_HASHES = {
  vely242: '57ec62ff9b18f240827073eb98180775be89b83ee93d390118bae0dd64654fa6',
  zero242: 'ef3a3239a1783d28d948a0f3e10d9130f59d9be140f9e12c888d7b78df006c99'
};

const mem = globalThis.__certifyMem || (globalThis.__certifyMem = {
  serverStatus: 'server_on',
  users: {}
});

let redisClient = null;
async function getRedis() {
  if (!process.env.REDIS_URL) return null;
  if (!redisClient) {
    redisClient = createClient({ url: process.env.REDIS_URL });
    redisClient.on('error', () => {});
  }
  if (!redisClient.isOpen) {
    await redisClient.connect();
  }
  return redisClient;
}

export async function getServerStatus() {
  try {
    const r = await getRedis();
    if (r) {
      const val = await r.get('certify:server_status');
      if (val === 'server_on' || val === 'server_off') return val;
    }
  } catch {}
  return mem.serverStatus;
}

export async function setServerStatus(status) {
  const clean = status === 'server_off' ? 'server_off' : 'server_on';
  mem.serverStatus = clean;
  try {
    const r = await getRedis();
    if (r) await r.set('certify:server_status', clean);
  } catch {}
  return clean;
}

export async function getAllUsers() {
  try {
    const r = await getRedis();
    if (r) {
      const raw = await r.get('certify:users');
      if (raw) return JSON.parse(raw);
    }
  } catch {}
  return mem.users;
}

export async function saveAllUsers(users) {
  mem.users = users;
  try {
    const r = await getRedis();
    if (r) await r.set('certify:users', JSON.stringify(users));
  } catch {}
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
