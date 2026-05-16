import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import { createServer } from 'http';
import { Server as SocketIOServer } from 'socket.io';
import pg from 'pg';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const { Pool } = pg;

const PORT = Number(process.env.PORT ?? 3000);
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'dev-refresh-secret';
const GROQ_API_KEY = process.env.GROQ_API_KEY || '';

// ── DB (optional — falls back to flat JSON if no DATABASE_URL) ────────────────
let pool = null;
if (process.env.DATABASE_URL) {
  pool = new Pool({ connectionString: process.env.DATABASE_URL });
  pool.on('error', (e) => console.warn('[DB] pool error:', e.message));
}

// ── Flat JSON data store (used when no DB) ────────────────────────────────────
const DATA_DIR = resolve(__dirname, 'data');
mkdirSync(DATA_DIR, { recursive: true });

function loadJSON(file, def = {}) {
  const p = resolve(DATA_DIR, file);
  try { return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : def; } catch { return def; }
}
function saveJSON(file, data) {
  writeFileSync(resolve(DATA_DIR, file), JSON.stringify(data, null, 2));
}

// ── JWT ───────────────────────────────────────────────────────────────────────
function signAccess(payload) { return jwt.sign(payload, JWT_SECRET, { expiresIn: '15m' }); }
function signRefresh(payload) { return jwt.sign(payload, JWT_REFRESH_SECRET, { expiresIn: '7d' }); }

function authMiddleware(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(h.slice(7), JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── App ───────────────────────────────────────────────────────────────────────
const app = express();
const httpServer = createServer(app);
const io = new SocketIOServer(httpServer, { cors: { origin: '*' } });

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json());

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

// ── AUTH ──────────────────────────────────────────────────────────────────────
app.post('/auth/register', authLimiter, async (req, res) => {
  const { email, phone, password, name } = req.body;
  if (!password || (!email && !phone)) return res.status(400).json({ error: 'email/phone and password required' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  try {
    const hash = await bcrypt.hash(password, 12);
    if (pool) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const ws = await client.query("INSERT INTO workspaces (name) VALUES ($1) RETURNING id", [name || email || phone]);
        const workspaceId = ws.rows[0].id;
        const u = await client.query(
          "INSERT INTO users (workspace_id, email, phone, password_hash, name, role) VALUES ($1,$2,$3,$4,$5,'admin') RETURNING id",
          [workspaceId, email || null, phone || null, hash, name || null]
        );
        const userId = u.rows[0].id;
        await client.query('COMMIT');
        const payload = { userId, workspaceId, role: 'admin' };
        const accessToken = signAccess(payload);
        const refreshToken = signRefresh(payload);
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
        await pool.query("INSERT INTO auth_sessions (user_id, refresh_token, expires_at) VALUES ($1,$2,$3)", [userId, refreshToken, expiresAt]);
        return res.json({ ok: true, accessToken, refreshToken, user: { id: userId, workspaceId, email, phone, name, role: 'admin' } });
      } catch (e) {
        await client.query('ROLLBACK');
        if (e.code === '23505') return res.status(409).json({ error: 'Email or phone already registered' });
        throw e;
      } finally { client.release(); }
    } else {
      // Flat JSON fallback
      const users = loadJSON('users.json', {});
      const key = email || phone;
      if (users[key]) return res.status(409).json({ error: 'Already registered' });
      const userId = Date.now().toString(36);
      const workspaceId = userId;
      users[key] = { id: userId, workspaceId, email: email || null, phone: phone || null, name: name || null, role: 'admin', passwordHash: hash };
      saveJSON('users.json', users);
      const payload = { userId, workspaceId, role: 'admin' };
      return res.json({ ok: true, accessToken: signAccess(payload), refreshToken: signRefresh(payload), user: { id: userId, workspaceId, email, phone, name, role: 'admin' } });
    }
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/auth/login', authLimiter, async (req, res) => {
  const { email, phone, password } = req.body;
  if (!password || (!email && !phone)) return res.status(400).json({ error: 'email/phone and password required' });
  try {
    if (pool) {
      const field = email ? 'email' : 'phone';
      const r = await pool.query(`SELECT id, workspace_id, password_hash, name, role, status FROM users WHERE ${field} = $1 AND deleted_at IS NULL`, [email || phone]);
      if (!r.rows.length) return res.status(401).json({ error: 'Invalid credentials' });
      const user = r.rows[0];
      if (user.status !== 'active') return res.status(403).json({ error: 'Account not active' });
      if (!await bcrypt.compare(password, user.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });
      const payload = { userId: user.id, workspaceId: user.workspace_id, role: user.role };
      const accessToken = signAccess(payload);
      const refreshToken = signRefresh(payload);
      await pool.query("INSERT INTO auth_sessions (user_id, refresh_token, expires_at) VALUES ($1,$2,$3)", [user.id, refreshToken, new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)]);
      return res.json({ ok: true, accessToken, refreshToken, user: { id: user.id, workspaceId: user.workspace_id, name: user.name, role: user.role } });
    } else {
      const users = loadJSON('users.json', {});
      const key = email || phone;
      const user = users[key];
      if (!user || !await bcrypt.compare(password, user.passwordHash)) return res.status(401).json({ error: 'Invalid credentials' });
      const payload = { userId: user.id, workspaceId: user.workspaceId, role: user.role };
      return res.json({ ok: true, accessToken: signAccess(payload), refreshToken: signRefresh(payload), user: { id: user.id, workspaceId: user.workspaceId, name: user.name, role: user.role } });
    }
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/auth/refresh', async (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: 'refreshToken required' });
  try {
    const decoded = jwt.verify(refreshToken, JWT_REFRESH_SECRET);
    if (pool) {
      const r = await pool.query("SELECT id FROM auth_sessions WHERE refresh_token = $1 AND revoked_at IS NULL AND expires_at > now()", [refreshToken]);
      if (!r.rows.length) return res.status(401).json({ error: 'Invalid or expired refresh token' });
      await pool.query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1", [r.rows[0].id]);
      const payload = { userId: decoded.userId, workspaceId: decoded.workspaceId, role: decoded.role };
      const newAccess = signAccess(payload);
      const newRefresh = signRefresh(payload);
      await pool.query("INSERT INTO auth_sessions (user_id, refresh_token, expires_at) VALUES ($1,$2,$3)", [decoded.userId, newRefresh, new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)]);
      return res.json({ ok: true, accessToken: newAccess, refreshToken: newRefresh });
    } else {
      const payload = { userId: decoded.userId, workspaceId: decoded.workspaceId, role: decoded.role };
      return res.json({ ok: true, accessToken: signAccess(payload), refreshToken: signRefresh(payload) });
    }
  } catch { res.status(401).json({ error: 'Invalid refresh token' }); }
});

app.post('/auth/logout', authMiddleware, async (req, res) => {
  if (pool) await pool.query("UPDATE auth_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [req.user.userId]).catch(() => {});
  res.json({ ok: true });
});

app.get('/auth/me', authMiddleware, async (req, res) => {
  if (pool) {
    const r = await pool.query("SELECT id, workspace_id, email, phone, name, role FROM users WHERE id = $1", [req.user.userId]);
    if (!r.rows.length) return res.status(404).json({ error: 'User not found' });
    return res.json(r.rows[0]);
  }
  res.json({ id: req.user.userId, workspaceId: req.user.workspaceId, role: req.user.role });
});

// ── SETTINGS (Groq key) ───────────────────────────────────────────────────────
app.get('/api/settings/groq-key', authMiddleware, (_req, res) => {
  res.json({ key: GROQ_API_KEY });
});

// ── PROFILES ──────────────────────────────────────────────────────────────────
app.get('/api/profiles', authMiddleware, (_req, res) => res.json(Object.values(loadJSON('profiles.json', {}))));
app.get('/api/profiles/:phone', authMiddleware, (req, res) => {
  const p = loadJSON('profiles.json', {})[req.params.phone];
  p ? res.json(p) : res.status(404).json({ error: 'Not found' });
});
app.post('/api/profiles', authMiddleware, (req, res) => {
  const profile = req.body;
  if (!profile.phone) return res.status(400).json({ error: 'phone required' });
  const profiles = loadJSON('profiles.json', {});
  profiles[profile.phone] = { ...profiles[profile.phone], ...profile, updatedAt: new Date().toISOString() };
  saveJSON('profiles.json', profiles);
  res.json({ ok: true, profile: profiles[profile.phone] });
});
app.delete('/api/profiles/:phone', authMiddleware, (req, res) => {
  const profiles = loadJSON('profiles.json', {});
  delete profiles[req.params.phone];
  saveJSON('profiles.json', profiles);
  res.json({ ok: true });
});

// ── MAPPINGS ──────────────────────────────────────────────────────────────────
app.get('/api/mappings', authMiddleware, (_req, res) => res.json(Object.keys(loadJSON('form_mappings.json', {}))));
app.get('/api/mappings/:formKey', authMiddleware, (req, res) => res.json(loadJSON('form_mappings.json', {})[req.params.formKey] || null));
app.post('/api/mappings/:formKey', authMiddleware, (req, res) => {
  const { updates } = req.body;
  if (!updates) return res.status(400).json({ error: 'updates required' });
  const mappings = loadJSON('form_mappings.json', {});
  const fk = req.params.formKey;
  if (!mappings[fk]) mappings[fk] = {};
  const today = new Date().toISOString().slice(0, 10);
  for (const [sk, { profileKey, delta }] of Object.entries(updates)) {
    const ex = mappings[fk][sk];
    if (ex) {
      ex.fills = (ex.fills || 0) + (delta.fills || 0);
      ex.corrections = (ex.corrections || 0) + (delta.corrections || 0);
      ex.profileKey = profileKey;
      ex.lastSeen = today;
    } else {
      mappings[fk][sk] = { profileKey, fills: delta.fills || 0.5, corrections: delta.corrections || 0, lastSeen: today };
    }
  }
  saveJSON('form_mappings.json', mappings);
  res.json({ ok: true });
});

// ── ADAPTERS ──────────────────────────────────────────────────────────────────
app.get('/api/adapters', (_req, res) => res.json(loadJSON('adapters.json', {})));
app.get('/api/adapters/:hostname', (req, res) => res.json(loadJSON('adapters.json', {})[req.params.hostname] || {}));
app.post('/api/adapters/:hostname', (req, res) => {
  const { componentClass, triggerSelector, optionsContainer, optionSelector, verifySelector } = req.body;
  if (!componentClass || !triggerSelector || !optionSelector) return res.status(400).json({ error: 'componentClass, triggerSelector, optionSelector required' });
  const store = loadJSON('adapters.json', {});
  const h = req.params.hostname;
  if (!store[h]) store[h] = {};
  const ex = store[h][componentClass];
  const today = new Date().toISOString().slice(0, 10);
  store[h][componentClass] = { componentClass, triggerSelector, optionsContainer: optionsContainer || '', optionSelector, verifySelector: verifySelector || '', adapterVersion: (ex?.adapterVersion || 0) + 1, learnedAt: ex?.learnedAt || today, lastUsedAt: today, successCount: ex?.successCount || 0, failureCount: ex?.failureCount || 0, stale: false };
  saveJSON('adapters.json', store);
  res.json({ ok: true, adapter: store[h][componentClass] });
});
app.patch('/api/adapters/:hostname/:componentClass', (req, res) => {
  const { success, stale } = req.body;
  const store = loadJSON('adapters.json', {});
  const adapter = store[req.params.hostname]?.[req.params.componentClass];
  if (!adapter) return res.status(404).json({ error: 'adapter not found' });
  if (success === true) adapter.successCount++;
  if (success === false) adapter.failureCount++;
  if (stale !== undefined) adapter.stale = stale;
  adapter.lastUsedAt = new Date().toISOString().slice(0, 10);
  saveJSON('adapters.json', store);
  res.json({ ok: true });
});
app.delete('/api/adapters/:hostname/:componentClass', (req, res) => {
  const store = loadJSON('adapters.json', {});
  if (store[req.params.hostname]) {
    delete store[req.params.hostname][req.params.componentClass];
    if (!Object.keys(store[req.params.hostname]).length) delete store[req.params.hostname];
    saveJSON('adapters.json', store);
  }
  res.json({ ok: true });
});

// ── SESSIONS ──────────────────────────────────────────────────────────────────
app.post('/api/sessions', authMiddleware, async (req, res) => {
  try {
    const { hostname, semanticFormKey, runtimeVersion, totalFilled, totalFailed, records } = req.body;
    if (pool) {
      const { rows } = await pool.query(
        "INSERT INTO sessions (workspace_id, user_id, hostname, semantic_form_key, runtime_version, schema_version, total_filled, total_failed, records) VALUES ($1,$2,$3,$4,$5,'1.0',$6,$7,$8) RETURNING id",
        [req.user.workspaceId, req.user.userId, hostname, semanticFormKey || null, runtimeVersion, totalFilled || 0, totalFailed || 0, JSON.stringify(records || [])]
      );
      return res.json({ ok: true, id: rows[0].id });
    }
    const sessions = loadJSON('sessions.json', []);
    const entry = { id: Date.now().toString(36), workspaceId: req.user.workspaceId, hostname, semanticFormKey, runtimeVersion, totalFilled: totalFilled || 0, totalFailed: totalFailed || 0, records: records || [], receivedAt: new Date().toISOString() };
    sessions.unshift(entry);
    saveJSON('sessions.json', sessions.slice(0, 500));
    res.json({ ok: true, id: entry.id });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/sessions', authMiddleware, async (req, res) => {
  try {
    if (pool) {
      const { rows } = await pool.query(
        "SELECT id, hostname, semantic_form_key as \"semanticFormKey\", runtime_version as \"runtimeVersion\", total_filled as \"totalFilled\", total_failed as \"totalFailed\", records, created_at as \"receivedAt\" FROM sessions WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 50",
        [req.user.workspaceId]
      );
      return res.json(rows);
    }
    const sessions = loadJSON('sessions.json', []);
    res.json(sessions.filter(s => s.workspaceId === req.user.workspaceId).slice(0, 50));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/sessions/stats', authMiddleware, async (req, res) => {
  try {
    if (pool) {
      const { rows } = await pool.query(
        "SELECT hostname, COUNT(*) as sessions, SUM(total_filled) as \"totalFilled\", SUM(total_failed) as \"totalFailed\" FROM sessions WHERE workspace_id = $1 GROUP BY hostname",
        [req.user.workspaceId]
      );
      return res.json(rows);
    }
    const sessions = loadJSON('sessions.json', []).filter(s => s.workspaceId === req.user.workspaceId);
    const byHost = {};
    sessions.forEach(s => {
      const h = s.hostname || 'unknown';
      if (!byHost[h]) byHost[h] = { hostname: h, sessions: 0, totalFilled: 0, totalFailed: 0 };
      byHost[h].sessions++;
      byHost[h].totalFilled += s.totalFilled || 0;
      byHost[h].totalFailed += s.totalFailed || 0;
    });
    res.json(Object.values(byHost));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── JOBS (Phase A dispatch) ───────────────────────────────────────────────────
app.patch('/api/jobs/:jobId/progress', authMiddleware, async (req, res) => {
  const { sessionId, totalFilled, totalFailed, records, status } = req.body;
  try {
    if (pool) {
      await pool.query(
        "INSERT INTO sessions (workspace_id, user_id, hostname, semantic_form_key, total_filled, total_failed, records, schema_version) VALUES ($1,$2,$3,$4,$5,$6,$7,'1.0') ON CONFLICT DO NOTHING",
        [req.user.workspaceId, req.user.userId, req.body.hostname || null, req.body.semanticFormKey || null, totalFilled || 0, totalFailed || 0, JSON.stringify(records || [])]
      );
    } else {
      const sessions = loadJSON('sessions.json', []);
      sessions.unshift({ id: req.params.jobId, sessionId, workspaceId: req.user.workspaceId, totalFilled, totalFailed, records, status, receivedAt: new Date().toISOString() });
      saveJSON('sessions.json', sessions.slice(0, 500));
    }
    io.emit('job:progress', { jobId: req.params.jobId, sessionId, totalFilled, totalFailed, status });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── CORRECTIONS ───────────────────────────────────────────────────────────────
app.post('/api/corrections', authMiddleware, async (req, res) => {
  try {
    const { hostname, semanticFormKey, trigger, corrections } = req.body;
    if (pool) {
      const { rows } = await pool.query(
        "INSERT INTO corrections (workspace_id, user_id, hostname, semantic_form_key, trigger, corrections) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
        [req.user.workspaceId, req.user.userId, hostname, semanticFormKey || null, trigger, JSON.stringify(corrections || [])]
      );
      return res.json({ ok: true, id: rows[0].id });
    }
    const all = loadJSON('corrections.json', []);
    const entry = { id: Date.now().toString(36), workspaceId: req.user.workspaceId, hostname, semanticFormKey, trigger, corrections: corrections || [], receivedAt: new Date().toISOString() };
    all.unshift(entry);
    saveJSON('corrections.json', all.slice(0, 500));
    res.json({ ok: true, id: entry.id });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── AI PLAN ───────────────────────────────────────────────────────────────────
app.post('/api/ai/plan', async (req, res) => {
  const { observation, mode, provider, apiKey } = req.body;
  if (!observation?.fields || !observation?.profile) return res.status(400).json({ error: 'Missing observation.fields or observation.profile' });
  const key = apiKey || GROQ_API_KEY;
  if (!key) return res.status(400).json({ error: 'No GROQ_API_KEY configured' });
  try {
    const fieldList = observation.fields.map(f => `- ${f.label} (type: ${f.type}, selector: ${f.selector})`).join('\n');
    const profileKeys = Object.entries(observation.profile).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join('\n');
    const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'meta-llama/llama-4-scout-17b-16e-instruct',
        messages: [
          { role: 'system', content: 'You are a form-filling assistant. Return ONLY a JSON array of actions: [{type, target, value, reason}]. Types: fill_text, select_option, skip.' },
          { role: 'user', content: `Form: ${observation.hostname || ''}\nFields:\n${fieldList}\nProfile:\n${profileKeys}\nReturn JSON array.` }
        ],
        max_tokens: 2000, temperature: 0.1
      })
    });
    const data = await r.json();
    const content = data.choices?.[0]?.message?.content || '';
    const match = content.match(/\[[\s\S]*\]/);
    if (!match) return res.json({ actions: [], confidence: 0, provider: 'groq' });
    const actions = JSON.parse(match[0]);
    res.json({ actions, confidence: 1, provider: 'groq', schemaVersion: '1.0', mode: mode || 'plan', reasoningId: Date.now().toString(36) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── EXTENSION ─────────────────────────────────────────────────────────────────
app.get('/api/extension/version', (req, res) => {
  let version = '0.0';
  try { version = JSON.parse(readFileSync(resolve(__dirname, '../extension/manifest.json'), 'utf8')).version; } catch {}
  res.json({ version, download_url: `${req.protocol}://${req.get('host')}/api/extension/download` });
});
app.get('/api/extension/download', (_req, res) => {
  const zip = resolve(__dirname, '../extension.zip');
  if (existsSync(zip)) res.download(zip, 'cybercontrol-autofill.zip');
  else res.status(404).json({ error: 'extension.zip not found' });
});

// ── DEBUG ─────────────────────────────────────────────────────────────────────
let _lastFormCapture = null;
app.post('/api/debug/form', (req, res) => { _lastFormCapture = { ...req.body, receivedAt: new Date().toISOString() }; res.json({ ok: true }); });
app.get('/api/debug/form', (_req, res) => res.json(_lastFormCapture || { error: 'no capture yet' }));

// ── HEALTH ────────────────────────────────────────────────────────────────────
app.get('/api/health', (_req, res) => res.json({ status: 'ok', db: !!pool }));

httpServer.listen(PORT, () => console.log(`[filler] Running on http://localhost:${PORT}`));
process.on('SIGINT', () => httpServer.close(() => process.exit(0)));
