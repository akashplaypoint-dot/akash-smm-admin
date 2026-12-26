'use strict';
/*
 * SKY SMM — REAL Admin Panel (owner only)
 * - Login: Firebase Auth (Google / email-link). Server verifies the ID token
 *   via Google JWKS AND the email must be in ADMIN_EMAILS — else 403.
 * - Controls the live panel data in Supabase (smm_profiles/orders/deposits)
 *   with the service_role key (server env only, never sent to browser).
 * - BD SMM Panel API key also server env only.
 */
const path = require('path');
const crypto = require('crypto');
const express = require('express');

const PORT = process.env.PORT || 3000;
const BDSMM_API_KEY = process.env.BDSMM_API_KEY || '';
const BDSMM_API_URL = process.env.BDSMM_API_URL || 'https://bdsmmpanel.com/api/v2';
const MARKUP_PERCENT = parseFloat(process.env.MARKUP_PERCENT || '20');
const USD_BDT_RATE = parseFloat(process.env.USD_BDT_RATE || '120');
const BKASH_NUMBER = process.env.BKASH_NUMBER || '01719411980';
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/rest\/v1\/?$/, '').replace(/\/$/, '');
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || 'akashplaypoint@gmail.com')
  .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
// Firebase Auth (public web config — safe to send to browser)
const FIREBASE_PROJECT_ID = process.env.FIREBASE_PROJECT_ID || 'akash-smm-panel-8e1e3';
const FIREBASE_CONFIG = {
  apiKey: process.env.FIREBASE_API_KEY || 'AIzaSyAx4zSOUEs0OnebwNmKbnGzCaKQimgIsOc',
  authDomain: process.env.FIREBASE_AUTH_DOMAIN || 'akash-smm-panel-8e1e3.firebaseapp.com',
  projectId: FIREBASE_PROJECT_ID,
  appId: process.env.FIREBASE_APP_ID || '1:928269923384:web:ef5ef7b405610fe073a2cd',
};

let db = null;
if (SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY) {
  const { createClient } = require('@supabase/supabase-js');
  db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const round2 = (n) => Math.round(n * 100) / 100;
// ---- DB-backed settings + overrides (shared with public site, settings.sql) ----
const ENV_SETTINGS = {
  markup_percent: MARKUP_PERCENT, usd_bdt_rate: USD_BDT_RATE,
  bkash_number: BKASH_NUMBER, min_deposit: parseFloat(process.env.MIN_DEPOSIT || '10'),
};
let settingsCache = { at: 0, data: null };
async function getSettings(force) {
  if (!force && settingsCache.data && Date.now() - settingsCache.at < 30 * 1000) return settingsCache.data;
  const data = { ...ENV_SETTINGS, overrides: {}, source: 'env', db_ready: false };
  if (db) {
    try {
      const [setRes, ovRes] = await Promise.all([
        db.from('smm_settings').select('key,value'),
        db.from('smm_service_overrides').select('*'),
      ]);
      if (!setRes.error && Array.isArray(setRes.data)) {
        for (const row of setRes.data) {
          if (row.key in ENV_SETTINGS && row.value !== null && row.value !== '') data[row.key] = row.value;
        }
        data.source = 'db'; data.db_ready = true;
      }
      if (!ovRes.error && Array.isArray(ovRes.data)) {
        for (const o of ovRes.data) data.overrides[String(o.service_id)] = o;
      }
    } catch (_) { /* settings.sql not run yet -> env fallback */ }
  }
  data.markup_percent = parseFloat(data.markup_percent) || 0;
  data.usd_bdt_rate = parseFloat(data.usd_bdt_rate) || USD_BDT_RATE;
  data.min_deposit = parseFloat(data.min_deposit) || 10;
  data.bkash_number = String(data.bkash_number || BKASH_NUMBER);
  settingsCache = { at: Date.now(), data };
  return data;
}
const sellRateBdt = (rateUsd, st) =>
  round2(parseFloat(rateUsd) * (1 + st.markup_percent / 100) * st.usd_bdt_rate);

async function upstream(params) {
  if (!BDSMM_API_KEY) {
    const e = new Error('BDSMM_API_KEY is not set on the server');
    e.code = 'NO_API_KEY';
    throw e;
  }
  const res = await fetch(BDSMM_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ key: BDSMM_API_KEY, ...params }),
  });
  const data = await res.json().catch(() => null);
  if (!data) throw new Error('Upstream API returned an unreadable response');
  if (data.error) throw new Error(String(data.error));
  return data;
}

// ---- auth: Firebase ID token + admin email allowlist ----
let jwksCache = { at: 0, keys: null };
async function firebaseKeys() {
  if (jwksCache.keys && Date.now() - jwksCache.at < 60 * 60 * 1000) return jwksCache.keys;
  const res = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
  const data = await res.json();
  jwksCache = { at: Date.now(), keys: data.keys || [] };
  return jwksCache.keys;
}
const b64url = (x) => Buffer.from(x.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
async function verifyFirebaseToken(token) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('bad token');
  const header = JSON.parse(b64url(parts[0]).toString());
  const payload = JSON.parse(b64url(parts[1]).toString());
  if (header.alg !== 'RS256') throw new Error('bad alg');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('bad aud');
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new Error('bad iss');
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < now || !payload.sub) throw new Error('expired');
  const jwk = (await firebaseKeys()).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('unknown kid');
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const ok = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), key, b64url(parts[2]));
  if (!ok) throw new Error('bad signature');
  if (!payload.email) throw new Error('no email');
  return { uid: payload.sub, email: String(payload.email).toLowerCase() };
}

async function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Login required' });
  let fb;
  try {
    fb = await verifyFirebaseToken(token);
  } catch (_) {
    return res.status(401).json({ error: 'Session expired, login again' });
  }
  if (!ADMIN_EMAILS.includes(fb.email)) {
    return res.status(403).json({ error: 'এই Admin Panel শুধু মালিকের জন্য। Access denied.' });
  }
  if (!db) return res.status(503).json({ error: 'Server not configured: SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY env missing' });
  req.admin = fb;
  next();
}

// ---- public (no data) ----
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'akash-smm-admin',
    configured: { bdsmmpanel_api_key: !!BDSMM_API_KEY, supabase: !!db },
  });
});
app.get('/api/config', (req, res) => res.json({ firebase: FIREBASE_CONFIG }));

// ---- admin API (all owner-only) ----
app.get('/api/admin/me', requireAdmin, (req, res) => res.json({ email: req.admin.email, is_admin: true }));

app.get('/api/admin/dashboard', requireAdmin, async (req, res) => {
  try {
    const [profiles, orders, deposits] = await Promise.all([
      db.from('smm_profiles').select('balance'),
      db.from('smm_orders').select('charge_bdt,status,created_at'),
      db.from('smm_deposits').select('amount_bdt,status'),
    ]);
    for (const r of [profiles, orders, deposits]) if (r.error) throw r.error;
    const today = new Date(); today.setHours(0, 0, 0, 0);
    let upstreamBalance = null, upstreamError = null;
    try { upstreamBalance = await upstream({ action: 'balance' }); }
    catch (e) { upstreamError = e.message; }
    res.json({
      users: profiles.data.length,
      total_user_balance_bdt: round2(profiles.data.reduce((s, p) => s + Number(p.balance || 0), 0)),
      orders: orders.data.length,
      orders_today: orders.data.filter((o) => new Date(o.created_at) >= today).length,
      revenue_bdt: round2(orders.data.reduce((s, o) => s + Number(o.charge_bdt || 0), 0)),
      pending_deposits: deposits.data.filter((d) => d.status === 'pending').length,
      pending_deposit_bdt: round2(deposits.data.filter((d) => d.status === 'pending')
        .reduce((s, d) => s + Number(d.amount_bdt || 0), 0)),
      approved_deposit_bdt: round2(deposits.data.filter((d) => d.status === 'approved')
        .reduce((s, d) => s + Number(d.amount_bdt || 0), 0)),
      upstream_balance: upstreamBalance,
      upstream_error: upstreamError,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/users', requireAdmin, async (req, res) => {
  const q = String(req.query.q || '').trim();
  let query = db.from('smm_profiles').select('*').order('created_at', { ascending: false }).limit(500);
  if (q) query = query.ilike('email', `%${q}%`);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ users: data });
});

// Balance add/subtract: amount positive = add, negative = subtract (atomic RPCs)
app.post('/api/admin/users/:id/balance', requireAdmin, async (req, res) => {
  const amount = round2(parseFloat(req.body.amount));
  if (!amount || Number.isNaN(amount)) return res.status(400).json({ error: 'Amount দাও (যোগ হলে +, বিয়োগ হলে -)' });
  const { data: user, error } = await db.from('smm_profiles').select('*').eq('id', req.params.id).maybeSingle();
  if (error || !user) return res.status(404).json({ error: 'User not found' });
  const fn = amount > 0 ? 'smm_add_balance' : 'smm_deduct_balance';
  const { data: newBalance, error: rErr } = await db.rpc(fn, { p_user: user.id, p_amount: Math.abs(amount) });
  if (rErr) return res.status(500).json({ error: rErr.message });
  if (newBalance === null) return res.status(402).json({ error: 'User-এর balance অত কমানো যাবে না (insufficient)' });
  res.json({ ok: true, email: user.email, balance: Number(newBalance) });
});

app.get('/api/admin/deposits', requireAdmin, async (req, res) => {
  const status = String(req.query.status || '').trim();
  let query = db.from('smm_deposits').select('*, smm_profiles(email)')
    .order('created_at', { ascending: false }).limit(200);
  if (['pending', 'approved', 'rejected'].includes(status)) query = query.eq('status', status);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ deposits: data });
});

app.post('/api/admin/deposits/:id/:action', requireAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const action = req.params.action;
  if (!['approve', 'reject'].includes(action)) return res.status(400).json({ error: 'Unknown action' });
  const { data: dep, error } = await db.from('smm_deposits').select('*').eq('id', id).maybeSingle();
  if (error || !dep) return res.status(404).json({ error: 'Deposit not found' });
  if (dep.status !== 'pending') return res.status(409).json({ error: `Already ${dep.status}` });
  const newStatus = action === 'approve' ? 'approved' : 'rejected';
  // Claim first so double-clicks can't credit twice
  const { data: claimed, error: cErr } = await db.from('smm_deposits')
    .update({ status: newStatus, reviewed_by: req.admin.email, reviewed_at: new Date().toISOString() })
    .eq('id', id).eq('status', 'pending').select().single();
  if (cErr || !claimed) return res.status(409).json({ error: 'Already reviewed' });
  if (action === 'approve') {
    const { error: bErr } = await db.rpc('smm_add_balance', { p_user: dep.user_id, p_amount: dep.amount_bdt });
    if (bErr) return res.status(500).json({ error: `Approved but balance credit failed: ${bErr.message}` });
  }
  res.json({ ok: true, deposit: claimed });
});

app.get('/api/admin/orders', requireAdmin, async (req, res) => {
  const q = String(req.query.q || '').trim();
  let query = db.from('smm_orders').select('*, smm_profiles(email)')
    .order('created_at', { ascending: false }).limit(200);
  if (q) query = query.or(`service_name.ilike.%${q}%,link.ilike.%${q}%,status.ilike.%${q}%`);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ orders: data });
});

async function loadOrder(req, res) {
  const { data, error } = await db.from('smm_orders').select('*').eq('id', req.params.id).maybeSingle();
  if (error || !data) { res.status(404).json({ error: 'Order not found' }); return null; }
  if (!data.upstream_order_id) { res.status(400).json({ error: 'No upstream order id' }); return null; }
  return data;
}

app.post('/api/admin/orders/:id/status', requireAdmin, async (req, res) => {
  try {
    const order = await loadOrder(req, res); if (!order) return;
    const st = await upstream({ action: 'status', order: order.upstream_order_id });
    const { data, error } = await db.from('smm_orders').update({
      status: st.status || order.status,
      start_count: st.start_count != null ? parseInt(st.start_count, 10) : order.start_count,
      remains: st.remains != null ? parseInt(st.remains, 10) : order.remains,
      updated_at: new Date().toISOString(),
    }).eq('id', order.id).select().single();
    if (error) throw error;
    res.json({ ok: true, order: data, upstream: st });
  } catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

app.post('/api/admin/orders/:id/refill', requireAdmin, async (req, res) => {
  try {
    const order = await loadOrder(req, res); if (!order) return;
    const out = await upstream({ action: 'refill', order: order.upstream_order_id });
    res.json({ ok: true, refill: out });
  } catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

app.post('/api/admin/orders/:id/cancel', requireAdmin, async (req, res) => {
  try {
    const order = await loadOrder(req, res); if (!order) return;
    const out = await upstream({ action: 'cancel', orders: order.upstream_order_id });
    res.json({ ok: true, cancel: out });
  } catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

// Refresh all unfinished orders at once
app.post('/api/admin/orders/refresh-all', requireAdmin, async (req, res) => {
  try {
    const { data: open } = await db.from('smm_orders').select('*')
      .not('status', 'in', '("Completed","Canceled","Cancelled")')
      .not('upstream_order_id', 'is', null).limit(100);
    if (!open || !open.length) return res.json({ updated: 0 });
    const statuses = await upstream({ action: 'status', orders: open.map((o) => o.upstream_order_id).join(',') });
    let updated = 0;
    for (const o of open) {
      const st = statuses[String(o.upstream_order_id)];
      if (!st || st.error) continue;
      await db.from('smm_orders').update({
        status: st.status || o.status,
        start_count: st.start_count != null ? parseInt(st.start_count, 10) : o.start_count,
        remains: st.remains != null ? parseInt(st.remains, 10) : o.remains,
        updated_at: new Date().toISOString(),
      }).eq('id', o.id);
      updated++;
    }
    res.json({ updated });
  } catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

let servicesCache = { at: 0, list: null };
app.get('/api/admin/services', requireAdmin, async (req, res) => {
  try {
    if (!servicesCache.list || Date.now() - servicesCache.at > 5 * 60 * 1000) {
      const raw = await upstream({ action: 'services' });
      servicesCache = {
        at: Date.now(),
        list: (Array.isArray(raw) ? raw : []).map((s) => ({
          service: s.service, name: s.name, category: s.category || 'Other',
          type: s.type || 'Default', min: parseInt(s.min, 10) || 1, max: parseInt(s.max, 10) || 0,
          refill: !!s.refill, cancel: !!s.cancel,
          rate_usd_per_1000: parseFloat(s.rate),
        })),
      };
    }
    const st = await getSettings(true);
    const all = servicesCache.list.map((s) => {
      const o = st.overrides[String(s.service)];
      const auto = sellRateBdt(s.rate_usd_per_1000, st);
      const hasOverride = !!(o && o.price_bdt_per_1000 !== null && o.price_bdt_per_1000 !== undefined);
      return {
        ...s,
        auto_rate_bdt_per_1000: auto,
        rate_bdt_per_1000: hasOverride ? round2(parseFloat(o.price_bdt_per_1000)) : auto,
        price_override: hasOverride ? round2(parseFloat(o.price_bdt_per_1000)) : null,
        enabled: !o || o.enabled !== false,
        custom_name: (o && o.custom_name) || '',
        display_name: (o && o.custom_name) ? o.custom_name : s.name,
      };
    });
    const q = String(req.query.q || '').trim().toLowerCase();
    const list = q
      ? all.filter((s) => (s.name + ' ' + s.display_name + ' ' + s.category + ' ' + s.service).toLowerCase().includes(q))
      : all;
    res.json({
      count: list.length, total: all.length, services: list.slice(0, 500),
      markup_percent: st.markup_percent, usd_bdt_rate: st.usd_bdt_rate, db_ready: st.db_ready,
    });
  } catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

// Edit one service: price per 1000 (BDT), enable/disable, custom name.
// price_bdt_per_1000: null = reset to auto price (markup-based).
app.post('/api/admin/services/:id/override', requireAdmin, async (req, res) => {
  try {
    const serviceId = String(req.params.id).trim();
    if (!serviceId) return res.status(400).json({ error: 'Service ID দাও' });
    const st = await getSettings(true);
    if (!st.db_ready) return res.status(503).json({ error: 'আগে Supabase-এ settings.sql চালাও' });
    const existing = st.overrides[serviceId] || {};
    const row = {
      service_id: serviceId,
      price_bdt_per_1000: existing.price_bdt_per_1000 ?? null,
      enabled: existing.enabled !== false,
      custom_name: existing.custom_name || null,
      updated_at: new Date().toISOString(),
    };
    if ('price_bdt_per_1000' in req.body) {
      const v = req.body.price_bdt_per_1000;
      if (v === null || v === '') row.price_bdt_per_1000 = null;
      else {
        const n = round2(parseFloat(v));
        if (Number.isNaN(n) || n < 0) return res.status(400).json({ error: 'দাম ০ বা তার বেশি হতে হবে (৳/1000)' });
        row.price_bdt_per_1000 = n;
      }
    }
    if ('enabled' in req.body) row.enabled = !!req.body.enabled;
    if ('custom_name' in req.body) {
      const cn = String(req.body.custom_name || '').trim();
      row.custom_name = cn ? cn.slice(0, 200) : null;
    }
    const { data, error } = await db.from('smm_service_overrides')
      .upsert(row, { onConflict: 'service_id' }).select().single();
    if (error) throw error;
    settingsCache = { at: 0, data: null };
    res.json({ ok: true, override: data, note: 'Public site-এ ~৩০ সেকেন্ডের মধ্যে বদলে যাবে' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Remove override entirely (back to auto price + enabled + original name)
app.post('/api/admin/services/:id/reset', requireAdmin, async (req, res) => {
  const { error } = await db.from('smm_service_overrides').delete().eq('service_id', String(req.params.id));
  if (error) return res.status(500).json({ error: error.message });
  settingsCache = { at: 0, data: null };
  res.json({ ok: true });
});

app.get('/api/admin/upstream-balance', requireAdmin, async (req, res) => {
  try { res.json({ upstream_balance: await upstream({ action: 'balance' }) }); }
  catch (err) { res.status(err.code === 'NO_API_KEY' ? 503 : 502).json({ error: err.message }); }
});

app.get('/api/admin/settings', requireAdmin, async (req, res) => {
  const st = await getSettings(true);
  res.json({
    markup_percent: st.markup_percent,
    usd_bdt_rate: st.usd_bdt_rate,
    bkash_number: st.bkash_number,
    min_deposit: st.min_deposit,
    settings_source: st.source,
    db_ready: st.db_ready,
    overrides_count: Object.keys(st.overrides).length,
    admin_emails: ADMIN_EMAILS,
    firebase_project: FIREBASE_PROJECT_ID,
    configured: { bdsmmpanel_api_key: !!BDSMM_API_KEY, supabase: !!db },
    note: st.db_ready
      ? 'এখানে বদলালেই public site-এ ~৩০ সেকেন্ডের মধ্যে বদলে যাবে।'
      : 'আগে Supabase SQL Editor-এ settings.sql চালাও, তারপর এখান থেকে সব বদলানো যাবে।',
  });
});

app.post('/api/admin/settings', requireAdmin, async (req, res) => {
  try {
    const st = await getSettings(true);
    if (!st.db_ready) return res.status(503).json({ error: 'আগে Supabase-এ settings.sql চালাও' });
    const rows = [];
    const num = (key, min, max, label) => {
      if (!(key in req.body)) return null;
      const n = parseFloat(req.body[key]);
      if (Number.isNaN(n) || n < min || n > max) return `${label} ${min}–${max}-এর মধ্যে হতে হবে`;
      rows.push({ key, value: n, updated_at: new Date().toISOString() });
      return null;
    };
    const err = num('markup_percent', 0, 1000, 'Markup %')
      || num('usd_bdt_rate', 1, 10000, 'Dollar rate')
      || num('min_deposit', 1, 1000000, 'Min deposit');
    if (err) return res.status(400).json({ error: err });
    if ('bkash_number' in req.body) {
      const bk = String(req.body.bkash_number || '').trim();
      if (!/^01[3-9]\d{8}$/.test(bk)) return res.status(400).json({ error: 'সঠিক bKash নম্বর দাও (01XXXXXXXXX)' });
      rows.push({ key: 'bkash_number', value: bk, updated_at: new Date().toISOString() });
    }
    if (!rows.length) return res.status(400).json({ error: 'বদলানোর কিছু পাঠাও' });
    const { error } = await db.from('smm_settings').upsert(rows, { onConflict: 'key' });
    if (error) throw error;
    settingsCache = { at: 0, data: null };
    const fresh = await getSettings(true);
    res.json({
      ok: true, markup_percent: fresh.markup_percent, usd_bdt_rate: fresh.usd_bdt_rate,
      bkash_number: fresh.bkash_number, min_deposit: fresh.min_deposit,
      note: 'Public site-এ ~৩০ সেকেন্ডের মধ্যে বদলে যাবে',
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

if (require.main === module) {
  app.listen(PORT, () => console.log(`SKY SMM Admin running on port ${PORT}`));
}
module.exports = app;
