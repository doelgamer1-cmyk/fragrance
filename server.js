const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const SECRET = process.env.JWT_SECRET;
if (!SECRET || !process.env.DATABASE_URL) throw new Error('Set DATABASE_URL and JWT_SECRET');

const app = express();
app.use(express.json({ limit: '100kb' }));
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const q = (t, p) => pool.query(t, p);
const wrap = f => (req, res) => f(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const bad = (res, m, c = 400) => res.status(c).json({ error: m });
const tok = u => jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: '7d' });
const pub = u => ({ id: u.id, name: u.name, role: u.role });
const int = (v, min = 0, max = 1e7) => { const n = Number(v); return Number.isInteger(n) && n >= min && n <= max ? n : null; };
const str = (v, n) => String(v || '').trim().slice(0, n);

function auth(req, res, next) {
  try { req.u = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET); next(); }
  catch { bad(res, 'Log in first', 401); }
}
const adminOnly = (req, res, next) => (req.u.role === 'admin' ? next() : bad(res, 'Admins only', 403));

// ---------- Auth ----------
app.post('/api/register', wrap(async (req, res) => {
  const email = str(req.body.email, 120).toLowerCase(), name = str(req.body.name, 40), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email)) return bad(res, 'Enter a valid email.');
  if (name.length < 2) return bad(res, 'Enter your name.');
  if (pw.length < 8) return bad(res, 'Password must be at least 8 characters.');
  const role = process.env.ADMIN_EMAIL && email === process.env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'buyer';
  try {
    const r = await q('insert into users(email,name,pass_hash,role) values($1,$2,$3,$4) returning id,name,role', [email, name, await bcrypt.hash(pw, 10), role]);
    res.json({ token: tok(r.rows[0]), user: pub(r.rows[0]) });
  } catch (e) { if (e.code === '23505') return bad(res, 'That email is already registered.'); throw e; }
}));

app.post('/api/login', wrap(async (req, res) => {
  const r = await q('select * from users where email=$1', [str(req.body.email, 120).toLowerCase()]);
  const u = r.rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Wrong email or password.', 401);
  res.json({ token: tok(u), user: pub(u) });
}));

app.get('/api/me', auth, wrap(async (req, res) => {
  const r = await q('select id,name,role from users where id=$1', [req.u.id]);
  r.rows[0] ? res.json({ user: pub(r.rows[0]) }) : bad(res, 'Log in first', 401);
}));

// ---------- Public data (shaped for the frontend) ----------
app.get('/api/data', wrap(async (req, res) => {
  const [p, u, l, i] = await Promise.all([
    q('select * from perfumes order by id'),
    q('select id,name,verified,location from users'),
    q('select * from listings where sold=false or kind=$1 order by created_at desc', ['partial']),
    q(`select i.*, u.name uname, coalesce((select json_agg(o.text order by o.id) from iso_offers o where o.iso_id=i.id),'[]'::json) offers
       from isos i join users u on u.id=i.user_id order by i.created_at desc limit 200`)
  ]);
  const SL = {};
  u.rows.forEach(x => (SL[x.id] = { n: x.name, v: x.verified, r: null, tx: 0, loc: x.location || '', ship: 'Ask seller' }));
  const D0 = [], PA = [], RS = [];
  l.rows.forEach(r => {
    const d = r.details, t = +new Date(r.created_at), b = { id: r.id, pid: r.perfume_id, s: r.seller_id, t };
    if (r.kind === 'decant') D0.push({ ...b, q: d.q, u: 0 });
    else if (r.kind === 'partial') PA.push({ ...b, cap: d.cap, rem: d.rem, price: r.price, cond: d.cond, box: d.box, batch: d.batch || 'Not provided', loc: d.loc, sold: r.sold });
    else RS.push({ ...b, cap: d.cap, price: r.price, cond: d.cond, orig: d.orig, loc: d.loc });
  });
  const now = Date.now();
  res.json({
    P: p.rows.map(x => ({ id: x.id, n: x.name, b: x.brand, c: x.concentration || '', yr: x.release_year || '', t: x.notes || '', sz: x.sizes || [], col: '#2b2620' })),
    SL, D0, PA, RS,
    ISO: i.rows.map(x => ({
      id: x.id, uid: x.user_id, n: x.perfume, type: x.purchase_type, min: x.min_budget || 0, max: x.max_budget || 0,
      qty: x.qty || 'Any', loc: 'Any', by: x.uname, offers: x.offers,
      st: x.status === 'open' && x.expires_on && new Date(x.expires_on).getTime() < now ? 'expired' : x.status
    }))
  });
}));

// ---------- Admin: catalogue ----------
app.post('/api/perfumes', auth, adminOnly, wrap(async (req, res) => {
  const name = str(req.body.name, 80), brand = str(req.body.brand, 60);
  if (!name || !brand) return bad(res, 'Name and brand are required.');
  const sizes = (Array.isArray(req.body.sizes) ? req.body.sizes : []).map(n => int(n, 1, 1000)).filter(Boolean).slice(0, 10);
  const r = await q('insert into perfumes(name,brand,concentration,notes,sizes) values($1,$2,$3,$4,$5) returning id',
    [name, brand, str(req.body.concentration, 20), str(req.body.notes, 200), sizes]);
  res.json({ id: r.rows[0].id });
}));

app.post('/api/users/:id/verify', auth, adminOnly, wrap(async (req, res) => {
  await q('update users set verified=true where id=$1', [int(req.params.id, 1)]);
  res.json({ ok: true });
}));

// ---------- Listings ----------
app.post('/api/listings', auth, wrap(async (req, res) => {
  const b = req.body, kind = b.kind, pid = int(b.perfume_id, 1);
  if (!['decant', 'partial', 'resale'].includes(kind)) return bad(res, 'Choose a listing type.');
  if (!pid || !(await q('select 1 from perfumes where id=$1', [pid])).rowCount) return bad(res, 'Perfume not found.');
  const d = b.details || {}; let price, details;
  if (kind === 'decant') {
    const qs = (Array.isArray(d.q) ? d.q : []).slice(0, 12).map(x => [int(x[0], 1, 500), int(x[1], 1)]).filter(x => x[0] && x[1]);
    if (!qs.length) return bad(res, 'Add at least one size, e.g. 5:450.');
    details = { q: qs }; price = Math.min(...qs.map(x => x[1]));
  } else {
    price = int(b.price, 1); const cap = int(d.cap, 1, 1000);
    if (!price || !cap) return bad(res, 'Price and bottle capacity are required.');
    if (kind === 'partial') {
      const rem = int(d.rem, 1, cap);
      if (!rem) return bad(res, 'Remaining ml must be between 1 and the capacity.');
      details = { cap, rem, cond: str(d.cond, 40), box: !!d.box, batch: str(d.batch, 40), loc: str(d.loc, 60) };
    } else details = { cap, cond: str(d.cond, 40), orig: int(d.orig, 1) || null, loc: str(d.loc, 60) };
  }
  const r = await q('insert into listings(kind,perfume_id,seller_id,price,details) values($1,$2,$3,$4,$5) returning id', [kind, pid, req.u.id, price, details]);
  res.json({ id: r.rows[0].id });
}));

app.post('/api/listings/:id/sold', auth, wrap(async (req, res) => {
  const r = await q('update listings set sold=true where id=$1 and (seller_id=$2 or $3)', [int(req.params.id, 1), req.u.id, req.u.role === 'admin']);
  r.rowCount ? res.json({ ok: true }) : bad(res, 'Not allowed.', 403);
}));

// ---------- ISO ----------
app.post('/api/iso', auth, wrap(async (req, res) => {
  const b = req.body, n = str(b.n, 80), mn = int(b.min) || 0, mx = int(b.max);
  if (n.length < 2) return bad(res, 'Enter the perfume name.');
  if (!mx || mx < mn) return bad(res, 'Maximum budget must be at least the minimum.');
  const ex = /^\d{4}-\d{2}-\d{2}$/.test(b.expires || '') ? b.expires : null;
  if (!ex || new Date(ex) < new Date()) return bad(res, 'Choose an expiry date in the future.');
  const type = ['Any', 'Decant', 'Partial', 'New'].includes(b.type) ? b.type : 'Any';
  await q('insert into isos(user_id,perfume,purchase_type,qty,min_budget,max_budget,expires_on) values($1,$2,$3,$4,$5,$6,$7)', [req.u.id, n, type, str(b.qty, 80), mn, mx, ex]);
  res.json({ ok: true });
}));

app.post('/api/iso/:id/offer', auth, wrap(async (req, res) => {
  const text = str(req.body.text, 300), id = int(req.params.id, 1);
  if (!text) return bad(res, 'Write your offer.');
  const r = await q("select status from isos where id=$1", [id]);
  if (!r.rowCount || r.rows[0].status !== 'open') return bad(res, 'This request is closed.');
  await q('insert into iso_offers(iso_id,user_id,text) values($1,$2,$3)', [id, req.u.id, `${req.u.name}: ${text}`]);
  res.json({ ok: true });
}));

app.post('/api/iso/:id/status', auth, wrap(async (req, res) => {
  const s = req.body.status;
  if (!['fulfilled', 'cancelled'].includes(s)) return bad(res, 'Invalid status.');
  const r = await q('update isos set status=$1 where id=$2 and user_id=$3', [s, int(req.params.id, 1), req.u.id]);
  r.rowCount ? res.json({ ok: true }) : bad(res, 'Not allowed.', 403);
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.listen(process.env.PORT || 3000, () => console.log('Sillage running'));
