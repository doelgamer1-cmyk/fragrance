const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const SECRET = process.env.JWT_SECRET;
if (!SECRET || !process.env.DATABASE_URL) throw new Error('Set DATABASE_URL and JWT_SECRET');

const app = express();
app.set('trust proxy', 1);
app.use('/api/listings', express.json({ limit: '6mb' }));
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

// ---------- Auth (email OTP verification) ----------
const crypto = require('crypto');
const hashOtp = (e, c) => crypto.createHash('sha256').update(e + ':' + c + ':' + SECRET).digest('hex');
const hits = new Map();
const limit = (k, n, ms) => { const now = Date.now(), a = (hits.get(k) || []).filter(t => now - t < ms); if (a.length >= n) return false; a.push(now); hits.set(k, a); return true; };
async function sendMail({ to, subject, text, replyTo }) {
  const key = process.env.BREVO_API_KEY, from = process.env.MAIL_FROM;
  if (!key || !from) { console.error('BREVO_API_KEY or MAIL_FROM missing'); return 'nomail'; }
  const body = { sender: { name: 'Sillage', email: from }, to: [{ email: to }], subject, textContent: text };
  if (replyTo) body.replyTo = { email: replyTo };
  const resp = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': key, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  if (!resp.ok) { console.error('Brevo error', resp.status, await resp.text()); return 'fail'; }
  return 'sent';
}
async function sendOtp(email) {
  const r = await q('select last_sent from email_otps where email=$1', [email]);
  if (r.rowCount && Date.now() - new Date(r.rows[0].last_sent) < 60000) return 'wait';
  const key = process.env.BREVO_API_KEY, from = process.env.MAIL_FROM;
  if (!key || !from) { console.error('BREVO_API_KEY or MAIL_FROM missing'); return 'nomail'; }
  const code = String(crypto.randomInt(100000, 1000000));
  await q(`insert into email_otps(email,code_hash,expires_at,attempts,last_sent) values($1,$2,now()+interval '10 minutes',0,now())
           on conflict(email) do update set code_hash=$2,expires_at=now()+interval '10 minutes',attempts=0,last_sent=now()`, [email, hashOtp(email, code)]);
  return sendMail({ to: email, subject: 'Your Sillage verification code', text: `Your Sillage code is ${code}. It expires in 10 minutes. If you did not request it, ignore this email.` });
}
const otpReply = (res, s, email) => (s === 'sent' || s === 'wait') ? res.json({ needsOtp: true, email }) : bad(res, s === 'nomail' ? 'Email sending is not set up on the server yet (BREVO_API_KEY and MAIL_FROM).' : 'Brevo could not send the code. Check the sender email is verified in Brevo.', 502);

app.post('/api/register', wrap(async (req, res) => {
  const email = str(req.body.email, 120).toLowerCase(), name = str(req.body.name, 40), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email)) return bad(res, 'Enter a valid email.');
  if (name.length < 2) return bad(res, 'Enter your name.');
  if (pw.length < 8) return bad(res, 'Password must be at least 8 characters.');
  const role = process.env.ADMIN_EMAIL && email === process.env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'buyer';
  const r = await q(`insert into users(email,name,pass_hash,role) values($1,$2,$3,$4)
    on conflict(email) do update set name=$2,pass_hash=$3 where users.email_verified=false returning id`, [email, name, await bcrypt.hash(pw, 10), role]);
  if (!r.rowCount) return bad(res, 'That email is already registered. Log in instead.');
  otpReply(res, await sendOtp(email), email);
}));

app.post('/api/login', wrap(async (req, res) => {
  const email = str(req.body.email, 120).toLowerCase();
  const u = (await q('select * from users where email=$1', [email])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Wrong email or password.', 401);
  if (!u.email_verified) return otpReply(res, await sendOtp(email), email);
  res.json({ token: tok(u), user: pub(u) });
}));

app.post('/api/verify', wrap(async (req, res) => {
  const email = str(req.body.email, 120).toLowerCase(), code = str(req.body.code, 6);
  const o = (await q('select * from email_otps where email=$1', [email])).rows[0];
  if (!o || new Date(o.expires_at) < new Date()) return bad(res, 'Code expired. Request a new one.');
  if (o.attempts >= 5) return bad(res, 'Too many attempts. Request a new code.');
  await q('update email_otps set attempts=attempts+1 where email=$1', [email]);
  if (o.code_hash !== hashOtp(email, code)) return bad(res, 'Wrong code.');
  const u = (await q('update users set email_verified=true where email=$1 returning id,name,role', [email])).rows[0];
  await q('delete from email_otps where email=$1', [email]);
  if (!u) return bad(res, 'Account not found.');
  res.json({ token: tok(u), user: pub(u) });
}));

app.post('/api/resend', wrap(async (req, res) => {
  const email = str(req.body.email, 120).toLowerCase();
  const u = (await q('select email_verified from users where email=$1', [email])).rows[0];
  if (u && !u.email_verified) await sendOtp(email);
  res.json({ ok: true });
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
  const [rv, im] = await Promise.all([q('select seller_id, round(avg(rating)::numeric,1)::float avg, count(*)::int n from reviews group by seller_id'), q('select id, listing_id from listing_images order by id')]);
  const rate = {}; rv.rows.forEach(x => (rate[x.seller_id] = x));
  const ph = {}; im.rows.forEach(x => (ph[x.listing_id] = (ph[x.listing_id] || []).concat('/api/images/' + x.id)));
  const SL = {};
  u.rows.forEach(x => (SL[x.id] = { n: x.name, v: x.verified, r: rate[x.id] ? rate[x.id].avg : null, rc: rate[x.id] ? rate[x.id].n : 0, tx: 0, loc: x.location || '', ship: 'Ask seller' }));
  const D0 = [], PA = [], RS = [];
  l.rows.forEach(r => {
    const d = r.details, t = +new Date(r.created_at), b = { id: r.id, pid: r.perfume_id, s: r.seller_id, t, ph: ph[r.id] || [] };
    if (r.kind === 'decant') D0.push({ ...b, q: d.q, u: 0 });
    else if (r.kind === 'partial') PA.push({ ...b, cap: d.cap, rem: d.rem, price: r.price, cond: d.cond, box: d.box, batch: d.batch || 'Not provided', loc: d.loc, sold: r.sold });
    else RS.push({ ...b, kind: r.kind, note: d.note, cap: d.cap, price: r.price, cond: d.cond, orig: d.orig, loc: d.loc });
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
const IMG = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/;
function parseImg(p) {
  const m = IMG.exec(String((p && p.data) || ''));
  if (!m) return null;
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length || buf.length > 1048576) return null;
  const ok = (m[1] === 'image/jpeg' && buf[0] === 0xff && buf[1] === 0xd8) ||
    (m[1] === 'image/png' && buf[0] === 0x89 && buf[1] === 0x50) ||
    (m[1] === 'image/webp' && buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP');
  return ok ? { mime: m[1], buf } : null;
}

app.post('/api/listings', auth, wrap(async (req, res) => {
  const b = req.body, kind = b.kind, d = b.details || {};
  let pid = int(b.perfume_id, 1);
  if (!['decant', 'partial', 'resale', 'other'].includes(kind)) return bad(res, 'Choose a category.');
  const imgs = (Array.isArray(d.photos) ? d.photos : []).map(parseImg);
  if (imgs.length < 1) return bad(res, 'Add at least one photo.');
  if (imgs.length > 3) return bad(res, 'You can upload a maximum of 3 photos.');
  if (imgs.some(x => !x)) return bad(res, 'Each photo must be a JPEG, PNG or WebP image of 1 MB or less.');
  if (pid) { if (!(await q('select 1 from perfumes where id=$1', [pid])).rowCount) return bad(res, 'Perfume not found.'); }
  else {
    const nn = str(b.new_name, 80), nb = str(b.new_brand, 60);
    if (!nn || !nb) return bad(res, 'Choose a perfume or enter its name and brand.');
    const ex = await q('select id from perfumes where lower(name)=lower($1) and lower(brand)=lower($2)', [nn, nb]);
    pid = ex.rows[0] ? ex.rows[0].id : (await q('insert into perfumes(name,brand) values($1,$2) returning id', [nn, nb])).rows[0].id;
  }
  let price, details;
  if (kind === 'decant') {
    const qs = (Array.isArray(d.q) ? d.q : []).slice(0, 12).map(x => [int(x[0], 1, 500), int(x[1], 1)]).filter(x => x[0] && x[1]);
    if (!qs.length) return bad(res, 'Add at least one size, e.g. 5:450.');
    details = { q: qs }; price = Math.min(...qs.map(x => x[1]));
  } else {
    price = int(b.price, 1);
    if (!price) return bad(res, 'Enter the asking price.');
    if (kind === 'other') {
      const note = str(d.note, 120);
      if (note.length < 3) return bad(res, 'Describe what you are selling.');
      details = { note, cond: str(d.cond, 40) };
    } else {
      const cap = int(d.cap, 1, 1000);
      if (!cap) return bad(res, 'Enter the bottle capacity in ml.');
      if (kind === 'partial') {
        const rem = int(d.rem, 1, cap);
        if (!rem) return bad(res, 'Remaining ml must be between 1 and the capacity.');
        details = { cap, rem, cond: str(d.cond, 40), box: !!d.box, batch: str(d.batch, 40) };
      } else details = { cap, cond: str(d.cond, 40), orig: int(d.orig, 1) || null };
    }
  }
  details.loc = str(d.loc, 60);
  details.escrow = !!d.escrow_requested;
  const c = await pool.connect();
  let lid;
  try {
    await c.query('begin');
    lid = (await c.query('insert into listings(kind,perfume_id,seller_id,price,details) values($1,$2,$3,$4,$5) returning id', [kind, pid, req.u.id, price, details])).rows[0].id;
    for (const im of imgs) await c.query('insert into listing_images(listing_id,mime,data) values($1,$2,$3)', [lid, im.mime, im.buf]);
    await c.query('commit');
  } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
  if (details.escrow) notifyEscrow(req.u, lid, 'Escrow requested while creating the listing').catch(console.error);
  res.json({ id: lid, perfume_id: pid });
}));

app.post('/api/listings/bulk', auth, wrap(async (req, res) => {
  if (!limit('bulk' + req.u.id, 30, 3600000)) return bad(res, 'Too many uploads. Try again later.', 429);
  const items = Array.isArray(req.body.items) ? req.body.items.slice(0, 50) : [];
  if (!items.length) return bad(res, 'Nothing to upload.');
  const loc = str(req.body.city, 60), results = [];
  for (const it of items) {
    try {
      const nn = str(it.name, 80), nb = str(it.brand, 60);
      const qs = (Array.isArray(it.q) ? it.q : []).slice(0, 12).map(x => [int(x[0], 1, 500), int(x[1], 1)]).filter(x => x[0] && x[1]);
      if (!nn || !nb) { results.push({ error: 'Brand and name are required.' }); continue; }
      if (!qs.length) { results.push({ error: 'No valid sizes and prices.' }); continue; }
      const ex = await q('select id from perfumes where lower(name)=lower($1) and lower(brand)=lower($2)', [nn, nb]);
      const pid = ex.rows[0] ? ex.rows[0].id : (await q('insert into perfumes(name,brand) values($1,$2) returning id', [nn, nb])).rows[0].id;
      const price = Math.min(...qs.map(x => x[1])), details = { q: qs, loc, escrow: false };
      const old = await q("select id from listings where seller_id=$1 and perfume_id=$2 and kind='decant' and sold=false order by id limit 1", [req.u.id, pid]);
      if (old.rowCount) { await q('update listings set price=$1, details=$2 where id=$3', [price, details, old.rows[0].id]); results.push({ id: old.rows[0].id, status: 'updated' }); }
      else { const r = await q("insert into listings(kind,perfume_id,seller_id,price,details) values('decant',$1,$2,$3,$4) returning id", [pid, req.u.id, price, details]); results.push({ id: r.rows[0].id, status: 'created' }); }
    } catch (e) { console.error(e); results.push({ error: 'Could not save this row.' }); }
  }
  res.json({ results });
}));

app.post('/api/listings/:id/photos', auth, wrap(async (req, res) => {
  const id = int(req.params.id, 1);
  const l = (await q('select seller_id from listings where id=$1', [id])).rows[0];
  if (!l || (l.seller_id !== req.u.id && req.u.role !== 'admin')) return bad(res, 'Not allowed.', 403);
  const imgs = (Array.isArray(req.body.photos) ? req.body.photos : []).map(parseImg);
  if (!imgs.length || imgs.some(x => !x)) return bad(res, 'Each photo must be a JPEG, PNG or WebP image of 1 MB or less.');
  const have = (await q('select count(*)::int n from listing_images where listing_id=$1', [id])).rows[0].n;
  if (have + imgs.length > 3) return bad(res, 'A listing can have at most 3 photos.');
  for (const im of imgs) await q('insert into listing_images(listing_id,mime,data) values($1,$2,$3)', [id, im.mime, im.buf]);
  res.json({ ok: true });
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

// ---------- Reviews, escrow, reports, images ----------
app.post('/api/reviews', auth, wrap(async (req, res) => {
  const sid = int(req.body.seller_id, 1), rating = int(req.body.rating, 1, 5);
  if (!sid || !rating) return bad(res, 'Choose a rating from 1 to 5.');
  if (sid === req.u.id) return bad(res, 'You cannot review yourself.');
  if (!(await q('select 1 from users where id=$1', [sid])).rowCount) return bad(res, 'Seller not found.');
  await q(`insert into reviews(seller_id,reviewer_id,rating,comment) values($1,$2,$3,$4)
    on conflict(seller_id,reviewer_id) do update set rating=$3,comment=$4,created_at=now()`, [sid, req.u.id, rating, str(req.body.comment, 300)]);
  res.json({ ok: true });
}));

async function notifyEscrow(u, listingId, note) {
  const me = (await q('select email,name from users where id=$1', [u.id])).rows[0];
  let info = 'No listing selected';
  if (listingId) {
    const r = (await q('select l.id,l.kind,l.price,p.brand,p.name,s.name sname from listings l join perfumes p on p.id=l.perfume_id join users s on s.id=l.seller_id where l.id=$1', [listingId])).rows[0];
    if (r) info = `Listing #${r.id}: ${r.brand} ${r.name} (${r.kind}), INR ${r.price}, seller ${r.sname}`;
    else listingId = null;
  }
  await q('insert into escrow_requests(user_id,listing_id,note) values($1,$2,$3)', [u.id, listingId || null, note]);
  const team = process.env.REPORT_EMAIL || 'lakshyayadav80e@gmail.com';
  await sendMail({ to: team, replyTo: me.email, subject: 'Escrow request on Sillage', text: `${me.name} <${me.email}> asked for escrow.\n${info}\nNote: ${note || '-'}` });
  const mine = await sendMail({ to: me.email, subject: 'We received your escrow request', text: `Hi ${me.name},\n\nWe received your escrow request. The escrow service team (FRAGRANCEISLOVE) will email you the next steps soon.\n${info}\n\nPlease do not send payment outside escrow until you hear from them.` });
  return mine === 'sent';
}

app.post('/api/escrow', auth, wrap(async (req, res) => {
  if (!limit('esc' + req.u.id, 5, 3600000)) return bad(res, 'Too many escrow requests. Try again in an hour.', 429);
  const emailed = await notifyEscrow(req.u, int(req.body.listing_id, 1), str(req.body.note, 500));
  res.json({ ok: true, emailed });
}));

app.post('/api/report', wrap(async (req, res) => {
  if (req.body.website) return res.json({ ok: true });
  if (!limit('rep' + req.ip, 5, 3600000)) return bad(res, 'Too many reports. Try again later.', 429);
  const msg = str(req.body.message, 1500), contact = str(req.body.contact, 120), page = str(req.body.page, 200);
  if (msg.length < 10) return bad(res, 'Please describe the problem (at least 10 characters).');
  const s = await sendMail({ to: process.env.REPORT_EMAIL || 'lakshyayadav80e@gmail.com', replyTo: /^\S+@\S+\.\S+$/.test(contact) ? contact : undefined,
    subject: 'Sillage problem report', text: `Page: ${page || '-'}\nContact: ${contact || '-'}\n\n${msg}` });
  s === 'sent' ? res.json({ ok: true }) : bad(res, 'Could not send the report right now. Please email lakshyayadav80e@gmail.com directly.', 502);
}));

app.get('/api/images/:id', wrap(async (req, res) => {
  const r = (await q('select mime,data from listing_images where id=$1', [int(req.params.id, 1)])).rows[0];
  if (!r) return bad(res, 'Not found', 404);
  res.set({ 'Content-Type': r.mime, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
  res.send(r.data);
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.use((err, req, res, next) => bad(res, err.type === 'entity.too.large' ? 'Photos are too large. Use smaller images.' : 'Bad request', err.status || 400));
app.listen(process.env.PORT || 3000, () => console.log('Sillage running'));
