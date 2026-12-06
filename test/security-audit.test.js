/**
 * SecondHand Market - Automated Security Audit Test
 * Runs server on test port against Supabase (test users are cleaned up after),
 * tests all security features, then shuts down. Uses 2 buyers, 1 seller, 1 admin.
 */
const http = require('http');
const { spawn } = require('child_process');
const path = require('path');
const bcrypt = require('bcryptjs');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const TEST_PORT = 5555;
const BASE = `http://localhost:${TEST_PORT}`;
const RUN = Date.now();

// Set env for test BEFORE requiring server modules
process.env.PORT = TEST_PORT.toString();
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'testsecretkey123456789012345678901234';
process.env.CLIENT_URL = BASE;
process.env.ADMIN_EMAIL = 'audit-admin@example.com';
process.env.ADMIN_PASSWORD = 'Audit!Admin1234';
process.env.ADMIN_NAME = 'Audit Admin';

// Start server
const serverProc = spawn('node', ['server/index.js'], {
  env: { ...process.env },
  stdio: ['pipe', 'pipe', 'pipe']
});

let serverReady = false;
const serverOutput = [];
serverProc.stdout.on('data', (d) => { serverOutput.push(d.toString()); });
serverProc.stderr.on('data', (d) => { serverOutput.push(d.toString()); });

function waitForServer(retries = 30, delay = 500) {
  return new Promise((resolve, reject) => {
    function tryConnect(attempt) {
      const req = http.get(`${BASE}/api/health`, (res) => {
        let data = '';
        res.on('data', (c) => { data += c; });
        res.on('end', () => {
          try {
            const j = JSON.parse(data);
            if (j.success) { serverReady = true; resolve(); }
            else reject(new Error('Server not healthy: ' + data));
          } catch (e) {
            if (attempt <= 0) reject(new Error('Server not responding: ' + data));
            else setTimeout(() => tryConnect(attempt - 1), delay);
          }
        });
      });
      req.on('error', () => {
        if (attempt <= 0) reject(new Error('Server not started'));
        else setTimeout(() => tryConnect(attempt - 1), delay);
      });
      req.setTimeout(2000, () => { req.destroy(); tryConnect(attempt - 1); });
    }
    tryConnect(retries);
  });
}

// Test helpers
let passed = 0, failed = 0;
const results = [];

function ok(name, detail = '') { passed++; results.push(`PASS: ${name} ${detail}`); }
function bad(name, detail = '') { failed++; results.push(`FAIL: ${name} ${detail}`); }

function getCookie(headers, name) {
  const sc = headers['set-cookie'];
  if (!sc) return null;
  const list = Array.isArray(sc) ? sc : [sc];
  for (const c of list) {
    const m = c.match(new RegExp(`${name}=([^;]*);`));
    if (m) return m[1];
  }
  return null;
}

// Per-user auth tokens
let b1Token, b2Token, sToken, aToken;
let b1Id, b2Id, sId, aId;
let productId, roomId;
let csrfTokenVal;

const adminEmail = 'audit-admin@example.com';
const adminPass = 'Audit!Admin1234';

const consent = { ageConfirmed: true, acceptTerms: true };
const buyer1 = { name: 'Buyer One', email: `b1.${RUN}@audit.com`, phone: '+91 90000 11111', password: 'B1!SecurePass1', role: 'customer', ...consent };
const buyer2 = { name: 'Buyer Two', email: `b2.${RUN}@audit.com`, phone: '+91 90000 22222', password: 'B2!SecurePass1', role: 'customer', ...consent };
const seller = { name: 'Seller Audit', email: `s.${RUN}@audit.com`, phone: '+91 90000 33333', password: 'S!SecurePass1', role: 'seller', ...consent };

// Make request with specific user token + CSRF
function reqAuth(method, url, body, userToken, useCsrf = true) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const headers = { 'Content-Type': 'application/json' };
    if (userToken) headers['Cookie'] = `token=${userToken};csrf_token=${csrfTokenVal || ''}`;
    if (useCsrf && csrfTokenVal) headers['X-CSRF-Token'] = csrfTokenVal;
    const options = {
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers
    };
    const r = http.request(options, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        let json = {};
        try { json = JSON.parse(data); } catch (e) {}
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw: data });
      });
    });
    r.on('error', reject);
    r.setTimeout(15000, () => { r.destroy(); reject(new Error('timeout')); });
    if (body) r.write(JSON.stringify(body));
    r.end();
  });
}

// No-auth request (for public endpoints)
function reqPublic(method, url, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const headers = { 'Content-Type': 'application/json' };
    const options = { hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers };
    const r = http.request(options, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        let json = {};
        try { json = JSON.parse(data); } catch (e) {}
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw: data });
      });
    });
    r.on('error', reject);
    r.setTimeout(15000, () => { r.destroy(); reject(new Error('timeout')); });
    if (body) r.write(JSON.stringify(body));
    r.end();
  });
}

async function login(email, password) {
  const r = await reqPublic('POST', `${BASE}/api/auth/login`, { email, password });
  const token = getCookie(r.headers, 'token');
  return { ...r, token };
}

async function runTests() {
  console.log('╔═════════════════════════════════════════════════════════════╗');
  console.log('║  SecondHand Market - Automated Security Audit Test         ║');
  console.log('║  Supabase project: ' + (process.env.SUPABASE_URL || 'unknown').slice(0, 40) + '  ║');
  console.log('╚═════════════════════════════════════════════════════════════╝\n');

  // 1. Wait for server
  try {
    await waitForServer();
    console.log('✅ Server ready on port ' + TEST_PORT + '\n');
  } catch (e) {
    console.log('❌ Server failed to start:', e.message);
    console.log('Server output:', serverOutput.join('').slice(-2000));
    serverProc.kill();
    process.exit(1);
  }

  // 2. Seed admin in Supabase
  console.log('--- Seeding admin ---');
  const { supabaseAdmin } = require('../server/db');
  try {
    const hash = await bcrypt.hash(adminPass, 12);
    const { data: existing, error: findErr } = await supabaseAdmin
      .from('users').select('id').eq('email', adminEmail).maybeSingle();
    if (findErr) throw findErr;
    if (existing) {
      const { error } = await supabaseAdmin.from('users')
        .update({ name: 'Audit Admin', password: hash, role: 'admin', is_banned: 0 })
        .eq('id', existing.id);
      if (error) throw error;
    } else {
      const { error } = await supabaseAdmin.from('users').insert({
        name: 'Audit Admin', email: adminEmail, phone: '+91 90000 00000',
        password: hash, role: 'admin', city: 'Head Office', address: 'Admin HQ', is_banned: 0
      });
      if (error) throw error;
    }
    console.log('✅ Admin seeded\n');
  } catch (e) {
    console.log('❌ Failed to seed admin:', e.message);
    serverProc.kill();
    process.exit(1);
  }

  // 3. Register users
  console.log('=== USER REGISTRATION ===');
  const r1 = await reqPublic('POST', `${BASE}/api/auth/register`, buyer1);
  if (r1.status === 201 && r1.body.success) ok('buyer1 register'); else bad('buyer1 register', JSON.stringify(r1.body));

  const r2 = await reqPublic('POST', `${BASE}/api/auth/register`, buyer2);
  if (r2.status === 201 && r2.body.success) ok('buyer2 register'); else bad('buyer2 register', JSON.stringify(r2.body));

  const r3 = await reqPublic('POST', `${BASE}/api/auth/register`, seller);
  if (r3.status === 201 && r3.body.success) ok('seller register'); else bad('seller register', JSON.stringify(r3.body));

  const r4 = await reqPublic('POST', `${BASE}/api/auth/register`, { name: 'Bad Admin', email: `bad.${RUN}@audit.com`, phone: '+91 90000 44444', password: 'Bad!Admin1234', role: 'admin', ...consent });
  if (r4.body.user && r4.body.user.role === 'customer') ok('admin role blocked on register'); else bad('admin role blocked on register', JSON.stringify(r4.body));

  // Weak password
  const rp = await reqPublic('POST', `${BASE}/api/auth/register`, { name: 'Weak', email: `weak.${RUN}@audit.com`, phone: '+91 90000 55555', password: '123', ...consent });
  if (rp.status === 400 && rp.body.message && rp.body.message.includes('8 characters')) ok('weak password rejected'); else bad('weak password rejected', JSON.stringify(rp.body));

  // Consent / 18+ required
  const rn = await reqPublic('POST', `${BASE}/api/auth/register`, { name: 'No Consent', email: `nc.${RUN}@audit.com`, phone: '+91 90000 66666', password: 'Nc!SecurePass1', role: 'customer' });
  if (rn.status === 400 && /18\+|Terms/i.test(rn.body.message || '')) ok('registration requires 18+ consent'); else bad('registration consent not enforced', JSON.stringify(rn.body));

  // 4. Login
  console.log('\n=== LOGIN ===');
  const lr1 = await login(buyer1.email, buyer1.password);
  if (lr1.token) { b1Token = lr1.token; b1Id = lr1.body.user.id; ok('buyer1 login'); } else bad('buyer1 login', JSON.stringify(lr1.body));

  const lr2 = await login(buyer2.email, buyer2.password);
  if (lr2.token) { b2Token = lr2.token; b2Id = lr2.body.user.id; ok('buyer2 login'); } else bad('buyer2 login', JSON.stringify(lr2.body));

  const ls = await login(seller.email, seller.password);
  if (ls.token) { sToken = ls.token; sId = ls.body.user.id; ok('seller login'); } else bad('seller login', JSON.stringify(ls.body));

  const la = await login(adminEmail, adminPass);
  if (la.token) { aToken = la.token; aId = la.body.user.id; ok('admin login'); } else bad('admin login', JSON.stringify(la.body));

  // Cookie flags
  if (lr1.headers['set-cookie']) {
    const c = lr1.headers['set-cookie'].find(c => c.startsWith('token='));
    if (c && c.includes('HttpOnly')) ok('cookie HttpOnly'); else bad('cookie HttpOnly missing');
    if (c && c.includes('SameSite=Strict')) ok('cookie SameSite=Strict'); else bad('cookie SameSite=Strict');
  }

  // 5. CSRF
  console.log('\n=== CSRF ===');
  const cr = await reqPublic('GET', `${BASE}/api/csrf-token`);
  csrfTokenVal = cr.body.csrfToken;
  if (csrfTokenVal) ok('CSRF token endpoint'); else bad('CSRF token endpoint');

  const csrfBad = await reqAuth('POST', `${BASE}/api/products/like/${productId}`, {}, b1Token, false);
  if (csrfBad.status === 403) ok('CSRF rejection without token'); else bad('CSRF rejection', `status ${csrfBad.status}`);

  // 6. Products
  console.log('\n=== PRODUCT LISTING ===');
  const pa = await reqAuth('POST', `${BASE}/api/products`,
    { title: 'Audit Phone', brand: 'AuditBrand', model: 'AuditModel', ram_storage: '8GB', condition: 'Good', price: 15000, description: 'Test', images: ['https://example.com/img.jpg'] },
    sToken, true);
  if (pa.status === 201 && pa.body.success) { productId = pa.body.productId; ok('seller add product (pending)'); } else bad('seller add product', JSON.stringify(pa.body));

  const tooMany = await reqAuth('POST', `${BASE}/api/products`,
    { title: 'Too Many Photos', brand: 'X', model: 'X', condition: 'Good', price: 1000, description: 'x', images: ['https://example.com/1.jpg', 'https://example.com/2.jpg', 'https://example.com/3.jpg'] },
    sToken, true);
  if (tooMany.status === 400 && /2 photos/i.test(tooMany.body.message || '')) ok('max 2 photos enforced'); else bad('max 2 photos not enforced', JSON.stringify(tooMany.body));

  const pl = await reqPublic('GET', `${BASE}/api/products`);
  if (pl.body.products && !pl.body.products.find(p => p.id === productId)) ok('pending product not public'); else bad('pending product not public');

  const ap = await reqAuth('PUT', `${BASE}/api/admin/products/${productId}/status`, { status: 'approved' }, aToken, true);
  if (ap.status === 200 && ap.body.success) ok('admin approves product'); else bad('admin approves product', JSON.stringify(ap.body));

  const pl2 = await reqPublic('GET', `${BASE}/api/products`);
  if (pl2.body.products && pl2.body.products.find(p => p.id === productId)) ok('approved product public'); else bad('approved product not public');

  const pd = await reqPublic('GET', `${BASE}/api/products/${productId}`);
  if (pd.body.product && !pd.body.product.seller_phone && !pd.body.product.seller_email) ok('no phone/email leak in product API'); else bad('phone/email leak', JSON.stringify(pd.body.product));

  const pe = await reqAuth('PUT', `${BASE}/api/products/${productId}`, { price: 16000, title: 'Audit Phone Updated' }, sToken, true);
  if (pe.status === 200 && pe.body.success) ok('seller edit own product'); else bad('seller edit own product', JSON.stringify(pe.body));

  const pe2 = await reqAuth('PUT', `${BASE}/api/products/${productId}`, { price: 9999 }, b1Token, true);
  if (pe2.status === 403) ok('buyer cannot edit other product'); else bad('buyer can edit other product', `status ${pe2.status}`);

  // 7. Cart
  console.log('\n=== CART ===');
  const ca = await reqAuth('POST', `${BASE}/api/products/cart`, { productId, quantity: 1 }, b1Token, true);
  if (ca.status === 200 && ca.body.success) ok('buyer add to cart'); else bad('buyer add to cart', JSON.stringify(ca.body));

  const cm = await reqAuth('GET', `${BASE}/api/products/cart/mine`, null, b1Token, false);
  if (cm.body.cart && cm.body.cart.find(c => c.id === productId)) ok('buyer cart mine'); else bad('buyer cart mine', JSON.stringify(cm.body));

  // Buyer cannot see seller's cart
  const cs = await reqAuth('GET', `${BASE}/api/products/cart/mine`, null, sToken, false);
  if (!cs.body.cart || cs.body.cart.length === 0) ok('seller has empty cart'); else bad('seller has items in cart');

  // 8. Chat
  console.log('\n=== CHAT ===');
  const cr2 = await reqAuth('POST', `${BASE}/api/chat/room`, { sellerId: sId, productId }, b1Token, true);
  if (cr2.body.roomId) { roomId = cr2.body.roomId; ok('chat room created'); } else bad('chat room created', JSON.stringify(cr2.body));

  const sm = await reqAuth('POST', `${BASE}/api/chat/room/${roomId}/messages`, { receiverId: sId, message: 'Hello seller' }, b1Token, true);
  if (sm.status === 200 && sm.body.success) ok('send message'); else bad('send message', JSON.stringify(sm.body));

  const gm = await reqAuth('GET', `${BASE}/api/chat/room/${roomId}/messages`, null, b1Token, false);
  if (gm.body.messages && gm.body.messages.length > 0) ok('buyer1 reads messages'); else bad('buyer1 reads messages', JSON.stringify(gm.body));

  const gm2 = await reqAuth('GET', `${BASE}/api/chat/room/${roomId}/messages`, null, sToken, false);
  if (gm2.body.messages && gm2.body.messages.length > 0) ok('seller reads messages'); else bad('seller reads messages', JSON.stringify(gm2.body));

  // Buyer2 cannot read (not participant)
  const gm3 = await reqAuth('GET', `${BASE}/api/chat/room/${roomId}/messages`, null, b2Token, false);
  if (gm3.status === 403) ok('buyer2 cannot read private chat'); else bad('buyer2 reads private chat', `status ${gm3.status}`);

  // Admin cannot read private messages
  const gm4 = await reqAuth('GET', `${BASE}/api/chat/room/${roomId}/messages`, null, aToken, false);
  if (gm4.status === 403) ok('admin cannot read private chat'); else bad('admin reads private chat', `status ${gm4.status}`);

  // Socket.io
  console.log('\n=== SOCKET.IO ===');
  try {
    const { io } = require('socket.io-client');
    const openSocket = (token) => new Promise((resolve, reject) => {
      const sock = io(BASE, { auth: { token }, transports: ['websocket', 'polling'] });
      const t = setTimeout(() => reject(new Error('socket timeout')), 8000);
      sock.on('connect', () => { clearTimeout(t); resolve(sock); });
      sock.on('connect_error', (e) => { clearTimeout(t); reject(e); });
    });

    const buyerSock = await openSocket(b1Token);
    const sellerSock = await openSocket(sToken);
    ok('Socket.io connects for both users');

    await new Promise((resolve, reject) => {
      buyerSock.emit('joinRoom', { roomId });
      sellerSock.emit('joinRoom', { roomId });
      setTimeout(resolve, 350);
      buyerSock.on('error', (e) => reject(new Error(e.message)));
    });
    ok('both users join the same safety room');

    const received = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('message not delivered')), 8000);
      sellerSock.on('newMessage', (m) => { clearTimeout(t); resolve(m); });
    });

    const ack = await new Promise((resolve) => {
      buyerSock.emit('sendMessage', { roomId, receiverId: sId, message: 'Socket hello' }, resolve);
      setTimeout(() => resolve({ ok: false, error: 'ack timeout' }), 8000);
    });
    if (ack.ok && ack.message && ack.message.message === 'Socket hello' && ack.message.id) ok('socket message acknowledged with saved id');
    else bad('socket message ack', JSON.stringify(ack));

    const delivered = await received;
    if (delivered && delivered.message === 'Socket hello' && delivered.id === ack.message.id) ok('socket message delivered to seller');
    else bad('socket delivery', JSON.stringify(delivered));

    // Empty message must be rejected cleanly
    const emptyAck = await new Promise((resolve) => {
      buyerSock.emit('sendMessage', { roomId, receiverId: sId, message: '   ' }, resolve);
      setTimeout(() => resolve({ ok: false, error: 'ack timeout' }), 5000);
    });
    if (emptyAck.ok === false) ok('socket rejects empty message');
    else bad('socket accepts empty message', JSON.stringify(emptyAck));

    buyerSock.disconnect();
    sellerSock.disconnect();
  } catch (e) {
    bad('Socket.io realtime test', e.message);
  }

  // 9. Reports
  console.log('\n=== REPORTS ===');
  const rep = await reqAuth('POST', `${BASE}/api/chat/report`, { reported_user_id: sId, reason: 'Spam', listing_id: productId }, b1Token, true);
  if (rep.status === 200 && rep.body.success) ok('buyer reports seller'); else bad('buyer reports seller', JSON.stringify(rep.body));

  const reps = await reqAuth('GET', `${BASE}/api/admin/reports`, null, aToken, false);
  if (reps.body.reports && reps.body.reports.length > 0) ok('admin sees reports'); else bad('admin sees reports', JSON.stringify(reps.body));

  const au = await reqAuth('GET', `${BASE}/api/admin/users`, null, aToken, false);
  const others = (au.body.users || []).filter(u => u.id !== aId);
  const leaks = others.some(u => u.email || u.phone || u.address || (u.name && !String(u.name).startsWith('User ')));
  if (au.status === 200 && !leaks) ok('admin cannot read other users personal data'); else bad('admin can read other users personal data', JSON.stringify(others.slice(0, 2)));

  // Admin cannot read private messages even with report
  const gm5 = await reqAuth('GET', `${BASE}/api/chat/room/${roomId}/messages`, null, aToken, false);
  if (gm5.status === 403) ok('admin blocked from private messages even with report'); else bad('admin can read messages despite report', `status ${gm5.status}`);

  // 10. Ban
  console.log('\n=== BAN ===');
  const ban = await reqAuth('PUT', `${BASE}/api/admin/users/${b2Id}/ban`, { banned: true }, aToken, true);
  if (ban.status === 200 && ban.body.success) ok('admin bans buyer2'); else bad('admin bans buyer2', JSON.stringify(ban.body));

  const blogin = await reqPublic('POST', `${BASE}/api/auth/login`, { email: buyer2.email, password: buyer2.password });
  if (blogin.body.message && blogin.body.message.includes('banned')) ok('banned user cannot login'); else bad('banned user can still login', JSON.stringify(blogin.body));

  const banSelf = await reqAuth('PUT', `${BASE}/api/admin/users/${aId}/ban`, { banned: true }, aToken, true);
  if (banSelf.status === 403) ok('admin cannot ban self'); else bad('admin can ban self', `status ${banSelf.status}`);

  // 11. Role - admin cannot assign admin
  const role = await reqAuth('PUT', `${BASE}/api/admin/users/${b1Id}/role`, { role: 'admin' }, aToken, true);
  if (role.status === 400) ok('admin cannot assign admin role via API'); else bad('admin can assign admin role', `status ${role.status}`);

  // 12. XSS
  console.log('\n=== XSS ===');
  const xssProd = await reqAuth('POST', `${BASE}/api/products`,
    { title: '<script>alert("xss")</script>', brand: 'XSS', model: 'XSS', condition: 'Good', price: 100, description: 'XSS test', images: ['https://example.com/xss.jpg'] },
    sToken, true);
  if (xssProd.status === 201) {
    const xssId = xssProd.body.productId;
    const xssGet = await reqPublic('GET', `${BASE}/api/products/${xssId}`);
    const title = xssGet.body.product ? xssGet.body.product.title : '';
    if (!title.includes('<script>')) ok('XSS payload sanitized'); else bad('XSS not sanitized', title);
    await reqAuth('DELETE', `${BASE}/api/products/${xssId}`, null, sToken, true);
  } else {
    bad('XSS test product creation', JSON.stringify(xssProd.body));
  }

  // 13. Upload
  console.log('\n=== UPLOAD ===');
  const upNoAuth = await reqPublic('POST', `${BASE}/api/upload`);
  if (upNoAuth.status === 401) ok('upload requires auth'); else bad('upload does not require auth', `status ${upNoAuth.status}`);

  // 14. Privacy leak
  console.log('\n=== PRIVACY / PHONE-EMAIL LEAK ===');
  const leak = await reqPublic('GET', `${BASE}/api/products`);
  let leakFound = false;
  for (const p of leak.body.products || []) {
    if (p.seller_phone || p.seller_email) leakFound = true;
  }
  if (!leakFound) ok('no phone/email leak in public product API'); else bad('phone/email leak found');

  const me = await reqAuth('GET', `${BASE}/api/auth/me`, null, b1Token, false);
  if (me.body.user && me.body.user.id === b1Id && me.body.user.phone) ok('own profile returns phone'); else bad('own profile missing phone');

  // 15. Logout
  const lo = await reqAuth('POST', `${BASE}/api/auth/logout`, null, aToken, true);
  if (lo.status === 200 && lo.body.success) ok('logout works'); else bad('logout works', JSON.stringify(lo.body));

  // Summary
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log(` RESULTS: ${passed} passed, ${failed} failed`);
  console.log('═══════════════════════════════════════════════════════════════\n');
  results.forEach(r => console.log(r));

  // Cleanup test data from Supabase
  console.log('\n--- Cleaning up test data ---');
  try {
    const emails = [buyer1.email, buyer2.email, seller.email, `bad.${RUN}@audit.com`, `weak.${RUN}@audit.com`];
    const { data: rows } = await supabaseAdmin.from('users').select('id').in('email', emails);
    const ids = (rows || []).map(r => r.id);
    const { data: adminRow } = await supabaseAdmin.from('users').select('id').eq('email', adminEmail).maybeSingle();
    const adminId = adminRow ? adminRow.id : null;
    if (ids.length) {
      await supabaseAdmin.from('messages').delete().in('sender_id', ids);
      await supabaseAdmin.from('messages').delete().in('receiver_id', ids);
      await supabaseAdmin.from('cart').delete().in('user_id', ids);
      await supabaseAdmin.from('likes').delete().in('user_id', ids);
      await supabaseAdmin.from('reports').delete().in('reporter_id', ids);
      await supabaseAdmin.from('reports').delete().in('reported_user_id', ids);
      await supabaseAdmin.from('orders').delete().in('buyer_id', ids);
      await supabaseAdmin.from('orders').delete().in('seller_id', ids);
      await supabaseAdmin.from('products').delete().in('seller_id', ids);
      await supabaseAdmin.from('users').delete().in('id', ids);
    }
    if (adminId) {
      await supabaseAdmin.from('admin_logs').delete().eq('admin_id', adminId);
      await supabaseAdmin.from('users').delete().eq('id', adminId);
    }
    console.log('✅ Test data cleaned up');
  } catch (e) {
    console.log('⚠️ Cleanup error:', e.message);
  }

  serverProc.kill();
  process.exit(failed > 0 ? 1 : 0);
}

runTests().catch((e) => {
  console.error('Test runner error:', e.message);
  console.log('Server output:', serverOutput.join('').slice(-2000));
  serverProc.kill();
  process.exit(1);
});
