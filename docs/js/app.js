/* ==========================================================================
   SecondHand Market — Frontend app
   Shared auth, API, product rendering, cart, chat entry, UI helpers.
   ========================================================================== */

const API = 'https://jon-functional-representing-couples.trycloudflare.com' + '/api';
const cartKey = 'shm_cart';

let cart = [];
try { cart = JSON.parse(localStorage.getItem(cartKey) || '[]'); if (!Array.isArray(cart)) cart = []; } catch (e) { cart = []; }
let sessionUser = null;
let csrfToken = null;

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

/* ------------------------------------------------------------------ CSRF */
async function getCsrfToken() {
  try {
    const res = await fetch(API + '/csrf-token', { credentials: 'include' });
    const d = await res.json();
    csrfToken = d.csrfToken || null;
  } catch (e) { csrfToken = null; }
}

/* ------------------------------------------------------------------- API */
async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { ...(opts.headers || {}) };
  if (!(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  if (csrfToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  let res;
  try {
    res = await fetch(API + path, { ...opts, method, headers, credentials: 'include', cache: 'no-store' });
  } catch (e) {
    throw new Error('Network error. Check your connection and try again.');
  }
  let data = {};
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) {
    const err = new Error(data.message || 'Something went wrong. Please try again.');
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

/* ------------------------------------------------------------------ Auth */
function setUser(u) {
  sessionUser = u;
  updateAuthUI();
  updateCartBadge();
}

async function loadUser() {
  try {
    const d = await api('/auth/me');
    sessionUser = d.user;
  } catch (e) {
    sessionUser = null;
  }
  updateAuthUI();
}

function updateAuthUI() {
  const guest = $('#guest-actions');
  const authed = $('#authed-actions');
  const avatar = $('#profile-link');
  const nameEl = $('#user-name');
  const adminLink = $('#admin-link');

  if (sessionUser) {
    if (guest) guest.style.display = 'none';
    if (authed) authed.style.display = 'flex';
    if (nameEl) nameEl.textContent = sessionUser.name || 'User';
    if (avatar) {
      avatar.textContent = (sessionUser.name || 'U').trim().charAt(0).toUpperCase();
      avatar.classList.add('show');
      avatar.setAttribute('title', sessionUser.name || 'Profile');
    }
    // The admin room is intentionally not linked anywhere in the public UI.
    if (adminLink) adminLink.style.display = 'none';
  } else {
    if (guest) guest.style.display = 'flex';
    if (authed) authed.style.display = 'none';
    if (avatar) avatar.classList.remove('show');
    if (adminLink) adminLink.style.display = 'none';
  }
  updateCartBadge();
}

function updateCartBadge() {
  const b = $('#cart-badge');
  if (!b) return;
  const n = cart.reduce((a, x) => a + (Number(x.qty) || 0), 0);
  b.textContent = n > 99 ? '99+' : String(n);
  b.classList.toggle('show', n > 0);
}

function alertIn(form) {
  return (form && form.querySelector('.alert')) || document.querySelector('.alert');
}
function showAlert(el, message, type = 'error') {
  if (!el) return;
  el.textContent = message;
  el.className = 'alert ' + type + ' show';
  el.style.display = 'block';
}
function hideAlert(el) {
  if (!el) return;
  el.className = 'alert';
  el.style.display = 'none';
  el.textContent = '';
}
function setLoading(btn, loading, label) {
  if (!btn) return;
  if (loading) {
    btn.dataset.label = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> ' + (label || 'Please wait…');
  } else {
    btn.disabled = false;
    if (btn.dataset.label) btn.innerHTML = btn.dataset.label;
  }
}

async function handleLogin(e) {
  e.preventDefault();
  const form = e.target;
  const alert = alertIn(form) || document.getElementById('login-alert');
  const btn = form.querySelector('button[type="submit"]');
  hideAlert(alert);
  setLoading(btn, true, 'Signing in…');
  try {
    const d = await api('/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        email: form.email.value.trim(),
        password: form.password.value,
        remember: !!(form.remember && form.remember.checked)
      })
    });
    setUser(d.user);
    showToast('Welcome back, ' + (d.user.name || 'friend') + '!');
    const next = new URLSearchParams(location.search).get('next') || form.dataset.next || '';
    // Only allow a local path. "//evil.example" and "/\evil.example" are
    // protocol-relative URLs, not paths, so they must be rejected too.
    const safeNext = next && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\') ? next : './';
    setTimeout(() => { location.href = safeNext; }, 350);
  } catch (err) {
    showAlert(alert, err.message, 'error');
    setLoading(btn, false);
    form.password.focus();
  }
}

async function handleRegister(e) {
  e.preventDefault();
  const form = e.target;
  const alert = alertIn(form) || document.getElementById('reg-alert');
  const btn = form.querySelector('button[type="submit"]');
  hideAlert(alert);

  const pw = form.password.value;
  const confirmEl = form.confirm;
  if (confirmEl && confirmEl.value !== pw) {
    showAlert(alert, 'Passwords do not match. Please re-enter them.', 'error');
    confirmEl.focus();
    return;
  }

  setLoading(btn, true, 'Creating account…');
  try {
    await api('/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        name: form.name.value.trim(),
        email: form.email.value.trim(),
        phone: form.phone.value.trim(),
        password: pw,
        role: (form.role && form.role.value) || 'customer',
        city: form.city ? form.city.value.trim() : '',
        address: form.address ? form.address.value.trim() : '',
        ageConfirmed: !!(form.ageConfirmed && form.ageConfirmed.checked),
        acceptTerms: !!(form.ageConfirmed && form.ageConfirmed.checked)
      })
    });
    showAlert(alert, 'Account created. Signing you in…', 'success');
    try {
      const d = await api('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email: form.email.value.trim(), password: pw })
      });
      setUser(d.user);
      setTimeout(() => { location.href = '/'; }, 500);
    } catch (e2) {
      setTimeout(() => { location.href = '/login.html'; }, 900);
    }
  } catch (err) {
    showAlert(alert, err.message, 'error');
    setLoading(btn, false);
  }
}

function handleLogout() {
  api('/auth/logout', { method: 'POST' }).catch(() => {}).finally(() => {
    sessionUser = null;
    cart = [];
    localStorage.removeItem(cartKey);
    updateAuthUI();
    location.href = '/';
  });
}

/* --------------------------------------------------------- Password UI */
const EYE = '<svg class="ic" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF = '<svg class="ic" viewBox="0 0 24 24"><path d="M3 3l18 18"/><path d="M10.6 10.6A3 3 0 0 0 13.4 13.4"/><path d="M9.9 5.2A10.9 10.9 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3 4.2"/><path d="M6.6 6.7C3.8 8.5 2 12 2 12s3.5 7 10 7c1.6 0 3-.4 4.2-1.1"/></svg>';

function initPasswordToggles() {
  $$('input[type="password"]').forEach((input) => {
    if (input.dataset.toggleReady) return;
    input.dataset.toggleReady = '1';
    let wrap = input.parentElement;
    if (!wrap || !wrap.classList.contains('pass-wrap')) {
      wrap = document.createElement('div');
      wrap.className = 'pass-wrap';
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pass-toggle';
    btn.setAttribute('aria-label', 'Show password');
    btn.innerHTML = EYE;
    btn.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.innerHTML = show ? EYE_OFF : EYE;
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      input.focus();
    });
    wrap.appendChild(btn);

    // Caps-lock hint
    const hint = document.createElement('div');
    hint.className = 'field-hint';
    hint.style.display = 'none';
    hint.textContent = 'Caps Lock is on';
    wrap.parentElement.appendChild(hint);
    input.addEventListener('keyup', (ev) => {
      if (typeof ev.getModifierState === 'function') {
        hint.style.display = ev.getModifierState('CapsLock') ? 'block' : 'none';
      }
    });
  });
}

function passwordScore(pw) {
  let s = 0;
  if (pw.length >= 8) s++;
  if (pw.length >= 12) s++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) s++;
  if (/[0-9]/.test(pw)) s++;
  if (/[^A-Za-z0-9]/.test(pw)) s++;
  return Math.min(4, Math.max(pw ? 1 : 0, s - 1));
}
const SCORE_LABEL = ['', 'Weak', 'Fair', 'Good', 'Strong'];

function initStrengthMeters() {
  $$('input[data-strength]').forEach((input) => {
    const meter = document.getElementById(input.dataset.strength);
    if (!meter) return;
    const label = document.getElementById(input.dataset.strength + '-label');
    const render = () => {
      const s = passwordScore(input.value);
      meter.dataset.score = String(s);
      if (label) label.textContent = input.value ? SCORE_LABEL[s] + ' password' : '';
    };
    input.addEventListener('input', render);
    render();
  });
}

/* ------------------------------------------------------------- Products */
function escAttr(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function escapeHtml(t) {
  const d = document.createElement('div');
  d.textContent = t == null ? '' : String(t);
  return d.innerHTML;
}
function formatMoney(n) { return '₹' + Number(n || 0).toLocaleString('en-IN'); }
function timeAgo(value) {
  if (!value) return '';
  const then = new Date(value).getTime();
  if (!then || Number.isNaN(then)) return '';
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 60) return mins <= 1 ? 'Just now' : mins + 'm ago';
  const hours = Math.round(mins / 60);
  if (hours < 24) return hours + 'h ago';
  const days = Math.round(hours / 24);
  if (days < 30) return days + 'd ago';
  const months = Math.round(days / 30);
  return months + 'mo ago';
}

function productCard(p) {
  const img = Array.isArray(p.images) && p.images[0]
    ? `<img src="${escAttr(p.images[0])}" alt="${escAttr(p.title)}" loading="lazy">`
    : '<div class="ph">📱</div>';
  const cond = p.condition
    ? `<span class="p-cond-badge">${escapeHtml(p.condition)}</span>`
    : '';
  const where = [p.seller_city, timeAgo(p.created_at)].filter(Boolean).join(' · ');
  return `
  <article class="p-card">
    <a class="p-thumb" href="product.html?id=${escAttr(p.id)}" aria-label="${escAttr(p.title)}">
      ${img}${cond}
    </a>
    <button class="like ${p.isLiked ? 'on' : ''}" type="button" data-like="${escAttr(p.id)}" aria-label="Save to favourites">
      <svg class="ic" viewBox="0 0 24 24"><path d="M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.6l-1-1a5.5 5.5 0 0 0-7.8 7.8l1 1L12 21.2l7.8-7.8 1-1a5.5 5.5 0 0 0 0-7.8Z"/></svg>
    </button>
    <div class="p-body">
      <div class="p-brand">${escapeHtml(p.brand || 'Phone')}</div>
      <a class="p-title" href="product.html?id=${escAttr(p.id)}">${escapeHtml(p.title)}</a>
      ${where ? `<div class="p-seller">${escapeHtml(where)}</div>` : ''}
      <div class="p-price">${formatMoney(p.price)}</div>
      <div class="p-actions">
        <button class="btn btn-primary btn-xs" type="button" data-add="${escAttr(p.id)}">Add to cart</button>
        <button class="btn btn-soft btn-xs" type="button" data-chat="${escAttr(p.id)}" data-seller="${escAttr(p.seller_id || '')}" aria-label="Chat with seller">
          <svg class="ic ic-sm" viewBox="0 0 24 24"><path d="M21 11.5a8.4 8.4 0 0 1-8.5 8.4 8.6 8.6 0 0 1-3.9-.9L3 21l1.9-5.4a8.4 8.4 0 1 1 16.1-4.1Z"/></svg>
        </button>
      </div>
    </div>
  </article>`;
}

async function loadProducts(containerId, opts = {}) {
  const container = typeof containerId === 'string' ? $(containerId) : containerId;
  if (!container) return;
  container.innerHTML = Array.from({ length: 4 }).map(() =>
    '<div class="p-card"><div class="skel" style="aspect-ratio:1/1"></div><div style="padding:12px"><div class="skel" style="height:12px;width:50%;margin-bottom:8px"></div><div class="skel" style="height:14px;width:85%"></div></div></div>'
  ).join('');
  const params = new URLSearchParams(opts);
  try {
    const d = await api('/products?' + params.toString());
    renderProducts(container, d.products || []);
  } catch (e) {
    container.innerHTML = `<div class="empty" style="grid-column:1/-1"><div class="em-ic">⚠️</div><h3>Could not load phones</h3><p>${escapeHtml(e.message)}</p><button class="btn btn-primary btn-sm" onclick="loadProducts('${containerId}')">Try again</button></div>`;
  }
}

function renderProducts(container, products) {
  if (!products || products.length === 0) {
    container.innerHTML = '<div class="empty" style="grid-column:1/-1"><div class="em-ic">🔎</div><h3>No phones found</h3><p>Try another brand, condition or price range.</p><a class="btn btn-soft btn-sm" href="products.html">Clear filters</a></div>';
    return;
  }
  container.innerHTML = products.map(productCard).join('');
}

/* Delegated product actions (no inline handlers) */
document.addEventListener('click', async (e) => {
  const likeBtn = e.target.closest('[data-like]');
  if (likeBtn) { await toggleLike(likeBtn.dataset.like, likeBtn); return; }

  const addBtn = e.target.closest('[data-add]');
  if (addBtn) { await addToCart(addBtn.dataset.add, addBtn); return; }

  const chatBtn = e.target.closest('[data-chat]');
  if (chatBtn) { await openChat(chatBtn.dataset.seller, chatBtn.dataset.chat); return; }
});

async function addToCart(productId, btn) {
  if (!sessionUser) {
    if (confirm('Please sign in to add items to your cart.')) location.href = '/login.html?next=' + encodeURIComponent(location.pathname + location.search);
    return;
  }
  if (btn) setLoading(btn, true, '…');
  try {
    await api('/products/cart', { method: 'POST', body: JSON.stringify({ productId, quantity: 1 }) });
    const existing = cart.find((i) => i.id === productId);
    if (existing) existing.qty += 1; else cart.push({ id: productId, qty: 1 });
    localStorage.setItem(cartKey, JSON.stringify(cart));
    updateCartBadge();
    showToast('Added to cart');
  } catch (e) {
    showToast(e.message, true);
  } finally {
    if (btn) setLoading(btn, false);
  }
}

async function toggleLike(productId, btn) {
  if (!sessionUser) {
    if (confirm('Please sign in to save favourites.')) location.href = '/login.html';
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const d = await api('/products/like/' + productId, { method: 'POST' });
    if (btn) btn.classList.toggle('on', !!d.liked);
    showToast(d.liked ? 'Saved to favourites' : 'Removed from favourites');
  } catch (e) {
    showToast(e.message, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function openChat(sellerId, productId) {
  if (!sessionUser) {
    if (confirm('Please sign in to chat with the seller.')) location.href = '/login.html';
    return;
  }
  if (!sellerId) { showToast('Seller unavailable for this listing.', true); return; }
  try {
    const d = await api('/chat/room', { method: 'POST', body: JSON.stringify({ sellerId, productId }) });
    localStorage.setItem('shm_room', JSON.stringify({ roomId: d.roomId, seller: { id: sellerId, name: (d.seller && d.seller.name) || 'Seller' } }));
    location.href = '/chat.html';
  } catch (e) { showToast(e.message, true); }
}

/* ---------------------------------------------------------------- Toast */
let toastTimer = null;
function showToast(msg, isErr = false) {
  let t = $('#toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'toast';
    t.className = 'toast';
    t.setAttribute('role', 'status');
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.classList.toggle('error', !!isErr);
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}

/* ------------------------------------------------------------ Navigation */
function initNav() {
  const path = location.pathname.replace(/\/$/, '') || '/';
  $$('.bottom-nav a[data-nav]').forEach((a) => {
    const href = new URL(a.getAttribute('href'), location.origin).pathname;
    if (href === path || (href !== '/' && path.startsWith(href))) a.classList.add('active');
  });
  const headerChat = $('.header-actions a[href="chat.html"]');
  if (headerChat && path.startsWith('/chat')) headerChat.classList.add('active');
  const headerCart = $('#cart-link');
  if (headerCart && path.startsWith('/cart')) headerCart.classList.add('active');
}

/* ------------------------------------------------------------------ Init */
async function boot() {
  initPasswordToggles();
  initStrengthMeters();
  initNav();
  await getCsrfToken();
  await loadUser();

  const loginForm = $('#login-form');
  if (loginForm) loginForm.addEventListener('submit', handleLogin);
  const regForm = $('#register-form');
  if (regForm) regForm.addEventListener('submit', handleRegister);

  const logoutBtn = $('#logout-btn');
  if (logoutBtn) logoutBtn.addEventListener('click', (e) => { e.preventDefault(); handleLogout(); });

  // Header search
  const searchForm = $('#search-form');
  if (searchForm) {
    searchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = ($('#top-search').value || '').trim();
      if (q) location.href = '/products.html?search=' + encodeURIComponent(q);
    });
  }
}

/* Pages must await window.authReady before checking currentUser. */
let resolveReady;
const authReady = new Promise((resolve) => { resolveReady = resolve; });
window.authReady = authReady;

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => boot().finally(resolveReady));
} else {
  boot().finally(resolveReady);
}

/* Expose for inline page scripts */
window.api = api;
window.loadProducts = loadProducts;
window.addToCart = addToCart;
window.toggleLike = toggleLike;
window.openChat = openChat;
window.showToast = showToast;
window.escapeHtml = escapeHtml;
window.formatMoney = formatMoney;
window.updateCartBadge = updateCartBadge;
window.updateAuthUI = updateAuthUI;
window.getCsrfToken = getCsrfToken;
window.setLoading = setLoading;
window.currentUser = () => sessionUser;
