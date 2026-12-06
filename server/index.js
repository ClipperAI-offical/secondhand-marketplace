require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const sharp = require('sharp');
const multer = require('multer');
const crypto = require('crypto');

const { supabase, supabaseAdmin } = require('./db');
const authRoutes = require('./routes/auth');
const productRoutes = require('./routes/products');
const chatRoutes = require('./routes/chat');
const adminRoutes = require('./routes/admin');
const { authenticateToken, loadAccount } = require('./middleware/auth');

const app = express();
const server = http.createServer(app);

// API responses are per-user and must never be cached or revalidated (a 304
// with an empty body makes the UI think the visitor is signed out).
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

// ========== CSRF Protection (manual double-submit cookie, no deprecated csurf) ==========
function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

// CSRF middleware: validate X-CSRF-Token header matches csrf cookie for state-changing methods
function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return next();
  }
  const cookies = req.cookies || {};
  const cookieToken = cookies.csrf_token;
  const headerToken = req.headers['x-csrf-token'] || req.headers['X-CSRF-Token'];
  if (!cookieToken || !headerToken || cookieToken !== headerToken) {
    return res.status(403).json({ success: false, message: 'Invalid or missing CSRF token.' });
  }
  next();
}

app.get('/api/csrf-token', (req, res) => {
  const token = generateCsrfToken();
  res.cookie('csrf_token', token, {
    httpOnly: false, // JS needs to read it
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/'
  });
  res.json({ csrfToken: token });
});

// CSRF protection applied to state-changing routes via route-level middleware
// (applied individually in route files where needed)

// ========== End CSRF ==========

// Helmet with CSP — restrict inline scripts/styles where possible
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://socket.io'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", 'https:', 'wss:'],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"]
    }
  },
  crossOriginEmbedderPolicy: false,
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true
  }
}));

// CORS — only allow the actual frontend domain (update CLIENT_URL in .env)
const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:5000';
const ALLOWED_ORIGINS = [CLIENT_URL, 'https://clipperai-offical.github.io'].filter(Boolean);
app.use(cors({
  origin: ALLOWED_ORIGINS,
  credentials: true
}));

// Body parsing
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(cookieParser());

// TRACE/TRACK are not used by the app and only help cross-site tracing.
app.use((req, res, next) => {
  if (req.method === 'TRACE' || req.method === 'TRACK') {
    return res.status(405).type('text/plain').send('Method Not Allowed');
  }
  next();
});

// Rate limiting
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  // Session lookups happen on every page load. Only throttle the actions
  // that can actually be brute-forced (login, register, password change…).
  skip: (req) => req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS',
  message: { success: false, message: 'Too many attempts, please try again later.' }
});
const apiLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 120,
  message: { success: false, message: 'Too many requests, please slow down.' }
});
const chatLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 60,
  message: { success: false, message: 'Too many chat requests.' }
});

app.use('/api/auth', authLimiter);
app.use('/api', apiLimiter);
app.use('/api/chat', chatLimiter);

// ========== Secret admin room ==========
// The admin page is not exposed at a public, guessable URL. It is served only
// from the unguessable path in ADMIN_SECRET_PATH. Every admin API still
// requires an authenticated admin account, so the hidden path is only an extra
// layer, never the actual protection.
const ADMIN_SECRET_PATH = (process.env.ADMIN_SECRET_PATH || '').trim();
app.get(['/admin', '/admin/', '/admin.html'], (req, res) => {
  res.status(404).type('text/plain').send('Not found');
});
if (/^\/[a-z0-9][a-z0-9-]{7,63}$/i.test(ADMIN_SECRET_PATH)) {
  app.get(ADMIN_SECRET_PATH, (req, res) => {
    res.set('X-Robots-Tag', 'noindex, nofollow');
    res.set('Cache-Control', 'no-store');
    res.sendFile('admin.html', { root: path.join(__dirname, '..', 'public') });
  });
} else if (ADMIN_SECRET_PATH) {
  console.warn('ADMIN_SECRET_PATH is invalid; secret admin room is disabled.');
}

// ========== Static frontend ==========
app.use(express.static(path.join(__dirname, '..', 'public')));

// ========== API routes ==========
// Apply CSRF protection to all state-changing routes under products, chat, admin
app.use('/api/products', csrfProtection);
app.use('/api/chat', csrfProtection);
app.use('/api/admin', csrfProtection);
app.use('/api/auth/profile', csrfProtection);
app.use('/api/auth/change-password', csrfProtection);
app.use('/api/auth/become-seller', csrfProtection);
app.use('/api/auth/logout', csrfProtection);
app.use('/api/auth/mfa', csrfProtection);
// Ban and role are re-read from the database for these routes, so a ban or a
// demotion applies to sessions that were issued before the change.
app.use('/api/products', loadAccount);
app.use('/api/chat', loadAccount);
app.use('/api/auth/me', loadAccount);
app.use('/api/auth/profile', loadAccount);
app.use('/api/auth/change-password', loadAccount);
app.use('/api/auth/become-seller', loadAccount);
app.use('/api/auth/mfa', loadAccount);
app.use('/api/auth', authRoutes);
app.use('/api/products', productRoutes);
app.use('/api/chat', chatRoutes);
app.use('/api/admin', adminRoutes);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ success: true, message: 'SecondHand Marketplace API is running.', time: new Date().toISOString() });
});

// ========== File upload: images only, max 200KB, random name, strip EXIF ==========
const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: { fileSize: 200 * 1024 }, // 200KB
  fileFilter: (req, file, cb) => {
    const allowed = /jpeg|jpg|png|webp/;
    const ext = allowed.test(path.extname(file.originalname).toLowerCase());
    const mime = allowed.test(file.mimetype);
    if (ext && mime) cb(null, true);
    else cb(new Error('Only image files (jpg, jpeg, png, webp) are allowed.'));
  }
});

// Upload endpoint — requires auth + CSRF, strips EXIF metadata, stores in Supabase Storage
app.post('/api/upload', loadAccount, authenticateToken, csrfProtection, upload.single('photo'), async (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, message: 'No file uploaded.' });
  try {
    const format = req.file.mimetype === 'image/png' ? 'png'
      : req.file.mimetype === 'image/webp' ? 'webp' : 'jpeg';

    // Re-encode without metadata (EXIF/GPS stripped by default)
    let processed;
    try {
      let pipeline = sharp(req.file.buffer).rotate();
      pipeline = format === 'png' ? pipeline.png() : pipeline.toFormat(format, { quality: 82 });
      processed = await pipeline.toBuffer();
    } catch (e) {
      return res.status(400).json({ success: false, message: 'Invalid or corrupt image file.' });
    }

    if (processed.length > 200 * 1024) {
      return res.status(400).json({ success: false, message: 'Processed image is too large (max 200KB).' });
    }

    const randomName = `${Date.now()}_${crypto.randomBytes(8).toString('hex')}.${format}`;
    const objectPath = `${req.user.id}/${randomName}`;
    const BUCKET = 'product-photos';

    const { error: uploadErr } = await supabaseAdmin.storage
      .from(BUCKET)
      .upload(objectPath, processed, {
        contentType: `image/${format}`,
        cacheControl: '31536000',
        upsert: false
      });

    if (uploadErr) {
      return res.status(500).json({ success: false, message: 'Could not store image.' });
    }

    const { data: publicData } = supabaseAdmin.storage.from(BUCKET).getPublicUrl(objectPath);

    res.json({
      success: true,
      filename: randomName,
      path: objectPath,
      url: publicData.publicUrl,
      originalSize: req.file.size,
      processedSize: processed.length,
      message: 'Image validated, EXIF stripped and stored.'
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Image processing failed.' });
  }
});

// ========== Serve frontend for all non-API routes ==========
app.use((req, res) => {
  if (req.path.startsWith('/api')) {
    return res.status(404).json({ success: false, message: 'API endpoint not found.' });
  }
  // Never fall back to index.html for file-like paths or server/source paths.
  // This keeps scanners away from /.env, /server/*, /test/*, /package.json, etc.
  const p = req.path;
  const lastSegment = p.split('/').pop() || '';
  const looksLikeFile = lastSegment.includes('.');
  const blockedPrefix = /^\/(?:\.|server(?:\/|$)|test(?:\/|$)|node_modules(?:\/|$)|package(?:\.json|-lock\.json)?$)/i.test(p);
  if (looksLikeFile || blockedPrefix) {
    return res.status(404).type('text/plain').send('Not found');
  }
  res.sendFile('index.html', { root: path.join(__dirname, '..', 'public') });
});

// ========== Global error handler — no sensitive data leakage ==========
app.use((err, req, res, next) => {
  // Malformed JSON body: the client's mistake, not a server error.
  if (err && (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400 && 'body' in err))) {
    return res.status(400).json({ success: false, message: 'Invalid JSON body.' });
  }
  // Multer errors
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ success: false, message: err.message });
  }
  // Upload rejected by the file filter
  if (err && typeof err.message === 'string' && err.message.startsWith('Only image files')) {
    return res.status(400).json({ success: false, message: err.message });
  }
  // Generic errors — do NOT send stack trace to client
  console.error('Server error:', err.message);
  if (process.env.NODE_ENV !== 'production') console.error(err.stack);
  res.status(500).json({ success: false, message: 'Internal server error.' });
});

// ========== Socket.io — real-time chat inside safety rooms only ==========
const io = new Server(server, {
  cors: {
    origin: ALLOWED_ORIGINS,
    credentials: true
  }
});
// Expose io to route handlers (admin ban/role change disconnects live sockets).
app.set('io', io);

// Socket authentication — prefer the HttpOnly cookie sent on the handshake.
// The account is re-read from the database so a ban applies to an existing
// socket session and the role cannot be stale.
io.use((socket, next) => {
  const cookieHeader = socket.handshake.headers.cookie || '';
  const match = cookieHeader.match(/(?:^|;\s*)token=([^;]+)/);
  const token = (match && decodeURIComponent(match[1])) || socket.handshake.auth.token;
  if (!token) return next(new Error('Authentication required'));
  const jwt = require('jsonwebtoken');
  jwt.verify(token, process.env.JWT_SECRET, async (err, user) => {
    if (err) return next(new Error('Invalid session'));
    try {
      const { data, error } = await supabaseAdmin
        .from('users')
        .select('id, name, email, role, is_banned')
        .eq('id', user.id)
        .maybeSingle();
      if (error) return next(new Error('Could not verify session'));
      if (!data || data.is_banned) return next(new Error('Account is banned'));
      socket.user = { ...user, role: data.role, name: data.name, email: data.email };
      next();
    } catch (e) {
      next(new Error('Could not verify session'));
    }
  });
});

io.on('connection', (socket) => {
  const userId = socket.user.id;

  // Lets an admin kick live sessions when banning or demoting an account.
  socket.join('user:' + userId);

  // Same 30 messages/minute limit as the HTTP chat endpoint.
  const sentAt = [];
  const canSend = () => {
    const now = Date.now();
    while (sentAt.length && now - sentAt[0] > 60 * 1000) sentAt.shift();
    if (sentAt.length >= 30) return false;
    sentAt.push(now);
    return true;
  };

  socket.on('joinRoom', ({ roomId }) => {
    if (!roomId || typeof roomId !== 'string') {
      socket.emit('error', { message: 'Invalid room ID.' });
      return;
    }
    const parts = roomId.split('_').slice(1);
    if (!parts.includes(userId)) {
      socket.emit('error', { message: 'Not allowed to enter this safety room.' });
      return;
    }
    // Admin cannot join private rooms
    if (socket.user.role === 'admin') {
      socket.emit('error', { message: 'Admin cannot join private chat rooms.' });
      return;
    }
    socket.join(roomId);
    socket.currentRoom = roomId;
    socket.to(roomId).emit('userJoined', { userId, userName: socket.user.name, roomId });
  });

  socket.on('leaveRoom', ({ roomId }) => {
    if (socket.currentRoom === roomId) {
      socket.leave(roomId);
      socket.currentRoom = null;
    }
  });

  socket.on('sendMessage', async (payload, ack) => {
    const done = typeof ack === 'function' ? ack : () => {};
    const { roomId, receiverId, message } = payload || {};
    if (!roomId || typeof roomId !== 'string' || !receiverId || typeof message !== 'string') {
      done({ ok: false, error: 'Invalid message data.' });
      return;
    }
    const parts = roomId.split('_').slice(1);
    if (!parts.includes(userId) || !parts.includes(String(receiverId))) {
      done({ ok: false, error: 'Not allowed to send in this room.' });
      return;
    }
    const text = message.trim();
    if (!text) {
      done({ ok: false, error: 'Message cannot be empty.' });
      return;
    }
    if (text.length > 1000) {
      done({ ok: false, error: 'Message too long (max 1000 characters).' });
      return;
    }
    if (!canSend()) {
      done({ ok: false, error: 'Too many messages. Please slow down.' });
      return;
    }

    try {
      const { data: inserted, error: msgError } = await supabaseAdmin
        .from('messages')
        .insert({
          room_id: roomId,
          sender_id: userId,
          receiver_id: receiverId,
          message: text
        })
        .select('*')
        .single();

      if (msgError || !inserted) {
        done({ ok: false, error: 'Message could not be sent.' });
        return;
      }

      const saved = {
        id: inserted.id,
        room_id: roomId,
        sender_id: userId,
        receiver_id: receiverId,
        message: text,
        created_at: inserted.created_at || new Date().toISOString(),
        sender_name: socket.user.name
      };

      // Send to everyone in the room, including the sender's other tabs.
      io.to(roomId).emit('newMessage', saved);
      done({ ok: true, message: saved });
    } catch (err) {
      done({ ok: false, error: 'Message could not be sent.' });
    }
  });


  socket.on('typing', ({ roomId }) => {
    if (socket.currentRoom === roomId) socket.to(roomId).emit('typing', { userId, userName: socket.user.name });
  });

  socket.on('disconnect', () => {
    if (socket.currentRoom) {
      socket.to(socket.currentRoom).emit('userLeft', { userId });
    }
  });
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`SecondHand Marketplace running on http://localhost:${PORT}`);
});

module.exports = { app, server };
