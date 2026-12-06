const express = require('express');
const router = express.Router();
const { supabase, supabaseAdmin } = require('../db');

function roomId(a, b) {
  const ids = [String(a), String(b)].sort();
  return `room_${ids[0]}_${ids[1]}`;
}

function roomParticipants(rid) {
  const parts = rid.split('_').slice(1);
  return parts;
}

// Message rate limit tracker (in-memory, per user per minute)
const messageRate = {};
function checkRateLimit(userId) {
  const now = Date.now();
  const window = 60 * 1000;
  if (!messageRate[userId]) messageRate[userId] = [];
  messageRate[userId] = messageRate[userId].filter(t => now - t < window);
  if (messageRate[userId].length >= 30) return false;
  messageRate[userId].push(now);
  return true;
}

// Start / open a safety room
router.post('/room', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { sellerId, productId } = req.body;
    if (!sellerId || !productId) {
      return res.status(400).json({ success: false, message: 'Seller and product required.' });
    }
    if (sellerId === decoded.id) {
      return res.status(400).json({ success: false, message: 'Cannot chat with yourself.' });
    }

    const { data: seller, error: sellerErr } = await supabaseAdmin
      .from('users')
      .select('id, role, is_banned')
      .eq('id', sellerId)
      .single();

    if (sellerErr || !seller) {
      return res.status(404).json({ success: false, message: 'Seller not found.' });
    }
    if (seller.is_banned) {
      return res.status(403).json({ success: false, message: 'Seller is banned.' });
    }

    const { data: product, error: productErr } = await supabaseAdmin
      .from('products')
      .select('id, seller_id, status')
      .eq('id', productId)
      .single();

    if (productErr || !product) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    if (product.seller_id !== sellerId) {
      return res.status(403).json({ success: false, message: 'Invalid seller for this product.' });
    }

    const rid = roomId(decoded.id, sellerId);

    res.json({ success: true, roomId: rid, seller: { id: seller.id, name: seller.name } });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Could not open chat room.' });
  }
});

// GET messages in a room
router.get('/room/:roomId/messages', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { roomId } = req.params;
    const participants = roomParticipants(roomId);
    if (!participants.includes(decoded.id)) {
      return res.status(403).json({ success: false, message: 'You are not part of this safety room.' });
    }

    if (decoded.role === 'admin') {
      return res.status(403).json({ success: false, message: 'Admin cannot view private chat messages directly. Use reports.' });
    }

    const { data: messages, error } = await supabaseAdmin
      .from('messages')
      .select(`
        *,
        sender:users!sender_id(name)
      `)
      .eq('room_id', roomId)
      .order('created_at', { ascending: true });

    if (error) throw error;

    // Mark as read
    await supabaseAdmin
      .from('messages')
      .update({ is_read: 1 })
      .eq('room_id', roomId)
      .eq('receiver_id', decoded.id)
      .eq('is_read', 0);

    const formatted = (messages || []).map(m => ({
      ...m,
      sender_name: m.sender ? m.sender.name : ''
    }));

    res.json({ success: true, messages: formatted, roomId });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load messages.' });
  }
});

// POST send message
router.post('/room/:roomId/messages', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { roomId } = req.params;
    const { receiverId, message } = req.body;
    const participants = roomParticipants(roomId);

    if (!participants.includes(decoded.id) || !participants.includes(String(receiverId)) || String(receiverId) === decoded.id) {
      return res.status(403).json({ success: false, message: 'Not allowed in this room.' });
    }

    if (!message || message.trim().length === 0) {
      return res.status(400).json({ success: false, message: 'Message cannot be empty.' });
    }
    if (message.length > 1000) {
      return res.status(400).json({ success: false, message: 'Message too long (max 1000 chars).' });
    }

    if (!checkRateLimit(decoded.id)) {
      return res.status(429).json({ success: false, message: 'Too many messages. Slow down.' });
    }

    const clean = message.trim();
    const { data: inserted, error } = await supabaseAdmin
      .from('messages')
      .insert({
        room_id: roomId,
        sender_id: decoded.id,
        receiver_id: receiverId,
        message: clean
      })
      .select('*')
      .single();

    if (error || !inserted) throw error || new Error('insert failed');

    res.json({
      success: true,
      message: {
        id: inserted.id,
        room_id: roomId,
        sender_id: decoded.id,
        receiver_id: receiverId,
        message: clean,
        created_at: inserted.created_at,
        sender_name: decoded.name
      }
    });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Send failed.' });
  }
});

// GET all safety rooms for current user
router.get('/rooms', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: messages, error } = await supabaseAdmin
      .from('messages')
      .select(`
        *,
        sender:users!sender_id(name),
        receiver:users!receiver_id(name)
      `)
      .or(`sender_id.eq.${decoded.id},receiver_id.eq.${decoded.id}`)
      .order('created_at', { ascending: false });

    if (error) throw error;

    // Group by room_id
    const roomMap = {};
    (messages || []).forEach(m => {
      if (!roomMap[m.room_id]) {
        roomMap[m.room_id] = {
          roomId: m.room_id,
          sender_id: m.sender_id,
          receiver_id: m.receiver_id,
          lastAt: m.created_at,
          messages: []
        };
      }
      roomMap[m.room_id].messages.push(m);
    });

    const rooms = Object.values(roomMap).map(r => {
      const otherId = r.sender_id === decoded.id ? r.receiver_id : r.sender_id;
      const otherName = r.sender_id === decoded.id ? (r.messages.find(m => m.sender_id === r.receiver_id)?.sender?.name || '') : (r.messages.find(m => m.sender_id === r.sender_id)?.sender?.name || '');
      return {
        roomId: r.room_id,
        otherUserId: otherId,
        otherUserName: otherName || 'Unknown',
        lastAt: r.lastAt
      };
    });

    rooms.sort((a, b) => new Date(b.lastAt) - new Date(a.lastAt));

    res.json({ success: true, rooms });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load rooms.' });
  }
});

// GET unread count
router.get('/unread-count', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { count, error } = await supabaseAdmin
      .from('messages')
      .select('*', { head: true, count: 'exact' })
      .eq('receiver_id', decoded.id)
      .eq('is_read', 0);

    if (error) throw error;

    res.json({ success: true, unread: count || 0 });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed.' });
  }
});

// Report a user/message/listing
router.post('/report', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { reported_user_id, listing_id, message_id, reason } = req.body;
    if (!reported_user_id || !reason) {
      return res.status(400).json({ success: false, message: 'Reported user and reason are required.' });
    }
    if (reported_user_id === decoded.id) {
      return res.status(400).json({ success: false, message: 'Cannot report yourself.' });
    }
    if (reason.length > 500) {
      return res.status(400).json({ success: false, message: 'Reason too long.' });
    }

    const { error } = await supabaseAdmin
      .from('reports')
      .insert({
        reporter_id: decoded.id,
        reported_user_id,
        listing_id: listing_id || null,
        message_id: message_id || null,
        reason: reason.trim(),
        status: 'open'
      });

    if (error) throw error;

    res.json({ success: true, message: 'Report submitted. Admin will review.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Report failed.' });
  }
});

module.exports = router;
