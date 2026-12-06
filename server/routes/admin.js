const express = require('express');
const router = express.Router();
const { supabase, supabaseAdmin } = require('../db');

function isValidPrice(p) {
  return p !== undefined && p !== '' && !isNaN(parseFloat(p)) && parseFloat(p) > 0;
}

// Middleware: verify admin. The role is checked in the database, not only in
// the JWT, so a role change or a ban applies to existing sessions at once.
async function verifyAdmin(token) {
  if (!token) return null;
  const jwt = require('jsonwebtoken');
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const { data, error } = await supabaseAdmin
      .from('users').select('id,role,is_banned').eq('id', decoded.id).maybeSingle();
    if (error || !data || data.is_banned || data.role !== 'admin') return null;
    return { ...decoded, role: data.role };
  } catch (e) {
    return null;
  }
}

// Dashboard stats
router.get('/stats', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { count: users } = await supabaseAdmin.from('users').select('*', { head: true, count: 'exact' });
    const { count: products } = await supabaseAdmin.from('products').select('*', { head: true, count: 'exact' });
    const { count: pending } = await supabaseAdmin.from('products').select('*', { head: true, count: 'exact' }).eq('status', 'pending');
    const { count: orders } = await supabaseAdmin.from('orders').select('*', { head: true, count: 'exact' });
    const { count: reports } = await supabaseAdmin.from('reports').select('*', { head: true, count: 'exact' }).eq('status', 'open');
    const { data: roomRows } = await supabaseAdmin.from('messages').select('room_id');
    const chatRooms = new Set((roomRows || []).map(r => r.room_id)).size;

    res.json({
      success: true,
      stats: {
        users: users || 0,
        products: products || 0,
        pending_listings: pending || 0,
        orders: orders || 0,
        open_reports: reports || 0,
        chatRooms
      }
    });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load stats.' });
  }
});

// All users — admin sees moderation metadata only (no other users' personal data)
router.get('/users', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { data: users, error } = await supabaseAdmin
      .from('users')
      .select('id, role, is_banned, created_at')
      .order('created_at', { ascending: false });

    if (error) throw error;

    // Only expose admin's own data fully; others are anonymised for moderation.
    const safe = (users || []).map(u => {
      if (u.id === admin.id) {
        return { ...u, self: true };
      }
      return {
        id: u.id,
        role: u.role,
        is_banned: u.is_banned,
        created_at: u.created_at,
        name: 'User ' + String(u.id).slice(0, 8),
        email: null,
        phone: null,
        city: null,
        self: false
      };
    });

    res.json({ success: true, users: safe });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load users.' });
  }
});

// Ban / unban user
router.put('/users/:id/ban', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { banned } = req.body;

    const { data: target } = await supabaseAdmin
      .from('users')
      .select('id, role')
      .eq('id', req.params.id)
      .single();

    if (!target) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }
    if (target.role === 'admin') {
      return res.status(403).json({ success: false, message: 'Cannot ban another admin.' });
    }
    if (req.params.id === admin.id) {
      return res.status(403).json({ success: false, message: 'Cannot ban yourself.' });
    }

    const { error } = await supabaseAdmin
      .from('users')
      .update({ is_banned: banned ? 1 : 0 })
      .eq('id', req.params.id);

    if (error) throw error;

    await supabaseAdmin
      .from('admin_logs')
      .insert({ admin_id: admin.id, action: banned ? 'ban_user' : 'unban_user', details: `User ID ${req.params.id}` });

    // Close live chat sockets of a banned account immediately.
    if (banned) {
      const io = req.app.get('io');
      if (io) io.in('user:' + req.params.id).disconnectSockets(true);
    }

    res.json({ success: true, message: `User ${banned ? 'banned' : 'unbanned'}.` });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

// Change user role
router.put('/users/:id/role', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { role } = req.body;
    if (!['customer', 'seller'].includes(role)) {
      return res.status(400).json({ success: false, message: 'Only customer or seller role can be assigned.' });
    }

    const { data: target } = await supabaseAdmin
      .from('users')
      .select('id, role')
      .eq('id', req.params.id)
      .single();

    if (!target) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }
    if (target.role === 'admin') {
      return res.status(403).json({ success: false, message: 'Cannot change admin role.' });
    }
    if (req.params.id === admin.id) {
      return res.status(403).json({ success: false, message: 'Cannot change your own role.' });
    }

    const { error } = await supabaseAdmin
      .from('users')
      .update({ role })
      .eq('id', req.params.id);

    if (error) throw error;

    await supabaseAdmin
      .from('admin_logs')
      .insert({ admin_id: admin.id, action: 'change_role', details: `User ID ${req.params.id} -> ${role}` });

    res.json({ success: true, message: 'User role updated.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

// All products
router.get('/products', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { data: products, error } = await supabaseAdmin
      .from('products')
      .select(`
        *,
        seller:users!seller_id(name)
      `)
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = (products || []).map(r => ({
      ...r,
      images: r.images || [],
      seller_name: r.seller ? r.seller.name : ''
    }));

    res.json({ success: true, products: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load products.' });
  }
});

// Approve / reject / suspend product
router.put('/products/:id/status', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { status } = req.body;
    if (!['approved', 'rejected', 'suspended'].includes(status)) {
      return res.status(400).json({ success: false, message: 'Invalid status.' });
    }

    const { data: product } = await supabaseAdmin
      .from('products')
      .select('id')
      .eq('id', req.params.id)
      .single();

    if (!product) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    const { error } = await supabaseAdmin
      .from('products')
      .update({ status })
      .eq('id', req.params.id);

    if (error) throw error;

    await supabaseAdmin
      .from('admin_logs')
      .insert({ admin_id: admin.id, action: `product_${status}`, details: `Product ID ${req.params.id}` });

    res.json({ success: true, message: `Product ${status}.` });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

// Delete product (admin)
router.delete('/products/:id', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { error } = await supabaseAdmin
      .from('products')
      .delete()
      .eq('id', req.params.id);

    if (error) throw error;

    res.json({ success: true, message: 'Product removed by admin.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Delete failed.' });
  }
});

// All orders
router.get('/orders', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { data: orders, error } = await supabaseAdmin
      .from('orders')
      .select(`
        id, buyer_id, seller_id, product_id, status, created_at,
        product:products(title)
      `)
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = (orders || []).map(r => ({
      ...r,
      buyer_label: 'Buyer ' + String(r.buyer_id || '').slice(0, 8),
      seller_label: 'Seller ' + String(r.seller_id || '').slice(0, 8),
      product_title: r.product ? r.product.title : ''
    }));

    res.json({ success: true, orders: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load orders.' });
  }
});

// Update order status
router.put('/orders/:id', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { status } = req.body;
    if (!['pending', 'completed', 'cancelled'].includes(status)) {
      return res.status(400).json({ success: false, message: 'Invalid status.' });
    }

    const { error } = await supabaseAdmin
      .from('orders')
      .update({ status })
      .eq('id', req.params.id);

    if (error) throw error;

    res.json({ success: true, message: 'Order status updated.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

// All open reports
router.get('/reports', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { data: reports, error } = await supabaseAdmin
      .from('reports')
      .select(`
        *,
        listing:products!listing_id(title)
      `)
      .eq('status', 'open')
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = (reports || []).map(r => ({
      ...r,
      reporter_label: 'Reporter ' + String(r.reporter_id || '').slice(0, 8),
      reported_label: 'Reported user ' + String(r.reported_user_id || '').slice(0, 8),
      listing_title: r.listing ? r.listing.title : ''
    }));

    res.json({ success: true, reports: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load reports.' });
  }
});

// Resolve report
router.put('/reports/:id', async (req, res) => {
  try {
    const token = req.cookies.token;
    const admin = await verifyAdmin(token);
    if (!admin) {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }

    const { status, action, action_details } = req.body;
    if (!['resolved', 'dismissed'].includes(status)) {
      return res.status(400).json({ success: false, message: 'Invalid status.' });
    }

    const { error } = await supabaseAdmin
      .from('reports')
      .update({ status })
      .eq('id', req.params.id);

    if (error) throw error;

    await supabaseAdmin
      .from('admin_logs')
      .insert({ admin_id: admin.id, action: `report_${status}`, details: `Report ID ${req.params.id} ${action_details || ''}` });

    res.json({ success: true, message: `Report ${status}.` });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

module.exports = router;
