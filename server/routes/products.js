const express = require('express');
const router = express.Router();
const { supabase, supabaseAdmin } = require('../db');

function isValidPrice(p) {
  return p !== undefined && p !== '' && !isNaN(parseFloat(p)) && parseFloat(p) > 0;
}

// GET all products — only approved ones for public
router.get('/', async (req, res) => {
  try {
    const { search, brand, condition, min, max, sort = 'newest' } = req.query;

    let query = supabaseAdmin
      .from('products')
      .select(`
        *,
        seller:users!seller_id(name, city, is_banned)
      `)
      .eq('status', 'approved');

    if (search) {
      const safeSearch = String(search).replace(/[(),%]/g, ' ').trim();
      if (safeSearch) {
        query = query.or(`title.ilike.%${safeSearch}%,brand.ilike.%${safeSearch}%,model.ilike.%${safeSearch}%,description.ilike.%${safeSearch}%`);
      }
    }
    if (brand) query = query.eq('brand', brand);
    if (condition) query = query.eq('condition', condition);
    if (min && isValidPrice(min)) query = query.gte('price', parseFloat(min));
    if (max && isValidPrice(max)) query = query.lte('price', parseFloat(max));

    if (sort === 'price_low') query = query.order('price', { ascending: true });
    else if (sort === 'price_high') query = query.order('price', { ascending: false });
    else query = query.order('created_at', { ascending: false });

    const { data: products, error } = await query;

    if (error) throw error;

    // Get liked products if user is logged in
    let likedIds = [];
    const token = req.cookies.token;
    if (token) {
      const jwt = require('jsonwebtoken');
      try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { data: likes } = await supabaseAdmin
          .from('likes')
          .select('product_id')
          .eq('user_id', decoded.id);
        likedIds = likes ? likes.map(l => l.product_id) : [];
      } catch (e) {}
    }

    const formatted = (products || [])
      .filter(p => !p.seller || !p.seller.is_banned)
      .map(p => ({
        ...p,
        images: p.images || [],
        seller_name: p.seller ? p.seller.name : '',
        seller_city: p.seller ? p.seller.city : '',
        seller_id: p.seller_id,
        isLiked: likedIds.includes(p.id)
      }));

    res.json({ success: true, products: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load products.' });
  }
});

// GET single product
router.get('/:id', async (req, res) => {
  try {
    const { data: product, error } = await supabaseAdmin
      .from('products')
      .select(`
        *,
        seller:users!seller_id(name, city, id, is_banned)
      `)
      .eq('id', req.params.id)
      .single();

    if (error || !product) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    const token = req.cookies.token;
    let isOwnerOrAdmin = false;
    if (token) {
      const jwt = require('jsonwebtoken');
      try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        isOwnerOrAdmin = decoded.id === product.seller_id || decoded.role === 'admin';
      } catch (e) {}
    }

    if (product.status !== 'approved' && !isOwnerOrAdmin) {
      return res.status(403).json({ success: false, message: 'Product not available.' });
    }

    if (product.seller && product.seller.is_banned && !isOwnerOrAdmin) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    const safeProduct = {
      id: product.id,
      title: product.title,
      brand: product.brand,
      model: product.model,
      ram_storage: product.ram_storage,
      condition: product.condition,
      price: product.price,
      description: product.description,
      images: product.images || [],
      status: product.status,
      seller_name: product.seller ? product.seller.name : '',
      seller_city: product.seller ? product.seller.city : '',
      seller_id: product.seller_id,
      views: product.views,
      created_at: product.created_at
    };

    await supabaseAdmin
      .from('products')
      .update({ views: (product.views || 0) + 1 })
      .eq('id', req.params.id);

    let isLiked = false;
    if (token) {
      const jwt = require('jsonwebtoken');
      try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { data: like } = await supabaseAdmin
          .from('likes')
          .select('id')
          .eq('user_id', decoded.id)
          .eq('product_id', req.params.id)
          .single();
        isLiked = !!like;
      } catch (e) {}
    }

    res.json({ success: true, product: { ...safeProduct, isLiked } });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load product.' });
  }
});

// POST add product (seller only)
router.post('/', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    if (decoded.role !== 'seller' && decoded.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Seller account required.' });
    }

    const { title, brand, model, ram_storage, condition, price, description, images } = req.body;

    if (!title || !condition || !isValidPrice(price)) {
      return res.status(400).json({ success: false, message: 'Title, condition and valid price are required.' });
    }

    if (title.length > 100) {
      return res.status(400).json({ success: false, message: 'Title too long (max 100 chars).' });
    }
    if (description && description.length > 1000) {
      return res.status(400).json({ success: false, message: 'Description too long (max 1000 chars).' });
    }

    const imagesArray = Array.isArray(images) ? images : [];
    if (imagesArray.length > 2) {
      return res.status(400).json({ success: false, message: 'Maximum 2 photos allowed (front and back).' });
    }
    if (imagesArray.length < 1) {
      return res.status(400).json({ success: false, message: 'At least 1 photo is required (front or back).' });
    }

    for (const img of imagesArray) {
      if (typeof img !== 'string' || !img.startsWith('http')) {
        return res.status(400).json({ success: false, message: 'Invalid image URL.' });
      }
    }

    const { data: newProduct, error } = await supabaseAdmin
      .from('products')
      .insert({
        seller_id: decoded.id,
        title: title.trim(),
        brand: brand || '',
        model: model || '',
        ram_storage: ram_storage || '',
        condition,
        price: parseFloat(price),
        description: description || '',
        images: imagesArray,
        status: 'pending'
      })
      .select()
      .single();

    if (error) throw error;

    res.status(201).json({ success: true, message: 'Product listed and sent for admin approval.', productId: newProduct.id });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to list product.' });
  }
});

// PUT update product (owner or admin)
router.put('/:id', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: product, error: fetchErr } = await supabaseAdmin
      .from('products')
      .select('*')
      .eq('id', req.params.id)
      .single();

    if (fetchErr || !product) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    if (product.seller_id !== decoded.id && decoded.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'You can only edit your own products.' });
    }

    const { title, brand, model, ram_storage, condition, price, description, images, status } = req.body;

    if (title !== undefined && title.length > 100) {
      return res.status(400).json({ success: false, message: 'Title too long.' });
    }
    if (price !== undefined && !isValidPrice(price)) {
      return res.status(400).json({ success: false, message: 'Invalid price.' });
    }

    let imagesFinal = product.images;
    if (images !== undefined) {
      const imagesArray = Array.isArray(images) ? images : JSON.parse(images || '[]');
      if (imagesArray.length > 2) {
        return res.status(400).json({ success: false, message: 'Maximum 2 photos allowed (front and back).' });
      }
      if (imagesArray.length < 1) {
        return res.status(400).json({ success: false, message: 'At least 1 photo is required (front or back).' });
      }
      for (const img of imagesArray) {
        if (typeof img !== 'string' || !img.startsWith('http') || img.length > 2048) {
          return res.status(400).json({ success: false, message: 'Invalid image URL.' });
        }
      }
      imagesFinal = imagesArray;
    }

    let statusFinal = product.status;
    if (status !== undefined && decoded.role === 'admin') {
      statusFinal = status;
    }

    const updates = {};
    if (title !== undefined) updates.title = String(title).trim();
    if (brand !== undefined) updates.brand = brand;
    if (model !== undefined) updates.model = model;
    if (ram_storage !== undefined) updates.ram_storage = ram_storage;
    if (condition !== undefined) updates.condition = condition;
    if (price !== undefined) updates.price = parseFloat(price);
    if (description !== undefined) updates.description = description;
    if (images !== undefined) updates.images = imagesFinal;
    if (statusFinal !== product.status) updates.status = statusFinal;

    if (Object.keys(updates).length === 0) {
      return res.json({ success: true, message: 'Nothing to update.' });
    }

    const { error } = await supabaseAdmin
      .from('products')
      .update(updates)
      .eq('id', req.params.id);

    if (error) throw error;

    res.json({ success: true, message: 'Product updated.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Update failed.' });
  }
});

// DELETE product (owner or admin)
router.delete('/:id', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: product, error: fetchErr } = await supabaseAdmin
      .from('products')
      .select('seller_id')
      .eq('id', req.params.id)
      .single();

    if (fetchErr || !product) {
      return res.status(404).json({ success: false, message: 'Product not found.' });
    }

    if (product.seller_id !== decoded.id && decoded.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Not authorized.' });
    }

    const { error } = await supabaseAdmin
      .from('products')
      .delete()
      .eq('id', req.params.id);

    if (error) throw error;

    res.json({ success: true, message: 'Product removed.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Delete failed.' });
  }
});

// GET cart for logged in user
router.get('/cart/mine', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: cartItems, error } = await supabaseAdmin
      .from('cart')
      .select(`
        *,
        product:products(*)
      `)
      .eq('user_id', decoded.id)
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = cartItems.map(c => ({
      ...c.product,
      id: c.product.id,
      quantity: c.quantity,
      cart_id: c.id,
      images: c.product.images || []
    }));

    res.json({ success: true, cart: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load cart.' });
  }
});

// POST add to cart
router.post('/cart', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { productId, quantity = 1 } = req.body;
    if (!productId) return res.status(400).json({ success: false, message: 'Product required.' });
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10) {
      return res.status(400).json({ success: false, message: 'Invalid quantity.' });
    }

    const { data: product } = await supabaseAdmin
      .from('products')
      .select('id')
      .eq('id', productId)
      .eq('status', 'approved')
      .single();

    if (!product) return res.status(404).json({ success: false, message: 'Product not found or not approved.' });

    const { data: existing } = await supabaseAdmin
      .from('cart')
      .select('id, quantity')
      .eq('user_id', decoded.id)
      .eq('product_id', productId)
      .single();

    if (existing) {
      await supabaseAdmin
        .from('cart')
        .update({ quantity: existing.quantity + quantity })
        .eq('id', existing.id);
    } else {
      await supabaseAdmin
        .from('cart')
        .insert({ user_id: decoded.id, product_id: productId, quantity });
    }

    res.json({ success: true, message: 'Added to cart.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Could not add to cart.' });
  }
});

// DELETE remove from cart
router.delete('/cart/:productId', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { error } = await supabaseAdmin
      .from('cart')
      .delete()
      .eq('user_id', decoded.id)
      .eq('product_id', req.params.productId);

    if (error) throw error;

    res.json({ success: true, message: 'Removed from cart.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Remove failed.' });
  }
});

// GET likes
router.get('/likes/mine', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: likedItems, error } = await supabaseAdmin
      .from('likes')
      .select(`
        *,
        product:products(*)
      `)
      .eq('user_id', decoded.id)
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = likedItems.map(l => ({
      ...l.product,
      images: l.product.images || []
    }));

    res.json({ success: true, likes: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load likes.' });
  }
});

// POST toggle like
router.post('/like/:productId', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: existing } = await supabaseAdmin
      .from('likes')
      .select('id')
      .eq('user_id', decoded.id)
      .eq('product_id', req.params.productId)
      .single();

    if (existing) {
      await supabaseAdmin
        .from('likes')
        .delete()
        .eq('id', existing.id);
      return res.json({ success: true, liked: false, message: 'Removed from favorites.' });
    }

    await supabaseAdmin
      .from('likes')
      .insert({ user_id: decoded.id, product_id: req.params.productId });

    res.json({ success: true, liked: true, message: 'Added to favorites.' });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Like failed.' });
  }
});

// GET filters meta
router.get('/filters/meta', async (req, res) => {
  try {
    const { data: brands } = await supabaseAdmin
      .from('products')
      .select('brand')
      .eq('status', 'approved')
      .not('brand', 'eq', '');

    const uniqueBrands = [...new Set(brands.map(b => b.brand).filter(Boolean))];

    res.json({ success: true, brands: uniqueBrands, conditions: ['Like New', 'Good', 'Fair', 'Poor'] });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load filters.' });
  }
});

// GET my products (seller)
router.get('/seller/mine', async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Login required.' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    if (decoded.role !== 'seller' && decoded.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Seller account required.' });
    }

    const { data: products, error } = await supabaseAdmin
      .from('products')
      .select('*')
      .eq('seller_id', decoded.id)
      .order('created_at', { ascending: false });

    if (error) throw error;

    const formatted = products.map(p => ({ ...p, images: p.images || [] }));

    res.json({ success: true, products: formatted });
  } catch (e) {
    res.status(500).json({ success: false, message: 'Failed to load your products.' });
  }
});

module.exports = router;
