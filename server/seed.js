const bcrypt = require('bcryptjs');
require('dotenv').config();
const { supabaseAdmin } = require('./db');

// Admin credentials must come from environment variables — NO hardcoded defaults
const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_NAME = process.env.ADMIN_NAME || 'Marketplace Admin';
const ADMIN_PHONE = process.env.ADMIN_PHONE || '+91 90000 00000';

if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
  console.error('ERROR: ADMIN_EMAIL and ADMIN_PASSWORD environment variables are required.');
  process.exit(1);
}

if (ADMIN_PASSWORD.length < 8) {
  console.error('ERROR: ADMIN_PASSWORD must be at least 8 characters.');
  process.exit(1);
}

(async () => {
  try {
    const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);

    const { data: existing, error: findErr } = await supabaseAdmin
      .from('users')
      .select('id')
      .eq('email', ADMIN_EMAIL)
      .maybeSingle();

    if (findErr) throw findErr;

    if (existing) {
      const { error } = await supabaseAdmin
        .from('users')
        .update({
          name: ADMIN_NAME,
          phone: ADMIN_PHONE,
          password: hash,
          role: 'admin',
          is_banned: 0
        })
        .eq('id', existing.id);
      if (error) throw error;
      console.log('Admin updated successfully.');
    } else {
      const { error } = await supabaseAdmin
        .from('users')
        .insert({
          name: ADMIN_NAME,
          email: ADMIN_EMAIL,
          phone: ADMIN_PHONE,
          password: hash,
          role: 'admin',
          city: 'Head Office',
          address: 'Admin HQ',
          is_banned: 0
        });
      if (error) throw error;
      console.log('Admin created successfully.');
    }

    console.log('Password: (set via ADMIN_PASSWORD env var)');
    process.exit(0);
  } catch (err) {
    console.error('Seed failed:', err.message);
    process.exit(1);
  }
})();
