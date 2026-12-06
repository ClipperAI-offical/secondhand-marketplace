/**
 * Database module - Supabase version
 * Replaces SQLite with Supabase (PostgreSQL)
 */
const { createClient } = require('@supabase/supabase-js');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  throw new Error('SUPABASE_URL and SUPABASE_ANON_KEY environment variables are required.');
}

// Client with anon key (for user operations with RLS)
const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

// Client with service role key (for admin operations, bypasses RLS)
const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY);

module.exports = { supabase, supabaseAdmin };
