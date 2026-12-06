-- MFA (TOTP) + session invalidation support for SecondHand Market.
-- Run this once in: Supabase Dashboard -> SQL Editor -> New query -> Run.
-- Safe to run more than once (IF NOT EXISTS). No existing data is changed.
--
-- After running this:
--   * users can enroll in TOTP MFA from their profile (code is ready),
--   * changing a password bumps token_version, which immediately
--     invalidates all OTHER existing sessions (extra finding E2).
-- RLS is already enabled on users; the app server uses the service-role
-- key, which bypasses RLS, so no new policies are needed for these columns.

ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS totp_secret text,
  ADD COLUMN IF NOT EXISTS mfa_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 1;
