-- Voter Find — Supabase PostgreSQL Schema
-- Supabase Dashboard -> SQL Editor -> New Query -> Paste & Run

CREATE TABLE IF NOT EXISTS public.users (
  id serial PRIMARY KEY,
  uid text NOT NULL UNIQUE,
  email text NOT NULL,
  display_name text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.accounts (
  uid text PRIMARY KEY,
  firebase_uid text UNIQUE,
  username text NOT NULL UNIQUE,
  email text,
  password_hash text,
  role text NOT NULL CHECK (role IN ('superadmin', 'admin', 'user')),
  name text NOT NULL,
  dob text,
  phone text,
  admin_uid text,
  admin_pin_hash text,
  assigned_division text NOT NULL DEFAULT 'ALL',
  assigned_district text NOT NULL DEFAULT 'ALL',
  assigned_upazila text NOT NULL DEFAULT 'ALL',
  assigned_area_type text NOT NULL DEFAULT 'ALL',
  assigned_union text NOT NULL DEFAULT 'ALL',
  assigned_wards jsonb NOT NULL DEFAULT '"ALL"'::jsonb,
  assigned_ward text NOT NULL DEFAULT 'ALL',
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('active', 'pending', 'paused')),
  avatar_initial text NOT NULL DEFAULT 'V',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Safe migration if public.accounts already existed without password_hash
ALTER TABLE public.accounts ADD COLUMN IF NOT EXISTS password_hash text;

CREATE TABLE IF NOT EXISTS public.master_voters (
  id text PRIMARY KEY,
  serial_no text NOT NULL,
  voter_no text NOT NULL,
  name text NOT NULL,
  name_en text,
  g_type text NOT NULL DEFAULT 'পিতা',
  guardian text NOT NULL,
  guardian_en text,
  mother text,
  dob text NOT NULL,
  gender text,
  district text NOT NULL,
  upazila text NOT NULL,
  "union" text NOT NULL,
  ward text NOT NULL,
  address text NOT NULL,
  center text NOT NULL,
  created_by_uid text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Safe migration if public.master_voters already existed without gender
ALTER TABLE public.master_voters ADD COLUMN IF NOT EXISTS gender text;

CREATE TABLE IF NOT EXISTS public.slip_configs (
  admin_uid text PRIMARY KEY,
  template_id integer NOT NULL DEFAULT 1,
  orientation text NOT NULL DEFAULT 'portrait',
  election_title text NOT NULL,
  candidate_name text NOT NULL,
  candidate_role text NOT NULL,
  marka_name text NOT NULL,
  marka_preset text NOT NULL DEFAULT 'pineapple',
  slogan text NOT NULL,
  candidate_photo text,
  marka_photo text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.slip_configs ADD COLUMN IF NOT EXISTS secondary_template_id integer NOT NULL DEFAULT 2;

CREATE TABLE IF NOT EXISTS public.user_activities (
  uid text PRIMARY KEY,
  role text NOT NULL CHECK (role IN ('superadmin', 'admin', 'user')),
  name text NOT NULL,
  assigned_scope text NOT NULL DEFAULT '',
  last_login_at timestamptz,
  last_logout_at timestamptz,
  last_search_at timestamptz,
  login_count integer NOT NULL DEFAULT 0,
  search_count integer NOT NULL DEFAULT 0,
  searched_serials jsonb NOT NULL DEFAULT '[]'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Indexes for fast lookups
CREATE INDEX IF NOT EXISTS idx_accounts_admin_uid ON public.accounts (admin_uid);
CREATE INDEX IF NOT EXISTS idx_accounts_role ON public.accounts (role);
CREATE INDEX IF NOT EXISTS idx_master_voters_area ON public.master_voters (district, upazila, "union", ward);
CREATE INDEX IF NOT EXISTS idx_master_voters_voter_no ON public.master_voters (voter_no);
CREATE INDEX IF NOT EXISTS idx_master_voters_gender_serial ON public.master_voters (ward, gender, serial_no);
CREATE INDEX IF NOT EXISTS idx_master_voters_dob ON public.master_voters (dob);
CREATE INDEX IF NOT EXISTS idx_master_voters_created_at ON public.master_voters (created_at, id);
CREATE INDEX IF NOT EXISTS idx_user_activities_updated_at ON public.user_activities (updated_at DESC);

-- Atomic UID rename helper (called strictly by the backend server with service_role)
CREATE OR REPLACE FUNCTION public.rename_account_uid(p_old_uid text, p_new_uid text)
RETURNS public.accounts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_existing public.accounts;
  v_inserted public.accounts;
BEGIN
  SELECT * INTO v_existing FROM public.accounts WHERE uid = p_old_uid FOR UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  DELETE FROM public.accounts WHERE uid = p_old_uid;

  INSERT INTO public.accounts (
    uid, firebase_uid, username, email, password_hash, role, name, dob, phone, admin_uid,
    admin_pin_hash, assigned_division, assigned_district, assigned_upazila,
    assigned_area_type, assigned_union, assigned_wards, assigned_ward,
    status, avatar_initial, created_at, updated_at
  )
  VALUES (
    p_new_uid,
    v_existing.firebase_uid,
    p_new_uid,
    CASE WHEN v_existing.role = 'superadmin' THEN v_existing.email ELSE p_new_uid END,
    v_existing.password_hash,
    v_existing.role,
    v_existing.name,
    v_existing.dob,
    v_existing.phone,
    v_existing.admin_uid,
    v_existing.admin_pin_hash,
    v_existing.assigned_division,
    v_existing.assigned_district,
    v_existing.assigned_upazila,
    v_existing.assigned_area_type,
    v_existing.assigned_union,
    v_existing.assigned_wards,
    v_existing.assigned_ward,
    v_existing.status,
    v_existing.avatar_initial,
    v_existing.created_at,
    now()
  )
  RETURNING * INTO v_inserted;

  IF v_existing.role = 'admin' THEN
    UPDATE public.accounts
    SET admin_uid = p_new_uid, updated_at = now()
    WHERE admin_uid = p_old_uid;
  END IF;

  RETURN v_inserted;
END;
$$;

REVOKE ALL ON FUNCTION public.rename_account_uid(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.rename_account_uid(text, text) TO service_role;

-- Row Level Security: enabled with no public/anon policies.
-- Only the Express backend (using SUPABASE_SERVICE_ROLE_KEY) accesses these tables.
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.master_voters ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.slip_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_activities ENABLE ROW LEVEL SECURITY;
