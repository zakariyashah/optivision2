-- ============================================================================
-- OPTIVISION — Minimal Production Supabase PostgreSQL Schema, RLS & RPC Setup
-- ============================================================================
-- Run in Supabase SQL Editor (or via Supabase migrations/MCP).
-- Security model:
--   * Non-exposed `private` schema holds role/permission helper functions.
--   * All tables in `public` have RLS enabled + explicit REVOKE/GRANT.
--   * Roles (`admin`, `owner`, `cashier`) live in `public.profiles` (and are
--     synced to `auth.users.raw_app_meta_data`), NEVER read from `user_metadata`.
--   * Completed invoices, payments, prescriptions, stock movements, and
--     audit logs are append-only / protected against silent tampering.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Non-exposed schema for security helpers
CREATE SCHEMA IF NOT EXISTS private;
REVOKE ALL ON SCHEMA private FROM PUBLIC;
GRANT USAGE ON SCHEMA private TO authenticated;

-- 2. Sequences for human-readable sequential IDs
CREATE SEQUENCE IF NOT EXISTS public.customer_code_seq START 1;

-- ============================================================================
-- TABLES (21 core tables)
-- ============================================================================

-- 1) Staff profiles linked to Supabase Auth
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL UNIQUE,
  full_name text NOT NULL,
  phone text DEFAULT '',
  role text NOT NULL CHECK (role IN ('admin', 'owner', 'cashier')),
  is_active boolean NOT NULL DEFAULT true,
  can_manage_products boolean NOT NULL DEFAULT false,
  can_view_prescriptions boolean NOT NULL DEFAULT false,
  can_void_refund boolean NOT NULL DEFAULT false,
  last_login_at timestamptz,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 2) Customers CRM
CREATE TABLE IF NOT EXISTS public.customers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_code text NOT NULL UNIQUE,
  full_name text NOT NULL,
  mobile text NOT NULL,
  mobile_normalized text GENERATED ALWAYS AS (regexp_replace(coalesce(mobile, ''), '\D', '', 'g')) STORED,
  alternate_mobile text DEFAULT '',
  email text DEFAULT '',
  address text DEFAULT '',
  date_of_birth date,
  category text NOT NULL DEFAULT 'Regular' CHECK (category IN ('Regular', 'VIP', 'Wholesale', 'Corporate', 'Walk-in')),
  opt_out_whatsapp boolean NOT NULL DEFAULT false,
  opt_out_email boolean NOT NULL DEFAULT false,
  opt_out_sms boolean NOT NULL DEFAULT false,
  consent_notes text DEFAULT '',
  is_archived boolean NOT NULL DEFAULT false,
  archived_at timestamptz,
  archived_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  registered_at timestamptz NOT NULL DEFAULT now(),
  last_purchase_at timestamptz,
  total_purchase_value numeric(14,2) NOT NULL DEFAULT 0,
  purchase_count integer NOT NULL DEFAULT 0,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  updated_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 3) Customer Notes
CREATE TABLE IF NOT EXISTS public.customer_notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES public.customers(id) ON DELETE CASCADE,
  note text NOT NULL,
  note_type text NOT NULL DEFAULT 'General',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_by_name text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 4) Eye Prescriptions (Private, versioned, immutable)
CREATE TABLE IF NOT EXISTS public.prescriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES public.customers(id) ON DELETE CASCADE,
  version_number integer NOT NULL DEFAULT 1,
  prescription_date date NOT NULL DEFAULT current_date,
  prescribed_by text DEFAULT '',
  od_sph text DEFAULT '',
  od_cyl text DEFAULT '',
  od_axis text DEFAULT '',
  od_add text DEFAULT '',
  os_sph text DEFAULT '',
  os_cyl text DEFAULT '',
  os_axis text DEFAULT '',
  os_add text DEFAULT '',
  pd text DEFAULT '',
  notes text DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 5) Product Categories
CREATE TABLE IF NOT EXISTS public.product_categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  slug text NOT NULL UNIQUE,
  default_gst_rate numeric(5,2) NOT NULL DEFAULT 12.00 CHECK (default_gst_rate >= 0 AND default_gst_rate <= 100),
  hsn_sac text DEFAULT '',
  is_service boolean NOT NULL DEFAULT false,
  sort_order integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 6) Products & Services Catalogue
CREATE TABLE IF NOT EXISTS public.products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  sku text UNIQUE,
  barcode text DEFAULT '',
  category_id uuid REFERENCES public.product_categories(id) ON DELETE SET NULL,
  category_name text NOT NULL DEFAULT 'Frames',
  brand text DEFAULT '',
  purchase_price numeric(14,2) NOT NULL DEFAULT 0 CHECK (purchase_price >= 0),
  selling_price numeric(14,2) NOT NULL DEFAULT 0 CHECK (selling_price >= 0),
  quantity integer NOT NULL DEFAULT 0,
  low_stock_threshold integer NOT NULL DEFAULT 5 CHECK (low_stock_threshold >= 0),
  gst_rate numeric(5,2) NOT NULL DEFAULT 12.00 CHECK (gst_rate >= 0 AND gst_rate <= 100),
  gst_category text NOT NULL DEFAULT 'GST 12%',
  hsn_sac text DEFAULT '',
  is_service boolean NOT NULL DEFAULT false,
  is_favorite boolean NOT NULL DEFAULT false,
  is_archived boolean NOT NULL DEFAULT false,
  description text DEFAULT '',
  supplier_name text DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  updated_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 7) Stock Movements Ledger (immutable)
CREATE TABLE IF NOT EXISTS public.stock_movements (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id uuid NOT NULL REFERENCES public.products(id) ON DELETE CASCADE,
  movement_type text NOT NULL CHECK (movement_type IN ('purchase', 'sale', 'refund_restock', 'adjustment', 'initial', 'import', 'cancellation_restock')),
  quantity_delta integer NOT NULL,
  previous_qty integer NOT NULL,
  new_qty integer NOT NULL,
  reference_type text DEFAULT '',
  reference_id uuid,
  notes text DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 8) Suppliers
CREATE TABLE IF NOT EXISTS public.suppliers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  supplier_name text NOT NULL,
  contact_person text DEFAULT '',
  phone text DEFAULT '',
  email text DEFAULT '',
  gstin text DEFAULT '',
  address text DEFAULT '',
  notes text DEFAULT '',
  is_active boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 9) Store Settings (single configuration row id = 1)
CREATE TABLE IF NOT EXISTS public.store_settings (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  store_name text NOT NULL DEFAULT '',
  logo_data_url text DEFAULT '',
  address text DEFAULT '',
  phone text DEFAULT '',
  email text DEFAULT '',
  gstin text DEFAULT '',
  opening_hours text DEFAULT '',
  invoice_prefix text NOT NULL DEFAULT 'INV',
  invoice_next_number integer NOT NULL DEFAULT 1 CHECK (invoice_next_number >= 1),
  quotation_prefix text NOT NULL DEFAULT 'QTN',
  quotation_next_number integer NOT NULL DEFAULT 1 CHECK (quotation_next_number >= 1),
  order_prefix text NOT NULL DEFAULT 'ORD',
  order_next_number integer NOT NULL DEFAULT 1 CHECK (order_next_number >= 1),
  currency_code text NOT NULL DEFAULT 'INR',
  currency_symbol text NOT NULL DEFAULT '₹',
  gst_categories jsonb NOT NULL DEFAULT '[0, 5, 12, 18, 28]'::jsonb,
  default_gst_mode text NOT NULL DEFAULT 'intra_state' CHECK (default_gst_mode IN ('intra_state', 'inter_state', 'exempt')),
  prices_include_gst boolean NOT NULL DEFAULT false,
  accepted_payment_methods jsonb NOT NULL DEFAULT '["Cash","UPI","Card","Bank Transfer","Split"]'::jsonb,
  restock_on_refund boolean NOT NULL DEFAULT true,
  invoice_terms text NOT NULL DEFAULT '1. Goods once sold will be exchanged within 7 days if unused and in original condition. 2. Prescription lenses are custom-made and non-returnable unless defective.',
  reminder_preferences jsonb NOT NULL DEFAULT '{"browser_notifications": false, "eye_checkup_months": 12, "overdue_highlight": true}'::jsonb,
  updated_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 10) Invoices (Tax Invoices, Quotations, Corrections, Credit Notes)
CREATE TABLE IF NOT EXISTS public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_number text NOT NULL UNIQUE,
  invoice_type text NOT NULL DEFAULT 'tax_invoice' CHECK (invoice_type IN ('tax_invoice', 'quotation', 'credit_note', 'correction')),
  parent_invoice_id uuid REFERENCES public.invoices(id) ON DELETE SET NULL,
  customer_id uuid REFERENCES public.customers(id) ON DELETE SET NULL,
  customer_name text NOT NULL,
  customer_mobile text DEFAULT '',
  customer_address text DEFAULT '',
  prescription_id uuid REFERENCES public.prescriptions(id) ON DELETE SET NULL,
  order_id uuid,
  invoice_date timestamptz NOT NULL DEFAULT now(),
  gst_mode text NOT NULL DEFAULT 'intra_state' CHECK (gst_mode IN ('intra_state', 'inter_state', 'exempt')),
  tax_inclusive boolean NOT NULL DEFAULT false,
  subtotal numeric(14,2) NOT NULL DEFAULT 0,
  discount_amount numeric(14,2) NOT NULL DEFAULT 0,
  taxable_amount numeric(14,2) NOT NULL DEFAULT 0,
  cgst_amount numeric(14,2) NOT NULL DEFAULT 0,
  sgst_amount numeric(14,2) NOT NULL DEFAULT 0,
  igst_amount numeric(14,2) NOT NULL DEFAULT 0,
  tax_amount numeric(14,2) NOT NULL DEFAULT 0,
  grand_total numeric(14,2) NOT NULL DEFAULT 0,
  estimated_cost numeric(14,2) NOT NULL DEFAULT 0,
  amount_paid numeric(14,2) NOT NULL DEFAULT 0,
  balance_due numeric(14,2) NOT NULL DEFAULT 0,
  payment_status text NOT NULL DEFAULT 'unpaid' CHECK (payment_status IN ('paid', 'partial', 'unpaid', 'cancelled', 'refunded', 'quotation')),
  status text NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'quotation', 'converted', 'cancelled', 'refunded', 'corrected')),
  cancel_reason text DEFAULT '',
  cancelled_at timestamptz,
  cancelled_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  notes text DEFAULT '',
  terms text DEFAULT '',
  idempotency_key text UNIQUE,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_by_name text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 11) Invoice Line Items
CREATE TABLE IF NOT EXISTS public.invoice_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_id uuid NOT NULL REFERENCES public.invoices(id) ON DELETE CASCADE,
  product_id uuid REFERENCES public.products(id) ON DELETE SET NULL,
  item_name text NOT NULL,
  sku text DEFAULT '',
  hsn_sac text DEFAULT '',
  category_name text DEFAULT '',
  is_custom boolean NOT NULL DEFAULT false,
  quantity numeric(10,2) NOT NULL CHECK (quantity > 0),
  unit_price numeric(14,2) NOT NULL CHECK (unit_price >= 0),
  cost_price numeric(14,2) NOT NULL DEFAULT 0,
  discount_amount numeric(14,2) NOT NULL DEFAULT 0,
  taxable_amount numeric(14,2) NOT NULL DEFAULT 0,
  gst_rate numeric(5,2) NOT NULL DEFAULT 0,
  tax_amount numeric(14,2) NOT NULL DEFAULT 0,
  line_total numeric(14,2) NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 12) Payments & Refunds Ledger (immutable)
CREATE TABLE IF NOT EXISTS public.payments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invoice_id uuid NOT NULL REFERENCES public.invoices(id) ON DELETE CASCADE,
  customer_id uuid REFERENCES public.customers(id) ON DELETE SET NULL,
  order_id uuid,
  payment_date timestamptz NOT NULL DEFAULT now(),
  amount numeric(14,2) NOT NULL,
  payment_method text NOT NULL CHECK (payment_method IN ('Cash', 'UPI', 'Card', 'Bank Transfer', 'Split', 'Refund')),
  split_details jsonb,
  reference_number text DEFAULT '',
  notes text DEFAULT '',
  is_refund boolean NOT NULL DEFAULT false,
  idempotency_key text UNIQUE,
  recorded_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  recorded_by_name text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 13) Optical Orders
CREATE TABLE IF NOT EXISTS public.orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_number text NOT NULL UNIQUE,
  customer_id uuid NOT NULL REFERENCES public.customers(id) ON DELETE CASCADE,
  prescription_id uuid REFERENCES public.prescriptions(id) ON DELETE SET NULL,
  invoice_id uuid REFERENCES public.invoices(id) ON DELETE SET NULL,
  order_date timestamptz NOT NULL DEFAULT now(),
  expected_date date,
  delivered_at timestamptz,
  status text NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Confirmed', 'Processing', 'Ready', 'Delivered', 'Cancelled')),
  status_history jsonb NOT NULL DEFAULT '[]'::jsonb,
  total_amount numeric(14,2) NOT NULL DEFAULT 0,
  advance_paid numeric(14,2) NOT NULL DEFAULT 0,
  remaining_balance numeric(14,2) NOT NULL DEFAULT 0,
  notes text DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  updated_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 14) Order Items
CREATE TABLE IF NOT EXISTS public.order_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES public.orders(id) ON DELETE CASCADE,
  product_id uuid REFERENCES public.products(id) ON DELETE SET NULL,
  item_name text NOT NULL,
  sku text DEFAULT '',
  quantity numeric(10,2) NOT NULL DEFAULT 1 CHECK (quantity > 0),
  unit_price numeric(14,2) NOT NULL DEFAULT 0,
  line_total numeric(14,2) NOT NULL DEFAULT 0,
  notes text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 15) Customer Follow-ups
CREATE TABLE IF NOT EXISTS public.followups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES public.customers(id) ON DELETE CASCADE,
  order_id uuid REFERENCES public.orders(id) ON DELETE SET NULL,
  invoice_id uuid REFERENCES public.invoices(id) ON DELETE SET NULL,
  reminder_type text NOT NULL CHECK (reminder_type IN ('Order pickup', 'Pending payment', 'Customer feedback', 'Birthday', 'Repeat purchase', 'Periodic eye-checkup')),
  reminder_date date NOT NULL,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'cancelled')),
  completed_at timestamptz,
  completed_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  assigned_to uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 16) Message Templates & Campaign Definitions
CREATE TABLE IF NOT EXISTS public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  category text NOT NULL DEFAULT 'General',
  channel text NOT NULL DEFAULT 'whatsapp' CHECK (channel IN ('whatsapp', 'sms', 'email', 'all')),
  subject text DEFAULT '',
  body text NOT NULL,
  is_system boolean NOT NULL DEFAULT false,
  is_active boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 17) Communication Handoff & Email Logs
CREATE TABLE IF NOT EXISTS public.message_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid REFERENCES public.customers(id) ON DELETE SET NULL,
  customer_name text DEFAULT '',
  recipient_contact text NOT NULL,
  template_id uuid REFERENCES public.messages(id) ON DELETE SET NULL,
  template_title text DEFAULT '',
  channel text NOT NULL CHECK (channel IN ('whatsapp', 'sms', 'email')),
  subject text DEFAULT '',
  message_content text NOT NULL,
  handoff_status text NOT NULL DEFAULT 'prepared' CHECK (handoff_status IN ('prepared', 'opened_whatsapp', 'opened_sms', 'copied', 'queued_email', 'accepted', 'delivered', 'failed', 'not_configured', 'skipped_opt_out')),
  delivery_status text NOT NULL DEFAULT 'unknown' CHECK (delivery_status IN ('unknown', 'manual_handoff', 'accepted', 'delivered', 'failed', 'not_configured')),
  provider_message_id text DEFAULT '',
  error_message text DEFAULT '',
  sent_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  sent_by_name text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 18) Business Expenses (Owner/Admin only)
CREATE TABLE IF NOT EXISTS public.expenses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  expense_date date NOT NULL DEFAULT current_date,
  category text NOT NULL,
  description text NOT NULL,
  vendor text DEFAULT '',
  amount numeric(14,2) NOT NULL CHECK (amount >= 0),
  payment_method text NOT NULL DEFAULT 'Cash',
  reference_number text DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 19) Audit Logs (immutable; Admin reads all, Owner reads store activity, Cashier cannot read)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  user_email text DEFAULT '',
  user_role text DEFAULT '',
  activity_type text NOT NULL,
  entity_type text DEFAULT '',
  record_id text DEFAULT '',
  description text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'error', 'security')),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 20) Data Import Logs
CREATE TABLE IF NOT EXISTS public.import_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  file_name text NOT NULL,
  file_format text NOT NULL,
  target_entity text NOT NULL CHECK (target_entity IN ('customers', 'products', 'invoices', 'orders', 'suppliers')),
  total_rows integer NOT NULL DEFAULT 0,
  imported_count integer NOT NULL DEFAULT 0,
  updated_count integer NOT NULL DEFAULT 0,
  failed_count integer NOT NULL DEFAULT 0,
  duplicate_count integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
  error_summary jsonb NOT NULL DEFAULT '[]'::jsonb,
  imported_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  imported_by_name text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 21) Staff Activity Log (Admin & Owner monitoring)
CREATE TABLE IF NOT EXISTS public.staff_activity (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  user_email text DEFAULT '',
  user_role text DEFAULT '',
  activity_type text NOT NULL,
  record_id text DEFAULT '',
  action_description text NOT NULL,
  portal text DEFAULT '',
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================================
-- INDEXES
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_profiles_role_active ON public.profiles(role, is_active);
CREATE INDEX IF NOT EXISTS idx_customers_mobile_norm ON public.customers(mobile_normalized);
CREATE INDEX IF NOT EXISTS idx_customers_name ON public.customers(full_name);
CREATE INDEX IF NOT EXISTS idx_customers_archived_created ON public.customers(is_archived, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_customer_notes_cust ON public.customer_notes(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_prescriptions_cust_ver ON public.prescriptions(customer_id, version_number DESC);
CREATE INDEX IF NOT EXISTS idx_products_cat_active ON public.products(category_name, is_archived);
CREATE INDEX IF NOT EXISTS idx_products_barcode ON public.products(barcode) WHERE barcode <> '';
CREATE INDEX IF NOT EXISTS idx_products_fav ON public.products(is_favorite) WHERE is_favorite = true;
CREATE INDEX IF NOT EXISTS idx_stock_movements_prod ON public.stock_movements(product_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_date ON public.invoices(invoice_date DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_cust ON public.invoices(customer_id, invoice_date DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_status ON public.invoices(payment_status, status);
CREATE INDEX IF NOT EXISTS idx_invoice_items_inv ON public.invoice_items(invoice_id);
CREATE INDEX IF NOT EXISTS idx_invoice_items_prod ON public.invoice_items(product_id);
CREATE INDEX IF NOT EXISTS idx_payments_inv ON public.payments(invoice_id, payment_date DESC);
CREATE INDEX IF NOT EXISTS idx_payments_cust ON public.payments(customer_id, payment_date DESC);
CREATE INDEX IF NOT EXISTS idx_orders_cust ON public.orders(customer_id, order_date DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status_exp ON public.orders(status, expected_date);
CREATE INDEX IF NOT EXISTS idx_order_items_ord ON public.order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_followups_status_date ON public.followups(status, reminder_date);
CREATE INDEX IF NOT EXISTS idx_followups_cust ON public.followups(customer_id, reminder_date);
CREATE INDEX IF NOT EXISTS idx_message_logs_cust ON public.message_logs(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_message_logs_channel ON public.message_logs(channel, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_expenses_date ON public.expenses(expense_date DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON public.audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_severity ON public.audit_logs(severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON public.audit_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_import_logs_created ON public.import_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_staff_activity_created ON public.staff_activity(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_staff_activity_user ON public.staff_activity(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_invoice ON public.orders(invoice_id) WHERE invoice_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_orders_rx ON public.orders(prescription_id) WHERE prescription_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_order_items_prod ON public.order_items(product_id) WHERE product_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_products_cat_id ON public.products(category_id) WHERE category_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_followups_inv ON public.followups(invoice_id) WHERE invoice_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_followups_ord ON public.followups(order_id) WHERE order_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_invoices_parent ON public.invoices(parent_invoice_id) WHERE parent_invoice_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_invoices_rx ON public.invoices(prescription_id) WHERE prescription_id IS NOT NULL;

-- ============================================================================
-- PRIVATE SECURITY HELPERS (non-exposed schema)
-- ============================================================================
CREATE OR REPLACE FUNCTION private.current_role()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT p.role
  FROM public.profiles p
  WHERE p.id = (SELECT auth.uid())
    AND p.is_active = true
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION private.is_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT coalesce((SELECT private.current_role()) = 'admin', false);
$$;

CREATE OR REPLACE FUNCTION private.is_owner_or_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT coalesce((SELECT private.current_role()) IN ('admin', 'owner'), false);
$$;

CREATE OR REPLACE FUNCTION private.is_active_staff()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT coalesce((SELECT private.current_role()) IN ('admin', 'owner', 'cashier'), false);
$$;

CREATE OR REPLACE FUNCTION private.can_manage_products()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT exists (
    SELECT 1 FROM public.profiles p
    WHERE p.id = (SELECT auth.uid())
      AND p.is_active = true
      AND (p.role IN ('admin', 'owner') OR p.can_manage_products = true)
  );
$$;

CREATE OR REPLACE FUNCTION private.can_view_prescriptions()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT exists (
    SELECT 1 FROM public.profiles p
    WHERE p.id = (SELECT auth.uid())
      AND p.is_active = true
      AND (p.role IN ('admin', 'owner') OR p.can_view_prescriptions = true)
  );
$$;

CREATE OR REPLACE FUNCTION private.can_void_refund()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT exists (
    SELECT 1 FROM public.profiles p
    WHERE p.id = (SELECT auth.uid())
      AND p.is_active = true
      AND (p.role IN ('admin', 'owner') OR p.can_void_refund = true)
  );
$$;

REVOKE ALL ON FUNCTION private.current_role() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.is_admin() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.is_owner_or_admin() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.is_active_staff() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.can_manage_products() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.can_view_prescriptions() FROM PUBLIC;
REVOKE ALL ON FUNCTION private.can_void_refund() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION private.current_role() TO authenticated;
GRANT EXECUTE ON FUNCTION private.is_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION private.is_owner_or_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION private.is_active_staff() TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_manage_products() TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_view_prescriptions() TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_void_refund() TO authenticated;

-- ============================================================================
-- TRIGGERS & INVARIANTS
-- ============================================================================

CREATE OR REPLACE FUNCTION private.touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_customers_updated_at ON public.customers;
CREATE TRIGGER trg_customers_updated_at BEFORE UPDATE ON public.customers
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_products_updated_at ON public.products;
CREATE TRIGGER trg_products_updated_at BEFORE UPDATE ON public.products
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_suppliers_updated_at ON public.suppliers;
CREATE TRIGGER trg_suppliers_updated_at BEFORE UPDATE ON public.suppliers
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_store_settings_updated_at ON public.store_settings;
CREATE TRIGGER trg_store_settings_updated_at BEFORE UPDATE ON public.store_settings
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_invoices_updated_at ON public.invoices;
CREATE TRIGGER trg_invoices_updated_at BEFORE UPDATE ON public.invoices
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_orders_updated_at ON public.orders;
CREATE TRIGGER trg_orders_updated_at BEFORE UPDATE ON public.orders
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_followups_updated_at ON public.followups;
CREATE TRIGGER trg_followups_updated_at BEFORE UPDATE ON public.followups
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_messages_updated_at ON public.messages;
CREATE TRIGGER trg_messages_updated_at BEFORE UPDATE ON public.messages
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

DROP TRIGGER IF EXISTS trg_expenses_updated_at ON public.expenses;
CREATE TRIGGER trg_expenses_updated_at BEFORE UPDATE ON public.expenses
  FOR EACH ROW EXECUTE FUNCTION private.touch_updated_at();

-- Auto-generate customer_code if missing
CREATE OR REPLACE FUNCTION private.assign_customer_code()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  IF NEW.customer_code IS NULL OR btrim(NEW.customer_code) = '' THEN
    NEW.customer_code := 'CUST-' || lpad(nextval('public.customer_code_seq')::text, 4, '0');
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_customer_code ON public.customers;
CREATE TRIGGER trg_customer_code BEFORE INSERT ON public.customers
  FOR EACH ROW EXECUTE FUNCTION private.assign_customer_code();

-- Auto-version prescriptions & block overwrite/delete
CREATE OR REPLACE FUNCTION private.prescription_versioning()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT coalesce(max(version_number), 0) + 1
    INTO NEW.version_number
    FROM public.prescriptions
    WHERE customer_id = NEW.customer_id;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Prescriptions are immutable historical records and cannot be overwritten or deleted';
END;
$$;

DROP TRIGGER IF EXISTS trg_prescription_version ON public.prescriptions;
CREATE TRIGGER trg_prescription_version
  BEFORE INSERT OR UPDATE OR DELETE ON public.prescriptions
  FOR EACH ROW EXECUTE FUNCTION private.prescription_versioning();

-- Prevent non-admin privilege escalation on public.profiles & sync role to auth.users app_metadata
CREATE OR REPLACE FUNCTION private.guard_profile_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  caller_role text;
BEGIN
  -- Allow ONLY non-user privileged server/DB calls (service_role or SQL superuser when auth.uid() is NULL)
  IF (SELECT auth.uid()) IS NULL AND (
    session_user IN ('postgres', 'supabase_admin')
    OR coalesce(current_setting('request.jwt.claim.role', true), (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'), '') = 'service_role'
  ) THEN
    IF NEW.role IS DISTINCT FROM OLD.role THEN
      UPDATE auth.users
      SET raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', NEW.role)
      WHERE id = NEW.id;
    END IF;
    RETURN NEW;
  END IF;

  caller_role := private.current_role();

  IF caller_role = 'admin' THEN
    IF NEW.role IS DISTINCT FROM OLD.role THEN
      UPDATE auth.users
      SET raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', NEW.role)
      WHERE id = NEW.id;
    END IF;
    RETURN NEW;
  END IF;

  IF caller_role = 'owner' THEN
    -- Owner cannot modify admin/owner roles or elevate anyone to admin/owner
    IF OLD.role IN ('admin', 'owner') AND OLD.id <> auth.uid() THEN
      RAISE EXCEPTION 'Owners cannot modify admin or peer owner accounts';
    END IF;
    IF NEW.role IS DISTINCT FROM OLD.role THEN
      RAISE EXCEPTION 'Only an Admin can change account roles';
    END IF;
    IF OLD.role = 'owner' AND (
      NEW.is_active IS DISTINCT FROM OLD.is_active OR
      NEW.can_manage_products IS DISTINCT FROM OLD.can_manage_products OR
      NEW.can_view_prescriptions IS DISTINCT FROM OLD.can_view_prescriptions OR
      NEW.can_void_refund IS DISTINCT FROM OLD.can_void_refund
    ) THEN
      RAISE EXCEPTION 'Owners cannot alter their own privilege flags';
    END IF;
    RETURN NEW;
  END IF;

  -- Cashier (or other): may update only own full_name / phone / last_login_at
  IF NEW.id <> auth.uid() THEN
    RAISE EXCEPTION 'Permission denied';
  END IF;
  IF NEW.role IS DISTINCT FROM OLD.role
     OR NEW.is_active IS DISTINCT FROM OLD.is_active
     OR NEW.can_manage_products IS DISTINCT FROM OLD.can_manage_products
     OR NEW.can_view_prescriptions IS DISTINCT FROM OLD.can_view_prescriptions
     OR NEW.can_void_refund IS DISTINCT FROM OLD.can_void_refund
     OR NEW.email IS DISTINCT FROM OLD.email THEN
    RAISE EXCEPTION 'Self-escalation or privilege modification is forbidden';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_profile_update ON public.profiles;
CREATE TRIGGER trg_guard_profile_update BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION private.guard_profile_update();

-- ============================================================================
-- ROW LEVEL SECURITY & EXPLICIT GRANTS
-- ============================================================================

-- Enable RLS on all 21 tables
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.customer_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prescriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.product_categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.stock_movements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.suppliers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.store_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoice_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.followups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.expenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.import_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.staff_activity ENABLE ROW LEVEL SECURITY;

-- Revoke everything from anon and authenticated first
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated;

-- Grant minimal privileges to authenticated (RLS enforces row & role checks)
GRANT SELECT, UPDATE ON public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.customers TO authenticated;
GRANT SELECT, INSERT, DELETE ON public.customer_notes TO authenticated;
GRANT SELECT, INSERT ON public.prescriptions TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.product_categories TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.products TO authenticated;
GRANT SELECT, INSERT ON public.stock_movements TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.suppliers TO authenticated;
GRANT SELECT, UPDATE ON public.store_settings TO authenticated;
GRANT SELECT ON public.invoices TO authenticated;
GRANT SELECT ON public.invoice_items TO authenticated;
GRANT SELECT ON public.payments TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.order_items TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.followups TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.messages TO authenticated;
GRANT SELECT, INSERT ON public.message_logs TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.expenses TO authenticated;
GRANT SELECT, INSERT ON public.audit_logs TO authenticated;
GRANT SELECT, INSERT ON public.import_logs TO authenticated;
GRANT SELECT, INSERT ON public.staff_activity TO authenticated;

GRANT USAGE, SELECT ON SEQUENCE public.customer_code_seq TO authenticated;

-- Policies: PROFILES
DROP POLICY IF EXISTS profiles_select ON public.profiles;
CREATE POLICY profiles_select ON public.profiles FOR SELECT TO authenticated
USING (
  id = (SELECT auth.uid())
  OR (SELECT private.is_admin())
  OR ((SELECT private.current_role()) = 'owner' AND role IN ('owner', 'cashier'))
);

DROP POLICY IF EXISTS profiles_update ON public.profiles;
CREATE POLICY profiles_update ON public.profiles FOR UPDATE TO authenticated
USING (
  id = (SELECT auth.uid())
  OR (SELECT private.is_admin())
  OR ((SELECT private.current_role()) = 'owner' AND role = 'cashier')
)
WITH CHECK (
  id = (SELECT auth.uid())
  OR (SELECT private.is_admin())
  OR ((SELECT private.current_role()) = 'owner' AND role = 'cashier')
);

-- Policies: CUSTOMERS
DROP POLICY IF EXISTS customers_select ON public.customers;
CREATE POLICY customers_select ON public.customers FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS customers_insert ON public.customers;
CREATE POLICY customers_insert ON public.customers FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS customers_update ON public.customers;
CREATE POLICY customers_update ON public.customers FOR UPDATE TO authenticated
USING ((SELECT private.is_active_staff()))
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS customers_delete ON public.customers;
CREATE POLICY customers_delete ON public.customers FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: CUSTOMER_NOTES
DROP POLICY IF EXISTS customer_notes_select ON public.customer_notes;
CREATE POLICY customer_notes_select ON public.customer_notes FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS customer_notes_insert ON public.customer_notes;
CREATE POLICY customer_notes_insert ON public.customer_notes FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS customer_notes_delete ON public.customer_notes;
CREATE POLICY customer_notes_delete ON public.customer_notes FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: PRESCRIPTIONS (extra access restriction!)
DROP POLICY IF EXISTS prescriptions_select ON public.prescriptions;
CREATE POLICY prescriptions_select ON public.prescriptions FOR SELECT TO authenticated
USING ((SELECT private.can_view_prescriptions()));

DROP POLICY IF EXISTS prescriptions_insert ON public.prescriptions;
CREATE POLICY prescriptions_insert ON public.prescriptions FOR INSERT TO authenticated
WITH CHECK ((SELECT private.can_view_prescriptions()));

-- Policies: PRODUCT_CATEGORIES
DROP POLICY IF EXISTS product_categories_select ON public.product_categories;
CREATE POLICY product_categories_select ON public.product_categories FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS product_categories_insert ON public.product_categories;
CREATE POLICY product_categories_insert ON public.product_categories FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS product_categories_update ON public.product_categories;
CREATE POLICY product_categories_update ON public.product_categories FOR UPDATE TO authenticated
USING ((SELECT private.is_owner_or_admin()))
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS product_categories_delete ON public.product_categories;
CREATE POLICY product_categories_delete ON public.product_categories FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: PRODUCTS
DROP POLICY IF EXISTS products_select ON public.products;
CREATE POLICY products_select ON public.products FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS products_insert ON public.products;
CREATE POLICY products_insert ON public.products FOR INSERT TO authenticated
WITH CHECK ((SELECT private.can_manage_products()));

DROP POLICY IF EXISTS products_update ON public.products;
CREATE POLICY products_update ON public.products FOR UPDATE TO authenticated
USING ((SELECT private.can_manage_products()))
WITH CHECK ((SELECT private.can_manage_products()));

DROP POLICY IF EXISTS products_delete ON public.products;
CREATE POLICY products_delete ON public.products FOR DELETE TO authenticated
USING ((SELECT private.can_manage_products()));

-- Policies: STOCK_MOVEMENTS
DROP POLICY IF EXISTS stock_movements_select ON public.stock_movements;
CREATE POLICY stock_movements_select ON public.stock_movements FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS stock_movements_insert ON public.stock_movements;
CREATE POLICY stock_movements_insert ON public.stock_movements FOR INSERT TO authenticated
WITH CHECK ((SELECT private.can_manage_products()));

-- Policies: SUPPLIERS (Owner/Admin only)
DROP POLICY IF EXISTS suppliers_select ON public.suppliers;
CREATE POLICY suppliers_select ON public.suppliers FOR SELECT TO authenticated
USING ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS suppliers_insert ON public.suppliers;
CREATE POLICY suppliers_insert ON public.suppliers FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS suppliers_update ON public.suppliers;
CREATE POLICY suppliers_update ON public.suppliers FOR UPDATE TO authenticated
USING ((SELECT private.is_owner_or_admin()))
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS suppliers_delete ON public.suppliers;
CREATE POLICY suppliers_delete ON public.suppliers FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: STORE_SETTINGS
DROP POLICY IF EXISTS store_settings_select ON public.store_settings;
CREATE POLICY store_settings_select ON public.store_settings FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS store_settings_update ON public.store_settings;
CREATE POLICY store_settings_update ON public.store_settings FOR UPDATE TO authenticated
USING ((SELECT private.is_owner_or_admin()))
WITH CHECK ((SELECT private.is_owner_or_admin()));

-- Policies: INVOICES, INVOICE_ITEMS, PAYMENTS (writes via atomic RPCs only)
DROP POLICY IF EXISTS invoices_select ON public.invoices;
CREATE POLICY invoices_select ON public.invoices FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS invoice_items_select ON public.invoice_items;
CREATE POLICY invoice_items_select ON public.invoice_items FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS payments_select ON public.payments;
CREATE POLICY payments_select ON public.payments FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

-- Policies: ORDERS & ORDER_ITEMS
DROP POLICY IF EXISTS orders_select ON public.orders;
CREATE POLICY orders_select ON public.orders FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS orders_insert ON public.orders;
CREATE POLICY orders_insert ON public.orders FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS orders_update ON public.orders;
CREATE POLICY orders_update ON public.orders FOR UPDATE TO authenticated
USING ((SELECT private.is_active_staff()))
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS orders_delete ON public.orders;
CREATE POLICY orders_delete ON public.orders FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS order_items_select ON public.order_items;
CREATE POLICY order_items_select ON public.order_items FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS order_items_insert ON public.order_items;
CREATE POLICY order_items_insert ON public.order_items FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS order_items_update ON public.order_items;
CREATE POLICY order_items_update ON public.order_items FOR UPDATE TO authenticated
USING ((SELECT private.is_active_staff()))
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS order_items_delete ON public.order_items;
CREATE POLICY order_items_delete ON public.order_items FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: FOLLOWUPS
DROP POLICY IF EXISTS followups_select ON public.followups;
CREATE POLICY followups_select ON public.followups FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS followups_insert ON public.followups;
CREATE POLICY followups_insert ON public.followups FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS followups_update ON public.followups;
CREATE POLICY followups_update ON public.followups FOR UPDATE TO authenticated
USING ((SELECT private.is_active_staff()))
WITH CHECK ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS followups_delete ON public.followups;
CREATE POLICY followups_delete ON public.followups FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: MESSAGES (Templates)
DROP POLICY IF EXISTS messages_select ON public.messages;
CREATE POLICY messages_select ON public.messages FOR SELECT TO authenticated
USING ((SELECT private.is_active_staff()));

DROP POLICY IF EXISTS messages_insert ON public.messages;
CREATE POLICY messages_insert ON public.messages FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS messages_update ON public.messages;
CREATE POLICY messages_update ON public.messages FOR UPDATE TO authenticated
USING ((SELECT private.is_owner_or_admin()))
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS messages_delete ON public.messages;
CREATE POLICY messages_delete ON public.messages FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: MESSAGE_LOGS
DROP POLICY IF EXISTS message_logs_select ON public.message_logs;
CREATE POLICY message_logs_select ON public.message_logs FOR SELECT TO authenticated
USING (
  (SELECT private.is_owner_or_admin())
  OR ((SELECT private.is_active_staff()) AND sent_by = (SELECT auth.uid()))
);

DROP POLICY IF EXISTS message_logs_insert ON public.message_logs;
CREATE POLICY message_logs_insert ON public.message_logs FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_active_staff()));

-- Policies: EXPENSES (Owner/Admin ONLY)
DROP POLICY IF EXISTS expenses_select ON public.expenses;
CREATE POLICY expenses_select ON public.expenses FOR SELECT TO authenticated
USING ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS expenses_insert ON public.expenses;
CREATE POLICY expenses_insert ON public.expenses FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS expenses_update ON public.expenses;
CREATE POLICY expenses_update ON public.expenses FOR UPDATE TO authenticated
USING ((SELECT private.is_owner_or_admin()))
WITH CHECK ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS expenses_delete ON public.expenses;
CREATE POLICY expenses_delete ON public.expenses FOR DELETE TO authenticated
USING ((SELECT private.is_owner_or_admin()));

-- Policies: AUDIT_LOGS (Admin sees all; Owner sees store ops; Cashier cannot read/modify/delete)
DROP POLICY IF EXISTS audit_logs_select ON public.audit_logs;
CREATE POLICY audit_logs_select ON public.audit_logs FOR SELECT TO authenticated
USING (
  (SELECT private.is_admin())
  OR ((SELECT private.current_role()) = 'owner' AND severity <> 'security')
);

DROP POLICY IF EXISTS audit_logs_insert ON public.audit_logs;
CREATE POLICY audit_logs_insert ON public.audit_logs FOR INSERT TO authenticated
WITH CHECK (
  (SELECT private.is_active_staff())
  AND user_id = (SELECT auth.uid())
);

-- Policies: IMPORT_LOGS (Owner/Admin ONLY)
DROP POLICY IF EXISTS import_logs_select ON public.import_logs;
CREATE POLICY import_logs_select ON public.import_logs FOR SELECT TO authenticated
USING ((SELECT private.is_owner_or_admin()));

DROP POLICY IF EXISTS import_logs_insert ON public.import_logs;
CREATE POLICY import_logs_insert ON public.import_logs FOR INSERT TO authenticated
WITH CHECK ((SELECT private.is_owner_or_admin()));

-- Policies: STAFF_ACTIVITY (Admin sees all; Owner sees owner+cashier; Cashier cannot read)
DROP POLICY IF EXISTS staff_activity_select ON public.staff_activity;
CREATE POLICY staff_activity_select ON public.staff_activity FOR SELECT TO authenticated
USING (
  (SELECT private.is_admin())
  OR ((SELECT private.current_role()) = 'owner' AND user_role IN ('owner', 'cashier'))
);

DROP POLICY IF EXISTS staff_activity_insert ON public.staff_activity;
CREATE POLICY staff_activity_insert ON public.staff_activity FOR INSERT TO authenticated
WITH CHECK (
  (SELECT private.is_active_staff())
  AND user_id = (SELECT auth.uid())
);

-- ============================================================================
-- TRANSACTION-SAFE RPCs
-- ============================================================================

-- Helper to record unified audit + staff activity safely (verifies caller profile)
CREATE OR REPLACE FUNCTION public.log_staff_event(
  p_activity_type text,
  p_entity_type text DEFAULT '',
  p_record_id text DEFAULT '',
  p_description text DEFAULT '',
  p_metadata jsonb DEFAULT '{}'::jsonb,
  p_severity text DEFAULT 'info',
  p_portal text DEFAULT ''
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid AND is_active = true;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Inactive or unknown staff profile' USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, metadata, severity)
  VALUES (v_uid, v_prof.email, v_prof.role, p_activity_type, coalesce(p_entity_type, ''), coalesce(p_record_id, ''), coalesce(p_description, p_activity_type), coalesce(p_metadata, '{}'::jsonb), CASE WHEN p_severity IN ('info','warning','error','security') THEN p_severity ELSE 'info' END);

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal, metadata)
  VALUES (v_uid, v_prof.email, v_prof.role, p_activity_type, coalesce(p_record_id, ''), coalesce(p_description, p_activity_type), coalesce(p_portal, v_prof.role), coalesce(p_metadata, '{}'::jsonb));

  IF p_activity_type = 'login' THEN
    UPDATE public.profiles SET last_login_at = now() WHERE id = v_uid;
  END IF;
END;
$$;

-- Atomic Stock Adjustment
CREATE OR REPLACE FUNCTION public.adjust_stock_atomic(
  p_product_id uuid,
  p_quantity_delta integer,
  p_movement_type text DEFAULT 'adjustment',
  p_notes text DEFAULT ''
)
RETURNS public.products
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_prod public.products%ROWTYPE;
  v_new_qty integer;
BEGIN
  IF v_uid IS NULL OR NOT private.can_manage_products() THEN
    RAISE EXCEPTION 'Forbidden: product management permission required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_prod FROM public.products WHERE id = p_product_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Product not found';
  END IF;

  v_new_qty := v_prod.quantity + p_quantity_delta;
  IF v_new_qty < 0 AND NOT v_prod.is_service THEN
    RAISE EXCEPTION 'Insufficient stock for % (available: %, requested change: %)', v_prod.name, v_prod.quantity, p_quantity_delta;
  END IF;

  UPDATE public.products
  SET quantity = v_new_qty, updated_by = v_uid, updated_at = now()
  WHERE id = p_product_id
  RETURNING * INTO v_prod;

  INSERT INTO public.stock_movements (product_id, movement_type, quantity_delta, previous_qty, new_qty, reference_type, notes, created_by)
  VALUES (p_product_id, p_movement_type, p_quantity_delta, v_prod.quantity - p_quantity_delta, v_new_qty, 'manual', coalesce(p_notes, ''), v_uid);

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, metadata)
  VALUES (v_uid, v_prof.email, v_prof.role, 'product_stock_update', 'product', p_product_id::text, format('Stock updated for %s (%s -> %s)', v_prod.name, v_new_qty - p_quantity_delta, v_new_qty), jsonb_build_object('delta', p_quantity_delta, 'reason', p_notes));

  RETURN v_prod;
END;
$$;

-- Atomic POS Billing / Invoice / Quotation Creation
CREATE OR REPLACE FUNCTION public.create_invoice_atomic(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_settings public.store_settings%ROWTYPE;
  v_existing public.invoices%ROWTYPE;
  v_idem text := nullif(btrim(coalesce(p_payload->>'idempotency_key', '')), '');
  v_type text := coalesce(nullif(p_payload->>'invoice_type', ''), 'tax_invoice');
  v_gst_mode text := coalesce(nullif(p_payload->>'gst_mode', ''), 'intra_state');
  v_tax_inclusive boolean := coalesce((p_payload->>'tax_inclusive')::boolean, false);
  v_customer_id uuid := nullif(p_payload->>'customer_id', '')::uuid;
  v_prescription_id uuid := nullif(p_payload->>'prescription_id', '')::uuid;
  v_order_id uuid := nullif(p_payload->>'order_id', '')::uuid;
  v_parent_invoice_id uuid := nullif(p_payload->>'parent_invoice_id', '')::uuid;
  v_cust public.customers%ROWTYPE;
  v_cust_name text;
  v_cust_mobile text;
  v_cust_addr text;
  v_inv_number text;
  v_inv_id uuid;
  v_bill_discount numeric(14,2) := greatest(0, coalesce((p_payload->>'bill_discount')::numeric, 0));
  v_amount_paid numeric(14,2) := greatest(0, coalesce((p_payload->>'amount_paid')::numeric, 0));
  v_payment_method text := coalesce(nullif(p_payload->>'payment_method', ''), 'Cash');
  v_split_details jsonb := p_payload->'split_details';
  v_payment_ref text := coalesce(p_payload->>'payment_reference', '');
  v_items jsonb := coalesce(p_payload->'items', '[]'::jsonb);
  v_item jsonb;
  v_prod public.products%ROWTYPE;
  v_qty numeric(10,2);
  v_unit_price numeric(14,2);
  v_cost_price numeric(14,2);
  v_line_disc numeric(14,2);
  v_gst_rate numeric(5,2);
  v_line_gross numeric(14,2);
  v_line_after_disc numeric(14,2);
  v_line_taxable numeric(14,2);
  v_line_tax numeric(14,2);
  v_line_total numeric(14,2);
  v_subtotal numeric(14,2) := 0;
  v_item_discounts numeric(14,2) := 0;
  v_net_before_bill_disc numeric(14,2) := 0;
  v_taxable_sum numeric(14,2) := 0;
  v_tax_sum numeric(14,2) := 0;
  v_grand_total numeric(14,2) := 0;
  v_cost_sum numeric(14,2) := 0;
  v_balance numeric(14,2) := 0;
  v_pay_status text;
  v_status text;
  v_cgst numeric(14,2) := 0;
  v_sgst numeric(14,2) := 0;
  v_igst numeric(14,2) := 0;
  v_extra_disc_share numeric(14,2);
  v_idx integer := 0;
  v_item_count integer;
  v_remaining_bill_disc numeric(14,2);
  v_create_order boolean := coalesce((p_payload->>'create_order')::boolean, false);
  v_expected_date date := nullif(p_payload->>'expected_date', '')::date;
  v_ord_number text;
  v_ord_id uuid;
BEGIN
  IF v_uid IS NULL OR NOT private.is_active_staff() THEN
    RAISE EXCEPTION 'Forbidden: active staff account required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;

  IF v_idem IS NOT NULL THEN
    SELECT * INTO v_existing FROM public.invoices WHERE idempotency_key = v_idem;
    IF FOUND THEN
      RETURN jsonb_build_object('invoice', to_jsonb(v_existing), 'duplicate_prevented', true);
    END IF;
  END IF;

  v_item_count := jsonb_array_length(v_items);
  IF v_item_count IS NULL OR v_item_count = 0 THEN
    RAISE EXCEPTION 'Cannot generate invoice with zero items';
  END IF;

  IF v_type NOT IN ('tax_invoice', 'quotation', 'credit_note', 'correction') THEN
    RAISE EXCEPTION 'Invalid invoice type: %', v_type;
  END IF;

  -- Lock settings row for sequential numbering
  SELECT * INTO v_settings FROM public.store_settings WHERE id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Store settings row missing';
  END IF;

  IF v_customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM public.customers WHERE id = v_customer_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Customer not found';
    END IF;
    v_cust_name := v_cust.full_name;
    v_cust_mobile := coalesce(v_cust.mobile, '');
    v_cust_addr := coalesce(v_cust.address, '');
  ELSE
    v_cust_name := coalesce(nullif(btrim(p_payload->>'customer_name'), ''), 'Walk-in Customer');
    v_cust_mobile := coalesce(p_payload->>'customer_mobile', '');
    v_cust_addr := coalesce(p_payload->>'customer_address', '');
  END IF;

  IF v_type = 'quotation' THEN
    v_inv_number := v_settings.quotation_prefix || '-' || lpad(v_settings.quotation_next_number::text, 4, '0');
    UPDATE public.store_settings SET quotation_next_number = quotation_next_number + 1 WHERE id = 1;
  ELSE
    v_inv_number := v_settings.invoice_prefix || '-' || lpad(v_settings.invoice_next_number::text, 4, '0');
    UPDATE public.store_settings SET invoice_next_number = invoice_next_number + 1 WHERE id = 1;
  END IF;

  -- Pass 1: compute subtotal & net before bill discount
  FOR v_item IN SELECT * FROM jsonb_array_elements(v_items)
  LOOP
    v_qty := (v_item->>'quantity')::numeric;
    v_unit_price := (v_item->>'unit_price')::numeric;
    IF v_qty IS NULL OR v_qty <= 0 THEN
      RAISE EXCEPTION 'Item quantity must be greater than zero';
    END IF;
    IF v_unit_price IS NULL OR v_unit_price < 0 THEN
      RAISE EXCEPTION 'Item unit price must be non-negative';
    END IF;
    v_line_gross := round(v_qty * v_unit_price, 2);
    v_line_disc := least(v_line_gross, greatest(0, coalesce((v_item->>'discount_amount')::numeric, 0)));
    v_subtotal := v_subtotal + v_line_gross;
    v_item_discounts := v_item_discounts + v_line_disc;
    v_net_before_bill_disc := v_net_before_bill_disc + (v_line_gross - v_line_disc);
  END LOOP;

  v_bill_discount := least(v_bill_discount, v_net_before_bill_disc);
  v_remaining_bill_disc := v_bill_discount;

  INSERT INTO public.invoices (
    invoice_number, invoice_type, parent_invoice_id, customer_id, customer_name, customer_mobile, customer_address,
    prescription_id, order_id, gst_mode, tax_inclusive, notes, terms, idempotency_key,
    created_by, created_by_name, status, payment_status
  ) VALUES (
    v_inv_number, v_type, v_parent_invoice_id, v_customer_id, v_cust_name, v_cust_mobile, v_cust_addr,
    v_prescription_id, v_order_id, v_gst_mode, v_tax_inclusive, coalesce(p_payload->>'notes', ''),
    coalesce(nullif(p_payload->>'terms', ''), v_settings.invoice_terms), v_idem,
    v_uid, v_prof.full_name,
    CASE WHEN v_type = 'quotation' THEN 'quotation' ELSE 'completed' END,
    CASE WHEN v_type = 'quotation' THEN 'quotation' ELSE 'unpaid' END
  ) RETURNING id INTO v_inv_id;

  -- Pass 2: insert items, deduct stock atomically for tax_invoice/correction
  v_idx := 0;
  FOR v_item IN SELECT * FROM jsonb_array_elements(v_items)
  LOOP
    v_idx := v_idx + 1;
    v_qty := (v_item->>'quantity')::numeric;
    v_unit_price := (v_item->>'unit_price')::numeric;
    v_line_gross := round(v_qty * v_unit_price, 2);
    v_line_disc := least(v_line_gross, greatest(0, coalesce((v_item->>'discount_amount')::numeric, 0)));
    v_line_after_disc := v_line_gross - v_line_disc;

    IF v_net_before_bill_disc > 0 AND v_bill_discount > 0 THEN
      IF v_idx = v_item_count THEN
        v_extra_disc_share := v_remaining_bill_disc;
      ELSE
        v_extra_disc_share := round(v_bill_discount * (v_line_after_disc / v_net_before_bill_disc), 2);
        v_remaining_bill_disc := v_remaining_bill_disc - v_extra_disc_share;
      END IF;
    ELSE
      v_extra_disc_share := 0;
    END IF;

    v_line_after_disc := greatest(0, v_line_after_disc - v_extra_disc_share);
    v_gst_rate := CASE WHEN v_gst_mode = 'exempt' THEN 0 ELSE greatest(0, coalesce((v_item->>'gst_rate')::numeric, 0)) END;

    IF v_tax_inclusive AND v_gst_rate > 0 THEN
      v_line_taxable := round(v_line_after_disc / (1 + v_gst_rate / 100.0), 2);
      v_line_tax := round(v_line_after_disc - v_line_taxable, 2);
      v_line_total := v_line_after_disc;
    ELSE
      v_line_taxable := v_line_after_disc;
      v_line_tax := round(v_line_taxable * (v_gst_rate / 100.0), 2);
      v_line_total := v_line_taxable + v_line_tax;
    END IF;

    v_cost_price := 0;
    IF nullif(v_item->>'product_id', '') IS NOT NULL THEN
      SELECT * INTO v_prod FROM public.products WHERE id = (v_item->>'product_id')::uuid FOR UPDATE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Product not found: %', v_item->>'product_id';
      END IF;
      v_cost_price := v_prod.purchase_price;
      IF v_type IN ('tax_invoice', 'correction') AND NOT v_prod.is_service THEN
        IF v_prod.quantity < ceil(v_qty)::integer THEN
          RAISE EXCEPTION 'Insufficient stock for % (available: %, requested: %)', v_prod.name, v_prod.quantity, v_qty;
        END IF;
        UPDATE public.products
        SET quantity = quantity - ceil(v_qty)::integer, updated_by = v_uid, updated_at = now()
        WHERE id = v_prod.id;

        INSERT INTO public.stock_movements (product_id, movement_type, quantity_delta, previous_qty, new_qty, reference_type, reference_id, notes, created_by)
        VALUES (v_prod.id, 'sale', -ceil(v_qty)::integer, v_prod.quantity, v_prod.quantity - ceil(v_qty)::integer, 'invoice', v_inv_id, 'Sold on ' || v_inv_number, v_uid);
      END IF;
    END IF;

    v_taxable_sum := v_taxable_sum + v_line_taxable;
    v_tax_sum := v_tax_sum + v_line_tax;
    v_grand_total := v_grand_total + v_line_total;
    v_cost_sum := v_cost_sum + round(v_cost_price * v_qty, 2);

    INSERT INTO public.invoice_items (
      invoice_id, product_id, item_name, sku, hsn_sac, category_name, is_custom,
      quantity, unit_price, cost_price, discount_amount, taxable_amount, gst_rate, tax_amount, line_total
    ) VALUES (
      v_inv_id,
      nullif(v_item->>'product_id', '')::uuid,
      coalesce(nullif(btrim(v_item->>'item_name'), ''), 'Optical Item'),
      coalesce(v_item->>'sku', ''),
      coalesce(v_item->>'hsn_sac', ''),
      coalesce(v_item->>'category_name', ''),
      coalesce((v_item->>'is_custom')::boolean, false),
      v_qty, v_unit_price, v_cost_price, v_line_disc + v_extra_disc_share,
      v_line_taxable, v_gst_rate, v_line_tax, v_line_total
    );
  END LOOP;

  IF v_gst_mode = 'intra_state' THEN
    v_cgst := round(v_tax_sum / 2.0, 2);
    v_sgst := v_tax_sum - v_cgst;
    v_igst := 0;
  ELSIF v_gst_mode = 'inter_state' THEN
    v_igst := v_tax_sum;
  END IF;

  IF v_type = 'quotation' THEN
    v_amount_paid := 0;
    v_balance := v_grand_total;
    v_pay_status := 'quotation';
    v_status := 'quotation';
  ELSE
    v_amount_paid := least(v_amount_paid, v_grand_total);
    v_balance := greatest(0, v_grand_total - v_amount_paid);
    v_status := 'completed';
    IF v_balance <= 0.009 THEN
      v_pay_status := 'paid';
      v_balance := 0;
    ELSIF v_amount_paid > 0 THEN
      v_pay_status := 'partial';
    ELSE
      v_pay_status := 'unpaid';
    END IF;
  END IF;

  UPDATE public.invoices SET
    subtotal = v_subtotal,
    discount_amount = v_item_discounts + v_bill_discount,
    taxable_amount = v_taxable_sum,
    cgst_amount = v_cgst,
    sgst_amount = v_sgst,
    igst_amount = v_igst,
    tax_amount = v_tax_sum,
    grand_total = v_grand_total,
    estimated_cost = v_cost_sum,
    amount_paid = v_amount_paid,
    balance_due = v_balance,
    payment_status = v_pay_status,
    status = v_status
  WHERE id = v_inv_id
  RETURNING * INTO v_existing;

  -- Record initial payment if paid > 0
  IF v_type <> 'quotation' AND v_amount_paid > 0 THEN
    INSERT INTO public.payments (
      invoice_id, customer_id, order_id, amount, payment_method, split_details,
      reference_number, notes, is_refund, idempotency_key, recorded_by, recorded_by_name
    ) VALUES (
      v_inv_id, v_customer_id, v_order_id, v_amount_paid, v_payment_method, v_split_details,
      v_payment_ref, 'Payment at billing', false,
      CASE WHEN v_idem IS NOT NULL THEN v_idem || ':pay' ELSE NULL END,
      v_uid, v_prof.full_name
    );
  END IF;

  -- Update customer stats for real invoices
  IF v_customer_id IS NOT NULL AND v_type IN ('tax_invoice', 'correction') THEN
    UPDATE public.customers
    SET
      last_purchase_at = now(),
      total_purchase_value = total_purchase_value + v_grand_total,
      purchase_count = purchase_count + 1,
      updated_by = v_uid
    WHERE id = v_customer_id;
  END IF;

  -- Optionally create linked optical order
  IF v_create_order AND v_customer_id IS NOT NULL AND v_type <> 'quotation' THEN
    v_ord_number := v_settings.order_prefix || '-' || lpad(v_settings.order_next_number::text, 4, '0');
    UPDATE public.store_settings SET order_next_number = order_next_number + 1 WHERE id = 1;

    INSERT INTO public.orders (
      order_number, customer_id, prescription_id, invoice_id, expected_date,
      status, status_history, total_amount, advance_paid, remaining_balance, notes, created_by, updated_by
    ) VALUES (
      v_ord_number, v_customer_id, v_prescription_id, v_inv_id, v_expected_date,
      'Confirmed',
      jsonb_build_array(jsonb_build_object('status', 'Confirmed', 'note', 'Created with invoice ' || v_inv_number, 'changed_by', v_uid, 'changed_by_name', v_prof.full_name, 'changed_at', now())),
      v_grand_total, v_amount_paid, v_balance, coalesce(p_payload->>'notes', ''), v_uid, v_uid
    ) RETURNING id INTO v_ord_id;

    INSERT INTO public.order_items (order_id, product_id, item_name, sku, quantity, unit_price, line_total)
    SELECT v_ord_id, product_id, item_name, sku, quantity, unit_price, line_total
    FROM public.invoice_items WHERE invoice_id = v_inv_id;

    UPDATE public.invoices SET order_id = v_ord_id WHERE id = v_inv_id RETURNING * INTO v_existing;
  ELSIF v_order_id IS NOT NULL AND v_type <> 'quotation' THEN
    UPDATE public.orders
    SET invoice_id = v_inv_id, advance_paid = v_amount_paid, remaining_balance = v_balance, updated_by = v_uid
    WHERE id = v_order_id;
  END IF;

  -- If converting a quotation, mark parent quotation as converted
  IF v_parent_invoice_id IS NOT NULL AND v_type = 'tax_invoice' THEN
    UPDATE public.invoices
    SET status = 'converted'
    WHERE id = v_parent_invoice_id AND invoice_type = 'quotation' AND status = 'quotation';
  END IF;

  -- Audit + staff activity
  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, metadata)
  VALUES (v_uid, v_prof.email, v_prof.role, CASE WHEN v_type = 'quotation' THEN 'quotation_created' ELSE 'invoice_created' END, 'invoice', v_inv_id::text, format('%s %s for %s (Total: %s, Paid: %s)', v_type, v_inv_number, v_cust_name, v_grand_total, v_amount_paid), jsonb_build_object('invoice_number', v_inv_number, 'grand_total', v_grand_total, 'amount_paid', v_amount_paid));

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal, metadata)
  VALUES (v_uid, v_prof.email, v_prof.role, 'invoice_created', v_inv_id::text, format('Generated %s %s (%s)', v_type, v_inv_number, v_cust_name), v_prof.role, jsonb_build_object('grand_total', v_grand_total));

  RETURN jsonb_build_object('invoice', to_jsonb(v_existing), 'order_id', v_ord_id, 'duplicate_prevented', false);
END;
$$;

-- Atomic Remaining Payment Recording (idempotent + row locked)
CREATE OR REPLACE FUNCTION public.record_payment_atomic(
  p_invoice_id uuid,
  p_amount numeric,
  p_payment_method text DEFAULT 'Cash',
  p_split_details jsonb DEFAULT NULL,
  p_reference text DEFAULT '',
  p_notes text DEFAULT '',
  p_idempotency_key text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_inv public.invoices%ROWTYPE;
  v_existing_pay public.payments%ROWTYPE;
  v_idem text := nullif(btrim(coalesce(p_idempotency_key, '')), '');
  v_pay_amt numeric(14,2);
  v_new_paid numeric(14,2);
  v_new_bal numeric(14,2);
  v_new_status text;
BEGIN
  IF v_uid IS NULL OR NOT private.is_active_staff() THEN
    RAISE EXCEPTION 'Forbidden: active staff account required' USING ERRCODE = '42501';
  END IF;

  IF v_idem IS NOT NULL THEN
    SELECT * INTO v_existing_pay FROM public.payments WHERE idempotency_key = v_idem;
    IF FOUND THEN
      SELECT * INTO v_inv FROM public.invoices WHERE id = v_existing_pay.invoice_id;
      RETURN jsonb_build_object('invoice', to_jsonb(v_inv), 'payment', to_jsonb(v_existing_pay), 'duplicate_prevented', true);
    END IF;
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_inv FROM public.invoices WHERE id = p_invoice_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invoice not found';
  END IF;

  IF v_inv.status IN ('cancelled', 'refunded') OR v_inv.invoice_type = 'quotation' THEN
    RAISE EXCEPTION 'Cannot record payment on a % invoice', v_inv.status;
  END IF;

  IF p_amount IS NULL OR p_amount <= 0 THEN
    RAISE EXCEPTION 'Payment amount must be greater than zero';
  END IF;

  IF v_inv.balance_due <= 0 THEN
    RAISE EXCEPTION 'Invoice % is already fully paid', v_inv.invoice_number;
  END IF;

  v_pay_amt := least(round(p_amount, 2), v_inv.balance_due);
  v_new_paid := v_inv.amount_paid + v_pay_amt;
  v_new_bal := greatest(0, v_inv.grand_total - v_new_paid);
  v_new_status := CASE WHEN v_new_bal <= 0.009 THEN 'paid' ELSE 'partial' END;
  IF v_new_status = 'paid' THEN v_new_bal := 0; END IF;

  INSERT INTO public.payments (
    invoice_id, customer_id, order_id, amount, payment_method, split_details,
    reference_number, notes, is_refund, idempotency_key, recorded_by, recorded_by_name
  ) VALUES (
    v_inv.id, v_inv.customer_id, v_inv.order_id, v_pay_amt, p_payment_method, p_split_details,
    coalesce(p_reference, ''), coalesce(p_notes, ''), false, v_idem, v_uid, v_prof.full_name
  ) RETURNING * INTO v_existing_pay;

  UPDATE public.invoices
  SET amount_paid = v_new_paid, balance_due = v_new_bal, payment_status = v_new_status
  WHERE id = v_inv.id
  RETURNING * INTO v_inv;

  IF v_inv.order_id IS NOT NULL THEN
    UPDATE public.orders
    SET advance_paid = v_new_paid, remaining_balance = v_new_bal, updated_by = v_uid
    WHERE id = v_inv.order_id;
  END IF;

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, metadata)
  VALUES (v_uid, v_prof.email, v_prof.role, 'payment_recorded', 'payment', v_existing_pay.id::text, format('Recorded payment of %s for %s (%s)', v_pay_amt, v_inv.invoice_number, p_payment_method), jsonb_build_object('invoice_id', v_inv.id, 'amount', v_pay_amt, 'method', p_payment_method));

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal)
  VALUES (v_uid, v_prof.email, v_prof.role, 'payment_recorded', v_existing_pay.id::text, format('Payment %s on %s', v_pay_amt, v_inv.invoice_number), v_prof.role);

  RETURN jsonb_build_object('invoice', to_jsonb(v_inv), 'payment', to_jsonb(v_existing_pay), 'duplicate_prevented', false);
END;
$$;

-- Atomic Cancellation / Refund with Stock Policy & Audit Trail
CREATE OR REPLACE FUNCTION public.cancel_or_refund_invoice_atomic(
  p_invoice_id uuid,
  p_action text, -- 'cancel' or 'refund'
  p_reason text,
  p_refund_amount numeric DEFAULT 0,
  p_refund_method text DEFAULT 'Cash',
  p_restock boolean DEFAULT NULL,
  p_idempotency_key text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_settings public.store_settings%ROWTYPE;
  v_inv public.invoices%ROWTYPE;
  v_item public.invoice_items%ROWTYPE;
  v_prod public.products%ROWTYPE;
  v_do_restock boolean;
  v_refund numeric(14,2) := 0;
  v_idem text := nullif(btrim(coalesce(p_idempotency_key, '')), '');
  v_existing_pay public.payments%ROWTYPE;
BEGIN
  IF v_uid IS NULL OR NOT private.can_void_refund() THEN
    RAISE EXCEPTION 'Forbidden: authorized cancellation/refund permission required' USING ERRCODE = '42501';
  END IF;

  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A reason is required for cancellation or refund';
  END IF;

  IF v_idem IS NOT NULL THEN
    SELECT * INTO v_existing_pay FROM public.payments WHERE idempotency_key = v_idem;
    IF FOUND THEN
      SELECT * INTO v_inv FROM public.invoices WHERE id = p_invoice_id;
      RETURN jsonb_build_object('invoice', to_jsonb(v_inv), 'duplicate_prevented', true);
    END IF;
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_settings FROM public.store_settings WHERE id = 1;
  SELECT * INTO v_inv FROM public.invoices WHERE id = p_invoice_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invoice not found';
  END IF;

  IF v_inv.status IN ('cancelled', 'refunded') THEN
    RAISE EXCEPTION 'Invoice % is already %', v_inv.invoice_number, v_inv.status;
  END IF;

  v_do_restock := coalesce(p_restock, v_settings.restock_on_refund, true);

  IF p_action = 'cancel' THEN
    IF v_inv.amount_paid > 0 AND coalesce(p_refund_amount, 0) <= 0 THEN
      v_refund := v_inv.amount_paid;
    ELSE
      v_refund := least(v_inv.amount_paid, greatest(0, coalesce(p_refund_amount, 0)));
    END IF;
  ELSIF p_action = 'refund' THEN
    v_refund := least(v_inv.amount_paid, greatest(0, coalesce(p_refund_amount, v_inv.amount_paid)));
    IF v_refund <= 0 THEN
      RAISE EXCEPTION 'Refund amount must be positive and cannot exceed amount paid (%)', v_inv.amount_paid;
    END IF;
  ELSE
    RAISE EXCEPTION 'Invalid action: %', p_action;
  END IF;

  IF v_refund > 0 THEN
    INSERT INTO public.payments (
      invoice_id, customer_id, order_id, amount, payment_method,
      reference_number, notes, is_refund, idempotency_key, recorded_by, recorded_by_name
    ) VALUES (
      v_inv.id, v_inv.customer_id, v_inv.order_id, -v_refund, 'Refund',
      p_refund_method, p_action || ': ' || p_reason, true, v_idem, v_uid, v_prof.full_name
    );
  END IF;

  -- Restock items if policy/flag enabled and invoice was not a quotation
  IF v_do_restock AND v_inv.invoice_type IN ('tax_invoice', 'correction') THEN
    FOR v_item IN SELECT * FROM public.invoice_items WHERE invoice_id = v_inv.id AND product_id IS NOT NULL
    LOOP
      SELECT * INTO v_prod FROM public.products WHERE id = v_item.product_id FOR UPDATE;
      IF FOUND AND NOT v_prod.is_service THEN
        UPDATE public.products
        SET quantity = quantity + ceil(v_item.quantity)::integer, updated_by = v_uid, updated_at = now()
        WHERE id = v_prod.id;

        INSERT INTO public.stock_movements (product_id, movement_type, quantity_delta, previous_qty, new_qty, reference_type, reference_id, notes, created_by)
        VALUES (
          v_prod.id,
          CASE WHEN p_action = 'cancel' THEN 'cancellation_restock' ELSE 'refund_restock' END,
          ceil(v_item.quantity)::integer,
          v_prod.quantity,
          v_prod.quantity + ceil(v_item.quantity)::integer,
          'invoice',
          v_inv.id,
          format('%s %s: %s', initcap(p_action), v_inv.invoice_number, p_reason),
          v_uid
        );
      END IF;
    END LOOP;
  END IF;

  UPDATE public.invoices
  SET
    status = CASE WHEN p_action = 'cancel' THEN 'cancelled' ELSE 'refunded' END,
    payment_status = CASE WHEN p_action = 'cancel' THEN 'cancelled' ELSE 'refunded' END,
    amount_paid = greatest(0, amount_paid - v_refund),
    balance_due = 0,
    cancel_reason = p_reason,
    cancelled_at = now(),
    cancelled_by = v_uid
  WHERE id = v_inv.id
  RETURNING * INTO v_inv;

  IF v_inv.customer_id IS NOT NULL AND v_inv.invoice_type IN ('tax_invoice', 'correction') THEN
    UPDATE public.customers
    SET
      total_purchase_value = greatest(0, total_purchase_value - v_inv.grand_total),
      purchase_count = greatest(0, purchase_count - 1),
      updated_by = v_uid
    WHERE id = v_inv.customer_id;
  END IF;

  IF v_inv.order_id IS NOT NULL AND p_action = 'cancel' THEN
    UPDATE public.orders
    SET
      status = 'Cancelled',
      status_history = status_history || jsonb_build_array(jsonb_build_object('status', 'Cancelled', 'note', 'Invoice cancelled: ' || p_reason, 'changed_by', v_uid, 'changed_by_name', v_prof.full_name, 'changed_at', now())),
      updated_by = v_uid
    WHERE id = v_inv.order_id;
  END IF;

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, metadata, severity)
  VALUES (v_uid, v_prof.email, v_prof.role, 'invoice_' || p_action, 'invoice', v_inv.id::text, format('%s invoice %s (Refund: %s) — Reason: %s', initcap(p_action), v_inv.invoice_number, v_refund, p_reason), jsonb_build_object('refund', v_refund, 'restocked', v_do_restock), 'warning');

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal)
  VALUES (v_uid, v_prof.email, v_prof.role, 'invoice_' || p_action, v_inv.id::text, format('%s %s', initcap(p_action), v_inv.invoice_number), v_prof.role);

  RETURN jsonb_build_object('invoice', to_jsonb(v_inv), 'refunded', v_refund, 'restocked', v_do_restock);
END;
$$;

-- Atomic Authorised Correction (links new correction invoice to parent & marks parent corrected)
CREATE OR REPLACE FUNCTION public.create_invoice_correction_atomic(
  p_parent_invoice_id uuid,
  p_reason text,
  p_payload jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_parent public.invoices%ROWTYPE;
  v_item public.invoice_items%ROWTYPE;
  v_prod public.products%ROWTYPE;
  v_result jsonb;
  v_new_payload jsonb;
BEGIN
  IF v_uid IS NULL OR NOT private.can_void_refund() THEN
    RAISE EXCEPTION 'Forbidden: authorized invoice correction permission required' USING ERRCODE = '42501';
  END IF;
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'Correction reason is required';
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_parent FROM public.invoices WHERE id = p_parent_invoice_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Original invoice not found';
  END IF;
  IF v_parent.status IN ('cancelled', 'refunded', 'corrected') THEN
    RAISE EXCEPTION 'Invoice % cannot be corrected because its status is %', v_parent.invoice_number, v_parent.status;
  END IF;

  -- Restock original items before issuing replacement correction invoice
  IF v_parent.invoice_type IN ('tax_invoice', 'correction') THEN
    FOR v_item IN SELECT * FROM public.invoice_items WHERE invoice_id = v_parent.id AND product_id IS NOT NULL
    LOOP
      SELECT * INTO v_prod FROM public.products WHERE id = v_item.product_id FOR UPDATE;
      IF FOUND AND NOT v_prod.is_service THEN
        UPDATE public.products
        SET quantity = quantity + ceil(v_item.quantity)::integer, updated_by = v_uid, updated_at = now()
        WHERE id = v_prod.id;
        INSERT INTO public.stock_movements (product_id, movement_type, quantity_delta, previous_qty, new_qty, reference_type, reference_id, notes, created_by)
        VALUES (v_prod.id, 'cancellation_restock', ceil(v_item.quantity)::integer, v_prod.quantity, v_prod.quantity + ceil(v_item.quantity)::integer, 'invoice_correction', v_parent.id, 'Reversed for correction of ' || v_parent.invoice_number, v_uid);
      END IF;
    END LOOP;
    IF v_parent.customer_id IS NOT NULL THEN
      UPDATE public.customers
      SET total_purchase_value = greatest(0, total_purchase_value - v_parent.grand_total), purchase_count = greatest(0, purchase_count - 1)
      WHERE id = v_parent.customer_id;
    END IF;
  END IF;

  UPDATE public.invoices
  SET status = 'corrected', cancel_reason = 'Superseded by correction: ' || p_reason, cancelled_at = now(), cancelled_by = v_uid
  WHERE id = v_parent.id;

  v_new_payload := p_payload || jsonb_build_object(
    'invoice_type', 'correction',
    'parent_invoice_id', v_parent.id,
    'notes', trim(both ' ' from coalesce(p_payload->>'notes', '') || ' [Correction of ' || v_parent.invoice_number || ': ' || p_reason || ']')
  );

  v_result := public.create_invoice_atomic(v_new_payload);

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description, severity)
  VALUES (v_uid, v_prof.email, v_prof.role, 'invoice_corrected', 'invoice', v_parent.id::text, format('Corrected invoice %s — Reason: %s', v_parent.invoice_number, p_reason), 'warning');

  RETURN v_result;
END;
$$;

-- Atomic Order Creation with Sequential Order Number
CREATE OR REPLACE FUNCTION public.create_order_atomic(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_settings public.store_settings%ROWTYPE;
  v_ord_num text;
  v_ord public.orders%ROWTYPE;
  v_items jsonb := coalesce(p_payload->'items', '[]'::jsonb);
  v_item jsonb;
  v_total numeric(14,2) := 0;
  v_advance numeric(14,2) := greatest(0, coalesce((p_payload->>'advance_paid')::numeric, 0));
  v_line_total numeric(14,2);
BEGIN
  IF v_uid IS NULL OR NOT private.is_active_staff() THEN
    RAISE EXCEPTION 'Forbidden: active staff account required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_settings FROM public.store_settings WHERE id = 1 FOR UPDATE;
  v_ord_num := v_settings.order_prefix || '-' || lpad(v_settings.order_next_number::text, 4, '0');
  UPDATE public.store_settings SET order_next_number = order_next_number + 1 WHERE id = 1;

  FOR v_item IN SELECT * FROM jsonb_array_elements(v_items)
  LOOP
    v_line_total := round(coalesce((v_item->>'quantity')::numeric, 1) * coalesce((v_item->>'unit_price')::numeric, 0), 2);
    v_total := v_total + v_line_total;
  END LOOP;

  IF coalesce((p_payload->>'total_amount')::numeric, 0) > 0 AND v_total = 0 THEN
    v_total := round((p_payload->>'total_amount')::numeric, 2);
  END IF;

  INSERT INTO public.orders (
    order_number, customer_id, prescription_id, invoice_id, expected_date,
    status, status_history, total_amount, advance_paid, remaining_balance, notes, created_by, updated_by
  ) VALUES (
    v_ord_num,
    (p_payload->>'customer_id')::uuid,
    nullif(p_payload->>'prescription_id', '')::uuid,
    nullif(p_payload->>'invoice_id', '')::uuid,
    nullif(p_payload->>'expected_date', '')::date,
    coalesce(nullif(p_payload->>'status', ''), 'Pending'),
    jsonb_build_array(jsonb_build_object(
      'status', coalesce(nullif(p_payload->>'status', ''), 'Pending'),
      'note', coalesce(p_payload->>'notes', 'Order created'),
      'changed_by', v_uid,
      'changed_by_name', v_prof.full_name,
      'changed_at', now()
    )),
    v_total,
    least(v_advance, v_total),
    greatest(0, v_total - least(v_advance, v_total)),
    coalesce(p_payload->>'notes', ''),
    v_uid, v_uid
  ) RETURNING * INTO v_ord;

  FOR v_item IN SELECT * FROM jsonb_array_elements(v_items)
  LOOP
    INSERT INTO public.order_items (order_id, product_id, item_name, sku, quantity, unit_price, line_total, notes)
    VALUES (
      v_ord.id,
      nullif(v_item->>'product_id', '')::uuid,
      coalesce(nullif(v_item->>'item_name', ''), 'Optical Item'),
      coalesce(v_item->>'sku', ''),
      greatest(1, coalesce((v_item->>'quantity')::numeric, 1)),
      greatest(0, coalesce((v_item->>'unit_price')::numeric, 0)),
      round(greatest(1, coalesce((v_item->>'quantity')::numeric, 1)) * greatest(0, coalesce((v_item->>'unit_price')::numeric, 0)), 2),
      coalesce(v_item->>'notes', '')
    );
  END LOOP;

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description)
  VALUES (v_uid, v_prof.email, v_prof.role, 'order_created', 'order', v_ord.id::text, format('Created order %s (Total: %s)', v_ord.order_number, v_total));

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal)
  VALUES (v_uid, v_prof.email, v_prof.role, 'order_created', v_ord.id::text, format('Created order %s', v_ord.order_number), v_prof.role);

  RETURN to_jsonb(v_ord);
END;
$$;

-- Atomic Order Status Update (appends timeline & logs audit)
CREATE OR REPLACE FUNCTION public.update_order_status_atomic(
  p_order_id uuid,
  p_new_status text,
  p_note text DEFAULT ''
)
RETURNS public.orders
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_ord public.orders%ROWTYPE;
BEGIN
  IF v_uid IS NULL OR NOT private.is_active_staff() THEN
    RAISE EXCEPTION 'Forbidden: active staff account required' USING ERRCODE = '42501';
  END IF;

  IF p_new_status NOT IN ('Pending', 'Confirmed', 'Processing', 'Ready', 'Delivered', 'Cancelled') THEN
    RAISE EXCEPTION 'Invalid order status: %', p_new_status;
  END IF;

  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;
  SELECT * INTO v_ord FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Order not found';
  END IF;

  UPDATE public.orders
  SET
    status = p_new_status,
    delivered_at = CASE WHEN p_new_status = 'Delivered' THEN now() ELSE delivered_at END,
    status_history = status_history || jsonb_build_array(jsonb_build_object(
      'status', p_new_status,
      'note', coalesce(p_note, ''),
      'changed_by', v_uid,
      'changed_by_name', v_prof.full_name,
      'changed_at', now()
    )),
    updated_by = v_uid
  WHERE id = p_order_id
  RETURNING * INTO v_ord;

  INSERT INTO public.audit_logs (user_id, user_email, user_role, activity_type, entity_type, record_id, description)
  VALUES (v_uid, v_prof.email, v_prof.role, 'order_updated', 'order', v_ord.id::text, format('Order %s moved to %s (%s)', v_ord.order_number, p_new_status, coalesce(p_note, '')));

  INSERT INTO public.staff_activity (user_id, user_email, user_role, activity_type, record_id, action_description, portal)
  VALUES (v_uid, v_prof.email, v_prof.role, 'order_updated', v_ord.id::text, format('Order %s -> %s', v_ord.order_number, p_new_status), v_prof.role);

  RETURN v_ord;
END;
$$;

-- Owner & Admin Business Analytics RPC (strictly blocked from Cashiers at DB level)
CREATE OR REPLACE FUNCTION public.get_owner_analytics(
  p_start timestamptz,
  p_end timestamptz,
  p_prev_start timestamptz DEFAULT NULL,
  p_prev_end timestamptz DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_curr_invoiced numeric(14,2);
  v_curr_collected numeric(14,2);
  v_curr_cost numeric(14,2);
  v_curr_expenses numeric(14,2);
  v_curr_invoices int;
  v_prev_invoiced numeric(14,2);
  v_prev_collected numeric(14,2);
  v_new_customers int;
  v_prev_new_customers int;
  v_total_customers int;
  v_repeat_customers int;
  v_pending_payments numeric(14,2);
  v_completed_orders int;
  v_pending_orders int;
  v_total_products int;
  v_low_stock int;
  v_followups_due int;
  v_top_products jsonb;
  v_slow_products jsonb;
  v_cat_perf jsonb;
  v_brand_perf jsonb;
  v_pay_methods jsonb;
  v_daily_sales jsonb;
  v_monthly_sales jsonb;
  v_customer_growth jsonb;
BEGIN
  IF auth.uid() IS NULL OR NOT private.is_owner_or_admin() THEN
    RAISE EXCEPTION 'Forbidden: Owner or Admin authorization required for business analytics' USING ERRCODE = '42501';
  END IF;

  SELECT
    coalesce(sum(grand_total), 0),
    coalesce(sum(estimated_cost), 0),
    count(*)
  INTO v_curr_invoiced, v_curr_cost, v_curr_invoices
  FROM public.invoices
  WHERE invoice_type IN ('tax_invoice', 'correction')
    AND status = 'completed'
    AND invoice_date >= p_start AND invoice_date <= p_end;

  SELECT coalesce(sum(amount), 0)
  INTO v_curr_collected
  FROM public.payments
  WHERE payment_date >= p_start AND payment_date <= p_end;

  SELECT coalesce(sum(amount), 0)
  INTO v_curr_expenses
  FROM public.expenses
  WHERE expense_date >= p_start::date AND expense_date <= p_end::date;

  IF p_prev_start IS NOT NULL AND p_prev_end IS NOT NULL THEN
    SELECT coalesce(sum(grand_total), 0) INTO v_prev_invoiced
    FROM public.invoices
    WHERE invoice_type IN ('tax_invoice', 'correction')
      AND status = 'completed'
      AND invoice_date >= p_prev_start AND invoice_date <= p_prev_end;

    SELECT coalesce(sum(amount), 0) INTO v_prev_collected
    FROM public.payments
    WHERE payment_date >= p_prev_start AND payment_date <= p_prev_end;

    SELECT count(*) INTO v_prev_new_customers
    FROM public.customers
    WHERE is_archived = false AND registered_at >= p_prev_start AND registered_at <= p_prev_end;
  ELSE
    v_prev_invoiced := 0;
    v_prev_collected := 0;
    v_prev_new_customers := 0;
  END IF;

  SELECT count(*) INTO v_total_customers FROM public.customers WHERE is_archived = false;
  SELECT count(*) INTO v_new_customers FROM public.customers WHERE is_archived = false AND registered_at >= p_start AND registered_at <= p_end;
  SELECT count(*) INTO v_repeat_customers FROM public.customers WHERE is_archived = false AND purchase_count >= 2;

  SELECT coalesce(sum(balance_due), 0) INTO v_pending_payments
  FROM public.invoices
  WHERE invoice_type IN ('tax_invoice', 'correction') AND status = 'completed' AND balance_due > 0;

  SELECT count(*) FILTER (WHERE status = 'Delivered'), count(*) FILTER (WHERE status IN ('Pending', 'Confirmed', 'Processing', 'Ready'))
  INTO v_completed_orders, v_pending_orders FROM public.orders;

  SELECT count(*), count(*) FILTER (WHERE NOT is_service AND quantity <= low_stock_threshold)
  INTO v_total_products, v_low_stock FROM public.products WHERE is_archived = false;

  SELECT count(*) INTO v_followups_due FROM public.followups WHERE status = 'pending' AND reminder_date <= current_date;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_top_products
  FROM (
    SELECT ii.item_name, coalesce(p.sku, ii.sku) AS sku, coalesce(p.category_name, ii.category_name) AS category_name,
           sum(ii.quantity) AS units_sold, sum(ii.line_total) AS revenue
    FROM public.invoice_items ii
    JOIN public.invoices i ON i.id = ii.invoice_id
    LEFT JOIN public.products p ON p.id = ii.product_id
    WHERE i.invoice_type IN ('tax_invoice', 'correction') AND i.status = 'completed'
      AND i.invoice_date >= p_start AND i.invoice_date <= p_end
    GROUP BY ii.item_name, coalesce(p.sku, ii.sku), coalesce(p.category_name, ii.category_name)
    ORDER BY revenue DESC
    LIMIT 10
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_slow_products
  FROM (
    SELECT p.id, p.name, p.sku, p.category_name, p.quantity, p.selling_price,
           coalesce(sum(ii.quantity) FILTER (WHERE i.status = 'completed' AND i.invoice_date >= now() - interval '60 days'), 0) AS units_60d,
           max(i.invoice_date) AS last_sold_at
    FROM public.products p
    LEFT JOIN public.invoice_items ii ON ii.product_id = p.id
    LEFT JOIN public.invoices i ON i.id = ii.invoice_id AND i.invoice_type IN ('tax_invoice', 'correction') AND i.status = 'completed'
    WHERE p.is_archived = false AND NOT p.is_service AND p.quantity > 0
    GROUP BY p.id
    ORDER BY units_60d ASC, p.quantity DESC
    LIMIT 10
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_cat_perf
  FROM (
    SELECT coalesce(nullif(ii.category_name, ''), 'Custom / Other') AS category,
           sum(ii.quantity) AS units, sum(ii.line_total) AS revenue
    FROM public.invoice_items ii
    JOIN public.invoices i ON i.id = ii.invoice_id
    WHERE i.invoice_type IN ('tax_invoice', 'correction') AND i.status = 'completed'
      AND i.invoice_date >= p_start AND i.invoice_date <= p_end
    GROUP BY 1 ORDER BY revenue DESC
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_brand_perf
  FROM (
    SELECT coalesce(nullif(p.brand, ''), 'Unbranded / Service') AS brand,
           sum(ii.quantity) AS units, sum(ii.line_total) AS revenue
    FROM public.invoice_items ii
    JOIN public.invoices i ON i.id = ii.invoice_id
    LEFT JOIN public.products p ON p.id = ii.product_id
    WHERE i.invoice_type IN ('tax_invoice', 'correction') AND i.status = 'completed'
      AND i.invoice_date >= p_start AND i.invoice_date <= p_end
    GROUP BY 1 ORDER BY revenue DESC LIMIT 10
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_pay_methods
  FROM (
    SELECT payment_method, sum(amount) AS total_amount, count(*) AS tx_count
    FROM public.payments
    WHERE NOT is_refund AND payment_date >= p_start AND payment_date <= p_end
    GROUP BY payment_method ORDER BY total_amount DESC
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_daily_sales
  FROM (
    SELECT to_char(date_trunc('day', invoice_date AT TIME ZONE 'Asia/Kolkata'), 'YYYY-MM-DD') AS day,
           sum(grand_total) AS invoiced, sum(amount_paid) AS collected, count(*) AS count
    FROM public.invoices
    WHERE invoice_type IN ('tax_invoice', 'correction') AND status = 'completed'
      AND invoice_date >= greatest(p_start, now() - interval '31 days') AND invoice_date <= p_end
    GROUP BY 1 ORDER BY 1
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_monthly_sales
  FROM (
    SELECT to_char(date_trunc('month', invoice_date AT TIME ZONE 'Asia/Kolkata'), 'YYYY-MM') AS month,
           sum(grand_total) AS invoiced, sum(amount_paid) AS collected, sum(grand_total - estimated_cost) AS est_gross_profit, count(*) AS count
    FROM public.invoices
    WHERE invoice_type IN ('tax_invoice', 'correction') AND status = 'completed'
      AND invoice_date >= now() - interval '12 months'
    GROUP BY 1 ORDER BY 1
  ) t;

  SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_customer_growth
  FROM (
    SELECT to_char(date_trunc('month', registered_at AT TIME ZONE 'Asia/Kolkata'), 'YYYY-MM') AS month,
           count(*) AS new_customers
    FROM public.customers
    WHERE is_archived = false AND registered_at >= now() - interval '12 months'
    GROUP BY 1 ORDER BY 1
  ) t;

  RETURN jsonb_build_object(
    'invoiced_sales', v_curr_invoiced,
    'collected_payments', v_curr_collected,
    'estimated_cost', v_curr_cost,
    'estimated_gross_profit', v_curr_invoiced - v_curr_cost,
    'expenses', v_curr_expenses,
    'estimated_net_profit', v_curr_invoiced - v_curr_cost - v_curr_expenses,
    'invoice_count', v_curr_invoices,
    'avg_invoice_value', CASE WHEN v_curr_invoices > 0 THEN round(v_curr_invoiced / v_curr_invoices, 2) ELSE 0 END,
    'prev_invoiced_sales', v_prev_invoiced,
    'prev_collected_payments', v_prev_collected,
    'total_customers', v_total_customers,
    'new_customers', v_new_customers,
    'prev_new_customers', v_prev_new_customers,
    'repeat_customers', v_repeat_customers,
    'repeat_customer_pct', CASE WHEN v_total_customers > 0 THEN round((v_repeat_customers::numeric / v_total_customers) * 100, 1) ELSE 0 END,
    'pending_payments', v_pending_payments,
    'completed_orders', v_completed_orders,
    'pending_orders', v_pending_orders,
    'total_products', v_total_products,
    'low_stock_products', v_low_stock,
    'followups_due', v_followups_due,
    'top_products', v_top_products,
    'slow_products', v_slow_products,
    'category_performance', v_cat_perf,
    'brand_performance', v_brand_perf,
    'payment_methods', v_pay_methods,
    'daily_sales', v_daily_sales,
    'monthly_sales', v_monthly_sales,
    'customer_growth', v_customer_growth
  );
END;
$$;

-- Owner/Admin Historical Invoice Import (no stock deduction by default, preserves historical numbers/dates)
CREATE OR REPLACE FUNCTION public.import_historical_invoice_atomic(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_prof public.profiles%ROWTYPE;
  v_inv_num text := btrim(coalesce(p_payload->>'invoice_number', ''));
  v_cust_id uuid := nullif(p_payload->>'customer_id', '')::uuid;
  v_cust_name text := coalesce(nullif(btrim(p_payload->>'customer_name'), ''), 'Imported Customer');
  v_cust_mobile text := coalesce(p_payload->>'customer_mobile', '');
  v_inv_date timestamptz := coalesce(nullif(p_payload->>'invoice_date', '')::timestamptz, now());
  v_grand_total numeric(14,2) := greatest(0, coalesce((p_payload->>'grand_total')::numeric, 0));
  v_amount_paid numeric(14,2) := greatest(0, coalesce((p_payload->>'amount_paid')::numeric, 0));
  v_tax numeric(14,2) := greatest(0, coalesce((p_payload->>'tax_amount')::numeric, 0));
  v_discount numeric(14,2) := greatest(0, coalesce((p_payload->>'discount_amount')::numeric, 0));
  v_subtotal numeric(14,2);
  v_balance numeric(14,2);
  v_pay_status text;
  v_inv public.invoices%ROWTYPE;
  v_settings public.store_settings%ROWTYPE;
  v_pay_method text := coalesce(nullif(p_payload->>'payment_method', ''), 'Cash');
  v_item_desc text := coalesce(nullif(p_payload->>'item_summary', ''), 'Historical Optical Sale');
BEGIN
  IF v_uid IS NULL OR NOT private.is_owner_or_admin() THEN
    RAISE EXCEPTION 'Forbidden: Owner or Admin required to import historical invoices' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_prof FROM public.profiles WHERE id = v_uid;

  IF v_inv_num = '' THEN
    SELECT * INTO v_settings FROM public.store_settings WHERE id = 1 FOR UPDATE;
    v_inv_num := v_settings.invoice_prefix || '-IMP-' || lpad(v_settings.invoice_next_number::text, 4, '0');
    UPDATE public.store_settings SET invoice_next_number = invoice_next_number + 1 WHERE id = 1;
  END IF;

  IF v_cust_id IS NULL AND v_cust_mobile <> '' THEN
    SELECT id INTO v_cust_id FROM public.customers
    WHERE mobile_normalized = regexp_replace(v_cust_mobile, '\D', '', 'g')
    LIMIT 1;
  END IF;

  v_amount_paid := least(v_amount_paid, v_grand_total);
  v_balance := greatest(0, v_grand_total - v_amount_paid);
  v_pay_status := CASE WHEN v_balance <= 0.009 THEN 'paid' WHEN v_amount_paid > 0 THEN 'partial' ELSE 'unpaid' END;
  v_subtotal := greatest(0, v_grand_total - v_tax + v_discount);

  INSERT INTO public.invoices (
    invoice_number, invoice_type, customer_id, customer_name, customer_mobile,
    invoice_date, subtotal, discount_amount, taxable_amount, tax_amount,
    cgst_amount, sgst_amount, grand_total, amount_paid, balance_due,
    payment_status, status, notes, created_by, created_by_name
  ) VALUES (
    v_inv_num, 'tax_invoice', v_cust_id, v_cust_name, v_cust_mobile,
    v_inv_date, v_subtotal, v_discount, greatest(0, v_grand_total - v_tax), v_tax,
    round(v_tax / 2.0, 2), v_tax - round(v_tax / 2.0, 2), v_grand_total, v_amount_paid, v_balance,
    v_pay_status, 'completed', coalesce(p_payload->>'notes', 'Imported historical invoice'), v_uid, v_prof.full_name
  ) RETURNING * INTO v_inv;

  INSERT INTO public.invoice_items (invoice_id, item_name, is_custom, quantity, unit_price, taxable_amount, gst_rate, tax_amount, line_total)
  VALUES (v_inv.id, v_item_desc, true, 1, v_subtotal, greatest(0, v_grand_total - v_tax), 0, v_tax, v_grand_total);

  IF v_amount_paid > 0 THEN
    INSERT INTO public.payments (invoice_id, customer_id, payment_date, amount, payment_method, notes, recorded_by, recorded_by_name)
    VALUES (v_inv.id, v_cust_id, v_inv_date, v_amount_paid, CASE WHEN v_pay_method IN ('Cash','UPI','Card','Bank Transfer','Split') THEN v_pay_method ELSE 'Cash' END, 'Imported payment', v_uid, v_prof.full_name);
  END IF;

  IF v_cust_id IS NOT NULL THEN
    UPDATE public.customers
    SET
      total_purchase_value = total_purchase_value + v_grand_total,
      purchase_count = purchase_count + 1,
      last_purchase_at = greatest(coalesce(last_purchase_at, v_inv_date), v_inv_date)
    WHERE id = v_cust_id;
  END IF;

  RETURN to_jsonb(v_inv);
END;
$$;

-- Admin-only live database statistics RPC
CREATE OR REPLACE FUNCTION public.get_admin_overview()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_table_stats jsonb;
BEGIN
  IF auth.uid() IS NULL OR NOT private.is_admin() THEN
    RAISE EXCEPTION 'Forbidden: Admin role required' USING ERRCODE = '42501';
  END IF;

  SELECT coalesce(jsonb_agg(row_to_json(t) ORDER BY t.table_name), '[]'::jsonb)
  INTO v_table_stats
  FROM (
    SELECT
      relname AS table_name,
      n_live_tup AS live_rows,
      n_tup_ins AS total_inserts,
      n_tup_upd AS total_updates,
      n_tup_del AS total_deletes,
      last_autovacuum,
      last_analyze
    FROM pg_stat_user_tables
    WHERE schemaname = 'public'
  ) t;

  RETURN jsonb_build_object(
    'tables', v_table_stats,
    'active_staff', (SELECT count(*) FROM public.profiles WHERE is_active = true),
    'inactive_staff', (SELECT count(*) FROM public.profiles WHERE is_active = false),
    'error_count_24h', (SELECT count(*) FROM public.audit_logs WHERE severity = 'error' AND created_at >= now() - interval '24 hours'),
    'login_count_24h', (SELECT count(*) FROM public.audit_logs WHERE activity_type = 'login' AND created_at >= now() - interval '24 hours'),
    'security_events_7d', (SELECT count(*) FROM public.audit_logs WHERE severity = 'security' AND created_at >= now() - interval '7 days')
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_admin_overview() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_admin_overview() TO authenticated;

-- Restrict RPC execute permissions strictly to authenticated users
REVOKE ALL ON FUNCTION public.import_historical_invoice_atomic(jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.import_historical_invoice_atomic(jsonb) TO authenticated;
REVOKE ALL ON FUNCTION public.log_staff_event(text, text, text, text, jsonb, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.adjust_stock_atomic(uuid, integer, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.create_invoice_atomic(jsonb) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.record_payment_atomic(uuid, numeric, text, jsonb, text, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.cancel_or_refund_invoice_atomic(uuid, text, text, numeric, text, boolean, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.create_invoice_correction_atomic(uuid, text, jsonb) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.create_order_atomic(jsonb) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.update_order_status_atomic(uuid, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.get_owner_analytics(timestamptz, timestamptz, timestamptz, timestamptz) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.log_staff_event(text, text, text, text, jsonb, text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.adjust_stock_atomic(uuid, integer, text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.create_invoice_atomic(jsonb) TO authenticated;
GRANT EXECUTE ON FUNCTION public.record_payment_atomic(uuid, numeric, text, jsonb, text, text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.cancel_or_refund_invoice_atomic(uuid, text, text, numeric, text, boolean, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.create_invoice_correction_atomic(uuid, text, jsonb) TO authenticated;
GRANT EXECUTE ON FUNCTION public.create_order_atomic(jsonb) TO authenticated;
GRANT EXECUTE ON FUNCTION public.update_order_status_atomic(uuid, text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.get_owner_analytics(timestamptz, timestamptz, timestamptz, timestamptz) TO authenticated;

-- ============================================================================
-- SEED ESSENTIAL CONFIGURATION DEFAULTS (NO FAKE BUSINESS STATS OR SHOP IDENTITY)
-- ============================================================================

INSERT INTO public.store_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

INSERT INTO public.product_categories (name, slug, default_gst_rate, hsn_sac, is_service, sort_order) VALUES
  ('Frames', 'frames', 12.00, '9003', false, 1),
  ('Lenses', 'lenses', 12.00, '9001', false, 2),
  ('Sunglasses', 'sunglasses', 18.00, '9004', false, 3),
  ('Contact lenses', 'contact-lenses', 12.00, '9001', false, 4),
  ('Accessories', 'accessories', 18.00, '4202', false, 5),
  ('Services', 'services', 18.00, '9993', true, 6),
  ('Repairs', 'repairs', 18.00, '9987', true, 7)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO public.messages (title, category, channel, subject, body, is_system)
SELECT v.title, v.category, v.channel, v.subject, v.body, true
FROM (VALUES
  ('Welcome Message', 'Welcome', 'all', 'Welcome to {{store_name}}', 'Hello {{customer_name}}, thank you for visiting {{store_name}}. We are delighted to assist you with your eyewear and eye-care needs.'),
  ('Birthday Greeting', 'Birthday', 'all', 'Happy Birthday from {{store_name}}!', 'Warm Birthday wishes, {{customer_name}}! Wishing you a wonderful year ahead with clear and comfortable vision. Visit {{store_name}} anytime for complimentary frame cleaning & adjustment.'),
  ('Glasses Ready for Pickup', 'Glasses ready', 'all', 'Your eyewear is ready for pickup — {{store_name}}', 'Hello {{customer_name}}, your order {{order_number}} is ready for pickup at {{store_name}}. Pending balance: {{balance_due}}. Please visit us during store hours {{opening_hours}}.'),
  ('Payment Reminder', 'Payment reminder', 'all', 'Payment reminder for Invoice {{invoice_number}}', 'Hello {{customer_name}}, this is a polite reminder regarding your balance of {{balance_due}} for invoice {{invoice_number}} at {{store_name}}. Please reach out if you need any assistance.'),
  ('Order Confirmation', 'Order confirmation', 'all', 'Order Confirmed: {{order_number}} — {{store_name}}', 'Hello {{customer_name}}, thank you for your order {{order_number}} at {{store_name}}. Total: {{total_amount}}, Expected ready date: {{expected_date}}.'),
  ('New Collection Announcement', 'New collection', 'all', 'New Eyewear Collection at {{store_name}}', 'Hello {{customer_name}}, explore our latest optical frames and sunglasses now available at {{store_name}}. Visit us for a personalised fitting!'),
  ('Festival Greeting', 'Festival greeting', 'all', 'Warm Festive Wishes from {{store_name}}', 'Dear {{customer_name}}, wishing you and your family health, happiness, and bright vision this festive season! — {{store_name}}'),
  ('Customer Feedback Request', 'Feedback', 'all', 'How is your new eyewear? — {{store_name}}', 'Hello {{customer_name}}, we hope you are enjoying your eyewear from {{store_name}}. If you need any temple or nose-pad adjustment, please visit us anytime. We would love your feedback!'),
  ('Google Review Request', 'Review request', 'all', 'Thank you for choosing {{store_name}}', 'Hello {{customer_name}}, thank you for trusting {{store_name}} with your vision care! Your feedback helps other customers find quality eye care.')
) AS v(title, category, channel, subject, body)
WHERE NOT EXISTS (SELECT 1 FROM public.messages m WHERE m.title = v.title AND m.is_system = true);
