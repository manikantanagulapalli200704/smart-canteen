-- Smart Canteen PostgreSQL Schema (Idempotent)

CREATE TABLE IF NOT EXISTS canteen_state (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  last_token INTEGER NOT NULL DEFAULT 100 CHECK (last_token >= 100)
);

INSERT INTO canteen_state (id, last_token)
VALUES (1, 100)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS menu_items (
  id VARCHAR(40) PRIMARY KEY,
  name VARCHAR(40) NOT NULL,
  price NUMERIC(10,2) NOT NULL CHECK (price > 0),
  emoji VARCHAR(16) NOT NULL DEFAULT '🍽️',
  category VARCHAR(20) NOT NULL DEFAULT 'Other',
  veg BOOLEAN NOT NULL DEFAULT TRUE,
  prep_minutes INTEGER NOT NULL DEFAULT 5 CHECK (prep_minutes >= 1),
  avail BOOLEAN NOT NULL DEFAULT TRUE,
  qty INTEGER NULL CHECK (qty IS NULL OR qty >= 0),
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS orders (
  id VARCHAR(40) PRIMARY KEY,
  order_key VARCHAR(64) NOT NULL,
  token VARCHAR(16) NOT NULL UNIQUE,
  customer VARCHAR(30) NOT NULL DEFAULT '',
  note VARCHAR(80) NOT NULL DEFAULT '',
  payment VARCHAR(10) NOT NULL CHECK (payment IN ('UPI', 'Cash', 'Card')),
  subtotal NUMERIC(10,2) NOT NULL,
  gst NUMERIC(10,2) NOT NULL,
  total NUMERIC(10,2) NOT NULL,
  uid VARCHAR(64) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL CHECK (status IN ('RECEIVED', 'PREPARING', 'READY', 'COMPLETED', 'CANCELLED')),
  ps VARCHAR(16) NOT NULL CHECK (ps IN ('NA', 'PENDING', 'SUBMITTED', 'PAID', 'REJECTED')),
  utr VARCHAR(12) NULL,
  rp VARCHAR(64) NULL,
  pay_id VARCHAR(64) NULL,
  time_ms BIGINT NOT NULL,
  qr_token_hash VARCHAR(64) NULL,
  otp_hash VARCHAR(64) NULL,
  otp_enc TEXT NULL,
  otp_expires_at BIGINT NULL,
  redeemed_at BIGINT NULL,
  redeemed_by VARCHAR(64) NULL
);

ALTER TABLE orders ADD COLUMN IF NOT EXISTS customer_phone VARCHAR(20) NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS qr_token_hash VARCHAR(64) NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS otp_hash VARCHAR(64) NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS otp_enc TEXT NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS otp_expires_at BIGINT NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS redeemed_at BIGINT NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS redeemed_by VARCHAR(64) NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_unique_utr
  ON orders (utr)
  WHERE utr IS NOT NULL AND utr <> '';

CREATE INDEX IF NOT EXISTS idx_orders_otp_hash
  ON orders (otp_hash)
  WHERE otp_hash IS NOT NULL AND otp_hash <> '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_qr_token_hash
  ON orders (qr_token_hash)
  WHERE qr_token_hash IS NOT NULL AND qr_token_hash <> '';

CREATE INDEX IF NOT EXISTS idx_orders_time_ms
  ON orders (time_ms ASC);

CREATE TABLE IF NOT EXISTS order_items (
  order_id VARCHAR(40) NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  line_no SMALLINT NOT NULL,
  item_id VARCHAR(40) NOT NULL,
  name VARCHAR(40) NOT NULL,
  price NUMERIC(10,2) NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 50),
  PRIMARY KEY (order_id, line_no)
);

ALTER TABLE orders ADD COLUMN IF NOT EXISTS canteen_id VARCHAR(64) DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_orders_canteen_id ON orders(canteen_id);

-- Multi-Tenant Platform Tables
CREATE TABLE IF NOT EXISTS canteens (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  contact_email VARCHAR(255),
  contact_phone VARCHAR(50),
  address TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE', 'ARCHIVED')),
  is_archived BOOLEAN NOT NULL DEFAULT FALSE,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);

INSERT INTO canteens (id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at)
VALUES ('default', 'Main Campus Canteen', 'canteen@smartcanteen.local', '9440004040', 'Campus Food Court, Block A', 'ACTIVE', FALSE, 1700000000000, 1700000000000)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(64) UNIQUE NOT NULL,
  email VARCHAR(255),
  name VARCHAR(100),
  phone VARCHAR(20),
  password_hash VARCHAR(255) NOT NULL,
  salt VARCHAR(64) NOT NULL,
  role VARCHAR(32) NOT NULL CHECK (role IN ('SUPER_ADMIN', 'CANTEEN_ADMIN', 'STAFF', 'STUDENT')),
  canteen_id VARCHAR(64) NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INVITED', 'INACTIVE')),
  activation_token VARCHAR(255) NULL,
  activation_expires_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS name VARCHAR(100);
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(20);
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('SUPER_ADMIN', 'CANTEEN_ADMIN', 'STAFF', 'STUDENT'));
CREATE INDEX IF NOT EXISTS idx_users_phone ON users(phone);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS password_reset_requests (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  canteen_id VARCHAR(64) NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'AUTHORIZED', 'USED', 'EXPIRED', 'REJECTED')),
  otp_hash VARCHAR(128) NULL,
  otp_expires_at BIGINT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  authorized_by VARCHAR(64) NULL,
  authorized_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pw_reset_user ON password_reset_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_pw_reset_status ON password_reset_requests(status);

CREATE TABLE IF NOT EXISTS audit_logs (
  id VARCHAR(64) PRIMARY KEY,
  canteen_id VARCHAR(64) NULL,
  actor_id VARCHAR(64) NULL,
  actor_role VARCHAR(32) NULL,
  action VARCHAR(64) NOT NULL,
  details JSONB NULL,
  ip VARCHAR(64) NULL,
  created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_canteen ON audit_logs(canteen_id);
