// PostgreSQL Storage Adapter for SmartCanteen
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const SCHEMA_FILE = path.join(__dirname, "schema.sql");

function httpErr(code, msg) {
  const e = new Error(msg);
  e.status = code;
  e.expose = true;
  return e;
}

function validateSchemaName(s) {
  const name = String(s || "public").trim();
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name)) {
    throw new Error("Invalid PG_SCHEMA name");
  }
  return name;
}

const OTP_EXPIRY_MINUTES = Math.max(1, Math.floor(Number(process.env.OTP_EXPIRY_MINUTES)) || 30);
const OTP_EXPIRY_MS = OTP_EXPIRY_MINUTES * 60 * 1000;

function getOtpSecret() {
  if (process.env.OTP_SECRET) return process.env.OTP_SECRET;
  const secretFile = path.join(__dirname, ".otp-secret");
  try {
    if (fs.existsSync(secretFile)) {
      const s = fs.readFileSync(secretFile, "utf8").trim();
      if (s) return s;
    }
    const newSec = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(secretFile, newSec, "utf8");
    return newSec;
  } catch (_) {
    return "smart-canteen-otp-secret-key-fallback";
  }
}
const OTP_SECRET = getOtpSecret();

function hashOtp(canteenId, otp) {
  const cleanOtp = String(otp || "").trim();
  const cleanCanteen = String(canteenId || "default").trim().toLowerCase();
  return crypto.createHmac("sha256", OTP_SECRET).update(`${cleanCanteen}::${cleanOtp}`).digest("hex");
}

function encryptOtp(otp, orderKey) {
  const key = crypto.createHash("sha256").update(`${orderKey}::${OTP_SECRET}`).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  let enc = cipher.update(String(otp), "utf8", "hex");
  enc += cipher.final("hex");
  const tag = cipher.getAuthTag().toString("hex");
  return `${iv.toString("hex")}:${tag}:${enc}`;
}

function decryptOtp(payload, orderKey) {
  if (!payload || typeof payload !== "string") return null;
  const parts = payload.split(":");
  if (parts.length !== 3) return null;
  const [ivHex, tagHex, encHex] = parts;
  try {
    const key = crypto.createHash("sha256").update(`${orderKey}::${OTP_SECRET}`).digest();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    let dec = decipher.update(encHex, "hex", "utf8");
    dec += decipher.final("utf8");
    return dec;
  } catch (_) {
    return null;
  }
}

function generateRandomOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

function getQrSecret() {
  if (process.env.QR_SECRET) return process.env.QR_SECRET;
  const secretFile = path.join(__dirname, ".qr-secret");
  try {
    if (fs.existsSync(secretFile)) {
      const s = fs.readFileSync(secretFile, "utf8").trim();
      if (s) return s;
    }
    const newSec = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(secretFile, newSec, "utf8");
    return newSec;
  } catch (_) {
    return "smart-canteen-qr-secret-key-fallback";
  }
}
const QR_SECRET = getQrSecret();

function computeQrToken(orderId, orderKey) {
  return crypto.createHmac("sha256", QR_SECRET).update(`${orderId}::${orderKey}`).digest("hex");
}

function hashQrToken(qrToken) {
  return crypto.createHash("sha256").update(String(qrToken || "").trim()).digest("hex");
}

const ROLES = {
  SUPER_ADMIN: "SUPER_ADMIN",
  CANTEEN_ADMIN: "CANTEEN_ADMIN",
  STAFF: "STAFF",
  STUDENT: "STUDENT"
};

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return { hash, salt };
}

function verifyPassword(password, hash, salt) {
  try {
    const calc = crypto.scryptSync(String(password), salt, 64).toString("hex");
    const bA = Buffer.from(calc, "hex");
    const bB = Buffer.from(hash, "hex");
    return bA.length === bB.length && crypto.timingSafeEqual(bA, bB);
  } catch (_) {
    return false;
  }
}

function createSessionToken(payload, secret = OTP_SECRET, ttlMs = 24 * 3600 * 1000) {
  const exp = Date.now() + ttlMs;
  const data = { ...payload, exp };
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(data)).toString("base64url");
  const s = crypto.createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${s}`;
}

function verifySessionToken(tok, secret = OTP_SECRET) {
  if (!tok || typeof tok !== "string") return null;
  const parts = tok.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  const expectedSig = crypto.createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  const bA = Buffer.from(s);
  const bB = Buffer.from(expectedSig);
  if (bA.length !== bB.length || !crypto.timingSafeEqual(bA, bB)) return null;
  try {
    const data = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (data.exp && Date.now() > data.exp) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function mapMenuRow(r) {
  return {
    id: String(r.id),
    name: String(r.name),
    price: Number(r.price),
    e: String(r.emoji),
    cat: String(r.category),
    veg: Boolean(r.veg),
    prep: Number(r.prep_minutes),
    avail: Boolean(r.avail),
    qty: r.qty === null || r.qty === undefined ? null : Number(r.qty)
  };
}

function mapOrderRow(r, items) {
  const o = {
    id: String(r.id),
    key: String(r.order_key),
    token: String(r.token),
    customer: String(r.customer || ""),
    note: String(r.note || ""),
    payment: String(r.payment),
    items: items.map((it) => ({
      id: String(it.item_id),
      name: String(it.name),
      price: Number(it.price),
      quantity: Number(it.quantity)
    })),
    subtotal: Number(r.subtotal),
    gst: Number(r.gst),
    total: Number(r.total),
    uid: String(r.uid || ""),
    status: String(r.status),
    ps: String(r.ps),
    time: Number(r.time_ms)
  };
  if (r.customer_phone !== null && r.customer_phone !== undefined && r.customer_phone !== "") o.phone = String(r.customer_phone);
  if (r.utr !== null && r.utr !== undefined) o.utr = String(r.utr);
  if (r.rp !== null && r.rp !== undefined && r.rp !== "") o.rp = String(r.rp);
  if (r.pay_id !== null && r.pay_id !== undefined && r.pay_id !== "") o.payId = String(r.pay_id);
  if (r.redeemed_at !== null && r.redeemed_at !== undefined) o.redeemed_at = Number(r.redeemed_at);
  if (r.redeemed_by !== null && r.redeemed_by !== undefined && r.redeemed_by !== "") o.redeemed_by = String(r.redeemed_by);
  if (r.otp_expires_at !== null && r.otp_expires_at !== undefined) o.otp_expires_at = Number(r.otp_expires_at);
  return o;
}

function createPgStore(options = {}) {
  const schema = validateSchemaName(options.schema || process.env.PG_SCHEMA || "public");
  const connStr = options.connectionString || process.env.DATABASE_URL || "";
  const sslEnv = String(options.ssl ?? process.env.DATABASE_SSL ?? "").toLowerCase();
  const urlHasSsl = /sslmode=require|sslmode=no-verify|ssl=true/i.test(connStr);
  const useSsl = sslEnv === "true" || sslEnv === "1" || sslEnv === "require" || (sslEnv !== "false" && sslEnv !== "disable" && urlHasSsl);

  const isPglite = Boolean(
    options.pglite ||
    process.env.PGLITE_DATA_DIR ||
    connStr.startsWith("pglite:") ||
    connStr.startsWith("memory:")
  );

  let pool = null;
  if (!isPglite) {
    const poolConfig = {
      max: Number(options.max || process.env.PG_POOL_MAX) || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000
    };
    if (connStr) poolConfig.connectionString = connStr;
    if (useSsl) {
      poolConfig.ssl = { rejectUnauthorized: sslEnv === "verify-full" };
    } else if (sslEnv === "false" || sslEnv === "disable") {
      poolConfig.ssl = false;
    }
    pool = options.pool || new Pool(poolConfig);
    pool.on("error", () => {});
  }

  let pgliteInstance = options.pglite || null;
  async function getPglite() {
    if (!pgliteInstance) {
      const { PGlite } = require("@electric-sql/pglite");
      let dataDir = undefined;
      if (process.env.PGLITE_DATA_DIR) dataDir = path.resolve(process.env.PGLITE_DATA_DIR);
      else if (connStr.startsWith("pglite://")) dataDir = path.resolve(connStr.slice(9));
      else if (connStr.startsWith("pglite:")) dataDir = path.resolve(connStr.slice(7));
      pgliteInstance = await PGlite.create(dataDir ? { dataDir } : {});
    }
    return pgliteInstance;
  }

  const reservedStock = new Map();
  const getReserved = (id) => reservedStock.get(id) || 0;
  const reserveItems = (want) => {
    for (const [id, q] of want) reservedStock.set(id, getReserved(id) + q);
  };
  const releaseItems = (want) => {
    for (const [id, q] of want) {
      const n = getReserved(id) - q;
      if (n > 0) reservedStock.set(id, n);
      else reservedStock.delete(id);
    }
  };

  let unavailableForTest = false;
  function setUnavailableForTest(v) {
    unavailableForTest = !!v;
  }

  async function withClient(fn, isWrite = false) {
    if (unavailableForTest) {
      throw httpErr(isWrite ? 500 : 503, isWrite ? "Unable to save changes. Please try again." : "Database is temporarily unavailable. Please try again.");
    }
    let poolClient = null;
    let client = null;
    try {
      if (isPglite) {
        client = await getPglite();
      } else {
        poolClient = await pool.connect();
        client = poolClient;
      }
    } catch (e) {
      throw httpErr(isWrite ? 500 : 503, isWrite ? "Unable to save changes. Please try again." : "Database is temporarily unavailable. Please try again.");
    }
    try {
      const baseSchema = validateSchemaName(process.env.PG_SCHEMA || "public");
      if (schema !== "public") {
        await client.query(`SET search_path TO "${schema}", "${baseSchema}", public`);
      }
      return await fn(client);
    } catch (e) {
      if (process.env.DEBUG_PG) console.error("DEBUG_PG error:", e);
      if (e && e.expose) throw e;
      if (e && e.code === "23505" && String(e.constraint || "").includes("utr")) {
        throw httpErr(409, "That UTR was already used on another order");
      }
      throw httpErr(isWrite ? 500 : 503, isWrite ? "Unable to save changes. Please try again." : "Database is temporarily unavailable. Please try again.");
    } finally {
      if (poolClient) poolClient.release();
    }
  }

  async function withTx(fn) {
    return withClient(async (client) => {
      await client.query("BEGIN");
      try {
        const res = await fn(client);
        await client.query("COMMIT");
        return res;
      } catch (e) {
        try { await client.query("ROLLBACK"); } catch (_) {}
        throw e;
      }
    }, true);
  }

  async function seedPlatformAuth(client) {
    try {
      await client.query(
        `INSERT INTO canteens (id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at)
         VALUES ('default', 'Main Campus Canteen', 'canteen@smartcanteen.local', '9440004040', 'Campus Food Court, Block A', 'ACTIVE', FALSE, 1700000000000, 1700000000000)
         ON CONFLICT (id) DO NOTHING`
      );

      const { rows: superRows } = await client.query("SELECT id FROM users WHERE username = 'superadmin'");
      if (superRows.length === 0) {
        const superPass = process.env.SUPER_ADMIN_PASSWORD || "Admin@123456";
        const { hash, salt } = hashPassword(superPass);
        await client.query(
          `INSERT INTO users (id, username, email, password_hash, salt, role, canteen_id, status, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (username) DO NOTHING`,
          ["u-superadmin", "superadmin", "admin@smartcanteen.local", hash, salt, "SUPER_ADMIN", null, "ACTIVE", Date.now(), Date.now()]
        );
      }

      const { rows: adminRows } = await client.query("SELECT id FROM users WHERE username = 'admin_default'");
      if (adminRows.length === 0) {
        const adminPass = process.env.CANTEEN_ADMIN_PASSWORD || "Canteen@123456";
        const { hash, salt } = hashPassword(adminPass);
        await client.query(
          `INSERT INTO users (id, username, email, password_hash, salt, role, canteen_id, status, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (username) DO NOTHING`,
          ["u-admin-default", "admin_default", "canteen@smartcanteen.local", hash, salt, "CANTEEN_ADMIN", "default", "ACTIVE", Date.now(), Date.now()]
        );
      }

      await client.query("UPDATE orders SET canteen_id = 'default' WHERE canteen_id IS NULL OR canteen_id = ''");
    } catch (_) {}
  }

  async function initSchema(defaultMenu = [], seedIfEmpty = true) {
    const ddl = fs.readFileSync(SCHEMA_FILE, "utf8");
    return withTx(async (client) => {
      const baseSchema = validateSchemaName(process.env.PG_SCHEMA || "public");
      if (schema !== "public") {
        await client.query(`CREATE SCHEMA IF NOT EXISTS "${schema}"`);
        await client.query(`SET search_path TO "${schema}", "${baseSchema}", public`);
      }
      if (typeof client.exec === "function") {
        await client.exec(ddl);
      } else {
        await client.query(ddl);
      }
      if (seedIfEmpty && Array.isArray(defaultMenu) && defaultMenu.length > 0) {
        const { rows: mCount } = await client.query("SELECT COUNT(*)::int AS cnt FROM menu_items");
        const { rows: oCount } = await client.query("SELECT COUNT(*)::int AS cnt FROM orders");
        if (mCount[0].cnt === 0 && oCount[0].cnt === 0) {
          for (let idx = 0; idx < defaultMenu.length; idx++) {
            const m = defaultMenu[idx];
            await client.query(
              `INSERT INTO menu_items (id, name, price, emoji, category, veg, prep_minutes, avail, qty, sort_order)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
               ON CONFLICT (id) DO NOTHING`,
              [m.id, m.name, m.price, m.e || "🍽️", m.cat || "Other", !!m.veg, Number(m.prep) || 5, m.avail !== false, m.qty == null ? null : Number(m.qty), idx]
            );
          }
        }
      }
      await seedPlatformAuth(client);
    });
  }

  async function queryFullState(client) {
    const { rows: menuRows } = await client.query(
      "SELECT id, name, price, emoji, category, veg, prep_minutes, avail, qty FROM menu_items ORDER BY sort_order ASC, id ASC"
    );
    const { rows: orderRows } = await client.query(
      "SELECT id, order_key, token, customer, customer_phone, note, payment, subtotal, gst, total, uid, status, ps, utr, rp, pay_id, time_ms, otp_expires_at, redeemed_at, redeemed_by FROM orders ORDER BY time_ms ASC, id ASC"
    );
    const { rows: itemRows } = await client.query(
      "SELECT order_id, line_no, item_id, name, price, quantity FROM order_items ORDER BY order_id ASC, line_no ASC"
    );
    const { rows: stateRows } = await client.query(
      "SELECT last_token FROM canteen_state WHERE id = 1"
    );

    const itemsByOrder = new Map();
    for (const r of itemRows) {
      const oid = String(r.order_id);
      if (!itemsByOrder.has(oid)) itemsByOrder.set(oid, []);
      itemsByOrder.get(oid).push(r);
    }

    const menu = menuRows.map(mapMenuRow);
    const orders = orderRows.map((r) => mapOrderRow(r, itemsByOrder.get(String(r.id)) || []));
    const maxFromOrders = orders.reduce((a, o) => {
      const n = parseInt(String(o.token || "").replace(/^\D+/, ""), 10);
      return Number.isFinite(n) ? Math.max(a, n) : a;
    }, 100);
    const storedTok = stateRows.length ? Number(stateRows[0].last_token) || 100 : 100;
    const lastToken = Math.max(100, storedTok, maxFromOrders);

    return { orders, menu, lastToken };
  }

  async function getState() {
    return withClient((client) => queryFullState(client), false);
  }

  const r2 = (v) => Math.round(v * 100) / 100;
  const soldOut = (m) => !m.avail || (m.qty != null && m.qty <= 0);
  const str = (v, n) => String(v == null ? "" : v).trim().slice(0, n);

  async function createOrder(b, { PAYS, GST, CARD, rzp }) {
    if (!PAYS.includes(b.payment)) throw httpErr(400, "Bad payment method");
    if (!Array.isArray(b.items) || !b.items.length || b.items.length > 30) throw httpErr(400, "Cart is empty");

    const want = new Map();
    for (const it of b.items) {
      const q = Math.floor(Number(it.quantity));
      if (!(q >= 1 && q <= 50)) throw httpErr(400, "Bad quantity");
      want.set(String(it.id), (want.get(String(it.id)) || 0) + q);
    }
    const sortedIds = [...want.keys()].sort();

    // If Card payment with Razorpay enabled: validate stock first, reserve in-memory, call Razorpay outside DB tx, then commit atomically
    let rp = "";
    if (b.payment === "Card" && CARD) {
      const preflight = await withClient(async (client) => {
        const { rows } = await client.query(
          "SELECT id, name, price, avail, qty FROM menu_items WHERE id = ANY($1::varchar[])",
          [sortedIds]
        );
        const byId = new Map(rows.map((r) => [String(r.id), { ...r, price: Number(r.price), qty: r.qty == null ? null : Number(r.qty) }]));
        const list = [];
        for (const [id, q] of want) {
          const m = byId.get(id);
          if (!m || soldOut(m) || (m.qty != null && q + getReserved(id) > m.qty)) {
            throw httpErr(409, `Sorry, ${m ? m.name : "an item"} is not available in that quantity.`);
          }
          list.push({ id: m.id, name: m.name, price: m.price, quantity: q });
        }
        const sub = r2(list.reduce((s, i) => s + i.price * i.quantity, 0));
        const gst = r2(sub * GST);
        return { total: r2(sub + gst) };
      }, true);

      reserveItems(want);
      try {
        const rzpOrder = await rzp("POST", "/v1/orders", {
          amount: Math.round(preflight.total * 100),
          currency: "INR",
          receipt: crypto.randomBytes(6).toString("hex")
        });
        rp = rzpOrder.id;
      } catch (e) {
        throw httpErr(502, "Card payment is unavailable right now. Please use UPI or Cash.");
      } finally {
        releaseItems(want);
      }
    }

    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT id, name, price, avail, qty FROM menu_items WHERE id = ANY($1::varchar[]) ORDER BY id FOR UPDATE",
        [sortedIds]
      );
      const byId = new Map(rows.map((r) => [String(r.id), { ...r, price: Number(r.price), qty: r.qty == null ? null : Number(r.qty) }]));
      const items = [];
      for (const [id, q] of want) {
        const m = byId.get(id);
        if (!m || soldOut(m) || (m.qty != null && q + getReserved(id) > m.qty)) {
          throw httpErr(409, `Sorry, ${m ? m.name : "an item"} is not available in that quantity.`);
        }
        items.push({ id: String(m.id), name: String(m.name), price: Number(m.price), quantity: q });
      }

      for (const i of items) {
        const m = byId.get(i.id);
        if (m.qty != null) {
          const nextQty = Math.max(0, m.qty - i.quantity);
          const nextAvail = nextQty <= 0 ? false : Boolean(m.avail);
          await client.query(
            "UPDATE menu_items SET qty = $2, avail = $3 WHERE id = $1",
            [i.id, nextQty, nextAvail]
          );
        }
      }

      const { rows: tokRows } = await client.query(
        `UPDATE canteen_state
         SET last_token = GREATEST(
           last_token + 1,
           COALESCE((SELECT MAX(NULLIF(regexp_replace(token, '^\\D+', ''), '')::int) FROM orders), 100) + 1
         )
         WHERE id = 1
         RETURNING last_token`
      );
      const tokNum = Number(tokRows[0].last_token);
      const custPhone = str(b.phone || b.customer_phone, 20) || null;
      const o = {
        id: crypto.randomBytes(8).toString("hex"),
        key: crypto.randomBytes(16).toString("hex"),
        token: "A" + tokNum,
        customer: str(b.customer, 30),
        note: str(b.note, 80),
        payment: b.payment,
        items,
        subtotal: r2(items.reduce((s, i) => s + i.price * i.quantity, 0)),
        gst: 0,
        total: 0,
        uid: str(b.uid, 64) || "",
        status: "RECEIVED",
        ps: b.payment === "UPI" || rp ? "PENDING" : "NA",
        time: Date.now()
      };
      if (custPhone) o.phone = custPhone;
      o.gst = r2(o.subtotal * GST);
      o.total = r2(o.subtotal + o.gst);
      if (rp) o.rp = rp;

      // Generate collision-free 6-digit OTP within active orders of this canteen schema
      const { rows: activeRows } = await client.query(
        "SELECT otp_hash FROM orders WHERE status NOT IN ('CANCELLED', 'COMPLETED') AND otp_hash IS NOT NULL"
      );
      const activeHashes = new Set(activeRows.map((r) => r.otp_hash));
      let otp = "", otpHash = "";
      for (let attempts = 0; attempts < 30; attempts++) {
        const candidate = generateRandomOtp();
        const candidateHash = hashOtp(schema, candidate);
        if (!activeHashes.has(candidateHash)) {
          otp = candidate;
          otpHash = candidateHash;
          break;
        }
      }
      if (!otp) {
        otp = generateRandomOtp();
        otpHash = hashOtp(schema, otp);
      }
      const otpEnc = encryptOtp(otp, o.key);
      o.otp = otp; // Returned to student in create response
      o.otp_expires_at = null;

      const canteenIdVal = schema === "public" ? "default" : (schema.replace(/^canteen_/, "") || "default");
      await client.query(
        `INSERT INTO orders (id, order_key, token, customer, customer_phone, note, payment, subtotal, gst, total, uid, status, ps, utr, rp, pay_id, time_ms, otp_hash, otp_enc, otp_expires_at, canteen_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)`,
        [o.id, o.key, o.token, o.customer, custPhone, o.note, o.payment, o.subtotal, o.gst, o.total, o.uid, o.status, o.ps, null, rp || null, null, o.time, otpHash, otpEnc, null, canteenIdVal]
      );

      for (let idx = 0; idx < o.items.length; idx++) {
        const it = o.items[idx];
        await client.query(
          `INSERT INTO order_items (order_id, line_no, item_id, name, price, quantity)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [o.id, idx, it.id, it.name, it.price, it.quantity]
        );
      }

      const state = await queryFullState(client);
      return { order: o, state };
    });
  }

  async function verifyCardPayment(orderId, orderKey, b, { CARD, KEY_SECRET }) {
    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, rp, status FROM orders WHERE id = $1 FOR UPDATE",
        [orderId]
      );
      const o = rows[0];
      if (!CARD || !o || !o.rp || orderKey !== o.order_key) {
        throw httpErr(401, "Not allowed");
      }
      const pid = str(b.razorpay_payment_id, 40);
      const got = str(b.razorpay_signature, 100);
      const exp = crypto.createHmac("sha256", KEY_SECRET).update(o.rp + "|" + pid).digest("hex");
      if (exp.length !== got.length || !crypto.timingSafeEqual(Buffer.from(exp), Buffer.from(got))) {
        throw httpErr(400, "Payment could not be verified");
      }
      if (o.status === "CANCELLED") {
        throw httpErr(409, "This order was cancelled. Please ask staff for a refund.");
      }
      await client.query("UPDATE orders SET ps = 'PAID', pay_id = $2 WHERE id = $1", [orderId, pid]);
      const state = await queryFullState(client);
      return { state };
    });
  }

  async function patchOrder(orderId, b, { staff, orderKey, STATUSES, staffId = "staff" } = {}) {
    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, token, customer, note, payment, status, ps, utr, rp, otp_hash, otp_expires_at, redeemed_at, redeemed_by FROM orders WHERE id = $1 FOR UPDATE",
        [orderId]
      );
      const o = rows[0];
      if (!o) throw httpErr(404, "Order not found");

      const owner = Boolean(orderKey && orderKey === o.order_key);
      const prevStatus = String(o.status);
      let nextStatus = prevStatus;
      let nextPs = String(o.ps);
      let nextUtr = o.utr;
      let nextRedeemedAt = o.redeemed_at ? Number(o.redeemed_at) : null;
      let nextRedeemedBy = o.redeemed_by ? String(o.redeemed_by) : null;

      if (staff) {
        if (b.status !== undefined) {
          if (!STATUSES.includes(b.status)) throw httpErr(400, "Bad status");
          if (b.status === "COMPLETED") {
            const rawOtp = String(b.otp || "").trim();
            if (!rawOtp) {
              throw httpErr(400, "OTP verification is mandatory to complete an order. Please provide the 6-digit pickup OTP.");
            }
            if (!/^\d{6}$/.test(rawOtp)) {
              throw httpErr(400, "Enter a valid 6-digit numeric OTP");
            }
            if (o.status === "CANCELLED") {
              throw httpErr(400, `Order ${o.token} was CANCELLED. Do not hand over food.`);
            }
            if (o.status === "COMPLETED" || o.redeemed_at) {
              const timeStr = o.redeemed_at ? new Date(Number(o.redeemed_at)).toLocaleTimeString() : "";
              throw httpErr(409, `Order ${o.token} was already handed over and completed${timeStr ? " at " + timeStr : ""}.`);
            }
            if (o.status !== "READY") {
              throw httpErr(400, `Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`);
            }
            if (o.otp_expires_at && Date.now() > Number(o.otp_expires_at)) {
              throw httpErr(400, `Order ${o.token} OTP has expired. Please contact the canteen manager.`);
            }
            const targetHash = hashOtp(schema, rawOtp);
            const hashBufA = Buffer.from(targetHash, "hex");
            const hashBufB = Buffer.from(o.otp_hash || "", "hex");
            if (!o.otp_hash || hashBufA.length !== hashBufB.length || !crypto.timingSafeEqual(hashBufA, hashBufB)) {
              throw httpErr(404, "Invalid or expired OTP");
            }
            nextStatus = "COMPLETED";
            nextRedeemedAt = Date.now();
            nextRedeemedBy = String(staffId || "staff").slice(0, 64);
          } else {
            nextStatus = b.status;
          }
        }
        if (b.ps !== undefined) {
          if (!["PENDING", "SUBMITTED", "PAID", "REJECTED"].includes(b.ps)) throw httpErr(400, "Bad payment status");
          nextPs = b.ps;
        }
        if (b.utr !== undefined) {
          nextUtr = str(b.utr, 12);
        }
      } else if (owner) {
        const payOpen = (o.payment === "UPI" || !!o.rp) && (o.ps === "PENDING" || o.ps === "REJECTED") && o.status !== "CANCELLED";
        const cxOpen = payOpen && o.status === "RECEIVED";
        if (b.ps === "SUBMITTED") {
          const v = str(b.utr, 12);
          if (!payOpen || !/^\d{12}$/.test(v)) throw httpErr(400, "Enter the 12-digit UTR");
          const { rows: dup } = await client.query(
            "SELECT 1 FROM orders WHERE id <> $1 AND utr = $2 LIMIT 1",
            [orderId, v]
          );
          if (dup.length > 0) throw httpErr(409, "That UTR was already used on another order");
          nextPs = "SUBMITTED";
          nextUtr = v;
        } else if (b.status === "CANCELLED") {
          if (!cxOpen) throw httpErr(403, "This order can no longer be cancelled here");
          nextStatus = "CANCELLED";
        } else {
          throw httpErr(403, "Not allowed");
        }
      } else {
        throw httpErr(401, "Staff authentication required. Please log in again.");
      }

      if (nextStatus === "CANCELLED" && prevStatus !== "CANCELLED" && prevStatus !== "COMPLETED") {
        const { rows: items } = await client.query(
          "SELECT item_id, quantity FROM order_items WHERE order_id = $1 ORDER BY item_id ASC",
          [orderId]
        );
        for (const it of items) {
          await client.query(
            "UPDATE menu_items SET qty = qty + $2, avail = TRUE WHERE id = $1 AND qty IS NOT NULL",
            [it.item_id, Number(it.quantity)]
          );
        }
      }

      let nextExpiry = o.otp_expires_at ? Number(o.otp_expires_at) : null;
      if (nextStatus === "READY" && !nextExpiry) {
        nextExpiry = Date.now() + OTP_EXPIRY_MS;
      }

      await client.query(
        "UPDATE orders SET status = $2, ps = $3, utr = $4, otp_expires_at = $5, redeemed_at = $6, redeemed_by = $7 WHERE id = $1",
        [orderId, nextStatus, nextPs, nextUtr, nextExpiry, nextRedeemedAt, nextRedeemedBy]
      );

      const state = await queryFullState(client);
      return { state };
    });
  }

  async function getOrderOtp(orderId, orderKey) {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, token, customer, payment, subtotal, gst, total, status, ps, otp_enc, otp_expires_at, redeemed_at FROM orders WHERE id = $1",
        [orderId]
      );
      if (!rows.length || rows[0].order_key !== orderKey) {
        throw httpErr(401, "Not allowed: invalid order key");
      }
      const o = rows[0];
      const otp = decryptOtp(o.otp_enc, o.order_key);
      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [orderId]
      );
      return {
        ok: true,
        otp,
        token: String(o.token),
        status: String(o.status),
        total: Number(o.total),
        customer: String(o.customer || ""),
        payment: String(o.payment),
        ps: String(o.ps),
        expires_at: o.otp_expires_at ? Number(o.otp_expires_at) : null,
        redeemed_at: o.redeemed_at ? Number(o.redeemed_at) : null,
        items: itemRows.map((it) => ({
          id: String(it.item_id),
          name: String(it.name),
          price: Number(it.price),
          quantity: Number(it.quantity)
        }))
      };
    }, false);
  }

  async function verifyOtpOrder(otp) {
    const cleanOtp = String(otp || "").trim();
    if (!/^\d{6}$/.test(cleanOtp)) {
      throw httpErr(400, "Enter a valid 6-digit numeric OTP");
    }
    const targetHash = hashOtp(schema, cleanOtp);
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, otp_hash, otp_expires_at, redeemed_at, redeemed_by FROM orders WHERE otp_hash = $1",
        [targetHash]
      );
      if (!rows.length) {
        throw httpErr(404, "Invalid or expired OTP");
      }
      const o = rows[0];
      const hashBufA = Buffer.from(hashOtp(schema, cleanOtp), "hex");
      const hashBufB = Buffer.from(o.otp_hash, "hex");
      if (hashBufA.length !== hashBufB.length || !crypto.timingSafeEqual(hashBufA, hashBufB)) {
        throw httpErr(404, "Invalid or expired OTP");
      }
      if (o.status === "CANCELLED") {
        throw httpErr(400, `Order ${o.token} was CANCELLED. Do not hand over food.`);
      }
      if (o.status === "COMPLETED" || o.redeemed_at) {
        const timeStr = o.redeemed_at ? new Date(Number(o.redeemed_at)).toLocaleTimeString() : "";
        throw httpErr(409, `Order ${o.token} was already handed over and completed${timeStr ? " at " + timeStr : ""}.`);
      }
      if (o.status !== "READY") {
        throw httpErr(400, `Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`);
      }
      if (o.otp_expires_at && Date.now() > Number(o.otp_expires_at)) {
        throw httpErr(400, `Order ${o.token} OTP has expired. Please contact the canteen manager.`);
      }

      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [o.id]
      );
      return {
        ok: true,
        valid: true,
        order: {
          id: String(o.id),
          token: String(o.token),
          customer: String(o.customer || ""),
          note: String(o.note || ""),
          payment: String(o.payment),
          subtotal: Number(o.subtotal),
          gst: Number(o.gst),
          total: Number(o.total),
          status: String(o.status),
          ps: String(o.ps),
          time: Number(o.time_ms),
          expires_at: o.otp_expires_at ? Number(o.otp_expires_at) : null,
          items: itemRows.map((it) => ({
            id: String(it.item_id),
            name: String(it.name),
            price: Number(it.price),
            quantity: Number(it.quantity)
          }))
        }
      };
    }, false);
  }

  async function redeemOtpOrder(otp, { staffId = "staff" } = {}) {
    const cleanOtp = String(otp || "").trim();
    if (!/^\d{6}$/.test(cleanOtp)) {
      throw httpErr(400, "Enter a valid 6-digit numeric OTP");
    }
    const targetHash = hashOtp(schema, cleanOtp);
    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, otp_hash, otp_expires_at, redeemed_at, redeemed_by FROM orders WHERE otp_hash = $1 FOR UPDATE",
        [targetHash]
      );
      if (!rows.length) {
        throw httpErr(404, "Invalid or expired OTP");
      }
      const o = rows[0];
      const hashBufA = Buffer.from(hashOtp(schema, cleanOtp), "hex");
      const hashBufB = Buffer.from(o.otp_hash, "hex");
      if (hashBufA.length !== hashBufB.length || !crypto.timingSafeEqual(hashBufA, hashBufB)) {
        throw httpErr(404, "Invalid or expired OTP");
      }
      if (o.status === "CANCELLED") {
        throw httpErr(400, `Order ${o.token} was CANCELLED. Do not hand over food.`);
      }
      if (o.status === "COMPLETED" || o.redeemed_at) {
        const timeStr = o.redeemed_at ? new Date(Number(o.redeemed_at)).toLocaleTimeString() : "";
        throw httpErr(409, `Order ${o.token} was already handed over and completed${timeStr ? " at " + timeStr : ""}.`);
      }
      if (o.status !== "READY") {
        throw httpErr(400, `Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`);
      }
      if (o.otp_expires_at && Date.now() > Number(o.otp_expires_at)) {
        throw httpErr(400, `Order ${o.token} OTP has expired. Please contact the canteen manager.`);
      }

      const now = Date.now();
      const cleanStaff = String(staffId || "staff").slice(0, 64);
      const { rowCount } = await client.query(
        "UPDATE orders SET status = 'COMPLETED', redeemed_at = $2, redeemed_by = $3 WHERE id = $1 AND status = 'READY' AND redeemed_at IS NULL",
        [o.id, now, cleanStaff]
      );
      if (rowCount === 0) {
        throw httpErr(409, `Order ${o.token} was already handed over and completed.`);
      }

      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [o.id]
      );
      const updatedOrder = {
        id: String(o.id),
        token: String(o.token),
        customer: String(o.customer || ""),
        note: String(o.note || ""),
        payment: String(o.payment),
        subtotal: Number(o.subtotal),
        gst: Number(o.gst),
        total: Number(o.total),
        status: "COMPLETED",
        ps: String(o.ps),
        time: Number(o.time_ms),
        redeemed_at: now,
        redeemed_by: cleanStaff,
        items: itemRows.map((it) => ({
          id: String(it.item_id),
          name: String(it.name),
          price: Number(it.price),
          quantity: Number(it.quantity)
        }))
      };

      const state = await queryFullState(client);
      return { order: updatedOrder, state };
    });
  }

  async function getOrderQr(orderId, orderKey) {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, order_key, token, customer, payment, subtotal, gst, total, status, ps, redeemed_at FROM orders WHERE id = $1",
        [orderId]
      );
      if (!rows.length || rows[0].order_key !== orderKey) {
        throw httpErr(401, "Not allowed: invalid order key");
      }
      const o = rows[0];
      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [orderId]
      );
      const qrToken = computeQrToken(o.id, o.order_key);
      return {
        ok: true,
        qrToken,
        token: String(o.token),
        status: String(o.status),
        total: Number(o.total),
        customer: String(o.customer || ""),
        payment: String(o.payment),
        ps: String(o.ps),
        redeemed_at: o.redeemed_at ? Number(o.redeemed_at) : null,
        items: itemRows.map((it) => ({
          id: String(it.item_id),
          name: String(it.name),
          price: Number(it.price),
          quantity: Number(it.quantity)
        }))
      };
    }, false);
  }

  async function verifyQrOrder(qrToken) {
    const cleanToken = String(qrToken || "").trim();
    if (!cleanToken) {
      throw httpErr(400, "QR verification token required");
    }
    const tokenHash = hashQrToken(cleanToken);
    return withClient(async (client) => {
      let { rows } = await client.query(
        "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, redeemed_at, redeemed_by FROM orders WHERE qr_token_hash = $1",
        [tokenHash]
      );
      if (!rows.length) {
        const { rows: allOrders } = await client.query(
          "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, redeemed_at, redeemed_by FROM orders"
        );
        const match = allOrders.find((o) => computeQrToken(o.id, o.order_key) === cleanToken);
        if (match) {
          rows = [match];
          try {
            await client.query("UPDATE orders SET qr_token_hash = $1 WHERE id = $2", [tokenHash, match.id]);
          } catch (_) {}
        }
      }
      if (!rows.length) {
        throw httpErr(404, "Invalid QR code or order not found");
      }
      const o = rows[0];
      if (o.status === "CANCELLED") {
        throw httpErr(400, `Order ${o.token} was CANCELLED. Do not hand over food.`);
      }
      if (o.status === "COMPLETED" || o.redeemed_at) {
        const timeStr = o.redeemed_at ? new Date(Number(o.redeemed_at)).toLocaleTimeString() : "";
        throw httpErr(409, `Order ${o.token} was already handed over and completed${timeStr ? " at " + timeStr : ""}.`);
      }
      if (o.status !== "READY") {
        throw httpErr(400, `Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`);
      }
      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [o.id]
      );
      return {
        ok: true,
        valid: true,
        order: {
          id: String(o.id),
          token: String(o.token),
          customer: String(o.customer || ""),
          note: String(o.note || ""),
          payment: String(o.payment),
          subtotal: Number(o.subtotal),
          gst: Number(o.gst),
          total: Number(o.total),
          status: String(o.status),
          ps: String(o.ps),
          time: Number(o.time_ms),
          qrToken: cleanToken,
          items: itemRows.map((it) => ({
            id: String(it.item_id),
            name: String(it.name),
            price: Number(it.price),
            quantity: Number(it.quantity)
          }))
        }
      };
    }, false);
  }

  async function redeemQrOrder(qrToken, { staffId = "staff" } = {}) {
    const cleanToken = String(qrToken || "").trim();
    if (!cleanToken) {
      throw httpErr(400, "QR verification token required");
    }
    const tokenHash = hashQrToken(cleanToken);
    return withTx(async (client) => {
      let { rows } = await client.query(
        "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, redeemed_at, redeemed_by FROM orders WHERE qr_token_hash = $1 FOR UPDATE",
        [tokenHash]
      );
      if (!rows.length) {
        const { rows: allOrders } = await client.query(
          "SELECT id, order_key, token, customer, note, payment, subtotal, gst, total, status, ps, time_ms, redeemed_at, redeemed_by FROM orders FOR UPDATE"
        );
        const match = allOrders.find((o) => computeQrToken(o.id, o.order_key) === cleanToken);
        if (match) rows = [match];
      }
      if (!rows.length) {
        throw httpErr(404, "Invalid QR code or order not found");
      }
      const o = rows[0];
      if (o.status === "CANCELLED") {
        throw httpErr(400, `Order ${o.token} was CANCELLED. Do not hand over food.`);
      }
      if (o.status === "COMPLETED" || o.redeemed_at) {
        const timeStr = o.redeemed_at ? new Date(Number(o.redeemed_at)).toLocaleTimeString() : "";
        throw httpErr(409, `Order ${o.token} was already handed over and completed${timeStr ? " at " + timeStr : ""}.`);
      }
      if (o.status !== "READY") {
        throw httpErr(400, `Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`);
      }

      const now = Date.now();
      const cleanStaff = String(staffId || "staff").slice(0, 64);
      const { rowCount } = await client.query(
        "UPDATE orders SET status = 'COMPLETED', redeemed_at = $2, redeemed_by = $3, qr_token_hash = $4 WHERE id = $1 AND status = 'READY' AND redeemed_at IS NULL",
        [o.id, now, cleanStaff, tokenHash]
      );
      if (rowCount === 0) {
        throw httpErr(409, `Order ${o.token} was already handed over and completed.`);
      }

      const { rows: itemRows } = await client.query(
        "SELECT item_id, name, price, quantity FROM order_items WHERE order_id = $1 ORDER BY line_no ASC",
        [o.id]
      );
      const updatedOrder = {
        id: String(o.id),
        token: String(o.token),
        customer: String(o.customer || ""),
        note: String(o.note || ""),
        payment: String(o.payment),
        subtotal: Number(o.subtotal),
        gst: Number(o.gst),
        total: Number(o.total),
        status: "COMPLETED",
        ps: String(o.ps),
        time: Number(o.time_ms),
        redeemed_at: now,
        redeemed_by: cleanStaff,
        items: itemRows.map((it) => ({
          id: String(it.item_id),
          name: String(it.name),
          price: Number(it.price),
          quantity: Number(it.quantity)
        }))
      };

      const state = await queryFullState(client);
      return { order: updatedOrder, state };
    });
  }

  async function putMenuItem(id, it) {
    return withTx(async (client) => {
      await client.query(
        `INSERT INTO menu_items (id, name, price, emoji, category, veg, prep_minutes, avail, qty, sort_order)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, COALESCE((SELECT MAX(sort_order) + 1 FROM menu_items), 1))
         ON CONFLICT (id) DO UPDATE SET
           name = EXCLUDED.name,
           price = EXCLUDED.price,
           emoji = EXCLUDED.emoji,
           category = EXCLUDED.category,
           veg = EXCLUDED.veg,
           prep_minutes = EXCLUDED.prep_minutes,
           avail = EXCLUDED.avail,
           qty = EXCLUDED.qty`,
        [id, it.name, it.price, it.e, it.cat, it.veg, it.prep, it.avail, it.qty]
      );
      const state = await queryFullState(client);
      return { item: it, state };
    });
  }

  async function patchMenuItem(id, b) {
    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT id, name, price, emoji, category, veg, prep_minutes, avail, qty FROM menu_items WHERE id = $1 FOR UPDATE",
        [id]
      );
      if (!rows.length) throw httpErr(404, "Item not found");
      const cur = mapMenuRow(rows[0]);
      if ("avail" in b) cur.avail = !!b.avail;
      if ("qty" in b) cur.qty = b.qty == null ? null : Math.max(0, Math.floor(Number(b.qty)) || 0);
      await client.query(
        "UPDATE menu_items SET avail = $2, qty = $3 WHERE id = $1",
        [id, cur.avail, cur.qty]
      );
      const state = await queryFullState(client);
      return { item: cur, state };
    });
  }

  async function deleteMenuItem(id) {
    return withTx(async (client) => {
      await client.query("DELETE FROM menu_items WHERE id = $1", [id]);
      const state = await queryFullState(client);
      return { state };
    });
  }

  async function findUserByLogin(login) {
    return withClient(async (client) => {
      const clean = String(login || "").trim();
      const { rows } = await client.query(
        "SELECT id, username, email, name, phone, password_hash, salt, role, canteen_id, status, created_at, updated_at FROM users WHERE LOWER(username) = LOWER($1) OR phone = $1 OR (email IS NOT NULL AND LOWER(email) = LOWER($1))",
        [clean]
      );
      return rows[0] || null;
    });
  }

  async function findUserByUsername(username) {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, username, email, name, phone, password_hash, salt, role, canteen_id, status, created_at, updated_at FROM users WHERE LOWER(username) = LOWER($1)",
        [String(username || "").trim()]
      );
      return rows[0] || null;
    });
  }

  async function findUserById(id) {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, username, email, name, phone, password_hash, salt, role, canteen_id, status, created_at, updated_at FROM users WHERE id = $1",
        [String(id)]
      );
      return rows[0] || null;
    });
  }

  async function createUser({ username, email, name, phone, password, role, canteenId = null, status = "ACTIVE", activationToken = null, activationExpiresAt = null }) {
    return withTx(async (client) => {
      const cleanUsername = String(username || "").trim().toLowerCase();
      if (!cleanUsername || cleanUsername.length < 3) throw httpErr(400, "Username must be at least 3 characters");
      if (!["SUPER_ADMIN", "CANTEEN_ADMIN", "STAFF", "STUDENT"].includes(role)) throw httpErr(400, "Invalid role");
      const { rows: existing } = await client.query("SELECT id FROM users WHERE LOWER(username) = LOWER($1)", [cleanUsername]);
      if (existing.length > 0) throw httpErr(409, "Username already exists");

      const cleanEmail = email ? String(email).trim().toLowerCase() : null;
      const cleanPhone = phone ? String(phone).trim() : null;
      const cleanName = name ? String(name).trim() : null;

      if (cleanEmail) {
        const { rows: emExisting } = await client.query("SELECT id FROM users WHERE LOWER(email) = LOWER($1)", [cleanEmail]);
        if (emExisting.length > 0) throw httpErr(409, "An account with this email already exists");
      }
      if (cleanPhone) {
        const { rows: phExisting } = await client.query("SELECT id FROM users WHERE phone = $1", [cleanPhone]);
        if (phExisting.length > 0) throw httpErr(409, "An account with this phone number already exists");
      }
      
      let hash = "", salt = "";
      if (password) {
        const res = hashPassword(password);
        hash = res.hash;
        salt = res.salt;
      }
      const id = "u-" + crypto.randomBytes(8).toString("hex");
      const now = Date.now();
      await client.query(
        `INSERT INTO users (id, username, email, name, phone, password_hash, salt, role, canteen_id, status, activation_token, activation_expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [id, cleanUsername, cleanEmail, cleanName, cleanPhone, hash, salt, role, canteenId, status, activationToken, activationExpiresAt, now, now]
      );
      return { id, username: cleanUsername, email: cleanEmail, name: cleanName, phone: cleanPhone, role, canteenId, status, createdAt: now };
    });
  }

  async function updateUserPassword(userId, newPassword) {
    return withTx(async (client) => {
      const { hash, salt } = hashPassword(newPassword);
      const now = Date.now();
      const { rowCount } = await client.query(
        "UPDATE users SET password_hash = $2, salt = $3, updated_at = $4 WHERE id = $1",
        [userId, hash, salt, now]
      );
      if (rowCount === 0) throw httpErr(404, "User not found");
      return { ok: true };
    });
  }

  async function listUsersForCanteen(canteenId) {
    return withClient(async (client) => {
      let q = "SELECT id, username, email, role, canteen_id, status, created_at FROM users";
      const params = [];
      if (canteenId) {
        q += " WHERE canteen_id = $1";
        params.push(canteenId);
      }
      q += " ORDER BY created_at ASC";
      const { rows } = await client.query(q, params);
      return rows;
    });
  }

  async function listAllCanteens() {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at FROM canteens ORDER BY created_at ASC"
      );
      return rows;
    });
  }

  async function listActiveCanteens() {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at FROM canteens WHERE status = 'ACTIVE' AND is_archived = FALSE ORDER BY (id = 'default') DESC, name ASC"
      );
      return rows;
    });
  }

  async function getUserOrders(userId) {
    return withClient(async (client) => {
      const { rows: orderRows } = await client.query(
        "SELECT id, order_key, token, customer, customer_phone, note, payment, subtotal, gst, total, uid, status, ps, utr, rp, pay_id, time_ms, otp_expires_at, redeemed_at, redeemed_by, canteen_id FROM orders WHERE uid = $1 ORDER BY time_ms DESC",
        [String(userId)]
      );
      if (orderRows.length === 0) return [];
      const orderIds = orderRows.map((r) => r.id);
      const { rows: itemRows } = await client.query(
        "SELECT order_id, line_no, item_id, name, price, quantity FROM order_items WHERE order_id = ANY($1::varchar[]) ORDER BY order_id ASC, line_no ASC",
        [orderIds]
      );
      const itemsByOrder = new Map();
      for (const r of itemRows) {
        const oid = String(r.order_id);
        if (!itemsByOrder.has(oid)) itemsByOrder.set(oid, []);
        itemsByOrder.get(oid).push(r);
      }
      return orderRows.map((r) => {
        const o = mapOrderRow(r, itemsByOrder.get(String(r.id)) || []);
        o.canteenId = r.canteen_id || "default";
        return o;
      });
    });
  }

  async function getCanteenById(id) {
    return withClient(async (client) => {
      const { rows } = await client.query(
        "SELECT id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at FROM canteens WHERE id = $1",
        [id]
      );
      return rows[0] || null;
    });
  }

  async function createCanteenRecord({ id, name, contact_email, contact_phone, address }) {
    return withTx(async (client) => {
      const cleanId = validateCanteenId(id);
      const { rows: existing } = await client.query("SELECT id FROM canteens WHERE id = $1", [cleanId]);
      if (existing.length > 0) throw httpErr(409, "Canteen identifier already exists");
      const now = Date.now();
      await client.query(
        `INSERT INTO canteens (id, name, contact_email, contact_phone, address, status, is_archived, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, 'ACTIVE', FALSE, $6, $7)`,
        [cleanId, String(name || cleanId).trim(), contact_email || null, contact_phone || null, address || null, now, now]
      );
      return { id: cleanId, name, contact_email, contact_phone, address, status: "ACTIVE", is_archived: false, created_at: now };
    });
  }

  async function updateCanteenRecord(id, fields = {}) {
    return withTx(async (client) => {
      const cleanId = validateCanteenId(id);
      const { rows } = await client.query("SELECT * FROM canteens WHERE id = $1 FOR UPDATE", [cleanId]);
      if (rows.length === 0) throw httpErr(404, "Canteen not found");
      const c = rows[0];
      const name = fields.name !== undefined ? String(fields.name).trim() : c.name;
      const contact_email = fields.contact_email !== undefined ? String(fields.contact_email).trim() : c.contact_email;
      const contact_phone = fields.contact_phone !== undefined ? String(fields.contact_phone).trim() : c.contact_phone;
      const address = fields.address !== undefined ? String(fields.address).trim() : c.address;
      const status = fields.status !== undefined ? String(fields.status).trim() : c.status;
      const now = Date.now();
      await client.query(
        `UPDATE canteens SET name = $2, contact_email = $3, contact_phone = $4, address = $5, status = $6, updated_at = $7 WHERE id = $1`,
        [cleanId, name, contact_email, contact_phone, address, status, now]
      );
      return { id: cleanId, name, contact_email, contact_phone, address, status, updated_at: now };
    });
  }

  async function archiveCanteenRecord(id) {
    return withTx(async (client) => {
      const cleanId = validateCanteenId(id);
      const now = Date.now();
      const { rowCount } = await client.query(
        "UPDATE canteens SET status = 'ARCHIVED', is_archived = TRUE, updated_at = $2 WHERE id = $1",
        [cleanId, now]
      );
      if (rowCount === 0) throw httpErr(404, "Canteen not found");
      return { ok: true, id: cleanId, archived: true };
    });
  }

  async function createPasswordReset(userId, canteenId) {
    return withTx(async (client) => {
      const id = "pr-" + crypto.randomBytes(8).toString("hex");
      const now = Date.now();
      await client.query(
        `INSERT INTO password_reset_requests (id, user_id, canteen_id, status, attempts, created_at, updated_at)
         VALUES ($1, $2, $3, 'PENDING', 0, $4, $5)`,
        [id, userId, canteenId || null, now, now]
      );
      return { id, userId, canteenId, status: "PENDING", created_at: now };
    });
  }

  async function listPasswordResets(statusFilter = null) {
    return withClient(async (client) => {
      let q = `SELECT pr.id, pr.user_id, pr.canteen_id, pr.status, pr.attempts, pr.otp_expires_at, pr.authorized_at, pr.created_at,
                      u.username, u.email as user_email, c.name as canteen_name
               FROM password_reset_requests pr
               LEFT JOIN users u ON pr.user_id = u.id
               LEFT JOIN canteens c ON pr.canteen_id = c.id`;
      const params = [];
      if (statusFilter) {
        q += " WHERE pr.status = $1";
        params.push(statusFilter);
      }
      q += " ORDER BY pr.created_at DESC";
      const { rows } = await client.query(q, params);
      return rows;
    });
  }

  async function authorizePasswordReset(requestId, adminId, otp) {
    return withTx(async (client) => {
      const { rows } = await client.query(
        "SELECT * FROM password_reset_requests WHERE id = $1 FOR UPDATE",
        [requestId]
      );
      if (rows.length === 0) throw httpErr(404, "Password reset request not found");
      const r = rows[0];
      if (r.status !== "PENDING") throw httpErr(400, `Cannot authorize request in status '${r.status}'`);
      const otpHash = hashOtp("global", otp);
      const expiresAt = Date.now() + 15 * 60 * 1000;
      const now = Date.now();
      await client.query(
        `UPDATE password_reset_requests
         SET status = 'AUTHORIZED', otp_hash = $2, otp_expires_at = $3, authorized_by = $4, authorized_at = $5, updated_at = $6
         WHERE id = $1`,
        [requestId, otpHash, expiresAt, adminId, now, now]
      );
      return { id: requestId, authorized: true, expiresAt };
    });
  }

  async function confirmPasswordReset(username, rawOtp, newPassword) {
    return withTx(async (client) => {
      const cleanUser = String(username || "").trim().toLowerCase();
      const { rows: uRows } = await client.query("SELECT * FROM users WHERE LOWER(username) = LOWER($1)", [cleanUser]);
      if (uRows.length === 0) throw httpErr(404, "User not found or invalid reset request");
      const user = uRows[0];
      
      const { rows: rRows } = await client.query(
        "SELECT * FROM password_reset_requests WHERE user_id = $1 AND status = 'AUTHORIZED' ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
        [user.id]
      );
      if (rRows.length === 0) throw httpErr(404, "No authorized password reset request found");
      const reqRow = rRows[0];
      if (reqRow.attempts >= 5) {
        await client.query("UPDATE password_reset_requests SET status = 'EXPIRED' WHERE id = $1", [reqRow.id]);
        throw httpErr(400, "Too many failed attempts. Password reset request has expired.");
      }
      if (Date.now() > Number(reqRow.otp_expires_at)) {
        await client.query("UPDATE password_reset_requests SET status = 'EXPIRED' WHERE id = $1", [reqRow.id]);
        throw httpErr(400, "Reset OTP has expired. Please request a new one.");
      }
      const expectedHash = hashOtp("global", rawOtp);
      const bA = Buffer.from(expectedHash, "hex");
      const bB = Buffer.from(reqRow.otp_hash || "", "hex");
      if (!reqRow.otp_hash || bA.length !== bB.length || !crypto.timingSafeEqual(bA, bB)) {
        await client.query("UPDATE password_reset_requests SET attempts = attempts + 1 WHERE id = $1", [reqRow.id]);
        throw httpErr(400, "Invalid reset OTP");
      }
      const { hash, salt } = hashPassword(newPassword);
      const now = Date.now();
      await client.query("UPDATE users SET password_hash = $2, salt = $3, updated_at = $4 WHERE id = $1", [user.id, hash, salt, now]);
      await client.query("UPDATE password_reset_requests SET status = 'USED', updated_at = $2 WHERE id = $1", [reqRow.id, now]);
      return { ok: true, message: "Password reset successful" };
    });
  }

  async function addAuditLog({ canteenId = null, actorId = null, actorRole = null, action, details = null, ip = null }) {
    return withClient(async (client) => {
      const id = "aud-" + crypto.randomBytes(8).toString("hex");
      const now = Date.now();
      await client.query(
        `INSERT INTO audit_logs (id, canteen_id, actor_id, actor_role, action, details, ip, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [id, canteenId || null, actorId || null, actorRole || null, action, details ? JSON.stringify(details) : null, ip || null, now]
      );
      return { id, action, createdAt: now };
    });
  }

  async function listAuditLogs({ canteenId = null, limit = 50 } = {}) {
    return withClient(async (client) => {
      let q = "SELECT * FROM audit_logs";
      const params = [];
      if (canteenId) {
        q += " WHERE canteen_id = $1";
        params.push(canteenId);
      }
      q += ` ORDER BY created_at DESC LIMIT $${params.length + 1}`;
      params.push(Math.min(limit, 200));
      const { rows } = await client.query(q, params);
      return rows;
    });
  }

  async function close() {
    if (isPglite && pgliteInstance) {
      try { await pgliteInstance.close(); } catch (_) {}
      pgliteInstance = null;
    }
    if (pool) await pool.end();
  }

  return {
    schema,
    pool,
    initSchema,
    withClient,
    withTx,
    queryFullState,
    getState,
    createOrder,
    verifyCardPayment,
    patchOrder,
    putMenuItem,
    patchMenuItem,
    deleteMenuItem,
    getOrderQr,
    verifyQrOrder,
    redeemQrOrder,
    getOrderOtp,
    verifyOtpOrder,
    redeemOtpOrder,
    findUserByLogin,
    findUserByUsername,
    findUserById,
    createUser,
    updateUserPassword,
    listUsersForCanteen,
    listAllCanteens,
    listActiveCanteens,
    getUserOrders,
    getCanteenById,
    createCanteenRecord,
    updateCanteenRecord,
    archiveCanteenRecord,
    createPasswordReset,
    listPasswordResets,
    authorizePasswordReset,
    confirmPasswordReset,
    addAuditLog,
    listAuditLogs,
    setUnavailableForTest,
    close
  };
}

function validateCanteenId(id) {
  const clean = String(id || "default").trim().toLowerCase();
  if (!/^[a-z0-9_-]{1,32}$/.test(clean)) {
    throw httpErr(400, "Invalid canteen identifier");
  }
  return clean;
}

function resolveSchemaForCanteen(canteenId, overrideSchema) {
  if (overrideSchema) return validateSchemaName(overrideSchema);
  const clean = validateCanteenId(canteenId);
  if (clean === "default") return validateSchemaName(process.env.PG_SCHEMA || "public");
  const schemaName = clean.startsWith("canteen_") ? clean : `canteen_${clean}`;
  return validateSchemaName(schemaName);
}

const storeRegistry = new Map();
function getPgStoreForCanteen(canteenId, options = {}) {
  const cleanId = validateCanteenId(canteenId);
  const schema = resolveSchemaForCanteen(cleanId, options.schema);
  const connStr = options.connectionString || process.env.DATABASE_URL || "default";
  const key = `${connStr}::${schema}`;
  if (!storeRegistry.has(key)) {
    storeRegistry.set(key, createPgStore({ ...options, schema }));
  }
  return storeRegistry.get(key);
}

async function closeAllStores() {
  for (const s of storeRegistry.values()) {
    try { await s.close(); } catch (_) {}
  }
  storeRegistry.clear();
}

module.exports = {
  createPgStore,
  mapMenuRow,
  mapOrderRow,
  validateCanteenId,
  resolveSchemaForCanteen,
  getPgStoreForCanteen,
  closeAllStores,
  getOtpSecret,
  hashOtp,
  encryptOtp,
  decryptOtp,
  generateRandomOtp,
  OTP_EXPIRY_MS,
  getQrSecret,
  computeQrToken,
  hashQrToken,
  ROLES,
  hashPassword,
  verifyPassword,
  createSessionToken,
  verifySessionToken
};

