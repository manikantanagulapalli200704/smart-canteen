// Idempotent JSON-to-PostgreSQL Migration & Validation Script
// Usage: DATABASE_URL=postgresql://... node migrate-json-to-pg.js [path/to/data.json]
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { createPgStore } = require("./db-pg");

function syncLastToken(d) {
  const mx = (d.orders || []).reduce((a, o) => {
    const n = parseInt(String((o && o.token) || "").replace(/^\D+/, ""), 10);
    return Number.isFinite(n) ? Math.max(a, n) : a;
  }, 100);
  d.lastToken = Math.max(100, Math.floor(Number(d.lastToken)) || 100, mx);
  return d;
}

async function migrateJsonToPg(options = {}) {
  const srcFile = options.dataFile
    ? path.resolve(options.dataFile)
    : process.env.DATA_FILE
    ? path.resolve(process.env.DATA_FILE)
    : path.join(__dirname, "data.json");

  if (!fs.existsSync(srcFile)) {
    throw new Error(`Source JSON file not found: ${path.basename(srcFile)}`);
  }

  const raw = fs.readFileSync(srcFile, "utf8");
  const src = JSON.parse(raw);
  if (!src || typeof src !== "object" || !Array.isArray(src.orders) || !Array.isArray(src.menu)) {
    throw new Error("Invalid source JSON format: expected { orders: [...], menu: [...] }");
  }
  syncLastToken(src);

  const ownStore = !options.pgStore;
  const pgStore = options.pgStore || createPgStore(options.pgOptions || {});

  try {
    await pgStore.initSchema([], false);

    const migratedState = await pgStore.withTx(async (client) => {
      // 1. Upsert menu items preserving sort order and all fields
      for (let idx = 0; idx < src.menu.length; idx++) {
        const m = src.menu[idx];
        await client.query(
          `INSERT INTO menu_items (id, name, price, emoji, category, veg, prep_minutes, avail, qty, sort_order)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (id) DO UPDATE SET
             name = EXCLUDED.name,
             price = EXCLUDED.price,
             emoji = EXCLUDED.emoji,
             category = EXCLUDED.category,
             veg = EXCLUDED.veg,
             prep_minutes = EXCLUDED.prep_minutes,
             avail = EXCLUDED.avail,
             qty = EXCLUDED.qty,
             sort_order = EXCLUDED.sort_order`,
          [
            String(m.id),
            String(m.name),
            Number(m.price),
            String(m.e || "🍽️"),
            String(m.cat || "Other"),
            Boolean(m.veg),
            Number(m.prep) || 5,
            m.avail !== false,
            m.qty === null || m.qty === undefined ? null : Number(m.qty),
            idx
          ]
        );
      }

      // 2. Upsert orders and order_items idempotently
      for (const o of src.orders) {
        const utrVal = Object.prototype.hasOwnProperty.call(o, "utr") && o.utr !== undefined ? String(o.utr) : null;
        const rpVal = o.rp ? String(o.rp) : null;
        const payIdVal = o.payId ? String(o.payId) : null;

        await client.query(
          `INSERT INTO orders (id, order_key, token, customer, note, payment, subtotal, gst, total, uid, status, ps, utr, rp, pay_id, time_ms)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
           ON CONFLICT (id) DO UPDATE SET
             order_key = EXCLUDED.order_key,
             token = EXCLUDED.token,
             customer = EXCLUDED.customer,
             note = EXCLUDED.note,
             payment = EXCLUDED.payment,
             subtotal = EXCLUDED.subtotal,
             gst = EXCLUDED.gst,
             total = EXCLUDED.total,
             uid = EXCLUDED.uid,
             status = EXCLUDED.status,
             ps = EXCLUDED.ps,
             utr = EXCLUDED.utr,
             rp = EXCLUDED.rp,
             pay_id = EXCLUDED.pay_id,
             time_ms = EXCLUDED.time_ms`,
          [
            String(o.id),
            String(o.key),
            String(o.token),
            String(o.customer || ""),
            String(o.note || ""),
            String(o.payment),
            Number(o.subtotal),
            Number(o.gst),
            Number(o.total),
            String(o.uid || ""),
            String(o.status),
            String(o.ps),
            utrVal,
            rpVal,
            payIdVal,
            Number(o.time)
          ]
        );

        await client.query("DELETE FROM order_items WHERE order_id = $1", [String(o.id)]);
        const items = Array.isArray(o.items) ? o.items : [];
        for (let idx = 0; idx < items.length; idx++) {
          const it = items[idx];
          await client.query(
            `INSERT INTO order_items (order_id, line_no, item_id, name, price, quantity)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [String(o.id), idx, String(it.id), String(it.name), Number(it.price), Number(it.quantity)]
          );
        }
      }

      // 3. Update monotonic last_token counter
      await client.query(
        `INSERT INTO canteen_state (id, last_token)
         VALUES (1, $1)
         ON CONFLICT (id) DO UPDATE SET
           last_token = GREATEST(canteen_state.last_token, EXCLUDED.last_token)`,
        [src.lastToken]
      );

      // 4. Validate counts, sums, and deep equality inside transaction before COMMIT
      const state = await pgStore.queryFullState(client);
      assert.strictEqual(state.menu.length, src.menu.length, `Menu count mismatch: expected ${src.menu.length}, got ${state.menu.length}`);
      assert.strictEqual(state.orders.length, src.orders.length, `Order count mismatch: expected ${src.orders.length}, got ${state.orders.length}`);
      assert(state.lastToken >= src.lastToken, `lastToken mismatch: expected >= ${src.lastToken}, got ${state.lastToken}`);

      const expectedMenu = [...src.menu];
      assert.deepStrictEqual(state.menu, expectedMenu, "Migrated menu items do not match source JSON");

      const expectedOrders = [...src.orders].sort((a, b) => a.time - b.time || String(a.id).localeCompare(String(b.id)));
      const actualOrders = [...state.orders].sort((a, b) => a.time - b.time || String(a.id).localeCompare(String(b.id)));
      assert.deepStrictEqual(actualOrders, expectedOrders, "Migrated orders do not match source JSON");

      return state;
    });

    return migratedState;
  } finally {
    if (ownStore) await pgStore.close();
  }
}

if (require.main === module) {
  const argFile = process.argv[2];
  migrateJsonToPg({ dataFile: argFile })
    .then((st) => {
      console.log(
        `[Migrate] SUCCESS: Migrated and verified ${st.menu.length} menu items, ${st.orders.length} orders, lastToken=${st.lastToken}.`
      );
    })
    .catch((e) => {
      console.error("[Migrate] FAILED:", e.message || "Migration error");
      process.exit(1);
    });
}

module.exports = { migrateJsonToPg };
