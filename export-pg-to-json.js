// Validated PostgreSQL-to-JSON Export Utility (for backups and rollback)
// Usage: DATABASE_URL=postgresql://... node export-pg-to-json.js [output.json]
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { createPgStore } = require("./db-pg");

async function exportPgToJson(options = {}) {
  const outFile = options.outFile
    ? path.resolve(options.outFile)
    : process.env.EXPORT_FILE
    ? path.resolve(process.env.EXPORT_FILE)
    : path.join(__dirname, "data.exported.json");

  const ownStore = !options.pgStore;
  const pgStore = options.pgStore || createPgStore(options.pgOptions || {});

  try {
    const state = await pgStore.getState();
    assert(Array.isArray(state.orders), "Exported orders must be an array");
    assert(Array.isArray(state.menu), "Exported menu must be an array");
    assert(Number.isFinite(state.lastToken) && state.lastToken >= 100, "Exported lastToken must be >= 100");

    for (const m of state.menu) {
      assert.strictEqual(typeof m.id, "string");
      assert.strictEqual(typeof m.name, "string");
      assert.strictEqual(typeof m.price, "number");
      assert.strictEqual(typeof m.veg, "boolean");
      assert.strictEqual(typeof m.prep, "number");
      assert.strictEqual(typeof m.avail, "boolean");
      assert(m.qty === null || typeof m.qty === "number");
    }

    for (const o of state.orders) {
      assert.strictEqual(typeof o.id, "string");
      assert.strictEqual(typeof o.key, "string");
      assert.strictEqual(typeof o.token, "string");
      assert.strictEqual(typeof o.subtotal, "number");
      assert.strictEqual(typeof o.gst, "number");
      assert.strictEqual(typeof o.total, "number");
      assert.strictEqual(typeof o.time, "number");
      assert(Array.isArray(o.items) && o.items.length > 0);
    }

    const payload = JSON.stringify({
      orders: state.orders,
      menu: state.menu,
      lastToken: state.lastToken
    });

    const tmpFile = outFile + ".tmp";
    fs.writeFileSync(tmpFile, payload);
    fs.renameSync(tmpFile, outFile);

    // Re-parse written file to guarantee disk validity
    const verify = JSON.parse(fs.readFileSync(outFile, "utf8"));
    assert.strictEqual(verify.orders.length, state.orders.length);
    assert.strictEqual(verify.menu.length, state.menu.length);
    assert.strictEqual(verify.lastToken, state.lastToken);

    return { outFile, state };
  } finally {
    if (ownStore) await pgStore.close();
  }
}

if (require.main === module) {
  const argFile = process.argv[2];
  exportPgToJson({ outFile: argFile })
    .then(({ outFile, state }) => {
      console.log(
        `[Export] SUCCESS: Exported ${state.menu.length} menu items, ${state.orders.length} orders, lastToken=${state.lastToken} to ${path.basename(outFile)}.`
      );
    })
    .catch((e) => {
      console.error("[Export] FAILED:", e.message || "Export error");
      process.exit(1);
    });
}

module.exports = { exportPgToJson };
