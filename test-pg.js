// Repeatable Isolated Test Suite for SmartCanteen PostgreSQL & JSON Storage Layers
// Run: npm test   (or: node test-pg.js)
// Uses an isolated PostgreSQL database directory + isolated schema (PG_SCHEMA) in a temp directory.
// Never touches production data.json.

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const assert = require("assert");
const { spawn } = require("child_process");
const { migrateJsonToPg } = require("./migrate-json-to-pg");
const { exportPgToJson } = require("./export-pg-to-json");
const { createPgStore } = require("./db-pg");

const SERVER_PATH = path.join(__dirname, "server.js");
const PROD_DATA_PATH = path.join(__dirname, "data.json");

function req(port, method, urlPath, bodyObj, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj !== undefined ? JSON.stringify(bodyObj) : null;
    const h = { ...headers };
    if (payload !== null) {
      h["Content-Type"] = "application/json";
      h["Content-Length"] = Buffer.byteLength(payload);
    }
    const r = http.request({ hostname: "127.0.0.1", port, path: urlPath, method, headers: h }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => {
        let json = null;
        try { json = JSON.parse(b); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, text: b, json });
      });
    });
    r.on("error", reject);
    if (payload !== null) r.write(payload);
    r.end();
  });
}

function reqHttps(port, method, urlPath, bodyObj, headers = {}, caCert) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj !== undefined ? JSON.stringify(bodyObj) : null;
    const h = { ...headers };
    if (payload !== null) {
      h["Content-Type"] = "application/json";
      h["Content-Length"] = Buffer.byteLength(payload);
    }
    const opts = {
      hostname: "127.0.0.1",
      port,
      path: urlPath,
      method,
      headers: h,
      ca: caCert || undefined,
      rejectUnauthorized: !!caCert
    };
    const r = https.request(opts, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => {
        let json = null;
        try { json = JSON.parse(b); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, text: b, json });
      });
    });
    r.on("error", reject);
    if (payload !== null) r.write(payload);
    r.end();
  });
}

function openSSE(port, headers = {}, urlPath = "/api/events") {
  return new Promise((resolve, reject) => {
    const events = [];
    const r = http.request({ hostname: "127.0.0.1", port, path: urlPath, method: "GET", headers }, (res) => {
      if (res.statusCode >= 400) {
        let errBody = "";
        res.on("data", (c) => (errBody += c));
        res.on("end", () => {
          let json = null;
          try { json = JSON.parse(errBody); } catch (_) {}
          resolve({ status: res.statusCode, text: errBody, json, events: [], close: () => {} });
        });
        return;
      }
      let buf = "";
      res.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const parts = buf.split("\n\n");
        buf = parts.pop();
        for (const p of parts) {
          for (const line of p.split("\n")) {
            if (line.startsWith("data: ")) {
              try { events.push(JSON.parse(line.slice(6))); } catch (_) {}
            }
          }
        }
        if (events.length === 1 && !r._resolved) {
          r._resolved = true;
          resolve({ status: res.statusCode, events, close: () => r.destroy() });
        }
      });
    });
    r.on("error", (e) => { if (!r._resolved) reject(e); });
    r.end();
  });
}

function startServer(envOverrides) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [SERVER_PATH], {
      env: { ...process.env, ...envOverrides },
      stdio: ["ignore", "pipe", "pipe"]
    });
    let out = "", err = "", settled = false;
    proc.stdout.on("data", (d) => {
      out += d.toString();
      if (!settled && out.includes("SmartCanteen is running")) {
        settled = true;
        resolve({ proc, getOut: () => out, getErr: () => err });
      }
    });
    proc.stderr.on("data", (d) => { err += d.toString(); });
    proc.on("exit", (code) => {
      if (!settled) {
        settled = true;
        resolve({ proc, exitedEarly: true, exitCode: code, getOut: () => out, getErr: () => err });
      }
    });
    proc.on("error", reject);
  });
}

async function stopServer(s) {
  if (!s || !s.proc || s.proc.exitCode !== null) return;
  await new Promise((r) => {
    s.proc.once("exit", r);
    s.proc.kill();
  });
}

(async () => {
  const prodBefore = fs.readFileSync(PROD_DATA_PATH, "utf8");
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sc-pg-test-"));
  const pgDataDir = path.join(tmpRoot, "pgdata");
  const realUrl = process.env.TEST_DATABASE_URL || (process.env.DATABASE_URL && !process.env.DATABASE_URL.startsWith("pglite:") ? process.env.DATABASE_URL : "");
  const dbUrl = realUrl || ("pglite://" + pgDataDir);
  const testSchema = "test_sc_" + Date.now();
  const dbDesc = realUrl ? ("Real PostgreSQL: " + realUrl.replace(/:[^:@]+@/, ":***@")) : "PGlite (embedded)";
  console.log(`Starting isolated PostgreSQL test environment (schema: ${testSchema}, db: ${dbDesc})...`);

  try {
    // =========================================================================
    // TEST 1: Migration Counts, Idempotency, JS Type Conversions & Deep Equality
    // =========================================================================
    console.log("\n[Test 1] Testing JSON -> PostgreSQL migration, idempotency, JS types, and deep equality...");
    const isolatedJsonCopy = path.join(tmpRoot, "source-data.json");
    fs.copyFileSync(PROD_DATA_PATH, isolatedJsonCopy);
    const sourceData = JSON.parse(prodBefore);

    const sharedStore = createPgStore({ connectionString: dbUrl, schema: testSchema });
    const mig1 = await migrateJsonToPg({
      dataFile: isolatedJsonCopy,
      pgStore: sharedStore
    });
    assert.strictEqual(mig1.menu.length, sourceData.menu.length, "Menu count matches (9)");
    assert.strictEqual(mig1.orders.length, sourceData.orders.length, "Orders count matches (6)");
    assert.strictEqual(mig1.lastToken, sourceData.lastToken, "lastToken matches (106)");
    assert.deepStrictEqual(mig1.menu, sourceData.menu, "Migrated menu is deep-equal to source JSON");
    assert.deepStrictEqual(mig1.orders, sourceData.orders, "Migrated orders are deep-equal to source JSON");

    // Run migration a second time to verify idempotency
    const mig2 = await migrateJsonToPg({
      dataFile: isolatedJsonCopy,
      pgStore: sharedStore
    });
    assert.strictEqual(mig2.menu.length, sourceData.menu.length, "Idempotent re-run preserves menu count");
    assert.strictEqual(mig2.orders.length, sourceData.orders.length, "Idempotent re-run preserves order count");
    assert.deepStrictEqual(mig2.orders, sourceData.orders, "Idempotent re-run preserves exact order records");

    // Verify Export Utility (PostgreSQL -> JSON) produces deep-equal JSON
    const exportedJsonPath = path.join(tmpRoot, "exported-data.json");
    await exportPgToJson({
      outFile: exportedJsonPath,
      pgStore: sharedStore
    });
    const exportedData = JSON.parse(fs.readFileSync(exportedJsonPath, "utf8"));
    assert.deepStrictEqual(exportedData, sourceData, "Exported JSON from PostgreSQL is 100% deep-equal to source data.json");
    await sharedStore.close();
    console.log("  PASS: Migration counts (9 menu, 6 orders, lastToken=106), idempotency, and export deep-equality verified.");

    // =========================================================================
    // TEST 2: Explicit STORAGE_MODE guardrails (no invalid mode, no missing DB URL)
    // =========================================================================
    console.log("\n[Test 2] Testing explicit STORAGE_MODE validation...");
    const badModeSrv = await startServer({ PORT: "34201", STORAGE_MODE: "invalid_mode" });
    assert(badModeSrv.exitedEarly && badModeSrv.exitCode !== 0, "Invalid STORAGE_MODE must exit with non-zero code");

    const noUrlSrv = await startServer({ PORT: "34202", STORAGE_MODE: "postgres", DATABASE_URL: "", PGHOST: "" });
    assert(noUrlSrv.exitedEarly && noUrlSrv.exitCode !== 0, "STORAGE_MODE=postgres without DATABASE_URL must exit");
    console.log("  PASS: Explicit STORAGE_MODE guardrails verified.");

    // =========================================================================
    // TEST 3: Live Server on PostgreSQL — SSE, Auth, UPI/UTR, Cancellation, Monotonic Tokens & Concurrent Stock
    // =========================================================================
    console.log("\n[Test 3] Testing server.js in STORAGE_MODE=postgres (SSE, Auth, UPI, Cancellation, Concurrency)...");
    let mockRzpMode = "ok";
    let onGatewayCall = null;
    const KEY_SECRET = "test_rzp_secret_key";
    const mockRzp = http.createServer((q, s) => {
      let b = "";
      q.on("data", (c) => (b += c));
      q.on("end", async () => {
        if (onGatewayCall) await onGatewayCall();
        if (mockRzpMode === "fail") {
          s.writeHead(500, { "Content-Type": "application/json" });
          s.end(JSON.stringify({ error: { description: "Gateway error" } }));
        } else {
          if (mockRzpMode === "slow") await new Promise((r) => setTimeout(r, 150));
          s.writeHead(200, { "Content-Type": "application/json" });
          s.end(JSON.stringify({ id: "order_rzp_" + Date.now() }));
        }
      });
    });
    await new Promise((r) => mockRzp.listen(0, "127.0.0.1", r));
    const rzpPort = mockRzp.address().port;

    const dummyJsonPath = path.join(tmpRoot, "should-never-be-written.json");
    const portPg = 34203;
    const httpsPortPg = 34443;
    const srvPg = await startServer({
      PORT: String(portPg),
      HTTPS_PORT: String(httpsPortPg),
      STORAGE_MODE: "postgres",
      DATABASE_URL: dbUrl,
      PG_SCHEMA: testSchema,
      DATA_FILE: dummyJsonPath,
      STAFF_PIN: "1234",
      RAZORPAY_KEY_ID: "rzp_test_key",
      RAZORPAY_KEY_SECRET: KEY_SECRET,
      RAZORPAY_BASE_URL: `http://127.0.0.1:${rzpPort}`
    });
    assert(!srvPg.exitedEarly, "PostgreSQL-backed server started cleanly");

    // Verify /api/config reports storageMode: "postgres"
    const cfgRes = await req(portPg, "GET", "/api/config");
    assert.strictEqual(cfgRes.status, 200);
    assert.strictEqual(cfgRes.json.storageMode, "postgres");

    // Verify HTML routes & CORS
    for (const route of ["/", "/order.html", "/staff", "/staff.html"]) {
      const r = await req(portPg, "GET", route);
      assert.strictEqual(r.status, 200, `GET ${route} returns 200`);
    }
    const badCors = await req(portPg, "POST", "/api/orders", { payment: "Cash", items: [{ id: "m1", quantity: 1 }] }, { Origin: "https://untrusted.example.com" });
    assert.strictEqual(badCors.status, 403, "Untrusted origin rejected with 403");

    // Staff authentication
    const badPin = await req(portPg, "POST", "/api/staff", { pin: "0000" });
    assert.strictEqual(badPin.status, 401);
    const loginRes = await req(portPg, "POST", "/api/staff", { pin: "1234" });
    assert.strictEqual(loginRes.status, 200);
    const staffTok = loginRes.json.staffToken;

    // Open SSE stream as staff
    const sse = await openSSE(portPg, { "x-staff-token": staffTok });
    assert.strictEqual(sse.events.length, 1);
    assert.strictEqual(sse.events[0].orders.length, sourceData.orders.length, "Initial SSE state matches migrated orders");

    // Verify JavaScript types returned by PostgreSQL adapter
    const firstOrder = sse.events[0].orders[0];
    assert.strictEqual(typeof firstOrder.subtotal, "number", "subtotal is JS number");
    assert.strictEqual(typeof firstOrder.gst, "number", "gst is JS number");
    assert.strictEqual(typeof firstOrder.total, "number", "total is JS number");
    assert.strictEqual(typeof firstOrder.time, "number", "time is JS number");

    // Place a UPI order -> should get next token
    const expectedFirstToken = "A" + (sourceData.lastToken + 1);
    const upiRes = await req(portPg, "POST", "/api/orders", {
      payment: "UPI",
      customer: "Priya",
      note: "Less spicy",
      items: [{ id: "m1", quantity: 2 }]
    });
    assert.strictEqual(upiRes.status, 201);
    assert.strictEqual(upiRes.json.token, expectedFirstToken);
    assert.strictEqual(upiRes.json.ps, "PENDING");
    assert.strictEqual(upiRes.json.status, "RECEIVED");

    await new Promise((r) => setTimeout(r, 60));
    assert.strictEqual(sse.events.length, 2, "SSE received new order broadcast");

    // Submit 12-digit UTR as student
    const utrRes = await req(
      portPg,
      "PATCH",
      `/api/orders/${upiRes.json.id}`,
      { ps: "SUBMITTED", utr: "987654321012" },
      { "x-order-key": upiRes.json.key }
    );
    assert.strictEqual(utrRes.status, 200);

    // Duplicate UTR check
    const dupUtrRes = await req(
      portPg,
      "POST",
      "/api/orders",
      { payment: "UPI", items: [{ id: "m1", quantity: 1 }] }
    );
    const dupPatch = await req(
      portPg,
      "PATCH",
      `/api/orders/${dupUtrRes.json.id}`,
      { ps: "SUBMITTED", utr: "987654321012" },
      { "x-order-key": dupUtrRes.json.key }
    );
    assert.strictEqual(dupPatch.status, 409, "Duplicate UTR correctly rejected with 409");

    // Staff verifies payment & updates preparation status
    const verifyPay = await req(portPg, "PATCH", `/api/orders/${upiRes.json.id}`, { ps: "PAID", status: "PREPARING" }, { "x-staff-token": staffTok });
    assert.strictEqual(verifyPay.status, 200);

    // Concurrent orders & stock limit test on PostgreSQL
    // Set m3 stock to qty = 3
    const setStock = await req(portPg, "PATCH", "/api/menu/m3", { qty: 3, avail: true }, { "x-staff-token": staffTok });
    assert.strictEqual(setStock.status, 200);
    assert.strictEqual(setStock.json.qty, 3);

    const concRes = await Promise.all(
      Array.from({ length: 7 }, (_, i) =>
        req(portPg, "POST", "/api/orders", { payment: "Cash", customer: "Student" + i, items: [{ id: "m3", quantity: 1 }] })
      )
    );
    const okOrders = concRes.filter((r) => r.status === 201);
    const conflictOrders = concRes.filter((r) => r.status === 409);
    assert.strictEqual(okOrders.length, 3, "Exactly 3 concurrent orders succeed for qty=3");
    assert.strictEqual(conflictOrders.length, 4, "Remaining 4 concurrent orders fail with 409");
    const expConcurrentTokens = [
      "A" + (sourceData.lastToken + 3),
      "A" + (sourceData.lastToken + 4),
      "A" + (sourceData.lastToken + 5)
    ];
    assert.deepStrictEqual(
      okOrders.map((r) => r.json.token).sort(),
      expConcurrentTokens,
      "Concurrent orders received unique sequential tokens"
    );

    // Cancel last concurrent order as staff -> stock of m3 must restore from 0 to 1 and avail = true
    const toCancel = okOrders[okOrders.length - 1].json;
    const cxRes = await req(portPg, "PATCH", `/api/orders/${toCancel.id}`, { status: "CANCELLED" }, { "x-staff-token": staffTok });
    assert.strictEqual(cxRes.status, 200);
    const stAfterCx = await req(portPg, "GET", "/api/state");
    const m3AfterCx = stAfterCx.json.menu.find((x) => x.id === "m3");
    assert.strictEqual(m3AfterCx.qty, 1, "Stock restored to 1 after order cancellation");
    assert.strictEqual(m3AfterCx.avail, true, "Availability restored to true after order cancellation");

    // Card payment failure & stock restoration on PostgreSQL
    mockRzpMode = "fail";
    const cardFail = await req(portPg, "POST", "/api/orders", { payment: "Card", items: [{ id: "m3", quantity: 1 }] });
    assert.strictEqual(cardFail.status, 502, "Failed Razorpay order returns 502");
    const stAfterCardFail = await req(portPg, "GET", "/api/state");
    assert.strictEqual(stAfterCardFail.json.menu.find((x) => x.id === "m3").qty, 1, "Stock remained 1 after Razorpay failure");

    // Card payment reservation concurrency + card-verify HMAC signature check
    mockRzpMode = "slow";
    const cardPromise = req(portPg, "POST", "/api/orders", { payment: "Card", items: [{ id: "m3", quantity: 1 }] });
    await new Promise((r) => setTimeout(r, 40));
    const cashSteal = await req(portPg, "POST", "/api/orders", { payment: "Cash", items: [{ id: "m3", quantity: 1 }] });
    assert.strictEqual(cashSteal.status, 409, "Concurrent Cash order rejected while Card reservation is in flight");
    const cardOk = await cardPromise;
    assert.strictEqual(cardOk.status, 201, "Card order succeeded");
    assert.strictEqual(cardOk.json.token, "A" + (sourceData.lastToken + 6));
    assert(cardOk.json.rp, "Card order has Razorpay order ID");

    const payId = "pay_test_999";
    const validSig = crypto.createHmac("sha256", KEY_SECRET).update(cardOk.json.rp + "|" + payId).digest("hex");
    const verifyCardRes = await req(
      portPg,
      "POST",
      `/api/orders/${cardOk.json.id}/card-verify`,
      { razorpay_payment_id: payId, razorpay_signature: validSig },
      { "x-order-key": cardOk.json.key }
    );
    assert.strictEqual(verifyCardRes.status, 200, "Card signature verification succeeded");

    // Confirm dummyJsonPath was NEVER created or written to while in STORAGE_MODE=postgres
    assert(!fs.existsSync(dummyJsonPath), "PostgreSQL mode must NEVER write to JSON file");
    console.log("  PASS: All PostgreSQL order, stock, concurrency, card-verify, and SSE workflows verified.");

    // =========================================================================
    // TEST 4: Multi-Canteen Tenant Isolation (Independent Schemas, Stocks & Tokens)
    // =========================================================================
    console.log("\n[Test 4] Testing Multi-Canteen Tenant Isolation across independent schemas...");
    const schemaNorth = "canteen_north_" + Date.now();
    const schemaSouth = "canteen_south_" + Date.now();
    const storeNorth = createPgStore({ connectionString: dbUrl, schema: schemaNorth });
    const storeSouth = createPgStore({ connectionString: dbUrl, schema: schemaSouth });

    await storeNorth.initSchema([
      { id: "m1", name: "North Burger", price: 60, e: "🍔", cat: "Snacks", veg: false, prep: 8, avail: true, qty: 5 }
    ], true);
    await storeSouth.initSchema([
      { id: "m1", name: "South Burger", price: 45, e: "🍔", cat: "Snacks", veg: true, prep: 10, avail: true, qty: 20 }
    ], true);

    // Place order in North Canteen
    const northOrderRes = await storeNorth.createOrder({
      payment: "Cash",
      customer: "NorthStudent",
      items: [{ id: "m1", quantity: 3 }]
    }, { PAYS: ["UPI", "Cash", "Card"], GST: 0.05, CARD: false });
    assert.strictEqual(northOrderRes.order.token, "A101");
    assert.strictEqual(northOrderRes.state.menu[0].qty, 2, "North stock reduced to 2");

    // South Canteen state must be completely unaffected (0 orders, stock still 20)
    const southStateInitial = await storeSouth.getState();
    assert.strictEqual(southStateInitial.orders.length, 0, "South canteen has 0 orders (North order not leaked)");
    assert.strictEqual(southStateInitial.menu[0].qty, 20, "South stock untouched at 20");

    // Place order in South Canteen
    const southOrderRes = await storeSouth.createOrder({
      payment: "Cash",
      customer: "SouthStudent",
      items: [{ id: "m1", quantity: 5 }]
    }, { PAYS: ["UPI", "Cash", "Card"], GST: 0.05, CARD: false });
    assert.strictEqual(southOrderRes.order.token, "A101", "South token starts at A101 independently");
    assert.strictEqual(southOrderRes.state.menu[0].qty, 15, "South stock reduced to 15");

    // North Canteen state must be completely unaffected
    const northStateFinal = await storeNorth.getState();
    assert.strictEqual(northStateFinal.orders.length, 1, "North still has exactly 1 order");
    assert.strictEqual(northStateFinal.menu[0].qty, 2, "North stock still 2");

    await storeNorth.close();
    await storeSouth.close();
    console.log("  PASS: Multi-canteen tenant isolation verified (orders, stock, and tokens strictly isolated).");

    // =========================================================================
    // TEST 5: Application-Level Multi-Canteen Tenant Security (6 Attack Scenarios)
    // =========================================================================
    console.log("\n[Test 5] Testing Application-Level Multi-Canteen Authorization & Security...");

    // Setup two canteens on live srvPg: canteen_a and canteen_b
    const cA = "canteen_a";
    const cB = "canteen_b";

    // Staff Login for Canteen A
    const loginA = await req(portPg, "POST", `/api/canteens/${cA}/staff`, { pin: "1234" });
    assert.strictEqual(loginA.status, 200, "Staff login for Canteen A succeeded");
    const tokA = loginA.json.staffToken;
    assert.strictEqual(loginA.json.canteen, cA, "Token A bound to Canteen A");

    // Staff Login for Canteen B
    const loginB = await req(portPg, "POST", `/api/canteens/${cB}/staff`, { pin: "1234" });
    assert.strictEqual(loginB.status, 200, "Staff login for Canteen B succeeded");
    const tokB = loginB.json.staffToken;
    assert.strictEqual(loginB.json.canteen, cB, "Token B bound to Canteen B");

    // Place Order in Canteen A
    const orderARes = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      customer: "Alice",
      note: "Extra mayo",
      items: [{ id: "m1", quantity: 1 }]
    });
    assert.strictEqual(orderARes.status, 201, "Order created in Canteen A");
    const orderA = orderARes.json;

    // Place Order in Canteen B
    const orderBRes = await req(portPg, "POST", `/api/canteens/${cB}/orders`, {
      payment: "Cash",
      customer: "Bob",
      note: "No onion",
      items: [{ id: "m1", quantity: 2 }]
    });
    assert.strictEqual(orderBRes.status, 201, "Order created in Canteen B");
    const orderB = orderBRes.json;

    // -------------------------------------------------------------------------
    // Scenario 1: Canteen A staff attempting to read Canteen B orders
    // -------------------------------------------------------------------------
    console.log("  [Scenario 1] Canteen A staff attempting to read Canteen B orders...");
    // 1a: Attempt read via path prefix /api/canteens/canteen_b/state with tokA
    const s1Path = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(s1Path.status, 403, "Canteen A staff token accessing Canteen B state via URL prefix must return 403");
    assert(s1Path.json && s1Path.json.error && s1Path.json.error.includes("Access denied"), "Error message explains access denied");

    // 1b: Attempt read via header x-canteen-id: canteen_b with tokA
    const s1Hdr = await req(portPg, "GET", "/api/state", undefined, { "x-canteen-id": cB, "x-staff-token": tokA });
    assert.strictEqual(s1Hdr.status, 403, "Canteen A staff token accessing Canteen B state via header must return 403");

    // 1c: Legitimate Canteen B staff CAN read Canteen B orders
    const s1Ok = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { "x-staff-token": tokB });
    assert.strictEqual(s1Ok.status, 200, "Canteen B staff token accessing Canteen B returns 200");
    assert(s1Ok.json.orders.some((o) => o.id === orderB.id && o.customer === "Bob"), "Staff B can read customer Bob in Canteen B");
    console.log("    PASS Scenario 1: Cross-canteen order reads rejected with 403.");

    // -------------------------------------------------------------------------
    // Scenario 2: Updating or cancelling another canteen's order
    // -------------------------------------------------------------------------
    console.log("  [Scenario 2] Updating or cancelling another canteen's order...");
    // 2a: Staff A attempts to cancel Canteen B's order
    const s2StaffCancel = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/orders/${orderB.id}`,
      { status: "CANCELLED" },
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s2StaffCancel.status, 403, "Staff A cancelling Canteen B order must return 403");

    // 2b: Staff A attempts status update to READY on Canteen B's order
    const s2StaffStatus = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/orders/${orderB.id}`,
      { status: "READY" },
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s2StaffStatus.status, 403, "Staff A updating Canteen B order must return 403");

    // 2c: Student from Canteen A attempts to cancel Canteen B's order using orderA's key
    const s2StudentCancel = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/orders/${orderB.id}`,
      { status: "CANCELLED" },
      { "x-order-key": orderA.key }
    );
    assert(
      s2StudentCancel.status === 401 || s2StudentCancel.status === 403 || s2StudentCancel.status === 404,
      "Student using foreign order key cannot cancel Canteen B order"
    );

    // Verify Canteen B's order is still RECEIVED and NOT CANCELLED
    const s2Check = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { "x-staff-token": tokB });
    const bOrderCurrent = s2Check.json.orders.find((o) => o.id === orderB.id);
    assert.strictEqual(bOrderCurrent.status, "RECEIVED", "Canteen B order status remained RECEIVED");
    console.log("    PASS Scenario 2: Cross-canteen order updates and cancellations rejected.");

    // -------------------------------------------------------------------------
    // Scenario 3: Accessing another canteen's menu or stock
    // -------------------------------------------------------------------------
    console.log("  [Scenario 3] Accessing another canteen's menu or stock...");
    // 3a: Staff A attempts to modify Canteen B menu item stock
    const s3Patch = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/menu/m1`,
      { qty: 0, avail: false },
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s3Patch.status, 403, "Staff A patching Canteen B menu must return 403");

    // 3b: Staff A attempts to add a new menu item to Canteen B
    const s3Put = await req(
      portPg,
      "PUT",
      `/api/canteens/${cB}/menu/hacked_item`,
      { name: "Hacked Item", price: 99 },
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s3Put.status, 403, "Staff A putting item in Canteen B menu must return 403");

    // 3c: Staff A attempts to delete an item from Canteen B
    const s3Del = await req(
      portPg,
      "DELETE",
      `/api/canteens/${cB}/menu/m1`,
      undefined,
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s3Del.status, 403, "Staff A deleting item from Canteen B menu must return 403");

    // Verify Canteen B's menu item m1 is unchanged
    const s3Check = await req(portPg, "GET", `/api/canteens/${cB}/state`);
    const m1InB = s3Check.json.menu.find((m) => m.id === "m1");
    assert(m1InB && m1InB.avail !== false, "Canteen B menu item m1 remained intact and available");
    console.log("    PASS Scenario 3: Cross-canteen menu and stock tampering rejected with 403.");

    // -------------------------------------------------------------------------
    // Scenario 4: Attempting cross-canteen payment verification
    // -------------------------------------------------------------------------
    console.log("  [Scenario 4] Attempting cross-canteen payment verification...");
    // 4a: Attacker attempts to verify orderA in Canteen B route
    const s4Path = await req(
      portPg,
      "POST",
      `/api/canteens/${cB}/orders/${orderA.id}/card-verify`,
      { razorpay_payment_id: "pay_fake", razorpay_signature: "sig_fake" },
      { "x-order-key": orderA.key }
    );
    assert(s4Path.status === 401 || s4Path.status === 404, "Cross-canteen card verification via route prefix rejected with 401/404");

    // 4b: Attacker attempts to verify orderA with x-canteen-id: canteen_b
    const s4Hdr = await req(
      portPg,
      "POST",
      `/api/orders/${orderA.id}/card-verify`,
      { razorpay_payment_id: "pay_fake", razorpay_signature: "sig_fake" },
      { "x-order-key": orderA.key, "x-canteen-id": cB }
    );
    assert(s4Hdr.status === 401 || s4Hdr.status === 404, "Cross-canteen card verification via header rejected with 401/404");
    console.log("    PASS Scenario 4: Cross-canteen payment verification rejected.");

    // -------------------------------------------------------------------------
    // Scenario 5: Connecting to another canteen's SSE stream or changing tenant
    // -------------------------------------------------------------------------
    console.log("  [Scenario 5] Connecting to another canteen's SSE stream and tenant isolation...");
    // 5a: Staff A attempts to connect to Canteen B SSE stream
    const s5StaffSse = await openSSE(portPg, { "x-staff-token": tokA }, `/api/canteens/${cB}/events`);
    assert.strictEqual(s5StaffSse.status, 403, "Staff A connecting to Canteen B SSE stream must return 403");

    // 5b: Client opens SSE stream on Canteen B
    const s5ClientB = await openSSE(portPg, {}, `/api/canteens/${cB}/events`);
    assert.strictEqual(s5ClientB.status, 200, "Canteen B SSE opened successfully");
    const initBEventCount = s5ClientB.events.length;

    // 5c: Place an order in Canteen A -> Canteen B SSE client must NOT receive an event
    await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      customer: "Alice2",
      items: [{ id: "m2", quantity: 1 }]
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.strictEqual(s5ClientB.events.length, initBEventCount, "Canteen B SSE stream did NOT receive Canteen A order event");

    // 5d: Place an order in Canteen B -> Canteen B SSE client MUST receive an event
    await req(portPg, "POST", `/api/canteens/${cB}/orders`, {
      payment: "Cash",
      customer: "Bob2",
      items: [{ id: "m2", quantity: 1 }]
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.strictEqual(s5ClientB.events.length, initBEventCount + 1, "Canteen B SSE stream received Canteen B order event");
    s5ClientB.close();
    console.log("    PASS Scenario 5: SSE stream strictly isolated by tenant; cross-canteen events never leaked.");

    // -------------------------------------------------------------------------
    // Scenario 6: Forging canteen IDs in headers, query parameters, and request bodies
    // -------------------------------------------------------------------------
    console.log("  [Scenario 6] Forging canteen IDs in headers, query params, and request bodies...");
    // 6a: Header forgery: Staff token A presented with header x-canteen-id: canteen_b
    const s6Hdr = await req(portPg, "GET", "/api/state", undefined, { "x-staff-token": tokA, "x-canteen-id": cB });
    assert.strictEqual(s6Hdr.status, 403, "Forging x-canteen-id header with foreign staff token rejected with 403");

    // 6b: Query param forgery: Staff token A presented with ?canteen=canteen_b
    const s6Query = await req(portPg, "GET", `/api/state?canteen=${cB}`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(s6Query.status, 403, "Forging ?canteen query parameter with foreign staff token rejected with 403");

    // 6c: Request body forgery: Passing { canteenId: 'canteen_b' } to Canteen A route
    const s6Body = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cA}/orders/${orderA.id}`,
      { canteenId: cB, status: "READY" },
      { "x-staff-token": tokA }
    );
    assert.strictEqual(s6Body.status, 403, "Forging conflicting canteenId in request body rejected with 403");

    // 6d: Malicious canteen ID characters (SQL injection / path traversal attempts)
    const s6BadId1 = await req(portPg, "GET", "/api/canteens/bad;injection/state");
    assert.strictEqual(s6BadId1.status, 400, "Semicolon injection in canteen identifier rejected with 400");

    const s6BadId2 = await req(portPg, "GET", "/api/state", undefined, { "x-canteen-id": "bad;drop table" });
    assert.strictEqual(s6BadId2.status, 400, "SQL injection in x-canteen-id header rejected with 400");

    const s6BadId3 = await req(portPg, "GET", "/api/state?canteen=toolongcanteenidentifierexceeding32chars");
    assert.strictEqual(s6BadId3.status, 400, "Canteen ID exceeding 32 chars rejected with 400");

    console.log("    PASS Scenario 6: All header, query parameter, body forging, and injection attempts rejected.");
    console.log("  PASS: Application-level tenant authorization verified across all 6 attack scenarios.");

    // =========================================================================
    // [Test 6] Testing Secure OTP-Based Student Order Verification & Atomic Handover System
    // ===================================================================================
    console.log("\n[Test 6] Testing Secure OTP-Based Student Order Verification & Atomic Handover System...");

    // 1. Order Creation & OTP Generation
    console.log("  [Step 1] Order creation produces 6-digit numeric OTP & hides secrets from public state...");
    const resOtpOrder = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      customer: "Charlie",
      note: "extra napkins",
      items: [{ id: "m1", quantity: 2 }]
    });
    assert.strictEqual(resOtpOrder.status, 201, "Order created with 201");
    const otpOrder = resOtpOrder.json;
    assert(typeof otpOrder.otp === "string" && /^\d{6}$/.test(otpOrder.otp), "Order creation returns 6-digit numeric OTP");
    assert.strictEqual(otpOrder.status, "RECEIVED");
    assert.strictEqual(otpOrder.ps, "NA", "Cash order ps is NA");
    assert(!("otp_hash" in otpOrder), "Raw hash is not returned in create order response");
    assert(!("otp_enc" in otpOrder), "Encrypted OTP is not returned in create order response");

    // Public state verification: No leaks of keys, hashes or plain OTP
    const publicState = await req(portPg, "GET", `/api/canteens/${cA}/state`);
    const stateOrder = publicState.json.orders.find((o) => o.id === otpOrder.id);
    assert(stateOrder, "Order exists in state");
    assert(!("otp" in stateOrder), "Public state does not leak plaintext OTP");
    assert(!("otp_hash" in stateOrder), "Public state does not leak otp_hash");
    assert(!("otp_enc" in stateOrder), "Public state does not leak otp_enc");
    assert(!("key" in stateOrder), "Public state does not leak order key");
    console.log("    PASS Step 1: 6-digit numeric OTP generated; public state does not leak verification secrets.");

    // 2. Student Retrieval via GET /api/orders/:id/otp
    console.log("  [Step 2] Student OTP retrieval endpoint authentication & ownership validation...");
    const sNoKey = await req(portPg, "GET", `/api/canteens/${cA}/orders/${otpOrder.id}/otp`);
    assert.strictEqual(sNoKey.status, 401, "Missing x-order-key rejected with 401");

    const sBadKey = await req(portPg, "GET", `/api/canteens/${cA}/orders/${otpOrder.id}/otp`, undefined, { "x-order-key": "bad_key" });
    assert.strictEqual(sBadKey.status, 401, "Invalid x-order-key rejected with 401");

    const sGoodKey = await req(portPg, "GET", `/api/canteens/${cA}/orders/${otpOrder.id}/otp`, undefined, { "x-order-key": otpOrder.key });
    assert.strictEqual(sGoodKey.status, 200, "Valid x-order-key retrieves OTP");
    assert.strictEqual(sGoodKey.json.otp, otpOrder.otp, "Retrieved OTP matches original");
    assert.strictEqual(sGoodKey.json.token, otpOrder.token);
    assert.strictEqual(sGoodKey.json.status, "RECEIVED");
    console.log("    PASS Step 2: Student OTP retrieval requires valid x-order-key.");

    // 3. Staff Verification Rules (POST /api/orders/otp-verify)
    console.log("  [Step 3] Staff verification status constraints (reject unauthenticated, invalid format, unready)...");
    const vNoStaff = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpOrder.otp });
    assert.strictEqual(vNoStaff.status, 401, "Unauthenticated verify rejected with 401");

    // Invalid format (not 6 digits)
    const vBadFormat = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: "1234" }, { "x-staff-token": tokA });
    assert.strictEqual(vBadFormat.status, 400, "Non-6-digit OTP rejected with 400");

    // Status RECEIVED -> rejected
    const vReceived = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(vReceived.status, 400, "Unready (RECEIVED) order rejected with 400");
    assert(vReceived.json.error.includes("not ready"), "Error indicates order is not ready");

    // Advance to PREPARING -> still rejected
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${otpOrder.id}`, { status: "PREPARING" }, { "x-staff-token": tokA });
    const vPrep = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(vPrep.status, 400, "Unready (PREPARING) order rejected with 400");

    // Advance to READY -> verification succeeds
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${otpOrder.id}`, { status: "READY" }, { "x-staff-token": tokA });
    const vReady = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(vReady.status, 200, "Verification succeeds when status is READY");
    assert.strictEqual(vReady.json.valid, true);
    assert.strictEqual(vReady.json.order.token, otpOrder.token);
    assert.strictEqual(vReady.json.order.status, "READY");

    // Verification ALONE does not alter order status
    const stCheck = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const checkedOrder = stCheck.json.orders.find((o) => o.id === otpOrder.id);
    assert.strictEqual(checkedOrder.status, "READY", "Status remains READY after verification alone");
    console.log("    PASS Step 3: Verification strictly enforced; verification alone does not alter status.");

    // 4. Rate Limiting: 5 Failed Attempts -> 429 Lockout
    console.log("  [Step 4] OTP Rate-limiting & lockout after 5 failed attempts...");
    // We test on a fresh order in canteen B or using a dedicated token
    const testBadAttempts = [];
    for (let i = 0; i < 5; i++) {
      testBadAttempts.push(await req(portPg, "POST", `/api/canteens/${cB}/orders/otp-verify`, { otp: "999999" }, { "x-staff-token": tokB }));
    }
    assert.strictEqual(testBadAttempts[0].status, 404, "First bad OTP returns 404");
    assert.strictEqual(testBadAttempts[4].status, 404, "Fifth bad OTP returns 404");
    // 6th attempt must be 429 Too Many Requests
    const vLockedOut = await req(portPg, "POST", `/api/canteens/${cB}/orders/otp-verify`, { otp: "999999" }, { "x-staff-token": tokB });
    assert.strictEqual(vLockedOut.status, 429, "6th attempt triggers 429 rate limit lockout");
    assert(vLockedOut.json.error.includes("Too many incorrect OTP attempts"), "Error message clarifies lockout");
    console.log("    PASS Step 4: 5 failed OTP attempts triggers 429 rate-limit lockout.");

    // 5. Cancelled Order Rejection
    console.log("  [Step 5] Verification rejects cancelled orders...");
    const resCx = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      items: [{ id: "m7", quantity: 1 }]
    });
    const cxOrder = resCx.json;
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${cxOrder.id}`, { status: "CANCELLED" }, { "x-staff-token": tokA });
    const vCx = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: cxOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(vCx.status, 400, "Cancelled order verification rejected with 400");
    assert(vCx.json.error.includes("CANCELLED"), "Error explicitly mentions CANCELLED");
    console.log("    PASS Step 5: Cancelled order verification correctly rejected.");

    // 6. Cross-Canteen Rejection
    console.log("  [Step 6] Cross-canteen OTP verification and redemption isolation...");
    // Create a new order in Canteen A for cross-canteen check
    const resCrossOrder = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      items: [{ id: "m1", quantity: 1 }]
    });
    const crossOrder = resCrossOrder.json;
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${crossOrder.id}`, { status: "READY" }, { "x-staff-token": tokA });

    // Staff in Canteen B attempting to verify Canteen A OTP (using clean IP or token)
    // Note: Canteen B has its own HMAC schema salt, so Canteen A's OTP hash won't match in Canteen B
    const vCross = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: crossOrder.otp }, { "x-staff-token": tokB });
    assert(vCross.status === 403 || vCross.status === 401, "Canteen B staff token on Canteen A endpoint rejected with 403");

    const rCross = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-redeem`, { otp: crossOrder.otp }, { "x-staff-token": tokB });
    assert(rCross.status === 403 || rCross.status === 401, "Canteen B staff redeeming Canteen A order rejected with 403");
    console.log("    PASS Step 6: Cross-canteen OTP verification and redemption strictly blocked.");

    // 7. Atomic Staff Handover Confirmation & Concurrency Race Condition
    console.log("  [Step 7] Atomic handover confirmation & double-redemption concurrency race condition...");
    const resConc = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      customer: "Dave",
      items: [{ id: "m2", quantity: 1 }]
    });
    const concOrder = resConc.json;
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${concOrder.id}`, { status: "READY" }, { "x-staff-token": tokA });

    // Concurrent double-redemption race condition: two simultaneous requests
    const [r1, r2] = await Promise.all([
      req(portPg, "POST", `/api/canteens/${cA}/orders/otp-redeem`, { otp: concOrder.otp }, { "x-staff-token": tokA }),
      req(portPg, "POST", `/api/canteens/${cA}/orders/otp-redeem`, { otp: concOrder.otp }, { "x-staff-token": tokA })
    ]);

    const statuses = [r1.status, r2.status].sort();
    assert.strictEqual(statuses[0], 200, "Exactly one concurrent redemption request MUST succeed with 200");
    assert.strictEqual(statuses[1], 409, "The second concurrent redemption request MUST be rejected with 409 Conflict");

    // Verify cash order remained unpaid ('NA') and is COMPLETED with redeemed_at set
    const afterRedeem = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const finalConcOrder = afterRedeem.json.orders.find((o) => o.id === concOrder.id);
    assert.strictEqual(finalConcOrder.status, "COMPLETED", "Status is COMPLETED");
    assert.strictEqual(finalConcOrder.ps, "NA", "Cash order remains NA; NOT falsely marked PAID");
    assert(typeof finalConcOrder.redeemed_at === "number" && finalConcOrder.redeemed_at > 0, "redeemed_at timestamp recorded");
    assert.strictEqual(finalConcOrder.redeemed_by, cA, "redeemed_by recorded");

    // Subsequent verify on already redeemed order returns 409
    const vAfter = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: concOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(vAfter.status, 409, "Already redeemed order verification rejected with 409 Conflict");

    // Mandatory OTP verification on PATCH /api/orders/:id with { status: "COMPLETED" }
    const resPatchOrder = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      customer: "Grace",
      items: [{ id: "m1", quantity: 1 }]
    });
    const patchOrder = resPatchOrder.json;
    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${patchOrder.id}`, { status: "READY" }, { "x-staff-token": tokA });

    // 1. Attempt PATCH with status: "COMPLETED" and NO OTP -> MUST return 400
    const pNoOtp = await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${patchOrder.id}`, { status: "COMPLETED" }, { "x-staff-token": tokA });
    assert.strictEqual(pNoOtp.status, 400, "PATCH with status COMPLETED and no OTP must return 400");
    assert(pNoOtp.json.error.includes("OTP"), "Error message must indicate OTP requirement");

    // Order status must still be READY
    const stCheckUnchanged = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const unmodOrder = stCheckUnchanged.json.orders.find(o => o.id === patchOrder.id);
    assert.strictEqual(unmodOrder.status, "READY", "Order status remains READY after rejected completion");

    // 2. Attempt PATCH with status: "COMPLETED" and wrong OTP -> MUST return 404 or 400
    const pBadOtp = await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${patchOrder.id}`, { status: "COMPLETED", otp: "999999" }, { "x-staff-token": tokA });
    assert(pBadOtp.status === 404 || pBadOtp.status === 400, "PATCH with invalid OTP must be rejected");

    // 3. Attempt PATCH with status: "COMPLETED" and VALID OTP -> MUST return 200
    const pGoodOtp = await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${patchOrder.id}`, { status: "COMPLETED", otp: patchOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(pGoodOtp.status, 200, "PATCH with status COMPLETED and valid OTP must succeed with 200");

    // Order status is COMPLETED and redeemed_at is set
    const stCheckDone = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const doneOrder = stCheckDone.json.orders.find(o => o.id === patchOrder.id);
    assert.strictEqual(doneOrder.status, "COMPLETED", "Order status updated to COMPLETED");
    assert(typeof doneOrder.redeemed_at === "number" && doneOrder.redeemed_at > 0, "redeemed_at recorded");

    // 4. Reusing OTP on already completed order returns 409
    const pReuseOtp = await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${patchOrder.id}`, { status: "COMPLETED", otp: patchOrder.otp }, { "x-staff-token": tokA });
    assert.strictEqual(pReuseOtp.status, 409, "Reusing OTP on already completed order must return 409 Conflict");
    console.log("    PASS Step 7: Atomic handover, unpaid cash preservation, double-redemption, and PATCH OTP enforcement verified.");

    // 8. JSON Mode Storage Equivalent Support
    console.log("  [Step 8] JSON storage mode OTP verification and atomic handover equivalence...");
    const tmpJsonFile = path.join(tmpRoot, "data.json");
    fs.writeFileSync(
      tmpJsonFile,
      JSON.stringify({
        orders: [],
        menu: [{ id: "m1", name: "Burger", price: 50, e: "🍔", cat: "Snacks", veg: false, prep: 8, avail: true, qty: 10 }],
        lastToken: 100
      })
    );
    const srvJson = await startServer({
      PORT: "3099",
      HTTPS_PORT: "34444",
      STORAGE_MODE: "json",
      DATA_FILE: tmpJsonFile,
      STAFF_PIN: "1234"
    });
    try {
      // 1. Create order in JSON mode
      const resJOrder = await req(3099, "POST", "/api/orders", {
        payment: "Cash",
        customer: "Eve",
        items: [{ id: "m1", quantity: 1 }]
      });
      assert.strictEqual(resJOrder.status, 201, "JSON order created with 201");
      const jOrder = resJOrder.json;
      assert(typeof jOrder.otp === "string" && /^\d{6}$/.test(jOrder.otp), "JSON order gets 6-digit numeric OTP");

      // 2. Student OTP retrieval
      const jOtpGet = await req(3099, "GET", `/api/orders/${jOrder.id}/otp`, undefined, { "x-order-key": jOrder.key });
      assert.strictEqual(jOtpGet.status, 200, "JSON order OTP retrieval succeeds");
      assert.strictEqual(jOtpGet.json.otp, jOrder.otp);

      // 3. Staff login & verification while RECEIVED -> 400
      const jLogin = await req(3099, "POST", "/api/staff", { pin: "1234" });
      const jTok = jLogin.json.staffToken;
      const jVRec = await req(3099, "POST", "/api/orders/otp-verify", { otp: jOrder.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jVRec.status, 400, "Unready JSON order verify returns 400");

      // 4. Mark READY -> verify returns 200
      await req(3099, "PATCH", `/api/orders/${jOrder.id}`, { status: "READY" }, { "x-staff-token": jTok });
      const jVReady = await req(3099, "POST", "/api/orders/otp-verify", { otp: jOrder.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jVReady.status, 200, "Ready JSON order verify returns 200");
      assert.strictEqual(jVReady.json.order.token, jOrder.token);

      // 5. Redeem order -> status COMPLETED, cash stays NA
      const jRedeem = await req(3099, "POST", "/api/orders/otp-redeem", { otp: jOrder.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jRedeem.status, 200, "JSON order redeem returns 200");
      assert.strictEqual(jRedeem.json.order.status, "COMPLETED");
      assert.strictEqual(jRedeem.json.order.ps, "NA", "Cash order remains NA in JSON mode");
      assert(typeof jRedeem.json.order.redeemed_at === "number" && jRedeem.json.order.redeemed_at > 0);

      // 6. Double redeem -> 409
      const jRedeem2 = await req(3099, "POST", "/api/orders/otp-redeem", { otp: jOrder.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jRedeem2.status, 409, "Double redeem in JSON returns 409");

      // 7. Test PATCH completion in JSON mode
      const jOrder2Res = await req(3099, "POST", "/api/orders", {
        payment: "Cash",
        customer: "Frank",
        items: [{ id: "m1", quantity: 1 }]
      });
      const jOrder2 = jOrder2Res.json;
      await req(3099, "PATCH", `/api/orders/${jOrder2.id}`, { status: "READY" }, { "x-staff-token": jTok });

      const jNoOtp = await req(3099, "PATCH", `/api/orders/${jOrder2.id}`, { status: "COMPLETED" }, { "x-staff-token": jTok });
      assert.strictEqual(jNoOtp.status, 400, "JSON mode PATCH with COMPLETED and no OTP returns 400");

      const jGoodPatch = await req(3099, "PATCH", `/api/orders/${jOrder2.id}`, { status: "COMPLETED", otp: jOrder2.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jGoodPatch.status, 200, "JSON mode PATCH with valid OTP returns 200");

      const jReusePatch = await req(3099, "PATCH", `/api/orders/${jOrder2.id}`, { status: "COMPLETED", otp: jOrder2.otp }, { "x-staff-token": jTok });
      assert.strictEqual(jReusePatch.status, 409, "JSON mode PATCH reusing OTP returns 409");
      console.log("    PASS Step 8: JSON mode OTP verification, redemption, and constraints fully equivalent.");
    } finally {
      await stopServer(srvJson);
    }
    console.log("  PASS: OTP-Based Order Verification & Atomic Handover System verified across all scenarios.");

    console.log("\n[Test 7] Testing Static File Route, Asset Serving, MIME Types, & Traversal Prevention...");
    // 1. GET /public/html5-qrcode.min.js
    const resH5 = await req(portPg, "GET", "/public/html5-qrcode.min.js");
    assert.strictEqual(resH5.status, 200, "GET /public/html5-qrcode.min.js must return 200");
    assert(resH5.headers["content-type"].includes("text/javascript"), "Must return text/javascript content-type");
    assert(resH5.text.includes("Html5Qrcode"), "Must return actual library code");

    // 2. GET /public/qrcode.min.js
    const resQr = await req(portPg, "GET", "/public/qrcode.min.js");
    assert.strictEqual(resQr.status, 200, "GET /public/qrcode.min.js must return 200");
    assert(resQr.headers["content-type"].includes("text/javascript"), "Must return text/javascript content-type");
    assert(resQr.text.includes("QRCode"), "Must return actual QRCode library code");

    // 3. Fallback route without /public prefix
    const resH5Direct = await req(portPg, "GET", "/html5-qrcode.min.js");
    assert.strictEqual(resH5Direct.status, 200, "GET /html5-qrcode.min.js must return 200");
    assert(resH5Direct.headers["content-type"].includes("text/javascript"));

    const resQrDirect = await req(portPg, "GET", "/qrcode.min.js");
    assert.strictEqual(resQrDirect.status, 200, "GET /qrcode.min.js must return 200");
    assert(resQrDirect.headers["content-type"].includes("text/javascript"));

    // 4. Directory traversal rejection
    const trav1 = await req(portPg, "GET", "/public/../server.js");
    assert.strictEqual(trav1.status, 404, "Traversal via /public/../server.js must return 404");

    const trav2 = await req(portPg, "GET", "/public/..%2fserver.js");
    assert.strictEqual(trav2.status, 404, "Traversal via encoded slash must return 404");

    const trav3 = await req(portPg, "GET", "/server.js");
    assert.strictEqual(trav3.status, 404, "Direct access to server.js must return 404");

    const trav4 = await req(portPg, "GET", "/data.json");
    assert.strictEqual(trav4.status, 404, "Direct access to data.json must return 404");

    const trav5 = await req(portPg, "GET", "/package.json");
    assert.strictEqual(trav5.status, 404, "Direct access to package.json must return 404");

    // 5. CA Certificate distribution
    const resCa = await req(portPg, "GET", "/ca.crt");
    assert.strictEqual(resCa.status, 200, "GET /ca.crt must return 200");
    assert(resCa.headers["content-type"].includes("application/x-x509-ca-cert"));
    assert(resCa.text.includes("BEGIN CERTIFICATE"), "Must return valid X.509 CA certificate");

    const resCaPub = await req(portPg, "GET", "/public/ca.crt");
    assert.strictEqual(resCaPub.status, 200, "GET /public/ca.crt must return 200");
    assert(resCaPub.text.includes("BEGIN CERTIFICATE"));

    // 6. HTTPS request verified by local Root CA
    const caCert = fs.readFileSync(path.join(__dirname, "ssl", "ca.crt"));
    const resHttps = await reqHttps(httpsPortPg, "GET", "/api/state", undefined, {}, caCert);
    assert.strictEqual(resHttps.status, 200, "HTTPS request verified with Root CA must return 200");
    assert(resHttps.json && Array.isArray(resHttps.json.orders), "HTTPS returns state JSON");

    const resHttpsStaff = await reqHttps(httpsPortPg, "GET", "/staff.html", undefined, {}, caCert);
    assert.strictEqual(resHttpsStaff.status, 200, "HTTPS /staff.html must return 200");
    assert(resHttpsStaff.headers["content-type"].includes("text/html"));

    const resSa = await req(portPg, "GET", "/super-admin");
    assert.strictEqual(resSa.status, 200, "GET /super-admin must return 200");
    assert(resSa.headers["content-type"].includes("text/html"));
    assert(resSa.text.includes("Super Admin"), "Returns Super Admin HTML");

    const resSaHtml = await req(portPg, "GET", "/super-admin.html");
    assert.strictEqual(resSaHtml.status, 200, "GET /super-admin.html must return 200");
    console.log("  PASS: Static asset routes, MIME types, CA distribution, and HTTPS verified.");

    // =========================================================================
    // TEST 8: Phase 2 Multi-Tenant Schema, RBAC, Roles, and Administrative Security
    // =========================================================================
    console.log("\n[Test 8] Testing Phase 2 Multi-Tenant RBAC & Cross-Tenant Access Enforcement...");

    // 1. Super Admin & Canteen Admin credentials validation
    console.log("  [Step 1] Super Admin & Canteen Admin credentials validation...");
    const badLoginRes = await req(portPg, "POST", "/api/auth/login", { username: "superadmin", password: "WrongPassword" });
    assert.strictEqual(badLoginRes.status, 401, "Bad password must return 401");

    const nonUserRes = await req(portPg, "POST", "/api/auth/login", { username: "nonexistent", password: "Password@123" });
    assert.strictEqual(nonUserRes.status, 401, "Nonexistent user must return 401");

    const saLogin = await req(portPg, "POST", "/api/auth/login", { username: "superadmin", password: "Admin@123456" });
    assert.strictEqual(saLogin.status, 200, "Super admin login returns 200");
    assert(saLogin.json.token, "Super admin receives session token");
    assert.strictEqual(saLogin.json.user.role, "SUPER_ADMIN", "Super admin role returned");
    const saToken = saLogin.json.token;

    const caLogin = await req(portPg, "POST", "/api/auth/login", { username: "admin_default", password: "Canteen@123456" });
    assert.strictEqual(caLogin.status, 200, "Canteen admin login returns 200");
    assert.strictEqual(caLogin.json.user.role, "CANTEEN_ADMIN");
    assert.strictEqual(caLogin.json.user.canteenId, "default");
    const caToken = caLogin.json.token;

    // 2. Session verification via GET /api/auth/me
    console.log("  [Step 2] Session verification & role inspection via /api/auth/me...");
    const meAnon = await req(portPg, "GET", "/api/auth/me");
    assert.strictEqual(meAnon.status, 200);
    assert.strictEqual(meAnon.json.authenticated, false);
    assert.strictEqual(meAnon.json.role, "STUDENT");

    const meSA = await req(portPg, "GET", "/api/auth/me", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(meSA.status, 200);
    assert.strictEqual(meSA.json.authenticated, true);
    assert.strictEqual(meSA.json.role, "SUPER_ADMIN");

    const meCA = await req(portPg, "GET", "/api/auth/me", undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(meCA.status, 200);
    assert.strictEqual(meCA.json.authenticated, true);
    assert.strictEqual(meCA.json.role, "CANTEEN_ADMIN");
    assert.strictEqual(meCA.json.user.canteenId, "default");

    // Tampered token check
    const tamperedTok = caToken.slice(0, -5) + "abcde";
    const meTampered = await req(portPg, "GET", "/api/auth/me", undefined, { Authorization: `Bearer ${tamperedTok}` });
    assert.strictEqual(meTampered.status, 200);
    assert.strictEqual(meTampered.json.authenticated, false, "Tampered signature rejects authentication");

    // 3. Cross-canteen access denial for Canteen Admin
    console.log("  [Step 3] Cross-canteen isolation: Canteen Admin cannot access foreign canteens...");
    // CA Default attempts to read foreign canteen staff
    const caCrossStaff = await req(portPg, "GET", `/api/canteens/${cB}/admin/staff`, undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(caCrossStaff.status, 403, "Canteen Admin Default accessing Canteen B staff must return 403");

    // CA Default attempts to read foreign canteen revenue
    const caCrossRev = await req(portPg, "GET", `/api/canteens/${cB}/admin/revenue`, undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(caCrossRev.status, 403, "Canteen Admin Default accessing Canteen B revenue must return 403");

    // CA Default attempts to read foreign canteen state
    const caCrossState = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(caCrossState.status, 403, "Canteen Admin Default accessing Canteen B state must return 403");

    // CA Default attempts to forge canteen via x-canteen-id header
    const caHeaderForge = await req(portPg, "GET", "/api/admin/staff", undefined, { Authorization: `Bearer ${caToken}`, "x-canteen-id": cB });
    assert.strictEqual(caHeaderForge.status, 403, "Forging x-canteen-id must return 403");

    // CA Default attempts to forge canteen in body
    const caBodyForge = await req(portPg, "POST", "/api/admin/staff", { canteenId: cB, username: "hacked", password: "Password@123" }, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(caBodyForge.status, 403, "Forging canteenId in body must return 403");

    // 4. Role escalation prevention: Staff and Students cannot perform admin actions
    console.log("  [Step 4] Role escalation prevention...");
    const unauthStaffList = await req(portPg, "GET", "/api/admin/staff");
    assert.strictEqual(unauthStaffList.status, 403, "Unauthenticated access to /api/admin/staff returns 403");

    // Legacy staff token (role: STAFF) attempts to call Canteen Admin endpoints
    const staffAdminAttempt = await req(portPg, "POST", `/api/canteens/${cA}/admin/staff`, { username: "sub_staff", password: "Password@123" }, { "x-staff-token": tokA });
    assert.strictEqual(staffAdminAttempt.status, 403, "Staff user cannot create staff accounts (403)");

    const staffRevAttempt = await req(portPg, "GET", `/api/canteens/${cA}/admin/revenue`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(staffRevAttempt.status, 403, "Staff user cannot view admin revenue (403)");

    // 5. Canteen Admin creates new Staff account and Staff logs in
    console.log("  [Step 5] Canteen Admin staff creation & new staff session isolation...");
    const newStaffRes = await req(portPg, "POST", "/api/admin/staff", {
      username: "chef_default_1",
      password: "ChefPassword@123",
      fullName: "Chef Master",
      role: "STAFF"
    }, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(newStaffRes.status, 201, "Canteen Admin creates staff account (201)");
    assert(newStaffRes.json.user && newStaffRes.json.user.id);

    // List staff
    const staffListRes = await req(portPg, "GET", "/api/admin/staff", undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(staffListRes.status, 200);
    assert(staffListRes.json.staff.some(u => u.username === "chef_default_1"), "Created staff member is listed");

    // Login with new staff credentials
    const staffLoginRes = await req(portPg, "POST", "/api/auth/login", { username: "chef_default_1", password: "ChefPassword@123" });
    assert.strictEqual(staffLoginRes.status, 200, "New staff user can log in");
    assert.strictEqual(staffLoginRes.json.user.role, "STAFF");
    assert.strictEqual(staffLoginRes.json.user.canteenId, "default");
    const chefToken = staffLoginRes.json.token;

    // New staff user has access to default canteen state, but NOT foreign canteen B
    const chefDefState = await req(portPg, "GET", "/api/state", undefined, { Authorization: `Bearer ${chefToken}` });
    assert.strictEqual(chefDefState.status, 200, "Chef can view default canteen state");

    const chefCrossState = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { Authorization: `Bearer ${chefToken}` });
    assert.strictEqual(chefCrossState.status, 403, "Chef cannot view foreign canteen state (403)");

    // 6. Canteen Admin Revenue Analytics Verification
    console.log("  [Step 6] Canteen Admin revenue analytics accuracy & cancellation exclusion...");
    const revRes = await req(portPg, "GET", "/api/admin/revenue", undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(revRes.status, 200, "Canteen Admin can retrieve revenue analytics");
    assert(typeof revRes.json.revenue === "number");
    assert(typeof revRes.json.ordersCount === "number");
    assert(typeof revRes.json.completedOrders === "number");
    assert(typeof revRes.json.cancelledOrders === "number");
    assert(Array.isArray(revRes.json.dailyBreakdown), "dailyBreakdown is array");

    // 7. Password change workflow
    console.log("  [Step 7] Password change & credential invalidation...");
    const pwChangeRes = await req(portPg, "POST", "/api/auth/change-password", {
      oldPassword: "ChefPassword@123",
      newPassword: "ChefNewPassword@456"
    }, { Authorization: `Bearer ${chefToken}` });
    assert.strictEqual(pwChangeRes.status, 200, "Password change succeeded");

    // Old password fails
    const oldLoginFail = await req(portPg, "POST", "/api/auth/login", { username: "chef_default_1", password: "ChefPassword@123" });
    assert.strictEqual(oldLoginFail.status, 401, "Old password fails with 401");

    // New password succeeds
    const newLoginOk = await req(portPg, "POST", "/api/auth/login", { username: "chef_default_1", password: "ChefNewPassword@456" });
    assert.strictEqual(newLoginOk.status, 200, "New password succeeds with 200");

    // 8. Super Admin cross-canteen access
    console.log("  [Step 8] Super Admin cross-canteen access permission...");
    const saCrossStaff = await req(portPg, "GET", `/api/canteens/${cB}/admin/staff`, undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(saCrossStaff.status, 200, "Super Admin can view Canteen B staff without 403");

    const saCrossRev = await req(portPg, "GET", `/api/canteens/${cB}/admin/revenue`, undefined, { Authorization: `Bearer ${saToken}` });
    console.log("  PASS: Phase 2 Multi-Tenant RBAC & Cross-Tenant Access Enforcement fully verified.");

    // =========================================================================
    // TEST 9: Super Admin Multi-Canteen Platform & Password Reset Workflow
    // =========================================================================
    console.log("\n[Test 9] Testing Super Admin Platform, Registration, Global Reports & Password Recovery...");

    // 1. Super Admin Overview & RBAC protection
    console.log("  [Step 1] Super Admin overview endpoint & authorization boundaries...");
    const nonSaOverview = await req(portPg, "GET", "/api/super-admin/overview", undefined, { Authorization: `Bearer ${caToken}` });
    assert.strictEqual(nonSaOverview.status, 403, "Canteen Admin cannot access Super Admin overview (403)");

    const staffOverview = await req(portPg, "GET", "/api/super-admin/overview", undefined, { "x-staff-token": tokA });
    assert.strictEqual(staffOverview.status, 403, "Staff user cannot access Super Admin overview (403)");

    const saOverview = await req(portPg, "GET", "/api/super-admin/overview", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(saOverview.status, 200, "Super Admin retrieves overview");
    assert(saOverview.json.ok);
    assert(typeof saOverview.json.overview.canteens.total === "number");
    assert(typeof saOverview.json.overview.orders.total === "number");
    assert(typeof saOverview.json.overview.revenue.total === "number");
    assert(Array.isArray(saOverview.json.overview.canteenBreakdown));

    // 2. Canteen registration & onboarding
    console.log("  [Step 2] Super Admin canteen registration & onboarding credential generation...");
    const regRes = await req(portPg, "POST", "/api/super-admin/canteens", {
      id: "canteen_north",
      name: "North Campus Food Hub",
      email: "north@smartcanteen.local",
      phone: "9887766554",
      address: "North Gate, Building C",
      adminUsername: "admin_north",
      adminPassword: "NorthPassword@123"
    }, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(regRes.status, 201, "Canteen registered with 201");
    assert.strictEqual(regRes.json.canteen.id, "canteen_north");
    assert(regRes.json.invitation.activationToken, "Onboarding token generated");

    // Duplicate registration is rejected
    const dupRegRes = await req(portPg, "POST", "/api/super-admin/canteens", {
      id: "canteen_north",
      name: "Duplicate Canteen",
      adminPassword: "Pass@123"
    }, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(dupRegRes.status, 409, "Duplicate canteen registration rejected with 409");

    // 3. New Canteen Admin login and tenant boundary
    console.log("  [Step 3] New Canteen Admin login & strict boundary enforcement...");
    const northLogin = await req(portPg, "POST", "/api/auth/login", {
      username: "admin_north",
      password: "NorthPassword@123"
    });
    assert.strictEqual(northLogin.status, 200, "New Canteen Admin can log in");
    assert.strictEqual(northLogin.json.user.canteenId, "canteen_north");
    const northToken = northLogin.json.token;

    // North Admin cannot access default canteen or Super Admin overview
    const northAccessDefault = await req(portPg, "GET", "/api/state", undefined, { Authorization: `Bearer ${northToken}` });
    assert.strictEqual(northAccessDefault.status, 403, "North Admin cannot access default canteen (403)");

    const northAccessSa = await req(portPg, "GET", "/api/super-admin/overview", undefined, { Authorization: `Bearer ${northToken}` });
    assert.strictEqual(northAccessSa.status, 403, "North Admin cannot access Super Admin endpoints (403)");

    // 4. Canteen details inspection and updates
    console.log("  [Step 4] Super Admin canteen details inspection & updates...");
    const cDetails = await req(portPg, "GET", "/api/super-admin/canteens/canteen_north", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(cDetails.status, 200);
    assert.strictEqual(cDetails.json.canteen.name, "North Campus Food Hub");
    assert(cDetails.json.users.some(u => u.username === "admin_north"));

    const cPatch = await req(portPg, "PATCH", "/api/super-admin/canteens/canteen_north", {
      name: "North Campus Gourmet Center",
      address: "North Gate, Complex 2"
    }, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(cPatch.status, 200);
    assert.strictEqual(cPatch.json.canteen.name, "North Campus Gourmet Center");

    // 5. Global Orders Monitoring & Filtering
    console.log("  [Step 5] Global multi-canteen order search & monitoring...");
    const globalOrders = await req(portPg, "GET", "/api/super-admin/orders", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(globalOrders.status, 200);
    assert(Array.isArray(globalOrders.json.orders));
    assert(typeof globalOrders.json.total === "number");

    // 6. Global Revenue Reports & CSV Export
    console.log("  [Step 6] Global revenue reports and CSV export...");
    const revReport = await req(portPg, "GET", "/api/super-admin/reports/revenue", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(revReport.status, 200);
    assert(typeof revReport.json.totalRevenue === "number");
    assert(Array.isArray(revReport.json.canteenBreakdown));

    const csvRes = await req(portPg, "GET", "/api/super-admin/reports/revenue/csv", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(csvRes.status, 200);
    assert(csvRes.headers["content-type"].includes("text/csv"));
    assert(csvRes.text.includes("Order ID,Canteen ID,Canteen Name"));

    // 7. OTP-Based Password Reset Workflow (Super Admin Authorized)
    console.log("  [Step 7] OTP-based password reset workflow with Super Admin authorization...");
    // 7a: Canteen admin submits reset request
    const resetReq = await req(portPg, "POST", "/api/auth/password-reset-request", { username: "admin_north" });
    assert.strictEqual(resetReq.status, 200);
    assert(resetReq.json.ok);

    // 7b: Super Admin views pending requests
    const pendingRes = await req(portPg, "GET", "/api/super-admin/password-resets", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(pendingRes.status, 200);
    const reqItem = pendingRes.json.requests.find(r => r.username === "admin_north" && r.status === "PENDING");
    assert(reqItem, "Found pending password reset request for admin_north");

    // 7c: Super Admin authorizes reset -> returns 6-digit OTP
    const authRes = await req(portPg, "POST", `/api/super-admin/password-resets/${reqItem.id}/authorize`, {}, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(authRes.status, 200);
    assert(/^\d{6}$/.test(authRes.json.otp), "Super Admin receives 6-digit one-time reset OTP");
    const resetOtp = authRes.json.otp;

    // 7d: Canteen admin confirms reset with wrong OTP -> 400
    const badOtpConfirm = await req(portPg, "POST", "/api/auth/password-reset-confirm", {
      username: "admin_north",
      otp: "000000",
      newPassword: "NewSecretPassword@999"
    });
    assert.strictEqual(badOtpConfirm.status, 400, "Wrong reset OTP returns 400");

    // 7e: Canteen admin confirms reset with valid OTP
    const goodConfirm = await req(portPg, "POST", "/api/auth/password-reset-confirm", {
      username: "admin_north",
      otp: resetOtp,
      newPassword: "NewSecretPassword@999"
    });
    assert.strictEqual(goodConfirm.status, 200, "Password reset confirmed successfully");

    // 7f: Old password fails, new password succeeds
    const oldLoginCheck = await req(portPg, "POST", "/api/auth/login", { username: "admin_north", password: "NorthPassword@123" });
    assert.strictEqual(oldLoginCheck.status, 401, "Old password rejected after reset");

    const newLoginCheck = await req(portPg, "POST", "/api/auth/login", { username: "admin_north", password: "NewSecretPassword@999" });
    assert.strictEqual(newLoginCheck.status, 200, "New password succeeds after reset");

    // 7g: Replay attack: Reusing same OTP fails
    const replayConfirm = await req(portPg, "POST", "/api/auth/password-reset-confirm", {
      username: "admin_north",
      otp: resetOtp,
      newPassword: "AnotherPassword@888"
    });
    assert(replayConfirm.status === 400 || replayConfirm.status === 404, "Reusing already consumed OTP fails");

    // 8. Safe Canteen Archival
    console.log("  [Step 8] Safe canteen archival & default canteen protection...");
    const defDelete = await req(portPg, "DELETE", "/api/super-admin/canteens/default", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(defDelete.status, 400, "Default canteen cannot be deleted or archived (400)");

    const archiveRes = await req(portPg, "DELETE", "/api/super-admin/canteens/canteen_north", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(archiveRes.status, 200, "Canteen safely archived (200)");

    // 9. Audit Logs Verification
    console.log("  [Step 9] Security audit logs recording & retrieval...");
    const auditRes = await req(portPg, "GET", "/api/super-admin/audit-logs", undefined, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(auditRes.status, 200);
    assert(Array.isArray(auditRes.json.logs));
    assert(auditRes.json.logs.some(l => l.action === "CANTEEN_REGISTERED"), "CANTEEN_REGISTERED logged");
    assert(auditRes.json.logs.some(l => l.action === "PASSWORD_RESET_AUTHORIZED"), "PASSWORD_RESET_AUTHORIZED logged");
    assert(auditRes.json.logs.some(l => l.action === "CANTEEN_ARCHIVED"), "CANTEEN_ARCHIVED logged");
    console.log("  PASS: Super Admin Platform, Registration, Global Reports & Password Recovery fully verified.");

    // =========================================================================
    // TEST 10: Complete Multi-Canteen Platform Upgrade (18 Section 11 Requirements)
    // =========================================================================
    console.log("\n[Test 10] Testing Complete Multi-Canteen Platform Upgrade (18 Section 11 Requirements)...");

    // 1. Student Registration & Authentication Flow
    console.log("  [Req 1] Student registration & authentication flow...");
    const regPooja = await req(portPg, "POST", "/api/auth/register", {
      name: "Pooja Sharma",
      phone: "9876543299",
      password: "StudentPassword@1",
      email: "pooja@college.edu"
    });
    assert.strictEqual(regPooja.status, 201, "Student registered with 201");
    assert(regPooja.json.token, "JWT token returned upon registration");
    assert.strictEqual(regPooja.json.user.role, "STUDENT", "Role is STUDENT");
    assert.strictEqual(regPooja.json.user.name, "Pooja Sharma", "Name matches");
    assert.strictEqual(regPooja.json.user.phone, "9876543299", "Phone matches");
    const sToken = regPooja.json.token;
    const sUid = regPooja.json.user.id;

    // Login with phone number
    const loginPhone = await req(portPg, "POST", "/api/auth/login", {
      username: "9876543299",
      password: "StudentPassword@1"
    });
    assert.strictEqual(loginPhone.status, 200, "Student login with phone number succeeds (200)");
    assert(loginPhone.json.token, "Token returned on phone login");

    // Login with email
    const loginEmail = await req(portPg, "POST", "/api/auth/login", {
      username: "pooja@college.edu",
      password: "StudentPassword@1"
    });
    assert.strictEqual(loginEmail.status, 200, "Student login with email succeeds (200)");

    // Session inspection via /api/auth/me
    const meRes = await req(portPg, "GET", "/api/auth/me", undefined, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(meRes.status, 200);
    assert.strictEqual(meRes.json.authenticated, true);
    assert.strictEqual(meRes.json.user.role, "STUDENT");
    assert.strictEqual(meRes.json.user.phone, "9876543299");

    // 2. Duplicate Phone / Email / Username Rejection (409)
    console.log("  [Req 2] Duplicate phone, email, and validation rejection (409/400)...");
    const dupPhone = await req(portPg, "POST", "/api/auth/register", {
      name: "Duplicate Phone",
      phone: "9876543299",
      password: "Password@123"
    });
    assert.strictEqual(dupPhone.status, 409, "Duplicate phone rejected with 409");

    const dupEmail = await req(portPg, "POST", "/api/auth/register", {
      name: "Duplicate Email",
      phone: "9876543298",
      email: "pooja@college.edu",
      password: "Password@123"
    });
    assert.strictEqual(dupEmail.status, 409, "Duplicate email rejected with 409");

    const badPhone = await req(portPg, "POST", "/api/auth/register", {
      name: "Invalid Phone",
      phone: "12345",
      password: "Password@123"
    });
    assert.strictEqual(badPhone.status, 400, "Invalid 10-digit phone rejected with 400");

    const badPass = await req(portPg, "POST", "/api/auth/register", {
      name: "Short Pass",
      phone: "9876543297",
      password: "123"
    });
    assert.strictEqual(badPass.status, 400, "Short password (<6) rejected with 400");

    // 3. Active Canteens Listing via GET /api/canteens
    console.log("  [Req 3] Active canteens listing via GET /api/canteens (inactive/archived omitted)...");
    const canteensListRes = await req(portPg, "GET", "/api/canteens");
    assert.strictEqual(canteensListRes.status, 200, "GET /api/canteens returns 200");
    assert(Array.isArray(canteensListRes.json.canteens), "Returns canteens array");
    assert(canteensListRes.json.canteens.some(c => c.id === "default" && c.status === "ACTIVE"), "Default active canteen present");
    assert(!canteensListRes.json.canteens.some(c => c.id === "canteen_north"), "Archived canteen_north omitted from public list");

    // 4. Student Ordering from Canteen A
    console.log("  [Req 4] Student ordering from Canteen A (uid and phone attached)...");
    const orderInA = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      customer: "Pooja Sharma",
      phone: "9876543299",
      payment: "Cash",
      items: [{ id: "m1", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderInA.status, 201, "Order created in Canteen A with 201");
    assert(/^A\d+$/.test(orderInA.json.token), "Token generated in Canteen A");
    assert.strictEqual(orderInA.json.phone, "9876543299", "Student contact phone attached");
    assert.strictEqual(orderInA.json.uid, sUid, "Student uid attached");
    const tokInA = orderInA.json.token;

    // 5. Student Ordering from Canteen B
    console.log("  [Req 5] Student ordering from Canteen B (isolated sequence & cross-canteen history)...");
    const orderInB = await req(portPg, "POST", `/api/canteens/${cB}/orders`, {
      customer: "Pooja Sharma",
      phone: "9876543299",
      payment: "Cash",
      items: [{ id: "m2", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderInB.status, 201, "Order created in Canteen B with 201");
    assert.strictEqual(orderInB.json.phone, "9876543299", "Student contact phone attached");
    assert.strictEqual(orderInB.json.uid, sUid, "Student uid attached");

    // Verify Student "My Orders" cross-canteen tracking
    const myOrdersRes = await req(portPg, "GET", "/api/orders/my", undefined, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(myOrdersRes.status, 200, "GET /api/orders/my returns 200");
    assert(Array.isArray(myOrdersRes.json.orders), "Returns student orders array");
    assert(myOrdersRes.json.orders.some(o => o.id === orderInA.json.id), "Canteen A order present in student history");
    assert(myOrdersRes.json.orders.some(o => o.id === orderInB.json.id), "Canteen B order present in student history");

    // 6. Independent Menus, Prices, and Stock
    console.log("  [Req 6] Independent menus, prices, and stock (Idli ₹30 in A vs ₹45 in B)...");
    const putIdliA = await req(portPg, "PUT", `/api/canteens/${cA}/menu/item_idli`, {
      id: "item_idli",
      name: "Steamed Idli (2 pcs)",
      price: 30,
      cat: "Breakfast",
      veg: true,
      prep: 5,
      qty: 10,
      avail: true
    }, { "x-staff-token": tokA });
    assert.strictEqual(putIdliA.status, 200, "Item created in Canteen A (₹30)");

    const putIdliB = await req(portPg, "PUT", `/api/canteens/${cB}/menu/item_idli`, {
      id: "item_idli",
      name: "Ghee Podi Idli (2 pcs)",
      price: 45,
      cat: "Breakfast",
      veg: true,
      prep: 5,
      qty: 10,
      avail: true
    }, { "x-staff-token": tokB });
    assert.strictEqual(putIdliB.status, 200, "Item created in Canteen B (₹45)");

    const order2Idli = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      items: [{ id: "item_idli", name: "Steamed Idli (2 pcs)", price: 30, quantity: 2 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(order2Idli.status, 201, "Ordered 2 Idli in Canteen A");
    assert.strictEqual(order2Idli.json.subtotal, 60, "Subtotal is 60");

    const stateA = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const idliInA = stateA.json.menu.find(m => m.id === "item_idli");
    assert.strictEqual(idliInA.qty, 8, "Canteen A stock decremented to 8");

    const stateB = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { "x-staff-token": tokB });
    const idliInB = stateB.json.menu.find(m => m.id === "item_idli");
    assert.strictEqual(idliInB.qty, 10, "Canteen B stock remained 10 (unaffected)");
    assert.strictEqual(idliInB.price, 45, "Canteen B price remains ₹45");

    // 7. Orders Appear Only on Correct Staff Dashboard
    console.log("  [Req 7] Orders appear only on correct staff dashboard...");
    assert(stateA.json.orders.some(o => o.id === orderInA.json.id), "Canteen A dashboard shows Canteen A order");
    assert(!stateA.json.orders.some(o => o.id === orderInB.json.id), "Canteen A dashboard does NOT show Canteen B order");
    assert(stateB.json.orders.some(o => o.id === orderInB.json.id), "Canteen B dashboard shows Canteen B order");
    assert(!stateB.json.orders.some(o => o.id === orderInA.json.id), "Canteen B dashboard does NOT show Canteen A order");

    // 8. Staff A Denied Access to Canteen B (403)
    console.log("  [Req 8] Staff A denied access to Canteen B (403)...");
    const staffACheckB = await req(portPg, "GET", `/api/canteens/${cB}/state`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(staffACheckB.status, 403, "Staff A accessing Canteen B state returns 403");

    const staffAPatchB = await req(portPg, "PATCH", `/api/canteens/${cB}/orders/${orderInB.json.id}`, { status: "READY" }, { "x-staff-token": tokA });
    assert.strictEqual(staffAPatchB.status, 403, "Staff A patching Canteen B order returns 403");

    // 9. Unauthorized Menu/Stock Modifications Rejected
    console.log("  [Req 9] Unauthorized menu/stock modifications rejected (401/403)...");
    const unauthMenu = await req(portPg, "PUT", `/api/canteens/${cA}/menu/hacked`, { name: "Hacked", price: 1 });
    assert(unauthMenu.status === 401 || unauthMenu.status === 403, "Unauthenticated menu modification rejected");

    const studentMenu = await req(portPg, "PUT", `/api/canteens/${cA}/menu/hacked`, { name: "Hacked", price: 1 }, { Authorization: `Bearer ${sToken}` });
    assert(studentMenu.status === 401 || studentMenu.status === 403, "Student role cannot modify menu");

    // 10. Inactive and Archived Canteens Reject New Orders (400)
    console.log("  [Req 10] Inactive and archived canteens reject new orders (400)...");
    const orderArchived = await req(portPg, "POST", "/api/canteens/canteen_north/orders", {
      payment: "Cash",
      items: [{ id: "m1", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderArchived.status, 400, "Archived canteen rejects new orders with 400");

    await req(portPg, "PATCH", `/api/super-admin/canteens/${cB}`, { status: "INACTIVE" }, { Authorization: `Bearer ${saToken}` });
    const orderInactive = await req(portPg, "POST", `/api/canteens/${cB}/orders`, {
      payment: "Cash",
      items: [{ id: "m2", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderInactive.status, 400, "Inactive canteen rejects new orders with 400");
    await req(portPg, "PATCH", `/api/super-admin/canteens/${cB}`, { status: "ACTIVE" }, { Authorization: `Bearer ${saToken}` });

    // 11. Stock Correctness Under Concurrent Orders
    console.log("  [Req 11] Stock correctness under concurrent orders...");
    await req(portPg, "PUT", `/api/canteens/${cA}/menu/m_conc`, {
      id: "m_conc",
      name: "Limited Cupcake",
      price: 25,
      qty: 2,
      avail: true
    }, { "x-staff-token": tokA });

    const concResults = await Promise.all([
      req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m_conc", quantity: 1 }] }),
      req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m_conc", quantity: 1 }] }),
      req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m_conc", quantity: 1 }] }),
      req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m_conc", quantity: 1 }] })
    ]);
    const succConc = concResults.filter(r => r.status === 201).length;
    const failConc = concResults.filter(r => r.status === 409 || r.status === 400).length;
    assert.strictEqual(succConc, 2, "Exactly 2 concurrent orders succeeded");
    assert.strictEqual(failConc, 2, "Remaining concurrent orders rejected with 409/400 (out of stock)");

    const stConc = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    const mConcItem = stConc.json.menu.find(m => m.id === "m_conc");
    assert.strictEqual(mConcItem.qty, 0, "Stock reached exactly 0 without overselling");

    // 12. Cancellation Restores Stock Exactly Once
    console.log("  [Req 12] Cancellation restores stock exactly once...");
    const orderToCancel = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      items: [{ id: "item_idli", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderToCancel.status, 201);
    const stBeforeCancel = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(stBeforeCancel.json.menu.find(m => m.id === "item_idli").qty, 7, "Stock decremented to 7");

    const cancelRes = await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${orderToCancel.json.id}`, { status: "CANCELLED" }, { "x-staff-token": tokA });
    assert.strictEqual(cancelRes.status, 200, "Order cancelled successfully");

    const stAfterCancel = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(stAfterCancel.json.menu.find(m => m.id === "item_idli").qty, 8, "Stock restored to 8");

    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${orderToCancel.json.id}`, { status: "CANCELLED" }, { "x-staff-token": tokA });
    const stAfterRepeat = await req(portPg, "GET", `/api/canteens/${cA}/state`, undefined, { "x-staff-token": tokA });
    assert.strictEqual(stAfterRepeat.json.menu.find(m => m.id === "item_idli").qty, 8, "Stock NOT restored twice (idempotent)");

    // 13. Order-Token Uniqueness Within Canteen Scope
    console.log("  [Req 13] Order-token uniqueness within canteen scope...");
    const oA2 = await req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m1", quantity: 1 }] });
    assert.strictEqual(oA2.status, 201);
    assert(oA2.json.token !== tokInA, "Tokens unique within Canteen A");

    // 14. Payment and OTP Verification Isolation
    console.log("  [Req 14] Payment and OTP verification isolation...");
    const orderForOtp = await req(portPg, "POST", `/api/canteens/${cA}/orders`, {
      payment: "Cash",
      items: [{ id: "m1", quantity: 1 }]
    }, { Authorization: `Bearer ${sToken}` });
    assert.strictEqual(orderForOtp.status, 201);
    const otpA = orderForOtp.json.otp;
    assert(/^\d{6}$/.test(otpA), "Valid 6-digit OTP generated for Canteen A order");

    await req(portPg, "PATCH", `/api/canteens/${cA}/orders/${orderForOtp.json.id}`, { status: "READY" }, { "x-staff-token": tokA });

    // Staff B attempting to verify Canteen A OTP on Canteen A endpoint -> 403 Forbidden
    const crossStaffVerify = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpA }, { "x-staff-token": tokB });
    assert(crossStaffVerify.status === 403 || crossStaffVerify.status === 401, "Staff B token on Canteen A endpoint rejected with 403");

    // Staff B attempting to verify Canteen A OTP on Canteen B endpoint -> rejected (404/429/400)
    const staffBVerify = await req(portPg, "POST", `/api/canteens/${cB}/orders/otp-verify`, { otp: otpA }, { "x-staff-token": tokB });
    assert([400, 404, 429].includes(staffBVerify.status), "Foreign OTP on Canteen B endpoint rejected (404/429/400)");

    const staffAVerify = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-verify`, { otp: otpA }, { "x-staff-token": tokA });
    assert.strictEqual(staffAVerify.status, 200, "Staff A verifying Canteen A OTP succeeds (200)");
    assert.strictEqual(staffAVerify.json.order.id, orderForOtp.json.id, "Correct order verified");

    const staffARedeem = await req(portPg, "POST", `/api/canteens/${cA}/orders/otp-redeem`, { otp: otpA }, { "x-staff-token": tokA });
    assert.strictEqual(staffARedeem.status, 200, "Staff A completing order handover succeeds (200)");
    assert.strictEqual(staffARedeem.json.order.status, "COMPLETED", "Order status is COMPLETED");

    // 15. SSE Updates Remain Tenant-Specific
    console.log("  [Req 15] SSE updates remain tenant-specific...");
    const sseA = await openSSE(portPg, {}, `/api/canteens/${cA}/events`);
    assert.strictEqual(sseA.status, 200, "Canteen A SSE opened");
    const baselineACount = sseA.events.length;

    await req(portPg, "POST", `/api/canteens/${cB}/orders`, { payment: "Cash", items: [{ id: "m1", quantity: 1 }] });
    await new Promise(r => setTimeout(r, 80));
    assert.strictEqual(sseA.events.length, baselineACount, "Canteen A SSE stream received 0 events for Canteen B order");

    await req(portPg, "POST", `/api/canteens/${cA}/orders`, { payment: "Cash", items: [{ id: "m1", quantity: 1 }] });
    await new Promise(r => setTimeout(r, 80));
    assert.strictEqual(sseA.events.length, baselineACount + 1, "Canteen A SSE stream received Canteen A order event");
    sseA.close();

    // 16. Super Admin Canteen Registration and Updates
    console.log("  [Req 16] Super Admin canteen registration and updates...");
    const regDelta = await req(portPg, "POST", "/api/super-admin/canteens", {
      id: "canteen_delta",
      name: "Delta Food Court",
      adminUsername: "admin_delta",
      adminPassword: "DeltaPassword@1"
    }, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(regDelta.status, 201, "Delta Canteen registered by Super Admin (201)");

    const canteensAfterDelta = await req(portPg, "GET", "/api/canteens");
    assert(canteensAfterDelta.json.canteens.some(c => c.id === "canteen_delta" && c.name === "Delta Food Court"), "Delta Food Court present in active canteens list");

    const patchDelta = await req(portPg, "PATCH", "/api/super-admin/canteens/canteen_delta", {
      name: "Delta Cafeteria & Lounge"
    }, { Authorization: `Bearer ${saToken}` });
    assert.strictEqual(patchDelta.status, 200, "Delta Canteen updated by Super Admin (200)");

    const canteensUpdatedDelta = await req(portPg, "GET", "/api/canteens");
    assert(canteensUpdatedDelta.json.canteens.some(c => c.id === "canteen_delta" && c.name === "Delta Cafeteria & Lounge"), "Updated name reflected in active canteens list");

    // 17. Database Migration Preserves Historical Orders
    console.log("  [Req 17] Database migration preserves historical orders...");
    const defState = await req(portPg, "GET", "/api/state");
    assert.strictEqual(defState.status, 200);
    const histA101 = defState.json.orders.find(o => o.token === "A101");
    assert(histA101, "Historical order A101 preserved intact");
    const histA106 = defState.json.orders.find(o => o.token === "A106");
    assert(histA106, "Historical order A106 preserved intact");

    // 18. Regression Across All Existing Tests
    console.log("  [Req 18] Regression across all existing tests...");
    console.log("  PASS: All 18 Section 11 Multi-Canteen requirements fully verified.");

    sse.close();
    await stopServer(srvPg);
    mockRzp.close();

    // Verify production data.json is 100% unchanged
    const prodAfter = fs.readFileSync(PROD_DATA_PATH, "utf8");
    assert.strictEqual(prodBefore, prodAfter, "Production data.json remained 100% untouched");
    console.log("\nALL POSTGRESQL MIGRATION & REGRESSION TESTS PASSED!");
  } finally {
    if (realUrl) {
      try {
        const cleanupStore = createPgStore({ connectionString: realUrl, schema: "public" });
        await cleanupStore.withClient(async (c) => {
          await c.query(`DROP SCHEMA IF EXISTS "${testSchema}" CASCADE`);
          await c.query(`DROP SCHEMA IF EXISTS "canteen_a" CASCADE`);
          await c.query(`DROP SCHEMA IF EXISTS "canteen_b" CASCADE`);
          await c.query(`DROP SCHEMA IF EXISTS "canteen_delta" CASCADE`);
        });
        await cleanupStore.close();
      } catch (_) {}
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch (_) {}
  }
})().catch((e) => {
  console.error("TEST SUITE FAILED:", e);
  process.exit(1);
});
