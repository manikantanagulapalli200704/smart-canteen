// Smart Canteen - Real PostgreSQL Integration Test Harness
// Usage: npm.cmd run test:real
// Uses a real PostgreSQL database and disposable test schemas.
// Never intentionally modifies production data.json.

const http = require("http");
const fs = require("fs");
const path = require("path");
const os = require("os");
const assert = require("assert");
const { spawn } = require("child_process");
const { Pool } = require("pg");
const { migrateJsonToPg } = require("./migrate-json-to-pg");
const { exportPgToJson } = require("./export-pg-to-json");
const { createPgStore } = require("./db-pg");

const SERVER_PATH = path.join(__dirname, "server.js");
const PROD_DATA_PATH = path.join(__dirname, "data.json");
const rawConnStr =
  process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || "";

const isRealPg = Boolean(
  rawConnStr &&
  (rawConnStr.startsWith("postgresql://") ||
    rawConnStr.startsWith("postgres://")) &&
  !rawConnStr.startsWith("pglite:")
);

function printSkippedReport() {
  console.log("================================================================================");
  console.log(" SMART CANTEEN — REAL POSTGRESQL INTEGRATION TEST HARNESS");
  console.log("================================================================================");
  console.log(
    "[Real PostgreSQL Verification] STATUS: SKIPPED (No real PostgreSQL instance configured)"
  );
  console.log("");
  console.log("Set TEST_DATABASE_URL in PowerShell before running this test:");
  console.log(
    '$env:TEST_DATABASE_URL = "postgresql://postgres:YOUR_PASSWORD@127.0.0.1:5432/smart_canteen_test"'
  );
  console.log("Then run: npm.cmd run test:real");
}

if (!isRealPg) {
  printSkippedReport();
  process.exit(0);
}

function req(port, method, urlPath, bodyObj, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload =
      bodyObj !== undefined ? JSON.stringify(bodyObj) : null;
    const h = { ...headers };

    if (payload !== null) {
      h["Content-Type"] = "application/json";
      h["Content-Length"] = Buffer.byteLength(payload);
    }

    const r = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: urlPath,
        method,
        headers: h
      },
      (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(b);
          } catch (_) {}
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: b,
            json
          });
        });
      }
    );

    r.on("error", reject);
    if (payload !== null) r.write(payload);
    r.end();
  });
}

function openSSE(port, headers = {}, urlPath = "/api/events") {
  return new Promise((resolve, reject) => {
    const events = [];
    const r = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: urlPath,
        method: "GET",
        headers
      },
      (res) => {
        if (res.statusCode >= 400) {
          let errBody = "";
          res.on("data", (c) => (errBody += c));
          res.on("end", () => {
            let json = null;
            try {
              json = JSON.parse(errBody);
            } catch (_) {}
            resolve({
              status: res.statusCode,
              text: errBody,
              json,
              events: [],
              close: () => {}
            });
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
                try {
                  events.push(JSON.parse(line.slice(6)));
                } catch (_) {}
              }
            }
          }

          if (events.length >= 1 && !r._resolved) {
            r._resolved = true;
            resolve({
              status: res.statusCode,
              events,
              close: () => r.destroy()
            });
          }
        });
      }
    );

    r.on("error", (e) => {
      if (!r._resolved) reject(e);
    });
    r.end();
  });
}

function startServer(envOverrides) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [SERVER_PATH], {
      env: { ...process.env, ...envOverrides },
      stdio: ["ignore", "pipe", "pipe"]
    });

    let out = "";
    let err = "";
    let settled = false;

    proc.stdout.on("data", (d) => {
      out += d.toString();

      if (!settled && out.includes("SmartCanteen is running")) {
        settled = true;
        resolve({
          proc,
          getOut: () => out,
          getErr: () => err
        });
      }
    });

    proc.stderr.on("data", (d) => {
      err += d.toString();
    });

    proc.on("exit", (code) => {
      if (!settled) {
        settled = true;
        resolve({
          proc,
          exitedEarly: true,
          exitCode: code,
          getOut: () => out,
          getErr: () => err
        });
      }
    });

    proc.on("error", reject);
  });
}

async function stopServer(s) {
  if (!s || !s.proc || s.proc.exitCode !== null) return;

  await new Promise((resolve) => {
    s.proc.once("exit", resolve);
    s.proc.kill();
  });
}

(async () => {
  const prodBefore = fs.readFileSync(PROD_DATA_PATH, "utf8");
  const tmpRoot = fs.mkdtempSync(
    path.join(os.tmpdir(), "sc-realpg-test-")
  );

  const maskedConn = rawConnStr.replace(/:[^:@]+@/, ":***@");
  const suffix = Date.now();
  const testSchema = "test_real_pg_" + suffix;
  const cA = "canteen_real_a_" + suffix;
  const cB = "canteen_real_b_" + suffix;

  const sslEnv = String(process.env.DATABASE_SSL || "").toLowerCase();
  const urlHasSsl =
    /sslmode=require|sslmode=no-verify|ssl=true/i.test(rawConnStr);

  const useSsl =
    sslEnv === "true" ||
    sslEnv === "1" ||
    sslEnv === "require" ||
    (sslEnv !== "false" &&
      sslEnv !== "disable" &&
      urlHasSsl);

  let srvPg;
  let mockRzp;
  let sse;

  console.log("================================================================================");
  console.log(" SMART CANTEEN — REAL POSTGRESQL INTEGRATION TEST SUITE");
  console.log("================================================================================");
  console.log(`Target Database: ${maskedConn}`);
  console.log(`Disposable Test Schema: ${testSchema}`);
  console.log("");

  // Step 1: Check the PostgreSQL connection.
  const probePool = new Pool({
    connectionString: rawConnStr,
    ssl: useSsl
      ? { rejectUnauthorized: sslEnv === "verify-full" }
      : false,
    connectionTimeoutMillis: 10000
  });

  let pgClient;

  try {
    pgClient = await probePool.connect();

    const verRes = await pgClient.query("SELECT version()");
    const infoRes = await pgClient.query(
      "SELECT current_database() AS db, current_user AS usr"
    );

    console.log(`Server Engine: ${verRes.rows[0].version}`);
    console.log(
      `Connected As: ${infoRes.rows[0].usr} @ ${infoRes.rows[0].db}`
    );
  } finally {
    if (pgClient) pgClient.release();
    await probePool.end();
  }

  try {
    // TEST 1: Migration, repeat migration and export.
    console.log(
      "\n[Test 1] Testing PostgreSQL migration and JSON export..."
    );

    const isolatedJsonCopy = path.join(
      tmpRoot,
      "source-data.json"
    );

    fs.copyFileSync(PROD_DATA_PATH, isolatedJsonCopy);
    const sourceData = JSON.parse(prodBefore);

    const sharedStore = createPgStore({
      connectionString: rawConnStr,
      schema: testSchema
    });

    try {
      const mig1 = await migrateJsonToPg({
        dataFile: isolatedJsonCopy,
        pgStore: sharedStore
      });

      assert.strictEqual(mig1.menu.length, sourceData.menu.length);
      assert.strictEqual(mig1.orders.length, sourceData.orders.length);
      assert.strictEqual(mig1.lastToken, sourceData.lastToken);
      assert.deepStrictEqual(mig1.menu, sourceData.menu);
      assert.deepStrictEqual(mig1.orders, sourceData.orders);

      const mig2 = await migrateJsonToPg({
        dataFile: isolatedJsonCopy,
        pgStore: sharedStore
      });

      assert.strictEqual(mig2.menu.length, sourceData.menu.length);
      assert.strictEqual(mig2.orders.length, sourceData.orders.length);

      const exportedJsonPath = path.join(
        tmpRoot,
        "exported-data.json"
      );

      await exportPgToJson({
        outFile: exportedJsonPath,
        pgStore: sharedStore
      });

      const exportedData = JSON.parse(
        fs.readFileSync(exportedJsonPath, "utf8")
      );

      assert.deepStrictEqual(exportedData, sourceData);

      console.log(
        "  PASS: Migration, idempotency and JSON export."
      );
    } finally {
      await sharedStore.close();
    }

    // TEST 2: Run the app against the test schema.
    console.log(
      "\n[Test 2] Testing live server, orders, stock and payments..."
    );

    const KEY_SECRET = "real_pg_test_secret";
    let mockRzpMode = "ok";

    mockRzp = http.createServer((q, res) => {
      q.on("data", () => {});
      q.on("end", () => {
        if (mockRzpMode === "fail") {
          res.writeHead(500, {
            "Content-Type": "application/json"
          });
          res.end(
            JSON.stringify({
              error: { description: "Gateway failure" }
            })
          );
        } else {
          res.writeHead(200, {
            "Content-Type": "application/json"
          });
          res.end(
            JSON.stringify({ id: "order_rzp_" + Date.now() })
          );
        }
      });
    });

    await new Promise((resolve, reject) => {
      mockRzp.once("error", reject);
      mockRzp.listen(0, "127.0.0.1", resolve);
    });

    const rzpPort = mockRzp.address().port;
    const dummyJsonPath = path.join(
      tmpRoot,
      "must-not-be-written.json"
    );
    const portPg = 34305;

    srvPg = await startServer({
      PORT: String(portPg),
      STORAGE_MODE: "postgres",
      DATABASE_URL: rawConnStr,
      PG_SCHEMA: testSchema,
      DATA_FILE: dummyJsonPath,
      STAFF_PIN: "1234",
      RAZORPAY_KEY_ID: "rzp_test_key",
      RAZORPAY_KEY_SECRET: KEY_SECRET,
      RAZORPAY_BASE_URL: `http://127.0.0.1:${rzpPort}`
    });

    assert(
      !srvPg.exitedEarly,
      `PostgreSQL test server failed to start. Output: ${
        srvPg.getOut()
      } ${srvPg.getErr()}`
    );

    const loginRes = await req(
      portPg,
      "POST",
      "/api/staff",
      { pin: "1234" }
    );

    assert.strictEqual(loginRes.status, 200);
    const staffTok = loginRes.json.staffToken;

    sse = await openSSE(portPg, {
      "x-staff-token": staffTok
    });

    assert.strictEqual(sse.status, 200);
    assert.strictEqual(sse.events.length, 1);

    // Set stock for concurrency testing.
    const stockRes = await req(
      portPg,
      "PATCH",
      "/api/menu/m3",
      { qty: 3, avail: true },
      { "x-staff-token": staffTok }
    );

    assert.strictEqual(stockRes.status, 200);

    const concOrders = await Promise.all(
      Array.from({ length: 7 }, (_, i) =>
        req(portPg, "POST", "/api/orders", {
          payment: "Cash",
          customer: "Student" + i,
          items: [{ id: "m3", quantity: 1 }]
        })
      )
    );

    const okOrders = concOrders.filter(
      (r) => r.status === 201
    );

    const conflictOrders = concOrders.filter(
      (r) => r.status === 409
    );

    assert.strictEqual(okOrders.length, 3);
    assert.strictEqual(conflictOrders.length, 4);

    const cancelRes = await req(
      portPg,
      "PATCH",
      `/api/orders/${okOrders[0].json.id}`,
      { status: "CANCELLED" },
      { "x-staff-token": staffTok }
    );

    assert.strictEqual(cancelRes.status, 200);

    const stateAfterCx = await req(
      portPg,
      "GET",
      "/api/state"
    );

    assert.strictEqual(
      stateAfterCx.json.menu.find((x) => x.id === "m3").qty,
      1
    );

    mockRzpMode = "fail";

    const failCard = await req(
      portPg,
      "POST",
      "/api/orders",
      {
        payment: "Card",
        items: [{ id: "m3", quantity: 1 }]
      }
    );

    assert.strictEqual(failCard.status, 502);

    const stateAfterCardFail = await req(
      portPg,
      "GET",
      "/api/state"
    );

    assert.strictEqual(
      stateAfterCardFail.json.menu.find((x) => x.id === "m3").qty,
      1
    );

    console.log(
      "  PASS: Live server, concurrent orders, stock and payment failure."
    );

    // TEST 3: Multi-canteen authorization.
    console.log(
      "\n[Test 3] Testing multi-canteen authorization..."
    );

    const logA = await req(
      portPg,
      "POST",
      `/api/canteens/${cA}/staff`,
      { pin: "1234" }
    );

    assert.strictEqual(logA.status, 200);
    const tokA = logA.json.staffToken;

    const logB = await req(
      portPg,
      "POST",
      `/api/canteens/${cB}/staff`,
      { pin: "1234" }
    );

    assert.strictEqual(logB.status, 200);

    const oARes = await req(
      portPg,
      "POST",
      `/api/canteens/${cA}/orders`,
      {
        payment: "Cash",
        customer: "Alice",
        items: [{ id: "m1", quantity: 1 }]
      }
    );

    assert.strictEqual(oARes.status, 201);
    const orderA = oARes.json;

    const oBRes = await req(
      portPg,
      "POST",
      `/api/canteens/${cB}/orders`,
      {
        payment: "Cash",
        customer: "Bob",
        items: [{ id: "m1", quantity: 2 }]
      }
    );

    assert.strictEqual(oBRes.status, 201);
    const orderB = oBRes.json;

    const s1 = await req(
      portPg,
      "GET",
      `/api/canteens/${cB}/state`,
      undefined,
      { "x-staff-token": tokA }
    );

    assert.strictEqual(s1.status, 403);

    const s2 = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/orders/${orderB.id}`,
      { status: "CANCELLED" },
      { "x-staff-token": tokA }
    );

    assert.strictEqual(s2.status, 403);

    const s3 = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cB}/menu/m1`,
      { qty: 0, avail: false },
      { "x-staff-token": tokA }
    );

    assert.strictEqual(s3.status, 403);

    const s4 = await req(
      portPg,
      "POST",
      `/api/canteens/${cB}/orders/${orderA.id}/card-verify`,
      {},
      { "x-order-key": orderA.key }
    );

    assert(
      s4.status === 401 || s4.status === 404
    );

    const s5Staff = await openSSE(
      portPg,
      { "x-staff-token": tokA },
      `/api/canteens/${cB}/events`
    );

    assert.strictEqual(s5Staff.status, 403);

    const s6Hdr = await req(
      portPg,
      "GET",
      "/api/state",
      undefined,
      {
        "x-staff-token": tokA,
        "x-canteen-id": cB
      }
    );

    assert.strictEqual(s6Hdr.status, 403);

    const s6Body = await req(
      portPg,
      "PATCH",
      `/api/canteens/${cA}/orders/${orderA.id}`,
      { canteenId: cB, status: "READY" },
      { "x-staff-token": tokA }
    );

    assert.strictEqual(s6Body.status, 403);

    const s6Sql = await req(
      portPg,
      "GET",
      "/api/canteens/bad;injection/state"
    );

    assert.strictEqual(s6Sql.status, 400);

    console.log(
      "  PASS: Multi-canteen authorization checks."
    );

    // Verify that production data.json was not changed.
    const prodAfter = fs.readFileSync(PROD_DATA_PATH, "utf8");
    assert.strictEqual(prodBefore, prodAfter);

    console.log("\n================================================================================");
    console.log(" REAL POSTGRESQL VERIFICATION RESULT: ALL TESTS PASSED");
    console.log("================================================================================");
  } finally {
    if (sse) sse.close();

    if (srvPg) {
      await stopServer(srvPg).catch(() => {});
    }

    if (mockRzp) {
      await new Promise((resolve) => {
        if (!mockRzp.listening) return resolve();
        mockRzp.close(resolve);
      });
    }

    // Remove only the disposable test schemas.
    const cleanPool = new Pool({
      connectionString: rawConnStr,
      ssl: useSsl
        ? { rejectUnauthorized: sslEnv === "verify-full" }
        : false,
      connectionTimeoutMillis: 10000
    });

    try {
      const c = await cleanPool.connect();

      try {
        await c.query(
          `DROP SCHEMA IF EXISTS "${testSchema}" CASCADE`
        );
        await c.query(
          `DROP SCHEMA IF EXISTS "canteen_${cA}" CASCADE`
        );
        await c.query(
          `DROP SCHEMA IF EXISTS "canteen_${cB}" CASCADE`
        );
      } finally {
        c.release();
      }

      console.log("[Teardown] Disposable test schemas cleaned up.");
    } catch (e) {
      console.warn(
        "[Teardown Warning] Could not drop test schemas:",
        e.message
      );
    } finally {
      await cleanPool.end();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }
})().catch((e) => {
  console.error("\nREAL POSTGRESQL TEST FAILED:", e);
  process.exitCode = 1;
});
