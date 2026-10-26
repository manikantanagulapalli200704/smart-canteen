// generate-ssl.js - Generates local Root CA and IP-SAN TLS certificates for SmartCanteen
const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

const SSL_DIR = path.join(__dirname, "ssl");
const PUB_DIR = path.join(__dirname, "public");
if (!fs.existsSync(SSL_DIR)) fs.mkdirSync(SSL_DIR, { recursive: true });
if (!fs.existsSync(PUB_DIR)) fs.mkdirSync(PUB_DIR, { recursive: true });

function getOpenSslPath() {
  if (process.env.OPENSSL_BIN && fs.existsSync(process.env.OPENSSL_BIN)) {
    return process.env.OPENSSL_BIN;
  }
  const candidates = [
    "C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
    "C:\\Program Files (x86)\\Git\\usr\\bin\\openssl.exe",
    "openssl"
  ];
  for (const c of candidates) {
    try {
      execFileSync(c, ["version"], { stdio: "ignore" });
      return c;
    } catch (_) {}
  }
  throw new Error("OpenSSL binary not found. Please install Git for Windows or OpenSSL.");
}

const openssl = getOpenSslPath();
console.log(`[SSL] Using OpenSSL: ${openssl}`);

// Gather all local IPv4 addresses
const ips = new Set(["127.0.0.1"]);
for (const iface of Object.values(os.networkInterfaces()).flat()) {
  if (iface && iface.family === "IPv4" && !iface.internal) {
    ips.add(iface.address);
  }
}
const ipList = Array.from(ips);
console.log(`[SSL] Generating certificates for IPs: ${ipList.join(", ")} and localhost`);

const caKey = path.join(SSL_DIR, "ca.key");
const caCrt = path.join(SSL_DIR, "ca.crt");
const srvKey = path.join(SSL_DIR, "server.key");
const srvCsr = path.join(SSL_DIR, "server.csr");
const srvExt = path.join(SSL_DIR, "server.ext");
const srvCrt = path.join(SSL_DIR, "server.crt");

// 1. Generate Root CA if not exists
if (!fs.existsSync(caKey) || !fs.existsSync(caCrt)) {
  console.log("[SSL] Generating new Root CA (SmartCanteen Local CA)...");
  execFileSync(openssl, [
    "req", "-x509", "-new", "-nodes",
    "-newkey", "rsa:2048",
    "-keyout", caKey,
    "-out", caCrt,
    "-days", "825",
    "-subj", "/CN=SmartCanteen Local CA/O=SmartCanteen Development"
  ]);
} else {
  console.log("[SSL] Existing Root CA found at ssl/ca.crt");
}

// 2. Generate Server Key & CSR
console.log("[SSL] Generating server private key and CSR...");
execFileSync(openssl, [
  "req", "-new", "-nodes",
  "-newkey", "rsa:2048",
  "-keyout", srvKey,
  "-out", srvCsr,
  "-subj", `/CN=${ipList[1] || ipList[0]}/O=SmartCanteen`
]);

// 3. Generate SAN configuration
let extContent = "basicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = @alt_names\n\n[alt_names]\nDNS.1 = localhost\nDNS.2 = " + os.hostname().toLowerCase() + "\n";
ipList.forEach((ip, idx) => {
  extContent += `IP.${idx + 1} = ${ip}\n`;
});
fs.writeFileSync(srvExt, extContent, "ascii");

// 4. Sign server certificate with Root CA
console.log("[SSL] Signing server certificate with Root CA...");
execFileSync(openssl, [
  "x509", "-req",
  "-in", srvCsr,
  "-CA", caCrt,
  "-CAkey", caKey,
  "-CAcreateserial",
  "-out", srvCrt,
  "-days", "825",
  "-extfile", srvExt
]);

// 5. Copy public ca.crt to public/ca.crt for easy mobile download
fs.copyFileSync(caCrt, path.join(PUB_DIR, "ca.crt"));
console.log("[SSL] Public CA certificate published to public/ca.crt for mobile download.");
console.log("[SSL] TLS setup complete. Server certificate ready at ssl/server.crt.");
