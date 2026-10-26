// SmartCanteen server: no dependencies. Run: node server.js
const https=require("https"),http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto"),os=require("os");
const PORT=+process.env.PORT||3001, HTTPS_PORT=+process.env.HTTPS_PORT||3443, PIN=String(process.env.STAFF_PIN||"1234");
const SSL_KEY=process.env.SSL_KEY||path.join(__dirname,"ssl","server.key");
const SSL_CERT=process.env.SSL_CERT||path.join(__dirname,"ssl","server.crt");
const KEY_ID=process.env.RAZORPAY_KEY_ID||"",KEY_SECRET=process.env.RAZORPAY_KEY_SECRET||"",CARD=!!(KEY_ID&&KEY_SECRET);
const FILE=process.env.DATA_FILE?path.resolve(process.env.DATA_FILE):path.join(__dirname,"data.json"), GST=0.05, PAYS=["UPI","Cash","Card"];
const STATUSES=["RECEIVED","PREPARING","READY","COMPLETED","CANCELLED"];
const DEFAULT_MENU=[
 {id:"m1",name:"Burger",price:50,e:"🍔",cat:"Snacks",veg:false,prep:8,avail:true,qty:null},
 {id:"m2",name:"Veg Pizza",price:80,e:"🍕",cat:"Snacks",veg:true,prep:12,avail:true,qty:null},
 {id:"m3",name:"Sandwich",price:40,e:"🥪",cat:"Snacks",veg:true,prep:5,avail:true,qty:null},
 {id:"m4",name:"Samosa (2)",price:20,e:"🥟",cat:"Snacks",veg:true,prep:3,avail:true,qty:null},
 {id:"m5",name:"Veg Fried Rice",price:70,e:"🍚",cat:"Meals",veg:true,prep:10,avail:true,qty:null},
 {id:"m6",name:"Chicken Biryani",price:110,e:"🍛",cat:"Meals",veg:false,prep:12,avail:true,qty:null},
 {id:"m7",name:"Tea",price:15,e:"🍵",cat:"Beverages",veg:true,prep:3,avail:true,qty:null},
 {id:"m8",name:"Coffee",price:25,e:"☕",cat:"Beverages",veg:true,prep:3,avail:true,qty:null},
 {id:"m9",name:"Cool Drink",price:30,e:"🥤",cat:"Beverages",veg:true,prep:1,avail:true,qty:null}
];
function httpErr(code,msg){const e=new Error(msg);e.status=code;e.expose=true;return e}
function syncLastToken(d){
  const mx=(d.orders||[]).reduce((a,o)=>{const n=parseInt(String(o&&o.token||"").replace(/^\D+/,""),10);return Number.isFinite(n)?Math.max(a,n):a},100);
  d.lastToken=Math.max(100,Math.floor(Number(d.lastToken))||100,mx);return d;
}
function nextTokenNum(){
  syncLastToken(db);let n=db.lastToken+1;
  while(db.orders.some(o=>o.token==="A"+n))n++;
  db.lastToken=n;return n;
}
function parseDb(raw){
  const d=JSON.parse(raw);
  if(!d||typeof d!=="object"||!Array.isArray(d.orders)||!Array.isArray(d.menu))throw new Error("Invalid data format");
  return syncLastToken(d);
}
function saveRaw(d){
  const t=FILE+".tmp";
  try{fs.writeFileSync(t,d);fs.renameSync(t,FILE)}
  catch(e){try{fs.writeFileSync(FILE,d)}finally{try{if(fs.existsSync(t))fs.unlinkSync(t)}catch(_){}}}
  try{fs.writeFileSync(FILE+".bak",d)}catch(_){}
}
function loadDb(){
  const dir=path.dirname(FILE),base=path.basename(FILE);
  const cands=[FILE+".tmp",FILE+".bak",path.join(dir,"backups",base+".stage1.bak"),path.join(dir,"backups",base+".bak")];
  if(fs.existsSync(FILE)){
    try{
      const raw=fs.readFileSync(FILE,"utf8"),rawObj=JSON.parse(raw),d=parseDb(raw),norm=JSON.stringify(d);
      if(rawObj.lastToken!==d.lastToken){try{saveRaw(norm)}catch(_){}}else{try{fs.writeFileSync(FILE+".bak",norm)}catch(_){}}
      return d;
    }catch(e){
      const ts=new Date().toISOString().replace(/[:.]/g,"-"),badName=`${base}.corrupt.${ts}-${process.pid}`;
      try{fs.copyFileSync(FILE,path.join(dir,badName))}catch(_){}
      for(const c of cands){
        if(!fs.existsSync(c))continue;
        try{
          const rec=parseDb(fs.readFileSync(c,"utf8")),norm=JSON.stringify(rec);
          try{saveRaw(norm)}catch(_){}
          console.error(`[SmartCanteen] Corrupt ${base} preserved as ${badName}; recovered from ${path.basename(c)}.`);
          return rec;
        }catch(_){}
      }
      console.error(`[SmartCanteen] CRITICAL: Corrupt ${base} preserved as ${badName} and no valid recovery file found. Refusing to overwrite with empty data.`);
      process.exit(1);
    }
  }
  for(const c of [FILE+".tmp",FILE+".bak"]){
    if(!fs.existsSync(c))continue;
    try{
      const rec=parseDb(fs.readFileSync(c,"utf8"));
      try{saveRaw(JSON.stringify(rec))}catch(_){}
      console.error(`[SmartCanteen] Missing ${base} recovered from ${path.basename(c)}.`);
      return rec;
    }catch(_){}
  }
  return syncLastToken({orders:[],menu:DEFAULT_MENU.map(x=>({...x})),lastToken:100});
}
const RAW_MODE=String(process.env.STORAGE_MODE||"").trim().toLowerCase();
const HAS_PG=Boolean(process.env.DATABASE_URL||process.env.PGHOST);
const STORAGE_MODE=RAW_MODE==="pg"?"postgres":(RAW_MODE||(HAS_PG?"postgres":"json"));
if(STORAGE_MODE!=="postgres"&&STORAGE_MODE!=="json"){
  console.error("[SmartCanteen] CRITICAL: Invalid STORAGE_MODE. Expected 'postgres' or 'json'.");
  process.exit(1);
}
if(STORAGE_MODE==="postgres"&&!HAS_PG){
  console.error("[SmartCanteen] CRITICAL: STORAGE_MODE=postgres requires DATABASE_URL or PGHOST.");
  process.exit(1);
}
const USE_PG=STORAGE_MODE==="postgres";
let db=null,committedJson="";
const {
  getPgStoreForCanteen,
  validateCanteenId,
  hashOtp,
  encryptOtp,
  decryptOtp,
  generateRandomOtp,
  OTP_EXPIRY_MS,
  computeQrToken,
  hashQrToken,
  ROLES,
  hashPassword,
  verifyPassword,
  createSessionToken,
  verifySessionToken
} = require("./db-pg");

const jsonPlatformData = {
  canteens: [],
  users: [],
  password_reset_requests: [],
  audit_logs: []
};

function seedJsonPlatformAuth() {
  if (jsonPlatformData.canteens.length === 0) {
    jsonPlatformData.canteens.push({
      id: "default",
      name: "Main Campus Canteen",
      contact_email: "canteen@smartcanteen.local",
      contact_phone: "9440004040",
      address: "Campus Food Court, Block A",
      status: "ACTIVE",
      is_archived: false,
      created_at: 1700000000000,
      updated_at: 1700000000000
    });
  }
  if (jsonPlatformData.users.length === 0) {
    const superPass = process.env.SUPER_ADMIN_PASSWORD || "Admin@123456";
    const { hash: sHash, salt: sSalt } = hashPassword(superPass);
    jsonPlatformData.users.push({
      id: "u-superadmin",
      username: "superadmin",
      email: "admin@smartcanteen.local",
      password_hash: sHash,
      salt: sSalt,
      role: ROLES.SUPER_ADMIN,
      canteen_id: null,
      status: "ACTIVE",
      created_at: Date.now(),
      updated_at: Date.now()
    });

    const adminPass = process.env.CANTEEN_ADMIN_PASSWORD || "Canteen@123456";
    const { hash: aHash, salt: aSalt } = hashPassword(adminPass);
    jsonPlatformData.users.push({
      id: "u-admin-default",
      username: "admin_default",
      email: "canteen@smartcanteen.local",
      password_hash: aHash,
      salt: aSalt,
      role: ROLES.CANTEEN_ADMIN,
      canteen_id: "default",
      status: "ACTIVE",
      created_at: Date.now(),
      updated_at: Date.now()
    });
  }
}
seedJsonPlatformAuth();

const initializedStores = new Set();
async function getStore(canteenId = "default") {
  if (!USE_PG) return null;
  const cleanId = validateCanteenId(canteenId);
  const store = getPgStoreForCanteen(cleanId, { connectionString: process.env.DATABASE_URL });
  if (!initializedStores.has(store.schema)) {
    await store.initSchema(DEFAULT_MENU, true);
    initializedStores.add(store.schema);
  }
  return store;
}
if(!USE_PG){
  db=loadDb();committedJson=JSON.stringify(db);
}
function save(){const d=JSON.stringify(db);saveRaw(d);committedJson=d}

const jsonTenantMenus = new Map();
function getJsonMenuForCanteen(canteenId = "default") {
  const cid = validateCanteenId(canteenId);
  if (cid === "default" && db && Array.isArray(db.menu)) {
    return db.menu;
  }
  if (!jsonTenantMenus.has(cid)) {
    jsonTenantMenus.set(cid, DEFAULT_MENU.map(x => ({ ...x })));
  }
  return jsonTenantMenus.get(cid);
}

function getJsonStateForCanteen(canteenId = "default") {
  const cid = validateCanteenId(canteenId);
  const menu = getJsonMenuForCanteen(cid);
  const orders = db ? db.orders.filter(o => (o.canteenId || "default") === cid) : [];
  return { menu, orders, lastToken: db ? db.lastToken : 100 };
}

async function checkCanteenExistsAndActive(canteenId) {
  if (USE_PG) {
    const baseStore = await getStore("default");
    let c = await baseStore.getCanteenById(canteenId);
    if (!c && (canteenId === "default" || canteenId.startsWith("canteen_") || canteenId.startsWith("test_"))) {
      try {
        c = await baseStore.createCanteenRecord({
          id: canteenId,
          name: canteenId.replace(/_/g, " ").replace(/\b\w/g, l => l.toUpperCase()),
          status: "ACTIVE"
        });
      } catch (_) {
        c = await baseStore.getCanteenById(canteenId);
      }
    }
    return c;
  } else {
    let c = jsonPlatformData.canteens.find(x => x.id === canteenId);
    if (!c && (canteenId === "default" || canteenId.startsWith("canteen_") || canteenId.startsWith("test_"))) {
      c = {
        id: canteenId,
        name: canteenId.replace(/_/g, " ").replace(/\b\w/g, l => l.toUpperCase()),
        status: "ACTIVE",
        is_archived: false,
        created_at: Date.now(),
        updated_at: Date.now()
      };
      jsonPlatformData.canteens.push(c);
    }
    return c || null;
  }
}
const sha=s=>crypto.createHash("sha256").update(String(s)).digest();
const isStaff=p=>crypto.timingSafeEqual(sha(p||""),sha(PIN));
const r2=v=>Math.round(v*100)/100, soldOut=m=>!m.avail||(m.qty!=null&&m.qty<=0);

// OTP rate limiter: 5 consecutive incorrect attempts -> 5 min lockout
const failedOtpAttempts = new Map();
const MAX_OTP_FAILED_ATTEMPTS = 5;
const OTP_LOCKOUT_MS = 5 * 60 * 1000;

function checkOtpRateLimit(canteenId, req) {
  const ip = (req.socket && req.socket.remoteAddress) || "local";
  const key = `${canteenId}::${ip}`;
  const record = failedOtpAttempts.get(key);
  if (!record) return;
  if (record.lockedUntil && Date.now() < record.lockedUntil) {
    const waitSec = Math.ceil((record.lockedUntil - Date.now()) / 1000);
    throw httpErr(429, `Too many incorrect OTP attempts. Please wait ${waitSec} seconds before trying again.`);
  }
  if (record.lockedUntil && Date.now() >= record.lockedUntil) {
    failedOtpAttempts.delete(key);
  }
}

function recordOtpFailure(canteenId, req) {
  const ip = (req.socket && req.socket.remoteAddress) || "local";
  const key = `${canteenId}::${ip}`;
  const now = Date.now();
  const record = failedOtpAttempts.get(key) || { count: 0, firstAttemptAt: now, lockedUntil: 0 };
  record.count += 1;
  if (record.count >= MAX_OTP_FAILED_ATTEMPTS) {
    record.lockedUntil = now + OTP_LOCKOUT_MS;
  }
  failedOtpAttempts.set(key, record);
}

function clearOtpFailure(canteenId, req) {
  const ip = (req.socket && req.socket.remoteAddress) || "local";
  const key = `${canteenId}::${ip}`;
  failedOtpAttempts.delete(key);
}

const viewFrom=(st,staff)=>({menu:st.menu,orders:st.orders.map(o=>{const{key,otp_hash,otp_enc,otp,qr_token_hash,qrToken,...p}=o;if(!staff){p.customer="";p.note="";delete p.utr;delete p.payId;delete p.phone}return p})});
const view=(staff)=>viewFrom(db,staff);
function rzp(method,pathname,payload){return new Promise((ok,no)=>{const data=JSON.stringify(payload),u=new URL(pathname,process.env.RAZORPAY_BASE_URL||"https://api.razorpay.com"),lib=u.protocol==="http:"?http:https;
  const rq=lib.request({hostname:u.hostname,port:u.port||undefined,path:u.pathname,method,auth:KEY_ID+":"+KEY_SECRET,headers:{"Content-Type":"application/json","Content-Length":Buffer.byteLength(data)},timeout:10000},res=>{let b="";res.on("data",c=>b+=c);
    res.on("end",()=>{try{const j=JSON.parse(b);res.statusCode<300?ok(j):no(new Error((j.error&&j.error.description)||"Gateway error"))}catch(e){no(new Error("Gateway error"))}})});
  rq.on("timeout",()=>rq.destroy(new Error("Gateway timeout")));rq.on("error",no);rq.write(data);rq.end()})}
const clients=new Set(),reservedStock=new Map();
const getReserved=id=>reservedStock.get(id)||0;
function reserveItems(want){for(const[id,q]of want)reservedStock.set(id,getReserved(id)+q)}
function releaseItems(want){for(const[id,q]of want){const n=getReserved(id)-q;n>0?reservedStock.set(id,n):reservedStock.delete(id)}}
function broadcastState(st, canteenId = "default"){
  const target = canteenId || "default";
  for(const c of clients){
    if(c.canteenId === target){
      try{ c.res.write("data: "+JSON.stringify(viewFrom(st,c.staff))+"\n\n"); }catch(_){}
    }
  }
}
function broadcast(canteenId = "default"){broadcastState(getJsonStateForCanteen(canteenId), canteenId)}
function commit(canteenId = "default"){
  try{save()}catch(e){db=JSON.parse(committedJson);throw httpErr(500,"Unable to save changes. Please try again.")}
  broadcast(canteenId);
}
function restoreStock(o, canteenId = "default"){
  const cid = canteenId || o.canteenId || "default";
  const menu = getJsonMenuForCanteen(cid);
  for(const it of o.items){
    const m = menu.find(x => x.id === it.id);
    if(m && m.qty != null){
      m.qty += it.quantity;
      m.avail = true;
    }
  }
}
const send=(res,code,obj)=>{res.writeHead(code,{"Content-Type":"application/json","Cache-Control":"no-store"});res.end(JSON.stringify(obj))};
function body(req){return new Promise((ok,no)=>{let b="";req.on("data",c=>{b+=c;if(b.length>20000){no(httpErr(400,"Too large"));req.destroy()}});req.on("end",()=>{try{ok(b?JSON.parse(b):{})}catch(e){no(httpErr(400,"Bad JSON"))}});req.on("error",no)})}
const str=(v,n)=>String(v==null?"":v).trim().slice(0,n);
function cleanItem(b,id){
  const name=str(b.name,40),price=Number(b.price);if(!name)throw httpErr(400,"Name required");if(!(price>0))throw httpErr(400,"Price must be above 0");
  const qty=b.qty==null||b.qty===""?null:Math.floor(Number(b.qty));if(qty!=null&&!(qty>=0))throw httpErr(400,"Bad stock");
  return{id,name,price:r2(price),e:str(b.e,8)||"🍽️",cat:str(b.cat,20)||"Other",veg:!!b.veg,prep:Math.max(1,Math.floor(Number(b.prep))||5),avail:b.avail!==false,qty}
}
const staffTokens=new Map(),ST_TTL=12*3600*1000;
function makeStaffToken(canteenId = "default"){
  const t=crypto.randomBytes(24).toString("hex");
  const clean = validateCanteenId(canteenId);
  staffTokens.set(t, { expiresAt: Date.now()+ST_TTL, canteenId: clean });
  return t;
}
function getStaffSession(t){
  if(!t||!staffTokens.has(t))return null;
  const sess=staffTokens.get(t);
  if(Date.now()>sess.expiresAt){
    staffTokens.delete(t);
    return null;
  }
  return sess;
}
function getCookie(req,name){const c=req.headers.cookie||"";for(const p of c.split(";")){const[k,...v]=p.trim().split("=");if(k===name)return decodeURIComponent(v.join("="))}return""}
function checkStaffForCanteen(req, u, targetCanteenId, bodyObj){
  const cleanTarget = validateCanteenId(targetCanteenId);
  if(bodyObj && bodyObj.canteenId && validateCanteenId(bodyObj.canteenId) !== cleanTarget){
    return { authorized: false, forbidden: true, error: "Access denied: body canteen ID mismatch" };
  }
  const pin = req.headers["x-staff-pin"] || u.searchParams.get("pin") || "";
  if(pin){
    if(isStaff(pin)) return { authorized: true, staff: true, canteenId: cleanTarget };
    return { authorized: false, forbidden: false, error: "Wrong PIN" };
  }
  const tok = req.headers["x-staff-token"] || u.searchParams.get("st") || getCookie(req,"sc_staff") || "";
  if(tok){
    const sess = getStaffSession(tok);
    if(!sess) return { authorized: false, forbidden: false, error: "Staff session expired or invalid" };
    if(sess.canteenId !== cleanTarget){
      return {
        authorized: false,
        forbidden: true,
        error: `Access denied: staff session is bound to canteen '${sess.canteenId}', not '${cleanTarget}'`
      };
    }
    return { authorized: true, staff: true, canteenId: sess.canteenId };
  }
  return { authorized: false, forbidden: false, error: "Staff authentication required" };
}
function resolveAuth(req, u, targetCanteenId, bodyObj){
  const cleanTarget = targetCanteenId ? validateCanteenId(targetCanteenId) : null;
  if(bodyObj && bodyObj.canteenId && cleanTarget && validateCanteenId(bodyObj.canteenId) !== cleanTarget){
    return { authorized: false, forbidden: true, error: "Access denied: body canteen ID mismatch" };
  }

  // 1. Check JWT session token
  const authHeader = req.headers["authorization"] || req.headers["x-auth-token"] || "";
  let jwtToken = "";
  if(authHeader.startsWith("Bearer ")){
    jwtToken = authHeader.slice(7).trim();
  } else if(authHeader){
    jwtToken = authHeader.trim();
  } else {
    jwtToken = getCookie(req, "sc_auth");
  }

  if(jwtToken){
    const session = verifySessionToken(jwtToken);
    if(session){
      if(session.role === ROLES.SUPER_ADMIN){
        return {
          authorized: true,
          role: ROLES.SUPER_ADMIN,
          isSuperAdmin: true,
          isCanteenAdmin: true,
          staff: true,
          userId: session.uid,
          username: session.username,
          canteenId: cleanTarget || "default"
        };
      }
      if(session.role === ROLES.CANTEEN_ADMIN){
        if(cleanTarget && session.canteenId !== cleanTarget){
          return {
            authorized: false,
            forbidden: true,
            error: `Access denied: Canteen Admin '${session.canteenId}' cannot access canteen '${cleanTarget}'`
          };
        }
        return {
          authorized: true,
          role: ROLES.CANTEEN_ADMIN,
          isSuperAdmin: false,
          isCanteenAdmin: true,
          staff: true,
          userId: session.uid,
          username: session.username,
          canteenId: session.canteenId
        };
      }
      if(session.role === ROLES.STAFF){
        if(cleanTarget && session.canteenId !== cleanTarget){
          return {
            authorized: false,
            forbidden: true,
            error: `Access denied: staff session is bound to canteen '${session.canteenId}', not '${cleanTarget}'`
          };
        }
        return {
          authorized: true,
          role: ROLES.STAFF,
          isSuperAdmin: false,
          isCanteenAdmin: false,
          staff: true,
          userId: session.uid,
          username: session.username,
          canteenId: session.canteenId
        };
      }
      if(session.role === ROLES.STUDENT){
        return {
          authorized: true,
          role: ROLES.STUDENT,
          isSuperAdmin: false,
          isCanteenAdmin: false,
          staff: false,
          userId: session.uid,
          username: session.username,
          name: session.name || session.username,
          phone: session.phone || "",
          canteenId: cleanTarget || "default"
        };
      }
    }
  }

  // 2. Check legacy staff credentials (PIN, x-staff-token, query param, cookie)
  if (cleanTarget) {
    const legacy = checkStaffForCanteen(req, u, cleanTarget, bodyObj);
    if(legacy.authorized){
      return {
        authorized: true,
        role: ROLES.STAFF,
        isSuperAdmin: false,
        isCanteenAdmin: false,
        staff: true,
        userId: "staff",
        username: "staff",
        canteenId: legacy.canteenId
      };
    }
    if(legacy.forbidden){
      return legacy;
    }
  }

  return {
    authorized: false,
    role: ROLES.STUDENT,
    isSuperAdmin: false,
    isCanteenAdmin: false,
    staff: false,
    error: "Authentication required"
  };
}
function resolveCanteenId(req, u){
  if(u.pathname === "/api/canteens" || u.pathname === "/api/canteens/"){
    return { canteenId: "default", normPath: "/api/canteens", rawCanteenSupplied: null };
  }
  if(u.pathname.startsWith("/api/canteens/")){
    const restPath = u.pathname.slice("/api/canteens/".length);
    const slashIdx = restPath.indexOf("/");
    const rawId = slashIdx >= 0 ? restPath.slice(0, slashIdx) : restPath;
    const clean = validateCanteenId(rawId);
    const sub = slashIdx >= 0 ? restPath.slice(slashIdx) : "";
    const normPath = sub ? ("/api" + sub) : "/api/canteen-info";
    return { canteenId: clean, normPath, rawCanteenSupplied: clean };
  }
  const h = req.headers["x-canteen-id"];
  if(h){
    const clean = validateCanteenId(h);
    return { canteenId: clean, normPath: u.pathname, rawCanteenSupplied: clean };
  }
  const q = u.searchParams.get("canteen");
  if(q){
    const clean = validateCanteenId(q);
    return { canteenId: clean, normPath: u.pathname, rawCanteenSupplied: clean };
  }
  const def = process.env.CANTEEN_ID || "default";
  return { canteenId: validateCanteenId(def), normPath: u.pathname, rawCanteenSupplied: null };
}
const EXTRA_ORIGINS=(process.env.ALLOWED_ORIGINS||"").split(",").map(s=>s.trim()).filter(Boolean);
function isLoopbackAddr(a){return a==="127.0.0.1"||a==="::1"||a==="::ffff:127.0.0.1"}
function isTrustedLocalHost(h){
  if(!h)return false;
  const host=h.toLowerCase().replace(/^\[|\]$/g,"");
  if(host==="localhost"||host==="127.0.0.1"||host==="::1"||host===os.hostname().toLowerCase()||host.endsWith(".local"))return true;
  for(const l of Object.values(os.networkInterfaces()).flat())if(l&&l.address&&l.address.toLowerCase()===host)return true;
  if(/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host))return true;
  if(/^192\.168\.\d{1,3}\.\d{1,3}$/.test(host))return true;
  if(/^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(host))return true;
  if(/^169\.254\.\d{1,3}\.\d{1,3}$/.test(host))return true;
  return false;
}
function isAllowedOrigin(o,req){
  if(!o)return false;
  if(EXTRA_ORIGINS.includes(o))return true;
  if(o==="null")return isLoopbackAddr(req&&req.socket&&req.socket.remoteAddress);
  const reqHost=req&&req.headers&&req.headers.host?String(req.headers.host).toLowerCase():"";
  if(reqHost&&(o.toLowerCase()==="http://"+reqHost||o.toLowerCase()==="https://"+reqHost))return true;
  try{
    const u=new URL(o);
    if(u.protocol!=="http:"&&u.protocol!=="https:")return false;
    return isTrustedLocalHost(u.hostname);
  }catch(e){return false}
}
const types={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".mjs":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".json":"application/json; charset=utf-8",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".svg":"image/svg+xml",".ico":"image/x-icon",".map":"application/json",".crt":"application/x-x509-ca-cert",".pem":"application/x-pem-file"};
const handleRequest=async(req,res)=>{
  const origin=req.headers.origin;
  if(origin){
    if(isAllowedOrigin(origin,req)){
      res.setHeader("Access-Control-Allow-Origin",origin);
      res.setHeader("Vary","Origin");
      if(origin!=="null")res.setHeader("Access-Control-Allow-Credentials","true");
      res.setHeader("Access-Control-Allow-Methods","GET, POST, PUT, PATCH, DELETE, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers","Content-Type, Authorization, x-auth-token, x-staff-pin, x-staff-token, x-order-key, x-canteen-id");
    }else if(req.method==="OPTIONS"||req.method!=="GET"){
      return send(res,403,{error:"Origin not allowed"});
    }
  }
  if(req.method==="OPTIONS"){res.writeHead(204);return res.end()}
  const u=new URL(req.url,"http://x");
  let resolved;
  try{
    resolved=resolveCanteenId(req,u);
  }catch(err){
    return send(res,err.status||400,{error:err.message||"Invalid canteen identifier"});
  }
  const targetCanteenId=resolved.canteenId, p=resolved.normPath;
  try{
    if(req.method==="GET"&&p==="/api/state"){
      if(resolved.rawCanteenSupplied){
        const cRecord = await checkCanteenExistsAndActive(targetCanteenId);
        if(!cRecord) return send(res, 404, { error: `Canteen '${targetCanteenId}' not found` });
      }
      const auth=resolveAuth(req,u,targetCanteenId);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      const staffView=Boolean(auth.staff);
      const st=USE_PG?await(await getStore(targetCanteenId)).getState():getJsonStateForCanteen(targetCanteenId);
      return send(res,200,viewFrom(st,staffView));
    }
    if(req.method==="GET"&&p==="/api/events"){
      if(resolved.rawCanteenSupplied){
        const cRecord = await checkCanteenExistsAndActive(targetCanteenId);
        if(!cRecord) return send(res, 404, { error: `Canteen '${targetCanteenId}' not found` });
      }
      const auth=resolveAuth(req,u,targetCanteenId);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      const staffView=Boolean(auth.staff);
      const st=USE_PG?await(await getStore(targetCanteenId)).getState():getJsonStateForCanteen(targetCanteenId);
      const c={res,staff:staffView,canteenId:targetCanteenId};
      res.writeHead(200,{"Content-Type":"text/event-stream","Cache-Control":"no-store",Connection:"keep-alive","X-Accel-Buffering":"no"});
      clients.add(c);res.write("retry: 2000\ndata: "+JSON.stringify(viewFrom(st,c.staff))+"\n\n");
      const hb=setInterval(()=>res.write(": ping\n\n"),25000);req.on("close",()=>{clients.delete(c);clearInterval(hb)});return;
    }
    if(req.method==="GET"&&p==="/api/staff"){
      const auth=resolveAuth(req,u,targetCanteenId);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      if(!auth.staff)return send(res,401,{error:auth.error||"Staff authentication required"});
      return send(res,200,{ok:true,canteen:targetCanteenId,role:auth.role});
    }
    if(req.method==="POST"&&p==="/api/staff"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      if(!isStaff(b.pin))return send(res,401,{error:"Wrong PIN"});
      const st=makeStaffToken(targetCanteenId);
      res.setHeader("Set-Cookie",`sc_staff=${st}; Path=/; HttpOnly; SameSite=Lax`);
      return send(res,200,{ok:true,staffToken:st,canteen:targetCanteenId});
    }
    if(req.method==="POST"&&p==="/api/staff/logout"){
      const tok=req.headers["x-staff-token"]||getCookie(req,"sc_staff")||"";
      if(tok)staffTokens.delete(tok);
      res.setHeader("Set-Cookie","sc_staff=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
      return send(res,200,{ok:true});
    }
    if(req.method==="POST" && (p==="/api/auth/register" || p==="/api/student/register")){
      const b=await body(req);
      const name = str(b.name, 60);
      const phone = str(b.phone, 20);
      const email = b.email ? str(b.email, 100).toLowerCase() : "";
      const password = String(b.password || "");
      const username = b.username ? str(b.username, 40).toLowerCase() : phone;

      if(!name){
        return send(res, 400, { error: "Full name is required" });
      }
      if(!phone || !/^\+?\d{10,15}$/.test(phone)){
        return send(res, 400, { error: "A valid 10-digit mobile number is required" });
      }
      if(email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)){
        return send(res, 400, { error: "Invalid email format" });
      }
      if(!password || password.length < 6){
        return send(res, 400, { error: "Password must be at least 6 characters" });
      }

      if(USE_PG){
        const baseStore = await getStore("default");
        try {
          const user = await baseStore.createUser({
            username,
            email: email || null,
            name,
            phone,
            password,
            role: ROLES.STUDENT,
            canteenId: null,
            status: "ACTIVE"
          });
          const token = createSessionToken({
            uid: user.id,
            username: user.username,
            name: user.name || name,
            phone: user.phone || phone,
            role: ROLES.STUDENT,
            canteenId: null
          });
          res.setHeader("Set-Cookie", `sc_auth=${token}; Path=/; HttpOnly; SameSite=Lax`);
          return send(res, 201, {
            ok: true,
            token,
            user: {
              id: user.id,
              username: user.username,
              name: user.name || name,
              phone: user.phone || phone,
              email: user.email || email,
              role: ROLES.STUDENT
            }
          });
        } catch(err) {
          if (err.status === 409) return send(res, 409, { error: err.message || "An account with this phone or email already exists" });
          throw err;
        }
      } else {
        const cleanU = username.toLowerCase();
        if(jsonPlatformData.users.some(u => u.username.toLowerCase() === cleanU)){
          return send(res, 409, { error: "An account with this username already exists" });
        }
        if(jsonPlatformData.users.some(u => u.phone === phone)){
          return send(res, 409, { error: "An account with this phone number already exists" });
        }
        if(email && jsonPlatformData.users.some(u => u.email && u.email.toLowerCase() === email)){
          return send(res, 409, { error: "An account with this email already exists" });
        }
        const { hash, salt } = hashPassword(password);
        const now = Date.now();
        const newUser = {
          id: "u-" + crypto.randomBytes(8).toString("hex"),
          username: cleanU,
          name,
          phone,
          email: email || null,
          password_hash: hash,
          salt,
          role: ROLES.STUDENT,
          canteen_id: null,
          status: "ACTIVE",
          created_at: now,
          updated_at: now
        };
        jsonPlatformData.users.push(newUser);
        const token = createSessionToken({
          uid: newUser.id,
          username: newUser.username,
          name: newUser.name,
          phone: newUser.phone,
          role: ROLES.STUDENT,
          canteenId: null
        });
        res.setHeader("Set-Cookie", `sc_auth=${token}; Path=/; HttpOnly; SameSite=Lax`);
        return send(res, 201, {
          ok: true,
          token,
          user: {
            id: newUser.id,
            username: newUser.username,
            name: newUser.name,
            phone: newUser.phone,
            email: newUser.email,
            role: ROLES.STUDENT
          }
        });
      }
    }

    if(req.method==="POST" && p==="/api/auth/login"){
      const b=await body(req);
      const identifier = String(b.username || b.login || b.phone || b.email || "").trim();
      const password = String(b.password || "");
      if(!identifier || !password){
        return send(res, 400, { error: "Username or phone and password required" });
      }
      let user = null;
      if(USE_PG){
        const baseStore = await getStore("default");
        user = await baseStore.findUserByLogin(identifier);
      } else {
        const cleanId = identifier.toLowerCase();
        user = jsonPlatformData.users.find(u => 
          u.username.toLowerCase() === cleanId || 
          u.phone === identifier || 
          (u.email && u.email.toLowerCase() === cleanId)
        );
      }
      if(!user || user.status !== "ACTIVE"){
        return send(res, 401, { error: "Invalid username, phone or password" });
      }
      const valid = verifyPassword(password, user.password_hash, user.salt);
      if(!valid){
        return send(res, 401, { error: "Invalid username, phone or password" });
      }
      const token = createSessionToken({
        uid: user.id,
        username: user.username,
        name: user.name || user.username,
        phone: user.phone || "",
        role: user.role,
        canteenId: user.canteen_id || null
      });
      res.setHeader("Set-Cookie", `sc_auth=${token}; Path=/; HttpOnly; SameSite=Lax`);
      return send(res, 200, {
        ok: true,
        token,
        user: {
          id: user.id,
          username: user.username,
          name: user.name || user.username,
          phone: user.phone || "",
          email: user.email || null,
          role: user.role,
          canteenId: user.canteen_id || null
        }
      });
    }

    if(req.method==="GET" && p==="/api/canteens"){
      let list = [];
      if(USE_PG){
        const baseStore = await getStore("default");
        list = await baseStore.listActiveCanteens();
      } else {
        list = jsonPlatformData.canteens.filter(c => c.status === "ACTIVE" && !c.is_archived);
      }
      return send(res, 200, {
        ok: true,
        canteens: list.map(c => ({
          id: c.id,
          name: c.name,
          contact_phone: c.contact_phone || "",
          contact_email: c.contact_email || "",
          address: c.address || "",
          status: c.status
        }))
      });
    }

    if(req.method==="GET" && p==="/api/canteen-info"){
      const cRecord = await checkCanteenExistsAndActive(targetCanteenId);
      if(!cRecord) return send(res, 404, { error: `Canteen '${targetCanteenId}' not found` });
      return send(res, 200, {
        ok: true,
        canteen: {
          id: cRecord.id,
          name: cRecord.name,
          contact_phone: cRecord.contact_phone || "",
          contact_email: cRecord.contact_email || "",
          address: cRecord.address || "",
          status: cRecord.status,
          is_archived: Boolean(cRecord.is_archived)
        }
      });
    }

    if(req.method==="GET" && (p==="/api/orders/my" || p==="/api/student/orders")){
      const auth = resolveAuth(req, u, targetCanteenId);
      if(!auth.authorized){
        return send(res, 401, { error: "Authentication required to view your orders" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        const canteens = await baseStore.listAllCanteens();
        const canteenMap = new Map(canteens.map(c => [c.id, c.name]));
        const canteenIds = new Set(canteens.map(c => c.id));
        canteenIds.add("default");
        try {
          const schemaRows = await baseStore.withClient(c => c.query("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'canteen_%'"));
          for(const r of schemaRows.rows){
            canteenIds.add(r.nspname);
          }
        } catch(_) {}

        let allOrders = [];
        for(const cid of canteenIds){
          try{
            const cStore = await getStore(cid);
            const cOrders = await cStore.getUserOrders(auth.userId);
            for(const o of cOrders){
              o.canteenId = cid;
              o.canteenName = canteenMap.get(cid) || (cid === "default" ? "Main Campus Canteen" : cid);
              allOrders.push(o);
            }
          }catch(_){}
        }
        allOrders.sort((a,b) => (Number(b.time || 0) - Number(a.time || 0)));
        return send(res, 200, { ok: true, orders: allOrders });
      } else {
        const orders = db.orders.filter(o => o.uid === auth.userId).map(o => {
          const cid = o.canteenId || "default";
          const cObj = jsonPlatformData.canteens.find(x => x.id === cid);
          return {
            ...o,
            canteenId: cid,
            canteenName: cObj ? cObj.name : (cid === "default" ? "Main Campus Canteen" : cid)
          };
        }).reverse();
        return send(res, 200, { ok: true, orders });
      }
    }

    if(req.method==="POST" && p==="/api/auth/logout"){
      res.setHeader("Set-Cookie", "sc_auth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
      return send(res, 200, { ok: true });
    }

    if(req.method==="GET" && p==="/api/auth/me"){
      const auth = resolveAuth(req, u, targetCanteenId);
      return send(res, 200, {
        ok: true,
        authenticated: auth.authorized,
        user: auth.authorized ? {
          id: auth.userId,
          username: auth.username,
          name: auth.name || auth.username,
          phone: auth.phone || "",
          role: auth.role,
          canteenId: auth.canteenId
        } : null,
        role: auth.role || ROLES.STUDENT
      });
    }

    if(req.method==="POST" && p==="/api/auth/change-password"){
      const auth = resolveAuth(req, u, targetCanteenId);
      if(!auth.authorized){
        return send(res, 401, { error: "Authentication required" });
      }
      const b = await body(req);
      const oldPassword = String(b.oldPassword || "");
      const newPassword = String(b.newPassword || "");
      if(!oldPassword || !newPassword || newPassword.length < 6){
        return send(res, 400, { error: "New password must be at least 6 characters" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        const user = await baseStore.findUserById(auth.userId);
        if(!user || !verifyPassword(oldPassword, user.password_hash, user.salt)){
          return send(res, 400, { error: "Current password is incorrect" });
        }
        await baseStore.updateUserPassword(user.id, newPassword);
        await baseStore.addAuditLog({
          canteenId: auth.canteenId,
          actorId: auth.userId,
          actorRole: auth.role,
          action: "PASSWORD_CHANGED",
          ip: req.socket && req.socket.remoteAddress
        });
      } else {
        const user = jsonPlatformData.users.find(u => u.id === auth.userId);
        if(!user || !verifyPassword(oldPassword, user.password_hash, user.salt)){
          return send(res, 400, { error: "Current password is incorrect" });
        }
        const { hash, salt } = hashPassword(newPassword);
        user.password_hash = hash;
        user.salt = salt;
        user.updated_at = Date.now();
      }
      return send(res, 200, { ok: true, message: "Password updated successfully" });
    }

    if(req.method==="POST" && p==="/api/auth/password-reset-request"){
      const b = await body(req);
      const username = String(b.username || "").trim();
      if(!username){
        return send(res, 400, { error: "Username required" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        const user = await baseStore.findUserByUsername(username);
        if(user && user.role !== ROLES.SUPER_ADMIN){
          await baseStore.createPasswordReset(user.id, user.canteen_id);
          await baseStore.addAuditLog({
            canteenId: user.canteen_id,
            actorId: user.id,
            actorRole: user.role,
            action: "PASSWORD_RESET_REQUESTED",
            ip: req.socket && req.socket.remoteAddress
          });
        }
      } else {
        const user = jsonPlatformData.users.find(u => u.username.toLowerCase() === username.toLowerCase());
        if(user && user.role !== ROLES.SUPER_ADMIN){
          jsonPlatformData.password_reset_requests.push({
            id: "pr-" + crypto.randomBytes(8).toString("hex"),
            user_id: user.id,
            canteen_id: user.canteen_id,
            status: "PENDING",
            attempts: 0,
            created_at: Date.now(),
            updated_at: Date.now()
          });
        }
      }
      return send(res, 200, {
        ok: true,
        message: "If an account exists, a password reset request has been submitted for Super Admin review."
      });
    }

    if(req.method==="POST" && p==="/api/auth/password-reset-confirm"){
      const b = await body(req);
      const username = String(b.username || "").trim();
      const rawOtp = String(b.otp || "").trim();
      const newPassword = String(b.newPassword || "");
      if(!username || !rawOtp || !newPassword || newPassword.length < 6){
        return send(res, 400, { error: "Username, 6-digit OTP, and new password (min 6 chars) required" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        await baseStore.confirmPasswordReset(username, rawOtp, newPassword);
      } else {
        const user = jsonPlatformData.users.find(u => u.username.toLowerCase() === username.toLowerCase());
        if(!user) return send(res, 404, { error: "Invalid reset request or user" });
        const pr = jsonPlatformData.password_reset_requests.slice().reverse().find(r => r.user_id === user.id && r.status === "AUTHORIZED");
        if(!pr) return send(res, 404, { error: "No authorized reset request found" });
        if(pr.attempts >= 5){
          pr.status = "EXPIRED";
          return send(res, 400, { error: "Too many failed attempts. Request expired." });
        }
        if(Date.now() > pr.otp_expires_at){
          pr.status = "EXPIRED";
          return send(res, 400, { error: "Reset OTP has expired." });
        }
        const expected = hashOtp("global", rawOtp);
        const bA = Buffer.from(expected, "hex");
        const bB = Buffer.from(pr.otp_hash || "", "hex");
        if(!pr.otp_hash || bA.length !== bB.length || !crypto.timingSafeEqual(bA, bB)){
          pr.attempts++;
          return send(res, 400, { error: "Invalid reset OTP" });
        }
        const { hash, salt } = hashPassword(newPassword);
        user.password_hash = hash;
        user.salt = salt;
        user.updated_at = Date.now();
        pr.status = "USED";
      }
      return send(res, 200, { ok: true, message: "Password reset successful. You can now log in." });
    }

    if(req.method==="GET" && (p==="/api/admin/staff" || p==="/api/staff-accounts")){
      const auth = resolveAuth(req, u, targetCanteenId);
      if(auth.forbidden) return send(res, 403, { error: auth.error });
      if(!auth.isCanteenAdmin && !auth.isSuperAdmin){
        return send(res, 403, { error: "Canteen Admin privileges required" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        const users = await baseStore.listUsersForCanteen(targetCanteenId);
        return send(res, 200, { ok: true, staff: users });
      } else {
        const users = jsonPlatformData.users.filter(u => u.canteen_id === targetCanteenId);
        return send(res, 200, { ok: true, staff: users });
      }
    }

    if(req.method==="POST" && (p==="/api/admin/staff" || p==="/api/staff-accounts")){
      const b = await body(req);
      if(b.canteenId && validateCanteenId(b.canteenId) !== targetCanteenId){
        return send(res, 403, { error: "Access denied: body canteen ID mismatch" });
      }
      const auth = resolveAuth(req, u, targetCanteenId, b);
      if(auth.forbidden) return send(res, 403, { error: auth.error });
      if(!auth.isCanteenAdmin && !auth.isSuperAdmin){
        return send(res, 403, { error: "Canteen Admin privileges required" });
      }
      const username = String(b.username || "").trim();
      const password = String(b.password || "");
      if(!username || !password || password.length < 6){
        return send(res, 400, { error: "Username and password (min 6 chars) required" });
      }
      if(USE_PG){
        const baseStore = await getStore("default");
        const user = await baseStore.createUser({
          username,
          email: b.email || null,
          password,
          role: ROLES.STAFF,
          canteenId: targetCanteenId,
          status: "ACTIVE"
        });
        await baseStore.addAuditLog({
          canteenId: targetCanteenId,
          actorId: auth.userId,
          actorRole: auth.role,
          action: "STAFF_CREATED",
          details: { username: user.username },
          ip: req.socket && req.socket.remoteAddress
        });
        return send(res, 201, { ok: true, user });
      } else {
        const cleanU = username.toLowerCase();
        if(jsonPlatformData.users.some(x => x.username.toLowerCase() === cleanU)){
          return send(res, 409, { error: "Username already exists" });
        }
        const { hash, salt } = hashPassword(password);
        const nu = {
          id: "u-" + crypto.randomBytes(8).toString("hex"),
          username: cleanU,
          email: b.email || null,
          password_hash: hash,
          salt,
          role: ROLES.STAFF,
          canteen_id: targetCanteenId,
          status: "ACTIVE",
          created_at: Date.now(),
          updated_at: Date.now()
        };
        jsonPlatformData.users.push(nu);
        return send(res, 201, { ok: true, user: nu });
      }
    }

    if(req.method==="GET" && (p==="/api/admin/revenue" || p==="/api/revenue")){
      const auth = resolveAuth(req, u, targetCanteenId);
      if(auth.forbidden) return send(res, 403, { error: auth.error });
      if(!auth.isCanteenAdmin && !auth.isSuperAdmin){
        return send(res, 403, { error: "Canteen Admin privileges required" });
      }
      let orderList = [];
      if(USE_PG){
        const store = await getStore(targetCanteenId);
        const st = await store.getState();
        orderList = st.orders || [];
      } else {
        orderList = db.orders.filter(o => !o.canteenId || o.canteenId === targetCanteenId);
      }
      const today = new Date().toDateString();
      const todayOrders = orderList.filter(o => new Date(o.time).toDateString() === today);
      
      const isCollected = o => o.status === "COMPLETED" && (o.ps === "PAID" || o.payment === "Cash");
      const revTotal = orderList.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
      const revToday = todayOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
      const compCount = orderList.filter(o => o.status === "COMPLETED").length;
      const cancCount = orderList.filter(o => o.status === "CANCELLED").length;
      const activeCount = orderList.filter(o => o.status !== "COMPLETED" && o.status !== "CANCELLED").length;
      
      const payBreakdown = { UPI: 0, Cash: 0, Card: 0 };
      for(const o of orderList.filter(isCollected)){
        if(payBreakdown[o.payment] !== undefined) payBreakdown[o.payment] += Number(o.total || 0);
      }

      const dailyMap = new Map();
      for(const o of orderList){
        const d = new Date(o.time).toISOString().slice(0, 10);
        if(!dailyMap.has(d)) dailyMap.set(d, { date: d, revenue: 0, orders: 0, completed: 0, cancelled: 0 });
        const entry = dailyMap.get(d);
        entry.orders++;
        if(isCollected(o)) entry.revenue = r2(entry.revenue + Number(o.total || 0));
        if(o.status === "COMPLETED") entry.completed++;
        if(o.status === "CANCELLED") entry.cancelled++;
      }
      const dailyBreakdown = Array.from(dailyMap.values()).sort((a,b) => b.date.localeCompare(a.date));

      return send(res, 200, {
        ok: true,
        canteenId: targetCanteenId,
        revenue: r2(revTotal),
        totalRevenue: r2(revTotal),
        todayRevenue: r2(revToday),
        ordersCount: orderList.length,
        completedOrders: compCount,
        cancelledOrders: cancCount,
        activeOrders: activeCount,
        dailyBreakdown,
        details: {
          today: r2(revToday),
          total: r2(revTotal),
          ordersTotal: orderList.length,
          ordersToday: todayOrders.length,
          completed: compCount,
          cancelled: cancCount,
          active: activeCount,
          paymentBreakdown: {
            UPI: r2(payBreakdown.UPI),
            Cash: r2(payBreakdown.Cash),
            Card: r2(payBreakdown.Card)
          }
        }
      });
    }

    // =========================================================================
    // SUPER ADMIN API ENDPOINTS (Phase 3 & 4)
    // =========================================================================
    if(p.startsWith("/api/super-admin/")){
      const auth = resolveAuth(req, u, targetCanteenId);
      if(auth.forbidden) return send(res, 403, { error: auth.error });
      if(!auth.isSuperAdmin){
        return send(res, 403, { error: "Super Admin privileges required" });
      }

      const getCanteenList = async () => {
        if(USE_PG){
          const baseStore = await getStore("default");
          return await baseStore.listAllCanteens();
        }
        return jsonPlatformData.canteens;
      };

      const getAllOrdersAcrossCanteens = async () => {
        const canteens = await getCanteenList();
        let allOrders = [];
        if(USE_PG){
          for(const c of canteens){
            try{
              const cStore = await getStore(c.id);
              const st = await cStore.getState();
              const cOrders = (st.orders || []).map(o => ({
                ...o,
                canteenId: c.id,
                canteenName: c.name
              }));
              allOrders.push(...cOrders);
            }catch(_){}
          }
        } else {
          allOrders = db.orders.map(o => {
            const cid = o.canteenId || "default";
            const cObj = jsonPlatformData.canteens.find(x => x.id === cid);
            return {
              ...o,
              canteenId: cid,
              canteenName: cObj ? cObj.name : "Main Campus Canteen"
            };
          });
        }
        allOrders.sort((a, b) => (Number(b.time || 0) - Number(a.time || 0)));
        return { canteens, allOrders };
      };

      if(req.method === "GET" && p === "/api/super-admin/overview"){
        const { canteens, allOrders } = await getAllOrdersAcrossCanteens();
        const todayStr = new Date().toDateString();
        const todayOrders = allOrders.filter(o => new Date(o.time).toDateString() === todayStr);
        const thisMonth = new Date().getMonth();
        const thisYear = new Date().getFullYear();
        const monthOrders = allOrders.filter(o => {
          const d = new Date(o.time);
          return d.getMonth() === thisMonth && d.getFullYear() === thisYear;
        });

        const isCollected = o => o.status === "COMPLETED" && (o.ps === "PAID" || o.payment === "Cash");
        const revTotal = allOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
        const revToday = todayOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
        const revMonth = monthOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);

        const activeCanteens = canteens.filter(c => c.status === "ACTIVE" && !c.is_archived);
        const inactiveCanteens = canteens.filter(c => c.status !== "ACTIVE" || c.is_archived);

        const breakdown = canteens.map(c => {
          const cOrders = allOrders.filter(o => o.canteenId === c.id);
          const cRev = cOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
          return {
            id: c.id,
            name: c.name,
            status: c.status,
            isArchived: c.is_archived,
            ordersCount: cOrders.length,
            revenue: r2(cRev)
          };
        });

        let auditLogs = [];
        if(USE_PG){
          const baseStore = await getStore("default");
          auditLogs = await baseStore.listAuditLogs({ limit: 10 });
        } else {
          auditLogs = jsonPlatformData.audit_logs.slice(-10).reverse();
        }

        return send(res, 200, {
          ok: true,
          overview: {
            canteens: {
              total: canteens.length,
              active: activeCanteens.length,
              inactive: inactiveCanteens.length
            },
            orders: {
              total: allOrders.length,
              today: todayOrders.length,
              completed: allOrders.filter(o => o.status === "COMPLETED").length,
              cancelled: allOrders.filter(o => o.status === "CANCELLED").length,
              pending: allOrders.filter(o => o.status !== "COMPLETED" && o.status !== "CANCELLED").length
            },
            revenue: {
              total: r2(revTotal),
              today: r2(revToday),
              monthly: r2(revMonth)
            },
            canteenBreakdown: breakdown,
            recentActivity: auditLogs
          }
        });
      }

      if(req.method === "GET" && p === "/api/super-admin/canteens"){
        const { canteens, allOrders } = await getAllOrdersAcrossCanteens();
        const search = String(u.searchParams.get("search") || "").toLowerCase().trim();
        const statusFilter = u.searchParams.get("status");

        const isCollected = o => o.status === "COMPLETED" && (o.ps === "PAID" || o.payment === "Cash");
        let list = canteens.map(c => {
          const cOrders = allOrders.filter(o => o.canteenId === c.id);
          const cRev = cOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
          return {
            ...c,
            ordersCount: cOrders.length,
            revenue: r2(cRev)
          };
        });

        if(search){
          list = list.filter(c => c.name.toLowerCase().includes(search) || c.id.toLowerCase().includes(search));
        }
        if(statusFilter){
          list = list.filter(c => c.status === statusFilter);
        }
        return send(res, 200, { ok: true, canteens: list });
      }

      if(req.method === "POST" && p === "/api/super-admin/canteens"){
        const b = await body(req);
        const rawId = String(b.id || "").trim().toLowerCase();
        let cid;
        try {
          cid = validateCanteenId(rawId);
        } catch (_) {
          return send(res, 400, { error: "Invalid canteen ID. Use 1-32 alphanumeric characters, dashes or underscores." });
        }
        const name = String(b.name || "").trim();
        if(!name) return send(res, 400, { error: "Canteen name is required" });
        const email = String(b.email || b.contact_email || "").trim();
        const phone = String(b.phone || b.contact_phone || "").trim();
        const address = String(b.address || "").trim();

        const adminUsername = String(b.adminUsername || `admin_${cid}`).trim().toLowerCase();
        const adminPassword = String(b.adminPassword || "Canteen@123456");
        if(adminPassword.length < 6){
          return send(res, 400, { error: "Admin password must be at least 6 characters" });
        }

        const activationToken = "act-" + crypto.randomBytes(16).toString("hex");
        const activationExpires = Date.now() + 7 * 24 * 60 * 60 * 1000;

        if(USE_PG){
          const baseStore = await getStore("default");
          const existingCanteen = await baseStore.getCanteenById(cid);
          if(existingCanteen) return send(res, 409, { error: `Canteen ID '${cid}' already exists` });
          const existingUser = await baseStore.findUserByUsername(adminUsername);
          if(existingUser) return send(res, 409, { error: `Admin username '${adminUsername}' already exists` });

          const newCanteen = await baseStore.createCanteenRecord({
            id: cid,
            name,
            contact_email: email,
            contact_phone: phone,
            address
          });

          const newAdmin = await baseStore.createUser({
            username: adminUsername,
            email,
            password: adminPassword,
            role: ROLES.CANTEEN_ADMIN,
            canteenId: cid,
            status: "ACTIVE"
          });

          try{
            const newStore = await getStore(cid);
            const defState = await baseStore.getState();
            await newStore.initSchema(defState.menu || [], true);
          }catch(_){}

          await baseStore.addAuditLog({
            canteenId: cid,
            actorId: auth.userId,
            actorRole: auth.role,
            action: "CANTEEN_REGISTERED",
            details: { id: cid, name, adminUsername },
            ip: req.socket && req.socket.remoteAddress
          });

          return send(res, 201, {
            ok: true,
            canteen: newCanteen,
            admin: {
              username: newAdmin.username,
              role: newAdmin.role
            },
            invitation: {
              activationToken,
              activationExpires,
              loginUrl: `/staff.html?canteen=${cid}`,
              note: "Deliver these onboarding credentials to the canteen administrator."
            }
          });
        } else {
          if(jsonPlatformData.canteens.some(c => c.id === cid)){
            return send(res, 409, { error: `Canteen ID '${cid}' already exists` });
          }
          if(jsonPlatformData.users.some(u => u.username.toLowerCase() === adminUsername)){
            return send(res, 409, { error: `Admin username '${adminUsername}' already exists` });
          }
          const now = Date.now();
          const newCanteen = {
            id: cid,
            name,
            contact_email: email,
            contact_phone: phone,
            address,
            status: "ACTIVE",
            is_archived: false,
            created_at: now,
            updated_at: now
          };
          jsonPlatformData.canteens.push(newCanteen);
          const { hash, salt } = hashPassword(adminPassword);
          const newAdmin = {
            id: "u-" + crypto.randomBytes(8).toString("hex"),
            username: adminUsername,
            email,
            password_hash: hash,
            salt,
            role: ROLES.CANTEEN_ADMIN,
            canteen_id: cid,
            status: "ACTIVE",
            activation_token: activationToken,
            activation_expires_at: activationExpires,
            created_at: now,
            updated_at: now
          };
          jsonPlatformData.users.push(newAdmin);
          return send(res, 201, {
            ok: true,
            canteen: newCanteen,
            admin: { username: newAdmin.username, role: newAdmin.role },
            invitation: {
              activationToken,
              activationExpires,
              loginUrl: `/staff.html?canteen=${cid}`
            }
          });
        }
      }

      const scMatch = p.match(/^\/api\/super-admin\/canteens\/([\w-]+)$/);
      if(scMatch){
        const cid = validateCanteenId(scMatch[1]);
        if(req.method === "GET"){
          let canteen = null;
          let users = [];
          if(USE_PG){
            const baseStore = await getStore("default");
            canteen = await baseStore.getCanteenById(cid);
            if(canteen) users = await baseStore.listUsersForCanteen(cid);
          } else {
            canteen = jsonPlatformData.canteens.find(c => c.id === cid) || null;
            if(canteen) users = jsonPlatformData.users.filter(u => u.canteen_id === cid);
          }
          if(!canteen) return send(res, 404, { error: "Canteen not found" });

          let orders = [];
          if(USE_PG){
            try{
              const cStore = await getStore(cid);
              const st = await cStore.getState();
              orders = st.orders || [];
            }catch(_){}
          } else {
            orders = db.orders.filter(o => (!o.canteenId && cid === "default") || o.canteenId === cid);
          }
          const isCollected = o => o.status === "COMPLETED" && (o.ps === "PAID" || o.payment === "Cash");
          const rev = orders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);

          return send(res, 200, {
            ok: true,
            canteen,
            users: users.map(u => ({ id: u.id, username: u.username, email: u.email, role: u.role, status: u.status })),
            stats: {
              ordersCount: orders.length,
              revenue: r2(rev),
              completed: orders.filter(o => o.status === "COMPLETED").length,
              cancelled: orders.filter(o => o.status === "CANCELLED").length
            }
          });
        }

        if(req.method === "PATCH"){
          const b = await body(req);
          if(USE_PG){
            const baseStore = await getStore("default");
            const updated = await baseStore.updateCanteenRecord(cid, b);
            await baseStore.addAuditLog({
              canteenId: cid,
              actorId: auth.userId,
              actorRole: auth.role,
              action: "CANTEEN_UPDATED",
              details: b,
              ip: req.socket && req.socket.remoteAddress
            });
            return send(res, 200, { ok: true, canteen: updated });
          } else {
            const c = jsonPlatformData.canteens.find(x => x.id === cid);
            if(!c) return send(res, 404, { error: "Canteen not found" });
            if(b.name !== undefined) c.name = String(b.name).trim();
            if(b.contact_email !== undefined) c.contact_email = String(b.contact_email).trim();
            if(b.contact_phone !== undefined) c.contact_phone = String(b.contact_phone).trim();
            if(b.address !== undefined) c.address = String(b.address).trim();
            if(b.status !== undefined) c.status = String(b.status).trim();
            c.updated_at = Date.now();
            return send(res, 200, { ok: true, canteen: c });
          }
        }

        if(req.method === "DELETE"){
          if(cid === "default"){
            return send(res, 400, { error: "Cannot delete or archive the default campus canteen" });
          }
          if(USE_PG){
            const baseStore = await getStore("default");
            await baseStore.archiveCanteenRecord(cid);
            await baseStore.addAuditLog({
              canteenId: cid,
              actorId: auth.userId,
              actorRole: auth.role,
              action: "CANTEEN_ARCHIVED",
              ip: req.socket && req.socket.remoteAddress
            });
            return send(res, 200, { ok: true, message: `Canteen '${cid}' safely archived` });
          } else {
            const c = jsonPlatformData.canteens.find(x => x.id === cid);
            if(!c) return send(res, 404, { error: "Canteen not found" });
            c.status = "ARCHIVED";
            c.is_archived = true;
            c.updated_at = Date.now();
            return send(res, 200, { ok: true, message: `Canteen '${cid}' safely archived` });
          }
        }
      }

      if(req.method === "GET" && p === "/api/super-admin/orders"){
        const { allOrders } = await getAllOrdersAcrossCanteens();
        let list = allOrders;
        const canteenFilter = u.searchParams.get("canteen");
        const statusFilter = u.searchParams.get("status");
        const paymentFilter = u.searchParams.get("payment");
        const search = String(u.searchParams.get("search") || "").toLowerCase().trim();

        if(canteenFilter) list = list.filter(o => o.canteenId === canteenFilter);
        if(statusFilter) list = list.filter(o => o.status === statusFilter);
        if(paymentFilter) list = list.filter(o => o.payment === paymentFilter);
        if(search){
          list = list.filter(o => 
            (o.token && o.token.toLowerCase().includes(search)) ||
            (o.customer && o.customer.toLowerCase().includes(search)) ||
            (o.id && o.id.toLowerCase().includes(search)) ||
            (o.utr && o.utr.toLowerCase().includes(search))
          );
        }
        const limit = Math.min(100, Math.max(1, parseInt(u.searchParams.get("limit") || "50", 10)));
        const offset = Math.max(0, parseInt(u.searchParams.get("offset") || "0", 10));
        const paginated = list.slice(offset, offset + limit);

        return send(res, 200, {
          ok: true,
          total: list.length,
          limit,
          offset,
          orders: paginated
        });
      }

      if(req.method === "GET" && p === "/api/super-admin/reports/revenue"){
        const { canteens, allOrders } = await getAllOrdersAcrossCanteens();
        const canteenFilter = u.searchParams.get("canteen");
        let list = canteenFilter ? allOrders.filter(o => o.canteenId === canteenFilter) : allOrders;

        const isCollected = o => o.status === "COMPLETED" && (o.ps === "PAID" || o.payment === "Cash");
        const totalRev = list.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);

        const canteenBreakdown = canteens.map(c => {
          const cOrders = list.filter(o => o.canteenId === c.id);
          const cRev = cOrders.filter(isCollected).reduce((s, o) => s + Number(o.total || 0), 0);
          return {
            id: c.id,
            name: c.name,
            totalOrders: cOrders.length,
            completed: cOrders.filter(o => o.status === "COMPLETED").length,
            cancelled: cOrders.filter(o => o.status === "CANCELLED").length,
            revenue: r2(cRev)
          };
        });

        const payBreakdown = { UPI: 0, Cash: 0, Card: 0 };
        for(const o of list.filter(isCollected)){
          if(payBreakdown[o.payment] !== undefined) payBreakdown[o.payment] += Number(o.total || 0);
        }

        return send(res, 200, {
          ok: true,
          totalRevenue: r2(totalRev),
          ordersCount: list.length,
          completedOrders: list.filter(o => o.status === "COMPLETED").length,
          cancelledOrders: list.filter(o => o.status === "CANCELLED").length,
          canteenBreakdown,
          paymentBreakdown: {
            UPI: r2(payBreakdown.UPI),
            Cash: r2(payBreakdown.Cash),
            Card: r2(payBreakdown.Card)
          }
        });
      }

      if(req.method === "GET" && p === "/api/super-admin/reports/revenue/csv"){
        const { allOrders } = await getAllOrdersAcrossCanteens();
        const rows = [
          ["Order ID", "Canteen ID", "Canteen Name", "Token", "Customer", "Date", "Status", "Payment", "Payment Status", "Subtotal", "GST", "Total"]
        ];
        for(const o of allOrders){
          rows.push([
            o.id,
            o.canteenId || "",
            `"${(o.canteenName || "").replace(/"/g, '""')}"`,
            o.token || "",
            `"${(o.customer || "").replace(/"/g, '""')}"`,
            new Date(o.time).toISOString(),
            o.status || "",
            o.payment || "",
            o.ps || "",
            o.subtotal || 0,
            o.gst || 0,
            o.total || 0
          ]);
        }
        const csvContent = rows.map(r => r.join(",")).join("\r\n");
        res.writeHead(200, {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="smart-canteen-revenue-${Date.now()}.csv"`,
          "Cache-Control": "no-store"
        });
        return res.end(csvContent);
      }

      if(req.method === "GET" && p === "/api/super-admin/password-resets"){
        if(USE_PG){
          const baseStore = await getStore("default");
          const requests = await baseStore.listPasswordResets();
          return send(res, 200, { ok: true, requests });
        } else {
          return send(res, 200, { ok: true, requests: jsonPlatformData.password_reset_requests });
        }
      }

      const authResetMatch = p.match(/^\/api\/super-admin\/password-resets\/([\w-]+)\/authorize$/);
      if(req.method === "POST" && authResetMatch){
        const reqId = authResetMatch[1];
        const plainOtp = generateRandomOtp();
        if(USE_PG){
          const baseStore = await getStore("default");
          const result = await baseStore.authorizePasswordReset(reqId, auth.userId, plainOtp);
          await baseStore.addAuditLog({
            actorId: auth.userId,
            actorRole: auth.role,
            action: "PASSWORD_RESET_AUTHORIZED",
            details: { requestId: reqId },
            ip: req.socket && req.socket.remoteAddress
          });
          return send(res, 200, {
            ok: true,
            otp: plainOtp,
            expiresAt: result.expiresAt,
            message: "Password reset authorized. Deliver this one-time OTP securely to the canteen administrator."
          });
        } else {
          const pr = jsonPlatformData.password_reset_requests.find(r => r.id === reqId);
          if(!pr) return send(res, 404, { error: "Reset request not found" });
          if(pr.status !== "PENDING") return send(res, 400, { error: `Cannot authorize request in status ${pr.status}` });
          pr.status = "AUTHORIZED";
          pr.otp_hash = hashOtp("global", plainOtp);
          pr.otp_expires_at = Date.now() + 15 * 60 * 1000;
          pr.authorized_by = auth.userId;
          pr.authorized_at = Date.now();
          pr.updated_at = Date.now();
          return send(res, 200, {
            ok: true,
            otp: plainOtp,
            expiresAt: pr.otp_expires_at,
            message: "Password reset authorized. Deliver this one-time OTP securely to the canteen administrator."
          });
        }
      }

      const rejResetMatch = p.match(/^\/api\/super-admin\/password-resets\/([\w-]+)\/reject$/);
      if(req.method === "POST" && rejResetMatch){
        const reqId = rejResetMatch[1];
        if(USE_PG){
          const baseStore = await getStore("default");
          await baseStore.withTx(async client => {
            await client.query("UPDATE password_reset_requests SET status = 'REJECTED', updated_at = $2 WHERE id = $1", [reqId, Date.now()]);
          });
          await baseStore.addAuditLog({
            actorId: auth.userId,
            actorRole: auth.role,
            action: "PASSWORD_RESET_REJECTED",
            details: { requestId: reqId },
            ip: req.socket && req.socket.remoteAddress
          });
          return send(res, 200, { ok: true });
        } else {
          const pr = jsonPlatformData.password_reset_requests.find(r => r.id === reqId);
          if(!pr) return send(res, 404, { error: "Reset request not found" });
          pr.status = "REJECTED";
          pr.updated_at = Date.now();
          return send(res, 200, { ok: true });
        }
      }

      if(req.method === "GET" && p === "/api/super-admin/audit-logs"){
        const limit = Math.min(100, Math.max(1, parseInt(u.searchParams.get("limit") || "50", 10)));
        if(USE_PG){
          const baseStore = await getStore("default");
          const logs = await baseStore.listAuditLogs({ limit });
          return send(res, 200, { ok: true, logs });
        } else {
          const logs = jsonPlatformData.audit_logs.slice(-limit).reverse();
          return send(res, 200, { ok: true, logs });
        }
      }

      return send(res, 404, { error: "Super Admin API route not found" });
    }

    if(req.method==="POST"&&p==="/api/orders"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      const cRecord = await checkCanteenExistsAndActive(targetCanteenId);
      if(!cRecord){
        return send(res,404,{error:`Canteen '${targetCanteenId}' not found`});
      }
      if(cRecord.status !== "ACTIVE" || cRecord.is_archived){
        return send(res,400,{error:`Canteen '${cRecord.name || targetCanteenId}' is currently inactive or closed for orders`});
      }
      const auth = resolveAuth(req, u, targetCanteenId);
      if (auth.authorized && auth.role === ROLES.STUDENT) {
        if (!b.uid) b.uid = auth.userId;
        if (!b.customer && auth.name) b.customer = auth.name;
        if (!b.phone && auth.phone) b.phone = auth.phone;
      }
      if(USE_PG){
        const store=await getStore(targetCanteenId);
        const{order,state}=await store.createOrder(b,{PAYS,GST,CARD,rzp});
        broadcastState(state,targetCanteenId);return send(res,201,order);
      }
      const tenantMenu = getJsonMenuForCanteen(targetCanteenId);
      if(!PAYS.includes(b.payment))return send(res,400,{error:"Bad payment method"});
      if(!Array.isArray(b.items)||!b.items.length||b.items.length>30)return send(res,400,{error:"Cart is empty"});
      const want=new Map();for(const it of b.items){const q=Math.floor(Number(it.quantity));if(!(q>=1&&q<=50))return send(res,400,{error:"Bad quantity"});want.set(it.id,(want.get(it.id)||0)+q)}
      const checkStock=()=>{
        const list=[];
        for(const[id,q]of want){
          const m=tenantMenu.find(x=>x.id===id);
          if(!m||soldOut(m)||(m.qty!=null&&q+getReserved(id)>m.qty))return{err:`Sorry, ${m?m.name:"an item"} is not available in that quantity.`};
          list.push({id:m.id,name:m.name,price:m.price,quantity:q});
        }
        return{items:list};
      };
      let chk=checkStock();if(chk.err)return send(res,409,{error:chk.err});
      let items=chk.items,sub=r2(items.reduce((s,i)=>s+i.price*i.quantity,0)),gst=r2(sub*GST),total=r2(sub+gst),rp="";
      if(b.payment==="Card"&&CARD){
        reserveItems(want);
        try{rp=(await rzp("POST","/v1/orders",{amount:Math.round(total*100),currency:"INR",receipt:crypto.randomBytes(6).toString("hex")})).id}
        catch(e){return send(res,502,{error:"Card payment is unavailable right now. Please use UPI or Cash."})}
        finally{releaseItems(want)}
        chk=checkStock();if(chk.err)return send(res,409,{error:chk.err});
        items=chk.items;sub=r2(items.reduce((s,i)=>s+i.price*i.quantity,0));gst=r2(sub*GST);total=r2(sub+gst);
      }
      for(const i of items){const m=tenantMenu.find(x=>x.id===i.id);if(m&&m.qty!=null){m.qty-=i.quantity;if(m.qty<=0){m.qty=0;m.avail=false}}}
      const o={id:crypto.randomBytes(8).toString("hex"),key:crypto.randomBytes(16).toString("hex"),token:"A"+nextTokenNum(),customer:str(b.customer,30),note:str(b.note,80),
        payment:b.payment,items,subtotal:sub,gst,total,uid:str(b.uid,64)||"",status:"RECEIVED",ps:(b.payment==="UPI"||rp)?"PENDING":"NA",time:Date.now(),canteenId:targetCanteenId};
      if(b.phone || b.customer_phone) o.phone = str(b.phone || b.customer_phone, 20);
      if(rp)o.rp=rp;
      // Generate collision-free 6-digit OTP across active orders of this canteen
      const activeHashes = new Set(db.orders.filter(x => (x.canteenId || "default") === targetCanteenId && x.status !== "CANCELLED" && x.status !== "COMPLETED" && x.otp_hash).map(x => x.otp_hash));
      let otp = "", otpHash = "";
      for (let attempts = 0; attempts < 30; attempts++) {
        const candidate = generateRandomOtp();
        const candidateHash = hashOtp(targetCanteenId, candidate);
        if (!activeHashes.has(candidateHash)) {
          otp = candidate;
          otpHash = candidateHash;
          break;
        }
      }
      if (!otp) {
        otp = generateRandomOtp();
        otpHash = hashOtp(targetCanteenId, otp);
      }
      const otpEnc = encryptOtp(otp, o.key);
      o.otp = otp;
      o.otp_hash = otpHash;
      o.otp_enc = otpEnc;
      o.otp_expires_at = null;
      o.redeemed_at = null;
      o.redeemed_by = null;
      db.orders.push(o);commit(targetCanteenId);
      return send(res,201,o);
    }
    if(req.method==="GET"&&p==="/api/config")return send(res,200,{cardOnline:CARD,keyId:CARD?KEY_ID:"",storageMode:STORAGE_MODE,canteen:targetCanteenId});
    const otpm=p.match(/^\/api\/orders\/([\w-]+)\/otp$/);
    if(otpm&&req.method==="GET"){
      const orderId=otpm[1], orderKey=req.headers["x-order-key"]||u.searchParams.get("key")||"";
      if(!orderKey) return send(res,401,{error:"Not allowed: invalid order key"});
      if(USE_PG){
        const store=await getStore(targetCanteenId);
        const data=await store.getOrderOtp(orderId,orderKey);
        return send(res,200,data);
      }
      const o=db.orders.find(x=>x.id===orderId);
      if(!o||o.key!==orderKey)return send(res,401,{error:"Not allowed: invalid order key"});
      const plainOtp=decryptOtp(o.otp_enc,o.key);
      return send(res,200,{
        ok:true,
        otp:plainOtp,
        token:o.token,
        status:o.status,
        total:o.total,
        customer:o.customer||"",
        payment:o.payment,
        ps:o.ps,
        expires_at:o.otp_expires_at?Number(o.otp_expires_at):null,
        redeemed_at:o.redeemed_at?Number(o.redeemed_at):null,
        items:o.items
      });
    }
    if(req.method==="POST"&&p==="/api/orders/otp-verify"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      const auth=resolveAuth(req,u,targetCanteenId,b);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      if(!auth.staff)return send(res,401,{error:auth.error||"Staff authentication required"});

      checkOtpRateLimit(targetCanteenId, req);

      const otpVal=String(b.otp||b.token||"").trim();
      if(!/^\d{6}$/.test(otpVal)){
        recordOtpFailure(targetCanteenId, req);
        return send(res,400,{error:"Enter a valid 6-digit numeric OTP"});
      }

      if(USE_PG){
        const store=await getStore(targetCanteenId);
        try{
          const result=await store.verifyOtpOrder(otpVal);
          clearOtpFailure(targetCanteenId, req);
          return send(res,200,result);
        }catch(err){
          if(err.status===404){
            recordOtpFailure(targetCanteenId, req);
          }
          throw err;
        }
      }

      const targetHash=hashOtp(targetCanteenId, otpVal);
      let o=db.orders.find(x=>{
        if(!x.otp_hash)return false;
        const bA=Buffer.from(x.otp_hash,"hex");
        const bB=Buffer.from(targetHash,"hex");
        return bA.length===bB.length&&crypto.timingSafeEqual(bA,bB);
      });
      if(!o){
        recordOtpFailure(targetCanteenId, req);
        return send(res,404,{error:"Invalid or expired OTP"});
      }
      if(o.status==="CANCELLED")return send(res,400,{error:`Order ${o.token} was CANCELLED. Do not hand over food.`});
      if(o.status==="COMPLETED"||o.redeemed_at){
        const timeStr=o.redeemed_at?new Date(Number(o.redeemed_at)).toLocaleTimeString():"";
        return send(res,409,{error:`Order ${o.token} was already handed over and completed${timeStr?" at "+timeStr:""}.`});
      }
      if(o.status!=="READY"){
        return send(res,400,{error:`Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`});
      }
      if(o.otp_expires_at&&Date.now()>Number(o.otp_expires_at)){
        recordOtpFailure(targetCanteenId, req);
        return send(res,400,{error:`Order ${o.token} OTP has expired. Please contact the canteen manager.`});
      }
      clearOtpFailure(targetCanteenId, req);
      return send(res,200,{
        ok:true,
        valid:true,
        order:{
          id:o.id,
          token:o.token,
          customer:o.customer||"",
          note:o.note||"",
          payment:o.payment,
          subtotal:o.subtotal,
          gst:o.gst,
          total:o.total,
          status:o.status,
          ps:o.ps,
          time:o.time,
          expires_at:o.otp_expires_at?Number(o.otp_expires_at):null,
          items:o.items
        }
      });
    }
    if(req.method==="POST"&&p==="/api/orders/otp-redeem"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      const auth=resolveAuth(req,u,targetCanteenId,b);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      if(!auth.staff)return send(res,401,{error:auth.error||"Staff authentication required"});

      checkOtpRateLimit(targetCanteenId, req);

      const otpVal=String(b.otp||b.token||"").trim();
      if(!/^\d{6}$/.test(otpVal)){
        recordOtpFailure(targetCanteenId, req);
        return send(res,400,{error:"Enter a valid 6-digit numeric OTP"});
      }

      if(USE_PG){
        const store=await getStore(targetCanteenId);
        try{
          const{order,state}=await store.redeemOtpOrder(otpVal,{staffId:auth.canteenId||auth.username||"staff"});
          clearOtpFailure(targetCanteenId, req);
          broadcastState(state,targetCanteenId);
          return send(res,200,{ok:true,order});
        }catch(err){
          if(err.status===404){
            recordOtpFailure(targetCanteenId, req);
          }
          throw err;
        }
      }

      const targetHash=hashOtp(targetCanteenId, otpVal);
      let o=db.orders.find(x=>{
        if(!x.otp_hash)return false;
        const bA=Buffer.from(x.otp_hash,"hex");
        const bB=Buffer.from(targetHash,"hex");
        return bA.length===bB.length&&crypto.timingSafeEqual(bA,bB);
      });
      if(!o){
        recordOtpFailure(targetCanteenId, req);
        return send(res,404,{error:"Invalid or expired OTP"});
      }
      if(o.status==="CANCELLED")return send(res,400,{error:`Order ${o.token} was CANCELLED. Do not hand over food.`});
      if(o.status==="COMPLETED"||o.redeemed_at){
        const timeStr=o.redeemed_at?new Date(Number(o.redeemed_at)).toLocaleTimeString():"";
        return send(res,409,{error:`Order ${o.token} was already handed over and completed${timeStr?" at "+timeStr:""}.`});
      }
      if(o.status!=="READY"){
        return send(res,400,{error:`Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`});
      }
      if(o.otp_expires_at&&Date.now()>Number(o.otp_expires_at)){
        recordOtpFailure(targetCanteenId, req);
        return send(res,400,{error:`Order ${o.token} OTP has expired. Please contact the canteen manager.`});
      }

      clearOtpFailure(targetCanteenId, req);
      const now=Date.now();
      o.status="COMPLETED";
      o.redeemed_at=now;
      o.redeemed_by=auth.canteenId||"staff";
      commit();
      broadcastState(db,targetCanteenId);
      return send(res,200,{ok:true,order:o});
    }
    const vm=p.match(/^\/api\/orders\/([\w-]+)\/card-verify$/);
    if(vm&&req.method==="POST"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      if(USE_PG){
        const store=await getStore(targetCanteenId);
        const{state}=await store.verifyCardPayment(vm[1],req.headers["x-order-key"]||"",b,{CARD,KEY_SECRET});
        broadcastState(state,targetCanteenId);return send(res,200,{ok:true});
      }
      const o=db.orders.find(x=>x.id===vm[1]);if(!CARD||!o||!o.rp||req.headers["x-order-key"]!==o.key)return send(res,401,{error:"Not allowed"});
      const pid=str(b.razorpay_payment_id,40),got=str(b.razorpay_signature,100),exp=crypto.createHmac("sha256",KEY_SECRET).update(o.rp+"|"+pid).digest("hex");
      if(exp.length!==got.length||!crypto.timingSafeEqual(Buffer.from(exp),Buffer.from(got)))return send(res,400,{error:"Payment could not be verified"});
      if(o.status==="CANCELLED")return send(res,409,{error:"This order was cancelled. Please ask staff for a refund."});
      o.ps="PAID";o.payId=pid;commit();return send(res,200,{ok:true});
    }
    let m=p.match(/^\/api\/orders\/([\w-]+)$/);
    if(m&&req.method==="PATCH"){
      const b=await body(req);
      if(b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      const auth=resolveAuth(req,u,targetCanteenId,b);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      const staff=Boolean(auth.staff);
      const authInfo=auth;
      if(USE_PG){
        const store=await getStore(targetCanteenId);
        if(b&&b.status==="COMPLETED"){
          checkOtpRateLimit(targetCanteenId, req);
        }
        try{
          const{state}=await store.patchOrder(m[1],b,{staff,orderKey:req.headers["x-order-key"]||"",STATUSES,staffId:authInfo.canteenId||"staff"});
          if(b&&b.status==="COMPLETED") clearOtpFailure(targetCanteenId, req);
          broadcastState(state,targetCanteenId);return send(res,200,{ok:true});
        }catch(err){
          if(b&&b.status==="COMPLETED"&&(err.status===404||err.status===400)){
            recordOtpFailure(targetCanteenId, req);
          }
          throw err;
        }
      }
      const o=db.orders.find(x=>x.id===m[1]);if(!o)return send(res,404,{error:"Order not found"});
      const owner=req.headers["x-order-key"]&&req.headers["x-order-key"]===o.key,prev=o.status;
      if(staff){
        if(b.status!==undefined){
          if(!STATUSES.includes(b.status))return send(res,400,{error:"Bad status"});
          if(b.status==="COMPLETED"){
            checkOtpRateLimit(targetCanteenId, req);
            const rawOtp=String(b.otp||"").trim();
            if(!rawOtp){
              return send(res,400,{error:"OTP verification is mandatory to complete an order. Please provide the 6-digit pickup OTP."});
            }
            if(!/^\d{6}$/.test(rawOtp)){
              recordOtpFailure(targetCanteenId, req);
              return send(res,400,{error:"Enter a valid 6-digit numeric OTP"});
            }
            if(o.status==="CANCELLED")return send(res,400,{error:`Order ${o.token} was CANCELLED. Do not hand over food.`});
            if(o.status==="COMPLETED"||o.redeemed_at){
              const timeStr=o.redeemed_at?new Date(Number(o.redeemed_at)).toLocaleTimeString():"";
              return send(res,409,{error:`Order ${o.token} was already handed over and completed${timeStr?" at "+timeStr:""}.`});
            }
            if(o.status!=="READY"){
              return send(res,400,{error:`Order ${o.token} is not ready yet (Current status: ${o.status}). Handover is only allowed when status is READY.`});
            }
            if(o.otp_expires_at&&Date.now()>Number(o.otp_expires_at)){
              recordOtpFailure(targetCanteenId, req);
              return send(res,400,{error:`Order ${o.token} OTP has expired. Please contact the canteen manager.`});
            }
            const targetHash=hashOtp(targetCanteenId, rawOtp);
            const bA=Buffer.from(o.otp_hash||"","hex");
            const bB=Buffer.from(targetHash,"hex");
            if(!o.otp_hash||bA.length!==bB.length||!crypto.timingSafeEqual(bA,bB)){
              recordOtpFailure(targetCanteenId, req);
              return send(res,404,{error:"Invalid or expired OTP"});
            }
            clearOtpFailure(targetCanteenId, req);
            o.status="COMPLETED";
            o.redeemed_at=Date.now();
            o.redeemed_by=authInfo.canteenId||"staff";
          } else {
            o.status=b.status;
            if(o.status==="READY"&&!o.otp_expires_at){
              o.otp_expires_at=Date.now()+OTP_EXPIRY_MS;
            }
          }
        }
        if(b.ps!==undefined){if(!["PENDING","SUBMITTED","PAID","REJECTED"].includes(b.ps))return send(res,400,{error:"Bad payment status"});o.ps=b.ps}
        if(b.utr!==undefined)o.utr=str(b.utr,12);
      }else if(owner){
        const payOpen=(o.payment==="UPI"||!!o.rp)&&(o.ps==="PENDING"||o.ps==="REJECTED")&&o.status!=="CANCELLED";
        const cxOpen=payOpen&&o.status==="RECEIVED";
        if(b.ps==="SUBMITTED"){const v=str(b.utr,12);if(!payOpen||!/^\d{12}$/.test(v))return send(res,400,{error:"Enter the 12-digit UTR"});
          if(db.orders.some(x=>x.id!==o.id&&x.utr===v))return send(res,409,{error:"That UTR was already used on another order"});o.ps="SUBMITTED";o.utr=v}
        else if(b.status==="CANCELLED"){if(!cxOpen)return send(res,403,{error:"This order can no longer be cancelled here"});o.status="CANCELLED"}
        else return send(res,403,{error:"Not allowed"});
      }else return send(res,401,{error:"Staff authentication required. Please log in again."});
      if(o.status==="CANCELLED"&&prev!=="CANCELLED"&&prev!=="COMPLETED")restoreStock(o);
      commit();return send(res,200,{ok:true});
    }
    m=p.match(/^\/api\/menu\/([\w-]+)$/);
    if(m){
      const b=(req.method==="PUT"||req.method==="PATCH")?await body(req):null;
      if(b&&b.canteenId&&validateCanteenId(b.canteenId)!==targetCanteenId){
        return send(res,403,{error:"Access denied: body canteen ID mismatch"});
      }
      const auth=resolveAuth(req,u,targetCanteenId,b);
      if(auth.forbidden)return send(res,403,{error:auth.error});
      if(!auth.staff)return send(res,401,{error:auth.error||"Staff authentication required. Please log in again."});
      const id=m[1];
      if(USE_PG){
        const store=await getStore(targetCanteenId);
        if(req.method==="PUT"){const it=cleanItem(b,id);const{state}=await store.putMenuItem(id,it);broadcastState(state,targetCanteenId);return send(res,200,it)}
        if(req.method==="PATCH"){const{item,state}=await store.patchMenuItem(id,b);broadcastState(state,targetCanteenId);return send(res,200,item)}
        if(req.method==="DELETE"){const{state}=await store.deleteMenuItem(id);broadcastState(state,targetCanteenId);return send(res,200,{ok:true})}
      }else{
        const tenantMenu = getJsonMenuForCanteen(targetCanteenId);
        const i=tenantMenu.findIndex(x=>x.id===id);
        if(req.method==="PUT"){const it=cleanItem(b,id);i>=0?tenantMenu[i]=it:tenantMenu.push(it);commit(targetCanteenId);return send(res,200,it)}
        if(req.method==="PATCH"){if(i<0)return send(res,404,{error:"Item not found"});const bdy=b,c={...tenantMenu[i]};
          if("avail"in bdy)c.avail=!!bdy.avail;if("qty"in bdy)c.qty=bdy.qty==null?null:Math.max(0,Math.floor(Number(bdy.qty))||0);tenantMenu[i]=c;commit(targetCanteenId);return send(res,200,c)}
        if(req.method==="DELETE"){const filtered=tenantMenu.filter(x=>x.id!==id);if(targetCanteenId==="default"&&db)db.menu=filtered;jsonTenantMenus.set(targetCanteenId,filtered);commit(targetCanteenId);return send(res,200,{ok:true})}
      }
    }
    if(req.method==="GET"||req.method==="HEAD"){
      let rawPath = p;
      try { rawPath = decodeURIComponent(p); } catch(_) {}
      const pubDir = path.resolve(__dirname, "public");
      const pubDirWithSep = pubDir.endsWith(path.sep) ? pubDir : pubDir + path.sep;
      let fp = "";
      if(rawPath==="/"||rawPath==="/order.html"){
        const cands=[path.join(pubDir,"order.html"),path.join(__dirname,"order.html")];
        fp = cands.find(f => fs.existsSync(f) && fs.statSync(f).isFile()) || "";
      } else if(rawPath==="/staff"||rawPath==="/staff/"||rawPath==="/staff.html"){
        const cands=[path.join(pubDir,"staff.html"),path.join(__dirname,"staff.html")];
        fp = cands.find(f => fs.existsSync(f) && fs.statSync(f).isFile()) || "";
      } else if(rawPath==="/super-admin"||rawPath==="/super-admin/"||rawPath==="/super-admin.html"){
        const cands=[path.join(pubDir,"super-admin.html"),path.join(__dirname,"super-admin.html")];
        fp = cands.find(f => fs.existsSync(f) && fs.statSync(f).isFile()) || "";
      } else if(rawPath==="/ca.crt"||rawPath==="/public/ca.crt"){
        const cands=[path.join(pubDir,"ca.crt"),path.join(__dirname,"ssl","ca.crt")];
        fp = cands.find(f => fs.existsSync(f) && fs.statSync(f).isFile()) || "";
      } else {
        let rel = rawPath;
        if(rel.startsWith("/public/")) rel = rel.slice(8);
        else if(rel.startsWith("/public")) rel = rel.slice(7);
        else if(rel.startsWith("/")) rel = rel.slice(1);
        const candidate = path.resolve(pubDir, rel);
        if(candidate.startsWith(pubDirWithSep)){
          if(fs.existsSync(candidate) && fs.statSync(candidate).isFile()){
            fp = candidate;
          }
        }
      }
      if(fp){
        const ext = path.extname(fp).toLowerCase();
        res.writeHead(200, {
          "Content-Type": types[ext] || "application/octet-stream",
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=86400"
        });
        if(req.method==="HEAD") return res.end();
        return fs.createReadStream(fp).pipe(res);
      }
    }
    send(res,404,{error:"Not found"})
  }catch(e){
    const code=e&&e.status?e.status:400,msg=(e&&e.expose&&e.message)?e.message:(code>=500?"Unable to save changes. Please try again.":"Bad request");
    send(res,code,{error:msg});
  }
};
const srv=http.createServer(handleRequest);
let httpsSrv=null;
if(fs.existsSync(SSL_KEY)&&fs.existsSync(SSL_CERT)){
  try{
    httpsSrv=https.createServer({key:fs.readFileSync(SSL_KEY),cert:fs.readFileSync(SSL_CERT)},handleRequest);
  }catch(err){
    console.error("[SmartCanteen] Warning: Could not initialize HTTPS server:",err.message);
  }
}
(async()=>{
  if(USE_PG){
    try{await getStore(process.env.CANTEEN_ID||"default")}
    catch(e){console.error("[SmartCanteen] CRITICAL: Could not initialize PostgreSQL database:",e.message);process.exit(1)}
  }
  srv.listen(PORT,"0.0.0.0",()=>{
    console.log("\nSmartCanteen is running.\n  HTTP (On this computer):  http://localhost:"+PORT);
    for(const l of Object.values(os.networkInterfaces()).flat())if(l&&l.family==="IPv4"&&!l.internal)console.log("  HTTP (On your Wi-Fi):     http://"+l.address+":"+PORT);
    console.log("  Storage mode: "+STORAGE_MODE.toUpperCase());
    console.log("  Card payments: "+(CARD?"ON (Razorpay)":"OFF (Card = pay at counter). Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET to enable"));
    console.log("  Staff PIN: "+(process.env.STAFF_PIN?"(configured from STAFF_PIN)":"(default PIN active — set STAFF_PIN env var to change)"));
  });
  if(httpsSrv){
    httpsSrv.listen(HTTPS_PORT,"0.0.0.0",()=>{
      console.log("\n  HTTPS (Secure Context for Mobile Camera Scanner):");
      console.log("    On this computer:  https://localhost:"+HTTPS_PORT);
      for(const l of Object.values(os.networkInterfaces()).flat())if(l&&l.family==="IPv4"&&!l.internal)console.log("    On your Wi-Fi:     https://"+l.address+":"+HTTPS_PORT);
      const caPath=path.join(__dirname,"public","ca.crt");
      if(fs.existsSync(caPath)||fs.existsSync(path.join(__dirname,"ssl","ca.crt"))){
        for(const l of Object.values(os.networkInterfaces()).flat())if(l&&l.family==="IPv4"&&!l.internal){
          console.log("\n  Download CA Certificate on Phone:");
          console.log("    http://"+l.address+":"+PORT+"/ca.crt\n");
          break;
        }
      }
    });
  }
})();
