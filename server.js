#!/usr/bin/env node
'use strict';
/**
 * 網路上傳監控伺服器（macOS / Windows）
 *
 * 資料來源（皆為即時、免 root）：
 *  1. lsof -i        → 每條連線：程序、協定、本機↔遠端節點、狀態（拓撲與節點顯示）
 *  2. netstat -ib    → 網卡層級累計收發位元組 → 全域上/下傳速度
 *  3. nettop（可選） → 若本機 nettop 可快速執行，則啟用「位元組精確模式」，
 *                      提供每程序/每節點的上傳量統計與門檻事件
 *  4. lsof -p        → 事件發生時快照程序開啟中的使用者檔案（可能的上傳來源）
 *
 * Windows 對應：
 *  - 連線：netstat -ano -p TCP（PID 由 PowerShell Get-CimInstance Win32_Process 補名稱/路徑）
 *  - 速度：netstat -e 的 Bytes 累計值
 *  - 無 nettop → 固定基本模式；不支援開啟檔案快照
 *
 * 事件記錄：
 *  - 位元組精確模式：程序單次輪詢上傳 ≥ 32KB → 記錄事件 + 開啟中檔案
 *  - 基本模式：程序首次接觸「新」遠端節點（15 分鐘內未見）→ 記錄事件 + 開啟中檔案
 *  - 全部事件附加寫入 data/upload-records.jsonl
 *
 * 啟動：node server.js [--port 7788]   →  http://127.0.0.1:7788
 * （以 sudo 執行可觀測全系統程序，否則僅限目前使用者）
 */
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

function parsePort() {
  const idx = process.argv.indexOf('--port');
  const raw = idx !== -1 ? process.argv[idx + 1] : process.env.PORT;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1024 && n <= 65535 ? n : 7788;
}
const PORT = parsePort();
const HOST = '127.0.0.1';
const POLL_MS = 2000;
const UPLOAD_EVENT_THRESHOLD = 32 * 1024;   // 位元組精確模式：單次輪詢上傳門檻
const UPLOAD_ACTIVE_BYTES = 256;            // 節點單輪上傳 >= 256 bytes 即視為有上傳（可捕捉短暫／小量上傳）
const NODE_KEEP_MS = 10 * 60 * 1000;        // 連線結束後節點保留 10 分鐘供點擊查看，之後才移除
const NETTOP_BIN = '/usr/bin/nettop';
const MERGE_WINDOW_MS = 15000;
const NEWNODE_TTL_MS = 15 * 60 * 1000;      // 節點 15 分鐘未見 → 再接觸視為「新節點」
const BASELINE_MS = 20000;                  // 啟動後 20 秒為基準期（僅建立節點清單，不發事件）
const MAX_EVENTS = 500;
const MAX_FILES_PER_EVENT = 50;
// 可由 Electron 包裝版以環境變數覆寫（asar 內不可寫入，資料需放 userData）
const DATA_DIR = process.env.NETMON_DATA_DIR || path.join(__dirname, 'data');
const RECORD_FILE = path.join(DATA_DIR, 'upload-records.jsonl');
const PUBLIC_DIR = process.env.NETMON_PUBLIC_DIR || path.join(__dirname, 'public');

// ---------- 狀態 ----------
const state = {
  running: true,            // 啟動／停止旗標
  startedAt: Date.now(),
  byteMode: false,          // nettop 探測成功 → true
  nettopReady: false,       // 是否已完成第一輪 nettop 基準取樣
  nettopFailStreak: 0,
  lastProbeAt: 0,           // 上次 nettop 探測時間（失敗後可定期重試）
  selfGeo: null,            // {lat, lon, country, city, query}
  selfPublicIp: '',         // 目前偵測到的本機公網 IP
  nodeLastSeen: new Map(),  // ip -> ts（新節點判定）
  nodeStats: new Map(),     // ip -> {procs:Set, connCount, lastSeen, inTotal, outTotal, upSpeed, downSpeed}
  procStats: new Map(),     // pid -> {name, path, connCount, lastSeen, upSpeed, downSpeed, outTotal, inTotal}
  connections: [],
  events: [],
  totalEvents: 0,
  global: { upSpeed: 0, downSpeed: 0, inTotal: 0, outTotal: 0, _prev: null },
  lastError: null,
  baseline: true,           // 基準期
};
const nettopState = {
  lastProc: new Map(), lastConn: new Map(), lastTs: 0,
};
const fileSnapCache = new Map(); // pid -> {ts, result}
const geoCache = new Map();     // ip -> {lat, lon, country, city, ts}
const GEO_TTL_MS = 6 * 60 * 60 * 1000; // 地理位置快取 6 小時
const GEO_BATCH_MAX = 100;      // ip-api.com batch 上限
const GEO_MIN_INTERVAL_MS = 3000; // 至少 3 秒查一次（免費版 45 req/min，保留安全餘量）

const IS_WIN = process.platform === 'win32';

// ---------- 工具 ----------
function run(cmd, args, timeout = 8000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err && !stdout) return reject(new Error(`${err.message} | stderr:${String(stderr).slice(0, 200)}`));
      resolve(stdout || '');
    });
  });
}

function isPrivate(addr) {
  if (!addr) return false;
  if (addr.startsWith('::ffff:')) return isPrivate(addr.slice(7));
  if (addr === '::' || addr === '::1' || /^fe[89ab][0-9a-f]:/i.test(addr) || /^f[cd][0-9a-f]{2}:/i.test(addr)) return true;
  if (addr.startsWith('127.') || addr.startsWith('fe80:')) return true;
  if (/^10\./.test(addr) || /^192\.168\./.test(addr) || /^172\.(1[6-9]|2\d|3[01])\./.test(addr)) return true;
  if (/^169\.254\./.test(addr)) return true;
  return false;
}

function stripScope(a) { return a ? a.split('%')[0] : a; }

// ---------- IP 地理位置（ip-api.com 免費批量） ----------
let _geoNextRun = 0;
let _geoInFlight = false;
let _geoFailStreak = 0;
const NODE_GEO_TIMEOUT = 8000;  // 節點批次定位逾時
const SELF_GEO_TIMEOUT = 15000; // 本機定位逾時（此網路到 ip-api 延遲較高，需留餘量）
const SELF_GEO_FILE = path.join(DATA_DIR, 'self-geo.json');
async function enrichGeo() {
  const now = Date.now();
  if (_geoInFlight || now < _geoNextRun) return;
  // 收集目前所有新的／過期的／缺 ASN 資訊的 WAN IP
  const needLookup = [];
  for (const ip of state.nodeStats.keys()) {
    if (isPrivate(ip)) continue;
    const cached = geoCache.get(ip);
    if (!cached || now - cached.ts > GEO_TTL_MS || !cached.org) needLookup.push(ip);
  }
  if (!needLookup.length) return;
  const targets = [...new Set(needLookup)].slice(0, GEO_BATCH_MAX);
  _geoInFlight = true;
  _geoNextRun = now + GEO_MIN_INTERVAL_MS; // 先佔位，避免重複並發
  let ok = false;
  try {
    const http = require('http');
    const body = JSON.stringify(targets);
    ok = await new Promise((resolve) => {
      let settled = false;
      const done = (v) => { if (!settled) { settled = true; resolve(v); } };
      const req = http.request({
        hostname: 'ip-api.com', port: 80,
        path: '/batch?fields=status,query,lat,lon,country,regionName,city,org,as,isp,message',
        method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
        timeout: NODE_GEO_TIMEOUT,
      }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          if (res.statusCode && res.statusCode >= 400) return done(false);
          try {
            const arr = JSON.parse(data);
            if (!Array.isArray(arr)) return done(false);
            for (const r of arr) {
              if (!r || r.status !== 'success') continue;
              geoCache.set(r.query, {
                lat: r.lat, lon: r.lon,
                country: r.country || '', region: r.regionName || '', city: r.city || '',
                org: r.org || '', asn: r.as || '', isp: r.isp || '',
                ts: Date.now(),
              });
            }
            done(true);
          } catch (_) { done(false); }
        });
      });
      req.on('timeout', () => { req.destroy(); done(false); });
      req.on('error', () => done(false));
      req.write(body);
      req.end();
    });
  } catch (_) { ok = false; }
  _geoInFlight = false;
  if (ok) {
    _geoFailStreak = 0;
    _geoNextRun = Date.now() + GEO_MIN_INTERVAL_MS;
  } else {
    // 失敗退避：3s → 6s → 12s → 24s → 48s → 60s，避免一直打失敗的 API
    _geoFailStreak = Math.min(_geoFailStreak + 1, 6);
    const backoff = Math.min(60000, GEO_MIN_INTERVAL_MS * Math.pow(2, _geoFailStreak - 1));
    _geoNextRun = Date.now() + backoff;
  }
}

function geoOf(ip) {
  const g = geoCache.get(ip);
  if (!g) return null;
  return { lat: g.lat, lon: g.lon, country: g.country, region: g.region, city: g.city, org: g.org, asn: g.asn, isp: g.isp };
}

// 啟動時查自己的公網 IP + 地理位置；失敗保留舊快取，不覆蓋成錯誤座標
let _selfGeoInFlight = false;
function loadSelfGeoCache() {
  try {
    const j = JSON.parse(fs.readFileSync(SELF_GEO_FILE, 'utf8'));
    if (j && Number.isFinite(j.lat) && Number.isFinite(j.lon)) {
      state.selfGeo = {
        lat: j.lat, lon: j.lon,
        country: j.country || '', region: j.region || '', city: j.city || '',
        org: j.org || '', asn: j.asn || '', isp: j.isp || '', query: j.query || '',
      };
      if (j.query) state.selfPublicIp = j.query;
      console.log(`✓ 已載入上次本機位置：${state.selfGeo.city || ''}, ${state.selfGeo.country || ''} (${state.selfGeo.lat}, ${state.selfGeo.lon})`);
    }
  } catch (_) {}
}
function saveSelfGeoCache() {
  if (!state.selfGeo) return;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SELF_GEO_FILE, JSON.stringify({ ...state.selfGeo, savedAt: Date.now() }));
  } catch (_) {}
}
async function probeSelfGeo() {
  if (_selfGeoInFlight) return;
  _selfGeoInFlight = true;
  try {
    await new Promise((resolve) => {
      const req = http.request({
        hostname: 'ip-api.com', port: 80,
        path: '/json/?fields=status,query,lat,lon,country,regionName,city,org,as,isp,message',
        timeout: SELF_GEO_TIMEOUT,
      }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const r = JSON.parse(data);
            if (r && r.status === 'success') {
              state.selfGeo = {
                lat: r.lat, lon: r.lon,
                country: r.country || '', region: r.regionName || '', city: r.city || '',
                org: r.org || '', asn: r.as || '', isp: r.isp || '',
                query: r.query,
              };
              if (r.query) state.selfPublicIp = r.query;
              saveSelfGeoCache();
              console.log(`✓ 本機地理位置：${r.city || ''}, ${r.country || ''} (${r.lat}, ${r.lon}) · ASN ${r.as || '?'} · 公網 IP ${r.query}`);
            }
          } catch (_) {}
          resolve();
        });
      });
      req.on('timeout', () => { req.destroy(); resolve(); });
      req.on('error', () => resolve());
      req.end();
    });
  } catch (_) {
  } finally {
    _selfGeoInFlight = false;
  }
}

// 高頻偵測公網 IP／網路介面變動，只有變動時才重新定位（避免大量打地理位置 API）
function httpGetText(url, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https:') ? require('https') : http;
    const req = mod.get(url, { timeout: timeoutMs }, (res) => {
      if (res.statusCode && res.statusCode >= 400) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve(d));
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}
async function getPublicIp() {
  const endpoints = [
    { url: 'http://members.3322.org/dyndns/getip', kind: 'text' },
    { url: 'https://ipv4.icanhazip.com', kind: 'text' },
    { url: 'https://www.cloudflare.com/cdn-cgi/trace', kind: 'trace' },
  ];
  for (const ep of endpoints) {
    try {
      const txt = (await httpGetText(ep.url, 2500) || '').trim();
      let ip = txt;
      if (ep.kind === 'trace') {
        const m = txt.match(/^ip=([0-9a-fA-F:.]+)/m);
        ip = m ? m[1] : '';
      }
      if (/^[0-9a-fA-F:.]+$/.test(ip) && ip.length <= 45) return ip;
    } catch (_) {}
  }
  return null;
}
let _ipCheckInFlight = false;
async function checkPublicIpChange() {
  if (_ipCheckInFlight) return;
  _ipCheckInFlight = true;
  try {
    const ip = await getPublicIp();
    if (ip && ip !== state.selfPublicIp) {
      const prev = state.selfPublicIp || '?';
      state.selfPublicIp = ip;
      console.log(`↻ 公網 IP 變更：${prev} → ${ip}，重新定位本機位置`);
      probeSelfGeo();
    }
  } catch (_) {
  } finally {
    _ipCheckInFlight = false;
  }
}
function netIfSignature() {
  try {
    const ifs = os.networkInterfaces();
    const parts = [];
    for (const name of Object.keys(ifs).sort()) {
      for (const a of ifs[name] || []) if (!a.internal) parts.push(`${name}:${a.address}`);
    }
    return parts.join('|');
  } catch (_) { return ''; }
}
function startSelfGeoWatcher() {
  let lastSig = netIfSignature();
  let tick = 0;
  setInterval(() => {
    const sig = netIfSignature();
    if (sig && sig !== lastSig) {
      lastSig = sig;
      checkPublicIpChange();
    }
    tick++;
    if (tick >= 2) { tick = 0; checkPublicIpChange(); }
  }, 1000);
}

// "[::1]:443" / "1.2.3.4:443" / "1.2.3.4.443"（BSD 點號埠）→ {addr, port}
function splitAddr(s) {
  if (!s) return { addr: '', port: '' };
  if (s.startsWith('[')) {
    const i = s.indexOf(']');
    return { addr: s.slice(1, i), port: s.slice(i + 2) };
  }
  const c = s.lastIndexOf(':');
  if (c > 0) return { addr: s.slice(0, c), port: s.slice(c + 1) };
  const d = s.lastIndexOf('.');
  if (d > 0 && /^\d+$/.test(s.slice(d + 1))) return { addr: s.slice(0, d), port: s.slice(d + 1) };
  return { addr: s, port: '' };
}

// ---------- lsof -i：連線拓撲 ----------
function parseLsof(text) {
  const conns = [];
  for (const raw of text.split('\n')) {
    const m = raw.match(/^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S*\s*(TCP|UDP)\s+(.+)$/);
    if (!m) continue;
    const spec = m[7].trim();
    const stM = spec.match(/\(([^)]+)\)\s*$/);
    const st = stM ? stM[1] : '';
    const addrSpec = spec.replace(/\([^)]*\)\s*$/, '').trim();
    const arrow = addrSpec.indexOf('->');
    if (arrow < 0) continue; // LISTEN / 未連線 UDP → 無遠端節點
    const local = splitAddr(addrSpec.slice(0, arrow).trim());
    const remote = splitAddr(addrSpec.slice(arrow + 2).trim());
    if (!remote.addr || remote.addr === '*') continue;
    conns.push({
      pid: parseInt(m[2], 10), procName: m[1],
      proto: m[6].toLowerCase(), local, remote: stripScope(remote.addr), port: remote.port, state: st,
    });
  }
  return conns;
}

// ---------- netstat -ib：全域速度 ----------
function parseNetstat(text, prev) {
  let inTotal = 0, outTotal = 0;
  for (const line of text.split('\n')) {
    const t = line.trim().split(/\s+/);
    if (t.length < 10 || !t[2] || !t[2].startsWith('<Link')) continue;
    if (t[0] === 'lo0') continue; // 排除回環
    inTotal += parseInt(t[6], 10) || 0;
    outTotal += parseInt(t[9], 10) || 0;
  }
  const now = Date.now();
  let up = 0, down = 0;
  if (prev && prev.ts) {
    const dt = (now - prev.ts) / 1000;
    if (dt > 0) {
      const dIn = inTotal - (prev.inTotal || 0);
      const dOut = outTotal - (prev.outTotal || 0);
      if (isFinite(dIn)) down = Math.max(0, dIn) / dt;
      if (isFinite(dOut)) up = Math.max(0, dOut) / dt;
    }
  }
  return { inTotal, outTotal, upSpeed: up, downSpeed: down, ts: now };
}

// ---------- Windows：netstat 連線拓撲與全域速度 ----------
// netstat -ano 位址格式：[::1]:443 / 127.0.0.1:443
function parseWinAddr(s) {
  if (!s) return { addr: '', port: '' };
  if (s.startsWith('[')) {
    const i = s.lastIndexOf(']');
    return { addr: s.slice(1, i), port: s.slice(i + 2) };
  }
  const c = s.lastIndexOf(':');
  if (c > 0) return { addr: s.slice(0, c), port: s.slice(c + 1) };
  return { addr: s, port: '' };
}

function parseNetstatWin(text) {
  const conns = [];
  for (const raw of text.split('\n')) {
    const t = raw.trim().split(/\s+/);
    if (t.length < 5 || t[0].toUpperCase() !== 'TCP') continue;
    const st = t[3];
    if (st === 'LISTENING') continue;
    const local = parseWinAddr(t[1]);
    const remote = parseWinAddr(t[2]);
    if (!remote.addr || remote.addr === '0.0.0.0' || remote.addr === '::' || remote.addr === '*') continue;
    const pid = parseInt(t[4], 10);
    if (!Number.isFinite(pid)) continue;
    conns.push({
      pid, procName: '', proto: 'tcp', local,
      remote: stripScope(remote.addr), port: remote.port, state: st,
    });
  }
  return conns;
}

// netstat -e 的第一列數字（Bytes）就是全網卡累計收/發；標題會隨語系不同，故只抓第一組三個 token 的數字列
function parseNetstatWinE(text, prev) {
  let inTotal = 0, outTotal = 0;
  for (const raw of text.split('\n')) {
    const t = raw.trim().split(/\s+/);
    if (t.length === 3 && /^\d+$/.test(t[1]) && /^\d+$/.test(t[2])) {
      inTotal = parseInt(t[1], 10);
      outTotal = parseInt(t[2], 10);
      break;
    }
  }
  const now = Date.now();
  let up = 0, down = 0;
  if (prev && prev.ts) {
    const dt = (now - prev.ts) / 1000;
    if (dt > 0) {
      const dIn = inTotal - (prev.inTotal || 0);
      const dOut = outTotal - (prev.outTotal || 0);
      if (isFinite(dIn)) down = Math.max(0, dIn) / dt;
      if (isFinite(dOut)) up = Math.max(0, dOut) / dt;
    }
  }
  return { inTotal, outTotal, upSpeed: up, downSpeed: down, ts: now };
}

// ---------- nettop：位元組精確模式 ----------
const NETTOP_STATES = new Set(['Established', 'Listen', 'SynSent', 'SynReceived', 'CloseWait',
  'FinWait1', 'FinWait2', 'TimeWait', 'LastAck', 'Closing', 'Detached']);
const NUM = /^\d+$/;

function splitAddrPortNettop(s) {
  if (!s) return { addr: s, port: '' };
  // nettop 的 IPv4 是 a.b.c.d:port，IPv6 常見為 addr.port 或 addr:port
  const c = s.lastIndexOf(':');
  const d = s.lastIndexOf('.');
  if (c > d && /^\d+$/.test(s.slice(c + 1))) return { addr: s.slice(0, c), port: s.slice(c + 1) };
  if (d >= 0 && /^\d+$/.test(s.slice(d + 1))) return { addr: s.slice(0, d), port: s.slice(d + 1) };
  return { addr: s, port: '' };
}

function parseNettop(text) {
  const procs = new Map();
  const conns = [];
  let cur = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const t = line.split(/\s+/);
    if (t[0] === 'time' || t[1] === 'interface') continue;
    const rest = t.slice(1);
    if (!rest.length) continue;
    const head = rest[0];
    if (/^(tcp|udp)\d$/.test(head) && rest[1] && rest[1].includes('<->')) {
      if (!cur) continue;
      const connTok = rest[1];
      const arrow = connTok.indexOf('<->');
      const remoteS = connTok.slice(arrow + 3);
      const localS = connTok.slice(0, arrow);
      if (remoteS.includes('*')) continue;
      const local = splitAddrPortNettop(localS);
      const remote = splitAddrPortNettop(remoteS);
      let st = '';
      const nums = [];
      for (let i = 2; i < rest.length; i++) {
        const tok = rest[i];
        if (NUM.test(tok)) nums.push(parseInt(tok, 10));
        else if (NETTOP_STATES.has(tok)) st = tok;
      }
      conns.push({
        pid: cur.pid, procName: cur.name, proto: head,
        local: local.addr, localPort: local.port,
        remote: stripScope(remote.addr), port: remote.port, state: st,
        inBytes: nums[0] || 0, outBytes: nums[1] || 0,
      });
    } else {
      const m = head.match(/^(.+)\.(\d+)$/);
      if (!m) { cur = null; continue; }
      const pid = parseInt(m[2], 10);
      const inB = NUM.test(rest[1] || '') ? parseInt(rest[1], 10) : 0;
      const outB = NUM.test(rest[2] || '') ? parseInt(rest[2], 10) : 0;
      cur = { pid, name: m[1] };
      const prev = procs.get(pid);
      procs.set(pid, { pid, name: m[1], in: (prev ? prev.in : 0) + inB, out: (prev ? prev.out : 0) + outB });
    }
  }
  return { procs, conns };
}

// ---------- 程序路徑 ----------
const WIN_PROC_CACHE = new Map(); // pid -> { name, path }（Windows 由 PowerShell 取得）
async function refreshProcessPaths() {
  if (IS_WIN) {
    try {
      const txt = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
        'Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress'], 10000);
      const arr = JSON.parse(txt || '[]');
      for (const p of (Array.isArray(arr) ? arr : [arr])) {
        const pid = Number(p.ProcessId);
        if (!pid) continue;
        WIN_PROC_CACHE.set(pid, { name: p.Name || '', path: p.ExecutablePath || '' });
        const st = state.procStats.get(pid);
        if (st) {
          if (p.Name) st.name = p.Name;
          if (p.ExecutablePath) st.path = p.ExecutablePath;
        }
      }
    } catch (_) { /* 忽略 */ }
    return;
  }
  try {
    const txt = await run('ps', ['-axo', 'pid=,comm='], 5000);
    for (const line of txt.split('\n')) {
      const m = line.match(/^\s*(\d+)\s+(.+)$/);
      if (!m) continue;
      const st = state.procStats.get(parseInt(m[1], 10));
      if (st) {
        st.path = m[2].trim();
        st.name = path.basename(st.path) || st.name;
      }
    }
  } catch (_) { /* 忽略 */ }
}

// ---------- 開啟中檔案快照 ----------
const FILE_EXCLUDE = [
  /\/Library\/Caches\//i, /HTTPStorages/i, /\.Trash\//i,
  /Saved Application State/i, /\/Library\/Logs\//i, /\/Library\/WebKit\//i,
  /\/Library\/Cookies\//i, /\/\.DS_Store$/i,
  /\.(dylib|so|a|nib|car|lproj|loctable|icns|strings|momd|storyboardc)$/i,
  /\.app\/Contents\//i, /\.bundle\//i, /\.framework\//i,
];

async function snapshotOpenFiles(pid) {
  if (IS_WIN) {
    return { files: [], error: 'Windows 版本暫不支援開啟檔案快照' };
  }
  const cached = fileSnapCache.get(pid);
  if (cached && Date.now() - cached.ts < 10000) return cached.result;
  let result;
  try {
    const txt = await run('lsof', ['-p', String(pid), '-n', '-P'], 6000);
    const files = new Map();
    for (const line of txt.split('\n')) {
      const m = line.match(/^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+[\d,]+\s+(\S+)\s+(\S+)\s+(.+)$/);
      if (!m || m[5] !== 'REG') continue;
      const fd = m[4];               // 例：3u / 4r / 5w
      const mode = fd.replace(/\d+/, '');
      if (!/[ru]/.test(mode)) continue; // 只關心可讀（可能被讀出上傳）
      const p = m[8].trim();
      if (!p.startsWith('/Users/') && !p.startsWith('/tmp/') && !p.startsWith('/private/tmp/')
        && !p.startsWith('/private/var/folders/')) continue;
      if (FILE_EXCLUDE.some(rx => rx.test(p))) continue;
      if (!files.has(p)) {
        const size = /^\d+$/.test(m[6]) ? parseInt(m[6], 10) : 0;
        files.set(p, { path: p, size, mtime: 0 });
      }
    }
    // 補 mtime（lsof 沒直接提供，靠 stat）
    const arr = [...files.values()].slice(0, MAX_FILES_PER_EVENT);
    await Promise.all(arr.map(async (f) => {
      try {
        const st = await fs.promises.stat(f.path);
        f.size = st.size || f.size;
        f.mtime = st.mtimeMs || 0;
      } catch (_) {}
    }));
    result = { files: arr.filter(f => f.size >= 0), error: null };
  } catch (_) {
    result = { files: [], error: '無法讀取此程序的開啟檔案（權限不足或程序已結束）' };
  }
  fileSnapCache.set(pid, { ts: Date.now(), result });
  return result;
}

// ---------- 事件 ----------
function newEvent(kind) {
  const ev = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    ts: Date.now(), kind, pid: 0, name: '', path: '',
    bytesOut: 0, nodes: {}, files: [], fileError: null, note: '',
  };
  state.events.unshift(ev);
  if (state.events.length > MAX_EVENTS) state.events.pop();
  state.totalEvents++;
  setTimeout(() => finalizeEvent(ev), MERGE_WINDOW_MS + 200);
  return ev;
}

async function finalizeEvent(ev) {
  if (ev._finalized) return;
  ev._finalized = true;
  if (ev.pid) {
    const snap = await snapshotOpenFiles(ev.pid);
    ev.files = snap.files;
    ev.fileError = snap.error;
    if (!snap.error && snap.files.length === 0 && !ev.note) ev.note = '未發現開啟中的使用者檔案';
  }
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.appendFileSync(RECORD_FILE, JSON.stringify({
      時間: new Date(ev.ts).toISOString(), 類型: ev.kind, 程序: ev.name, PID: ev.pid,
      程序路徑: ev.path, 上傳量bytes: ev.bytesOut || null, 目的地: ev.nodes,
      檔案: ev.files.map(f => f.path),
      檔案大小: Object.fromEntries(ev.files.map(f => [f.path, f.size])),
      備註: ev.fileError || ev.note || '',
    }) + '\n');
  } catch (_) { /* 紀錄檔寫入失敗不影響運作 */ }
}

function findOpenEvent(pid, kind, windowMs = MERGE_WINDOW_MS) {
  const now = Date.now();
  return state.events.find(e => !e._finalized && e.pid === pid && e.kind === kind && now - e.ts < windowMs);
}

function registerNewNodeEvent(pid, procName, ip) {
  const existing = findOpenEvent(pid, 'newnode');
  const st = state.procStats.get(pid) || {};
  const ev = existing || newEvent('newnode');
  if (!existing) { ev.pid = pid; ev.name = st.name || procName || `pid:${pid}`; ev.path = st.path || ''; }
  ev.nodes[ip] = (ev.nodes[ip] || 0) + 0;
}

function registerUploadBytes(pid, dOut, remoteDeltas) {
  const existing = findOpenEvent(pid, 'bytes');
  const st = state.procStats.get(pid) || {};
  const ev = existing || newEvent('bytes');
  if (!existing) { ev.pid = pid; ev.name = st.name || `pid:${pid}`; ev.path = st.path || ''; }
  ev.bytesOut += dOut;
  for (const [ip, b] of Object.entries(remoteDeltas)) ev.nodes[ip] = (ev.nodes[ip] || 0) + b;
}

// ---------- 主輪詢 ----------
async function poll() {
  if (!state.running) {
    // 停止時只維持最後一筆快照，不更新
    return;
  }
  try {
    const now = Date.now();
    const baseline = now - state.startedAt < BASELINE_MS;

    // 基本模式時每 30 秒重試一次 nettop 探測（避免一次逾時就永久退回基本模式）
    if (!state.byteMode && !IS_WIN && now - state.lastProbeAt > 30000) probeNettop();

    // 每輪先重置「即時」欄位，只保留本輪仍存在的程序／節點（避免已結束的連線殘留）
    for (const st of state.procStats.values()) {
      st.connCount = 0; st.upSpeed = 0; st.downSpeed = 0; st._seen = false;
    }
    for (const node of state.nodeStats.values()) {
      node.connCount = 0; node.upSpeed = 0; node.downSpeed = 0; node.upBytes = 0; node._seen = false;
    }

    // nettop 與 lsof/netstat 並行執行；-n 停用反查 DNS（否則 nettop 可能卡住數十秒）
    const nettopPromise = state.byteMode
      ? run(NETTOP_BIN, ['-x', '-n', '-l', '1'], 4000).then(txt => ({ txt })).catch(err => ({ err }))
      : null;

    const [connsTxt, netstatTxt] = await Promise.all([
      IS_WIN ? run('netstat', ['-ano', '-p', 'TCP'], 8000) : run('lsof', ['-i', '-n', '-P'], 8000),
      IS_WIN ? run('netstat', ['-e'], 5000) : run('netstat', ['-ib'], 5000),
    ]);

    // 全域速度
    const g = IS_WIN
      ? parseNetstatWinE(netstatTxt, state.global._prev)
      : parseNetstat(netstatTxt, state.global._prev);
    state.global = { ...g, _prev: g };

    // 連線拓撲
    const conns = IS_WIN ? parseNetstatWin(connsTxt) : parseLsof(connsTxt);

    // 程序連線統計
    const connCountByPid = new Map();
    for (const c of conns) connCountByPid.set(c.pid, (connCountByPid.get(c.pid) || 0) + 1);
    for (const [pid, n] of connCountByPid) {
      const st = state.procStats.get(pid) || { name: '', path: '' };
      if (!st.name && IS_WIN) {
        const pc = WIN_PROC_CACHE.get(pid);
        if (pc) { st.name = pc.name; st.path = pc.path || ''; }
      }
      st.connCount = n;
      st.lastSeen = now;
      st._seen = true;
      state.procStats.set(pid, st);
    }
    if (IS_WIN) {
      for (const c of conns) {
        const st = state.procStats.get(c.pid);
        if (st && st.name) c.procName = st.name;
      }
    }

    // 節點統計 + 新節點事件
    for (const c of conns) {
      const node = state.nodeStats.get(c.remote) || {
        procs: new Set(), connCount: 0, lastSeen: 0,
        inTotal: 0, outTotal: 0, upSpeed: 0, downSpeed: 0,
        upBytes: 0, lastUploadAt: 0,
      };
      node.procs.add(c.procName);
      node.connCount++;
      node.lastSeen = now;
      node._seen = true;
      state.nodeStats.set(c.remote, node);

      const seen = state.nodeLastSeen.get(c.remote);
      const isNew = !seen || now - seen > NEWNODE_TTL_MS;
      state.nodeLastSeen.set(c.remote, now);
      if (!baseline && isNew && !isPrivate(c.remote)) {
        registerNewNodeEvent(c.pid, c.procName, c.remote);
      }
    }
    enrichGeo(); // 新節點一出現就立刻查地理位置（非同步，不阻塞主流程）

    // 位元組精確模式（nettop 可用時）
    if (state.byteMode && nettopPromise) {
      try {
        const nettopRes = await nettopPromise;
        if (nettopRes.err) throw nettopRes.err;
        const txt = nettopRes.txt;
        const { procs, conns: nc } = parseNettop(txt);
        const firstRound = !state.nettopReady;
        const dt = nettopState.lastTs ? (now - nettopState.lastTs) / 1000 : 0;
        nettopState.lastTs = now;

        for (const c of nc) {
          const key = `${c.pid}|${c.proto}|${c.local}:${c.localPort}>${c.remote}:${c.port}`;
          const prev = nettopState.lastConn.get(key);
          if (!prev && firstRound) {
            // 啟動第一輪既有連線只建立基準，不把連線建立以來的累計值算成上傳
            c._dIn = 0; c._dOut = 0;
          } else {
            // 新連線第一次現身時，把它目前的累計位元組視為本輪增量（避免短暫上傳被漏算）
            c._dIn = prev ? Math.max(0, c.inBytes - prev.in) : c.inBytes;
            c._dOut = prev ? Math.max(0, c.outBytes - prev.out) : c.outBytes;
          }
          nettopState.lastConn.set(key, { in: c.inBytes, out: c.outBytes });
          c.upSpeed = dt > 0 ? c._dOut / dt : 0;
          c.downSpeed = dt > 0 ? c._dIn / dt : 0;
          const node = state.nodeStats.get(c.remote) || {
            procs: new Set(), connCount: 0, lastSeen: 0,
            inTotal: 0, outTotal: 0, upSpeed: 0, downSpeed: 0,
            upBytes: 0, lastUploadAt: 0,
          };
          node.inTotal += c._dIn; node.outTotal += c._dOut;
          node.upBytes += c._dOut;
          node.upSpeed += dt > 0 ? c._dOut / dt : 0;
          node.downSpeed += dt > 0 ? c._dIn / dt : 0;
          node._seen = true;
          state.nodeStats.set(c.remote, node);
        }
        // 記錄最後上傳時間（用於「最新上傳節點」持續紅色判定）
        for (const node of state.nodeStats.values()) {
          if (node._seen && (node.upBytes || 0) >= UPLOAD_ACTIVE_BYTES) node.lastUploadAt = now;
        }
        for (const key of nettopState.lastConn.keys()) {
          if (!nc.some(c => `${c.pid}|${c.proto}|${c.local}:${c.localPort}>${c.remote}:${c.port}` === key)) {
            nettopState.lastConn.delete(key);
          }
        }

        for (const [pid, b] of procs) {
          const prev = nettopState.lastProc.get(pid);
          const dIn = prev ? Math.max(0, b.in - prev.in) : 0;
          const dOut = prev ? Math.max(0, b.out - prev.out) : 0;
          nettopState.lastProc.set(pid, { in: b.in, out: b.out });
          const st = state.procStats.get(pid) || { name: '', path: '' };
          st.upSpeed = dt > 0 ? dOut / dt : 0;
          st.downSpeed = dt > 0 ? dIn / dt : 0;
          st.outTotal = b.out; st.inTotal = b.in;
          st._seen = true;
          state.procStats.set(pid, st);
          if (dOut >= UPLOAD_EVENT_THRESHOLD) {
            const deltas = {};
            for (const c of nc) if (c.pid === pid && c._dOut > 0) deltas[c.remote] = c._dOut;
            registerUploadBytes(pid, dOut, deltas);
          }
        }
        state.nettopFailStreak = 0;
        state.nettopReady = true;
      } catch (_) {
        state.nettopFailStreak++;
        if (state.nettopFailStreak >= 2) {
          state.byteMode = false;
          state.lastError = 'nettop 執行逾時，已切換為基本模式（lsof + netstat）';
        }
      }
    }

    // 程序只保留目前仍在執行的；節點連線結束後保留 NODE_KEEP_MS 供查看
    for (const [pid, st] of state.procStats) if (!st._seen) state.procStats.delete(pid);
    for (const [ip, node] of state.nodeStats) {
      node.online = !!node._seen;
      if (!node._seen && now - (node.lastSeen || 0) > NODE_KEEP_MS) state.nodeStats.delete(ip);
    }

    state.connections = conns;
    state.baseline = baseline;
  } catch (err) {
    state.lastError = String(err && err.message || err);
  }
}

// nettop 探測 → 決定是否可用位元組精確模式
async function probeNettop() {
  if (IS_WIN || state.byteMode) return; // Windows 無 nettop，固定使用基本模式
  state.lastProbeAt = Date.now();
  try {
    const txt = await run(NETTOP_BIN, ['-x', '-n', '-l', '1'], 4000);
    if (txt && txt.length > 100) {
      state.byteMode = true;
      state.nettopFailStreak = 0;
      if (state.lastError && state.lastError.includes('nettop')) state.lastError = null;
      console.log('✓ nettop 可用 → 位元組精確模式');
    }
  } catch (_) { /* 維持基本模式，稍後重試 */ }
}

// ---------- 快照輸出 ----------
function snapshot() {
  const processes = [...state.procStats.entries()]
    .map(([pid, s]) => ({
      pid, name: s.name || `pid:${pid}`, path: s.path || '',
      connCount: s.connCount || 0,
      upSpeed: s.upSpeed || 0, downSpeed: s.downSpeed || 0,
      outTotal: s.outTotal || 0, inTotal: s.inTotal || 0, lastSeen: s.lastSeen || 0,
    }))
    .filter(p => p.connCount > 0 || p.upSpeed > 0 || p.downSpeed > 0)
    .sort((a, b) => (state.byteMode
      ? (b.upSpeed + b.downSpeed) - (a.upSpeed + a.downSpeed)
      : b.connCount - a.connCount))
    .slice(0, 40);

  const nodes = [...state.nodeStats.entries()]
    .map(([ip, n]) => {
      const g = geoOf(ip);
      return {
        ip, scope: isPrivate(ip) ? 'lan' : 'wan',
        procs: [...n.procs].slice(0, 6), connCount: n.connCount, lastSeen: n.lastSeen, online: !!n.online,
        inTotal: n.inTotal, outTotal: n.outTotal, upSpeed: n.upSpeed, downSpeed: n.downSpeed,
        upBytes: n.upBytes || 0, lastUploadAt: n.lastUploadAt || 0,
        uploadingNow: state.byteMode && (n.upBytes || 0) >= UPLOAD_ACTIVE_BYTES,
        lat: g ? g.lat : null, lon: g ? g.lon : null,
        country: g ? g.country : '', region: g ? g.region : '', city: g ? g.city : '',
        org: g ? g.org : '', asn: g ? g.asn : '', isp: g ? g.isp : '',
      };
    })
    .sort((a, b) => (b.lastSeen - a.lastSeen) || (b.connCount - a.connCount))
    .slice(0, 120);

  // 最近一次有上傳資料的存活節點（單一；斷線即自動失效）
  let latestUploadIp = null, latestUploadAt = 0;
  for (const [ip, n] of state.nodeStats) {
    if ((n.lastUploadAt || 0) > latestUploadAt) {
      latestUploadAt = n.lastUploadAt;
      latestUploadIp = ip;
    }
  }

  const connections = state.connections
    .map(c => ({
      pid: c.pid, name: (state.procStats.get(c.pid) || {}).name || c.procName,
      proto: c.proto.toUpperCase(),
      local: `${c.local.addr || '*'}:${c.local.port}`,
      remote: `${c.remote}:${c.port}`, remoteIp: c.remote, remotePort: c.port,
      scope: isPrivate(c.remote) ? 'lan' : 'wan',
      state: c.state || '—',
      upSpeed: c.upSpeed || 0, downSpeed: c.downSpeed || 0,
      outTotal: c.outBytes || 0, inTotal: c.inBytes || 0,
    }))
    .sort((a, b) => (b.state === 'ESTABLISHED') - (a.state === 'ESTABLISHED'))
    .slice(0, 200);

  return {
    status: state.running ? 'running' : 'stopped', mode: state.byteMode ? 'bytes' : 'basic',
    now: Date.now(), startedAt: state.startedAt, baseline: state.baseline,
    totalUpSpeed: state.byteMode
      ? processes.reduce((s, p) => s + p.upSpeed, 0)
      : state.global.upSpeed,
    totalDownSpeed: state.byteMode
      ? processes.reduce((s, p) => s + p.downSpeed, 0)
      : state.global.downSpeed,
    eventCount: state.totalEvents,
    latestUploadIp, latestUploadAt,
    uploadActiveBytes: UPLOAD_ACTIVE_BYTES,
    nodes, processes, connections, events: state.events.slice(0, 100),
    selfGeo: state.selfGeo,
    error: state.lastError,
    threshold: UPLOAD_EVENT_THRESHOLD,
  };
}

// ---------- HTTP ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml' };

const server = http.createServer((req, res) => {
  // 允許以 file:// 直接開啟 index.html 時呼叫本機 API
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
  const u = new URL(req.url, `http://${HOST}:${PORT}`);
  if (u.pathname === '/api/control' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      let action = '';
      try { action = JSON.parse(body || '{}').action || ''; } catch (_) {}
      if (action === 'start') {
        state.running = true;
        state.startedAt = Date.now();
        state.baseline = true;
        // 重置上次基準期的節點紀錄，避免立即觸發新節點事件
        state.nodeLastSeen.clear();
        state.lastError = null;
        // 重置 nettop 差額快取，避免以舊基準算出錯誤速度
        nettopState.lastProc.clear();
        nettopState.lastConn.clear();
        nettopState.lastTs = 0;
        state.nettopReady = false;
        probeNettop();
      } else if (action === 'stop') {
        state.running = false;
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, running: state.running, reset: action === 'start' }));
    });
    return;
  }
  if (u.pathname === '/api/snapshot') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(snapshot()));
    return;
  }
  if (u.pathname === '/api/events.jsonl') {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    if (fs.existsSync(RECORD_FILE)) fs.createReadStream(RECORD_FILE).pipe(res);
    else res.end('');
    return;
  }
  let p = u.pathname === '/' ? '/index.html' : u.pathname;
  p = path.normalize(p).replace(/^(\.\.[/\\])+/, '');
  const file = path.join(PUBLIC_DIR, p);
  if (!file.startsWith(PUBLIC_DIR) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404); res.end('Not Found'); return;
  }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
});

// ---------- 啟動 ----------
fs.mkdirSync(DATA_DIR, { recursive: true });
server.on('error', err => {
  if (err.code === 'EADDRINUSE') {
    console.error(`埠 ${PORT} 已被其他程式占用，請改用其他埠（--port <埠號>）。`);
    process.exit(1);
  }
  throw err;
});
server.listen(PORT, HOST, () => {
  console.log(`網路上傳監控已啟動：http://${HOST}:${PORT}`);
  console.log(`上傳紀錄檔：${RECORD_FILE}`);
  console.log(`偵測：位元組精確模式門檻為每 ${POLL_MS / 1000}s 上傳 ≥ ${UPLOAD_EVENT_THRESHOLD / 1024}KB；基本模式為「新節點接觸」事件`);
});
setInterval(poll, POLL_MS);
poll();
refreshProcessPaths();
setInterval(refreshProcessPaths, 10000);
setInterval(probeNettop, 60000);
probeNettop();
loadSelfGeoCache();
probeSelfGeo();
startSelfGeoWatcher();
setInterval(probeSelfGeo, 30 * 60 * 1000); // 半小時刷新一次本機地理位置（失敗時不覆蓋舊位置）
