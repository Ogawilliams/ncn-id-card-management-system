const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const APP_DIR = __dirname;
const PUBLIC_DIR = path.join(APP_DIR, 'public');
const DATA_DIR = path.resolve(process.env.NCN_DATA_DIR || APP_DIR);
const DB_FILE = path.join(DATA_DIR, 'ncn_id_cards.sqlite');
const LEGACY_FILE = path.join(DATA_DIR, 'ncn_database.json');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const MAX_BODY_BYTES = 50 * 1024 * 1024;
const MAX_BACKUPS = 30;
const SESSION_HOURS = 12;
const USER_ROLES = new Set(['admin', 'registrar', 'viewer']);
const TLS_CERT = process.env.NCN_TLS_CERT;
const TLS_KEY = process.env.NCN_TLS_KEY;

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BACKUP_DIR, { recursive: true });

const db = new DatabaseSync(DB_FILE);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
db.exec(`
  CREATE TABLE IF NOT EXISTS records (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    id_number TEXT NOT NULL,
    full_name TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS records_name_idx ON records(full_name);
  CREATE INDEX IF NOT EXISTS records_id_number_idx ON records(id_number);
  CREATE INDEX IF NOT EXISTS records_type_idx ON records(type);
  CREATE TABLE IF NOT EXISTS photos (
    record_id TEXT PRIMARY KEY REFERENCES records(id) ON DELETE CASCADE,
    data_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS settings (
    setting_key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','registrar','viewer')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login TEXT
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_events(created_at DESC);
  CREATE TABLE IF NOT EXISTS app_meta (
    meta_key TEXT PRIMARY KEY,
    meta_value TEXT NOT NULL
  );
`);

function nowIso() { return new Date().toISOString(); }
function getMeta(key, fallback) {
  const row = db.prepare('SELECT meta_value FROM app_meta WHERE meta_key = ?').get(key);
  return row ? row.meta_value : fallback;
}
function setMeta(key, value) {
  db.prepare('INSERT INTO app_meta(meta_key, meta_value) VALUES(?, ?) ON CONFLICT(meta_key) DO UPDATE SET meta_value=excluded.meta_value').run(key, String(value));
}
function writeAudit(actor, action, entityType, entityId, details) {
  const user = actor || { id: null, username: 'system' };
  db.prepare('INSERT INTO audit_events(user_id, username, action, entity_type, entity_id, details_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)')
    .run(user.id || null, user.username || 'system', action, entityType, entityId || null, JSON.stringify(details || {}), nowIso());
}
function hashPassword(password, salt) {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return actualSalt + ':' + hash;
}
function verifyPassword(password, saved) {
  const parts = String(saved || '').split(':');
  if (parts.length !== 2) return false;
  const actual = crypto.scryptSync(password, parts[0], 64);
  const expected = Buffer.from(parts[1], 'hex');
  return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
}
function defaultSettings() {
  return {
    googleFormUrl: '', googleSheetUrl: '', googleOAuthClientId: '', sheetRoleMode: 'auto',
    studentTemplate: null, staffTemplate: null,
    studentLayout: { photoTop: 29, photoLeft: 34, photoWidth: 32, photoHeight: 24 },
    staffLayout: { photoTop: 31, photoLeft: 32, photoWidth: 36, photoHeight: 27 }
  };
}
function migrateLegacyJson() {
  if (getMeta('legacy_imported', '0') === '1') return;
  if (fs.existsSync(LEGACY_FILE)) {
    let legacy;
    try { legacy = JSON.parse(fs.readFileSync(LEGACY_FILE, 'utf8')); }
    catch (error) { throw new Error('The old ncn_database.json could not be read. Keep a copy and repair its JSON before starting this version.'); }
    db.exec('BEGIN IMMEDIATE');
    try {
      const insertRecord = db.prepare('INSERT OR REPLACE INTO records(id,type,id_number,full_name,record_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)');
      for (const record of Array.isArray(legacy.records) ? legacy.records : []) {
        if (!record || !record.id) continue;
        const json = JSON.stringify(record);
        insertRecord.run(String(record.id), record.type === 'staff' ? 'staff' : 'student', String(record.idNumber || ''), String(record.fullName || ''), json, record.createdAt || nowIso(), nowIso());
      }
      const settings = Object.assign(defaultSettings(), legacy.settings || {});
      db.prepare('INSERT INTO settings(setting_key,value_json) VALUES(?,?) ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json').run('app', JSON.stringify(settings));
      setMeta('revision', Math.max(0, Number(legacy.revision) || 0));
      setMeta('legacy_imported', '1');
      db.exec('COMMIT');
      const legacyBackup = path.join(BACKUP_DIR, 'ncn_database.migrated-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json');
      fs.copyFileSync(LEGACY_FILE, legacyBackup);
      console.log('Imported existing JSON database. Preserved its copy at: ' + legacyBackup);
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  } else {
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('INSERT OR IGNORE INTO settings(setting_key,value_json) VALUES(?,?)').run('app', JSON.stringify(defaultSettings()));
      setMeta('revision', '0');
      setMeta('legacy_imported', '1');
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
}
migrateLegacyJson();

function migratePhotosToTable() {
  if (getMeta('photos_separated', '0') === '1') return;
  const readBatch = db.prepare('SELECT id, record_json FROM records WHERE id > ? ORDER BY id LIMIT 250');
  let lastId = '';
  let hasEmbeddedPhotos = false;
  while (!hasEmbeddedPhotos) {
    const rows = readBatch.all(lastId);
    if (!rows.length) break;
    for (const row of rows) {
      const record = JSON.parse(row.record_json);
      if (typeof record.photo === 'string' && /^data:image\//i.test(record.photo)) { hasEmbeddedPhotos = true; break; }
    }
    lastId = rows[rows.length - 1].id;
  }
  if (hasEmbeddedPhotos) backupDatabase();
  let migratedCount = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    const putPhoto = db.prepare('INSERT INTO photos(record_id,data_url,updated_at) VALUES(?,?,?) ON CONFLICT(record_id) DO UPDATE SET data_url=excluded.data_url,updated_at=excluded.updated_at');
    const putRecord = db.prepare('UPDATE records SET record_json=?, updated_at=? WHERE id=?');
    lastId = '';
    while (true) {
      const rows = readBatch.all(lastId);
      if (!rows.length) break;
      for (const row of rows) {
        const record = JSON.parse(row.record_json);
        if (typeof record.photo !== 'string' || !/^data:image\//i.test(record.photo)) continue;
        putPhoto.run(row.id, record.photo, nowIso());
        delete record.photo;
        delete record.hasPhoto;
        putRecord.run(JSON.stringify(record), nowIso(), row.id);
        migratedCount++;
      }
      lastId = rows[rows.length - 1].id;
    }
    setMeta('photos_separated', '1');
    if (migratedCount) {
      setMeta('revision', Number(getMeta('revision', '0')) + 1);
      writeAudit(null, 'migration.photos_separated', 'database', null, { count: migratedCount });
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  if (migratedCount) console.log('Moved ' + migratedCount + ' passport photo(s) into separate photo storage. A pre-migration database backup was created.');
}
migratePhotosToTable();

function sendJson(res, status, data, extraHeaders) {
  res.writeHead(status, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, extraHeaders || {}));
  res.end(JSON.stringify(data));
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    let bytes = 0;
    req.on('data', chunk => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request is too large.'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      body += chunk.toString('utf8');
    });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch (_) { reject(Object.assign(new Error('Invalid JSON payload.'), { statusCode: 400 })); }
    });
    req.on('error', reject);
  });
}
function cookieMap(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    try { out[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim()); }
    catch (_) {}
  }
  return out;
}
function getSession(req) {
  const token = cookieMap(req).ncn_session;
  if (!token) return null;
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db.prepare('SELECT s.csrf_token, s.expires_at, u.id, u.username, u.role, u.active FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').get(hash);
  if (!row || !row.active || row.expires_at <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash);
    return null;
  }
  return { tokenHash: hash, csrfToken: row.csrf_token, expiresAt: row.expires_at, user: { id: row.id, username: row.username, role: row.role } };
}
function setSessionCookie(res, token, secure) {
  res.setHeader('Set-Cookie', 'ncn_session=' + encodeURIComponent(token) + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + (SESSION_HOURS * 60 * 60) + (secure ? '; Secure' : ''));
}
function clearSessionCookie(res, secure) {
  res.setHeader('Set-Cookie', 'ncn_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' + (secure ? '; Secure' : ''));
}
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  const protocol = req.socket.encrypted ? 'https' : 'http';
  return origin === protocol + '://' + req.headers.host;
}
function authenticate(req, res, roles, requireCsrf) {
  const session = getSession(req);
  if (!session) { sendJson(res, 401, { error: 'Please sign in again.' }); return null; }
  if (roles && !roles.includes(session.user.role)) { sendJson(res, 403, { error: 'Your account cannot perform this action.' }); return null; }
  if (requireCsrf && (!sameOrigin(req) || req.headers['x-csrf-token'] !== session.csrfToken)) {
    sendJson(res, 403, { error: 'Request verification failed. Refresh and try again.' }); return null;
  }
  return session;
}
function publicUser(user) { return { id: user.id, username: user.username, role: user.role }; }
function loadAppData() {
  const records = db.prepare('SELECT r.record_json, p.record_id AS photo_record_id FROM records r LEFT JOIN photos p ON p.record_id=r.id ORDER BY r.created_at DESC').all().map(row => {
    const record = JSON.parse(row.record_json);
    record.hasPhoto = Boolean(row.photo_record_id);
    return record;
  });
  const settingRow = db.prepare('SELECT value_json FROM settings WHERE setting_key=?').get('app');
  return { records, settings: settingRow ? JSON.parse(settingRow.value_json) : defaultSettings(), revision: Number(getMeta('revision', '0')) };
}
function validRecord(record) {
  const photoValid = !record || !Object.prototype.hasOwnProperty.call(record, 'photo') ||
    (typeof record.photo === 'string' && record.photo.length <= 12 * 1024 * 1024 &&
      (!record.photo || /^data:image\/(png|jpe?g|webp|gif|bmp);base64,/i.test(record.photo)));
  return record && photoValid && typeof record.id === 'string' && record.id.length > 0 && record.id.length <= 120 &&
    ['student', 'staff'].includes(record.type) && typeof record.fullName === 'string' &&
    typeof record.idNumber === 'string' && record.fullName.length <= 200 && record.idNumber.length <= 120;
}
function saveAppData(data, actor) {
  if (!data || !Array.isArray(data.records) || data.records.length > 100000) throw Object.assign(new Error('Invalid records list.'), { statusCode: 400 });
  if (data.records.some(record => !validRecord(record))) throw Object.assign(new Error('A record is missing required fields or exceeds the allowed length.'), { statusCode: 400 });
  if (new Set(data.records.map(record => record.id)).size !== data.records.length) throw Object.assign(new Error('Record IDs must be unique.'), { statusCode: 400 });
  const currentRevision = Number(getMeta('revision', '0'));
  if (Number(data.revision) !== currentRevision) throw Object.assign(new Error('Another user saved changes first. Refresh the records and reapply your change.'), { statusCode: 409, currentRevision });
  const oldRows = db.prepare('SELECT id, record_json FROM records').all();
  const oldMap = new Map(oldRows.map(row => [row.id, row.record_json]));
  const normalizedRecords = data.records.map(record => {
    const cleanRecord = Object.assign({}, record);
    const photoSpecified = Object.prototype.hasOwnProperty.call(record, 'photo');
    const photo = photoSpecified ? String(record.photo || '') : null;
    delete cleanRecord.photo;
    delete cleanRecord.hasPhoto;
    return { record, cleanRecord, json: JSON.stringify(cleanRecord), photoSpecified, photo };
  });
  const newMap = new Map(normalizedRecords.map(entry => [entry.record.id, entry.json]));
  db.exec('BEGIN IMMEDIATE');
  try {
    const upsert = db.prepare('INSERT INTO records(id,type,id_number,full_name,record_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET type=excluded.type,id_number=excluded.id_number,full_name=excluded.full_name,record_json=excluded.record_json,updated_at=excluded.updated_at');
    const currentTime = nowIso();
    const putPhoto = db.prepare('INSERT INTO photos(record_id,data_url,updated_at) VALUES(?,?,?) ON CONFLICT(record_id) DO UPDATE SET data_url=excluded.data_url,updated_at=excluded.updated_at');
    const deletePhoto = db.prepare('DELETE FROM photos WHERE record_id=?');
    for (const entry of normalizedRecords) {
      const record = entry.record;
      const json = entry.json;
      const oldJson = oldMap.get(record.id);
      if (oldJson !== json) {
        upsert.run(record.id, record.type, record.idNumber, record.fullName, json, record.createdAt || currentTime, currentTime);
        writeAudit(actor, oldJson ? 'record.update' : 'record.create', 'record', record.id, { type: record.type, idNumber: record.idNumber, fullName: record.fullName });
      }
      if (entry.photoSpecified) {
        if (entry.photo) putPhoto.run(record.id, entry.photo, currentTime);
        else deletePhoto.run(record.id);
      }
    }
    const remove = db.prepare('DELETE FROM records WHERE id=?');
    for (const row of oldRows) if (!newMap.has(row.id)) {
      const oldRecord = JSON.parse(row.record_json);
      remove.run(row.id);
      writeAudit(actor, 'record.delete', 'record', row.id, { type: oldRecord.type, idNumber: oldRecord.idNumber, fullName: oldRecord.fullName });
    }
    const previousSettingsRow = db.prepare('SELECT value_json FROM settings WHERE setting_key=?').get('app');
    const previousSettings = previousSettingsRow ? JSON.parse(previousSettingsRow.value_json) : defaultSettings();
    const settings = Object.assign(defaultSettings(), data.settings || {});
    db.prepare('INSERT INTO settings(setting_key,value_json) VALUES(?,?) ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json').run('app', JSON.stringify(settings));
    if (JSON.stringify(previousSettings) !== JSON.stringify(settings)) writeAudit(actor, 'settings.update', 'settings', 'app', { changedFields: Object.keys(settings).filter(key => JSON.stringify(previousSettings[key]) !== JSON.stringify(settings[key])) });
    const revision = currentRevision + 1;
    setMeta('revision', revision);
    db.exec('COMMIT');
    return revision;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function backupDatabase(preserveName) {
  db.exec('PRAGMA wal_checkpoint(FULL)');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const destination = path.join(BACKUP_DIR, 'ncn_id_cards-' + stamp + '.sqlite');
  fs.copyFileSync(DB_FILE, destination);
  const oldBackups = fs.readdirSync(BACKUP_DIR).filter(name => /^ncn_id_cards-.*\.sqlite$/.test(name)).map(name => ({ name, time: fs.statSync(path.join(BACKUP_DIR, name)).mtimeMs })).sort((a, b) => b.time - a.time);
  for (const old of oldBackups.slice(MAX_BACKUPS)) if (old.name !== preserveName) fs.unlinkSync(path.join(BACKUP_DIR, old.name));
  return destination;
}
function cleanupSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
  db.prepare('DELETE FROM login_limits WHERE window_start <= ?').run(Date.now() - 24 * 60 * 60 * 1000);
}
function runScheduledBackup() {
  const date = new Date().toISOString().slice(0, 10);
  if (getMeta('last_scheduled_backup_date', '') === date) return;
  try {
    const file = backupDatabase();
    setMeta('last_scheduled_backup_date', date);
    writeAudit(null, 'database.scheduled_backup', 'database', null, { filename: path.basename(file) });
    console.log('Daily database backup created: ' + path.basename(file));
  } catch (error) {
    console.error('Daily database backup failed:', error.message);
  }
}
function authRateLimited(key) {
  const row = db.prepare('SELECT attempts, blocked_until FROM login_limits WHERE limit_key=?').get(key);
  return Boolean(row && row.blocked_until > Date.now());
}

// Small persistent throttle table protects the login endpoint from repeated guesses.
db.exec(`CREATE TABLE IF NOT EXISTS login_limits(limit_key TEXT PRIMARY KEY, attempts INTEGER NOT NULL, window_start INTEGER NOT NULL, blocked_until INTEGER NOT NULL DEFAULT 0);`);
function recordLoginFailure(key) {
  const now = Date.now();
  const row = db.prepare('SELECT attempts,window_start FROM login_limits WHERE limit_key=?').get(key);
  const attempts = !row || now - row.window_start > 15 * 60 * 1000 ? 1 : row.attempts + 1;
  const windowStart = !row || now - row.window_start > 15 * 60 * 1000 ? now : row.window_start;
  const blockedUntil = attempts >= 8 ? now + 15 * 60 * 1000 : 0;
  db.prepare('INSERT INTO login_limits(limit_key,attempts,window_start,blocked_until) VALUES(?,?,?,?) ON CONFLICT(limit_key) DO UPDATE SET attempts=excluded.attempts,window_start=excluded.window_start,blocked_until=excluded.blocked_until').run(key, attempts, windowStart, blockedUntil);
}
function clearLoginFailures(key) { db.prepare('DELETE FROM login_limits WHERE limit_key=?').run(key); }

async function handleApi(req, res, url) {
  const secure = Boolean(req.socket.encrypted);
  if (url.pathname === '/api/auth/status' && req.method === 'GET') {
    return sendJson(res, 200, { setupRequired: Number(db.prepare('SELECT COUNT(*) AS count FROM users WHERE role=\'admin\' AND active=1').get().count) === 0 });
  }

  if (url.pathname === '/api/auth/setup' && req.method === 'POST') {
    if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Request origin not allowed.' });
    if (Number(db.prepare('SELECT COUNT(*) AS count FROM users').get().count) > 0) return sendJson(res, 409, { error: 'Initial setup has already been completed.' });
    const body = await readJson(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    if (!/^[a-zA-Z0-9._-]{3,40}$/.test(username)) return sendJson(res, 400, { error: 'Use a username of 3–40 letters, numbers, dots, dashes, or underscores.' });
    if (password.length < 12 || password.length > 200) return sendJson(res, 400, { error: 'The administrator password must be at least 12 characters.' });
    const id = crypto.randomUUID();
    const user = { id, username, role: 'admin' };
    db.prepare('INSERT INTO users(id,username,password_hash,role,active,created_at) VALUES(?,?,?,?,1,?)').run(id, username, hashPassword(password), 'admin', nowIso());
    writeAudit(user, 'user.initial_setup', 'user', id, { role: 'admin' });
    const token = crypto.randomBytes(32).toString('base64url');
    const csrf = crypto.randomBytes(24).toString('base64url');
    db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)').run(crypto.createHash('sha256').update(token).digest('hex'), id, csrf, Date.now() + SESSION_HOURS * 60 * 60 * 1000, nowIso());
    setSessionCookie(res, token, secure);
    return sendJson(res, 201, { user, csrfToken: csrf });
  }

  if (url.pathname === '/api/auth/login' && req.method === 'POST') {
    if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Request origin not allowed.' });
    const body = await readJson(req);
    const username = String(body.username || '').trim();
    const passwordInput = String(body.password || '');
    if (username.length < 3 || username.length > 40 || passwordInput.length > 200) return sendJson(res, 401, { error: 'Username or password is incorrect.' });
    const key = (req.socket.remoteAddress || 'unknown') + ':' + username.toLowerCase();
    if (authRateLimited(key)) return sendJson(res, 429, { error: 'Too many sign-in attempts. Wait 15 minutes and try again.' });
    const userRow = db.prepare('SELECT id,username,password_hash,role,active FROM users WHERE username=? COLLATE NOCASE').get(username);
    const safeFailureHash = '00000000000000000000000000000000:' + '00'.repeat(64);
    const valid = verifyPassword(passwordInput, userRow ? userRow.password_hash : safeFailureHash);
    if (!userRow || !userRow.active || !valid) {
      recordLoginFailure(key);
      return sendJson(res, 401, { error: 'Username or password is incorrect.' });
    }
    clearLoginFailures(key);
    db.prepare('UPDATE users SET last_login=? WHERE id=?').run(nowIso(), userRow.id);
    const user = { id: userRow.id, username: userRow.username, role: userRow.role };
    const token = crypto.randomBytes(32).toString('base64url');
    const csrf = crypto.randomBytes(24).toString('base64url');
    db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)').run(crypto.createHash('sha256').update(token).digest('hex'), user.id, csrf, Date.now() + SESSION_HOURS * 60 * 60 * 1000, nowIso());
    writeAudit(user, 'auth.login', 'session', null, {});
    setSessionCookie(res, token, secure);
    return sendJson(res, 200, { user, csrfToken: csrf });
  }

  if (url.pathname === '/api/auth/session' && req.method === 'GET') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Sign in required.' });
    return sendJson(res, 200, { user: session.user, csrfToken: session.csrfToken });
  }

  if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
    const session = authenticate(req, res, null, true);
    if (!session) return;
    db.prepare('DELETE FROM sessions WHERE token_hash=?').run(session.tokenHash);
    writeAudit(session.user, 'auth.logout', 'session', null, {});
    clearSessionCookie(res, secure);
    return sendJson(res, 200, { status: 'ok' });
  }

  const session = authenticate(req, res, null, req.method !== 'GET' && req.method !== 'HEAD');
  if (!session) return;

  const photoMatch = url.pathname.match(/^\/api\/records\/([^/]+)\/photo$/);
  if (photoMatch && req.method === 'GET') {
    let recordId;
    try { recordId = decodeURIComponent(photoMatch[1]); }
    catch (_) { return sendJson(res, 400, { error: 'Invalid record ID.' }); }
    const photo = db.prepare('SELECT data_url FROM photos WHERE record_id=?').get(recordId);
    if (!photo) return sendJson(res, 404, { error: 'This record has no passport photo.' });
    return sendJson(res, 200, { photo: photo.data_url });
  }

  if (url.pathname === '/api/photos/batch' && req.method === 'POST') {
    if (!['admin', 'registrar'].includes(session.user.role)) return sendJson(res, 403, { error: 'Your account cannot update passport photos.' });
    const body = await readJson(req);
    if (!body || !Array.isArray(body.photos) || body.photos.length > 300) return sendJson(res, 400, { error: 'A photo update batch can contain up to 300 records.' });
    const currentRevision = Number(getMeta('revision', '0'));
    if (Number(body.revision) !== currentRevision) return sendJson(res, 409, { error: 'Another user saved changes first. Refresh and review before retrying photo changes.', revision: currentRevision });
    const totalBytes = body.photos.reduce((total, item) => total + (item && typeof item.photo === 'string' ? Buffer.byteLength(item.photo, 'utf8') : 0), 0);
    if (totalBytes > 20 * 1024 * 1024) return sendJson(res, 413, { error: 'Photo batch is too large. Split it into smaller batches.' });
    if (body.photos.some(item => !item || typeof item.id !== 'string' || item.id.length > 120 || typeof item.photo !== 'string' || item.photo.length > 12 * 1024 * 1024 || (item.photo && !/^data:image\/(png|jpe?g|webp|gif|bmp);base64,/i.test(item.photo)))) {
      return sendJson(res, 400, { error: 'A photo update is invalid or too large.' });
    }
    if (new Set(body.photos.map(item => item.id)).size !== body.photos.length) return sendJson(res, 400, { error: 'A photo update batch contains duplicate record IDs.' });
    db.exec('BEGIN IMMEDIATE');
    let photoChanged = false;
    try {
      const exists = db.prepare('SELECT id FROM records WHERE id=?');
      const previous = db.prepare('SELECT data_url FROM photos WHERE record_id=?');
      const putPhoto = db.prepare('INSERT INTO photos(record_id,data_url,updated_at) VALUES(?,?,?) ON CONFLICT(record_id) DO UPDATE SET data_url=excluded.data_url,updated_at=excluded.updated_at');
      const removePhoto = db.prepare('DELETE FROM photos WHERE record_id=?');
      for (const item of body.photos) {
        if (!exists.get(item.id)) throw Object.assign(new Error('A photo references a record that no longer exists.'), { statusCode: 409 });
        const old = previous.get(item.id);
        if (item.photo) {
          if (old && old.data_url === item.photo) continue;
          putPhoto.run(item.id, item.photo, nowIso());
          writeAudit(session.user, 'record.photo_update', 'record', item.id, {});
          photoChanged = true;
        } else if (old) {
          removePhoto.run(item.id);
          writeAudit(session.user, 'record.photo_remove', 'record', item.id, {});
          photoChanged = true;
        }
      }
      if (photoChanged) setMeta('revision', Number(getMeta('revision', '0')) + 1);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    return sendJson(res, 200, { status: 'ok', updated: body.photos.length, revision: Number(getMeta('revision', '0')) });
  }

  if (url.pathname === '/api/auth/password' && req.method === 'POST') {
    const body = await readJson(req);
    const row = db.prepare('SELECT password_hash FROM users WHERE id=? AND active=1').get(session.user.id);
    const currentPassword = String(body.currentPassword || '');
    if (!row || currentPassword.length > 200 || !verifyPassword(currentPassword, row.password_hash)) return sendJson(res, 401, { error: 'Your current password is incorrect.' });
    const password = String(body.newPassword || '');
    if (password.length < 12 || password.length > 200) return sendJson(res, 400, { error: 'The new password must be at least 12 characters.' });
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(password), session.user.id);
    db.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').run(session.user.id, session.tokenHash);
    writeAudit(session.user, 'auth.password_change', 'user', session.user.id, {});
    return sendJson(res, 200, { status: 'ok' });
  }

  if (url.pathname === '/api/data' && req.method === 'GET') return sendJson(res, 200, loadAppData());
  if (url.pathname === '/api/data' && req.method === 'POST') {
    if (!['admin', 'registrar'].includes(session.user.role)) return sendJson(res, 403, { error: 'Read-only accounts cannot save records.' });
    const body = await readJson(req);
    try {
      const revision = saveAppData(body, session.user);
      return sendJson(res, 200, { status: 'ok', revision, savedAt: nowIso() });
    } catch (error) {
      return sendJson(res, error.statusCode || 400, { error: error.message, revision: error.currentRevision });
    }
  }

  if (url.pathname === '/api/users' && req.method === 'GET') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const users = db.prepare('SELECT id,username,role,active,created_at,last_login FROM users ORDER BY created_at').all();
    return sendJson(res, 200, { users });
  }
  if (url.pathname === '/api/users' && req.method === 'POST') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const body = await readJson(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const role = String(body.role || 'registrar');
    if (!/^[a-zA-Z0-9._-]{3,40}$/.test(username)) return sendJson(res, 400, { error: 'Use a username of 3–40 letters, numbers, dots, dashes, or underscores.' });
    if (password.length < 12 || password.length > 200) return sendJson(res, 400, { error: 'The temporary password must be at least 12 characters.' });
    if (!USER_ROLES.has(role)) return sendJson(res, 400, { error: 'Choose Admin, Registrar, or Read-only.' });
    const id = crypto.randomUUID();
    try {
      db.prepare('INSERT INTO users(id,username,password_hash,role,active,created_at) VALUES(?,?,?,?,1,?)').run(id, username, hashPassword(password), role, nowIso());
    } catch (_) { return sendJson(res, 409, { error: 'That username is already in use.' }); }
    writeAudit(session.user, 'user.create', 'user', id, { username, role });
    return sendJson(res, 201, { id, username, role, active: 1 });
  }
  const userMatch = url.pathname.match(/^\/api\/users\/([0-9a-f-]+)$/i);
  if (userMatch && req.method === 'PATCH') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const body = await readJson(req);
    const target = db.prepare('SELECT id,username,role,active FROM users WHERE id=?').get(userMatch[1]);
    if (!target) return sendJson(res, 404, { error: 'User not found.' });
    if (body.active === false) {
      if (target.id === session.user.id) return sendJson(res, 400, { error: 'You cannot deactivate your own account.' });
      if (target.role === 'admin' && Number(db.prepare('SELECT COUNT(*) AS count FROM users WHERE role=\'admin\' AND active=1').get().count) <= 1) return sendJson(res, 400, { error: 'At least one active administrator must remain.' });
      db.prepare('UPDATE users SET active=0 WHERE id=?').run(target.id);
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(target.id);
      writeAudit(session.user, 'user.deactivate', 'user', target.id, { username: target.username });
      return sendJson(res, 200, { status: 'ok' });
    }
    if (body.active === true) {
      db.prepare('UPDATE users SET active=1 WHERE id=?').run(target.id);
      writeAudit(session.user, 'user.activate', 'user', target.id, { username: target.username });
      return sendJson(res, 200, { status: 'ok' });
    }
    if (body.password) {
      const password = String(body.password);
      if (password.length < 12 || password.length > 200) return sendJson(res, 400, { error: 'The new password must be at least 12 characters.' });
      db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(password), target.id);
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(target.id);
      writeAudit(session.user, 'user.password_reset', 'user', target.id, { username: target.username });
      return sendJson(res, 200, { status: 'ok' });
    }
    return sendJson(res, 400, { error: 'No supported account change was provided.' });
  }

  if (url.pathname === '/api/audit' && req.method === 'GET') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const limit = Math.max(1, Math.min(500, Number(url.searchParams.get('limit')) || 100));
    const events = db.prepare('SELECT username,action,entity_type,entity_id,details_json,created_at FROM audit_events ORDER BY id DESC LIMIT ?').all(limit).map(event => Object.assign({}, event, { details: JSON.parse(event.details_json) }));
    return sendJson(res, 200, { events });
  }

  if (url.pathname === '/api/admin/backup' && req.method === 'POST') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const file = backupDatabase();
    writeAudit(session.user, 'database.backup', 'database', null, { filename: path.basename(file) });
    return sendJson(res, 201, { status: 'ok', filename: path.basename(file), createdAt: nowIso() });
  }
  if (url.pathname === '/api/admin/restore' && req.method === 'POST') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const body = await readJson(req);
    const name = String(body.filename || '');
    if (!/^[a-zA-Z0-9._-]+\.sqlite$/.test(name)) return sendJson(res, 400, { error: 'Choose a valid database backup.' });
    const sourcePath = path.join(BACKUP_DIR, name);
    if (!fs.existsSync(sourcePath) || path.dirname(sourcePath) !== BACKUP_DIR) return sendJson(res, 404, { error: 'Backup not found.' });
    backupDatabase(name);
    const sourceDb = new DatabaseSync(sourcePath, { readOnly: true });
    try {
      const hasPhotosTable = Boolean(sourceDb.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='photos'").get());
      const savedPhotos = hasPhotosTable ? new Map(sourceDb.prepare('SELECT record_id,data_url FROM photos').all().map(photo => [photo.record_id, photo.data_url])) : new Map();
      const records = sourceDb.prepare('SELECT id,type,id_number,full_name,record_json,created_at FROM records').all().map(row => {
        const record = JSON.parse(row.record_json);
        const embeddedPhoto = typeof record.photo === 'string' ? record.photo : '';
        delete record.photo;
        delete record.hasPhoto;
        return Object.assign({}, row, { record_json: JSON.stringify(record), photo: savedPhotos.get(row.id) || embeddedPhoto });
      });
      const settingsRow = sourceDb.prepare('SELECT value_json FROM settings WHERE setting_key=?').get('app');
      const restoredSettings = settingsRow ? Object.assign(defaultSettings(), JSON.parse(settingsRow.value_json)) : defaultSettings();
      for (const row of records) {
        const record = JSON.parse(row.record_json);
        if (!validRecord(record)) throw new Error('The backup contains an invalid record.');
        if (row.photo && (row.photo.length > 12 * 1024 * 1024 || !/^data:image\/(png|jpe?g|webp|gif|bmp);base64,/i.test(row.photo))) throw new Error('The backup contains an invalid passport photo.');
      }
      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec('DELETE FROM records');
        const insert = db.prepare('INSERT INTO records(id,type,id_number,full_name,record_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)');
        const insertPhoto = db.prepare('INSERT INTO photos(record_id,data_url,updated_at) VALUES(?,?,?)');
        for (const row of records) {
          insert.run(row.id, row.type, row.id_number, row.full_name, row.record_json, row.created_at, nowIso());
          if (row.photo) insertPhoto.run(row.id, row.photo, nowIso());
        }
        db.prepare('INSERT INTO settings(setting_key,value_json) VALUES(?,?) ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json').run('app', JSON.stringify(restoredSettings));
        const revision = Number(getMeta('revision', '0')) + 1;
        setMeta('revision', revision);
        writeAudit(session.user, 'database.restore', 'database', null, { filename: name, recordCount: records.length });
        db.exec('COMMIT');
      } catch (error) { db.exec('ROLLBACK'); throw error; }
    } finally { sourceDb.close(); }
    return sendJson(res, 200, { status: 'ok', restored: name });
  }
  if (url.pathname === '/api/admin/backups' && req.method === 'GET') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const backups = fs.readdirSync(BACKUP_DIR).filter(name => name.endsWith('.sqlite')).map(name => {
      const stat = fs.statSync(path.join(BACKUP_DIR, name));
      return { name, size: stat.size, createdAt: stat.mtime.toISOString() };
    }).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return sendJson(res, 200, { backups });
  }
  const backupMatch = url.pathname.match(/^\/api\/admin\/backups\/([a-zA-Z0-9._-]+)$/);
  if (backupMatch && req.method === 'GET') {
    if (session.user.role !== 'admin') return sendJson(res, 403, { error: 'Administrator access required.' });
    const name = backupMatch[1];
    if (!name.endsWith('.sqlite')) return sendJson(res, 400, { error: 'Invalid backup file.' });
    const file = path.join(BACKUP_DIR, name);
    if (!fs.existsSync(file)) return sendJson(res, 404, { error: 'Backup not found.' });
    res.writeHead(200, { 'Content-Type': 'application/vnd.sqlite3', 'Content-Disposition': 'attachment; filename="' + name + '"', 'Cache-Control': 'no-store' });
    fs.createReadStream(file).pipe(res);
    return;
  }
  return sendJson(res, 404, { error: 'API endpoint not found.' });
}

function serveStatic(req, res, url) {
  let requestedPath;
  try { requestedPath = decodeURIComponent(url.pathname); }
  catch (_) { res.writeHead(400); return res.end('Bad request'); }
  if (requestedPath === '/') requestedPath = '/index.html';
  const fullPath = path.resolve(PUBLIC_DIR, '.' + requestedPath);
  if (fullPath !== PUBLIC_DIR && !fullPath.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(fullPath, (error, content) => {
    if (error) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('404 Not Found'); }
    const ext = path.extname(fullPath).toLowerCase();
    const types = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'application/javascript; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.svg':'image/svg+xml', '.ico':'image/x-icon' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=3600' });
    res.end(content);
  });
}

async function handleRequest(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  let url;
  try { url = new URL(req.url, 'http://' + (req.headers.host || 'localhost')); }
  catch (_) { res.writeHead(400); return res.end('Bad request'); }
  if (url.pathname.startsWith('/api/')) {
    try { await handleApi(req, res, url); }
    catch (error) {
      if (!res.headersSent) sendJson(res, error.statusCode || 500, { error: error.statusCode ? error.message : 'The server could not complete that request.' });
      else res.destroy();
      if (!error.statusCode) console.error(error);
    }
    return;
  }
  serveStatic(req, res, url);
}

cleanupSessions();
setInterval(cleanupSessions, 60 * 60 * 1000).unref();
runScheduledBackup();
setInterval(runScheduledBackup, 60 * 60 * 1000).unref();

const isLoopback = HOST === 'localhost' || HOST === '::1' || HOST.startsWith('127.');
if (Boolean(TLS_CERT) !== Boolean(TLS_KEY)) throw new Error('Set both NCN_TLS_CERT and NCN_TLS_KEY to enable HTTPS.');
if (!isLoopback && !TLS_CERT) throw new Error('Network access requires HTTPS. Configure NCN_TLS_CERT and NCN_TLS_KEY, or keep HOST=127.0.0.1 for this PC only.');
const server = TLS_CERT
  ? https.createServer({ cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY) }, handleRequest)
  : http.createServer(handleRequest);
server.listen(PORT, HOST, () => {
  console.log('Nana College ID Card Management System');
  console.log('Server: ' + (TLS_CERT ? 'https://' : 'http://') + HOST + ':' + PORT);
  console.log('Database: ' + DB_FILE);
  console.log('Backups: ' + BACKUP_DIR);
  console.log('First start: open the app and create the administrator account.');
});

function shutdown() {
  try { backupDatabase(); } catch (error) { console.error('Shutdown backup failed:', error.message); }
  server.close(() => { db.close(); process.exit(0); });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
