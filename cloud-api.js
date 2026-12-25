/**
 * PaisaPal Web Cloud API Adapter (Option A — Pure Client-Side Google OAuth 2.0)
 * Fixes Apps Script's /u/0/ multi-account bug, Incognito & Google Sites mobile iframe blocks forever!
 * Data stays 100% private in each user's OWN Google Drive (PaisaPal_Database Sheet + appDataFolder PIN).
 */
(function (global) {
  'use strict';

  const CFG = () => global.PAISAPAL_CONFIG || {};
  const SHEET_NAME = 'PaisaPal_Database';
  const PIN_FILE_NAME = 'paisapal_pin.json';
  const GMAIL_LBL_IMPORTED = 'PaisaPal/Imported';
  const GMAIL_LBL_SKIPPED = 'PaisaPal/Skipped';
  const SESS_KEY = 'paisapal_web_sess';

  const state = {
    accessToken: '',
    tokenExp: 0,
    grantedScopes: '',
    user: null, // { email, name, givenName, familyName, picture }
    sheetId: '',
    sheetUrl: '',
    pinFileId: '',
    pinUnlocked: false,
    mode: 'idle' // 'cloud' | 'local'
  };

  function persistSession() {
    try {
      if (!state.accessToken || !state.user || !state.user.email) { localStorage.removeItem(SESS_KEY); return; }
      localStorage.setItem(SESS_KEY, JSON.stringify({
        accessToken: state.accessToken,
        tokenExp: state.tokenExp,
        grantedScopes: state.grantedScopes || '',
        user: state.user
      }));
    } catch (_) {}
  }

  function clearPersistedSession() {
    try { localStorage.removeItem(SESS_KEY); } catch (_) {}
  }

  function tryRestoreSession() {
    try {
      const raw = JSON.parse(localStorage.getItem(SESS_KEY) || 'null');
      if (!raw || !raw.accessToken || !raw.tokenExp || !raw.user || !raw.user.email) { clearPersistedSession(); return null; }
      if (Date.now() >= (Number(raw.tokenExp) - 60000)) { clearPersistedSession(); return null; }
      state.accessToken = raw.accessToken;
      state.tokenExp = Number(raw.tokenExp);
      state.grantedScopes = raw.grantedScopes || '';
      state.user = raw.user;
      state.sheetId = '';
      state.sheetUrl = '';
      state.pinFileId = '';
      state.pinUnlocked = false;
      state.mode = 'cloud';
      return state.user;
    } catch (_) {
      clearPersistedSession();
      return null;
    }
  }

  function hasConfig() {
    const id = (CFG().GOOGLE_CLIENT_ID || '').trim();
    return id.length > 10 && id.includes('.apps.googleusercontent.com');
  }

  function isTokenValid() {
    return !!state.accessToken && Date.now() < (state.tokenExp - 60000);
  }

  function sanitizeSheetCell(val) {
    if (val == null) return '';
    if (typeof val === 'number' || typeof val === 'boolean') return val;
    const s = String(val);
    return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  }

  function deriveNameFromEmail(email) {
    if (!email || email.indexOf('@') < 0) return '';
    const local = email.split('@')[0].trim();
    const parts = local.split(/[._\-+]+/).map(p => p.replace(/\d+$/g, '').trim()).filter(p => p && /^[a-zA-Z]+$/.test(p)).slice(0, 3);
    return parts.map(p => p.charAt(0).toUpperCase() + p.slice(1).toLowerCase()).join(' ').slice(0, 40);
  }

  async function sha256Hex(str) {
    if (global.crypto && crypto.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
      return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
    }
    let h = 2166136261;
    const s = String(str);
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return (h >>> 0).toString(16);
  }

  function randSalt() {
    if (global.crypto && crypto.randomUUID) return crypto.randomUUID();
    if (global.crypto && crypto.getRandomValues) {
      const a = new Uint8Array(16);
      crypto.getRandomValues(a);
      return [...a].map(b => b.toString(16).padStart(2, '0')).join('');
    }
    throw new Error('Secure randomness unavailable in this browser.');
  }

  async function gFetch(url, opts = {}) {
    if (!state.accessToken) throw new Error('Not signed in to Google.');
    const headers = Object.assign({ Authorization: 'Bearer ' + state.accessToken }, opts.headers || {});
    if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const retryStatuses = new Set([429, 502, 503, 504]);
    const delays = [600, 1400, 2800];
    let res = null;
    for (let attempt = 0; attempt <= delays.length; attempt++) {
      res = await fetch(url, Object.assign({}, opts, { headers }));
      if (!retryStatuses.has(res.status) || attempt === delays.length) break;
      await new Promise(r => setTimeout(r, delays[attempt]));
    }
    if (res.status === 401) {
      state.accessToken = '';
      state.tokenExp = 0;
      clearPersistedSession();
      const err = new Error('Google session expired. Please sign in again.');
      err.code = 'AUTH_EXPIRED';
      throw err;
    }
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch (_) { json = null; }
    if (!res.ok) {
      const msg = (json && json.error && (json.error.message || json.error.status)) || text || ('HTTP ' + res.status);
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return json;
  }

  /* ---------- OAUTH 2.0 LOGIN (ALWAYS prompt: 'select_account'!) ---------- */
  function waitForGIS(timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
      if (global.google && google.accounts && google.accounts.oauth2) { resolve(); return; }
      const t0 = Date.now();
      const iv = setInterval(() => {
        if (global.google && google.accounts && google.accounts.oauth2) { clearInterval(iv); resolve(); }
        else if (Date.now() - t0 > timeoutMs) { clearInterval(iv); reject(new Error('Google Sign-In script failed to load. Check internet or ad blocker.')); }
      }, 120);
    });
  }

  function requestToken(scope, promptMode = 'select_account', hintEmail = '') {
    if (!hasConfig()) return Promise.reject(new Error('GOOGLE_CLIENT_ID is not set in config.js yet.'));
    const launch = (resolve, reject) => {
      try {
        const cfgObj = {
          client_id: CFG().GOOGLE_CLIENT_ID.trim(),
          scope,
          prompt: promptMode !== undefined ? promptMode : 'select_account',
          callback: resp => {
            if (resp.error) { reject(new Error(resp.error_description || resp.error)); return; }
            state.accessToken = resp.access_token;
            state.tokenExp = Date.now() + (Number(resp.expires_in) || 3500) * 1000;
            state.grantedScopes = resp.scope || scope;
            resolve(resp);
          },
          error_callback: err => {
            const tp = err && err.type;
            if (tp === 'popup_failed_to_open') {
              reject(new Error('Sign-in popup was blocked by your mobile browser. Allow popups for this site and tap Sign in again.'));
            } else {
              reject(new Error((err && (err.message || tp)) || 'Google sign-in popup was closed.'));
            }
          }
        };
        if (hintEmail) cfgObj.hint = hintEmail;
        const client = google.accounts.oauth2.initTokenClient(cfgObj);
        client.requestAccessToken();
      } catch (e) {
        reject(e);
      }
    };
    // Call requestAccessToken() SYNCHRONOUSLY inside tap gesture when GIS is already loaded (critical on mobile!)
    if (global.google && google.accounts && google.accounts.oauth2) {
      return new Promise(launch);
    }
    return waitForGIS().then(() => new Promise(launch));
  }

  async function fetchUserInfo() {
    const info = await gFetch('https://www.googleapis.com/oauth2/v3/userinfo');
    state.user = {
      email: info.email || '',
      name: (info.name || `${info.given_name || ''} ${info.family_name || ''}`.trim() || deriveNameFromEmail(info.email || '')).slice(0, 40),
      givenName: info.given_name || '',
      familyName: info.family_name || '',
      picture: info.picture || ''
    };
    return state.user;
  }

  async function signIn(promptMode = 'select_account', hintEmail = '') {
    // Invoke requestToken BEFORE first await so mobile browsers preserve the tap gesture!
    const tokPromise = requestToken(CFG().CORE_SCOPES, promptMode, hintEmail);
    await tokPromise;
    state.sheetId = '';
    state.sheetUrl = '';
    state.pinFileId = '';
    state.pinUnlocked = false;
    state.mode = 'cloud';
    await fetchUserInfo();
    persistSession();
    return state.user;
  }

  async function ensureGmailScope() {
    if ((state.grantedScopes || '').includes('gmail.modify') && isTokenValid()) return true;
    const merged = CFG().CORE_SCOPES + ' ' + CFG().GMAIL_SCOPE;
    const tokPromise = requestToken(merged, 'consent', state.user ? state.user.email : '');
    await tokPromise;
    if (!(state.grantedScopes || '').includes('gmail.modify')) {
      throw new Error('Gmail permission was not granted. Tick the Gmail checkbox in Google\'s popup and try again.');
    }
    persistSession();
    return true;
  }

  function signOut() {
    if (state.accessToken && global.google && google.accounts && google.accounts.oauth2) {
      try { google.accounts.oauth2.revoke(state.accessToken, () => {}); } catch (_) {}
    }
    state.accessToken = '';
    state.tokenExp = 0;
    state.grantedScopes = '';
    state.user = null;
    state.sheetId = '';
    state.sheetUrl = '';
    state.pinFileId = '';
    state.pinUnlocked = false;
    state.mode = 'idle';
    clearPersistedSession();
  }

  /* ---------- PRIVATE DRIVE APPDATA PIN STORE (Salted SHA-256) ---------- */
  async function readPinMeta() {
    const q = encodeURIComponent(`name='${PIN_FILE_NAME}' and trashed=false`);
    const list = await gFetch(`https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=${q}&fields=files(id,name)&pageSize=5`);
    const f = list && list.files && list.files[0];
    if (!f) { state.pinFileId = ''; return { hash: '', salt: '', len: 0, fails: 0, lockUntil: 0 }; }
    state.pinFileId = f.id;
    const raw = await gFetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(f.id)}?alt=media`);
    return Object.assign({ hash: '', salt: '', len: 0, fails: 0, lockUntil: 0 }, raw || {});
  }

  async function writePinMeta(meta) {
    const bodyStr = JSON.stringify(meta);
    if (state.pinFileId) {
      await gFetch(`https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(state.pinFileId)}?uploadType=media`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: bodyStr
      });
      return;
    }
    const boundary = 'pp_pin_' + Date.now();
    const multipart =
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
      JSON.stringify({ name: PIN_FILE_NAME, parents: ['appDataFolder'] }) +
      `\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n` +
      bodyStr + `\r\n--${boundary}--`;
    const created = await gFetch('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id', {
      method: 'POST',
      headers: { 'Content-Type': `multipart/related; boundary=${boundary}` },
      body: multipart
    });
    state.pinFileId = created.id;
  }

  async function deletePinMeta() {
    if (!state.pinFileId) {
      await readPinMeta();
    }
    if (state.pinFileId) {
      await gFetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(state.pinFileId)}`, { method: 'DELETE' });
      state.pinFileId = '';
    }
  }

  async function verifyPinInternal(pin) {
    const meta = await readPinMeta();
    if (!meta.hash || !meta.salt) return { ok: true, pinEnabled: false };
    const now = Date.now();
    if (meta.lockUntil > now) {
      const waitSec = Math.max(1, Math.ceil((meta.lockUntil - now) / 1000));
      return { ok: false, error: 'COOLDOWN', waitSec, message: `Too many tries. Wait ${waitSec}s.` };
    }
    const got = await sha256Hex(meta.salt + ':' + String(pin || '').trim());
    if (got === meta.hash) {
      if (meta.fails || meta.lockUntil) await writePinMeta(Object.assign({}, meta, { fails: 0, lockUntil: 0 }));
      return { ok: true, pinEnabled: true, pinLen: meta.len || 4 };
    }
    const fails = (Number(meta.fails) || 0) + 1;
    if (fails >= 5) {
      await writePinMeta(Object.assign({}, meta, { fails: 0, lockUntil: now + 30000 }));
      return { ok: false, error: 'COOLDOWN', waitSec: 30, message: 'Too many wrong attempts. Wait 30s.' };
    }
    await writePinMeta(Object.assign({}, meta, { fails }));
    return { ok: false, error: 'WRONG_PIN', attemptsLeft: 5 - fails, message: `Incorrect PIN (${5 - fails} left)` };
  }

  /* ---------- GOOGLE DRIVE / SHEETS DATABASE ---------- */
  const SCHEMAS = {
    Expense_Log: ['ID', 'Date', 'Time', 'Type', 'Category', 'SubCategory', 'From', 'To', 'Amount', 'Note', 'LoanID', 'RDID', 'Reimbursable', 'GmailMsgId'],
    Budget: ['Category', 'Class', 'Amount', 'Rollover', 'IsPreset', 'PresetSub', 'PresetVia', 'Subcategories'],
    Accounts: ['ID', 'Name', 'Type', 'Last4', 'Opening', 'Color'],
    Credit_Cards: ['ID', 'Name', 'Last4', 'StatementDay', 'DueDay', 'Limit', 'OpeningDue', 'Color'],
    Loans: ['ID', 'Name', 'Principal', 'EMI', 'Tenure', 'BasePaid', 'DueDay', 'Via'],
    RDs: ['ID', 'Name', 'Amount', 'Tenure', 'BasePaid', 'Via', 'To'],
    Events: ['ID', 'Name', 'Kind', 'Month', 'Amount'],
    _AppState: ['Key', 'Value']
  };

  async function ensureSpreadsheet() {
    if (state.sheetId) return { id: state.sheetId, url: state.sheetUrl };
    const q = encodeURIComponent(`name='${SHEET_NAME}' and mimeType='application/vnd.google-apps.spreadsheet' and trashed=false`);
    const found = await gFetch(`https://www.googleapis.com/drive/v3/files?q=${q}&orderBy=modifiedTime desc&fields=files(id,name,webViewLink)&pageSize=5`);
    if (found && found.files && found.files.length) {
      state.sheetId = found.files[0].id;
      state.sheetUrl = found.files[0].webViewLink || `https://docs.google.com/spreadsheets/d/${state.sheetId}/edit`;
      await ensureSheetTabs(state.sheetId);
      return { id: state.sheetId, url: state.sheetUrl };
    }
    const created = await gFetch('https://sheets.googleapis.com/v4/spreadsheets', {
      method: 'POST',
      body: JSON.stringify({
        properties: { title: SHEET_NAME },
        sheets: Object.keys(SCHEMAS).map(title => ({
          properties: { title, hidden: title === '_AppState', gridProperties: { frozenRowCount: 1 } }
        }))
      })
    });
    state.sheetId = created.spreadsheetId;
    state.sheetUrl = created.spreadsheetUrl || `https://docs.google.com/spreadsheets/d/${state.sheetId}/edit`;
    const headerData = Object.entries(SCHEMAS).map(([name, headers]) => ({ range: `${name}!A1`, values: [headers] }));
    await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(state.sheetId)}/values:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({ valueInputOption: 'RAW', data: headerData })
    });
    return { id: state.sheetId, url: state.sheetUrl };
  }

  async function ensureSheetTabs(ssId) {
    const meta = await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ssId)}?fields=sheets.properties.title`);
    const existing = new Set((meta.sheets || []).map(s => s.properties.title));
    const missing = Object.keys(SCHEMAS).filter(k => !existing.has(k));
    if (!missing.length) return;
    await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ssId)}:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({
        requests: missing.map(title => ({
          addSheet: { properties: { title, hidden: title === '_AppState', gridProperties: { frozenRowCount: 1 } } }
        }))
      })
    });
    await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ssId)}/values:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({
        valueInputOption: 'RAW',
        data: missing.map(name => ({ range: `${name}!A1`, values: [SCHEMAS[name]] }))
      })
    });
  }

  async function readRawState(ssId) {
    const res = await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ssId)}/values/${encodeURIComponent('_AppState!A2:B')}`);
    const rows = (res && res.values) || [];
    const joined = rows.map(r => (r[1] == null ? '' : String(r[1]))).join('');
    let rev = 0, updatedAt = '';
    if (joined) {
      try { const p = JSON.parse(joined); rev = Number(p._rev) || 0; updatedAt = p._updatedAt || ''; } catch (_) {}
    }
    return { stateJson: joined || null, rev, updatedAt };
  }

  async function buildUnlockedState() {
    state.pinUnlocked = true;
    const ss = await ensureSpreadsheet();
    const raw = await readRawState(ss.id);
    const meta = await readPinMeta();
    const u = state.user || { email: '', name: '' };
    return {
      ok: true,
      locked: false,
      pinEnabled: !!(meta.hash && meta.salt),
      pinLen: meta.len || 0,
      stateJson: raw.stateJson,
      rev: raw.rev,
      updatedAt: raw.updatedAt,
      sheetUrl: ss.url,
      webAppUrl: global.location ? global.location.href : '',
      userEmail: u.email,
      userPicture: u.picture || '',
      suggestedName: u.name || deriveNameFromEmail(u.email)
    };
  }

  async function loadAppState() {
    const meta = await readPinMeta();
    const u = state.user || { email: '', name: '' };
    if (meta.hash && meta.salt && !state.pinUnlocked) {
      const now = Date.now();
      const waitSec = meta.lockUntil > now ? Math.max(1, Math.ceil((meta.lockUntil - now) / 1000)) : 0;
      return {
        ok: true,
        locked: true,
        pinEnabled: true,
        pinLen: meta.len || 4,
        waitSec,
        stateJson: null,
        rev: 0,
        sheetUrl: '',
        userEmail: u.email,
        userPicture: u.picture || '',
        suggestedName: u.name || deriveNameFromEmail(u.email)
      };
    }
    return buildUnlockedState();
  }

  let _saveQueue = Promise.resolve();
  function saveAppState(stateJson, expectedRev, force) {
    const job = _saveQueue.then(() => _saveAppStateImpl(stateJson, expectedRev, force));
    _saveQueue = job.catch(() => {});
    return job;
  }

  async function _saveAppStateImpl(stateJson, expectedRev, force) {
    const data = JSON.parse(stateJson);
    const ss = await ensureSpreadsheet();
    const cur = await readRawState(ss.id);
    const hasExpected = expectedRev !== undefined && expectedRev !== null && expectedRev !== '';
    if (!force && hasExpected && Number(expectedRev) < cur.rev) {
      return { ok: false, conflict: true, serverRev: cur.rev, serverStateJson: cur.stateJson, savedAt: cur.updatedAt, message: 'Newer data exists in Google Drive.' };
    }
    const nextRev = cur.rev + 1;
    const savedAt = new Date().toISOString();
    data._rev = nextRev;
    data._updatedAt = savedAt;
    const canonical = JSON.stringify(data);
    const CHUNK = 45000;
    const stateRows = [['Key', 'Value']];
    for (let i = 0; i < canonical.length; i += CHUNK) {
      stateRows.push(['STATE_V30_' + stateRows.length, canonical.slice(i, i + CHUNK)]);
    }

    const tables = {
      _AppState: stateRows,
      Expense_Log: [SCHEMAS.Expense_Log, ...(data.transactions || []).map(t => [
        sanitizeSheetCell(t.id), sanitizeSheetCell(t.date), sanitizeSheetCell(t.time || ''), sanitizeSheetCell(t.type),
        sanitizeSheetCell(t.category), sanitizeSheetCell(t.subCategory || ''), sanitizeSheetCell(t.via), sanitizeSheetCell(t.to || ''),
        Number(t.amount) || 0, sanitizeSheetCell(t.note || ''), sanitizeSheetCell(t.loanId || ''), sanitizeSheetCell(t.rdId || ''),
        t.reimbursable ? 'TRUE' : 'FALSE', sanitizeSheetCell(t.gmailMsgId || '')
      ])],
      Budget: [SCHEMAS.Budget, ...(data.budgets || []).map(b => [
        sanitizeSheetCell(b.category), sanitizeSheetCell(b.cls), Number(b.amount) || 0, sanitizeSheetCell(b.rollover || ''),
        b.isPreset ? 'TRUE' : 'FALSE', sanitizeSheetCell(b.presetSub || ''), sanitizeSheetCell(b.presetVia || ''),
        sanitizeSheetCell(JSON.stringify(b.subs || []))
      ])],
      Accounts: [SCHEMAS.Accounts, ...(data.accounts || []).map(a => [
        sanitizeSheetCell(a.id), sanitizeSheetCell(a.name), sanitizeSheetCell(a.type), sanitizeSheetCell(a.last4 || ''),
        Number(a.opening) || 0, sanitizeSheetCell(a.color)
      ])],
      Credit_Cards: [SCHEMAS.Credit_Cards, ...(data.creditCards || []).map(c => [
        sanitizeSheetCell(c.id || c.name), sanitizeSheetCell(c.name), sanitizeSheetCell(c.last4 || ''),
        Number(c.statementDay) || 15, Number(c.dueDay) || 7, Number(c.limit) || 0, Number(c.openingDue) || 0, sanitizeSheetCell(c.color)
      ])],
      Loans: [SCHEMAS.Loans, ...(data.loans || []).map(l => [
        sanitizeSheetCell(l.id), sanitizeSheetCell(l.name), Number(l.principal) || 0, Number(l.emi) || 0,
        Number(l.tenure) || 12, Number(l.basePaid) || 0, Number(l.dueDay) || 10, sanitizeSheetCell(l.via)
      ])],
      RDs: [SCHEMAS.RDs, ...(data.rds || []).map(r => [
        sanitizeSheetCell(r.id), sanitizeSheetCell(r.name), Number(r.amount) || 0, Number(r.tenure) || 12,
        Number(r.basePaid) || 0, sanitizeSheetCell(r.via), sanitizeSheetCell(r.to)
      ])],
      Events: [SCHEMAS.Events, ...(data.events || []).map(e => [
        sanitizeSheetCell(e.id), sanitizeSheetCell(e.name), sanitizeSheetCell(e.kind || 'Festival'), Number(e.month) || 0, Number(e.amount) || 0
      ])]
    };

    // Clear stale trailing rows then batch-write fresh tables
    await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ss.id)}/values:batchClear`, {
      method: 'POST',
      body: JSON.stringify({ ranges: Object.keys(tables).map(n => `${n}!A1:Z`) })
    });
    await gFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(ss.id)}/values:batchUpdate`, {
      method: 'POST',
      body: JSON.stringify({
        valueInputOption: 'RAW',
        data: Object.entries(tables).map(([name, values]) => ({ range: `${name}!A1`, values }))
      })
    });
    return { ok: true, rev: nextRev, savedAt };
  }

  /* ---------- PIN API ---------- */
  async function verifyAppPin(pin) {
    const chk = await verifyPinInternal(pin);
    if (!chk.ok) return chk;
    return buildUnlockedState();
  }
  async function setAppPin(newPin, currentPin) {
    const clean = String(newPin || '').trim();
    if (!/^\d{4}$|^\d{6}$/.test(clean)) return { ok: false, message: 'PIN must be 4 or 6 digits.' };
    const meta = await readPinMeta();
    if (meta.hash && meta.salt) {
      const chk = await verifyPinInternal(currentPin);
      if (!chk.ok) return chk;
    }
    const salt = randSalt();
    const hash = await sha256Hex(salt + ':' + clean);
    await writePinMeta({ hash, salt, len: clean.length, fails: 0, lockUntil: 0 });
    return { ok: true, pinEnabled: true, pinLen: clean.length };
  }
  async function removeAppPin(currentPin) {
    const meta = await readPinMeta();
    if (!meta.hash || !meta.salt) return { ok: true, pinEnabled: false, pinLen: 0 };
    const chk = await verifyPinInternal(currentPin);
    if (!chk.ok) return chk;
    await deletePinMeta();
    return { ok: true, pinEnabled: false, pinLen: 0 };
  }
  async function resetAppPinByOwner() {
    await deletePinMeta();
    return buildUnlockedState();
  }

  /* ---------- FULL HARDENED GMAIL REST SYNC (Ported from Code.gs v29) ---------- */
  function hasGmailScope() {
    return isTokenValid() && (state.grantedScopes || '').includes('gmail.modify');
  }
  function b64DecodeUtf8(data) {
    try {
      const norm = String(data || '').replace(/-/g, '+').replace(/_/g, '/');
      const bin = atob(norm);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    } catch (_) { return ''; }
  }
  function extractBody(payload) {
    if (!payload) return '';
    const texts = [];
    const walk = node => {
      if (!node) return;
      const mt = (node.mimeType || '').toLowerCase();
      if (node.body && node.body.data) {
        const dec = b64DecodeUtf8(node.body.data);
        if (mt.startsWith('text/plain')) texts.push(dec);
        else if (mt.startsWith('text/html')) texts.push(dec.replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&#8377;/g, '₹'));
      }
      if (Array.isArray(node.parts)) node.parts.forEach(walk);
    };
    walk(payload);
    return texts.join(' ').replace(/\s+/g, ' ').trim();
  }
  function escapeRe(str) {
    return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  function hasWord(text, phrase) {
    const c = String(phrase || '').trim();
    if (!c) return false;
    return new RegExp('\\b' + escapeRe(c) + '\\b', 'i').test(text);
  }
  function dateDiffDays(isoA, isoB) {
    if (!isoA || !isoB) return 999;
    const pa = isoA.split('-').map(Number), pb = isoB.split('-').map(Number);
    return Math.abs(Math.round((Date.UTC(pb[0], pb[1] - 1, pb[2]) - Date.UTC(pa[0], pa[1] - 1, pa[2])) / 86400000));
  }
  function stripFooter(rawBody) {
    const s = String(rawBody || '').replace(/\s+/g, ' ').trim();
    const cuts = [
      /warm regards/i, /disclaimer:/i, /if you did not authorize/i, /if you have not made/i,
      /to report unauthorized/i, /to block your/i, /never share your/i, /never disclose/i,
      /do not share\b/i, /security tip/i, /\bunsubscribe\b/i, /this is a system generated/i,
      /please do not reply/i, /for any assistance/i, /for queries/i, /visit www\./i
    ];
    let cutIdx = s.length;
    cuts.forEach(re => {
      const m = s.match(re);
      if (m && m.index > 35 && m.index < cutIdx) cutIdx = m.index;
    });
    return s.slice(0, Math.min(cutIdx, 1000));
  }
  function extractAmount(text) {
    const p1 = text.match(/(?:spent|debited|paid|used|charged|purchase of|transaction of|txn of|payment of|debit of|amount of|deducted|credited)\s*(?:for|of|with|by|in)?\s*(?:INR|Rs\.?|₹)\s*([0-9,]+(?:\.[0-9]{1,2})?)/i);
    if (p1) return parseFloat(p1[1].replace(/,/g, ''));
    const p2 = text.match(/(?:INR|Rs\.?|₹)\s*([0-9,]+(?:\.[0-9]{1,2})?)\s*(?:has been|was|is)?\s*(?:spent|debited|paid|used|charged|deducted|transferred|credited)/i);
    if (p2) return parseFloat(p2[1].replace(/,/g, ''));
    const cleaned = text.replace(/(?:available|avail\.?|total|remaining|current|credit|minimum|min\.?|cashback|rewards?(?:\s*points?)?(?:\s*worth)?)\s*(?:credit\s*)?(?:balance|bal\.?|limit|spend|amount|value|of)?\s*(?:is|of|:)?\s*(?:INR|Rs\.?|₹)?\s*[0-9,]+(?:\.[0-9]{1,2})?/gi, '');
    const p3 = cleaned.match(/(?:INR|Rs\.?|₹)\s*([0-9,]+(?:\.[0-9]{1,2})?)/i);
    return p3 ? parseFloat(p3[1].replace(/,/g, '')) : 0;
  }
  function applyRules(text, rules) {
    const list = Array.isArray(rules) ? rules : [];
    for (const r of list) {
      const kw = String((r && r.keyword) || '').trim();
      if (kw && kw.length >= 2 && hasWord(text, kw)) {
        return { type: r.type || '', cat: r.category || '', sub: r.subCategory || '', via: r.via || '', ruleName: kw };
      }
    }
    return null;
  }
  function guessCategory(text) {
    const s = String(text || '').toLowerCase();
    if (/swiggy|zomato|blinkit|zepto|instamart|dmart|d-mart|bigbasket|ratnadeep|reliance fresh|starbucks|cafe|restaurant|hotel|bakery|eatclub|dominos|kfc|mcdonald/.test(s)) {
      return { cat: 'Food', sub: /swiggy|zomato|restaurant|hotel|dominos|kfc|mcdonald/.test(s) ? 'Dining' : 'Groceries' };
    }
    if (/uber|ola|rapido|hpcl|iocl|bpcl|indian oil|bharat petroleum|petrol|fuel|fastag|metro|irctc|redbus|indigo|air india/.test(s)) {
      return { cat: 'Transport', sub: /petrol|fuel|hpcl|iocl|bpcl|indian oil|bharat petroleum/.test(s) ? 'Fuel' : 'Cab/Auto' };
    }
    if (/jio|airtel|\bvi\b|vodafone|bsnl|act fibernet|hathway|bescom|tsspdcl|tgspdcl|electricity|broadband|indane|hp gas|bharatgas|\brent\b|nobroker|cred rent|\blic\b|policybazaar/.test(s)) {
      return { cat: 'Bills', sub: /electricity|bescom|tsspdcl|tgspdcl/.test(s) ? 'Electricity' : /jio|airtel|\bvi\b|bsnl/.test(s) ? 'Mobile' : /act|broadband|hathway/.test(s) ? 'Internet' : '' };
    }
    if (/apollo|medplus|1mg|pharmeasy|netmeds|hospital|clinic|diagnostic|pharmacy|\blab\b|practo|cult\.fit|gym|niva bupa|star health|hdfc ergo|care health|health insur/.test(s)) {
      return { cat: 'Health', sub: /pharmacy|medplus|1mg|pharmeasy|netmeds|apollo/.test(s) ? 'Pharmacy' : 'Medical' };
    }
    if (/bookmyshow|pvr|inox|netflix|amazon prime|hotstar|spotify|youtube|sony liv|zee5|district/.test(s)) {
      return { cat: 'Entertainment', sub: /bookmyshow|pvr|inox/.test(s) ? 'Movies' : 'OTT' };
    }
    return { cat: 'Shopping', sub: '' };
  }
  function matchLast4(text, items, idKey) {
    for (const it of (items || [])) {
      const l4 = String(it.last4 || '').replace(/\D/g, '').slice(-4);
      if (l4.length !== 4) continue;
      if (new RegExp('(?:x+|\\*+|ending(?:\\s+with|\\s+in)?|no\\.?|card|a/c|acct)\\s*[-:\\s]*' + l4 + '\\b', 'i').test(text)) return it[idKey];
    }
    return '';
  }
  function detectCC(fullText, userCards) {
    const byL4 = matchLast4(fullText, userCards, 'name');
    if (byL4) return { name: byL4, viaL4: true };
    const ranked = (userCards || []).map(c => ({ name: c.name || '', kw: (c.name || '').replace(/\bcc\b|\bcard\b|\bcredit\b/gi, '').trim() }))
      .filter(x => x.kw.length >= 2).sort((a, b) => b.kw.length - a.kw.length);
    for (const x of ranked) if (hasWord(fullText, x.kw)) return { name: x.name, viaL4: false };
    return { name: '', viaL4: false };
  }
  function detectBank(fullText, userAccounts) {
    const banks = (userAccounts || []).filter(a => a.type !== 'cash');
    const byL4 = matchLast4(fullText, banks, 'id');
    if (byL4) return { id: byL4, viaL4: true };
    const ranked = banks.map(a => ({ id: a.id || '', kw: (a.name || a.id || '').replace(/\bsb\b|\bbank\b|\baccount\b|\bsavings\b/gi, '').trim() }))
      .filter(x => x.kw.length >= 2).sort((a, b) => b.kw.length - a.kw.length);
    for (const x of ranked) if (hasWord(fullText, x.kw)) return { id: x.id, viaL4: false };
    return { id: banks.length ? banks[0].id : '', viaL4: false, fallback: true };
  }
  async function getOrCreateGmailLabel(name) {
    const res = await gFetch('https://gmail.googleapis.com/gmail/v1/users/me/labels');
    const hit = (res.labels || []).find(l => l.name === name);
    if (hit) return hit.id;
    const created = await gFetch('https://gmail.googleapis.com/gmail/v1/users/me/labels', {
      method: 'POST',
      body: JSON.stringify({ name, labelListVisibility: 'labelShow', messageListVisibility: 'show' })
    });
    return created.id;
  }
  async function modifyGmailLabels(msgIds, addName) {
    if (!msgIds || !msgIds.length) return { ok: true };
    await ensureGmailScope();
    const lid = await getOrCreateGmailLabel(addName);
    await gFetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/batchModify', {
      method: 'POST',
      body: JSON.stringify({ ids: msgIds.slice(0, 100), addLabelIds: [lid] })
    });
    return { ok: true };
  }

  async function syncGmailTransactions(fromDateIso, modeOrOpts) {
    const silent = !!(modeOrOpts && typeof modeOrOpts === 'object' && modeOrOpts.silent);
    if (silent && !hasGmailScope()) return { ok: true, skippedScope: true, staged: 0, imported: 0, skipped: 0 };
    await ensureGmailScope();
    const ss = await ensureSpreadsheet();
    const raw = await readRawState(ss.id);
    const data = raw.stateJson ? JSON.parse(raw.stateJson) : null;
    if (!data) return { ok: false, staged: 0, imported: 0, skipped: 0, message: 'No PaisaPal data yet.' };

    const existing = data.transactions || [];
    const pending = Array.isArray(data.pendingGmail) ? data.pendingGmail : [];
    const userCards = data.creditCards || [];
    const userAccounts = data.accounts || [];
    const userRDs = data.rds || [];
    const userLoans = data.loans || [];
    const rules = data.rules || [];
    const primaryBank = (userAccounts.find(a => a.type !== 'cash') || { id: '' }).id;

    const seenMsgIds = new Set([
      ...existing.map(t => t.gmailMsgId).filter(Boolean),
      ...pending.map(t => t.gmailMsgId).filter(Boolean),
      ...(data.ignoredGmailIds || []).filter(Boolean)
    ]);
    const seenKeys = new Set([
      ...existing.map(t => {
        const stem = String(t.note || '').toLowerCase().replace(/^gmail[^:]*:\s*/, '').replace(/[^a-z0-9]/g, '').slice(0, 18);
        return `${t.date}|${Math.round(Number(t.amount) || 0)}|${t.via}|${stem}`;
      }),
      ...pending.map(t => {
        const stem = String(t.subject || t.note || '').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 18);
        return `${t.date}|${Math.round(Number(t.amount) || 0)}|${t.via}|${stem}`;
      })
    ]);
    const ccPayRecords = [...existing, ...pending]
      .filter(t => t.type === 'Transfer' && t.subCategory === 'CC Bill Settlement')
      .map(t => ({ date: t.date, amt: Math.round(Number(t.amount) || 0), to: t.to || '' }));
    const hasCCPayNear = (dt, amt, ccName) => ccPayRecords.some(p => p.amt === Math.round(amt) && dateDiffDays(p.date, dt) <= 3 && (!ccName || !p.to || p.to === ccName));
    const emiLoggedRecords = [...existing, ...pending]
      .filter(t => t.type === 'Expense' && t.loanId)
      .map(t => ({ date: t.date, loanId: t.loanId, amt: Math.round(Number(t.amount) || 0) }));
    const hasEmiLoggedNear = (dt, loanId) => emiLoggedRecords.some(e => e.loanId === loanId && dateDiffDays(e.date, dt) <= 7);
    const rdLoggedRecords = [...existing, ...pending]
      .filter(t => t.type === 'Savings' && (t.rdId || t.subCategory))
      .map(t => ({ date: t.date, rdId: t.rdId || '', sub: String(t.subCategory || '').toLowerCase(), amt: Math.round(Number(t.amount) || 0) }));
    const hasRDLoggedNear = (dt, rd) => rdLoggedRecords.some(r =>
      dateDiffDays(r.date, dt) <= 10 && (
        (r.rdId && r.rdId === rd.id) ||
        (r.sub && r.sub === String(rd.name || '').toLowerCase() && Math.abs(r.amt - Number(rd.amount)) < 2)
      )
    );

    const dateFilter = (fromDateIso && /^\d{4}-\d{2}-\d{2}$/.test(fromDateIso)) ? `after:${fromDateIso.replace(/-/g, '/')}` : 'newer_than:35d';
    const q = encodeURIComponent(`${dateFilter} -category:promotions -category:social -category:forums (debited OR spent OR "payment received" OR "transaction alert" OR "has been paid" OR "purchase of" OR "used for" OR "salary credited" OR "refund")`);
    const listRes = await gFetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages?q=${q}&maxResults=81`);
    const msgs = (listRes && listRes.messages) || [];
    const truncated = msgs.length > 80;
    const toProcess = truncated ? msgs.slice(0, 80) : msgs;

    const SUBJ_HARD_BLOCK = /\b(otp|one time password|verification code|statement is ready|e-statement|monthly statement|minimum amount due|total amount due|bill generated|payment due|due date|pre-approved|apply now|unsubscribe|click here to avail|emi conversion confirmation|converted to emi|amortization schedule|repayment schedule)\b/i;
    const BODY_HARD_BLOCK = /\b(otp is|is your otp|one time password is|verification code is|e-statement is ready|monthly statement is ready|statement for the period|bill has been generated|pre-approved offer|click here to avail)\b/i;
    const SOFT_PROMO = /\b(offer|offers|cashback|flat \d+%|upto \d+%|up to \d+%|discount|emi offer|sale|voucher|coupon|promo|win |reward points|upgrade|loan offer|personal loan)\b/i;
    const EXEC_VERB = /\b(debited|spent|paid|received|transferred|charged|purchase of|txn of|transaction of|payment of|debit of|used for|deducted|credited)\b/i;
    const RD_RE = /\b(recurring deposit|postal rd|hdfc rd|sbi rd|icici rd|rd account|rd installment|rd deposit|si-rd|ppf|nps|mutual fund|zerodha|groww|kuvera|sip|emergency fund)\b/i;

    let added = 0, skipped = 0;
    const newPending = [];

    for (const stub of toProcess) {
      const msgId = stub.id;
      if (seenMsgIds.has(msgId)) continue;
      const full = await gFetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(msgId)}?format=full`);
      const ts = Number(full.internalDate) || Date.now();
      const dObj = new Date(ts);
      const dt = `${dObj.getFullYear()}-${String(dObj.getMonth() + 1).padStart(2, '0')}-${String(dObj.getDate()).padStart(2, '0')}`;
      if (fromDateIso && dt < fromDateIso) continue;
      const tm = dObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

      const hdrs = (full.payload && full.payload.headers) || [];
      const subject = (hdrs.find(h => h.name.toLowerCase() === 'subject') || {}).value || '';
      const fromAddr = (hdrs.find(h => h.name.toLowerCase() === 'from') || {}).value || '';
      const cleanBody = stripFooter(extractBody(full.payload) || full.snippet || '');
      const text = `${subject} ${cleanBody} ${full.snippet || ''}`;
      const fullText = `${fromAddr} ${text}`;

      if (SUBJ_HARD_BLOCK.test(subject) || BODY_HARD_BLOCK.test(cleanBody)) continue;
      const amount = extractAmount(text);
      if (!EXEC_VERB.test(text) || !amount || amount <= 0) continue;
      const isClearSpend = /\b(spent|debited|used for|deducted|charged)\b/i.test(text);
      if (!isClearSpend && SOFT_PROMO.test(subject) && !/refund|salary/i.test(text)) continue;

      const isCCMentioned = /(credit card|rupay\s+credit|cc\s+ending|card\s+ending\s+\w*\d{2,4}|card\s+xx\d{2,4}|sbicard|sbi\s+card|hdfc\s+(?:bank\s+)?credit\s+card|icici\s+(?:bank\s+)?credit\s+card|rbl\s+(?:bank\s+)?credit\s+card|axis\s+(?:bank\s+)?credit\s+card)/i.test(fullText);
      const ccMatch = detectCC(fullText, userCards);
      const bankMatch = detectBank(fullText, userAccounts);
      const ccName = ccMatch.name, bankName = bankMatch.id;

      const isCCBillReceipt = isCCMentioned && /(payment.*received|received.*payment|thank you for your payment|credited towards.*card|bill payment.*successful|payment.*credited to.*card|amount.*received.*towards)/i.test(text);
      const isBankToCCPay = !isCCBillReceipt && /\b(debited|paid|transferred|deducted)\b/i.test(text) && /(cred club|cred\.club|cred\s*pay|dreamplug|cheq\.one|billdesk.*card|bbps.*credit|credit\s*card\s*(?:bill|payment|pay|dues)|cc\s*(?:bill|payment|pay)|card\s*bill\s*pay|payment\s*towards.*card|sbi\s*cards?|hdfc.*credit\s*card|icici.*credit\s*card|rbl.*credit\s*card|axis.*credit\s*card|kotak.*credit\s*card|onecard|amex|indmoney.*card|paytm.*credit\s*card|amazon.*credit\s*card)/i.test(text);
      const headText = subject + ' ' + cleanBody.slice(0, 260);
      const isIncomingCredit = !isCCMentioned && /\b(has been credited|is credited|credited to your|credited with|deposited in|received in your|salary credited|refund.*credited|reversal)\b/i.test(headText);
      const isCCRefund = isCCMentioned && !isCCBillReceipt && /(refund|reversed|reversal|credited back)/i.test(text);

      const matchedRD = !isCCMentioned && !isIncomingCredit ? userRDs.find(r => Math.abs(Number(r.amount) - amount) < 1 && (!r.via || r.via === bankName)) : null;
      const isRDOrSavings = !isCCMentioned && !isIncomingCredit && (matchedRD || RD_RE.test(text));
      const isEmiWord = /\b(emi|installment|instalment|amortiz)\b/i.test(text);
      // Skip duplicate lump-sum swipe alert if user already converted that principal into a Loan/EMI
      const dupConvertedPrincipal = userLoans.find(l => Math.abs(Number(l.principal) - amount) < 5 && l.id && String(l.id).startsWith('L_EMI_'));
      if (dupConvertedPrincipal && !isEmiWord) continue;
      const matchedLoan = !isIncomingCredit && !isRDOrSavings
        ? userLoans.find(l => {
            if (Math.abs(Number(l.emi) - amount) > 5) return false;
            if (isCCMentioned) return isEmiWord && (!l.via || l.via === ccName);
            return !l.via || l.via === bankName;
          })
        : null;
      const isSelfTransfer = !isCCMentioned && !isIncomingCredit && !isRDOrSavings && !matchedLoan && /\b(self transfer|own account|to self|transfer to sbi|transfer to hdfc|transfer to postal|ippb)\b/i.test(text);

      const subjStem = subject.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 18);
      const ruleHit = applyRules(text, rules);
      let txn = null;

      if (isCCBillReceipt || isBankToCCPay) {
        if (hasCCPayNear(dt, amount, ccName)) continue;
        const payFrom = isBankToCCPay ? (bankName || primaryBank) : primaryBank;
        if (!payFrom) { skipped++; continue; }
        ccPayRecords.push({ date: dt, amt: Math.round(amount), to: ccName || '' });
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Transfer', category: 'Transfer', subCategory: 'CC Bill Settlement',
          via: payFrom, to: ccName || '', amount,
          note: 'Gmail CC Pay: ' + subject.slice(0, 50), subject: subject.slice(0, 90),
          loanId: '', rdId: '', gmailMsgId: msgId,
          confidence: (ccName && (ccMatch.viaL4 || bankMatch.viaL4)) ? 'high' : (ccName ? 'medium' : 'low'),
          reason: ccName ? 'CC bill payment detected' : 'Pick destination card'
        };
      } else if (isCCRefund && ccName) {
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Transfer', category: 'Transfer', subCategory: 'CC Refund',
          via: '', to: ccName, amount,
          note: 'Gmail Refund: ' + subject.slice(0, 50), subject: subject.slice(0, 90),
          loanId: '', rdId: '', gmailMsgId: msgId,
          confidence: ccMatch.viaL4 ? 'high' : 'medium', reason: 'Card refund / reversal'
        };
      } else if (isIncomingCredit) {
        const via = bankName || primaryBank;
        if (!via) { skipped++; continue; }
        const dk = `${dt}|${Math.round(amount)}|${via}|${subjStem}`;
        if (seenKeys.has(dk)) continue; seenKeys.add(dk);
        const sub = /salary/i.test(text) ? 'Salary' : /refund|reversal/i.test(text) ? 'Refund' : /dividend/i.test(text) ? 'Dividend' : 'Other';
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Income', category: 'Income', subCategory: ruleHit ? (ruleHit.sub || sub) : sub,
          via, to: '', amount,
          note: 'Gmail Credit: ' + subject.slice(0, 50), subject: subject.slice(0, 90),
          loanId: '', rdId: '', gmailMsgId: msgId,
          confidence: bankMatch.viaL4 ? 'medium' : 'low', reason: 'Incoming credit / ' + sub
        };
      } else if (isRDOrSavings) {
        if (matchedRD && hasRDLoggedNear(dt, matchedRD)) continue;
        if (!bankName) { skipped++; continue; }
        const dk = `${dt}|${Math.round(amount)}|${bankName}|${subjStem}`;
        if (seenKeys.has(dk)) continue; seenKeys.add(dk);
        if (matchedRD) rdLoggedRecords.push({ date: dt, rdId: matchedRD.id, sub: String(matchedRD.name || '').toLowerCase(), amt: Math.round(amount) });
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Savings',
          category: (matchedRD && matchedRD.isReserve) ? 'Reserve' : 'Savings',
          subCategory: matchedRD ? matchedRD.name : ((ruleHit && ruleHit.sub) || 'RD / Savings'),
          via: bankName, to: matchedRD ? (matchedRD.to || '') : '', amount,
          note: 'Gmail Savings: ' + subject.slice(0, 50), subject: subject.slice(0, 90),
          isReserve: !!(matchedRD && matchedRD.isReserve),
          loanId: '', rdId: matchedRD ? matchedRD.id : '', gmailMsgId: msgId,
          confidence: matchedRD ? 'high' : 'medium', reason: matchedRD ? 'Matched RD amount' : 'Savings keyword'
        };
      } else if (matchedLoan) {
        if (hasEmiLoggedNear(dt, matchedLoan.id)) continue;
        const emiVia = isCCMentioned ? (ccName || matchedLoan.via || bankName) : (bankName || matchedLoan.via);
        if (!emiVia) { skipped++; continue; }
        const dk = `${dt}|${Math.round(amount)}|${emiVia}|${subjStem}`;
        if (seenKeys.has(dk)) continue; seenKeys.add(dk);
        emiLoggedRecords.push({ date: dt, loanId: matchedLoan.id, amt: Math.round(amount) });
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Expense', category: (data.settings && data.settings.sysBudgetMeta && data.settings.sysBudgetMeta.loans && data.settings.sysBudgetMeta.loans.category) || 'Loans & EMIs',
          subCategory: matchedLoan.name,
          via: emiVia, to: '', amount,
          note: 'Gmail EMI: ' + matchedLoan.name, subject: subject.slice(0, 90),
          loanId: matchedLoan.id, rdId: '', gmailMsgId: msgId,
          confidence: 'high', reason: isCCMentioned ? 'Matched Card EMI' : 'Matched loan EMI'
        };
      } else if (isSelfTransfer) {
        if (!bankName) { skipped++; continue; }
        const dk = `${dt}|${Math.round(amount)}|${bankName}|${subjStem}`;
        if (seenKeys.has(dk)) continue; seenKeys.add(dk);
        txn = {
          id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
          type: 'Transfer', category: 'Transfer', subCategory: 'Account Transfer',
          via: bankName, to: '', amount,
          note: 'Gmail Self Transfer: ' + subject.slice(0, 45), subject: subject.slice(0, 90),
          loanId: '', rdId: '', gmailMsgId: msgId,
          confidence: 'low', reason: 'Pick destination account'
        };
      } else {
      const defaultVia = (isCCMentioned && ccName) ? ccName : (bankName || (userCards[0] && userCards[0].name) || '');
      const via = (ruleHit && ruleHit.via) ? ruleHit.via : defaultVia;
      const dk = `${dt}|${Math.round(amount)}|${via}|${subjStem}`;
      if (seenKeys.has(dk)) continue; seenKeys.add(dk);
      const guess = guessCategory(text);
      const l4Hit = (isCCMentioned && ccMatch.viaL4) || (!isCCMentioned && bankMatch.viaL4);
      txn = {
        id: 'T_GM_' + ts + '_' + added, date: dt, ts, time: tm,
        type: (ruleHit && ruleHit.type) || 'Expense',
        category: (ruleHit && ruleHit.cat) || guess.cat,
        subCategory: (ruleHit && ruleHit.sub) || guess.sub,
        via, to: '', amount,
        note: 'Gmail: ' + subject.slice(0, 50), subject: subject.slice(0, 90),
        loanId: '', rdId: '', gmailMsgId: msgId,
        confidence: (ruleHit || l4Hit) ? 'high' : (!via || bankMatch.fallback ? 'low' : 'medium'),
        reason: ruleHit ? `Rule: ${ruleHit.ruleName}` : (l4Hit ? 'Matched Last-4' : (!via ? 'Pick account' : 'Verify category'))
      };
      }
      if (txn) { newPending.push(txn); seenMsgIds.add(msgId); added++; }
    }

    if (newPending.length) {
      data.pendingGmail = [...pending, ...newPending];
      const saveRes = await saveAppState(JSON.stringify(data), raw.rev, false);
      if (saveRes && saveRes.conflict) return Object.assign({ staged: 0, imported: 0, skipped, scanned: toProcess.length, truncated }, saveRes);
      data._rev = saveRes.rev;
      return { ok: true, staged: added, imported: 0, skipped, scanned: toProcess.length, truncated, rev: saveRes.rev, stateJson: JSON.stringify(data) };
    }
    return { ok: true, staged: 0, imported: 0, skipped, scanned: toProcess.length, truncated, rev: raw.rev, stateJson: raw.stateJson };
  }

  /* ---------- SHIM MATCHING google.script.run FOR SEAMLESS REUSE ---------- */
  function createRunShim() {
    let okCb = null, errCb = null;
    const api = {
      withSuccessHandler(fn) { okCb = fn; return api; },
      withFailureHandler(fn) { errCb = fn; return api; },
      _wrap(promise) {
        promise.then(res => { if (okCb) okCb(res); }).catch(err => {
          if (err && err.code === 'AUTH_EXPIRED' && global.WebAuth) global.WebAuth.showAuth('Your Google session expired — please sign in again.');
          if (errCb) errCb(err);
          else console.error('CloudAPI error:', err);
        });
      },
      loadAppState() { api._wrap(loadAppState()); },
      saveAppState(j, r, f) { api._wrap(saveAppState(j, r, f)); },
      verifyAppPin(p) { api._wrap(verifyAppPin(p)); },
      setAppPin(np, cp) { api._wrap(setAppPin(np, cp)); },
      removeAppPin(cp) { api._wrap(removeAppPin(cp)); },
      resetAppPinByOwner() { api._wrap(resetAppPinByOwner()); },
      syncGmailTransactions(fromDate, mode) { api._wrap(syncGmailTransactions(fromDate, mode)); },
      markGmailImported(ids) { api._wrap(modifyGmailLabels(ids, GMAIL_LBL_IMPORTED)); },
      markGmailSkipped(ids) { api._wrap(modifyGmailLabels(ids, GMAIL_LBL_SKIPPED)); },
      getAutoSyncStatus() { api._wrap(Promise.resolve({ ok: true, enabled: hasGmailScope(), hours: 0, webMode: true })); },
      toggleAutoSync() { api._wrap(Promise.resolve({ ok: false, message: 'Use Auto-Sync on Open right below, or keep Apps Script as a background 6h worker.' })); },
      sendWeeklyDigest() { api._wrap(Promise.resolve({ ok: false, message: 'Weekly email digest requires the Apps Script background worker.' })); }
    };
    return api;
  }

  function lockSession() {
    state.pinUnlocked = false;
  }

  global.CloudAPI = {
    state,
    hasConfig,
    isTokenValid,
    hasGmailScope,
    tryRestoreSession,
    lockSession,
    signIn,
    signOut,
    ensureGmailScope,
    syncGmailTransactions,
    createRunShim
  };
})(window);
