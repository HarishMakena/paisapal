const el = id => document.getElementById(id);
// Full HTML escaping to prevent Stored XSS from Gmail subjects, notes, or names
const esc = s => String(s == null ? '' : s)
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;');
// Safe JS string literal inside double-quoted HTML event handler attributes
const escJs = s => esc(JSON.stringify(String(s == null ? '' : s)));
// Formula-injection-safe RFC 4180 CSV field quoting
const csvCell = v => {
  if (typeof v === 'number' && !isNaN(v)) return String(v);
  let s = String(v == null ? '' : v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
};
// Iframe-safe Blob download with ObjectURL cleanup
const downloadBlob = (blob, filename) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 1000);
};
// Safe recursive-descent math expression evaluator (supports + - * / ( ) without eval())
function evalMath(expr) {
  const s = String(expr == null ? '' : expr).replace(/,/g, '').replace(/\s+/g, '');
  if (!s) return NaN;
  if (!/^[0-9+\-*/().]+$/.test(s)) return NaN;
  let i = 0;
  const parseExpr = () => {
    let v = parseTerm();
    while (i < s.length && (s[i] === '+' || s[i] === '-')) {
      const op = s[i++]; const r = parseTerm();
      v = op === '+' ? v + r : v - r;
    }
    return v;
  };
  const parseTerm = () => {
    let v = parseFactor();
    while (i < s.length && (s[i] === '*' || s[i] === '/')) {
      const op = s[i++]; const r = parseFactor();
      if (op === '/' && r === 0) return NaN;
      v = op === '*' ? v * r : v / r;
    }
    return v;
  };
  const parseFactor = () => {
    if (s[i] === '+') { i++; return parseFactor(); }
    if (s[i] === '-') { i++; return -parseFactor(); }
    if (s[i] === '(') {
      i++; const v = parseExpr();
      if (s[i] !== ')') return NaN;
      i++; return v;
    }
    const start = i;
    while (i < s.length && /[0-9.]/.test(s[i])) i++;
    if (start === i) return NaN;
    return parseFloat(s.slice(start, i));
  };
  const res = parseExpr();
  return (i === s.length && isFinite(res)) ? Math.round(res * 100) / 100 : NaN;
}
const CAT_META = {
  Income: { svg:'<path d="M6 4h12M6 9h12M6 14l8.5 7M6 14h3.5a4.5 4.5 0 000-10"/>', bg:'rgba(4,120,87,.12)', col:'#047857' },
  Bills: { svg:'<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>', bg:'rgba(3,105,161,.12)', col:'#0369a1' },
  Food: { svg:'<path d="M3 2v7c0 1.1.9 2 2 2h4a2 2 0 002-2V2M7 2v20M21 15V2a5 5 0 00-5 5v6c0 1.1.9 2 2 2h3v7"/>', bg:'rgba(180,123,30,.14)', col:'#b47b1e' },
  Transport: { svg:'<path d="M14 16H9m10 0h3v-3.15a1 1 0 00-.84-.99L16 11l-2.7-3.6a1 1 0 00-.8-.4H5.24a2 2 0 00-1.8 1.1l-.8 1.63A6 6 0 002 12.42V16h2"/><circle cx="6.5" cy="16.5" r="2.5"/><circle cx="16.5" cy="16.5" r="2.5"/>', bg:'rgba(15,76,58,.12)', col:'#0f4c3a' },
  Shopping: { svg:'<path d="M6 2L3 6v14a2 2 0 002 2h14a2 2 0 002-2V6l-3-4zM3 6h18M16 10a4 4 0 01-8 0"/>', bg:'rgba(159,18,57,.11)', col:'#9f1239' },
  Health: { svg:'<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>', bg:'rgba(190,18,60,.11)', col:'#be123c' },
  Entertainment: { svg:'<rect x="2" y="2" width="20" height="20" rx="2.18"/><path d="M7 2v20M17 2v20M2 12h20M2 7h5M2 17h5M17 17h5M17 7h5"/>', bg:'rgba(91,75,138,.12)', col:'#5b4b8a' },
  'Baby Care': { svg:'<circle cx="12" cy="12" r="9"/><path d="M9 10h.01M15 10h.01M9.5 15a3.5 3.5 0 005 0M12 3a3 3 0 003 3"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  'Kids & Education': { svg:'<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>', bg:'rgba(3,105,161,.12)', col:'#0369a1' },
  'College & Coaching': { svg:'<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>', bg:'rgba(91,75,138,.12)', col:'#5b4b8a' },
  'Insurance (Annual)': { svg:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>', bg:'rgba(4,120,87,.12)', col:'#047857' },
  'School Fees (Annual)': { svg:'<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>', bg:'rgba(3,105,161,.12)', col:'#0369a1' },
  'Annual Bills & Tax': { svg:'<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  'Festivals & Birthdays': { svg:'<path d="M20 12v10H4V12M2 7h20v5H2zM12 22V7M12 7H7.5a2.5 2.5 0 010-5C11 2 12 7 12 7zM12 7h4.5a2.5 2.5 0 000-5C13 2 12 7 12 7z"/>', bg:'rgba(180,83,9,.13)', col:'#b45309' },
  'Loans & EMIs': { svg:'<path d="M3 21h18M3 10h18M5 6l7-3 7 3M4 10v11M20 10v11M8 14v3M12 14v3M16 14v3"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  'Recurring Deposits': { svg:'<path d="M19 5c-1.5 0-2.8 1.4-3 2-3.5-1.5-11-.3-11 5 0 1.8 0 3 2 4.5V20h4v-2h3v2h4v-4c1-.5 1.7-1 2-2h2v-4h-2c0-1-.5-1.5-1-2V5z"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  'Savings & Investments': { svg:'<path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  'Debt Prepayment': { svg:'<polyline points="23 18 13.5 8.5 8.5 13.5 1 6"/><polyline points="17 18 23 18 23 12"/>', bg:'rgba(180,83,9,.13)', col:'#b45309' },
  Savings: { svg:'<path d="M19 5c-1.5 0-2.8 1.4-3 2-3.5-1.5-11-.3-11 5 0 1.8 0 3 2 4.5V20h4v-2h3v2h4v-4c1-.5 1.7-1 2-2h2v-4h-2c0-1-.5-1.5-1-2V5z"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  Transfer: { svg:'<path d="M17 1l4 4-4 4M3 11V9a4 4 0 014-4h14M7 23l-4-4 4-4M21 13v2a4 4 0 01-4 4H3"/>', bg:'rgba(100,116,139,.13)', col:'#64748b' },
  Reconciliation: { svg:'<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11"/>', bg:'rgba(100,116,139,.14)', col:'#475569' }
};
const CAT_ICON_LIST = {
  utensils:  { lbl:'Food & Dining', svg:'<path d="M3 2v7c0 1.1.9 2 2 2h4a2 2 0 002-2V2M7 2v20M21 15V2a5 5 0 00-5 5v6c0 1.1.9 2 2 2h3v7"/>', bg:'rgba(180,123,30,.14)', col:'#b47b1e' },
  coffee:    { lbl:'Coffee / Tea', svg:'<path d="M18 8h1a4 4 0 010 8h-1M2 8h16v9a4 4 0 01-4 4H6a4 4 0 01-4-4V8zM6 1v3M10 1v3M14 1v3"/>', bg:'rgba(146,64,14,.12)', col:'#92400e' },
  car:       { lbl:'Car / Fuel', svg:'<path d="M14 16H9m10 0h3v-3.15a1 1 0 00-.84-.99L16 11l-2.7-3.6a1 1 0 00-.8-.4H5.24a2 2 0 00-1.8 1.1l-.8 1.63A6 6 0 002 12.42V16h2"/><circle cx="6.5" cy="16.5" r="2.5"/><circle cx="16.5" cy="16.5" r="2.5"/>', bg:'rgba(15,76,58,.12)', col:'#0f4c3a' },
  bike:      { lbl:'Bike / Commute', svg:'<circle cx="5.5" cy="17.5" r="3.5"/><circle cx="18.5" cy="17.5" r="3.5"/><path d="M15 6h-3l-2 6h6l2.5 5.5M5.5 17.5L10 12"/>', bg:'rgba(15,118,110,.12)', col:'#0f766e' },
  fuel:      { lbl:'Petrol / Diesel', svg:'<path d="M3 22V6a2 2 0 012-2h8a2 2 0 012 2v16M3 22h12M6 8h6v4H6zM15 10h2a2 2 0 012 2v5a1.5 1.5 0 003 0v-7l-3-3"/>', bg:'rgba(217,119,6,.13)', col:'#b45309' },
  wrench:    { lbl:'Maintenance', svg:'<path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  zap:       { lbl:'Electricity / Bills', svg:'<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>', bg:'rgba(3,105,161,.12)', col:'#0369a1' },
  phone:     { lbl:'Mobile / Recharge', svg:'<rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/>', bg:'rgba(2,132,199,.12)', col:'#0284c7' },
  wifi:      { lbl:'Internet / WiFi', svg:'<path d="M5 12.55a11 11 0 0114.08 0M1.42 9a16 16 0 0121.16 0M8.53 16.11a6 6 0 016.95 0M12 20h.01"/>', bg:'rgba(79,70,229,.12)', col:'#4f46e5' },
  droplet:   { lbl:'Water Bill', svg:'<path d="M12 2.69l5.66 5.66a8 8 0 11-11.31 0z"/>', bg:'rgba(14,165,233,.13)', col:'#0284c7' },
  flame:     { lbl:'Cooking Gas', svg:'<path d="M8.5 14.5A2.5 2.5 0 0011 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 11-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 002.5 2.5z"/>', bg:'rgba(234,88,12,.13)', col:'#c2410c' },
  home:      { lbl:'Home / Rent', svg:'<path d="M3 10l9-7 9 7v10a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>', bg:'rgba(15,76,58,.12)', col:'#0f4c3a' },
  bag:       { lbl:'Shopping', svg:'<path d="M6 2L3 6v14a2 2 0 002 2h14a2 2 0 002-2V6l-3-4zM3 6h18M16 10a4 4 0 01-8 0"/>', bg:'rgba(159,18,57,.11)', col:'#9f1239' },
  heart:     { lbl:'Health / Wellness', svg:'<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>', bg:'rgba(190,18,60,.11)', col:'#be123c' },
  medkit:    { lbl:'Medical / Pharmacy', svg:'<rect x="3" y="7" width="18" height="14" rx="2"/><path d="M8 7V5a2 2 0 012-2h4a2 2 0 012 2v2M12 11v6M9 14h6"/>', bg:'rgba(225,29,72,.12)', col:'#be123c' },
  shield:    { lbl:'Insurance', svg:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>', bg:'rgba(4,120,87,.12)', col:'#047857' },
  bank:      { lbl:'Loans / EMIs', svg:'<path d="M3 21h18M3 10h18M5 6l7-3 7 3M4 10v11M20 10v11M8 14v3M12 14v3M16 14v3"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  trending:  { lbl:'SIP / Mutual Fund', svg:'<polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/>', bg:'rgba(4,120,87,.13)', col:'#047857' },
  piggy:     { lbl:'Reserve / RD', svg:'<path d="M19 5c-1.5 0-2.8 1.4-3 2-3.5-1.5-11-.3-11 5 0 1.8 0 3 2 4.5V20h4v-2h3v2h4v-4c1-.5 1.7-1 2-2h2v-4h-2c0-1-.5-1.5-1-2V5z"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  coins:     { lbl:'PPF / SSY / APY', svg:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/>', bg:'rgba(180,123,30,.14)', col:'#b47b1e' },
  wallet:    { lbl:'Emergency / Cash', svg:'<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M16 12h2"/>', bg:'rgba(15,76,58,.12)', col:'#0f4c3a' },
  baby:      { lbl:'Kids / Baby', svg:'<circle cx="12" cy="12" r="9"/><path d="M9 10h.01M15 10h.01M9.5 15a3.5 3.5 0 005 0"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  users:     { lbl:'Family / Parents', svg:'<path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75"/>', bg:'rgba(91,75,138,.12)', col:'#5b4b8a' },
  book:      { lbl:'Education', svg:'<path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>', bg:'rgba(3,105,161,.12)', col:'#0369a1' },
  plane:     { lbl:'Travel', svg:'<path d="M17.8 19.2L16 11l3.5-3.5C21 6 21.5 4 21 3c-1-.5-3 0-4.5 1.5L13 8 4.8 6.2c-.5-.1-.9.1-1.1.5l-.3.5c-.2.5-.1 1 .3 1.3L9 12l-2 3H4l-1 1 3 2 2 3 1-1v-3l3-2 3.5 5.3c.3.4.8.5 1.3.3l.5-.2c.4-.3.6-.7.5-1.2z"/>', bg:'rgba(2,132,199,.12)', col:'#0284c7' },
  film:      { lbl:'Entertainment', svg:'<rect x="2" y="2" width="20" height="20" rx="2.18"/><path d="M7 2v20M17 2v20M2 12h20"/>', bg:'rgba(91,75,138,.12)', col:'#5b4b8a' },
  gift:      { lbl:'Festivals / Gifts', svg:'<path d="M20 12v10H4V12M2 7h20v5H2zM12 22V7"/>', bg:'rgba(180,83,9,.13)', col:'#b45309' },
  dumbbell:  { lbl:'Fitness / Gym', svg:'<path d="M6.5 6.5L17.5 17.5M3 10l4-4M17 14l4-4M5 12l-2-2M21 12l-2-2"/>', bg:'rgba(13,148,136,.12)', col:'#0d9488' },
  laptop:    { lbl:'Tech / Gadgets', svg:'<rect x="3" y="4" width="18" height="12" rx="2"/><line x1="2" y1="20" x2="22" y2="20"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  doc:       { lbl:'Tax / Annual', svg:'<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/>', bg:'rgba(71,85,105,.13)', col:'#475569' },
  briefcase: { lbl:'Work / Business', svg:'<rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 7V5a2 2 0 00-2-2h-4a2 2 0 00-2 2v2"/>', bg:'rgba(30,58,95,.12)', col:'#1e3a5f' },
  tag:       { lbl:'Other', svg:'<path d="M20.59 13.41l-7.17 7.17a2 2 0 01-2.83 0L2 12V2h10l8.59 8.59a2 2 0 010 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>', bg:'rgba(100,116,139,.13)', col:'#64748b' }
};
const MS = ['January','February','March','April','May','June','July','August','September','October','November','December'];
const MSH = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const PALETTE = ['#0f4c3a','#b47b1e','#047857','#1e3a5f','#9f1239','#0369a1','#6d4c41','#475569','#0d9488','#b45309'];
// Refined matte metallic card tones so bright red/amber is reserved strictly for utilization & overdue meaning
const CC_GRADS = [
  'linear-gradient(135deg,#1c2128 0%,#2d333b 60%,#3b434d 100%)',
  'linear-gradient(135deg,#1f2937 0%,#334155 60%,#475569 100%)',
  'linear-gradient(135deg,#24211e 0%,#3a3530 65%,#4d463f 100%)',
  'linear-gradient(135deg,#1e293b 0%,#2b3a4a 60%,#3d5066 100%)'
];

const ICONS = {
  edit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6"/></svg>`,
  copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>`
};

/* ---------- 1. PURE CALENDAR DATE ENGINE ---------- */
const DateUtil = {
  today() { const d = new Date(); return this.fmt(d.getFullYear(), d.getMonth() + 1, d.getDate()); },
  fmt(y, m, d) { return `${y}-${String(m).padStart(2,'0')}-${String(d).padStart(2,'0')}`; },
  add(iso, delta) { const [y,m,d] = iso.split('-').map(Number); const dt = new Date(Date.UTC(y, m - 1, d + delta)); return this.fmt(dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate()); },
  dim(y, m0) { return new Date(Date.UTC(y, m0 + 1, 0)).getUTCDate(); },
  pretty(iso) { if (!iso) return '-'; const [y,m,d] = iso.split('-').map(Number); return `${d} ${MSH[m-1]}`; },
  dow(iso) { const [y,m,d] = iso.split('-').map(Number); return new Date(Date.UTC(y, m-1, d)).getUTCDay(); },
  diffDays(a, b) { const p = s => { const [y,m,d] = s.split('-').map(Number); return Date.UTC(y, m-1, d); }; return Math.round((p(b) - p(a)) / 864e5); }
};

/* ---------- 2. STORE ---------- */
let IS_GAS = (typeof google !== 'undefined' && google.script && google.script.run);
const BASE_SUBS = {
  Income: ['Salary','Bonus','Refund','Dividend','Other'],
  Bills: ['Rent','Electricity','Internet','Mobile','Gas'],
  Food: ['Groceries','Dining','Snacks','Coffee/Tea'],
  Transport: ['Fuel','Cab/Auto','Service'],
  Shopping: ['Clothing','Electronics','Household','Impulse'],
  Health: ['Medical','Pharmacy','Fitness'],
  Entertainment: ['Movies','OTT','Outing','Travel'],
  'Festivals & Birthdays': ['Diwali','Sankranti','Birthday Gift','Celebration'],
  'Loans & EMIs': [],
  Home: ['Maintenance','Maid / Cook','Society Fee','Repairs','Water'],
  Savings: ['Postal RD','Emergency Fund','Mutual Fund','Gold','FD'],
  Investments: ['SIP / Mutual Fund','PPF','SSY (Sukanya)','APY','NPS','Stocks','Gold / SGB'],
  Reserve: ['Mobile Reserve','Bike Maintenance Reserve','Car Maintenance Reserve','Annual Service','Medical Buffer','Emergency Repair'],
  Transfer: ['Account Transfer','CC Bill Settlement']
};

const Store = {
  KEY: 'paisapal_v29_os',
  PREF_KEY: 'paisapal_ui_prefs',
  userEmail: '',
  webAppUrl: '',
  suggestedName: '',
  accountChooserUrl() {
    const target = this.webAppUrl || (typeof location !== 'undefined' ? location.href : '');
    return target ? `https://accounts.google.com/AccountChooser?continue=${encodeURIComponent(target)}` : '#';
  },
  data: null,
  rev: 0,
  year: new Date().getFullYear(),
  month: new Date().getMonth(),
  undoItem: null,

  loadPrefs() {
    try { return JSON.parse(localStorage.getItem(this.PREF_KEY) || '{}') || {}; } catch { return {}; }
  },
  savePrefs(patch) {
    const next = { ...this.loadPrefs(), ...patch };
    try { localStorage.setItem(this.PREF_KEY, JSON.stringify(next)); } catch {}
    return next;
  },
  primaryBank() {
    const b = (this.data && this.data.accounts || []).find(a => a.type !== 'cash');
    return b ? b.id : ((this.data && this.data.accounts && this.data.accounts[0]) ? this.data.accounts[0].id : '');
  },
  cardNameByIdx(i) {
    const cs = (this.data && this.data.creditCards) || [];
    return cs.length ? cs[i % cs.length].name : this.primaryBank();
  },

  defaults() {
    return {
      schema: 6,
      accounts: [
        { id:'HDFC SB', name:'HDFC SB', type:'savings', opening:50000, color:'#2563eb' },
        { id:'SBI SB', name:'SBI SB', type:'savings', opening:25000, color:'#059669' },
        { id:'Postal SB', name:'Postal SB', type:'savings', opening:15000, color:'#4f46e5' },
        { id:'Cash', name:'Cash', type:'cash', opening:4000, color:'#d97706' }
      ],
      creditCards: [
        { name:'HDFC CC', dueDay:7, limit:200000, openingDue:0, color:'#e11d48' },
        { name:'SBI CC', dueDay:25, limit:150000, openingDue:0, color:'#0284c7' },
        { name:'ICICI CC', dueDay:12, limit:120000, openingDue:0, color:'#d97706' },
        { name:'RBL CC', dueDay:28, limit:80000, openingDue:0, color:'#7c3aed' }
      ],
      budgets: [
        { category:'Bills', cls:'Need', amount:22000, isPreset:true, presetSub:'Rent', presetVia:'HDFC SB' },
        { category:'Food', cls:'Need', amount:12000, isPreset:false, presetSub:'', presetVia:'HDFC CC' },
        { category:'Transport', cls:'Need', amount:4500, isPreset:false, presetSub:'', presetVia:'SBI CC' },
        { category:'Health', cls:'Need', amount:2500, isPreset:false, presetSub:'', presetVia:'HDFC SB' },
        { category:'Shopping', cls:'Want', amount:4000, isPreset:false, presetSub:'', presetVia:'ICICI CC' },
        { category:'Entertainment', cls:'Want', amount:3000, isPreset:false, presetSub:'', presetVia:'HDFC CC' }
      ],
      events: [
        { id:'EV1', name:'Diwali & Puja', month:10, amount:18000 },
        { id:'EV2', name:'Sankranti / Pongal', month:0, amount:8000 },
        { id:'EV3', name:'Family Birthdays', month:5, amount:10000 }
      ],
      loans: [
        { id:'L1', name:'Vehicle Loan', principal:180000, emi:4850, tenure:36, basePaid:14, dueDay:10, via:'HDFC SB' }
      ],
      rds: [
        { id:'RD1', name:'Postal RD', amount:10000, tenure:60, basePaid:12, via:'HDFC SB', to:'Postal SB' }
      ],
      goals: [],
      customSubs: {},
      transactions: [],
      settings: { defaultSalaryDay:7, cycleOverrides:{}, monthlyBudgetCap:0, cfMode:'categories', cfTargets:['Shopping'], theme:'light', privacy:false, sbCollapsed:false }
    };
  },
  blankState() {
    const prefs = this.loadPrefs();
    return {
      schema: 7,
      accounts: [],
      creditCards: [],
      budgets: [],
      events: [],
      loans: [],
      rds: [],
      goals: [],
      customSubs: {},
      transactions: [],
      ignoredGmailIds: [],
      pendingGmail: [],
      rules: [],
      settings: {
        userName: '',
        onboardingDone: false,
        defaultSalaryDay: 7,
        cycleOverrides: {},
        monthlyBudgetCap: 0,
        monthlyIncomeTarget: 0,
        cfMode: 'off',
        cfTargets: [],
        sysBudgetMeta: {},
        transferTemplates: {},
        catViaMap: {},
        theme: (prefs.theme || (this.data && this.data.settings && this.data.settings.theme) || 'light'),
        palette: prefs.palette || 'forest',
        expMode: prefs.expMode || 'simple',
        privacy: !!prefs.privacy,
        density: prefs.density || 'comfortable',
        sbCollapsed: false
      }
    };
  },
  sheetUrl: '',
  _saveTimer: null,
  _savePending: false,
  _saving: false,
  _savedCbs: [],
  hydrate(raw, useBlank = false) {
    let parsed = null;
    if (raw) {
      try { parsed = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { parsed = null; }
    }
    this.data = parsed ? parsed : (useBlank ? this.blankState() : this.defaults());
    if (!this.data.settings) this.data.settings = this.blankState().settings;
    if (!this.data.settings.catViaMap) this.data.settings.catViaMap = {};
    if (typeof this.data.settings.userName !== 'string') this.data.settings.userName = '';
    if (typeof this.data.settings.onboardingDone !== 'boolean') this.data.settings.onboardingDone = (this.data.transactions && this.data.transactions.length > 0) || (this.data.accounts && this.data.accounts.length > 0);
    if (!Array.isArray(this.data.accounts)) this.data.accounts = [];
    if (!Array.isArray(this.data.creditCards)) this.data.creditCards = [];
    if (!Array.isArray(this.data.budgets)) this.data.budgets = [];
    if (!Array.isArray(this.data.events)) this.data.events = [];
    if (!Array.isArray(this.data.loans)) this.data.loans = [];
    if (!Array.isArray(this.data.rds)) this.data.rds = [];
    if (!Array.isArray(this.data.goals)) this.data.goals = [];
    if (!Array.isArray(this.data.transactions)) this.data.transactions = [];
    if (!Array.isArray(this.data.ignoredGmailIds)) this.data.ignoredGmailIds = [];
    if (!Array.isArray(this.data.pendingGmail)) this.data.pendingGmail = [];
    if (!Array.isArray(this.data.rules)) this.data.rules = [];
    if (!this.data.customSubs) this.data.customSubs = {};
    if (typeof this.data._rev === 'number') this.rev = this.data._rev;
    // Apply per-device UI preferences without triggering unnecessary Drive writes
    const prefs = this.loadPrefs();
    if (prefs.theme === 'dark' || prefs.theme === 'light') this.data.settings.theme = prefs.theme;
    if (['forest','sapphire','copper','plum'].includes(prefs.palette)) this.data.settings.palette = prefs.palette;
    else this.data.settings.palette = 'forest';
    if (prefs.expMode === 'simple' || prefs.expMode === 'advanced') this.data.settings.expMode = prefs.expMode;
    else if (!this.data.settings.expMode) this.data.settings.expMode = 'simple';
    if (typeof prefs.privacy === 'boolean') this.data.settings.privacy = prefs.privacy;
    if (prefs.density === 'compact' || prefs.density === 'comfortable') this.data.settings.density = prefs.density;
  },
  applyServerMeta(res) {
    this.userEmail = (res && res.userEmail) || this.userEmail || '';
    this.webAppUrl = (res && res.webAppUrl) || this.webAppUrl || '';
    this.suggestedName = (res && res.suggestedName) || this.suggestedName || '';
    if (el('s-uemail')) el('s-uemail').textContent = this.userEmail || 'Local Workspace';
    const showSwitch = IS_GAS && (!!this.webAppUrl || (typeof WebAuth !== 'undefined' && WebAuth.isCloud()));
    const chUrl = (showSwitch && this.webAppUrl && !(typeof WebAuth !== 'undefined' && WebAuth.isCloud())) ? this.accountChooserUrl() : '#';
    if (el('s-switch-acc')) { el('s-switch-acc').href = chUrl; el('s-switch-acc').style.display = showSwitch ? 'inline' : 'none'; }
    if (el('s-signout-btn')) el('s-signout-btn').style.display = (typeof WebAuth !== 'undefined' && WebAuth.isCloud()) ? 'inline' : 'none';
    if (el('pin-switch-acc')) { el('pin-switch-acc').href = chUrl; el('pin-switch-acc').style.display = showSwitch ? 'inline' : 'none'; }
    if (res && typeof res.pinEnabled === 'boolean') PinLock.setMeta(res.pinEnabled, Number(res.pinLen) || 0);
  },
  applyAutoName(isNewUser) {
    if (!this.data || !this.data.settings) return;
    const cur = (this.data.settings.userName || '').trim();
    if (!cur && this.suggestedName) {
      this.data.settings.userName = this.suggestedName;
      if (isNewUser) this.save(true);
    }
  },
  load(onReady) {
    if (IS_GAS) {
      UI.setSyncStatus('Syncing...', 'saving');
      google.script.run
        .withSuccessHandler(res => {
          this.applyServerMeta(res);
          if (res && res.locked) {
            // Do NOT hydrate or expose any financial data while server-locked!
            this.data = this.blankState();
            UI.applyAppearance();
            UI.setSyncStatus('Locked', '');
            PinLock.showLock(res.waitSec || 0, () => { if (onReady) onReady(true); });
            return;
          }
          this.sheetUrl = (res && res.sheetUrl) || '';
          this.rev = (res && Number(res.rev)) || 0;
          const isNewUser = !(res && res.stateJson);
          // Start brand-new users on a clean blank ledger (no fake balances)
          this.hydrate(res ? res.stateJson : null, isNewUser);
          this.applyAutoName(isNewUser);
          if (isNewUser) this.save(true);
          UI.setSyncStatus('Synced', 'ok');
          if (PinLock.enabled) localStorage.removeItem(this.KEY);
          if (onReady) onReady(true);
        })
        .withFailureHandler(err => {
          UI.setSyncStatus('Sync Error', 'err');
          UI.toast('Drive sync error: ' + err.message, 'err');
          // Never wipe live in-memory data (e.g. PIN mode where localStorage cache is cleared!)
          const hasLive = this.data && (this.data.transactions.length || this.data.accounts.length || this.data.budgets.length);
          if (!hasLive) this.hydrate(localStorage.getItem(this.KEY), true);
          if (onReady) onReady(false, err);
        })
        .loadAppState();
    } else {
      UI.setSyncStatus('Local', '');
      const prefs = this.loadPrefs();
      if (prefs.localPinHash && prefs.localPinSalt) {
        PinLock.setMeta(true, Number(prefs.localPinLen) || 4);
        this.data = this.blankState();
        UI.applyAppearance();
        PinLock.showLock(0, () => {
          const raw = ['paisapal_v29_os','paisapal_v28_os','paisapal_v27_os','paisapal_v26_os','paisapal_v25_os','paisapal_v24_os','paisapal_v23_os','paisapal_v22_os','paisapal_v21_os','paisapal_v20_os','paisapal_v19_os','paisapal_v18_os','paisapal_v17_os','paisapal_v16_os','paisapal_v15_os','paisapal_v14_os','paisapal_v13_os','paisapal_v12_os','paisapal_v11_os','paisapal_v10_os','paisapal_v9_os','paisapal_v8_os','paisapal_v7_os','paisapal_v6_os','paisapal_v5_os']
            .map(k => localStorage.getItem(k)).find(Boolean) || null;
          this.hydrate(raw, false);
          if (onReady) onReady();
        });
        return;
      }
      const raw = ['paisapal_v29_os','paisapal_v28_os','paisapal_v27_os','paisapal_v26_os','paisapal_v25_os','paisapal_v24_os','paisapal_v23_os','paisapal_v22_os','paisapal_v21_os','paisapal_v20_os','paisapal_v19_os','paisapal_v18_os','paisapal_v17_os','paisapal_v16_os','paisapal_v15_os','paisapal_v14_os','paisapal_v13_os','paisapal_v12_os','paisapal_v11_os','paisapal_v10_os','paisapal_v9_os','paisapal_v8_os','paisapal_v7_os','paisapal_v6_os','paisapal_v5_os']
        .map(k => localStorage.getItem(k)).find(Boolean) || null;
      this.hydrate(raw, false);
      if (onReady) onReady();
    }
  },
  cancelPendingSave() {
    clearTimeout(this._saveTimer);
    this._saveTimer = null;
    this._savePending = false;
  },
  flush() {
    if (IS_GAS && this._savePending && !this._saving) {
      this.cancelPendingSave();
      this._pushNow(JSON.stringify(this.data), false);
    }
  },
  _pushNow(json, force, onSaved = null) {
    this._saving = true;
    UI.setSyncStatus('Saving...', 'saving');
    google.script.run
      .withSuccessHandler(res => {
        this._saving = false;
        if (res && res.conflict) {
          UI.setSyncStatus('Conflict', 'err');
          this.rev = Number(res.serverRev) || this.rev;
          UI.confirm('Sync Conflict Detected', 'Newer changes exist in Google Drive (from another device or Gmail sync). Reload latest Drive data?').then(ok => {
            if (ok && res.serverStateJson) {
              this.hydrate(res.serverStateJson, true);
              localStorage.setItem(this.KEY, JSON.stringify(this.data));
              App.render();
              UI.setSyncStatus('Synced', 'ok');
              UI.toast('Loaded latest data from Drive');
            }
          });
          return;
        }
        if (res && res.ok === false) {
          UI.setSyncStatus('Sync Error', 'err');
          UI.toast('Save failed: ' + (res.message || res.error || 'Unknown error'), 'err');
          return;
        }
        if (res && typeof res.rev === 'number') {
          this.rev = res.rev;
          if (this.data) this.data._rev = res.rev;
        }
        UI.setSyncStatus('Saved', 'ok');
        if (typeof onSaved === 'function') onSaved();
        if (this._savedCbs.length) {
          const cbs = this._savedCbs.splice(0);
          cbs.forEach(fn => { try { fn(); } catch (_) {} });
        }
        if (this._savePending) {
          this._savePending = false;
          this._pushNow(JSON.stringify(this.data), false);
        }
      })
      .withFailureHandler(err => {
        this._saving = false;
        UI.setSyncStatus('Sync Error', 'err');
        UI.toast('Save failed: ' + err.message, 'err');
      })
      .saveAppState(json, this.rev, !!force);
  },
  save(immediate = false, force = false, onSaved = null) {
    const json = JSON.stringify(this.data);
    // Avoid keeping unencrypted financial JSON in localStorage while GAS PIN lock is enabled
    if (IS_GAS && typeof PinLock !== 'undefined' && PinLock.enabled) {
      localStorage.removeItem(this.KEY);
    } else {
      localStorage.setItem(this.KEY, json);
    }
    if (IS_GAS) {
      UI.setSyncStatus('Saving...', 'saving');
      if (this._saving && !force) {
        this._savePending = true;
        if (typeof onSaved === 'function') this._savedCbs.push(onSaved);
        return;
      }
      clearTimeout(this._saveTimer);
      if (immediate) {
        this._savePending = false;
        this._pushNow(json, force, onSaved);
      } else {
        this._savePending = true;
        this._saveTimer = setTimeout(() => {
          this._savePending = false;
          this._pushNow(JSON.stringify(this.data), false, onSaved);
        }, 450);
      }
    } else if (typeof onSaved === 'function') {
      onSaved();
    }
  }
};

/* ---------- 3. LEDGER ENGINE ---------- */
const Ledger = {
  cycleKey(y, m) { return `${y}-${String(m + 1).padStart(2,'0')}`; },
  cycle(y, m) {
    const ov = Store.data.settings.cycleOverrides[this.cycleKey(y, m)];
    if (ov && ov.start && ov.end) return ov;
    const sd = Math.min(28, Math.max(1, Number(Store.data.settings.defaultSalaryDay) || 7));
    const start = DateUtil.fmt(y, m + 1, Math.min(sd, DateUtil.dim(y, m)));
    const ny = m === 11 ? y + 1 : y, nm = m === 11 ? 0 : m + 1;
    const end = DateUtil.add(DateUtil.fmt(ny, nm + 1, Math.min(sd, DateUtil.dim(ny, nm))), -1);
    return { start, end };
  },
  cycleTxns(y, m) { const { start, end } = this.cycle(y, m); return Store.data.transactions.filter(t => t.date >= start && t.date <= end); },
  balancesUpTo(endISO) {
    const bank = {}, cc = {};
    Store.data.accounts.forEach(a => bank[a.id] = Number(a.opening) || 0);
    Store.data.creditCards.forEach(c => cc[c.name] = Number(c.openingDue) || 0);
    Store.data.transactions.filter(t => !endISO || t.date <= endISO).forEach(t => {
      const a = Number(t.amount) || 0;
      if (t.type === 'Income') { if (bank[t.via] !== undefined) bank[t.via] += a; }
      else if (t.type === 'Expense') {
        if (bank[t.via] !== undefined) bank[t.via] -= a;
        else if (cc[t.via] !== undefined) cc[t.via] += a;
      } else {
        if (bank[t.via] !== undefined) bank[t.via] -= a;
        else if (cc[t.via] !== undefined) cc[t.via] += a;
        if (t.to && bank[t.to] !== undefined) bank[t.to] += a;
        else if (t.to && cc[t.to] !== undefined) cc[t.to] -= a; // preserve credit/overpayment balance
      }
    });
    return { bank, cc };
  },
  loansCatName() {
    return (Store.data && Store.data.settings && Store.data.settings.sysBudgetMeta && Store.data.settings.sysBudgetMeta.loans && Store.data.settings.sysBudgetMeta.loans.category) || 'Loans & EMIs';
  },
  isLoansCat(cat) {
    return cat === 'Loans & EMIs' || cat === this.loansCatName();
  },
  isLoanActiveInCycle(loan, y, m) {
    if (!loan || !loan.startMonth || !/^\d{4}-\d{2}$/.test(loan.startMonth)) return true;
    const { end } = this.cycle(y, m);
    const cycYM = end.slice(0, 7);
    return cycYM >= loan.startMonth;
  },
  fmtStartMonth(ym) {
    if (!ym || !/^\d{4}-\d{2}$/.test(ym)) return '';
    const [yy, mm] = ym.split('-').map(Number);
    return `${MSH[(mm - 1) || 0]} ${yy}`;
  },
  loanStats(loan) {
    const norm = s => String(s || '').trim().toLowerCase();
    const lName = norm(loan.name);
    const emiAmt = Number(loan.emi) || 0;
    const tol = Math.max(5, emiAmt * 0.15);
    const linked = Store.data.transactions.filter(t => {
      if (t.loanId && t.loanId === loan.id && (t.type === 'Expense' || t.type === 'Transfer')) return true;
      const subN = norm(t.subCategory);
      if (!lName || subN !== lName) return false;
      if (t.type === 'Expense' && this.isLoansCat(t.category)) return true;
      if ((t.type === 'Expense' || t.type === 'Transfer') && emiAmt > 0 && Math.abs((Number(t.amount) || 0) - emiAmt) <= tol) return true;
      return false;
    });
    const distinctMonths = new Set(linked.map(t => (t.date || '').slice(0, 7)).filter(Boolean)).size;
    const paidMonths = Math.min(loan.tenure, (Number(loan.basePaid) || 0) + distinctMonths);
    const remMonths = Math.max(0, loan.tenure - paidMonths);
    const { start, end } = this.cycle(Store.year, Store.month);
    return { paidMonths, remMonths, remPayable: remMonths * loan.emi, paidThisCycle: linked.some(t => t.date >= start && t.date <= end) };
  },
  rdStats(rd) {
    const norm = s => String(s || '').trim().toLowerCase();
    const rName = norm(rd.name);
    const rAmt = Number(rd.amount) || 0;
    const tol = Math.max(5, rAmt * 0.15);
    const linked = Store.data.transactions.filter(t => {
      if (t.rdId && t.rdId === rd.id && (t.type === 'Savings' || t.type === 'Transfer')) return true;
      const subN = norm(t.subCategory);
      if (!rName || subN !== rName) return false;
      if (t.type === 'Savings') return true;
      if (t.type === 'Transfer' && rAmt > 0 && Math.abs((Number(t.amount) || 0) - rAmt) <= tol) return true;
      return false;
    });
    const distinctMonths = new Set(linked.map(t => (t.date || '').slice(0, 7)).filter(Boolean)).size;
    const paidMonths = Math.min(rd.tenure, (Number(rd.basePaid) || 0) + distinctMonths);
    const remMonths = Math.max(0, rd.tenure - paidMonths);
    const deposited = (Number(rd.basePaid) || 0) * (Number(rd.amount) || 0) + linked.reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const { start, end } = this.cycle(Store.year, Store.month);
    return { paidMonths, remMonths, deposited, target: rd.tenure * rd.amount, paidThisCycle: linked.some(t => t.date >= start && t.date <= end) };
  },
  /**
   * 3-Way Savings Classification (v52):
   * - Savings & Investments (isReserve === false) -> Wealth Savings (counts in Savings KPI & Savings Rate)
   * - Reserve (isReserve === true, Reserve RDs, or Reserve budget category) -> Planned Expense (counts in Expenses, NOT Wealth Savings)
   */
  isReserveTxn(t) {
    if (!t || t.type !== 'Savings') return false;
    if (t.isReserve) return true;
    const catN = String(t.category || '').trim().toLowerCase();
    if (catN === 'reserve') return true;
    if (Store.data && Array.isArray(Store.data.budgets) && Store.data.budgets.some(b => b.isSavings && b.isReserve && String(b.category || '').trim().toLowerCase() === catN)) return true;
    if (Store.data && Array.isArray(Store.data.rds)) {
      const subN = String(t.subCategory || '').trim().toLowerCase();
      const hitRD = Store.data.rds.find(r => (t.rdId && t.rdId === r.id) || (subN && subN === String(r.name || '').trim().toLowerCase()));
      if (hitRD && hitRD.isReserve) return true;
    }
    return false;
  },
  festivalMonthly() { return Math.round(Store.data.events.reduce((s, e) => s + (Number(e.amount) || 0), 0) / 12); },
  /**
   * Resolves a card/loan dueDay inside the selected salary cycle window
   * (handles cycles spanning two calendar months, e.g. 7 Dec – 6 Jan).
   */
  dueDateInCycle(dueDay, y, m) {
    const { start, end } = this.cycle(y, m);
    const dd = Math.min(31, Math.max(1, Number(dueDay) || 1));
    const cand1 = DateUtil.fmt(y, m + 1, Math.min(dd, DateUtil.dim(y, m)));
    if (cand1 >= start && cand1 <= end) return cand1;
    const ny = m === 11 ? y + 1 : y, nm = m === 11 ? 0 : m + 1;
    const cand2 = DateUtil.fmt(ny, nm + 1, Math.min(dd, DateUtil.dim(ny, nm)));
    if (cand2 >= start && cand2 <= end) return cand2;
    return cand1;
  },
  /**
   * Computes billed statement due vs unbilled current spend for a Credit Card
   * based on its statementDay (defaults to 15; clamps safely to month-end).
   */
  ccStatementSplit(card, endISO) {
    const { cc } = this.balancesUpTo(endISO);
    const total = cc[card.name] || 0;
    if (total <= 0) return { total, billed: 0, unbilled: 0, stmtDate: '' };
    const stDay = Math.min(31, Math.max(1, Number(card.statementDay) || 15));
    const td = DateUtil.today();
    const refISO = td <= endISO ? td : endISO;
    const [ry, rm, rd] = refISO.split('-').map(Number);
    let sy = ry, sm = rm - 1;
    const effCurSt = Math.min(stDay, DateUtil.dim(ry, rm - 1));
    if (rd < effCurSt) { sm--; if (sm < 0) { sm = 11; sy--; } }
    const stmtDate = DateUtil.fmt(sy, sm + 1, Math.min(stDay, DateUtil.dim(sy, sm)));
    const unbilled = Store.data.transactions
      .filter(t => t.type === 'Expense' && t.via === card.name && t.date > stmtDate && t.date <= endISO)
      .reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const postRefunds = Store.data.transactions
      .filter(t => t.type === 'Transfer' && t.to === card.name && t.subCategory !== 'CC Bill Settlement' && t.date > stmtDate && t.date <= endISO)
      .reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const netUnbilled = Math.max(0, unbilled - postRefunds);
    const billed = Math.max(0, total - netUnbilled);
    return { total, billed, unbilled: Math.min(total, netUnbilled), stmtDate };
  },
  /**
   * Matches a logged transaction against a fixed preset budget using ±15% tolerance.
   */
  isPresetPaid(tx, b) {
    const norm = s => String(s || '').trim().toLowerCase();
    const target = Number(b.amount) || 0;
    const tol = Math.max(1, target * 0.15);
    const bc = norm(b.category), ps = norm(b.presetSub);
    const inCat = tx.filter(t => (t.type === 'Expense' || t.type === 'Savings') && norm(t.category) === bc);
    const matches = ps ? inCat.filter(t => norm(t.subCategory) === ps) : inCat;
    if (matches.some(t => Math.abs((Number(t.amount) || 0) - target) <= tol)) return true;
    const subSum = matches.reduce((s, t) => s + (Number(t.amount) || 0), 0);
    if (target > 0 && subSum >= target * 0.85) return true;
    // Also treat preset as paid when the entire category's budget is already spent (prevents stale presetSub mismatches)
    const catSum = inCat.reduce((s, t) => s + (Number(t.amount) || 0), 0);
    return target > 0 && catSum >= target * 0.85;
  },
  /**
   * Single source of truth for real dated dues inside the selected salary cycle (v55):
   * - Billed Credit Cards (with unpaid billed balance & due date in cycle or overdue)
   * - Active Loans / EMIs (unpaid & due date strictly inside cycle [start, end])
   * - Active RDs (unpaid inside current/active cycle)
   * Fixed Preset budget lines are intentionally excluded (they live on the Budget page).
   */
  cycleDues(y, m) {
    const { start, end } = this.cycle(y, m);
    const td = DateUtil.today();
    if (end < td) return { ccDues:[], loanDues:[], rdDues:[], billedCCDue:0, upcomingFixed:0, totalDues:0, dueCount:0, start, end };
    const isCur = (td >= start && td <= end);
    const ccDues = [];
    Store.data.creditCards.forEach(c => {
      const sp = this.ccStatementSplit(c, end);
      if (sp.billed <= 0) return;
      const dueISO = this.dueDateInCycle(c.dueDay, y, m);
      const inWin = dueISO >= start && dueISO <= end;
      const over = isCur && td > dueISO;
      if (inWin || over || dueISO < start) ccDues.push({ card: c, sp, dueISO, over });
    });
    const loanDues = [];
    Store.data.loans.forEach(l => {
      if (!this.isLoanActiveInCycle(l, y, m)) return;
      const st = this.loanStats(l);
      if (st.remMonths <= 0 || st.paidThisCycle) return;
      const dueISO = this.dueDateInCycle(l.dueDay || 10, y, m);
      if (dueISO >= start && dueISO <= end) loanDues.push({ loan: l, st, dueISO, over: isCur && td > dueISO });
    });
    const rdDues = [];
    if (isCur) {
      Store.data.rds.forEach(r => {
        const st = this.rdStats(r);
        if (st.remMonths <= 0 || st.paidThisCycle) return;
        rdDues.push({ rd: r, st });
      });
    }
    const billedCCDue = ccDues.reduce((s, x) => s + x.sp.billed, 0);
    const upcomingFixed = loanDues.reduce((s, x) => s + (Number(x.loan.emi) || 0), 0)
      + rdDues.reduce((s, x) => s + (Number(x.rd.amount) || 0), 0);
    return { ccDues, loanDues, rdDues, billedCCDue, upcomingFixed, totalDues: billedCCDue + upcomingFixed, dueCount: ccDues.length + loanDues.length + rdDues.length, start, end };
  },
  upcomingFixedTotal(y, m) {
    return this.cycleDues(y, m).upcomingFixed;
  },
  /**
   * Computes 3-month rolling median per category across active cycles
   * (includes ₹0 months inside active history so one-time spikes don't skew budgets).
   */
  medianHistoryBudgets(trimPct = 10) {
    const activeCycles = [];
    for (let k = 1; k <= 3; k++) {
      let y = Store.year, m = Store.month - k;
      while (m < 0) { m += 12; y--; }
      const allTx = this.cycleTxns(y, m);
      if (!allTx.length) continue;
      const byCat = {};
      allTx.filter(t => t.type === 'Expense' && !this.isLoansCat(t.category) && t.category !== 'Reconciliation')
        .forEach(t => { byCat[t.category] = (byCat[t.category] || 0) + (Number(t.amount) || 0); });
      activeCycles.push(byCat);
    }
    const trim = Math.max(0, Math.min(40, Number(trimPct) || 0));
    const med = arr => {
      const s = [...arr].sort((a, b) => a - b);
      const mid = Math.floor(s.length / 2);
      return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
    };
    const curMap = {};
    Store.data.budgets.forEach(b => curMap[b.category] = b.amount);
    return Store.data.budgets.filter(b => !b.isPreset).map(b => {
      const arr = activeCycles.map(c => c[b.category] || 0);
      const hasSpend = arr.some(v => v > 0);
      const mVal = hasSpend ? Math.round(med(arr)) : b.amount;
      const proposed = b.cls === 'Want' && hasSpend ? Math.round(mVal * (1 - trim / 100)) : mVal;
      return { category: b.category, cls: b.cls, current: curMap[b.category] || 0, median: mVal, proposed, months: arr.filter(v => v > 0).length };
    });
  },
  carryForward(y, m) {
    if (Store.data.settings.cfMode === 'off') return 0;
    const py = m === 0 ? y - 1 : y, pm = m === 0 ? 11 : m - 1;
    const ptx = this.cycleTxns(py, pm);
    if (!ptx.length) return 0;
    const inc = ptx.filter(t => t.type === 'Income').reduce((s, t) => s + t.amount, 0);
    if (inc <= 0) return 0;
    const exp = ptx.filter(t => t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve).reduce((s, t) => s + t.amount, 0);
    const sav = ptx.filter(t => t.type === 'Savings').reduce((s, t) => s + t.amount, 0);
    return Math.round(inc - exp - sav);
  },
  sweepSurplus(y, m) {
    const py = m === 0 ? y - 1 : y, pm = m === 0 ? 11 : m - 1;
    const ptx = this.cycleTxns(py, pm).filter(t => t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve);
    if (!ptx.length) return 0;
    const pCat = {};
    ptx.forEach(t => { const k = String(t.category || '').trim().toLowerCase(); pCat[k] = (pCat[k] || 0) + (Number(t.amount) || 0); });
    return Math.round(Store.data.budgets
      .filter(b => b.rollover === 'sweep' && pCat[String(b.category || '').trim().toLowerCase()] !== undefined)
      .reduce((s, b) => s + Math.max(0, (Number(b.amount) || 0) - pCat[String(b.category || '').trim().toLowerCase()]), 0));
  },
  effectiveBudgets(y, m) {
    const list = Store.data.budgets.map((b, idx) => ({ ...b, idx, system:false, rawRollover: b.rollover || '', rollover: b.rollover || 'reset' }));
    const sysMap = (Store.data.settings && Store.data.settings.sysBudgetMeta) || {};
    const makeSysRow = (sysKey, defaultCat, defaultCls, defaultRoll, sourceSubs, opts = {}) => {
      const meta = sysMap[sysKey] || {};
      const extraSubs = Array.isArray(meta.extraSubs) ? meta.extraSubs.filter(s => s && s.name).map(s => ({ name: s.name, amount: Number(s.amount) || 0 })) : [];
      const subs = [...sourceSubs, ...extraSubs];
      const autoAmt = subs.reduce((s, x) => s + (Number(x.amount) || 0), 0);
      const hasAmtOverride = meta.amount !== undefined && meta.amount !== null && meta.amount !== '';
      const amount = hasAmtOverride ? Math.max(0, Number(meta.amount) || 0) : autoAmt;
      if (autoAmt <= 0 && !hasAmtOverride && !extraSubs.length) return;
      const rollVal = (meta.rollover !== undefined && meta.rollover !== '') ? meta.rollover : defaultRoll;
      list.push({
        category: meta.category || defaultCat,
        defaultCategory: defaultCat,
        cls: meta.cls || defaultCls,
        icon: meta.icon || '',
        amount,
        autoAmt,
        isPreset: !!opts.isPreset,
        isSavings: !!opts.isSavings,
        isReserve: !!opts.isReserve,
        system: true,
        sysKey,
        isCustomized: Object.keys(meta).length > 0,
        rawRollover: rollVal,
        rollover: rollVal,
        subs
      });
    };

    const activeLoans = Store.data.loans.filter(l => this.isLoanActiveInCycle(l, y, m) && this.loanStats(l).remMonths > 0);
    makeSysRow('loans', 'Loans & EMIs', 'Need', 'reset',
      activeLoans.map(l => ({ name: l.name, amount: Number(l.emi) || 0, refType: 'loan', refId: l.id })),
      { isPreset: true });

    // Include active Wealth RDs (!isReserve) under Recurring Deposits — Reserve RDs go to Planned Reserves!
    const activeWealthRDs = Store.data.rds.filter(r => !r.isReserve && this.rdStats(r).remMonths > 0);
    makeSysRow('rds', 'Recurring Deposits', 'Need', 'reset',
      activeWealthRDs.map(r => ({ name: r.name, amount: Number(r.amount) || 0, refType: 'rd', refId: r.id, rdId: r.id })),
      { isPreset: true, isSavings: true });

    const activeReserveRDs = Store.data.rds.filter(r => !!r.isReserve && this.rdStats(r).remMonths > 0);
    if (activeReserveRDs.length) {
      makeSysRow('res_rds', 'Planned Reserve RDs', 'Need', 'rollover',
        activeReserveRDs.map(r => ({ name: r.name, amount: Number(r.amount) || 0, refType: 'rd', refId: r.id, rdId: r.id })),
        { isPreset: true, isSavings: true, isReserve: true });
    }

    // Surface non-RD Savings (wealth) & non-RD Reserves (expense) separately, skipping user-created isSavings budgets!
    const customSavNames = new Set(Store.data.budgets.filter(b => b.isSavings).map(b => String(b.category || '').trim().toLowerCase()));
    const cycSavTx = this.cycleTxns(y, m).filter(t => t.type === 'Savings');
    const otherSavMap = {}, resOtherMap = {};
    cycSavTx.forEach(t => {
      if (customSavNames.has(String(t.category || '').trim().toLowerCase())) return;
      const hitRD = Store.data.rds.find(r => (t.rdId && t.rdId === r.id) || (t.subCategory && t.subCategory.trim().toLowerCase() === String(r.name || '').trim().toLowerCase()));
      if (!hitRD) {
        const lbl = (t.subCategory || (this.isReserveTxn(t) ? 'Other Reserve' : 'Other Savings')).trim();
        if (this.isReserveTxn(t)) resOtherMap[lbl] = (resOtherMap[lbl] || 0) + (Number(t.amount) || 0);
        else otherSavMap[lbl] = (otherSavMap[lbl] || 0) + (Number(t.amount) || 0);
      }
    });
    const otherSavEntries = Object.entries(otherSavMap).filter(([, v]) => v > 0);
    if (otherSavEntries.length) {
      makeSysRow('other_sav', 'Savings & Investments', 'Need', 'reset',
        otherSavEntries.map(([name, amount]) => ({ name, amount: Math.round(amount) })),
        { isPreset: false, isSavings: true, isReserve: false });
    }
    const resOtherEntries = Object.entries(resOtherMap).filter(([, v]) => v > 0);
    if (resOtherEntries.length) {
      makeSysRow('res_other', 'Reserves', 'Need', 'rollover',
        resOtherEntries.map(([name, amount]) => ({ name, amount: Math.round(amount) })),
        { isPreset: false, isSavings: true, isReserve: true });
    }

    // Group annual sinking funds properly by kind — Insurance NEVER shows under Festivals!
    const evGroups = [
      { sysKey:'ev_insurance', category:'Insurance (Annual)', cls:'Need', filter: e => (e.kind || '') === 'Insurance' },
      { sysKey:'ev_school', category:'School Fees (Annual)', cls:'Need', filter: e => (e.kind || '') === 'School' },
      { sysKey:'ev_tax', category:'Annual Bills & Tax', cls:'Need', filter: e => ['Tax','Service'].includes(e.kind || '') },
      { sysKey:'ev_festival', category:'Festivals & Birthdays', cls:'Want', filter: e => !['Insurance','School','Tax','Service'].includes(e.kind || '') }
    ];
    evGroups.forEach(g => {
      const items = Store.data.events.filter(g.filter);
      makeSysRow(g.sysKey, g.category, g.cls, 'rollover',
        items.map(e => ({ name: e.name, amount: Math.round((Number(e.amount) || 0) / 12), refType: 'event', refId: e.id })));
    });

    // Gather up to 3 prior cycles for cumulative per-category rollover
    const priorCats = [];
    for (let k = 1; k <= 3; k++) {
      let py = y, pm = m - k;
      while (pm < 0) { pm += 12; py--; }
      const ptx = this.cycleTxns(py, pm).filter(t => t.type === 'Expense' && t.category !== 'Reconciliation');
      const map = {};
      ptx.forEach(t => { map[t.category] = (map[t.category] || 0) + (Number(t.amount) || 0); });
      priorCats.push({ active: ptx.length > 0, map });
    }

    const cf = this.carryForward(y, m), mode = Store.data.settings.cfMode, targets = Store.data.settings.cfTargets || [];
    // Divide global CF ONLY across eligible checked targets (exclude explicit reset/sweep/rollover)
    const eligibleTargets = targets.filter(cat => {
      const b = list.find(x => x.category === cat);
      return b && !b.system && b.rawRollover !== 'reset' && b.rawRollover !== 'sweep' && b.rawRollover !== 'rollover';
    });
    const share = (mode === 'categories' && eligibleTargets.length) ? Math.round(cf / eligibleTargets.length) : 0;
    return list.map(b => {
      let cfAdj = 0;
      if (b.rawRollover === 'rollover' && !b.system) {
        // Cumulative rollover starting from the oldest cycle (within last 3) where this category had activity
        let oldestIdx = -1;
        for (let k = priorCats.length - 1; k >= 0; k--) {
          if (priorCats[k].active && priorCats[k].map[b.category] !== undefined) { oldestIdx = k; break; }
        }
        if (oldestIdx >= 0) {
          for (let k = 0; k <= oldestIdx; k++) {
            if (priorCats[k].active) cfAdj += Math.round((Number(b.amount) || 0) - (priorCats[k].map[b.category] || 0));
          }
        }
      } else if (b.rawRollover === 'reset' || b.rawRollover === 'sweep') {
        cfAdj = 0;
      } else if (mode === 'categories' && eligibleTargets.includes(b.category)) {
        cfAdj = share;
      }
      return { ...b, cfAdj, eff: Math.max(0, b.amount + cfAdj) };
    });
  }
};

/* ---------- 4. ANALYTICS ENGINE ---------- */
const Analytics = {
  inspect(y, m) {
    const tx = Ledger.cycleTxns(y, m);
    const inc = tx.filter(t => t.type === 'Income').reduce((s, t) => s + t.amount, 0);
    const sav = tx.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t)).reduce((s, t) => s + t.amount, 0);
    const resSav = tx.filter(t => t.type === 'Savings' && Ledger.isReserveTxn(t)).reduce((s, t) => s + t.amount, 0);
    const exps = tx.filter(t => t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve);
    const totExp = exps.reduce((s, t) => s + t.amount, 0) + resSav;
    const bList = Ledger.effectiveBudgets(y, m);
    const clsMap = {}; bList.forEach(b => clsMap[b.category] = b.cls);

    let needs = 0, wants = 0, microCnt = 0, microAmt = 0, wknd = 0;
    const catTot = {}, subCatTot = {}, catTotNorm = {}, subCatTotNorm = {};
    const loanCatCanon = Ledger.loansCatName();
    exps.forEach(t => {
      const catRaw = String(t.category || '').trim();
      const catKey = (catRaw === 'Loans & EMIs' && loanCatCanon !== 'Loans & EMIs') ? loanCatCanon : catRaw;
      const catN = catKey.toLowerCase();
      const subN = String(t.subCategory || '').trim().toLowerCase();
      const isWant = (clsMap[catKey] === 'Want') || ['Dining','Coffee/Tea','Snacks','Impulse'].includes(t.subCategory);
      if (isWant) wants += t.amount; else needs += t.amount;
      catTot[catKey] = (catTot[catKey] || 0) + t.amount;
      catTotNorm[catN] = (catTotNorm[catN] || 0) + t.amount;
      if (subN) {
        const sk = `${catKey}|${subN}`, skN = `${catN}|${subN}`;
        subCatTot[sk] = (subCatTot[sk] || 0) + t.amount;
        subCatTotNorm[skN] = (subCatTotNorm[skN] || 0) + t.amount;
      }
      if (t.amount <= 500) { microCnt++; microAmt += t.amount; }
      const d = DateUtil.dow(t.date); if (d === 0 || d === 6) wknd += t.amount;
    });

    const { start, end } = Ledger.cycle(y, m);
    const totalDays = Math.max(1, DateUtil.diffDays(start, end) + 1);
    const td = DateUtil.today();
    const elapsed = td < start ? 1 : td > end ? totalDays : Math.max(1, DateUtil.diffDays(start, td) + 1);
    const remDays = Math.max(1, totalDays - elapsed + 1);

    const py = m === 0 ? y - 1 : y, pm = m === 0 ? 11 : m - 1;
    const prevTx = Ledger.cycleTxns(py, pm);
    const prevExp = prevTx.filter(t => (t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve) || (t.type === 'Savings' && Ledger.isReserveTxn(t))).reduce((s, t) => s + t.amount, 0);
    const expDelta = prevExp > 0 ? Math.round((totExp - prevExp) / prevExp * 100) : null;

    const flags = [];
    const { cc } = Ledger.balancesUpTo(end);
    bList.forEach(b => {
      const sp = catTotNorm[String(b.category || '').trim().toLowerCase()] || 0;
      if (!b.isSavings && b.eff > 0 && sp > b.eff) flags.push({ sev:'high', title:`Over Budget: ${b.category} (+${UI.mask(UI.inr(sp - b.eff))})`, desc:`Spent ${UI.mask(UI.inr(sp))} against ${UI.mask(UI.inr(b.eff))} limit.` });
      else if (!b.isSavings && !b.isPreset && b.eff > 0 && elapsed <= Math.ceil(totalDays / 2) && sp / b.eff >= 0.80) {
        flags.push({ sev:'warn', title:`Fast Burn: ${b.category} (${Math.round(sp/b.eff*100)}%)`, desc:`Hit ${Math.round(sp/b.eff*100)}% of limit by Day ${elapsed}/${totalDays}.` });
      }
    });
    // Large single purchase alert (>= ₹5,000 or >= 10% of cap)
    const cap = Number(Store.data.settings.monthlyBudgetCap) || 0;
    const largeThresh = Math.max(5000, Math.round(cap * 0.10));
    const big = exps.filter(t => t.amount >= largeThresh && !Ledger.isLoansCat(t.category) && !(bList.find(b => b.category === t.category && b.isPreset))).sort((a,b) => b.amount - a.amount)[0];
    if (big) flags.push({ sev:'warn', title:`Large Spend: ${UI.mask(UI.inr(big.amount))}`, desc:`${big.category}${big.subCategory?' · '+big.subCategory:''} on ${DateUtil.pretty(big.date)} (${big.via}).` });
    // CC Utilization > 30% credit score guardrail
    Store.data.creditCards.forEach(c => {
      const due = Math.max(0, cc[c.name] || 0);
      if (c.limit > 0 && due / c.limit > 0.30) {
        flags.push({ sev: due / c.limit > 0.70 ? 'high' : 'warn', title:`${c.name} Utilization at ${Math.round(due/c.limit*100)}%`, desc:`Keep below 30% (${UI.mask(UI.inr(Math.round(c.limit*0.30)))}) before statement day for best credit score.` });
      }
    });
    // Subscription / Bill price-hike detector (>= 5% MoM on same subCategory in Bills/Entertainment)
    const prevSub = {};
    prevTx.filter(t => t.type === 'Expense' && ['Bills','Entertainment'].includes(t.category) && t.subCategory).forEach(t => prevSub[`${t.category}|${t.subCategory}`] = (prevSub[`${t.category}|${t.subCategory}`] || 0) + t.amount);
    exps.filter(t => ['Bills','Entertainment'].includes(t.category) && t.subCategory).forEach(t => {
      const pk = `${t.category}|${t.subCategory}`, pv = prevSub[pk];
      if (pv > 0 && t.amount > pv * 1.05 && t.amount - pv >= 20) {
        flags.push({ sev:'warn', title:`Price Hike: ${t.subCategory}`, desc:`Up from ${UI.mask(UI.inr(pv))} to ${UI.mask(UI.inr(t.amount))} (+${Math.round((t.amount-pv)/pv*100)}%).` });
      }
    });
    if (inc > 0 && wants / inc > 0.30) flags.push({ sev:'high', title:`Discretionary Spend at ${Math.round(wants/inc*100)}%`, desc:`Wants total ${UI.mask(UI.inr(wants))} (recommended ≤30% of income).` });
    if (microCnt >= 5 && microAmt >= 1500) flags.push({ sev:'warn', title:`Micro-Spend Drain: ${UI.mask(UI.inr(microAmt))}`, desc:`${microCnt} small purchases (≤₹500) accumulated this cycle.` });
    if (totExp > 0 && wknd / totExp > 0.45) flags.push({ sev:'warn', title:`Weekend Splurge (${Math.round(wknd/totExp*100)}%)`, desc:`${UI.mask(UI.inr(wknd))} spent on Saturdays & Sundays.` });
    if (!flags.length) flags.push({ sev:'good', title:'Disciplined Cashflow', desc:'All categories within limits and healthy discretionary ratio.' });

    return { tx, inc, sav, resSav, totExp, needs, wants, microCnt, microAmt, wknd, flags, catTot, subCatTot, bList, totalDays, elapsed, remDays, expDelta };
  }
};

/* ---------- 5. COLUMN HEADER FILTER POPOVER (Transactions) ---------- */
const ColFilter = {
  state: { type:'', cat:'', via:'' },
  open(e, col) {
    e.stopPropagation();
    const pop = el('colPop');
    const rect = e.currentTarget.getBoundingClientRect();
    let opts = [];
    if (col === 'type') opts = ['Expense','Income','Savings','Transfer'];
    else if (col === 'cat') opts = [...new Set([...Object.keys(BASE_SUBS), ...Store.data.budgets.map(b => b.category), ...Store.data.transactions.map(t => t.category)])].filter(Boolean);
    else if (col === 'via') opts = [...Store.data.accounts.map(a => a.id), ...Store.data.creditCards.map(c => c.name)];

    const cur = this.state[col];
    pop.innerHTML = `<div class="col-pop-item ${!cur?'sel':''}" onclick="ColFilter.pick(${escJs(col)},'')"><span>All</span>${!cur?'<span>&#10003;</span>':''}</div>` +
      opts.map(o => `<div class="col-pop-item ${cur===o?'sel':''}" onclick="ColFilter.pick(${escJs(col)},${escJs(o)})"><span>${esc(o)}</span>${cur===o?'<span>&#10003;</span>':''}</div>`).join('');

    UI.closeMenus('colPop');
    UI.placeFixedPop(pop, rect, 'left');
    pop.classList.add('open');
  },
  pick(col, val) {
    this.state[col] = val;
    el('colPop').classList.remove('open');
    Views.txnPage = 1;
    Views.transactions();
  },
  reset() { this.state = { type:'', cat:'', via:'' }; el('f-q').value = ''; Views.txnPage = 1; Views.transactions(); },
  openQuickCat(e, txnId) {
    e.stopPropagation();
    const t = Store.data.transactions.find(x => x.id === txnId); if (!t) return;
    const pop = el('colPop');
    const rect = e.currentTarget.getBoundingClientRect();
    const cats = [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Transfer'].includes(c))])];
    pop.innerHTML = cats.map(c => `<div class="col-pop-item ${t.category===c?'sel':''}" onclick="ColFilter.setQuickCat(${escJs(txnId)},${escJs(c)})"><span>${esc(c)}</span>${t.category===c?'<span>&#10003;</span>':''}</div>`).join('');
    UI.closeMenus('colPop');
    UI.placeFixedPop(pop, rect, 'left');
    pop.classList.add('open');
  },
  setQuickCat(txnId, newCat) {
    const t = Store.data.transactions.find(x => x.id === txnId); if (!t) return;
    t.category = newCat;
    el('colPop').classList.remove('open');
    Store.save(); App.render(); UI.toast(`Moved to ${newCat}`);
  }
};

/* ---------- 6. UI, CHARTS & ROUTER ---------- */
const UI = {
  charts: {},
  _confirmResolve: null,
  dismissedConfirm: {},
  inr(n) {
    if (n == null || isNaN(n)) return '₹0';
    const neg = n < 0, a = Math.abs(Math.round(n * 100) / 100), [ip, dp] = a.toFixed(2).split('.');
    const f = ip.length > 3 ? ip.slice(0,-3).replace(/\B(?=(\d{2})+(?!\d))/g,',') + ',' + ip.slice(-3) : ip;
    return (neg ? '-₹' : '₹') + (dp === '00' ? f : f + '.' + dp);
  },
  mask(str) { return Store.data && Store.data.settings.privacy ? '₹••••' : str; },
  greeting() {
    const h = new Date().getHours();
    const sal = (h >= 5 && h < 12) ? 'Good morning' : (h >= 12 && h < 17) ? 'Good afternoon' : (h >= 17 && h < 21) ? 'Good evening' : 'Welcome back';
    const name = Store.data && Store.data.settings && Store.data.settings.userName ? Store.data.settings.userName.trim() : '';
    return name ? `${sal}, ${name}` : sal;
  },
  isKpiHidden(k) {
    if (Store.data && Store.data.settings.privacy) return true;
    const h = Store.loadPrefs().hiddenKpis;
    return Array.isArray(h) && h.includes(k);
  },
  maskKpi(k, str) { return this.isKpiHidden(k) ? '₹••••' : str; },
  syncKpiEyes() {
    const eyeOpen = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    const eyeOff = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
    ['safe','exp','sav','dues'].forEach(k => {
      const btn = el('eye-' + k);
      if (btn) btn.innerHTML = this.isKpiHidden(k) ? eyeOff : eyeOpen;
    });
  },
  bgtOpen: {},
  toggleBgtOpen(cat) {
    this.bgtOpen[cat] = !this.bgtOpen[cat];
    Views.budget();
  },
  toggleAllBgtSubs() {
    const withSubs = Ledger.effectiveBudgets(Store.year, Store.month).filter(b => b.subs && b.subs.length);
    const anyClosed = withSubs.some(b => !this.bgtOpen[b.category]);
    withSubs.forEach(b => { this.bgtOpen[b.category] = anyClosed; });
    Views.budget();
  },
  setBgtSort(val) {
    Store.savePrefs({ bgtSort: val || 'default' });
    Views.budget();
  },
  catBadge(cat) {
    const bObj = Store.data && Array.isArray(Store.data.budgets) ? Store.data.budgets.find(x => x.category === cat && x.icon) : null;
    let sysIcon = '', sysDef = '';
    const sysMap = (Store.data && Store.data.settings && Store.data.settings.sysBudgetMeta) || {};
    const sysDefaults = {
      loans:'Loans & EMIs', rds:'Recurring Deposits', res_rds:'Planned Reserve RDs', other_sav:'Savings & Investments', res_other:'Reserves',
      ev_insurance:'Insurance (Annual)', ev_school:'School Fees (Annual)',
      ev_tax:'Annual Bills & Tax', ev_festival:'Festivals & Birthdays'
    };
    for (const [k, defName] of Object.entries(sysDefaults)) {
      const sm = sysMap[k];
      if ((sm && sm.category === cat) || defName === cat) {
        if (sm && sm.icon) sysIcon = sm.icon;
        sysDef = defName;
        break;
      }
    }
    const m = (bObj && CAT_ICON_LIST[bObj.icon]) || (sysIcon && CAT_ICON_LIST[sysIcon]) || CAT_META[cat] || (sysDef && CAT_META[sysDef]) || { svg:'<circle cx="12" cy="12" r="4"/>', bg:'var(--surface-2)', col:'var(--muted)' };
    return `<span class="cat-ico" style="background:${m.bg};color:${m.col}" aria-hidden="true"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">${m.svg}</svg></span>`;
  },
  fmtNoteWithTags(note) {
    if (!note) return '—';
    return esc(note).replace(/#([A-Za-z0-9_]+)/g, (_, tag) =>
      `<button type="button" class="tag-chip" onclick="event.stopPropagation();Router.go('transactions');setTimeout(()=>{el('f-q').value=${escJs('#'+tag)};Views.txnPage=1;Views.transactions();},40)">#${esc(tag)}</button>`
    );
  },
  setSyncStatus(txt, state = '') {
    if (el('envTxt')) el('envTxt').textContent = state === 'ok' ? 'Saved to Drive' : txt;
    if (el('tbSyncTxt')) el('tbSyncTxt').textContent = txt;
    if (el('tbSync')) el('tbSync').className = 'tb-sync' + (state ? ' ' + state : '');
  },
  applyAppearance() {
    const isDark = Store.data && Store.data.settings.theme === 'dark';
    const pal = (Store.data && Store.data.settings.palette) || 'forest';
    const mode = (Store.data && Store.data.settings.expMode) || 'simple';
    document.documentElement.setAttribute('data-theme', isDark ? 'dark' : '');
    document.documentElement.setAttribute('data-palette', pal);
    document.body.setAttribute('data-mode', mode);
  },
  brandColors() {
    const cs = getComputedStyle(document.documentElement);
    return {
      accent: cs.getPropertyValue('--accent').trim() || '#0f4c3a',
      gold: cs.getPropertyValue('--gold').trim() || '#b47b1e',
      emerald: cs.getPropertyValue('--emerald').trim() || '#047857',
      rose: cs.getPropertyValue('--rose').trim() || '#be123c'
    };
  },
  syncPrivacyIcon() {
    const on = !!(Store.data && Store.data.settings.privacy);
    const btn = el('privToggleBtn'), ic = el('privEyeIcon');
    if (btn) btn.classList.toggle('active', on);
    if (ic) {
      ic.innerHTML = on
        ? '<path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>'
        : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>';
    }
  },
  toast(msg, kind = 'ok', allowUndo = false) {
    el('toast-msg').textContent = msg;
    el('toast-undo').style.display = allowUndo ? 'inline-block' : 'none';
    const t = el('toast'); t.className = `toast ${kind} show`;
    clearTimeout(t._t); t._t = setTimeout(() => { t.classList.remove('show'); if (allowUndo) { Store.undoItem = null; Store.undoChildren = []; } }, allowUndo ? 5500 : 2800);
  },
  confirm(title, msg) {
    return new Promise(res => { this._confirmResolve = res; el('cf-title').textContent = title; el('cf-msg').textContent = msg; el('m-confirm').classList.add('open'); });
  },
  resolveConfirm(ans) { el('m-confirm').classList.remove('open'); if (this._confirmResolve) { this._confirmResolve(ans); this._confirmResolve = null; } },
  setSidebarExpanded(exp) { el('sidebar').classList.toggle('expanded', exp); el('shell').classList.toggle('expanded', exp); },
  onSidebarClick(e) { e.stopPropagation(); if (!e.target.closest('.nav-btn') && !e.target.closest('.sb-btn')) { this.setSidebarExpanded(!el('sidebar').classList.contains('expanded')); } },
  toggleMobile(open) { el('sidebar').classList.toggle('open', open); el('backdrop').classList.toggle('open', open); },
  toggleSheet(force) {
    const s = el('mobSheet'), o = el('sheetOv');
    const willOpen = force !== undefined ? force : !s.classList.contains('open');
    s.classList.toggle('open', willOpen); o.classList.toggle('open', willOpen);
    if (willOpen && Store.data) {
      el('sh-dark').checked = Store.data.settings.theme === 'dark';
      el('sh-priv').checked = !!Store.data.settings.privacy;
      if (el('sh-lock-row')) el('sh-lock-row').style.display = (typeof PinLock !== 'undefined' && PinLock.enabled) ? 'flex' : 'none';
    }
  },
  closeMenus(exceptId = '') {
    ['colPop', 'cfMenu', 'txnMoreMenu', 'bgtMoreMenu', 'periodPop'].forEach(id => {
      if (id !== exceptId && el(id)) el(id).classList.remove('open');
    });
  },
  _ppYear: 0,
  togglePeriodPop(btnEl) {
    const pop = el('periodPop');
    if (!pop) return;
    const willOpen = !pop.classList.contains('open');
    this.closeMenus();
    if (!willOpen) return;
    this._ppYear = Store.year;
    this.renderPeriodPop();
    this.placeFixedPop(pop, btnEl.getBoundingClientRect(), 'right');
  },
  renderPeriodPop() {
    const pop = el('periodPop'); if (!pop) return;
    const today = new Date();
    pop.innerHTML = `
      <div class="pp-yr">
        <button type="button" onclick="UI._ppYear--;UI.renderPeriodPop()" aria-label="Previous year">&lsaquo;</button>
        <span>${this._ppYear}</span>
        <button type="button" onclick="UI._ppYear++;UI.renderPeriodPop()" aria-label="Next year">&rsaquo;</button>
      </div>
      <div class="pp-grid">${MSH.map((m, i) => `<button type="button" class="pp-m ${this._ppYear===Store.year&&i===Store.month?'sel':''}" onclick="UI.pickPeriod(${this._ppYear},${i})">${m}</button>`).join('')}</div>
      <div style="display:flex;justify-content:flex-end;margin-top:8px">
        <button type="button" class="btn btn-ghost btn-xs" onclick="UI.pickPeriod(${today.getFullYear()},${today.getMonth()})">Today</button>
      </div>`;
  },
  pickPeriod(y, m) {
    Store.year = y; Store.month = m;
    if (el('yearSel')) {
      if (![...el('yearSel').options].some(o => Number(o.value) === y)) {
        const opt = document.createElement('option'); opt.value = y; opt.textContent = `'${String(y).slice(-2)}`;
        el('yearSel').appendChild(opt);
      }
      el('yearSel').value = y;
    }
    if (el('monthSel')) el('monthSel').value = m;
    if (el('periodLbl')) el('periodLbl').textContent = `${MSH[m]} '${String(y).slice(-2)}`;
    if (el('periodPop')) el('periodPop').classList.remove('open');
    Views.txnPage = 1; App.render();
  },
  placeFixedPop(pop, rect, align = 'right') {
    if (!pop || !rect) return;
    const pad = 8, vw = window.innerWidth, vh = window.innerHeight;
    pop.style.right = 'auto';
    pop.style.visibility = 'hidden';
    pop.classList.add('open');
    const w = pop.offsetWidth || 200;
    const h = pop.offsetHeight || 180;
    let left = align === 'right' ? (rect.right - w) : rect.left;
    if (left + w > vw - pad) left = vw - w - pad;
    if (left < pad) left = pad;
    let top = rect.bottom + 6;
    if (top + h > vh - pad && rect.top - h - 6 >= pad) top = rect.top - h - 6;
    else if (top + h > vh - pad) top = Math.max(pad, vh - h - pad);
    pop.style.left = Math.round(left) + 'px';
    pop.style.top = Math.round(top) + 'px';
    pop.style.visibility = '';
  },
  toggleDrop(menuId, anchorEl, align = 'right') {
    const pop = el(menuId);
    if (!pop) return;
    const willOpen = !pop.classList.contains('open');
    this.closeMenus();
    if (willOpen && anchorEl) this.placeFixedPop(pop, anchorEl.getBoundingClientRect(), align);
  },
  toggleCFMenu(e) {
    e.stopPropagation();
    this.toggleDrop('cfMenu', e.currentTarget || el('cfBtn'), 'right');
  },
  syncCCDots() { const s = el('dash-cc'); if (!s) return; const w = s.firstElementChild ? s.firstElementChild.offsetWidth + 10 : 200; const idx = Math.round(s.scrollLeft / w); document.querySelectorAll('#cc-dots .cc-dot').forEach((d, i) => d.classList.toggle('active', i === idx)); },
  chart(id, cfg) {
    if (typeof Chart === 'undefined') return;
    if (this.charts[id]) this.charts[id].destroy();
    const c = el(id); if (!c) return;
    const isDark = Store.data.settings.theme === 'dark';
    const isPriv = !!Store.data.settings.privacy;
    const gridCol = isDark ? 'rgba(255,255,255,.06)' : 'rgba(15,23,42,.06)';
    const txtCol = isDark ? '#94a3b8' : '#64748b';
    const borderCol = isDark ? '#111827' : '#ffffff';
    cfg.options = cfg.options || {};
    cfg.options.plugins = cfg.options.plugins || {};
    if (cfg.options.plugins.legend) {
      cfg.options.plugins.legend.labels = { ...(cfg.options.plugins.legend.labels || {}), color: txtCol };
    }
    cfg.options.plugins.tooltip = {
      backgroundColor: isDark ? '#1e293b' : '#0f172a',
      titleColor: '#f8fafc',
      bodyColor: '#e2e8f0',
      borderColor: isDark ? '#334155' : 'transparent',
      borderWidth: isDark ? 1 : 0,
      ...(cfg.options.plugins.tooltip || {}),
      callbacks: {
        ...((cfg.options.plugins.tooltip && cfg.options.plugins.tooltip.callbacks) || {}),
        label: ctx => {
          const v = ctx.parsed && typeof ctx.parsed === 'object'
            ? (cfg.options.indexAxis === 'y' ? ctx.parsed.x : ctx.parsed.y)
            : ctx.parsed;
          const lbl = ctx.dataset.label || ctx.label || '';
          const valStr = isPriv ? '₹••••' : UI.inr(v);
          return lbl ? `${lbl}: ${valStr}` : valStr;
        }
      }
    };
    if (cfg.type === 'doughnut' && cfg.data && Array.isArray(cfg.data.datasets)) {
      cfg.data.datasets.forEach(ds => { ds.borderColor = borderCol; });
    }
    if (cfg.options.scales) {
      Object.entries(cfg.options.scales).forEach(([axis, s]) => {
        s.grid = { ...(s.grid || {}), color: gridCol };
        const isValAxis = cfg.options.indexAxis === 'y' ? axis === 'x' : axis === 'y';
        s.ticks = {
          ...(s.ticks || {}),
          color: txtCol,
          ...(isPriv && isValAxis ? { callback: () => '•••' } : {})
        };
      });
    }
    this.charts[id] = new Chart(c.getContext('2d'), cfg);
  }
};

const Router = {
  current: 'dashboard',
  go(view, opts = null) {
    this.current = view;
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    el('view-' + view).classList.add('active');
    document.querySelectorAll('.nav-btn[data-view], .mob-nav-btn[data-view], .sheet-tile[data-view]').forEach(b => b.classList.toggle('active', b.dataset.view === view));
    if (el('mobMoreBtn')) el('mobMoreBtn').classList.toggle('active', ['analytics','accounts','goals'].includes(view));
    if (view === 'dashboard') {
      el('pageTitle').innerHTML = `<span class="tb-brand"><svg class="logo-mark" viewBox="0 0 64 64" width="26" height="26" xmlns="http://www.w3.org/2000/svg"><rect class="lm-bg" width="64" height="64" rx="18"/><path class="lm-shield" d="M32 10l18 6.5v14.8c0 11.4-7.6 19.3-18 22.7-10.4-3.4-18-11.3-18-22.7V16.5L32 10z" fill="none" stroke="#e0ab4f" stroke-width="3.2" stroke-linejoin="round"/><path d="M23 23h18M23 29.5h18M23 36l12.5 10.5M23 36h5.5a6.5 6.5 0 000-13" fill="none" stroke="#f8fafc" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/></svg><span>PaisaPal</span></span>`;
    } else {
      el('pageTitle').textContent = view.charAt(0).toUpperCase() + view.slice(1);
    }
    if (view === 'transactions' && opts) {
      ColFilter.state = { type: opts.type || '', cat: opts.cat || '', via: opts.via || '' };
      Views.txnPage = 1;
    }
    UI.toggleMobile(false);
    const ms = el('mainScroll'); if (ms) ms.scrollTop = 0;
    App.render();
  }
};

/* ---------- 6b. FINANCIAL GOALS & SAVINGS CHALLENGES ENGINE (v1.59) ---------- */
const GoalsEngine = {
  PRESETS: [
    {
      id: 'daily_1_30',
      name: '₹1 Daily Ladder',
      badge: '30 Days',
      unit: 'Day',
      tag: 'Starter',
      desc: 'Save ₹1 on Day 1, ₹2 on Day 2 … ₹30 on Day 30. Easy habit builder.',
      isReserve: false,
      makeItems: () => Array.from({ length: 30 }, (_, i) => i + 1)
    },
    {
      id: 'chai_21_50',
      name: '21-Day Chai / Impulse Saver',
      badge: '21 Days',
      unit: 'Day',
      tag: 'Habit',
      desc: 'Save ₹50 every day you skip coffee, snacks, or impulse delivery.',
      isReserve: false,
      makeItems: () => Array.from({ length: 21 }, () => 50)
    },
    {
      id: 'flat_50_30',
      name: '₹50 Daily Streak',
      badge: '30 Days',
      unit: 'Day',
      tag: 'Consistent',
      desc: 'Simple flat ₹50 every day for 30 days — zero mental math.',
      isReserve: false,
      makeItems: () => Array.from({ length: 30 }, () => 50)
    },
    {
      id: 'rev_300_30',
      name: 'Reverse Salary-First Ladder',
      badge: '30 Days',
      unit: 'Day',
      tag: 'Smart',
      desc: 'Save ₹300 on Day 1 when salary arrives, easing down to ₹10 on Day 30.',
      isReserve: false,
      makeItems: () => Array.from({ length: 30 }, (_, i) => (30 - i) * 10)
    },
    {
      id: 'weekly_10_52',
      name: '₹10 Weekly Step-Up',
      badge: '52 Weeks',
      unit: 'Wk',
      tag: 'Classic',
      desc: 'Week 1 = ₹10, Week 2 = ₹20 … Week 52 = ₹520. Quietly grows big.',
      isReserve: false,
      makeItems: () => Array.from({ length: 52 }, (_, i) => (i + 1) * 10)
    },
    {
      id: 'grid_100_10',
      name: '100-Box Envelope Grid',
      badge: '100 Boxes',
      unit: 'Box',
      tag: 'Flexible',
      desc: 'Pick any affordable box from ₹10 to ₹1,000 whenever you have spare cash.',
      isReserve: false,
      makeItems: () => Array.from({ length: 100 }, (_, i) => (i + 1) * 10)
    },
    {
      id: 'daily_1_365',
      name: '365-Day ₹1 Challenge',
      badge: '365 Days',
      unit: 'Day',
      tag: 'Big Goal',
      desc: 'The iconic ₹1 → ₹365 challenge. Batch settle monthly to keep ledger clean.',
      isReserve: false,
      makeItems: () => Array.from({ length: 365 }, (_, i) => i + 1)
    },
    {
      id: 'weekly_50_52',
      name: '₹50 Weekly Power-Up',
      badge: '52 Weeks',
      unit: 'Wk',
      tag: 'Wealth',
      desc: 'Week 1 = ₹50, Week 2 = ₹100 … Week 52 = ₹2,600 for major annual goals.',
      isReserve: false,
      makeItems: () => Array.from({ length: 52 }, (_, i) => (i + 1) * 50)
    }
  ],

  list() {
    return Array.isArray(Store.data && Store.data.goals) ? Store.data.goals : [];
  },

  byId(id) {
    return this.list().find(g => g.id === id) || null;
  },

  settledFromLedger(goalId) {
    const txns = (Store.data && Store.data.transactions) || [];
    return txns
      .filter(t => t.type === 'Savings' && t.goalId === goalId)
      .reduce((s, t) => s + (Number(t.amount) || 0), 0);
  },

  calcStreak(doneSet, doneDates) {
    if (!doneDates || !doneDates.length) return doneSet ? doneSet.size : 0;
    const days = [...new Set(doneDates)].sort().reverse();
    const td = DateUtil.today();
    const yDt = new Date(td + 'T00:00:00Z');
    yDt.setUTCDate(yDt.getUTCDate() - 1);
    const dPrev = yDt.toISOString().slice(0, 10);
    let streak = 0;
    let cur = days[0] === td || (dPrev && days[0] === dPrev) ? days[0] : '';
    if (!cur) return 0;
    const daySet = new Set(days);
    while (daySet.has(cur)) {
      streak++;
      const dt = new Date(cur + 'T00:00:00Z');
      dt.setUTCDate(dt.getUTCDate() - 1);
      cur = dt.toISOString().slice(0, 10);
    }
    return streak;
  },

  stats(g) {
    const isCh = !!g.isChallenge && Array.isArray(g.items) && g.items.length > 0;
    const items = isCh ? g.items : [];
    const doneIdx = isCh && Array.isArray(g.doneIdx) ? g.doneIdx.filter(i => i >= 0 && i < items.length) : [];
    const doneSet = new Set(doneIdx);
    const tickedAmt = isCh ? doneIdx.reduce((s, i) => s + (Number(items[i]) || 0), 0) : 0;
    const target = isCh
      ? items.reduce((s, v) => s + (Number(v) || 0), 0)
      : Math.max(0, Number(g.target) || 0);
    const startAmt = Math.max(0, Number(g.startAmt) || 0);
    const settledAmt = Math.round(this.settledFromLedger(g.id) * 100) / 100;
    const pendingAmt = isCh ? Math.max(0, Math.round((tickedAmt - settledAmt) * 100) / 100) : 0;
    const totalSaved = startAmt + (isCh ? Math.max(tickedAmt, settledAmt) : settledAmt);
    const remaining = Math.max(0, target - totalSaved);
    const pct = target > 0 ? Math.min(100, Math.round((totalSaved / target) * 100)) : 0;

    let nextIdx = -1;
    if (isCh) {
      for (let i = 0; i < items.length; i++) {
        if (!doneSet.has(i)) { nextIdx = i; break; }
      }
    }
    const streak = isCh ? this.calcStreak(doneSet, Object.values(g.doneDates || {})) : 0;

    let daysLeft = 0, suggestedDaily = 0, suggestedWeekly = 0, suggestedMonthly = 0;
    if (g.dueDate && remaining > 0) {
      const a = new Date(DateUtil.today() + 'T00:00:00Z').getTime();
      const b = new Date(g.dueDate + 'T00:00:00Z').getTime();
      daysLeft = Math.max(1, Math.round((b - a) / 86400000));
      suggestedDaily = Math.ceil(remaining / daysLeft);
      suggestedWeekly = Math.ceil(remaining / Math.max(1, daysLeft / 7));
      suggestedMonthly = Math.ceil(remaining / Math.max(1, daysLeft / 30.4375));
    }

    return {
      isCh, items, doneIdx, doneSet, doneCount: doneIdx.length, totalCount: items.length,
      target, startAmt, tickedAmt, settledAmt, pendingAmt, totalSaved, remaining, pct,
      nextIdx, nextAmt: nextIdx >= 0 ? items[nextIdx] : 0, streak,
      daysLeft, suggestedDaily, suggestedWeekly, suggestedMonthly
    };
  },

  ringSvg(pct, color = 'var(--accent)', size = 56, stroke = 5.5) {
    const r = (size - stroke) / 2;
    const c = 2 * Math.PI * r;
    const off = c * (1 - Math.min(100, Math.max(0, pct)) / 100);
    return `<svg class="g-ring" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
      <circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="var(--surface-2)" stroke-width="${stroke}"/>
      <circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="${color}" stroke-width="${stroke}" stroke-linecap="round"
        stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 ${size/2} ${size/2})"/>
      <text x="50%" y="54%" text-anchor="middle" class="g-ring-txt">${pct}%</text>
    </svg>`;
  },

  destLabel(toId) {
    if (!toId || toId === 'EXTERNAL') return 'External (Gullak / MF)';
    const acc = (Store.data.accounts || []).find(a => a.id === toId);
    return acc ? acc.name : toId;
  }
};

const GoalsUI = {
  _gridGoalId: '',
  _presetsOpen: null, // null = auto (open only when user has 0 active challenges)

  togglePresets(force) {
    const chCount = GoalsEngine.list().filter(g => g.isChallenge).length;
    const cur = this._presetsOpen === null ? (chCount === 0) : this._presetsOpen;
    this._presetsOpen = typeof force === 'boolean' ? force : !cur;
    this.syncPresetDrawer();
    if (this._presetsOpen && el('gp-drawer')) {
      setTimeout(() => el('gp-drawer').scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 60);
    }
  },

  syncPresetDrawer() {
    const chCount = GoalsEngine.list().filter(g => g.isChallenge).length;
    const isOpen = this._presetsOpen === null ? (chCount === 0) : this._presetsOpen;
    if (el('gp-drawer')) el('gp-drawer').classList.toggle('open', isOpen);
    if (el('gp-toggle-btn')) el('gp-toggle-btn').classList.toggle('active', isOpen);
    if (el('gp-chev')) el('gp-chev').innerHTML = isOpen ? '&#9652;' : '&#9662;';
  },

  _fillAccountSelects(fromSelId, toSelId, fromVal = '', toVal = '') {
    const banks = (Store.data.accounts || []).filter(a => a.type !== 'cash' || true);
    const fSel = el(fromSelId), tSel = el(toSelId);
    if (fSel) {
      fSel.innerHTML = banks.length
        ? banks.map(a => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('')
        : '<option value="Cash">Cash</option>';
      if (fromVal && [...fSel.options].some(o => o.value === fromVal)) fSel.value = fromVal;
      else if (fSel.options.length) fSel.value = Store.primaryBank() || fSel.options[0].value;
    }
    if (tSel) {
      const bankOpts = banks.map(a => `<option value="${esc(a.id)}">${esc(a.name)} (Tracked Account)</option>`).join('');
      tSel.innerHTML = `<option value="EXTERNAL">External / Gullak / RD / Mutual Fund</option>${bankOpts}`;
      if (toVal && [...tSel.options].some(o => o.value === toVal)) tSel.value = toVal;
      else {
        const emg = banks.find(a => /emerg|sav/i.test(a.name || a.id) && a.id !== (fSel ? fSel.value : ''));
        tSel.value = emg ? emg.id : 'EXTERNAL';
      }
    }
  },

  startPreset(presetId) {
    const p = GoalsEngine.PRESETS.find(x => x.id === presetId);
    if (!p) return;
    const dup = GoalsEngine.list().find(g => g.presetId === presetId && GoalsEngine.stats(g).pct < 100);
    if (dup && !confirm(`You already have an active "${dup.name}" challenge.\n\nStart a second copy anyway?`)) return;
    const items = p.makeItems();
    const total = items.reduce((s, v) => s + v, 0);
    const banks = Store.data.accounts || [];
    const fromId = Store.primaryBank() || (banks[0] ? banks[0].id : 'Cash');
    const destAcc = banks.find(a => /sav|emerg/i.test(a.name || a.id) && a.id !== fromId);
    const g = {
      id: 'G_' + Date.now(),
      name: p.name,
      presetId: p.id,
      unit: p.unit,
      isChallenge: true,
      isReserve: !!p.isReserve,
      items,
      doneIdx: [],
      doneDates: {},
      target: total,
      startAmt: 0,
      dueDate: '',
      fromAcc: fromId,
      toAcc: destAcc ? destAcc.id : 'EXTERNAL',
      createdAt: new Date().toISOString()
    };
    Store.data.goals.unshift(g);
    Store.save();
    UI.toast(`Started "${p.name}" (${UI.inr(total)})`, 'ok');
    Views.goals();
    this.openGrid(g.id);
  },

  openGoalModal(editId = '') {
    const g = editId ? GoalsEngine.byId(editId) : null;
    const isCh = !!(g && g.isChallenge);
    el('mg-id').value = g ? g.id : '';
    el('mg-preset').value = g ? (g.presetId || '') : '';
    el('mg-title').textContent = g ? (isCh ? 'Edit Challenge Settings' : 'Edit Financial Goal') : 'New Financial Goal';
    el('mg-sub').textContent = isCh
      ? 'Update destination account, goal type, or delete this challenge.'
      : 'Track progress toward any target — logs clean Savings deposits.';
    el('mg-name').value = g ? g.name : '';
    el('mg-kind').value = g && g.isReserve ? 'reserve' : 'wealth';
    el('mg-target').value = g ? (g.target || 0) : '';
    el('mg-target').disabled = isCh;
    el('mg-start').value = g ? (g.startAmt || 0) : 0;
    el('mg-due').value = g ? (g.dueDate || '') : '';
    el('mg-del-btn').style.display = g ? 'inline-flex' : 'none';
    const chBox = el('mg-ch-controls');
    if (chBox) {
      chBox.style.display = isCh ? 'block' : 'none';
      if (el('mg-scale')) el('mg-scale').value = '1';
      if (el('mg-bump')) el('mg-bump').value = '0';
      if (el('mg-rem-only')) el('mg-rem-only').checked = true;
    }
    this._fillAccountSelects('mg-from', 'mg-to', g ? g.fromAcc : '', g ? g.toAcc : '');
    this.previewGoalPlan();
    if (isCh) this.previewChallengeEdit();
    Modals.open('m-goal');
  },

  previewChallengeEdit() {
    const prev = el('mg-ch-prev');
    const g = GoalsEngine.byId(el('mg-id').value);
    if (!prev || !g || !g.isChallenge) return;
    const scale = Math.max(0.1, Number(el('mg-scale').value) || 1);
    const bump = Math.max(0, Number(el('mg-bump').value) || 0);
    const remOnly = !!(el('mg-rem-only') && el('mg-rem-only').checked);
    const doneSet = new Set(Array.isArray(g.doneIdx) ? g.doneIdx : []);
    const nextItems = (g.items || []).map((v, i) => {
      if (remOnly && doneSet.has(i)) return Number(v) || 0;
      return Math.max(1, Math.round(((Number(v) || 0) * scale) + bump));
    });
    const oldTot = (g.items || []).reduce((s, v) => s + (Number(v) || 0), 0);
    const newTot = nextItems.reduce((s, v) => s + v, 0);
    const first = nextItems[0] || 0, last = nextItems[nextItems.length - 1] || 0;
    const diff = newTot - oldTot;
    prev.innerHTML = diff === 0 && scale === 1 && bump === 0
      ? `Current order: <strong>₹${first}</strong> &rarr; <strong>₹${last}</strong> · Total <strong>${UI.inr(oldTot)}</strong>`
      : `Preview: <strong>₹${first}</strong> &rarr; <strong>₹${last}</strong> · New Total <strong>${UI.inr(newTot)}</strong> <span style="color:var(--emerald)">(${diff >= 0 ? '+' : ''}${UI.inr(diff)})</span>`;
  },

  reverseCurrent(goalId) {
    const id = goalId || el('mg-id').value || this._gridGoalId;
    const g = GoalsEngine.byId(id);
    if (!g || !g.isChallenge || !Array.isArray(g.items) || g.items.length < 2) return;
    const n = g.items.length;
    g.items = [...g.items].reverse();
    // Remap ticked indices & dates so already-saved rupee values stay pinned identically
    const oldDates = g.doneDates || {};
    const newDates = {};
    g.doneIdx = (Array.isArray(g.doneIdx) ? g.doneIdx : []).map(i => {
      const ni = n - 1 - i;
      if (oldDates[i]) newDates[ni] = oldDates[i];
      return ni;
    });
    g.doneDates = newDates;
    Store.save();
    UI.toast(`Reversed order: ₹${g.items[0]} → ₹${g.items[n - 1]}`, 'ok');
    if (el('mg-id').value === id) this.previewChallengeEdit();
    if (el('m-goal-grid').classList.contains('open') && this._gridGoalId === id) this.renderGrid();
    App.render();
  },

  previewGoalPlan() {
    const box = el('mg-plan-preview');
    if (!box) return;
    const target = Number(el('mg-target').value) || 0;
    const start = Math.max(0, Number(el('mg-start').value) || 0);
    const due = el('mg-due').value;
    const rem = Math.max(0, target - start);
    if (!target || !due || rem <= 0) { box.style.display = 'none'; return; }
    const a = new Date(DateUtil.today() + 'T00:00:00Z').getTime();
    const b = new Date(due + 'T00:00:00Z').getTime();
    const days = Math.max(1, Math.round((b - a) / 86400000));
    const dAmt = Math.ceil(rem / days);
    const wAmt = Math.ceil(rem / Math.max(1, days / 7));
    const mAmt = Math.ceil(rem / Math.max(1, days / 30.4375));
    box.style.display = 'block';
    box.innerHTML = `<strong>Plan to save ${UI.mask(UI.inr(rem))} in ${days} days:</strong>
      <div class="mg-plan-pills">
        <span>${UI.mask(UI.inr(dAmt))}/day</span>
        <span>${UI.mask(UI.inr(wAmt))}/week</span>
        <span>${UI.mask(UI.inr(mAmt))}/month</span>
      </div>`;
  },

  saveGoal() {
    const id = el('mg-id').value;
    const name = (el('mg-name').value || '').trim();
    const isReserve = el('mg-kind').value === 'reserve';
    const target = Math.max(0, Number(el('mg-target').value) || 0);
    const startAmt = Math.max(0, Number(el('mg-start').value) || 0);
    const dueDate = el('mg-due').value || '';
    const fromAcc = el('mg-from').value || Store.primaryBank() || 'Cash';
    const toAcc = el('mg-to').value || 'EXTERNAL';

    if (!name) { UI.toast('Please enter a goal name', 'err'); return; }
    if (id) {
      const g = GoalsEngine.byId(id);
      if (!g) return;
      g.name = name;
      g.isReserve = isReserve;
      if (g.isChallenge && Array.isArray(g.items)) {
        const scale = Math.max(0.1, Number(el('mg-scale') ? el('mg-scale').value : 1) || 1);
        const bump = Math.max(0, Number(el('mg-bump') ? el('mg-bump').value : 0) || 0);
        if (scale !== 1 || bump > 0) {
          const remOnly = !!(el('mg-rem-only') && el('mg-rem-only').checked);
          const doneSet = new Set(Array.isArray(g.doneIdx) ? g.doneIdx : []);
          g.items = g.items.map((v, i) => (remOnly && doneSet.has(i)) ? (Number(v) || 0) : Math.max(1, Math.round(((Number(v) || 0) * scale) + bump)));
        }
        g.target = g.items.reduce((s, v) => s + (Number(v) || 0), 0);
      } else if (!g.isChallenge && target > 0) {
        g.target = target;
      }
      g.startAmt = startAmt;
      g.dueDate = dueDate;
      g.fromAcc = fromAcc;
      g.toAcc = toAcc;
      Store.save();
      Modals.close('m-goal');
      UI.toast('Goal updated', 'ok');
      App.render();
      if (this._gridGoalId === id && el('m-goal-grid').classList.contains('open')) this.renderGrid();
      return;
    }

    if (target <= 0) { UI.toast('Enter a target amount greater than ₹0', 'err'); return; }
    Store.data.goals.unshift({
      id: 'G_' + Date.now(),
      name,
      presetId: '',
      unit: 'Step',
      isChallenge: false,
      isReserve,
      items: [],
      doneIdx: [],
      doneDates: {},
      target,
      startAmt,
      dueDate,
      fromAcc,
      toAcc,
      createdAt: new Date().toISOString()
    });
    Store.save();
    Modals.close('m-goal');
    UI.toast(`Created goal "${name}"`, 'ok');
    App.render();
  },

  deleteGoal() {
    this.deleteById(el('mg-id').value);
  },

  deleteById(id) {
    const g = GoalsEngine.byId(id);
    if (!g) return;
    if (!confirm(`Delete "${g.name}"?\n\nPast settled Savings transactions will remain safe in your ledger.`)) return;
    Store.data.goals = Store.data.goals.filter(x => x.id !== id);
    Store.save();
    Modals.close('m-goal');
    if (this._gridGoalId === id) Modals.close('m-goal-grid');
    UI.toast(`Deleted "${g.name}"`, 'ok');
    App.render();
  },

  openGrid(goalId) {
    this._gridGoalId = goalId;
    this.renderGrid();
    Modals.open('m-goal-grid');
  },

  openEditCurrent() {
    if (!this._gridGoalId) return;
    this.openGoalModal(this._gridGoalId);
  },

  toggleBox(goalId, idx) {
    const g = GoalsEngine.byId(goalId);
    if (!g || !g.isChallenge) return;
    if (!Array.isArray(g.doneIdx)) g.doneIdx = [];
    if (!g.doneDates) g.doneDates = {};
    const pos = g.doneIdx.indexOf(idx);
    if (pos >= 0) {
      g.doneIdx.splice(pos, 1);
      delete g.doneDates[idx];
    } else {
      g.doneIdx.push(idx);
      g.doneDates[idx] = DateUtil.today();
    }
    const st = GoalsEngine.stats(g);
    if (pos < 0 && st.pct === 100) UI.toast(`Goal Complete! ${g.name} reached ${UI.inr(st.target)}!`, 'ok');
    else if (pos < 0) UI.toast(`Saved ${UI.inr(g.items[idx])} to virtual jar`, 'ok');
    Store.save();
    if (el('m-goal-grid').classList.contains('open') && this._gridGoalId === goalId) this.renderGrid();
    App.render();
  },

  tickNext(goalId) {
    const id = goalId || this._gridGoalId;
    const g = GoalsEngine.byId(id);
    if (!g) return;
    const st = GoalsEngine.stats(g);
    if (st.nextIdx < 0) { UI.toast('All steps already completed!', 'ok'); return; }
    this.toggleBox(id, st.nextIdx);
  },

  renderGrid() {
    const g = GoalsEngine.byId(this._gridGoalId);
    if (!g) return;
    const st = GoalsEngine.stats(g);
    const col = g.isReserve ? 'var(--amber)' : 'var(--accent)';
    el('gg-title').textContent = g.name;
    el('gg-sub').textContent = `${g.isReserve ? 'Planned Reserve' : 'Wealth Goal'} · Destination: ${GoalsEngine.destLabel(g.toAcc)}`;
    el('gg-stats').innerHTML = `
      ${GoalsEngine.ringSvg(st.pct, col, 68, 6.5)}
      <div class="gg-kpi-wrap">
        <div><span>Saved (Virtual + Settled)</span><strong class="tnum">${UI.mask(UI.inr(st.totalSaved))}</strong></div>
        <div><span>Target</span><strong class="tnum">${UI.mask(UI.inr(st.target))}</strong></div>
        <div><span>Pending Transfer</span><strong class="tnum" style="color:${st.pendingAmt>0?'var(--amber)':'var(--emerald)'}">${UI.mask(UI.inr(st.pendingAmt))}</strong></div>
        <div><span>Progress</span><strong>${st.doneCount}/${st.totalCount} ${esc(g.unit || 'Box')}</strong></div>
      </div>`;
    el('gg-milestones').innerHTML = [25, 50, 75, 100].map(m =>
      `<span class="gg-ms ${st.pct >= m ? 'hit' : ''}">${m === 100 ? '100% Goal!' : m + '%'}</span>`
    ).join('');
    if (el('gg-tick-btn')) {
      el('gg-tick-btn').disabled = st.nextIdx < 0;
      el('gg-tick-btn').textContent = st.nextIdx >= 0 ? `+ Mark ${g.unit || 'Step'} ${st.nextIdx + 1} (${UI.inr(st.nextAmt)})` : 'All Steps Done!';
    }
    if (el('gg-settle-btn')) {
      el('gg-settle-btn').textContent = st.pendingAmt > 0 ? `Settle ${UI.inr(st.pendingAmt)} Batch` : '+ Log Deposit';
    }
    const cls = st.totalCount > 120 ? 'dense' : '';
    el('gg-grid').className = `gg-grid ${cls}`;
    el('gg-grid').innerHTML = st.items.map((amt, i) => {
      const done = st.doneSet.has(i);
      const isNext = i === st.nextIdx;
      return `<button type="button" class="gg-box ${done ? 'done' : isNext ? 'next' : ''}" onclick="GoalsUI.toggleBox(${escJs(g.id)},${i})" title="${esc(g.unit || 'Step')} ${i+1}: ${UI.inr(amt)}">
        <span class="gg-bn">${i + 1}</span>
        <span class="gg-ba tnum">₹${amt}</span>
      </button>`;
    }).join('');
  },

  openSettle(goalId) {
    const id = goalId || this._gridGoalId;
    const g = GoalsEngine.byId(id);
    if (!g) return;
    const st = GoalsEngine.stats(g);
    el('gs-id').value = g.id;
    el('gs-title').textContent = st.pendingAmt > 0 ? `Settle "${g.name}"` : `Deposit to "${g.name}"`;
    el('gs-sub').textContent = st.pendingAmt > 0
      ? 'Move the accumulated virtual jar total in 1 clean transaction.'
      : 'Logs 1 clean Savings entry linked to this goal.';
    el('gs-amt').value = st.pendingAmt > 0 ? st.pendingAmt : (st.remaining > 0 ? Math.min(st.remaining, st.suggestedMonthly || st.remaining) : 500);
    el('gs-date').value = DateUtil.today();
    el('gs-note').value = st.pendingAmt > 0 ? `${g.name} batch transfer (${st.doneCount}/${st.totalCount})` : `${g.name} deposit`;
    this._fillAccountSelects('gs-from', 'gs-to', g.fromAcc, g.toAcc);
    el('gs-hint').innerHTML = g.isReserve
      ? `Tracked as <strong>Planned Reserve</strong> — does not inflate your Wealth Savings %.`
      : `Tracked as <strong>Wealth Savings</strong> — boosts your Cycle Savings &amp; Savings Rate %.`;
    Modals.open('m-goal-settle');
  },

  confirmSettle() {
    const g = GoalsEngine.byId(el('gs-id').value);
    if (!g) return;
    const amt = Math.round((Number(el('gs-amt').value) || 0) * 100) / 100;
    if (amt <= 0) { UI.toast('Enter a valid amount', 'err'); return; }
    const dt = el('gs-date').value || DateUtil.today();
    const via = el('gs-from').value || Store.primaryBank() || 'Cash';
    const toRaw = el('gs-to').value || 'EXTERNAL';
    const to = toRaw === 'EXTERNAL' ? '' : toRaw;
    if (to && to === via) { UI.toast('Pick a different destination account (or External)', 'err'); return; }
    const note = (el('gs-note').value || '').trim() || g.name;

    Store.data.transactions.push({
      id: 'T' + Date.now() + Math.floor(Math.random() * 999),
      ts: Date.now(),
      date: dt,
      type: 'Savings',
      category: g.isReserve ? 'Reserve' : 'Savings & Investments',
      subCategory: g.name,
      via,
      to,
      amount: amt,
      note,
      isReserve: !!g.isReserve,
      goalId: g.id
    });
    g.fromAcc = via;
    g.toAcc = toRaw;
    Store.save();
    Modals.close('m-goal-settle');
    UI.toast(`Logged ${UI.inr(amt)} toward "${g.name}"`, 'ok');
    if (el('m-goal-grid').classList.contains('open') && this._gridGoalId === g.id) this.renderGrid();
    App.render();
  }
};

/* ---------- 7. VIEWS ---------- */
const Views = {
  spendMode: 'daily',
  actMode: 'recent',
  setActMode(mode) {
    this.actMode = mode;
    if (el('am-recent')) el('am-recent').classList.toggle('active', mode === 'recent');
    if (el('am-top')) el('am-top').classList.toggle('active', mode === 'top');
    this.dashboard();
  },
  stmtState: { id:'', kind:'', scope:'cycle' },
  txnPage: 1,
  txnPerPage: 15,
  txnSort: { col:'date', dir:'desc' },
  toggleTxnSort(col) {
    if (this.txnSort.col === col) this.txnSort.dir = this.txnSort.dir === 'desc' ? 'asc' : 'desc';
    else this.txnSort = { col, dir: col === 'amount' ? 'desc' : 'desc' };
    this.txnPage = 1;
    this.transactions();
  },

  dashboard() {
    const hasAcc = Store.data.accounts.length > 0 || Store.data.creditCards.length > 0;
    const hasTxn = Store.data.transactions.length > 0;
    const hasBgt = Store.data.budgets.length > 0;
    const obDismissed = !!(Store.data.settings && Store.data.settings.obDismissed);
    const showOb = !obDismissed && !hasTxn && !(hasAcc && hasBgt);
    const ob = el('dash-onboard');
    if (ob) {
      ob.classList.toggle('show', showOb);
      if (showOb) {
        const nm = (Store.data.settings.userName || '').trim();
        if (el('dob-title')) el('dob-title').textContent = nm ? `Welcome aboard, ${nm}!` : 'Welcome to PaisaPal!';
        if (el('dob-sub')) el('dob-sub').textContent = (hasAcc || hasBgt)
          ? 'Almost set — finish the remaining step(s) below or dismiss anytime.'
          : (Store.data.settings.onboardingDone
            ? 'Your workspace is ready — pick a step below to add accounts, log your first transaction, or set your budget.'
            : 'Start fresh in 3 quick steps, or load sample data to explore first.');
        if (el('dob-s1')) el('dob-s1').classList.toggle('is-done', hasAcc);
        if (el('dob-n1')) el('dob-n1').innerHTML = hasAcc ? '&#10003;' : '1';
        if (el('dob-t1')) el('dob-t1').textContent = hasAcc ? 'Accounts Added' : 'Add Accounts & Cards';
        if (el('dob-d1')) el('dob-d1').textContent = hasAcc ? `${Store.data.accounts.length} bank(s), ${Store.data.creditCards.length} card(s) ready.` : 'Set opening balances for bank, cash & cards.';
        if (el('dob-s3')) el('dob-s3').classList.toggle('is-done', hasBgt);
        if (el('dob-n3')) el('dob-n3').innerHTML = hasBgt ? '&#10003;' : '3';
        if (el('dob-t3')) el('dob-t3').textContent = hasBgt ? 'Budget Ready' : 'Set Budget';
        if (el('dob-d3')) el('dob-d3').textContent = hasBgt ? `${Store.data.budgets.length} category limit(s) configured.` : 'Pick Auto Chatbot or set manually.';
      }
    }
    const { start, end } = Ledger.cycle(Store.year, Store.month);
    if (el('dash-greet')) el('dash-greet').style.display = showOb ? 'none' : '';
    if (el('dash-greet-t')) el('dash-greet-t').textContent = UI.greeting();
    if (el('dash-greet-s')) el('dash-greet-s').textContent = `${DateUtil.pretty(start)} – ${DateUtil.pretty(end)}`;
    const { cc } = Ledger.balancesUpTo(end);
    const a = Analytics.inspect(Store.year, Store.month);
    const td = DateUtil.today();
    const isCurrentCycle = (td >= start && td <= end);

    // Update Review Inbox badge & cycle countdown globally
    const pendingCnt = (Store.data.pendingGmail || []).length;
    if (el('btnReviewGmail')) el('btnReviewGmail').style.display = pendingCnt > 0 ? 'inline-flex' : 'none';
    if (el('revCountBadge')) el('revCountBadge').textContent = pendingCnt;
    if (el('cycBadge')) el('cycBadge').textContent = `Day ${a.elapsed}/${a.totalDays}`;

    // Single source of truth for real dated dues in this cycle (excludes Fixed Presets)
    const dues = Ledger.cycleDues(Store.year, Store.month);
    const { upcomingFixed, billedCCDue, totalDues, dueCount } = dues;

    // Build Action Needed items (Gmail alerts + Overdue CCs + Unpaid EMIs/RDs due in this cycle)
    const anItems = [];
    if (pendingCnt > 0) {
      anItems.push(`<div class="an-chip info"><span><strong>${pendingCnt}</strong> Gmail alert(s)</span><button class="btn btn-primary btn-xs" onclick="Modals.openReviewInbox()">Review</button></div>`);
    }
    dues.ccDues.filter(x => x.over).forEach(x => {
      anItems.push(`<div class="an-chip urgent"><span><strong>${esc(x.card.name)}</strong> ${UI.mask(UI.inr(x.sp.billed))} · OVERDUE</span><button class="btn btn-primary btn-xs" onclick="Modals.openPayCC(${escJs(x.card.name)},${x.sp.billed})">Pay</button></div>`);
    });
    dues.loanDues.forEach(x => {
      const when = x.over ? 'OVERDUE' : `Due ${DateUtil.pretty(x.dueISO)}`;
      anItems.push(`<div class="an-chip ${x.over?'urgent':''}"><span><strong>${esc(x.loan.name)}</strong> ${UI.mask(UI.inr(x.loan.emi))} · ${when}</span><button class="btn btn-primary btn-xs" onclick="Actions.payLoan(${escJs(x.loan.id)})">Log</button></div>`);
    });
    dues.rdDues.forEach(x => {
      anItems.push(`<div class="an-chip"><span><strong>${esc(x.rd.name)}</strong> ${UI.mask(UI.inr(x.rd.amount))} · ${x.rd.isReserve?'Reserve RD':'RD'}</span><button class="btn btn-primary btn-xs" onclick="Actions.depositRD(${escJs(x.rd.id)})">Deposit</button></div>`);
    });
    const bellCnt = pendingCnt + dues.dueCount;
    if (el('tbBellBadge')) {
      el('tbBellBadge').textContent = bellCnt;
      el('tbBellBadge').style.display = bellCnt > 0 ? 'inline-flex' : 'none';
    }
    const anBox = el('dash-action-needed');
    if (anBox) {
      anBox.style.display = (anItems.length > 0 && !showOb) ? 'flex' : 'none';
      if (el('dash-an-cnt')) el('dash-an-cnt').textContent = anItems.length;
      if (el('dash-an-items')) el('dash-an-items').innerHTML = anItems.join('');
    }
    const ytdSav = Store.data.transactions.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t) && t.date.startsWith(String(Store.year))).reduce((s, t) => s + (Number(t.amount) || 0), 0);

    const avail = a.inc - a.totExp - a.sav - upcomingFixed;
    const safeDay = Math.max(0, Math.round(avail / a.remDays));
    const sumCatsAll = a.bList.reduce((s, b) => s + b.eff, 0);
    const cap = Number(Store.data.settings.monthlyBudgetCap) || 0;
    const totBgt = cap > 0 ? cap : sumCatsAll;
    // Exact same used formula as Budget page (a.totExp ALREADY includes Reserves + a.sav = Wealth Savings/Investments)
    const bgtUsed = a.totExp + a.sav;
    const pacePct = Math.min(100, Math.max(0, Math.round(a.elapsed / a.totalDays * 100)));

    UI.syncKpiEyes();
    // Dynamic 3-stage Safe to Spend color (Healthy -> Tight -> Exhausted)
    const safeCard = el('ks-safe');
    const safePct = a.inc > 0 ? Math.round(avail / a.inc * 100) : (avail > 0 ? 100 : 0);
    if (safeCard) {
      safeCard.classList.remove('state-tight', 'state-over');
      if (a.inc > 0 || a.totExp > 0) {
        if (avail <= 0) safeCard.classList.add('state-over');
        else if (safePct <= 25) safeCard.classList.add('state-tight');
      }
    }
    if (el('ks-safe')) el('ks-safe').title = `Safe to Spend = Income (${UI.mask(UI.inr(a.inc))}) − Expenses & Reserves (${UI.mask(UI.inr(a.totExp))}) − Savings & Investments (${UI.mask(UI.inr(a.sav))}) − Pending Fixed (${UI.mask(UI.inr(upcomingFixed))})`;
    if (el('ks-safe-bar')) el('ks-safe-bar').style.width = `${Math.max(0, Math.min(100, a.inc > 0 ? safePct : 0))}%`;
    el('k-avail').textContent = UI.maskKpi('safe', UI.inr(avail));
    el('k-avail-sub').textContent = `${a.remDays}d left · ${upcomingFixed > 0 ? UI.maskKpi('safe', UI.inr(upcomingFixed)) + ' due' : 'No dues'}`;
    el('k-safe-day').textContent = `${UI.maskKpi('safe', UI.inr(safeDay))}/day`;

    // Subtle Cycle Expense pace tinting (calm surface + 3px top accent stripe)
    const expCard = el('ks-exp');
    const expBgtPct = totBgt > 0 ? Math.round(a.totExp / totBgt * 100) : 0;
    if (expCard) {
      expCard.classList.remove('exp-ok', 'exp-warn', 'exp-over');
      if (totBgt > 0 && expBgtPct > 100) expCard.classList.add('exp-over');
      else if (totBgt > 0 && expBgtPct - pacePct > 15) expCard.classList.add('exp-over');
      else if (totBgt > 0 && expBgtPct - pacePct > 0) expCard.classList.add('exp-warn');
      else expCard.classList.add('exp-ok');
    }
    el('k-exp').textContent = UI.maskKpi('exp', UI.inr(a.totExp));
    el('k-exp-sub').textContent = `${a.tx.filter(t=>t.type==='Expense').length} txns`;
    const dEl = el('k-exp-delta');
    if (a.expDelta !== null) {
      dEl.textContent = `${a.expDelta > 0 ? '+' : ''}${a.expDelta}%`;
      dEl.className = `ks-pill ${a.expDelta > 0 ? 'up' : 'dn'}`;
    } else { dEl.textContent = 'MoM'; dEl.className = 'ks-pill'; }

    const savRate = a.inc > 0 ? Math.round(a.sav / a.inc * 100) : 0;
    const savCard = el('ks-sav');
    if (savCard) {
      savCard.classList.remove('sav-neutral', 'sav-ok', 'sav-low');
      if (a.inc > 0 && savRate >= 20) savCard.classList.add('sav-ok');
      else if (a.sav > 0) savCard.classList.add('sav-neutral');
      else if (a.inc > 0 && savRate < 10) savCard.classList.add('sav-low');
      else savCard.classList.add('sav-neutral');
    }
    el('k-sav').textContent = UI.maskKpi('sav', UI.inr(a.sav));
    el('k-sav-rate').textContent = `${savRate}% saved`;
    if (el('k-sav-ytd')) el('k-sav-ytd').textContent = `YTD ${UI.maskKpi('sav', UI.inr(ytdSav))}`;

    if (el('k-dues')) el('k-dues').textContent = UI.maskKpi('dues', UI.inr(totalDues));
    if (el('k-dues-sub')) el('k-dues-sub').textContent = billedCCDue > 0 ? `CC ${UI.maskKpi('dues', UI.inr(billedCCDue))}` : 'EMI · RD · Bills';
    if (el('k-dues-cnt')) {
      el('k-dues-cnt').textContent = dueCount > 0 ? `${dueCount} pending` : 'Clear';
      el('k-dues-cnt').className = `ks-pill ${dueCount > 0 ? 'warn' : 'dn'}`;
    }
    if (el('ks-dues')) {
      const hasOver = dues.ccDues.some(x => x.over) || dues.loanDues.some(x => x.over);
      el('ks-dues').classList.toggle('dues-urgent', hasOver);
      el('ks-dues').title = `Upcoming Dues = Billed CC (${UI.mask(UI.inr(billedCCDue))}) + Pending EMI/RD (${UI.mask(UI.inr(upcomingFixed))})`;
    }
    if (el('dash-bento-wrap')) el('dash-bento-wrap').classList.toggle('dash-empty-hide', Store.data.transactions.length === 0);

    // Budget Remaining pill tucked right into Budget & Categories header
    const bgtPct = totBgt > 0 ? Math.min(100, Math.round(bgtUsed / totBgt * 100)) : 0;
    const bgtRem = totBgt - bgtUsed;
    el('k-bgt').textContent = `${UI.mask(UI.inr(bgtRem))} left`;
    el('k-bgt').className = `bgt-hdr-pill tnum ${bgtUsed>=totBgt&&totBgt>0?'over':bgtPct>=80?'warn':''}`;
    el('k-bgt-sub').textContent = totBgt > 0 ? `${bgtPct}% used · Pace ${pacePct}% (Day ${a.elapsed}/${a.totalDays})` : 'Tick mark shows cycle pace today';

    // Row 3: Active-Only Credit Cards Strip (hide idle ₹0 cards with no cycle txns)
    const activeCards = Store.data.creditCards.map((c, idx) => {
      const sp = Ledger.ccStatementSplit(c, end);
      const hasTxn = a.tx.some(t => t.via === c.name || t.to === c.name);
      return { c, idx, sp, hasTxn };
    }).filter(x => x.sp.total !== 0 || x.hasTxn);

    const settledBar = el('cc-settled-bar');
    if (activeCards.length) {
      el('dash-cc').style.display = 'flex';
      el('cc-dots').style.display = '';
      if (settledBar) settledBar.style.display = 'none';
      el('dash-cc').innerHTML = activeCards.map(({ c, idx, sp }) => {
        const rawBal = sp.total;
        const due = Math.max(0, rawBal);
        const isCredit = rawBal < 0;
        const pct = c.limit && due > 0 ? Math.round(due / c.limit * 100) : 0;
        const dueISO = Ledger.dueDateInCycle(c.dueDay, Store.year, Store.month);
        const over = isCurrentCycle && sp.billed > 0 && td > dueISO;
        const grad = CC_GRADS[idx % CC_GRADS.length];
        return `<div class="cc-phys ${over?'overdue':''}" style="background:${grad}" onclick="event.stopPropagation();Router.go('transactions',{via:${escJs(c.name)}})" title="View ${esc(c.name)} transactions">
          <div class="cc-p-top">
            <div class="cc-p-name"><span class="cc-chip"></span><span>${esc(c.name)}</span></div>
            ${due > 0 ? `<button class="cc-p-pay" onclick="event.stopPropagation();Modals.openPayCC(${escJs(c.name)},${sp.billed>0?sp.billed:due})">Pay</button>` : isCredit ? '<span style="font-size:.6rem;font-weight:700;color:#bae6fd">CR</span>' : '<span style="font-size:.6rem;font-weight:700;color:#6ee7b7">Settled</span>'}
          </div>
          <div class="cc-p-mid">
            <span class="cc-p-amt tnum">${isCredit ? UI.mask('+' + UI.inr(Math.abs(rawBal))) : UI.mask(UI.inr(due))}</span>
            <span class="cc-p-meta">${over ? 'OVERDUE' : (c.last4 ? '••' + esc(c.last4) + ' · ' : 'Due ' + c.dueDay + ' ' + MSH[Store.month] + ' · ')}${due > 0 ? (sp.unbilled > 0 ? 'Billed ' + UI.mask(UI.inr(sp.billed)) : pct + '%') : 'Clear'}</span>
          </div>
          <div class="cc-p-bar"><div class="cc-p-bar-f" style="width:${Math.min(pct,100)}%;background:${pct>70?'#fb7185':pct>=30?'#fbbf24':'#e0ab4f'}"></div></div>
        </div>`;
      }).join('');
      el('cc-dots').innerHTML = activeCards.map((_, i) => `<span class="cc-dot ${i===0?'active':''}"></span>`).join('');
    } else {
      el('dash-cc').innerHTML = '';
      el('dash-cc').style.display = 'none';
      el('cc-dots').innerHTML = '';
      el('cc-dots').style.display = 'none';
      if (settledBar && Store.data.creditCards.length) {
        settledBar.style.display = 'flex';
        settledBar.innerHTML = `<span>All ${Store.data.creditCards.length} credit card(s) settled this cycle</span><a href="#" onclick="event.preventDefault();Router.go('accounts')" style="color:var(--accent);font-weight:700;text-decoration:none">Accounts &rarr;</a>`;
      } else if (settledBar) { settledBar.style.display = 'none'; }
    }

    // Row 3 Left: Smooth Area Spending Curve (matches Cycle Expense: excludes fromReserve, includes Reserve set-asides!)
    const trend = [];
    for (let m = 0; m < 12; m++) {
      trend.push(Ledger.cycleTxns(Store.year, m).filter(t => (t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve) || (t.type === 'Savings' && Ledger.isReserveTxn(t))).reduce((s, t) => s + t.amount, 0));
    }
    const bc = UI.brandColors();
    const lineCol = bc.accent;
    const canvas = el('ch-trend');
    let areaGrad = lineCol;
    if (canvas && canvas.getContext) {
      const ctx = canvas.getContext('2d');
      const g = ctx.createLinearGradient(0, 0, 0, 240);
      g.addColorStop(0, lineCol + '40');
      g.addColorStop(1, lineCol + '00');
      areaGrad = g;
    }
    UI.chart('ch-trend', {
      type: 'line',
      data: {
        labels: MSH,
        datasets: [{
          label: 'Expense',
          data: trend,
          fill: true,
          backgroundColor: areaGrad,
          borderColor: lineCol,
          borderWidth: 2.5,
          tension: 0.38,
          pointRadius: trend.map((_, i) => i === Store.month ? 5.5 : 2.5),
          pointBackgroundColor: trend.map((_, i) => i === Store.month ? bc.gold : lineCol),
          pointBorderColor: '#fff',
          pointBorderWidth: 1.5
        }]
      },
      options: {
        responsive:true, maintainAspectRatio:false,
        onClick: (_, elems) => {
          if (elems && elems.length) {
            Store.month = elems[0].index;
            if (el('monthSel')) el('monthSel').value = Store.month;
            App.render();
          }
        },
        plugins:{legend:{display:false}},
        scales:{ y:{beginAtZero:true}, x:{grid:{display:false}} }
      }
    });

    // Pulse Ratio Footer inside Spending Curve card
    const tot = Math.max(1, a.needs + a.wants + a.sav);
    const pN = Math.round(a.needs/tot*100), pW = Math.round(a.wants/tot*100), pS = Math.max(0, 100 - pN - pW);
    const topF = a.flags[0];
    el('dash-pulse').innerHTML = `
      <div class="nws-mini" style="width:190px">
        <div class="nws-lbls"><span style="color:var(--accent)">Needs ${pN}%</span><span style="color:var(--gold)">Wants ${pW}%</span><span style="color:var(--emerald)">Sav ${pS}%</span></div>
        <div class="nws-track"><div style="width:${pN}%;background:var(--accent)"></div><div style="width:${pW}%;background:var(--gold)"></div><div style="width:${pS}%;background:var(--emerald)"></div></div>
      </div>
      <span class="pill pill-${esc(topF.sev)}" onclick="event.stopPropagation();Router.go('analytics')"><strong>${esc(topF.title)}</strong></span>`;

    // Right Bento Column: ALL Categories using EXACT same spentOf logic as Budget page!
    const normD = s => String(s || '').trim().toLowerCase();
    const dRdCat = (a.bList.find(b => b.sysKey === 'rds') || {}).category || 'Recurring Deposits';
    const dResRdCat = (a.bList.find(b => b.sysKey === 'res_rds') || {}).category || 'Planned Reserve RDs';
    const dOtherSavCat = (a.bList.find(b => b.sysKey === 'other_sav') || {}).category || 'Savings & Investments';
    const dOtherResCat = (a.bList.find(b => b.sysKey === 'res_other') || {}).category || 'Reserves';
    const dCustomSav = new Set(a.bList.filter(b => b.isSavings && !b.system).map(b => normD(b.category)));
    const dCatTotN = {};
    Object.entries(a.catTot || {}).forEach(([c, v]) => { const k = normD(c); dCatTotN[k] = (dCatTotN[k] || 0) + (Number(v) || 0); });
    const dCustomSavTot = {};
    let dRdSp = 0, dResRdSp = 0, dOthSavSp = 0, dOthResSp = 0;
    a.tx.filter(t => t.type === 'Savings').forEach(t => {
      const amt = Number(t.amount) || 0, tcN = normD(t.category), tsN = normD(t.subCategory);
      const isCust = dCustomSav.has(tcN);
      if (isCust) dCustomSavTot[tcN] = (dCustomSavTot[tcN] || 0) + amt;
      const hitRD = Store.data.rds.find(r => (t.rdId && t.rdId === r.id) || (tsN && tsN === normD(r.name)));
      if (hitRD) { if (hitRD.isReserve) dResRdSp += amt; else dRdSp += amt; }
      else if (!isCust) { if (Ledger.isReserveTxn(t)) dOthResSp += amt; else dOthSavSp += amt; }
    });
    const dSpentOf = b => b.sysKey === 'rds' ? dRdSp
      : b.sysKey === 'res_rds' ? dResRdSp
      : b.sysKey === 'other_sav' ? dOthSavSp
      : b.sysKey === 'res_other' ? dOthResSp
      : (b.isSavings && !b.system) ? (dCustomSavTot[normD(b.category)] || 0)
      : (dCatTotN[normD(b.category)] || 0);

    const sortedBList = [...a.bList].sort((x, y) => {
      const px = x.eff > 0 ? dSpentOf(x) / x.eff : 0;
      const py = y.eff > 0 ? dSpentOf(y) / y.eff : 0;
      return py - px;
    });
    const dashBgtCatsN = new Set(a.bList.map(b => normD(b.category)));
    const dashUnbgtEntries = Object.entries(a.catTot).filter(([c, v]) => !dashBgtCatsN.has(normD(c)) && v > 0);
    const dashUnbgtTot = dashUnbgtEntries.reduce((s, [, v]) => s + v, 0);
    const dashUnbgtHtml = dashUnbgtTot > 0 ? `<div class="cb-row" style="background:var(--amber-soft);border:1px dashed var(--amber-border)" onclick="event.stopPropagation();Router.go('transactions',{type:'Expense'})">
      <div class="cb-top" style="margin-bottom:0">
        <span class="cb-left" style="color:var(--amber)">Unbudgeted <span class="sub-inline">(${esc(dashUnbgtEntries.map(([c])=>c).join(', '))})</span></span>
        <span class="cb-right tnum"><strong style="color:var(--amber)">${UI.mask(UI.inr(dashUnbgtTot))}</strong></span>
      </div>
    </div>` : '';
    const bvcEl = el('dash-bvc');
    if (bvcEl) bvcEl.classList.toggle('scrollable', sortedBList.length > 16);
    bvcEl.innerHTML = (sortedBList.length ? sortedBList.map(b => {
      const sp = dSpentOf(b), pct = b.eff > 0 ? Math.round(sp / b.eff * 100) : (sp > 0 ? 100 : 0);
      const col = b.isSavings ? (b.isReserve ? 'var(--amber)' : 'var(--teal)') : (pct > 100 ? 'var(--rose)' : pct >= 80 ? 'var(--amber)' : 'var(--accent)');
      return `<div class="cb-row" onclick="event.stopPropagation();Router.go('transactions',{cat:${escJs(b.category)}})">
        <div class="cb-top">
          <span class="cb-left">${UI.catBadge(b.category)}<span>${esc(b.category)}</span></span>
          <span class="cb-right tnum"><strong>${UI.mask(UI.inr(sp))}</strong> / ${UI.mask(UI.inr(b.eff))}</span>
        </div>
        <div class="prog-wrap"><div class="prog" style="height:6px"><div class="prog-f" style="width:${Math.min(pct,100)}%;background:${col}"></div></div>${(!b.isPreset && !b.isSavings) ? `<span class="pace-tick" style="left:${pacePct}%"></span>` : ''}</div>
      </div>`;
    }).join('') : '<div class="empty"><p>No budgets configured yet.</p><button class="btn btn-primary btn-sm" onclick="Router.go(\'budget\')">Set Budgets</button></div>') + dashUnbgtHtml;

    // Row 4: Activity List (STRICTLY Category, SubCategory & Amount only!)
    const expsAll = a.tx.filter(t => t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve && !t.isBridge && !['Savings','Investments','Reserve','Reserves','Transfer','Income'].includes(t.category));
    const actList = this.actMode === 'top'
      ? [...expsAll].sort((x, y) => y.amount - x.amount).slice(0, 5)
      : [...expsAll].sort((x, y) => y.date.localeCompare(x.date) || (Number(y.ts)||0) - (Number(x.ts)||0)).slice(0, 5);
    if (el('act-card-title')) el('act-card-title').textContent = this.actMode === 'top' ? 'Top 5 Expenses' : 'Recent Expenses';
    el('dash-top5').innerHTML = actList.length ? actList.map((t, i) => `
      <li onclick="event.stopPropagation();Modals.openTxn(${escJs(t.id)})">
        ${this.actMode === 'top' ? `<span class="rank-dot">${i+1}</span>` : ''}
        ${UI.catBadge(t.category)}
        <div class="tl-main">
          <div class="tl-title">${esc(t.category)}${t.subCategory ? `<span class="sub-inline"> · ${esc(t.subCategory)}</span>` : ''}</div>
        </div>
        <span class="tl-amt tnum">-${UI.mask(UI.inr(t.amount))}</span>
      </li>`).join('') : '<div class="empty"><p>No expenses in this cycle yet.</p><button class="btn btn-ghost btn-sm" onclick="Modals.openTxn()">+ Log Expense</button></div>';

    const cats = Object.entries(a.catTot).sort((x, y) => y[1] - x[1]);
    const catSum = cats.reduce((s, [, v]) => s + v, 0);
    if (el('dash-cat-center')) {
      el('dash-cat-center').innerHTML = cats.length
        ? `<strong>${UI.mask(UI.inr(catSum))}</strong><span>Total</span>`
        : `<span>No Data</span>`;
    }
    if (el('dash-cat-leg')) {
      el('dash-cat-leg').innerHTML = cats.length
        ? cats.map(([c, v], idx) => {
            const pct = catSum > 0 ? Math.round(v / catSum * 100) : 0;
            return `<div class="dl-row" title="${esc(c)}: ${UI.mask(UI.inr(v))} (${pct}%)" onclick="event.stopPropagation();Router.go('transactions',{cat:${escJs(c)}})">
              <span class="dl-dot" style="background:${PALETTE[idx % PALETTE.length]}"></span>
              <span class="dl-nm">${esc(c)}</span>
            </div>`;
          }).join('')
        : '<div class="card-sub">Log expenses to see breakdown</div>';
    }
    UI.chart('ch-cat', {
      type: 'doughnut',
      data: { labels: cats.length ? cats.map(c => c[0]) : ['Empty'], datasets: [{ data: cats.length ? cats.map(c => c[1]) : [1], backgroundColor: cats.length ? PALETTE : ['#e2e8f0'], borderWidth: 2 }] },
      options: {
        responsive:true, maintainAspectRatio:false, cutout:'70%',
        onClick: (_, elems) => {
          if (cats.length && elems && elems.length && cats[elems[0].index]) {
            Router.go('transactions', { cat: cats[elems[0].index][0] });
          }
        },
        plugins:{ legend:{display:false} }
      }
    });

    this.renderDashGoalsStrip();
  },

  renderDashGoalsStrip() {
    const box = el('dash-goals-strip');
    if (!box) return;
    const list = GoalsEngine.list();
    if (!list.length) { box.style.display = 'none'; box.innerHTML = ''; return; }
    const active = list.find(g => GoalsEngine.stats(g).pct < 100) || list[0];
    const st = GoalsEngine.stats(active);
    const col = active.isReserve ? 'var(--amber)' : 'var(--accent)';
    box.style.display = 'block';
    box.innerHTML = `<div class="dgs-card" onclick="Router.go('goals')">
      <div class="dgs-l">
        ${GoalsEngine.ringSvg(st.pct, col, 44, 4.5)}
        <div class="dgs-info">
          <div class="dgs-k">Active ${active.isChallenge ? 'Challenge' : 'Goal'}${st.streak > 0 ? ` · ${st.streak}d streak` : ''}</div>
          <div class="dgs-t">${esc(active.name)} <span class="dgs-sub tnum">${UI.mask(UI.inr(st.totalSaved))} / ${UI.mask(UI.inr(st.target))}</span></div>
        </div>
      </div>
      <div class="dgs-r" onclick="event.stopPropagation()">
        ${st.isCh && st.nextIdx >= 0 ? `<button type="button" class="btn btn-primary btn-xs" onclick="GoalsUI.tickNext(${escJs(active.id)})">+ ${UI.inr(st.nextAmt)}</button>` : ''}
        ${st.pendingAmt > 0 ? `<button type="button" class="btn btn-ghost btn-xs" onclick="GoalsUI.openSettle(${escJs(active.id)})">Settle ${UI.inr(st.pendingAmt)}</button>` : `<button type="button" class="btn btn-ghost btn-xs" onclick="Router.go('goals')">Open</button>`}
      </div>
    </div>`;
  },

  goals() {
    const list = GoalsEngine.list();
    const challenges = list.filter(g => g.isChallenge);
    const customGoals = list.filter(g => !g.isChallenge);

    const kpiBox = el('goals-kpis');
    const chCard = el('goals-ch-card');
    const chGrid = el('goals-ch-grid');
    const glCard = el('goals-gl-card');
    const glGrid = el('goals-gl-grid');
    const presetBox = el('goals-presets');

    let totSaved = 0, totPending = 0, bestStreak = 0;
    list.forEach(g => {
      const st = GoalsEngine.stats(g);
      totSaved += st.totalSaved;
      totPending += st.pendingAmt;
      if (st.streak > bestStreak) bestStreak = st.streak;
    });

    if (kpiBox) {
      kpiBox.innerHTML = `
        <div class="g-kpi k-sav"><span>Total Saved</span><strong class="tnum" style="color:var(--accent)">${UI.mask(UI.inr(totSaved))}</strong><em>Across all active</em></div>
        <div class="g-kpi k-act"><span>Active Items</span><strong class="tnum">${list.length}</strong><em>${challenges.length} challenge${challenges.length===1?'':'s'} &middot; ${customGoals.length} goal${customGoals.length===1?'':'s'}</em></div>
        <div class="g-kpi k-pnd"><span>Pending Transfer</span><strong class="tnum" style="color:${totPending>0?'var(--amber)':'var(--emerald)'}">${UI.mask(UI.inr(totPending))}</strong><em>${totPending>0?'Ready to batch settle':'All settled'}</em></div>
        <div class="g-kpi k-stk"><span>Best Streak</span><strong class="tnum">${bestStreak} ${bestStreak===1?'day':'days'}</strong><em>Keep the momentum</em></div>`;
    }

    if (el('goals-ch-cnt')) el('goals-ch-cnt').textContent = challenges.length;
    if (el('goals-gl-cnt')) el('goals-gl-cnt').textContent = customGoals.length;

    // Section 1: Challenges (Gold ring progress cards)
    if (chCard) chCard.style.display = challenges.length ? 'block' : 'none';
    if (chGrid && challenges.length) {
      chGrid.innerHTML = challenges.map(g => {
        const st = GoalsEngine.stats(g);
        const col = st.pct >= 100 ? 'var(--emerald)' : (g.isReserve ? 'var(--amber)' : 'var(--gold)');
        const destTxt = GoalsEngine.destLabel(g.toAcc);
        return `<div class="goal-card is-ch ${st.pct >= 100 ? 'done' : ''}" ondblclick="GoalsUI.openGrid(${escJs(g.id)})" title="Double-click to open challenge grid">
          <div class="gc-top">
            ${GoalsEngine.ringSvg(st.pct, col, 60, 5.5)}
            <div class="gc-head">
              <div class="gc-badges">
                <span class="gc-tag kind-ch">Challenge</span>
                <span class="gc-tag ${g.isReserve ? 'res' : 'wl'}">${g.isReserve ? 'Reserve' : 'Wealth'}</span>
                <span class="gc-tag ch">${st.doneCount}/${st.totalCount} ${esc(g.unit || 'Box')}</span>
                ${st.streak > 0 ? `<span class="gc-tag sk">${st.streak}d streak</span>` : ''}
              </div>
              <div class="gc-name">${esc(g.name)}</div>
              <div class="gc-dest">&rarr; ${esc(destTxt)}</div>
            </div>
          </div>
          <div class="gc-nums">
            <div><span>Saved</span><strong class="tnum">${UI.mask(UI.inr(st.totalSaved))}</strong></div>
            <div><span>Target</span><strong class="tnum">${UI.mask(UI.inr(st.target))}</strong></div>
            <div><span>${st.pendingAmt > 0 ? 'Pending' : 'Remaining'}</span><strong class="tnum" style="color:${st.pendingAmt>0?'var(--amber)':'var(--text)'}">${UI.mask(UI.inr(st.pendingAmt > 0 ? st.pendingAmt : st.remaining))}</strong></div>
          </div>
          <div class="gc-actions" ondblclick="event.stopPropagation()">
            <button type="button" class="btn btn-primary btn-xs" ${st.nextIdx<0?'disabled':''} onclick="GoalsUI.tickNext(${escJs(g.id)})">${st.nextIdx>=0?'+ '+UI.inr(st.nextAmt):'Done!'}</button>
            <button type="button" class="btn btn-ghost btn-xs" onclick="GoalsUI.openGrid(${escJs(g.id)})">Grid</button>
            <button type="button" class="btn btn-ghost btn-xs" onclick="GoalsUI.openSettle(${escJs(g.id)})">${st.pendingAmt>0?'Settle '+UI.inr(st.pendingAmt):'Deposit'}</button>
            <button type="button" class="btn btn-ghost btn-xs gc-del-btn" onclick="event.stopPropagation();GoalsUI.deleteById(${escJs(g.id)})" title="Delete ${esc(g.name)}">Delete</button>
          </div>
        </div>`;
      }).join('');
    }

    // Section 2: Personal Goals (Emerald milestone bar cards — visually distinct from Challenges)
    if (glCard) glCard.style.display = 'block';
    if (glGrid) {
      if (!customGoals.length) {
        glGrid.innerHTML = `<div class="gl-empty">
          <div class="gl-empty-t">No custom goals yet</div>
          <div class="gl-empty-s">Add a milestone like Emergency Fund, New Laptop, or Family Trip with an optional target date.</div>
          <button type="button" class="btn btn-primary btn-xs" onclick="GoalsUI.openGoalModal()">+ Create First Goal</button>
        </div>`;
      } else {
        glGrid.innerHTML = customGoals.map(g => {
          const st = GoalsEngine.stats(g);
          const col = st.pct >= 100 ? 'var(--emerald)' : (g.isReserve ? 'var(--amber)' : 'var(--accent)');
          const destTxt = GoalsEngine.destLabel(g.toAcc);
          const rateTxt = st.suggestedMonthly > 0
            ? `<span class="gc-plan-pill">${UI.mask(UI.inr(st.suggestedMonthly))}/mo &middot; ${st.daysLeft}d left</span>`
            : (g.dueDate ? `<span class="gc-plan-pill">Due ${esc(DateUtil.pretty(g.dueDate))}</span>` : '');
          return `<div class="goal-card is-gl ${st.pct >= 100 ? 'done' : ''}" ondblclick="GoalsUI.openGoalModal(${escJs(g.id)})" title="Double-click to edit goal">
            <div class="gl-head">
              <div class="gc-badges">
                <span class="gc-tag kind-gl">Goal</span>
                <span class="gc-tag ${g.isReserve ? 'res' : 'wl'}">${g.isReserve ? 'Reserve' : 'Wealth'}</span>
                ${rateTxt}
              </div>
              <div class="gl-title-row">
                <div>
                  <div class="gc-name">${esc(g.name)}</div>
                  <div class="gc-dest">&rarr; ${esc(destTxt)}</div>
                </div>
                <strong class="gl-pct tnum" style="color:${col}">${st.pct}%</strong>
              </div>
            </div>
            <div class="gl-bar-track"><div class="gl-bar-fill" style="width:${st.pct}%;background:${col}"></div></div>
            <div class="gc-nums">
              <div><span>Saved</span><strong class="tnum">${UI.mask(UI.inr(st.totalSaved))}</strong></div>
              <div><span>Target</span><strong class="tnum">${UI.mask(UI.inr(st.target))}</strong></div>
              <div><span>Remaining</span><strong class="tnum">${UI.mask(UI.inr(st.remaining))}</strong></div>
            </div>
            <div class="gc-actions" ondblclick="event.stopPropagation()">
              <button type="button" class="btn btn-primary btn-xs" onclick="GoalsUI.openSettle(${escJs(g.id)})">+ Deposit</button>
              <button type="button" class="btn btn-ghost btn-xs" onclick="GoalsUI.openGoalModal(${escJs(g.id)})">Edit</button>
              <button type="button" class="btn btn-ghost btn-xs gc-del-btn" onclick="event.stopPropagation();GoalsUI.deleteById(${escJs(g.id)})" title="Delete ${esc(g.name)}">Delete</button>
            </div>
          </div>`;
        }).join('');
      }
    }

    if (presetBox) {
      const startedIds = new Set(challenges.map(g => g.presetId).filter(Boolean));
      presetBox.innerHTML = GoalsEngine.PRESETS.map(p => {
        const items = p.makeItems();
        const total = items.reduce((s, v) => s + v, 0);
        const already = startedIds.has(p.id);
        return `<div class="gp-card">
          <div class="gp-top">
            <span class="gp-tag">${esc(p.tag)}</span>
            <span class="gp-dur">${esc(p.badge)}</span>
          </div>
          <div class="gp-name">${esc(p.name)}</div>
          <div class="gp-desc">${esc(p.desc)}</div>
          <div class="gp-foot">
            <div><span class="gp-tl">Total Goal</span><strong class="gp-amt tnum">${UI.inr(total)}</strong></div>
            <button type="button" class="btn ${already ? 'btn-ghost' : 'btn-primary'} btn-xs" onclick="GoalsUI.startPreset(${escJs(p.id)})">${already ? 'Start Again' : 'Start'}</button>
          </div>
        </div>`;
      }).join('');
    }
    GoalsUI.syncPresetDrawer();
  },

  transactions() {
    const { start, end } = Ledger.cycle(Store.year, Store.month);
    const scope = el('f-scope').value;
    el('txn-win').textContent = scope === 'cycle' ? `Cycle: ${DateUtil.pretty(start)} – ${DateUtil.pretty(end)}` : 'All Time Ledger';

    // Update header filter active highlights
    ['type','cat','via'].forEach(k => el('fb-' + k).classList.toggle('active', !!ColFilter.state[k]));
    const hasFilter = ColFilter.state.type || ColFilter.state.cat || ColFilter.state.via || (el('f-q').value || '').trim();
    el('flt-reset-wrap').innerHTML = hasFilter ? `<button class="btn btn-ghost btn-xs" style="margin-left:6px" onclick="ColFilter.reset()">Reset filters &times;</button>` : '';

    const qRaw = (el('f-q').value || '').trim();
    const clrBtn = el('f-q-clr'); if (clrBtn) clrBtn.classList.toggle('show', qRaw.length > 0);
    const q = qRaw.toLowerCase();
    let list = scope === 'cycle' ? Ledger.cycleTxns(Store.year, Store.month) : [...Store.data.transactions];
    if (q) list = list.filter(t => `${t.date} ${t.type} ${t.category} ${t.subCategory} ${t.via} ${t.to} ${t.note} ${t.amount}`.toLowerCase().includes(q));
    if (ColFilter.state.type) list = list.filter(t => t.type === ColFilter.state.type);
    if (ColFilter.state.cat) list = list.filter(t => t.category === ColFilter.state.cat);
    if (ColFilter.state.via) list = list.filter(t => t.via === ColFilter.state.via || t.to === ColFilter.state.via);

    const dir = this.txnSort.dir === 'asc' ? 1 : -1;
    if (this.txnSort.col === 'amount') {
      list.sort((a, b) => ((Number(a.amount) || 0) - (Number(b.amount) || 0)) * dir || b.date.localeCompare(a.date));
    } else {
      list.sort((a, b) => (a.date.localeCompare(b.date) || ((Number(a.ts) || 0) - (Number(b.ts) || 0))) * dir);
    }
    if (el('si-date')) el('si-date').textContent = this.txnSort.col === 'date' ? (dir === -1 ? '↓' : '↑') : '';
    if (el('si-amount')) el('si-amount').textContent = this.txnSort.col === 'amount' ? (dir === -1 ? '↓' : '↑') : '';

    // Filtered summary strip + removable active filter chips
    const sumIn = list.filter(t => t.type === 'Income').reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const sumOut = list.filter(t => t.type === 'Expense' || Ledger.isReserveTxn(t)).reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const sumSav = list.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t)).reduce((s, t) => s + (Number(t.amount) || 0), 0);
    const net = sumIn - sumOut - sumSav;
    const chips = [];
    if (ColFilter.state.type) chips.push(`<button class="flt-chip" onclick="ColFilter.pick('type','')">Type: ${esc(ColFilter.state.type)} &times;</button>`);
    if (ColFilter.state.cat) chips.push(`<button class="flt-chip" onclick="ColFilter.pick('cat','')">Cat: ${esc(ColFilter.state.cat)} &times;</button>`);
    if (ColFilter.state.via) chips.push(`<button class="flt-chip" onclick="ColFilter.pick('via','')">Acc: ${esc(ColFilter.state.via)} &times;</button>`);
    if (qRaw) chips.push(`<button class="flt-chip" onclick="el('f-q').value='';Views.txnPage=1;Views.transactions()">Search: ${esc(qRaw.slice(0, 18))} &times;</button>`);
    if (el('txn-sum-bar')) {
      el('txn-sum-bar').innerHTML = `
        <span class="ts-pill in">In ${UI.mask(UI.inr(sumIn))}</span>
        <span class="ts-pill out">Out ${UI.mask(UI.inr(sumOut))}</span>
        ${sumSav > 0 ? `<span class="ts-pill">Sav ${UI.mask(UI.inr(sumSav))}</span>` : ''}
        <span class="ts-pill" style="color:${net>=0?'var(--emerald)':'var(--rose)'}">Net ${UI.mask((net>=0?'+':'')+UI.inr(net))}</span>
        ${chips.length ? `<div class="flt-chips">${chips.join('')}</div>` : ''}`;
    }

    const total = list.length;
    el('txn-cnt').textContent = total;
    const totalPages = Math.max(1, Math.ceil(total / this.txnPerPage));
    this.txnPage = Math.max(1, Math.min(this.txnPage, totalPages));
    const sIdx = (this.txnPage - 1) * this.txnPerPage;
    const slice = list.slice(sIdx, sIdx + this.txnPerPage);

    // Apply table density & Review badge
    const isCompact = Store.data.settings.density === 'compact';
    const tbl = document.querySelector('#view-transactions table');
    if (tbl) tbl.classList.toggle('compact', isCompact);
    if (el('btnDensity')) el('btnDensity').textContent = isCompact ? 'Comfortable Rows' : 'Compact Rows';
    const pCnt = (Store.data.pendingGmail || []).length;
    if (el('btnReviewGmail')) el('btnReviewGmail').style.display = pCnt > 0 ? 'inline-flex' : 'none';
    if (el('revCountBadge')) el('revCountBadge').textContent = pCnt;

    // SubCategory side-by-side in single line with icons + clickable #tags + IOU / Split badge
    el('txn-tbody').innerHTML = slice.length ? slice.map(t => {
      const isSav = t.type === 'Savings';
      const aCls = t.type === 'Income' ? 'amt-i' : t.type === 'Transfer' ? 'amt-t' : isSav ? 'amt-s' : 'amt-e';
      const sign = t.type === 'Income' ? '+' : t.type === 'Transfer' ? '⇄ ' : isSav ? '→ ' : '-';
      const vCls = Store.data.creditCards.some(c => c.name === t.via) ? 't-cc' : t.via === 'Cash' ? 't-cash' : 't-sb';
      const typeTagCls = t.type==='Income'?'t-ok':t.type==='Transfer'?'t-sb':isSav?'t-sav':'t-neu';
      const typeLbl = t.isBridge ? 'Bridge' : t.fromReserve ? 'From Reserve' : t.isReserve ? 'Reserve' : t.type;
      const isBankTr = t.type === 'Transfer' && t.via && !Store.data.creditCards.some(c => c.name === t.to);
      const allocCnt = isBankTr && t.allocGroupId ? Store.data.transactions.filter(x => x.allocParentId === t.id).length : 0;
      const allocTag = isBankTr && allocCnt ? ` <button type="button" class="alloc-pill" onclick="event.stopPropagation();Modals.openAllocTransfer('txn',${escJs(t.id)})" title="Edit split allocation">Split (${allocCnt})</button>` : '';
      const iou = t.reimbursable ? ` <span class="tag t-warn">IOU</span><button type="button" class="iou-btn" onclick="event.stopPropagation();Actions.settleIOU(${escJs(t.id)})" title="Mark reimbursed">Settled</button>` : '';
      return `<tr>
        <td style="white-space:nowrap">${DateUtil.pretty(t.date)}${t.time ? `<span class="sub-inline">${esc(t.time)}</span>` : ''}</td>
        <td><span class="tag ${typeTagCls}">${esc(typeLbl)}</span>${iou}${allocTag}</td>
        <td style="white-space:nowrap"><span class="cat-cell">${UI.catBadge(t.category)}${t.type==='Expense' ? `<strong class="cat-tap" onclick="ColFilter.openQuickCat(event,${escJs(t.id)})" title="Tap to change category">${esc(t.category)}</strong>` : `<strong>${esc(t.category)}</strong>`}${t.subCategory ? `<span class="sub-inline">&middot; ${esc(t.subCategory)}</span>` : ''}</span></td>
        <td><span class="tag ${vCls}">${esc(t.via)}</span></td>
        <td>${t.to ? `<span class="tag t-sb">&rarr; ${esc(t.to)}</span>` : '—'}</td>
        <td class="num ${aCls}">${sign}${UI.mask(UI.inr(t.amount))}</td>
        <td style="color:var(--text-2)">${UI.fmtNoteWithTags(t.note)}</td>
        <td style="white-space:nowrap">
          ${isBankTr ? `<button class="btn btn-ghost btn-xs" style="margin-right:3px;padding:3px 7px;font-size:.69rem" onclick="Modals.openAllocTransfer('txn',${escJs(t.id)})" title="Split into RD, APY, SSA, Maintenance">${allocCnt ? 'Edit Split' : 'Split'}</button>` : ''}
          ${t.type === 'Expense' && t.amount >= 1000 && !Ledger.isLoansCat(t.category) ? `<button class="btn btn-ghost btn-xs" style="margin-right:3px;padding:3px 6px;font-size:.67rem" onclick="Modals.openConvertToEmi('txn',${escJs(t.id)})" title="Convert lump-sum expense to No-Cost EMI">EMI</button>` : ''}
          <button class="act-btn" onclick="Actions.dupTxn(${escJs(t.id)})" title="Duplicate" aria-label="Duplicate transaction">${ICONS.copy}</button>
          <button class="act-btn" onclick="Modals.openTxn(${escJs(t.id)})" title="Edit" aria-label="Edit transaction">${ICONS.edit}</button>
          <button class="act-btn del" onclick="Actions.delTxn(${escJs(t.id)})" title="Delete" aria-label="Delete transaction">${ICONS.trash}</button>
        </td>
      </tr>`;
    }).join('') : `<tr><td colspan="8"><div class="empty"><p>No transactions match your current filter.</p></div></td></tr>`;

    // Mobile Card List view (<720px)
    if (el('txn-mob-list')) {
      el('txn-mob-list').innerHTML = slice.length ? slice.map(t => {
        const isSav = t.type === 'Savings';
        const aCls = t.type === 'Income' ? 'amt-i' : t.type === 'Transfer' ? 'amt-t' : isSav ? 'amt-s' : 'amt-e';
        const sign = t.type === 'Income' ? '+' : t.type === 'Transfer' ? '⇄ ' : isSav ? '→ ' : '-';
        const vCls = Store.data.creditCards.some(c => c.name === t.via) ? 't-cc' : t.via === 'Cash' ? 't-cash' : 't-sb';
        const isBankTr = t.type === 'Transfer' && t.via && !Store.data.creditCards.some(c => c.name === t.to);
        const allocCnt = isBankTr && t.allocGroupId ? Store.data.transactions.filter(x => x.allocParentId === t.id).length : 0;
        return `<div class="txn-m-card">
          <div class="txn-m-top">
            <div style="min-width:0">
              <div style="font-size:.86rem;font-weight:700">${UI.catBadge(t.category)}${t.type==='Expense' ? `<span class="cat-tap" onclick="ColFilter.openQuickCat(event,${escJs(t.id)})">${esc(t.category)}</span>` : esc(t.category)}${t.subCategory ? `<span class="sub-inline">&middot; ${esc(t.subCategory)}</span>` : ''}${t.reimbursable?` <span class="tag t-warn">IOU</span><button type="button" class="iou-btn" onclick="event.stopPropagation();Actions.settleIOU(${escJs(t.id)})" title="Mark reimbursed">Settled</button>`:''}${allocCnt?` <button type="button" class="alloc-pill" onclick="event.stopPropagation();Modals.openAllocTransfer('txn',${escJs(t.id)})">Split (${allocCnt})</button>`:''}</div>
              ${t.note ? `<div style="font-size:.74rem;color:var(--text-2);margin-top:2px">${UI.fmtNoteWithTags(t.note)}</div>` : ''}
            </div>
            <strong class="tnum ${aCls}" style="font-size:.94rem;white-space:nowrap">${sign}${UI.mask(UI.inr(t.amount))}</strong>
          </div>
          <div class="txn-m-bot">
            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
              <span>${DateUtil.pretty(t.date)}</span>
              <span class="tag ${vCls}">${esc(t.via)}</span>
              ${t.to ? `<span class="tag t-sb">&rarr; ${esc(t.to)}</span>` : ''}
            </div>
            <div style="display:flex;align-items:center;gap:2px">
              ${isBankTr ? `<button class="btn btn-ghost btn-xs" style="margin-right:2px;padding:3px 7px;font-size:.69rem" onclick="Modals.openAllocTransfer('txn',${escJs(t.id)})">${allocCnt ? 'Edit Split' : 'Split'}</button>` : ''}
              ${t.type === 'Expense' && t.amount >= 1000 && !Ledger.isLoansCat(t.category) ? `<button class="btn btn-ghost btn-xs" style="margin-right:2px;padding:3px 6px;font-size:.67rem" onclick="Modals.openConvertToEmi('txn',${escJs(t.id)})">EMI</button>` : ''}
              <button class="act-btn" onclick="Actions.dupTxn(${escJs(t.id)})" aria-label="Duplicate">${ICONS.copy}</button>
              <button class="act-btn" onclick="Modals.openTxn(${escJs(t.id)})" aria-label="Edit">${ICONS.edit}</button>
              <button class="act-btn del" onclick="Actions.delTxn(${escJs(t.id)})" aria-label="Delete">${ICONS.trash}</button>
            </div>
          </div>
        </div>`;
      }).join('') : `<div class="empty"><p>No transactions match your current filter.</p></div>`;
    }

    // Pagination bar
    if (total > 0) {
      let btns = `<button class="pg-b" onclick="Views.txnPage--;Views.transactions()" ${this.txnPage===1?'disabled':''}>Prev</button>`;
      for (let p = 1; p <= totalPages; p++) {
        if (totalPages > 7 && Math.abs(p - this.txnPage) > 2 && p !== 1 && p !== totalPages) continue;
        btns += `<button class="pg-b ${p===this.txnPage?'active':''}" onclick="Views.txnPage=${p};Views.transactions()">${p}</button>`;
      }
      btns += `<button class="pg-b" onclick="Views.txnPage++;Views.transactions()" ${this.txnPage===totalPages?'disabled':''}>Next</button>`;
      el('txn-pager').innerHTML = `<span>Showing <strong>${sIdx + 1}–${Math.min(sIdx + this.txnPerPage, total)}</strong> of <strong>${total}</strong></span><div class="pager-btns">${btns}</div>`;
    } else el('txn-pager').innerHTML = '';
  },

  budget() {
    const a = Analytics.inspect(Store.year, Store.month);
    const sortMode = Store.loadPrefs().bgtSort || 'default';
    if (el('bgt-sort')) el('bgt-sort').value = sortMode;

    // Measure actual RD (wealth vs reserve), non-RD Savings & custom Savings budgets separately
    const normB = s => String(s || '').trim().toLowerCase();
    const rdRow = a.bList.find(b => b.sysKey === 'rds');
    const rdCatName = rdRow ? rdRow.category : 'Recurring Deposits';
    const resRdRow = a.bList.find(b => b.sysKey === 'res_rds');
    const resRdCatName = resRdRow ? resRdRow.category : 'Planned Reserve RDs';
    const otherSavRow = a.bList.find(b => b.sysKey === 'other_sav');
    const otherSavCatName = otherSavRow ? otherSavRow.category : 'Savings & Investments';
    const otherResRow = a.bList.find(b => b.sysKey === 'res_other');
    const otherResCatName = otherResRow ? otherResRow.category : 'Reserves';
    const customSavSet = new Set(a.bList.filter(b => b.isSavings && !b.system).map(b => normB(b.category)));
    const rdSubSpent = {}, otherSavSubSpent = {}, otherResSubSpent = {}, customSavCatTot = {}, customSavSubTot = {};
    let rdTotalSpent = 0, resRdTotalSpent = 0, otherSavTotalSpent = 0, otherResTotalSpent = 0;
    a.tx.filter(t => t.type === 'Savings').forEach(t => {
      const amt = Number(t.amount) || 0;
      const tCatN = normB(t.category), tSubN = normB(t.subCategory);
      const isCustom = customSavSet.has(tCatN);
      if (isCustom) {
        customSavCatTot[tCatN] = (customSavCatTot[tCatN] || 0) + amt;
        if (tSubN) customSavSubTot[`${tCatN}|${tSubN}`] = (customSavSubTot[`${tCatN}|${tSubN}`] || 0) + amt;
      }
      const hitRD = Store.data.rds.find(r => (t.rdId && t.rdId === r.id) || (tSubN && tSubN === normB(r.name)));
      if (hitRD) {
        if (hitRD.isReserve) {
          const key = `${normB(resRdCatName)}|${normB(hitRD.name)}`;
          rdSubSpent[key] = (rdSubSpent[key] || 0) + amt;
          resRdTotalSpent += amt;
        } else {
          const key = `${normB(rdCatName)}|${normB(hitRD.name)}`;
          rdSubSpent[key] = (rdSubSpent[key] || 0) + amt;
          rdTotalSpent += amt;
        }
      } else if (!isCustom) {
        if (Ledger.isReserveTxn(t)) {
          const lbl = (t.subCategory || 'Other Reserve').trim();
          const key = `${normB(otherResCatName)}|${normB(lbl)}`;
          otherResSubSpent[key] = (otherResSubSpent[key] || 0) + amt;
          otherResTotalSpent += amt;
        } else {
          const lbl = (t.subCategory || 'Other Savings').trim();
          const key = `${normB(otherSavCatName)}|${normB(lbl)}`;
          otherSavSubSpent[key] = (otherSavSubSpent[key] || 0) + amt;
          otherSavTotalSpent += amt;
        }
      }
    });
    const catTotNorm = {};
    Object.entries(a.catTot || {}).forEach(([c, v]) => { const k = normB(c); catTotNorm[k] = (catTotNorm[k] || 0) + (Number(v) || 0); });
    const subCatTotNorm = {};
    Object.entries(a.subCatTot || {}).forEach(([k, v]) => {
      const sep = k.indexOf('|');
      const nk = sep >= 0 ? `${normB(k.slice(0, sep))}|${normB(k.slice(sep + 1))}` : normB(k);
      subCatTotNorm[nk] = (subCatTotNorm[nk] || 0) + (Number(v) || 0);
    });
    const spentOf = b => b.sysKey === 'rds' ? rdTotalSpent
      : b.sysKey === 'res_rds' ? resRdTotalSpent
      : b.sysKey === 'other_sav' ? otherSavTotalSpent
      : b.sysKey === 'res_other' ? otherResTotalSpent
      : (b.isSavings && !b.system) ? (customSavCatTot[normB(b.category)] || 0)
      : (catTotNorm[normB(b.category)] || 0);

    const sumExpCats = a.bList.filter(b => !b.isSavings || b.isReserve).reduce((s, b) => s + b.eff, 0);
    const sumCats = a.bList.reduce((s, b) => s + b.eff, 0);
    const cap = Number(Store.data.settings.monthlyBudgetCap) || 0;
    const tot = cap > 0 ? cap : sumCats;
    // a.totExp ALREADY includes all Reserves (Reserve RDs + non-RD Reserves) — add ONLY wealth Savings & Investments!
    const used = a.totExp + a.sav;
    const pct = tot > 0 ? Math.round(used / tot * 100) : 0;
    const col = pct > 95 ? 'var(--rose)' : pct > 75 ? 'var(--amber)' : 'var(--emerald)';

    const cyc = Ledger.cycle(Store.year, Store.month);
    // Pay-Yourself-First Zero-Based Waterfall: reflect BOTH allocated Savings/Reserve budgets AND actual RDs/Savings txns
    const wfInc = a.inc;
    const wfFixed = a.bList.filter(b => b.isPreset && !b.isSavings).reduce((s, b) => s + b.eff, 0);
    const activeWealthRD = Store.data.rds.filter(r => !r.isReserve && Ledger.rdStats(r).remMonths > 0).reduce((s, r) => s + (Number(r.amount) || 0), 0);
    const activeResRD = Store.data.rds.filter(r => !!r.isReserve && Ledger.rdStats(r).remMonths > 0).reduce((s, r) => s + (Number(r.amount) || 0), 0);
    const bgtWealthSav = a.bList.filter(b => b.isSavings && !b.isReserve).reduce((s, b) => s + b.eff, 0);
    const bgtResSav = a.bList.filter(b => b.isSavings && !!b.isReserve).reduce((s, b) => s + b.eff, 0);
    const wfSav = Math.max(a.sav, bgtWealthSav, activeWealthRD);
    const wfSink = Ledger.festivalMonthly() + Math.max(bgtResSav, activeResRD);
    const wfVar = a.bList.filter(b => !b.isPreset && !b.system && !b.isSavings).reduce((s, b) => s + b.eff, 0);
    const wfSum = wfFixed + wfSav + wfSink + wfVar;
    const wfTot = Math.max(1, wfInc, wfSum);
    const wfOver = wfInc > 0 && wfSum > wfInc;
    el('bgt-summary').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
        <div class="card-title">Monthly Budget <span style="font-size:.72rem;font-weight:500;color:var(--muted);margin-left:4px;cursor:pointer" onclick="Modals.openSettings('cycle')">${DateUtil.pretty(cyc.start)} – ${DateUtil.pretty(cyc.end)}</span></div>
        <span class="tag ${pct>95?'t-over':pct>75?'t-warn':'t-ok'}" style="font-size:.78rem;padding:3px 9px">${pct}%</span>
      </div>
      <div class="prog"><div class="prog-f" style="width:${Math.min(pct,100)}%;background:${col}"></div></div>
      <div class="bgt-stat-row">
        <div class="bgt-stat-box"><div class="l">Allocated</div><div class="v tnum">${UI.mask(UI.inr(tot))}</div></div>
        <div class="bgt-stat-box"><div class="l">Spent / RD</div><div class="v tnum" style="color:var(--rose)">${UI.mask(UI.inr(used))}</div></div>
        <div class="bgt-stat-box"><div class="l">Remaining</div><div class="v tnum" style="color:${tot-used<0?'var(--rose)':'var(--emerald)'}">${UI.mask(UI.inr(tot - used))}</div></div>
      </div>
      <div style="margin:6px 0 10px">
        <div class="wf-bar" title="Pay-Yourself-First Allocation Waterfall">
          <div style="width:${Math.round(wfFixed/wfTot*100)}%;background:#475569"></div>
          <div style="width:${Math.round(wfSav/wfTot*100)}%;background:#0d9488"></div>
          <div style="width:${Math.round(wfSink/wfTot*100)}%;background:#d97706"></div>
          <div style="width:${Math.round(wfVar/wfTot*100)}%;background:#4f46e5"></div>
        </div>
        <div class="wf-leg">
          <span><span class="wf-dot" style="background:#475569"></span>Fixed/EMI ${UI.mask(UI.inr(wfFixed))}</span>
          <span><span class="wf-dot" style="background:#0d9488"></span>Sav/RD ${UI.mask(UI.inr(wfSav))}</span>
          <span><span class="wf-dot" style="background:#d97706"></span>Reserves ${UI.mask(UI.inr(wfSink))}</span>
          <span><span class="wf-dot" style="background:#4f46e5"></span>Variable ${UI.mask(UI.inr(wfVar))}</span>
          ${wfOver ? `<span style="color:var(--rose);font-weight:700">&#9888; Over-allocated vs Income</span>` : ''}
        </div>
      </div>
      <div class="bgt-cap-row">
        <span>${cap > 0 ? (cap - sumCats >= 0 ? `Unallocated: <strong style="color:var(--emerald)">${UI.mask(UI.inr(cap - sumCats))}</strong>` : `<strong style="color:var(--rose)">Over cap by ${UI.mask(UI.inr(sumCats - cap))}</strong>`) : `Cap: Auto-summed (${UI.mask(UI.inr(sumExpCats))} exp + RD)`}${Ledger.sweepSurplus(Store.year, Store.month) > 0 ? ` &middot; <span style="color:var(--emerald)">Swept <strong>${UI.mask(UI.inr(Ledger.sweepSurplus(Store.year, Store.month)))}</strong></span> <button type="button" class="btn btn-ghost btn-xs" style="margin-left:4px" onclick="Actions.transferSweptSurplus()">Move to Savings</button>` : ''}</span>
        <div style="display:flex;align-items:center;gap:6px">
          <span>Set Cap (₹):</span>
          <input type="number" style="width:104px;padding:4px 8px;border:1px solid var(--border-strong);border-radius:7px;background:var(--surface);font-size:.8rem;font-weight:700" value="${cap || ''}" placeholder="${sumCats}" onchange="Store.data.settings.monthlyBudgetCap=Number(this.value)||0;Store.save();App.render()">
        </div>
      </div>`;

    // LIVE 50-30-20 & Japanese Kakeibo Rule Comparison vs Your Manual Budget
    const rBar = el('bgt-rules-bar');
    if (rBar) {
      const ruleBase = Math.max(1, wfInc > 0 ? wfInc : (sumCats > 0 ? sumCats : (cap > 0 ? cap : 1)));
      const curRule = (Store.data.settings && Store.data.settings.budgetRule) || '503020';
      const planDen = Math.max(1, sumCats > 0 ? sumCats : ruleBase);
      const needsSum = a.bList.filter(b => (!b.isSavings || b.isReserve) && b.cls !== 'Want').reduce((s, b) => s + b.eff, 0);
      const wantsSum = a.bList.filter(b => !b.isSavings && b.cls === 'Want').reduce((s, b) => s + b.eff, 0);
      const growthSum = a.bList.filter(b => !b.isSavings && /health|educat|school|book|fit|gym|tech/i.test(b.category)).reduce((s, b) => s + b.eff, 0);
      const wealthSum = a.bList.filter(b => b.isSavings && !b.isReserve).reduce((s, b) => s + b.eff, 0);
      const pChip = (lbl, actual, targetPct) => {
        const aPct = Math.round(actual / planDen * 100);
        const diff = aPct - targetPct;
        const cls = Math.abs(diff) <= 5 ? 'ok' : (lbl === 'Wealth' || lbl === 'Reserves/Sav' ? (diff < 0 ? 'warn' : 'ok') : (diff > 10 ? 'over' : 'warn'));
        const tag = diff === 0 ? 'on target' : `${diff > 0 ? '+' : ''}${diff}% vs ${targetPct}%`;
        return `<span class="rb-chip ${cls}">${lbl}: <strong>${aPct}%</strong> (${UI.mask(UI.inr(actual))}) · ${tag}</span>`;
      };
      const chipsHtml = curRule === 'kakeibo'
        ? pChip('Survival', Math.max(0, needsSum - growthSum), 50) + pChip('Optional', wantsSum, 20) + pChip('Growth', growthSum, 10) + pChip('Reserves/Sav', wealthSum, 20)
        : pChip('Needs', needsSum, 50) + pChip('Wants', wantsSum, 30) + pChip('Wealth', wealthSum, 20);
      rBar.innerHTML = `<div class="rb-wrap">
        <div class="rb-top">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span style="font-weight:700;color:var(--muted);font-size:.69rem;text-transform:uppercase;letter-spacing:.03em">Balance Check</span>
            <button type="button" class="rule-pill ${curRule==='503020'?'active':''}" onclick="Store.data.settings.budgetRule='503020';Store.save();Views.budget()">50-30-20</button>
            <button type="button" class="rule-pill ${curRule==='kakeibo'?'active':''}" onclick="Store.data.settings.budgetRule='kakeibo';Store.save();Views.budget()">Kakeibo</button>
          </div>
          <span class="card-sub">Based on your set budget (${UI.mask(UI.inr(sumCats))})</span>
        </div>
        <div class="rb-cmp">${chipsHtml}</div>
      </div>`;
    }

    // Pending Fixed Presets count on button (desktop & mobile menu)
    const tx = Ledger.cycleTxns(Store.year, Store.month);
    const pendPresets = Store.data.budgets.filter(b => b.isPreset && b.amount > 0 && !Ledger.isPresetPaid(tx, b)).length;
    const presetTxt = pendPresets ? `Fixed Bills (${pendPresets})` : 'Bills Logged ✓';
    el('btnLogPresets').textContent = presetTxt;
    if (el('bm-presets-btn')) el('bm-presets-btn').textContent = presetTxt;

    // Multi-Select "Leftover from last month" Dropdown (strictly excludes reset / sweep / rollover!)
    const cf = Ledger.carryForward(Store.year, Store.month), mode = Store.data.settings.cfMode;
    const isCfLocked = b => b.rollover === 'reset' || b.rollover === 'sweep' || b.rollover === 'rollover';
    const eligibleNames = new Set(Store.data.budgets.filter(b => !isCfLocked(b)).map(b => b.category));
    const tgts = (Store.data.settings.cfTargets || []).filter(c => eligibleNames.has(c));
    const swept = Ledger.sweepSurplus(Store.year, Store.month);
    const cfTxt = mode === 'off' ? 'Leftover: Off ▾' : mode === 'save' ? `Leftover: Save ▾` : `Leftover (${tgts.length}) ▾`;
    el('cfBtn').textContent = cfTxt;
    if (el('bm-cf-btn')) el('bm-cf-btn').textContent = mode === 'off' ? 'Leftover (Off)' : mode === 'save' ? 'Leftover (Save)' : `Leftover (${tgts.length})`;
    el('cfMenu').innerHTML = `
      <div style="font-size:.76rem;font-weight:700;margin-bottom:6px">Prev Cycle Surplus: <span class="tnum" style="color:${cf>=0?'var(--emerald)':'var(--rose)'}">${UI.mask((cf>=0?'+':'')+UI.inr(cf))}</span></div>
      ${swept > 0 ? `<div style="font-size:.71rem;color:var(--emerald);margin-bottom:6px">Swept to Savings: <strong class="tnum">${UI.mask(UI.inr(swept))}</strong></div>` : ''}
      <select style="width:100%;padding:6px 8px;border:1px solid var(--border-strong);border-radius:7px;background:var(--surface);font-size:.78rem;font-weight:600" onchange="Store.data.settings.cfMode=this.value;Store.save();App.render()">
        <option value="categories"${mode==='categories'?' selected':''}>Split Across Selected Categories</option>
        <option value="save"${mode==='save'?' selected':''}>Keep as Extra Savings</option>
        <option value="off"${mode==='off'?' selected':''}>Disabled</option>
      </select>
      ${mode === 'categories' ? `
        <div style="display:flex;justify-content:space-between;margin-top:8px;padding-bottom:4px;border-bottom:1px solid var(--border);font-size:.72rem">
          <a href="#" onclick="event.preventDefault();Actions.setAllCF(true)" style="color:var(--accent);font-weight:600;text-decoration:none">Select All</a>
          <a href="#" onclick="event.preventDefault();Actions.setAllCF(false)" style="color:var(--rose);font-weight:600;text-decoration:none">Unselect All</a>
        </div>
        <div class="ms-list">${Store.data.budgets.map(b => {
          const locked = isCfLocked(b);
          const ruleLbl = b.rollover === 'sweep' ? 'back to salary' : b.rollover === 'rollover' ? 'keeps unused' : b.rollover === 'reset' ? 'resets monthly' : '';
          return `<label class="ms-opt${locked ? ' locked' : ''}" title="${locked ? 'Excluded — rule is ' + ruleLbl : 'Included in leftover split'}"><input type="checkbox" ${!locked && tgts.includes(b.category)?'checked':''} ${locked?'disabled':''} onchange="Actions.toggleCF(${escJs(b.category)},this.checked)"><span>${esc(b.category)}${locked ? ` <span class="sub-inline">(${ruleLbl})</span>` : ''}</span></label>`;
        }).join('')}</div>` : ''}`;

    // Sort categories according to user preference
    const sortedList = [...a.bList];
    if (sortMode === 'amount') sortedList.sort((x, y) => (y.eff || 0) - (x.eff || 0));
    else if (sortMode === 'need') sortedList.sort((x, y) => ((x.cls === 'Want' ? 1 : 0) - (y.cls === 'Want' ? 1 : 0)) || ((y.eff || 0) - (x.eff || 0)));
    else if (sortMode === 'az') sortedList.sort((x, y) => String(x.category || '').localeCompare(String(y.category || '')));

    const withSubs = sortedList.filter(b => b.subs && b.subs.length);
    const anyClosed = withSubs.some(b => !UI.bgtOpen[b.category]);
    if (el('btnToggleBgtSubs')) {
      el('btnToggleBgtSubs').style.display = withSubs.length ? 'inline-flex' : 'none';
      el('btnToggleBgtSubs').textContent = anyClosed ? 'Expand' : 'Collapse';
    }
    if (el('bm-expand-btn')) {
      el('bm-expand-btn').style.display = withSubs.length ? 'flex' : 'none';
      el('bm-expand-btn').textContent = anyClosed ? 'Expand Subcategories' : 'Collapse Subcategories';
    }

    const pacePct = Math.min(100, Math.max(0, Math.round(a.elapsed / a.totalDays * 100)));
    const paceTitle = `Cycle pace: ${pacePct}% (Day ${a.elapsed}/${a.totalDays})`;
    const bgtCatsNorm = new Set(a.bList.map(b => normB(b.category)));
    const unbgtEntries = Object.entries(a.catTot).filter(([cat, amt]) => !bgtCatsNorm.has(normB(cat)) && amt > 0);
    const unbgtTotal = unbgtEntries.reduce((s, [, amt]) => s + amt, 0);
    const unbgtSub = unbgtEntries.map(([c]) => c).join(', ');
    const subSpentVal = (b, s) => {
      const key = `${normB(b.category)}|${normB(s.name)}`;
      if (b.sysKey === 'rds' || b.sysKey === 'res_rds') return rdSubSpent[key] || 0;
      if (b.sysKey === 'other_sav') return otherSavSubSpent[key] || 0;
      if (b.sysKey === 'res_other') return otherResSubSpent[key] || 0;
      if (b.isSavings && !b.system) return customSavSubTot[key] || 0;
      return subCatTotNorm[key] || 0;
    };

    el('bgt-tbody').innerHTML = sortedList.map(b => {
      const sp = spentOf(b), p = b.eff > 0 ? Math.round(sp / b.eff * 100) : (sp > 0 ? 100 : 0);
      const barCol = b.isSavings ? (p >= 100 ? 'var(--emerald)' : 'var(--teal)') : (p > 100 || (!b.eff && sp > 0) ? 'var(--rose)' : p > 75 ? 'var(--amber)' : 'var(--emerald)');
      const hasSubs = !!(b.subs && b.subs.length);
      const isOpen = hasSubs && !!UI.bgtOpen[b.category];
      const cfBadge = b.cfAdj ? `<span class="bgt-cf-pill ${b.cfAdj > 0 ? 'pos' : 'neg'}" title="Carry-forward / rollover adjustment">${b.cfAdj > 0 ? '+' : ''}${UI.mask(UI.inr(b.cfAdj))}</span>` : '';
      const badge = b.isReserve ? '<span class="bgt-micro fix" style="background:var(--amber-soft);color:var(--amber)" title="Reserve set-aside (counts as planned expense)">R</span>' : b.isSavings ? '<span class="bgt-micro sav" title="Savings / Investment (wealth)">S</span>' : (b.isPreset ? '<span class="bgt-micro fix" title="Fixed monthly preset">P</span>' : '') + (b.system ? '<span class="bgt-micro auto" title="Auto-synced from Loans / Sinking Funds">A</span>' : '');
      const chev = hasSubs
        ? `<button type="button" class="bgt-chev ${isOpen ? 'open' : ''}" aria-label="Toggle subcategories" onclick="event.stopPropagation();UI.toggleBgtOpen(${escJs(b.category)})">&#9656;</button>`
        : `<span style="display:inline-block;width:21px"></span>`;
      const subRows = isOpen ? b.subs.map(s => {
        const ssp = subSpentVal(b, s);
        const spct = s.amount > 0 ? Math.round(ssp / s.amount * 100) : (ssp > 0 ? 100 : 0);
        return `<tr class="sub-bgt-row">
          <td><span class="sub-bgt-name">&lfloor; ${esc(s.name)}</span>${s.isFixed ? '<span class="bgt-micro fix" title="Fixed monthly subcategory preset">F</span>' : ''}</td>
          <td class="num">${UI.mask(UI.inr(s.amount))}</td>
          <td class="num">${UI.mask(UI.inr(ssp))}</td>
          <td class="num" style="color:${s.amount-ssp<0?'var(--rose)':'var(--emerald)'}">${UI.mask(UI.inr(s.amount - ssp))}</td>
          <td><span class="tag ${b.isSavings?(spct>=100?'t-ok':'t-warn'):(spct>100||(!s.amount&&ssp>0)?'t-over':spct>75?'t-warn':'t-ok')}">${!s.amount&&ssp>0?'Over':spct+'%'}</span></td>
          <td></td>
        </tr>`;
      }).join('') : '';
      const statusTag = b.isSavings
        ? `<span class="tag ${p>=100?'t-ok':'t-warn'}">${p>=100?'Done':p+'%'}</span>`
        : `<span class="tag ${p>100||(!b.eff&&sp>0)?'t-over':p>75?'t-warn':'t-ok'}">${!b.eff&&sp>0?'Over':p+'%'}</span>`;
      return `<tr class="${hasSubs ? 'bgt-row-click' : ''}" ${hasSubs ? `onclick="UI.toggleBgtOpen(${escJs(b.category)})"` : ''}>
        <td>${chev}${UI.catBadge(b.category)}<strong>${esc(b.category)}</strong><span class="nw-dot ${b.cls==='Want'?'want':''}" title="${esc(b.cls||'Need')}"></span>${badge}${b.rollover==='rollover'?'<span class="bgt-micro roll adv-only" title="Rolls over surplus monthly">&#8635;</span>':b.rollover==='sweep'?'<span class="bgt-micro auto adv-only" title="Sweeps surplus to Savings">&#8599;</span>':''}</td>
        <td class="num"><strong>${UI.mask(UI.inr(b.eff))}</strong>${cfBadge}</td>
        <td class="num">${UI.mask(UI.inr(sp))}</td>
        <td class="num" style="font-weight:700;color:${!b.isSavings&&b.eff-sp<0?'var(--rose)':'var(--emerald)'}">${UI.mask(UI.inr(b.eff - sp))}</td>
        <td title="${paceTitle}"><div class="pace-bar-inline"><div class="prog-wrap"><div class="prog"><div class="prog-f" style="width:${Math.min(p,100)}%;background:${barCol}"></div></div>${!b.isPreset ? `<span class="pace-tick" style="left:${pacePct}%"></span>` : ''}</div>${statusTag}</div></td>
        <td style="white-space:nowrap" onclick="event.stopPropagation()">${b.system ? `<button class="act-btn" onclick="Modals.openBudget(null,${escJs(b.sysKey)})" aria-label="Edit budget">${ICONS.edit}</button>` : `<button class="act-btn" onclick="Modals.openBudget(${b.idx})" aria-label="Edit budget">${ICONS.edit}</button><button class="act-btn del" onclick="Actions.delBudget(${b.idx})" aria-label="Delete budget">${ICONS.trash}</button>`}</td>
      </tr>${subRows}`;
    }).join('') + (unbgtTotal > 0 ? `<tr class="unbgt-row" style="cursor:pointer" onclick="Router.go('transactions',{type:'Expense'})">
      <td><span style="display:inline-block;width:21px"></span>Unbudgeted <span class="sub-inline">(${esc(unbgtSub)})</span></td>
      <td class="num">${UI.mask(UI.inr(0))}</td>
      <td class="num">${UI.mask(UI.inr(unbgtTotal))}</td>
      <td class="num">${UI.mask(UI.inr(-unbgtTotal))}</td>
      <td><span class="tag t-warn">No Limit</span></td>
      <td style="white-space:nowrap" onclick="event.stopPropagation()"><button class="act-btn" onclick="Modals.openBudgetPrefill(${escJs(unbgtEntries[0][0])})" title="Set limit for ${esc(unbgtEntries[0][0])}" aria-label="Edit unbudgeted category">${ICONS.edit}</button></td>
    </tr>` : '');

    el('bgt-mob-list').innerHTML = sortedList.map(b => {
      const sp = spentOf(b), p = b.eff > 0 ? Math.round(sp / b.eff * 100) : (sp > 0 ? 100 : 0);
      const barCol = b.isSavings ? (p >= 100 ? 'var(--emerald)' : 'var(--teal)') : (p > 100 || (!b.eff && sp > 0) ? 'var(--rose)' : p > 75 ? 'var(--amber)' : 'var(--emerald)');
      const hasSubs = !!(b.subs && b.subs.length);
      const isOpen = hasSubs && !!UI.bgtOpen[b.category];
      const badge = b.isReserve ? '<span class="bgt-micro fix" style="background:var(--amber-soft);color:var(--amber)">R</span>' : b.isSavings ? '<span class="bgt-micro sav">S</span>' : (b.isPreset ? '<span class="bgt-micro fix">P</span>' : '') + (b.system ? '<span class="bgt-micro auto">A</span>' : '');
      const subMob = isOpen ? `<div class="sub-bgt-mob">${b.subs.map(s => {
        const ssp = subSpentVal(b, s);
        const spct = s.amount > 0 ? Math.round(ssp / s.amount * 100) : (ssp > 0 ? 100 : 0);
        return `<div class="sub-bgt-m-item">
          <span>&lfloor; ${esc(s.name)}</span>
          <span class="tnum">${UI.mask(UI.inr(ssp))} / ${UI.mask(UI.inr(s.amount))} <span class="tag ${b.isSavings?(spct>=100?'t-ok':'t-warn'):(spct>100||(!s.amount&&ssp>0)?'t-over':spct>75?'t-warn':'t-ok')}" style="margin-left:4px">${!s.amount&&ssp>0?'Over':spct+'%'}</span></span>
        </div>`;
      }).join('')}</div>` : '';
      return `<div class="bgt-m-card">
        <div class="bgt-m-top" ${hasSubs ? `style="cursor:pointer" onclick="UI.toggleBgtOpen(${escJs(b.category)})"` : ''}>
          <div>${hasSubs ? `<button type="button" class="bgt-chev ${isOpen ? 'open' : ''}" aria-label="Toggle subcategories">&#9656;</button>` : ''}${UI.catBadge(b.category)}<strong>${esc(b.category)}</strong><span class="nw-dot ${b.cls==='Want'?'want':''}" title="${esc(b.cls||'Need')}"></span>${badge}</div>
          <span class="tag ${b.isSavings?(p>=100?'t-ok':'t-warn'):(p>100||(!b.eff&&sp>0)?'t-over':p>75?'t-warn':'t-ok')}">${b.isSavings&&p>=100?'Done':(!b.eff&&sp>0?'Over':p+'%')}</span>
        </div>
        <div class="prog-wrap" title="${paceTitle}"><div class="prog"><div class="prog-f" style="width:${Math.min(p,100)}%;background:${barCol}"></div></div>${!b.isPreset ? `<span class="pace-tick" style="left:${pacePct}%"></span>` : ''}</div>
        <div class="bgt-m-meta">
          <span>${b.isSavings?'Deposited':'Spent'} <strong>${UI.mask(UI.inr(sp))}</strong> / ${UI.mask(UI.inr(b.eff))}</span>
          <div style="display:flex;align-items:center;gap:6px">
            <strong style="color:${!b.isSavings&&b.eff-sp<0?'var(--rose)':'var(--emerald)'}">${UI.mask(UI.inr(b.eff-sp))}</strong>
            ${b.system ? `<button class="act-btn" onclick="Modals.openBudget(null,${escJs(b.sysKey)})" aria-label="Edit budget">${ICONS.edit}</button>` : `<button class="act-btn" onclick="Modals.openBudget(${b.idx})" aria-label="Edit budget">${ICONS.edit}</button><button class="act-btn del" onclick="Actions.delBudget(${b.idx})" aria-label="Delete budget">${ICONS.trash}</button>`}
          </div>
        </div>${subMob}
      </div>`;
    }).join('') + (unbgtTotal > 0 ? `<div class="bgt-m-card" style="background:var(--amber-soft);border-color:var(--amber-border);cursor:pointer" onclick="Router.go('transactions',{type:'Expense'})">
      <div class="bgt-m-top" style="margin-bottom:0">
        <div><strong>Unbudgeted</strong> <span class="card-sub">(${esc(unbgtSub)})</span></div>
        <div style="display:flex;align-items:center;gap:6px">
          <strong class="tnum" style="color:var(--amber)">${UI.mask(UI.inr(unbgtTotal))}</strong>
          <button class="act-btn" onclick="event.stopPropagation();Modals.openBudgetPrefill(${escJs(unbgtEntries[0][0])})" aria-label="Set limit">${ICONS.edit}</button>
        </div>
      </div>
    </div>` : '');

    // 3-Month Trend vs Budget (for forward budgeting: Budget Limit vs Actual Spend incl. Reserves vs Wealth Savings)
    const bc = UI.brandColors();
    const tMonths = [];
    for (let k = 2; k >= 0; k--) {
      let ty = Store.year, tm = Store.month - k;
      while (tm < 0) { tm += 12; ty--; }
      const mtx = Ledger.cycleTxns(ty, tm);
      const mExp = mtx.filter(t => (t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve) || (t.type === 'Savings' && Ledger.isReserveTxn(t))).reduce((s, t) => s + (Number(t.amount) || 0), 0);
      const mSav = mtx.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t)).reduce((s, t) => s + (Number(t.amount) || 0), 0);
      const mBgtList = Ledger.effectiveBudgets(ty, tm);
      const mCap = Number(Store.data.settings.monthlyBudgetCap) || 0;
      const mBgt = mCap > 0 ? mCap : mBgtList.reduce((s, b) => s + b.eff, 0);
      tMonths.push({ ty, tm, lbl: `${MSH[tm]} '${String(ty).slice(-2)}`, exp: Math.round(mExp), sav: Math.round(mSav), bgt: Math.round(mBgt), hasData: mtx.length > 0 });
    }
    const activeMs = tMonths.filter(x => x.hasData);
    const avgExp = activeMs.length ? Math.round(activeMs.reduce((s, x) => s + x.exp, 0) / activeMs.length) : 0;
    const avgSav = activeMs.length ? Math.round(activeMs.reduce((s, x) => s + x.sav, 0) / activeMs.length) : 0;
    if (el('bgt-trend-sub')) {
      el('bgt-trend-sub').textContent = activeMs.length
        ? `Avg spend ${UI.mask(UI.inr(avgExp))} · Avg saved ${UI.mask(UI.inr(avgSav))} (${activeMs.length} mo) — click bar to switch`
        : 'Log transactions across cycles to tune future budgets';
    }
    UI.chart('ch-bgt', {
      type: 'bar',
      data: {
        labels: tMonths.map(x => x.lbl),
        datasets: [
          { label:'Budget Limit', data:tMonths.map(x => x.bgt), backgroundColor: bc.accent + '2b', borderColor: bc.accent + '88', borderWidth: 1.5, borderRadius:6 },
          { label:'Expense & Reserves', data:tMonths.map(x => x.exp), backgroundColor:tMonths.map(x => x.bgt > 0 && x.exp > x.bgt ? bc.rose : bc.accent), borderRadius:6 },
          { label:'Savings & Invest', data:tMonths.map(x => x.sav), backgroundColor:'#0d9488', borderRadius:6 }
        ]
      },
      options: {
        responsive:true, maintainAspectRatio:false,
        onClick: (_, elems) => {
          if (elems && elems.length && tMonths[elems[0].index]) {
            const pick = tMonths[elems[0].index];
            Store.year = pick.ty; Store.month = pick.tm;
            if (el('yearSel')) el('yearSel').value = Store.year;
            if (el('monthSel')) el('monthSel').value = Store.month;
            App.render();
          }
        },
        plugins:{ legend:{ position:'bottom', labels:{ boxWidth:10, padding:10, font:{size:11} } } },
        scales:{ y:{ beginAtZero:true }, x:{ grid:{ display:false } } }
      }
    });

    const ann = Store.data.events.reduce((s, e) => s + e.amount, 0);
    el('fest-sub').textContent = `Annual Sinking Funds: ${UI.mask(UI.inr(ann))} → Reserve ${UI.mask(UI.inr(Math.round(ann/12)))}/mo`;
    el('fest-grid').innerHTML = Store.data.events.map(e => `
      <div class="fest-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
          <strong style="font-size:.83rem">${esc(e.name)}</strong>
          <div style="display:flex;align-items:center;gap:2px">
            <button class="act-btn" onclick="Modals.openEvent(${escJs(e.id)})" aria-label="Edit sinking fund">${ICONS.edit}</button>
            <button class="act-btn del" onclick="Actions.delEvent(${escJs(e.id)})" aria-label="Delete sinking fund">${ICONS.trash}</button>
          </div>
        </div>
        <div class="card-sub"><span class="tag t-neu" style="margin-right:4px">${esc(e.kind||'Festival')}</span>${MS[e.month]} · ${UI.mask(UI.inr(e.amount))}/yr</div>
        <div style="font-size:.76rem;font-weight:700;color:var(--accent);margin-top:4px">${UI.mask(UI.inr(Math.round(e.amount/12)))}/mo</div>
      </div>`).join('');
  },

  setSpendMode(mode, btn) { this.spendMode = mode; btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active')); btn.classList.add('active'); this.analytics(); },

  analytics() {
    const a = Analytics.inspect(Store.year, Store.month);
    const rate = a.inc > 0 ? Math.round(a.sav / a.inc * 100) : 0;
    let yInc = 0, yExp = 0, ySav = 0; const yr = [];
    for (let m = 0; m < 12; m++) {
      const tx = Ledger.cycleTxns(Store.year, m);
      const i = tx.filter(t=>t.type==='Income').reduce((s,t)=>s+t.amount,0);
      const e = tx.filter(t=>(t.type==='Expense' && t.category!=='Reconciliation' && !t.fromReserve) || (t.type==='Savings' && Ledger.isReserveTxn(t))).reduce((s,t)=>s+t.amount,0);
      const sv = tx.filter(t=>t.type==='Savings' && !Ledger.isReserveTxn(t)).reduce((s,t)=>s+t.amount,0);
      yInc += i; yExp += e; ySav += sv; yr.push({ m, i, e });
    }

    el('an-kpis').innerHTML = `
      <div class="ks-card"><div class="ks-top"><span class="ks-lbl">${Store.year} Income</span></div><div class="ks-val tnum" style="color:var(--emerald)">${UI.mask(UI.inr(yInc))}</div><div class="ks-foot"><span>Total inflow</span></div></div>
      <div class="ks-card"><div class="ks-top"><span class="ks-lbl">${Store.year} Expense</span></div><div class="ks-val tnum">${UI.mask(UI.inr(yExp))}</div><div class="ks-foot"><span>Total outflow</span></div></div>
      <div class="ks-card"><div class="ks-top"><span class="ks-lbl">${Store.year} Savings</span></div><div class="ks-val tnum" style="color:var(--accent)">${UI.mask(UI.inr(ySav))}</div><div class="ks-foot"><span>RD &amp; investments</span></div></div>
      <div class="ks-card"><div class="ks-top"><span class="ks-lbl">Savings Rate</span></div><div class="ks-val tnum" style="color:${rate>=20?'var(--emerald)':'var(--amber)'}">${rate}%</div><div class="ks-foot"><span>Current cycle</span><span class="ks-pill ${rate>=20?'dn':'warn'}">Goal 20%</span></div></div>`;

    if (this.spendMode === 'monthly') {
      el('spend-title').textContent = 'Income vs Expense (Annual)';
      UI.chart('ch-spend', {
        type: 'bar',
        data: { labels: MSH, datasets: [{ label:'Income', data:yr.map(r=>r.i), backgroundColor:'#047857', borderRadius:4 }, { label:'Expense', data:yr.map(r=>r.e), backgroundColor:'#b47b1e', borderRadius:4 }] },
        options: { responsive:true, maintainAspectRatio:false, scales:{ y:{beginAtZero:true}, x:{grid:{display:false}} } }
      });
    } else {
      el('spend-title').textContent = 'Daily Spend Cycle';
      const { start, end } = Ledger.cycle(Store.year, Store.month);
      const exps = a.tx.filter(t => t.type === 'Expense' && t.category !== 'Reconciliation');
      const labels = [], data = [];
      for (let d = start; d <= end; d = DateUtil.add(d, 1)) {
        labels.push(DateUtil.pretty(d)); data.push(exps.filter(t => t.date === d).reduce((s, t) => s + t.amount, 0));
      }
      UI.chart('ch-spend', {
        type: 'bar',
        data: { labels, datasets: [{ data, backgroundColor: UI.brandColors().accent, borderRadius:3 }] },
        options: { responsive:true, maintainAspectRatio:false, plugins:{legend:{display:false}}, scales:{ y:{beginAtZero:true}, x:{grid:{display:false}, ticks:{font:{size:9}}} } }
      });
    }

    const burn = a.totExp / a.elapsed, proj = Math.round(burn * a.totalDays);
    el('an-forecast').innerHTML = `
      <div class="forecast-card">
        <div class="fc-row"><span>Daily Burn Rate</span><strong class="tnum">${UI.mask(UI.inr(burn))}/day</strong></div>
        <div class="fc-row"><span>Projected Cycle Expense</span><strong class="tnum" style="color:#fda4af">${UI.mask(UI.inr(proj))}</strong></div>
        <div class="fc-row"><span>Projected Net Surplus</span><strong class="tnum" style="color:${a.inc-proj>=0?'#6ee7b7':'#fda4af'}">${UI.mask(UI.inr(a.inc - proj))}</strong></div>
        <div class="fc-row"><span>Cycle Savings Rate</span><strong class="tnum" style="color:#a5b4fc">${rate}%</strong></div>
        <div style="font-size:.72rem;color:#94a3b8;margin-top:10px">Day ${a.elapsed} of ${a.totalDays} · ${a.remDays} days remaining</div>
      </div>`;

    const py = Store.month === 0 ? Store.year - 1 : Store.year, pm = Store.month === 0 ? 11 : Store.month - 1;
    const pTot = {};
    Ledger.cycleTxns(py, pm).filter(t => (t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve) || (t.type === 'Savings' && Ledger.isReserveTxn(t)))
      .forEach(t => pTot[t.category] = (pTot[t.category] || 0) + t.amount);
    const cats = [...new Set([...Object.keys(a.catTot), ...Object.keys(pTot)])];
    el('an-mom').innerHTML = cats.length ? `<table><thead><tr><th>Category</th><th class="num">${MSH[pm]}</th><th class="num">${MSH[Store.month]}</th><th class="num">Variance</th></tr></thead><tbody>` +
      cats.map(c => {
        const pv = pTot[c] || 0, cv = a.catTot[c] || 0, d = pv > 0 ? Math.round((cv - pv) / pv * 100) : (cv > 0 ? 100 : 0);
        return `<tr><td><strong>${esc(c)}</strong></td><td class="num">${UI.mask(UI.inr(pv))}</td><td class="num">${UI.mask(UI.inr(cv))}</td><td class="num"><span class="delta ${d>5?'d-up':d<-5?'d-dn':'d-neu'}">${d>0?'+':''}${d}%</span></td></tr>`;
      }).join('') + '</tbody></table>' : '<div class="empty"><p>Log transactions across 2 cycles to see variance.</p></div>';

    el('an-audit').innerHTML = a.flags.map(f => `<div class="audit-item ${esc(f.sev)}"><strong>${esc(f.title)}</strong><div class="card-sub">${esc(f.desc)}</div></div>`).join('');
  },

  accounts() {
    const { start, end } = Ledger.cycle(Store.year, Store.month);
    const tdAcc = DateUtil.today();
    const isCurrentCycle = (tdAcc >= start && tdAcc <= end);
    const balCutoff = isCurrentCycle ? tdAcc : end;
    const { bank, cc } = Ledger.balancesUpTo(balCutoff);
    const td = tdAcc;
    const totBank = Object.values(bank).reduce((s, v) => s + v, 0);
    const totCC = Object.values(cc).reduce((s, v) => s + v, 0);
    const totLoan = Store.data.loans.reduce((s, l) => s + Ledger.loanStats(l).remPayable, 0);
    const ytdSav = Store.data.transactions.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t) && t.date.startsWith(String(Store.year))).reduce((s, t) => s + t.amount, 0);
    const pendingReimb = Store.data.transactions.filter(t => t.reimbursable && t.type === 'Expense').reduce((s, t) => s + (Number(t.amount) || 0), 0);
    // Emergency Fund Runway (Emergency account if present, else total liquid bank/cash vs 3-mo avg expense)
    const emAcc = Store.data.accounts.find(a => /emerg/i.test(a.name || a.id));
    const emBal = emAcc ? Math.max(0, bank[emAcc.id] || 0) : Math.max(0, totBank);
    const moExps = [];
    for (let k = 0; k < 3; k++) {
      let ry = Store.year, rm = Store.month - k;
      while (rm < 0) { rm += 12; ry--; }
      const rtx = Ledger.cycleTxns(ry, rm);
      if (!rtx.length) continue;
      moExps.push(rtx.filter(t => (t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve) || (t.type === 'Savings' && Ledger.isReserveTxn(t))).reduce((s, t) => s + (Number(t.amount) || 0), 0));
    }
    const avgMoExp = moExps.length ? moExps.reduce((s, v) => s + v, 0) / moExps.length : 0;
    const runwayMo = avgMoExp > 0 ? Math.round(emBal / avgMoExp * 10) / 10 : 0;
    const runwayTag = avgMoExp > 0
      ? `<div style="font-size:.69rem;margin-top:3px;color:${runwayMo>=6?'#6ee7b7':runwayMo>=3?'#fde68a':'#fda4af'}">${runwayMo} mo ${emAcc?'emergency ':'cash '}runway (goal 6 mo)</div>`
      : '';

    el('acc-wealth').innerHTML = `
      <div class="wb-main"><div class="l">Net Liquid Worth (Banks − CC)</div><div class="v tnum">${UI.mask(UI.inr(totBank - totCC))}</div>${pendingReimb > 0 ? `<div style="font-size:.72rem;color:#fde68a;margin-top:4px;cursor:pointer;text-decoration:underline" onclick="Router.go('transactions',{type:'Expense'})">+ ${UI.mask(UI.inr(pendingReimb))} pending IOU (view &amp; settle)</div>` : ''}</div>
      <div class="wb-stat"><div class="l">Total Bank &amp; Cash</div><div class="v tnum" style="color:#6ee7b7">${UI.mask(UI.inr(totBank))}</div>${runwayTag}</div>
      <div class="wb-stat"><div class="l">${Store.year} Savings Logged</div><div class="v tnum" style="color:#7dd3fc">${UI.mask(UI.inr(ytdSav))}</div></div>
      <div class="wb-stat"><div class="l">Total Debt (CC + Loans)</div><div class="v tnum" style="color:#fda4af">${UI.mask(UI.inr(Math.max(0, totCC) + totLoan))}</div></div>`;

    el('acc-banks').innerHTML = Store.data.accounts.map(a => `
      <div class="bank-tile" style="--bk-col:${esc(a.color)}" onclick="Modals.openStatement(${escJs(a.id)},'bank')">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span style="font-size:.78rem;font-weight:700;text-transform:uppercase;color:var(--text-2)">${esc(a.name)}${a.last4 ? ` <span style="opacity:.6">··${esc(a.last4)}</span>` : ''}</span>
          <div>
            <button class="act-btn" onclick="event.stopPropagation();Modals.openAccount(${escJs(a.id)})" aria-label="Edit account">${ICONS.edit}</button>
            ${Store.data.accounts.length > 1 ? `<button class="act-btn del" onclick="event.stopPropagation();Actions.delAccount(${escJs(a.id)})" aria-label="Delete account">${ICONS.trash}</button>` : ''}
          </div>
        </div>
        <div class="tnum" style="font-size:1.38rem;font-weight:800;margin:8px 0 4px">${UI.mask(UI.inr(bank[a.id] || 0))}</div>
        <div class="bank-foot">
          <span class="card-sub">Open ${UI.mask(UI.inr(a.opening))}</span>
          <button class="btn btn-ghost btn-xs" onclick="event.stopPropagation();Modals.openTxn(null,'Transfer',${escJs(a.id)})" title="Quick Transfer from ${esc(a.name)}">&#8644; Transfer</button>
        </div>
      </div>`).join('');

    el('acc-ccs').innerHTML = Store.data.creditCards.length ? Store.data.creditCards.map(c => {
      const sp = Ledger.ccStatementSplit(c, end);
      const rawBal = sp.total;
      const due = Math.max(0, rawBal);
      const isCredit = rawBal < 0;
      const pct = c.limit && due > 0 ? Math.round(due / c.limit * 100) : 0;
      const utilCol = pct > 70 ? 'var(--rose)' : pct >= 30 ? 'var(--amber)' : 'var(--emerald)';
      const dueISO = Ledger.dueDateInCycle(c.dueDay, Store.year, Store.month);
      const over = isCurrentCycle && sp.billed > 0 && td > dueISO;
      return `<div class="cc-tile" style="--cc-col:${over?'var(--rose)':esc(c.color)}">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong style="font-size:.84rem">${esc(c.name)}${c.last4 ? ` <span style="font-weight:500;color:var(--muted)">··${esc(c.last4)}</span>` : ''}</strong>
          <div style="display:flex;gap:4px;align-items:center">
            ${due > 0 ? `<button class="btn btn-primary btn-xs" onclick="Modals.openPayCC(${escJs(c.name)},${sp.billed > 0 ? sp.billed : due})">Pay</button>` : isCredit ? '<span class="tag t-sb">CR</span>' : '<span class="tag t-ok">Paid</span>'}
            <button class="act-btn" onclick="Modals.openCC(${escJs(c.name)})" aria-label="Edit card">${ICONS.edit}</button>
            <button class="act-btn del" onclick="Actions.delCC(${escJs(c.name)})" aria-label="Delete card">${ICONS.trash}</button>
          </div>
        </div>
        <div class="tnum" style="font-size:1.12rem;font-weight:800;margin:4px 0;color:${over?'var(--rose)':isCredit?'var(--sky)':'var(--text)'}">${isCredit ? UI.mask('+' + UI.inr(Math.abs(rawBal))) : UI.mask(UI.inr(due))}</div>
        ${due > 0 ? `<div class="cc-split"><span>Billed: <strong class="tnum">${UI.mask(UI.inr(sp.billed))}</strong></span><span>Unbilled: <strong class="tnum">${UI.mask(UI.inr(sp.unbilled))}</strong></span></div>` : ''}
        <div class="prog" style="margin:6px 0"><div class="prog-f" style="width:${Math.min(pct,100)}%;background:${utilCol}"></div></div>
        <div style="display:flex;justify-content:space-between;font-size:.72rem;color:var(--muted);align-items:center;gap:6px">
          <span class="${over?'due-flag':''}">${over ? 'OVERDUE · ' : ''}Stmt ${c.statementDay||15} · Due ${c.dueDay} (${pct}%)</span>
          <span style="display:flex;gap:10px;white-space:nowrap">
            <a href="#" onclick="event.preventDefault();Modals.openReconcile(${escJs(c.name)},'cc',${rawBal})" style="color:var(--muted);font-weight:600;text-decoration:none">Reconcile</a>
            <a href="#" onclick="event.preventDefault();Modals.openStatement(${escJs(c.name)},'cc')" style="color:var(--accent);font-weight:600;text-decoration:none">Statement</a>
          </span>
        </div>
      </div>`;
    }).join('') : '<div class="empty" style="grid-column:1/-1"><p>No credit cards added yet. Use <strong>+ Add Card</strong> above to start tracking utilization and statement dues.</p></div>';

    const actEmi = Store.data.loans.filter(l => Ledger.loanStats(l).remMonths > 0).reduce((s, l) => s + l.emi, 0);
    el('loan-sub').textContent = `${Store.data.loans.length} loan(s) · Active EMI: ${UI.mask(UI.inr(actEmi))}/mo · Two-way synced with Transactions`;
    el('acc-loans').innerHTML = Store.data.loans.length ? Store.data.loans.map(l => {
      const st = Ledger.loanStats(l), pct = Math.round(st.paidMonths / l.tenure * 100);
      const isFuture = !Ledger.isLoanActiveInCycle(l, Store.year, Store.month);
      const tagCls = st.remMonths === 0 ? 't-ok' : (isFuture ? 't-neu' : (st.paidThisCycle ? 't-ok' : 't-warn'));
      const tagTxt = st.remMonths === 0 ? 'Closed' : (isFuture ? `Starts ${Ledger.fmtStartMonth(l.startMonth)}` : (st.paidThisCycle ? 'Paid' : `Due ${l.dueDay}th`));
      return `<div class="loan-tile">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">
          <strong style="font-size:.9rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0" title="${esc(l.name)}">${esc(l.name)}</strong>
          <span class="tag ${tagCls}" style="flex-shrink:0">${tagTxt}</span>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
          <strong class="tnum" style="color:var(--accent);font-size:.92rem">${UI.mask(UI.inr(l.emi))}/mo</strong>
          <div style="display:flex;align-items:center;gap:4px">
            ${st.remMonths>0 && !st.paidThisCycle && !isFuture ? `<button class="btn btn-primary btn-xs" onclick="Actions.payLoan(${escJs(l.id)})">Pay EMI</button>` : ''}
            <button class="act-btn" onclick="Modals.openLoan(${escJs(l.id)})" aria-label="Edit loan">${ICONS.edit}</button>
            <button class="act-btn del" onclick="Actions.delLoan(${escJs(l.id)})" aria-label="Delete loan">${ICONS.trash}</button>
          </div>
        </div>
        <div class="prog" style="margin-bottom:8px"><div class="prog-f" style="width:${pct}%;background:var(--accent)"></div></div>
        <div style="display:flex;justify-content:space-between;font-size:.75rem;color:var(--muted);flex-wrap:wrap;gap:6px">
          <span>Principal: <strong class="tnum">${UI.mask(UI.inr(l.principal))}</strong> · Paid: ${st.paidMonths}/${l.tenure} mo (${st.remMonths} left)</span>
          <span>Rem. EMIs: <strong class="tnum" style="color:var(--rose)">${UI.mask(UI.inr(st.remPayable))}</strong> · via ${esc(l.via)}</span>
        </div>
      </div>`;
    }).join('') : '<div class="empty"><p>No loans or EMIs tracked yet.</p></div>';

    const actRd = Store.data.rds.filter(r => Ledger.rdStats(r).remMonths > 0 && !r.isReserve).reduce((s, r) => s + r.amount, 0);
    const actResRd = Store.data.rds.filter(r => Ledger.rdStats(r).remMonths > 0 && r.isReserve).reduce((s, r) => s + r.amount, 0);
    const totRdCorpus = Store.data.rds.reduce((s, r) => s + Ledger.rdStats(r).deposited, 0);
    el('rd-sub').textContent = `${Store.data.rds.length} RD(s) · Savings: ${UI.mask(UI.inr(actRd))}/mo${actResRd ? ` · Reserve: ${UI.mask(UI.inr(actResRd))}/mo` : ''} · Corpus: ${UI.mask(UI.inr(totRdCorpus))}`;
    el('acc-rds').innerHTML = Store.data.rds.length ? Store.data.rds.map(r => {
      const st = Ledger.rdStats(r), pct = Math.round(st.paidMonths / r.tenure * 100);
      return `<div class="rd-tile">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">
          <strong style="font-size:.9rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0" title="${esc(r.name)}">${esc(r.name)}${r.isReserve ? ' <span class="tag t-warn" style="margin-left:4px;font-size:.6rem">Reserve</span>' : ''}</strong>
          <span class="tag ${st.remMonths===0?'t-ok':st.paidThisCycle?'t-ok':'t-warn'}" style="flex-shrink:0">${st.remMonths===0?'Matured':st.paidThisCycle?'Deposited':'Pending'}</span>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
          <strong class="tnum" style="color:var(--emerald);font-size:.92rem">${UI.mask(UI.inr(r.amount))}/mo</strong>
          <div style="display:flex;align-items:center;gap:4px">
            ${st.remMonths>0 && !st.paidThisCycle ? `<button class="btn btn-primary btn-xs" onclick="Actions.depositRD(${escJs(r.id)})">Deposit</button>` : ''}
            <button class="act-btn" onclick="Modals.openRD(${escJs(r.id)})" aria-label="Edit RD">${ICONS.edit}</button>
            <button class="act-btn del" onclick="Actions.delRD(${escJs(r.id)})" aria-label="Delete RD">${ICONS.trash}</button>
          </div>
        </div>
        <div class="prog" style="margin-bottom:8px"><div class="prog-f" style="width:${pct}%;background:var(--emerald)"></div></div>
        <div style="display:flex;justify-content:space-between;font-size:.75rem;color:var(--muted);flex-wrap:wrap;gap:6px">
          <span>Deposited: <strong class="tnum" style="color:var(--emerald)">${UI.mask(UI.inr(st.deposited))}</strong> / ${UI.mask(UI.inr(st.target))}</span>
          <span>${st.paidMonths}/${r.tenure} mo (${st.remMonths} left) · ${esc(r.via)}${r.to?' → '+esc(r.to):''}</span>
        </div>
      </div>`;
    }).join('') : '<div class="empty"><p>No Recurring Deposits tracked yet.</p></div>';
  }
};

/* ---------- 8. MODALS CONTROLLER (with Preset Reset Fix!) ---------- */
const Modals = {
  txnType:'Expense', editTxnId:null, editBgtIdx:null, editSysKey:null, editEventId:null, editAccId:null, editCCName:null, editLoanId:null, editRdId:null, recCtx:null,
  isPresetAutoFilled: false,
  open(id) { el(id).classList.add('open'); },
  close(id) { el(id).classList.remove('open'); },
  closeAll() { document.querySelectorAll('.ov.open').forEach(o => o.classList.remove('open')); },

  setTxnType(t) {
    this.txnType = t;
    if (el('mt-type')) el('mt-type').value = t;
    document.querySelectorAll('#mt-type-seg button').forEach(b => b.classList.toggle('active', b.dataset.t === t));
    el('mt-amt-hero').className = 'amt-compact t-' + t;
    if (this.isPresetAutoFilled) { el('mt-amt').value = ''; el('mt-sub').value = ''; el('mt-note').value = ''; this.isPresetAutoFilled = false; }
    el('mt-preset').style.display = 'none';

    const bIds = Store.data.accounts.map(a => a.id), cIds = Store.data.creditCards.map(c => c.name);
    const optHtml = arr => arr.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
    if (t === 'Income') {
      el('mt-cat').innerHTML = '<option value="Income">Income</option>';
      el('mt-via-lbl').textContent = 'Credited To'; el('mt-to-wrap').style.display = 'none';
      el('mt-via').innerHTML = optHtml(bIds);
    } else if (t === 'Savings') {
      const savCats = [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).filter(b => b.isSavings).map(b => b.category), 'Savings', 'Investments', 'Reserve'])];
      el('mt-cat').innerHTML = optHtml(savCats);
      el('mt-via-lbl').textContent = 'From Account'; el('mt-to-wrap').style.display = 'flex';
      el('mt-via').innerHTML = optHtml(bIds);
      el('mt-to').innerHTML = '<option value="">External Investment / Scheme</option>' + optHtml(bIds);
    } else if (t === 'Transfer') {
      el('mt-cat').innerHTML = '<option value="Transfer">Transfer</option>';
      el('mt-via-lbl').textContent = 'From Bank Account'; el('mt-to-wrap').style.display = 'flex';
      el('mt-via').innerHTML = optHtml(bIds);
      el('mt-to').innerHTML = '<option value="">Select Account / Card...</option>' + optHtml([...bIds, ...cIds]);
    } else {
      const cats = [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).filter(b => !b.isSavings).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Transfer'].includes(c))])];
      el('mt-cat').innerHTML = '<option value="">Select...</option>' + optHtml(cats);
      el('mt-via-lbl').textContent = 'Paid From'; el('mt-to-wrap').style.display = 'none';
      el('mt-via').innerHTML = optHtml([...bIds, ...cIds]);
    }
    if (el('mt-bridge-wrap')) el('mt-bridge-wrap').style.display = (t === 'Transfer') ? 'block' : 'none';
    if (el('mt-bridge') && t !== 'Transfer') el('mt-bridge').checked = false;
    if (el('mt-from-res') && t !== 'Expense') el('mt-from-res').checked = false;
    if (el('mt-split-toggle-wrap')) { el('mt-split-toggle-wrap').style.display = (!this.editTxnId && t === 'Expense') ? 'flex' : 'none'; if (t !== 'Expense') { el('mt-split-chk').checked = false; el('mt-split-box').classList.remove('open'); } }
    this.onCatChange(); this.guardTransfer(); this.updateViaBal();
  },
  setQuickDate(delta) {
    el('mt-date').value = DateUtil.add(DateUtil.today(), delta);
    this.syncDateChips();
  },
  syncDateChips() {
    const v = el('mt-date').value, td = DateUtil.today(), yd = DateUtil.add(td, -1);
    if (el('dc-today')) el('dc-today').classList.toggle('active', v === td);
    if (el('dc-yest')) el('dc-yest').classList.toggle('active', v === yd);
  },
  updateViaBal() {
    const out = el('mt-via-bal'); if (!out || !Store.data) return;
    const via = el('mt-via').value;
    if (!via) { out.textContent = ''; return; }
    const { end } = Ledger.cycle(Store.year, Store.month);
    const { bank, cc } = Ledger.balancesUpTo(end);
    if (bank[via] !== undefined) out.textContent = `Bal: ${UI.mask(UI.inr(bank[via]))}`;
    else if (cc[via] !== undefined) out.textContent = `Due: ${UI.mask(UI.inr(Math.max(0, cc[via])))}`;
    else out.textContent = '';
  },
  getBudgetSubsForCat(cat) {
    if (!cat || cat === 'Income') return [];
    const norm = s => String(s || '').trim().toLowerCase();
    const nc = norm(cat);
    if (cat === 'Transfer') return ['Account Transfer', 'CC Bill Settlement', 'Salary Bridge'];
    const bRows = Ledger.effectiveBudgets(Store.year, Store.month).filter(b => norm(b.category) === nc);
    const raw = [];
    bRows.forEach(b => {
      if (b.presetSub) raw.push(b.presetSub);
      (b.subs || []).forEach(s => { if (s && s.name) raw.push(s.name); });
    });
    if (Ledger.isLoansCat(cat)) Store.data.loans.forEach(l => { if (l.name) raw.push(l.name); });
    if (cat === 'Savings' || cat === 'Investments') Store.data.rds.filter(r => !r.isReserve).forEach(r => { if (r.name) raw.push(r.name); });
    if (cat === 'Reserve') Store.data.rds.filter(r => !!r.isReserve).forEach(r => { if (r.name) raw.push(r.name); });
    const seen = new Set(), out = [];
    raw.forEach(r => {
      const v = String(r || '').trim();
      if (!v) return;
      const k = v.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(v); }
    });
    return out;
  },
  getSuggestedSubsForCat(cat, excludeList = []) {
    const ex = new Set(excludeList.map(x => String(x || '').trim().toLowerCase()));
    const norm = s => String(s || '').trim().toLowerCase();
    const nc = norm(cat);
    const baseKey = Object.keys(BASE_SUBS).find(k => norm(k) === nc);
    const extraByHint = [];
    if (/invest|sip|mf|wealth/.test(nc)) extraByHint.push(...(BASE_SUBS.Investments || []));
    if (/reserv|maint|sink/.test(nc)) extraByHint.push(...(BASE_SUBS.Reserve || []));
    if (/sav|rd|emerg/.test(nc)) extraByHint.push(...(BASE_SUBS.Savings || []));
    if (/bill|util/.test(nc)) extraByHint.push(...(BASE_SUBS.Bills || []));
    if (/food|groc|din/.test(nc)) extraByHint.push(...(BASE_SUBS.Food || []));
    if (/fuel|veh|car|bike|trans|comm/.test(nc)) extraByHint.push(...(BASE_SUBS.Transport || []));
    if (/home|house|rent|soc/.test(nc)) extraByHint.push(...(BASE_SUBS.Home || []));
    if (/health|med|doc|insur/.test(nc)) extraByHint.push(...(BASE_SUBS.Health || []));
    const all = [
      ...(baseKey ? BASE_SUBS[baseKey] : []),
      ...extraByHint,
      ...this.getSubsForCat(cat)
    ];
    const seen = new Set(), out = [];
    all.forEach(r => {
      const v = String(r || '').trim();
      if (!v) return;
      const k = v.toLowerCase();
      if (!seen.has(k) && !ex.has(k)) { seen.add(k); out.push(v); }
    });
    return out;
  },
  renderBudgetSubSuggestions() {
    const box = el('mb-sub-sugg'); if (!box) return;
    const cat = (el('mb-cat') ? el('mb-cat').value : '').trim();
    const existing = [...document.querySelectorAll('#mb-subs-list .mb-sub-name')].map(i => i.value.trim()).filter(Boolean);
    const sugg = cat ? this.getSuggestedSubsForCat(cat, existing).slice(0, 10) : [];
    box.innerHTML = sugg.length
      ? `<span class="mb-sugg-lbl">Suggestions:</span>` + sugg.map(s => `<button type="button" class="mb-sugg-chip" onclick="Modals.addBudgetSubRow(${escJs(s)},'');Modals.renderBudgetSubSuggestions()">+ ${esc(s)}</button>`).join('')
      : '';
  },
  getSubsForCat(cat) {
    if (!cat || cat === 'Income') return [];
    const norm = s => String(s || '').trim().toLowerCase();
    const nc = norm(cat);
    if (cat === 'Transfer') return ['Account Transfer', 'CC Bill Settlement', 'Salary Bridge'];
    const cust = Store.data.customSubs[cat] || [];
    const pSubs = Store.data.budgets.filter(b => norm(b.category) === nc && b.presetSub).map(b => b.presetSub);
    const bSubs = Store.data.budgets.filter(b => norm(b.category) === nc).flatMap(b => (b.subs || []).map(s => s.name));
    const lSubs = Ledger.isLoansCat(cat) ? Store.data.loans.map(l => l.name) : [];
    const savMeta = (Store.data.settings && Store.data.settings.sysBudgetMeta) || {};
    const isSavCat = ['Savings','Investments','Reserve'].includes(cat)
      || Store.data.budgets.some(b => norm(b.category) === nc && b.isSavings)
      || ['rds','res_rds','other_sav'].some(k => savMeta[k] && norm(savMeta[k].category) === nc);
    const rSubs = isSavCat
      ? [...Store.data.rds.map(r => r.name), 'APY', 'SSY (Sukanya)', 'PPF', 'NPS', 'SIP / Mutual Fund', 'FD', 'Emergency Fund', 'Mobile Reserve', 'Bike Maintenance Reserve', 'Car Maintenance Reserve']
      : [];
    const txSubs = Store.data.transactions.filter(t => norm(t.category) === nc && t.subCategory).map(t => t.subCategory);
    const seen = new Set(), out = [];
    [...(BASE_SUBS[cat] || []), ...cust, ...pSubs, ...bSubs, ...lSubs, ...rSubs, ...txSubs].forEach(raw => {
      const v = String(raw || '').trim();
      if (!v) return;
      const k = v.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(v); }
    });
    return out;
  },
  _buildSubSelOpts(cat, curVal = '', placeholder = 'Subcategory...') {
    const all = this.getSubsForCat(cat);
    const curTrim = String(curVal || '').trim();
    const match = curTrim ? all.find(s => s.toLowerCase() === curTrim.toLowerCase()) : null;
    const isOther = !!(curTrim && !match);
    const html = `<option value="">${esc(placeholder)}</option>` +
      all.map(s => `<option value="${esc(s)}"${match && s === match ? ' selected' : ''}>${esc(s)}</option>`).join('') +
      `<option value="__OTHER__"${isOther ? ' selected' : ''}>Others (Add new...)</option>`;
    return { html, isOther, match };
  },
  onCatChange(applyDefaultVia = false, keepSub = false) {
    if (!this.editTxnId && this.isPresetAutoFilled) {
      el('mt-amt').value = '';
      el('mt-sub').value = '';
      el('mt-note').value = '';
      this.isPresetAutoFilled = false;
      this.updateAmtMath();
    }
    const cat = el('mt-cat').value;
    // Smart per-category default account memory
    if (!this.editTxnId && applyDefaultVia && cat && Store.data.settings.catViaMap && Store.data.settings.catViaMap[cat]) {
      const memVia = Store.data.settings.catViaMap[cat];
      if ([...el('mt-via').options].some(o => o.value === memVia)) {
        el('mt-via').value = memVia;
        this.guardTransfer();
        this.updateViaBal();
      }
    }
    const subSel = el('mt-sub-sel'), subInp = el('mt-sub');
    if (subSel) {
      const prevVal = subInp ? subInp.value.trim() : '';
      const built = this._buildSubSelOpts(cat, prevVal, 'Select subcategory...');
      subSel.innerHTML = built.html;
      if (built.match) {
        if (subInp) { subInp.value = built.match; subInp.style.display = 'none'; }
      } else if (keepSub && built.isOther) {
        subSel.value = '__OTHER__';
        if (subInp) subInp.style.display = 'block';
      } else {
        subSel.value = '';
        if (subInp) { subInp.value = ''; subInp.style.display = 'none'; }
      }
    }
    if (el('mt-split-chk') && el('mt-split-chk').checked) this.updateSplitHint();
    this.checkPreset();
  },
  onSubSelChange() {
    const subSel = el('mt-sub-sel'), subInp = el('mt-sub');
    if (!subSel || !subInp) return;
    if (subSel.value === '__OTHER__') {
      subInp.value = '';
      subInp.style.display = 'block';
      subInp.focus();
    } else {
      subInp.value = subSel.value;
      subInp.style.display = 'none';
      // Smart per-subcategory default account memory (e.g. Car Fuel -> CC1, Bike Fuel -> Salary Account!)
      const cat = el('mt-cat').value, sub = subSel.value;
      if (!this.editTxnId && cat && sub && Store.data.settings.subCatViaMap) {
        const memVia = Store.data.settings.subCatViaMap[`${cat}|${sub.toLowerCase()}`];
        if (memVia && [...el('mt-via').options].some(o => o.value === memVia)) {
          el('mt-via').value = memVia;
          this.guardTransfer();
          this.updateViaBal();
        }
      }
      this.checkPreset();
    }
  },
  updateAmtMath() {
    const out = el('mt-amt-math'); if (!out) return;
    const raw = (el('mt-amt').value || '').trim();
    if (/[+\-*/()]/.test(raw)) {
      const val = evalMath(raw);
      out.textContent = (!isNaN(val) && val > 0) ? `= ${UI.mask(UI.inr(val))}` : 'Invalid expression';
    } else {
      out.textContent = '';
    }
  },
  renderFreqChips() {
    const wrap = el('mt-freq'); if (!wrap || this.editTxnId) { if (wrap) wrap.innerHTML = ''; return; }
    const freq = {};
    Store.data.transactions.filter(t => t.type === 'Expense' && t.subCategory).forEach(t => {
      const k = `${t.category}|${t.subCategory}|${t.via}`;
      if (!freq[k]) freq[k] = { cat: t.category, sub: t.subCategory, via: t.via, amt: t.amount, cnt: 0 };
      freq[k].cnt++; freq[k].amt = t.amount;
    });
    const top = Object.values(freq).sort((a, b) => b.cnt - a.cnt).slice(0, 4);
    wrap.innerHTML = top.map(x => `<button type="button" class="freq-chip" onclick="Modals.applyFreq(${escJs(x.cat)},${escJs(x.sub)},${escJs(x.via)},${Number(x.amt)||0})">${esc(x.sub)} · ${UI.mask(UI.inr(x.amt))}</button>`).join('');
  },
  applyFreq(cat, sub, via, amt) {
    this.setTxnType('Expense');
    el('mt-cat').value = cat;
    el('mt-sub').value = sub || '';
    this.onCatChange(false, true);
    el('mt-via').value = via; el('mt-amt').value = amt;
    this.isPresetAutoFilled = false; this.updateAmtMath(); this.updateViaBal();
  },
  populateTagList() {
    const dl = el('mt-tag-list'); if (!dl) return;
    const tags = new Set();
    Store.data.transactions.forEach(t => {
      const m = String(t.note || '').match(/#[A-Za-z0-9_]+/g);
      if (m) m.forEach(tag => tags.add(tag));
    });
    dl.innerHTML = [...tags].slice(0, 20).map(tg => `<option value="${esc(tg)}">`).join('');
  },
  parseQuickAdd(raw) {
    if (this.editTxnId) return;
    const s = String(raw || '').trim();
    if (!s) return;
    const low = s.toLowerCase();
    // Date detection
    if (/\byest(erday)?\b/.test(low)) this.setQuickDate(-1);
    else if (/\btoday\b/.test(low)) this.setQuickDate(0);
    // Type detection
    const isPay = /\b(paid|pay|transfer|xfer)\b/.test(low);
    const isInc = /\b(salary|bonus|dividend|received|refund)\b/.test(low);
    const isSav = /\b(rd|sip|ppf|nps|mutual fund|savings|invest)\b/.test(low);
    const nextType = isPay ? 'Transfer' : isInc ? 'Income' : isSav ? 'Savings' : 'Expense';
    if (this.txnType !== nextType) this.setTxnType(nextType);
    // Amount or math expression (first numeric/expr token)
    const am = s.match(/([0-9]+(?:\.[0-9]+)?(?:\s*[+\-*/]\s*[0-9]+(?:\.[0-9]+)?)*)/);
    if (am) {
      el('mt-amt').value = am[1].replace(/\s+/g, '');
      this.updateAmtMath();
    }
    // Account / Card matching
    const allCards = Store.data.creditCards.map(c => c.name);
    const allBanks = Store.data.accounts.map(a => a.id);
    const matchName = list => list.find(n => {
      const kw = n.toLowerCase().replace(/\bsb\b|\bcc\b|\bcard\b|\bbank\b/g, '').trim();
      return kw.length >= 2 && low.includes(kw);
    });
    const mCard = matchName(allCards);
    const mBank = matchName(allBanks);
    if (nextType === 'Transfer') {
      if (mBank) { el('mt-via').value = mBank; this.guardTransfer(); }
      if (mCard) el('mt-to').value = mCard;
    } else if (mCard && nextType === 'Expense') {
      el('mt-via').value = mCard;
    } else if (mBank) {
      el('mt-via').value = mBank;
    }
    this.updateViaBal();
    // Rules / Merchant keyword -> Category / SubCategory
    if (nextType === 'Expense') {
      const rule = (Store.data.rules || []).find(r => r.keyword && low.includes(r.keyword.toLowerCase()));
      let cat = '', sub = '';
      if (rule) { cat = rule.category; sub = rule.subCategory || ''; }
      else if (/swiggy|zomato|dinner|lunch|hotel|cafe|coffee|tea|snack/.test(low)) { cat = 'Food'; sub = /coffee|tea/.test(low) ? 'Coffee/Tea' : /snack/.test(low) ? 'Snacks' : 'Dining'; }
      else if (/dmart|bigbasket|blinkit|zepto|grocer|milk|veg/.test(low)) { cat = 'Food'; sub = 'Groceries'; }
      else if (/fuel|petrol|diesel|hpcl|iocl|bpcl/.test(low)) { cat = 'Transport'; sub = 'Fuel'; }
      else if (/uber|ola|rapido|auto|cab|metro|bus/.test(low)) { cat = 'Transport'; sub = 'Cab/Auto'; }
      else if (/movie|pvr|inox|netflix|prime|hotstar|ott/.test(low)) { cat = 'Entertainment'; sub = /movie|pvr|inox/.test(low) ? 'Movies' : 'OTT'; }
      else if (/med|pharma|apollo|hospital|doctor|gym/.test(low)) { cat = 'Health'; sub = /gym/.test(low) ? 'Fitness' : 'Pharmacy'; }
      else if (/rent|electricity|power|wifi|internet|mobile|jio|airtel|gas/.test(low)) { cat = 'Bills'; sub = /rent/.test(low) ? 'Rent' : /elect|power/.test(low) ? 'Electricity' : /wifi|internet/.test(low) ? 'Internet' : /jio|airtel|mobile/.test(low) ? 'Mobile' : 'Gas'; }
      if (cat && [...el('mt-cat').options].some(o => o.value === cat)) {
        el('mt-cat').value = cat;
        this.onCatChange(false);
        if (sub) el('mt-sub').value = sub;
      }
    }
    const tagM = s.match(/#[A-Za-z0-9_]+/);
    if (tagM) el('mt-note').value = tagM[0];
  },
  checkPreset() {
    if (this.editTxnId) return;
    const cat = el('mt-cat').value, sub = el('mt-sub').value.trim();
    const bP = Store.data.budgets.find(b => b.category === cat && b.isPreset && (!b.presetSub || !sub || b.presetSub === sub));
    const lP = Ledger.isLoansCat(cat) ? Store.data.loans.find(l => l.name.toLowerCase() === sub.toLowerCase()) : null;
    const rP = cat === 'Savings' ? Store.data.rds.find(r => r.name.toLowerCase() === sub.toLowerCase()) : null;
    const hit = lP ? { amt:lP.emi, via:lP.via, to:'', sub:lP.name, lbl:lP.name }
      : (rP ? { amt:rP.amount, via:rP.via, to:rP.to||'', sub:rP.name, lbl:rP.name }
      : (bP ? { amt:bP.amount, via:bP.presetVia||Store.primaryBank(), to:'', sub:bP.presetSub||'', lbl:bP.category } : null));
    if (hit) {
      el('mt-amt').value = hit.amt;
      el('mt-via').value = hit.via;
      if (hit.to && el('mt-to')) el('mt-to').value = hit.to;
      if (hit.sub && !sub) el('mt-sub').value = hit.sub;
      el('mt-preset-txt').textContent = `${hit.lbl} · ${UI.mask(UI.inr(hit.amt))} (${hit.via})`;
      el('mt-preset').style.display = 'flex';
      this.isPresetAutoFilled = true;
      this.updateViaBal();
    } else {
      if (this.isPresetAutoFilled) {
        el('mt-amt').value = '';
        el('mt-note').value = '';
        this.isPresetAutoFilled = false;
      }
      el('mt-preset').style.display = 'none';
    }
  },
  toggleSplit(on) {
    el('mt-split-box').classList.toggle('open', on);
    if (on) {
      if (!el('mt-split-rows').children.length) this.addSplitRow();
      this.updateSplitHint();
    } else {
      el('mt-split-rows').innerHTML = '';
      el('mt-split-hint').textContent = '';
    }
  },
  addSplitRow(cat = '', amt = '', sub = '') {
    const cats = [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).filter(b => !b.isSavings).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Transfer'].includes(c))])];
    const defCat = cat || cats[0] || 'Shopping';
    const subB = this._buildSubSelOpts(defCat, sub, 'Subcategory...');
    const row = document.createElement('div');
    row.className = 'split-row-n';
    row.innerHTML = `<select class="sp-cat" onchange="Modals.onSplitCatChange(this)">${cats.map(c => `<option value="${esc(c)}"${c===defCat?' selected':''}>${esc(c)}</option>`).join('')}</select>
      <div class="sp-sub-wrap">
        <select class="sp-sub-sel" onchange="Modals.onSplitSubChange(this)">${subB.html}</select>
        <input type="text" class="sp-sub" placeholder="New subcategory..." value="${esc(subB.isOther ? sub : (subB.match || ''))}" style="display:${subB.isOther ? 'block' : 'none'}">
      </div>
      <input type="number" class="sp-amt" step="0.01" min="0" placeholder="Split ₹" value="${esc(amt)}" oninput="Modals.updateSplitHint()" onkeydown="Modals.onRepeatKey(event,'split')">
      <button type="button" class="act-btn del" onclick="this.parentElement.remove();Modals.updateSplitHint()" aria-label="Remove split">&times;</button>`;
    el('mt-split-rows').appendChild(row);
    this.updateSplitHint();
  },
  onSplitCatChange(sel) {
    const row = sel.closest('.split-row-n');
    const subSel = row.querySelector('.sp-sub-sel');
    const subInp = row.querySelector('.sp-sub');
    const built = this._buildSubSelOpts(sel.value, '', 'Subcategory...');
    subSel.innerHTML = built.html;
    subSel.value = '';
    subInp.value = '';
    subInp.style.display = 'none';
    this.updateSplitHint();
  },
  onSplitSubChange(sel) {
    const row = sel.closest('.split-row-n');
    const subInp = row.querySelector('.sp-sub');
    if (sel.value === '__OTHER__') {
      subInp.value = '';
      subInp.style.display = 'block';
      subInp.focus();
    } else {
      subInp.value = sel.value;
      subInp.style.display = 'none';
    }
  },
  onRepeatKey(e, kind) {
    if (e.key !== 'Enter' && !(e.key === 'Tab' && !e.shiftKey)) return;
    if (kind === 'bgt-sub') {
      const row = e.target.closest('.sub-edit-row');
      const rows = [...document.querySelectorAll('#mb-subs-list .sub-edit-row')];
      if (!row || (e.key === 'Tab' && row !== rows[rows.length - 1])) return;
      if (!row.querySelector('.mb-sub-name').value.trim()) return;
      e.preventDefault();
      this.addBudgetSubRow();
      const all = document.querySelectorAll('#mb-subs-list .mb-sub-name');
      if (all.length) all[all.length - 1].focus();
    } else if (kind === 'alloc') {
      const row = e.target.closest('.mat-row');
      const rows = [...document.querySelectorAll('#mat-rows .mat-row')];
      if (!row || (e.key === 'Tab' && row !== rows[rows.length - 1])) return;
      if (!(parseFloat(row.querySelector('.mat-amt').value) > 0)) return;
      e.preventDefault();
      this.addAllocRow();
      const all = document.querySelectorAll('#mat-rows .mat-cat');
      if (all.length) all[all.length - 1].focus();
    } else if (kind === 'split') {
      const row = e.target.closest('.split-row-n');
      const rows = [...document.querySelectorAll('#mt-split-rows .split-row-n')];
      if (!row || (e.key === 'Tab' && row !== rows[rows.length - 1])) return;
      if (!(parseFloat(row.querySelector('.sp-amt').value) > 0)) return;
      e.preventDefault();
      this.addSplitRow();
      const all = document.querySelectorAll('#mt-split-rows .sp-cat');
      if (all.length) all[all.length - 1].focus();
    }
  },
  updateSplitHint() {
    const tot = evalMath(el('mt-amt').value) || 0;
    const sumSplits = [...document.querySelectorAll('#mt-split-rows .sp-amt')].reduce((s, i) => s + (parseFloat(i.value) || 0), 0);
    const rem = Math.round((tot - sumSplits) * 100) / 100;
    el('mt-split-hint').innerHTML = rem > 0
      ? `Primary (${esc(el('mt-cat').value || 'Cat 1')}): <strong>${UI.mask(UI.inr(rem))}</strong>`
      : `<span style="color:var(--rose)">Splits must be less than total (${UI.mask(UI.inr(tot))})</span>`;
  },
  guardTransfer() {
    const v = el('mt-via').value, ts = el('mt-to');
    [...ts.options].forEach(o => { if (o.value) o.disabled = (o.value === v); });
    if (ts.value === v) ts.value = '';
  },
  toggleMoreTxn(force) {
    const box = el('mt-more-box'), btn = el('mt-more-btn');
    if (!box || !btn) return;
    const willOpen = force !== undefined ? force : !box.classList.contains('open');
    box.classList.toggle('open', willOpen);
    btn.innerHTML = willOpen ? 'Less options &#9652;' : 'More options &#9662;';
  },
  openTxn(id = null, presetType = null, presetVia = null) {
    this.editTxnId = id;
    this.isPresetAutoFilled = false;
    const noAccs = !Store.data.accounts.length && !Store.data.creditCards.length;
    el('mt-title').textContent = id ? 'Edit Transaction' : 'Add Transaction';
    el('mt-save').textContent = id ? 'Update' : 'Save';
    if (el('mt-nl-wrap')) el('mt-nl-wrap').style.display = id ? 'none' : 'flex';
    if (el('mt-nl')) el('mt-nl').value = '';
    if (el('mt-save-add')) el('mt-save-add').style.display = id ? 'none' : 'inline-flex';
    if (el('mt-amt-math')) el('mt-amt-math').textContent = '';
    if (noAccs && !id) {
      // Auto-seed Cash wallet only when opening Add Transaction with zero accounts so button never hijacks the user
      Store.data.accounts.push({ id:'Cash', name:'Cash', type:'cash', opening:0, color:'#d97706' });
      Store.save();
      UI.toast('Added default Cash wallet — add banks anytime in Accounts');
    }
    let autoOpenMore = false;
    if (id) {
      const t = Store.data.transactions.find(x => x.id === id); if (!t) return;
      this.setTxnType(t.type); el('mt-date').value = t.date; el('mt-amt').value = t.amount;
      if (t.category && ![...el('mt-cat').options].some(o => o.value === t.category)) {
        const opt = document.createElement('option'); opt.value = t.category; opt.textContent = t.category; el('mt-cat').appendChild(opt);
      }
      el('mt-cat').value = t.category; el('mt-sub').value = t.subCategory || ''; this.onCatChange(false, true);
      el('mt-via').value = t.via; this.guardTransfer(); el('mt-to').value = t.to || ''; el('mt-note').value = t.note || '';
      if (el('mt-reimb')) el('mt-reimb').checked = !!t.reimbursable;
      if (el('mt-from-res')) el('mt-from-res').checked = !!t.fromReserve;
      if (el('mt-bridge')) el('mt-bridge').checked = !!t.isBridge;
      autoOpenMore = !!(t.subCategory || t.reimbursable || t.fromReserve || t.isBridge);
    } else {
      this.setTxnType(presetType || 'Expense');
      el('mt-date').value = DateUtil.today();
      el('mt-amt').value = ''; el('mt-sub').value = ''; el('mt-note').value = '';
      if (el('mt-reimb')) el('mt-reimb').checked = false;
      if (el('mt-from-res')) el('mt-from-res').checked = false;
      if (el('mt-bridge')) el('mt-bridge').checked = false;
      if (el('mt-sub-sel')) el('mt-sub-sel').value = '';
      if (el('mt-sub')) el('mt-sub').style.display = 'none';
      if (presetVia) { el('mt-via').value = presetVia; this.guardTransfer(); }
    }
    this.renderFreqChips(); this.populateTagList();
    this.syncDateChips(); this.updateViaBal();
    el('mt-split-chk').checked = false;
    el('mt-split-box').classList.remove('open');
    if (el('mt-split-rows')) el('mt-split-rows').innerHTML = '';
    el('mt-split-toggle-wrap').style.display = (!id && this.txnType === 'Expense') ? 'flex' : 'none';
    this.toggleMoreTxn(autoOpenMore);
    this.open('m-txn');
    setTimeout(() => el('mt-amt').focus(), 100);
  },
  openSettings(tab = 'general') {
    const { start, end } = Ledger.cycle(Store.year, Store.month);
    const isDark = Store.data.settings.theme === 'dark';
    const pal = Store.data.settings.palette || 'forest';
    const mode = Store.data.settings.expMode || 'simple';
    el('tc-dark').classList.toggle('active', isDark);
    if (el('s-uname')) el('s-uname').value = Store.data.settings.userName || '';
    if (el('s-uemail')) el('s-uemail').textContent = Store.userEmail || 'Local Workspace';
    if (el('s-switch-acc')) {
      const isCloud = typeof WebAuth !== 'undefined' && WebAuth.isCloud();
      const showSw = IS_GAS && (!!Store.webAppUrl || isCloud);
      el('s-switch-acc').href = (showSw && !isCloud) ? Store.accountChooserUrl() : '#';
      el('s-switch-acc').style.display = showSw ? 'inline' : 'none';
    }
    if (el('s-signout-btn')) el('s-signout-btn').style.display = (typeof WebAuth !== 'undefined' && WebAuth.isCloud()) ? 'inline' : 'none';
    if (el('s-priv')) el('s-priv').checked = !!Store.data.settings.privacy;
    if (el('tc-light')) el('tc-light').classList.toggle('active', !isDark);
    ['forest','sapphire','copper','plum'].forEach(p => { if (el('pal-' + p)) el('pal-' + p).classList.toggle('active', p === pal); });
    if (el('em-simple')) el('em-simple').classList.toggle('active', mode === 'simple');
    if (el('em-advanced')) el('em-advanced').classList.toggle('active', mode === 'advanced');
    if (Store.sheetUrl) { el('s-sheet-card').style.display = 'flex'; el('s-sheet-link').href = Store.sheetUrl; }
    el('s-cstart').value = start; el('s-cend').value = end; el('s-sday').value = Store.data.settings.defaultSalaryDay || 7;
    this.previewCycleSettings();
    this.renderRules();
    if (el('s-autosync-open')) el('s-autosync-open').checked = Store.loadPrefs().autoSyncOnLogin !== false;
    const isWebCloud = typeof WebAuth !== 'undefined' && WebAuth.isCloud();
    if (el('gas-sync-int-row')) el('gas-sync-int-row').style.display = isWebCloud ? 'none' : 'flex';
    if (el('gas-digest-row')) el('gas-digest-row').style.display = isWebCloud ? 'none' : 'flex';
    if (el('web-sync-note')) el('web-sync-note').style.display = isWebCloud ? 'block' : 'none';
    if (typeof PinLock !== 'undefined') PinLock.syncSettingsUI();
    const markSyncBtns = hrs => document.querySelectorAll('#syncIntSeg button').forEach(b => b.classList.toggle('active', Number(b.dataset.h) === Number(hrs)));
    if (IS_GAS) {
      google.script.run
        .withSuccessHandler(res => {
          markSyncBtns((res && typeof res.hours === 'number') ? res.hours : (res && res.enabled ? 6 : 0));
        })
        .withFailureHandler(err => console.warn('getAutoSyncStatus failed:', err))
        .getAutoSyncStatus();
    } else {
      markSyncBtns(0);
    }
    this.switchSetTab(tab);
    this.open('m-settings');
  },
  renderRules() {
    const sel = el('rl-cat');
    if (sel) {
      const cats = [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Transfer'].includes(c))])];
      sel.innerHTML = cats.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    }
    const list = el('rules-list'); if (!list) return;
    const rules = Store.data.rules || [];
    list.innerHTML = rules.length ? rules.map(r => `
      <div class="rule-row">
        <span>If contains <strong>"${esc(r.keyword)}"</strong> &rarr; <span class="tag t-sb">${esc(r.category)}</span>${r.subCategory?` <span class="sub-inline">${esc(r.subCategory)}</span>`:''}</span>
        <button class="act-btn del" onclick="Actions.delRule(${escJs(r.id)})" aria-label="Delete rule">&times;</button>
      </div>`).join('') : '<div class="card-sub">No rules yet. Add one above or edit any Gmail-imported txn to auto-learn rules.</div>';
  },
  switchSetTab(tab) {
    document.querySelectorAll('.set-tab').forEach(b => b.classList.toggle('active', b.dataset.st === tab));
    document.querySelectorAll('.set-pane').forEach(p => p.classList.toggle('active', p.id === 'sp-' + tab));
    if (tab === 'about') this.populateAbout();
  },
  populateAbout() {
    if (el('ab-ver')) el('ab-ver').textContent = 'v' + (App.APP_BUILD_VER || '1.59');
    if (el('ab-storage')) el('ab-storage').textContent = (typeof WebAuth !== 'undefined' && WebAuth.isCloud()) ? 'Google Drive (PaisaPal_Database)' : (IS_GAS ? 'Google Drive (Apps Script)' : 'Local Demo');
    if (el('ab-acc')) el('ab-acc').textContent = Store.userEmail || 'Not signed in';
    if (el('ab-gmail')) el('ab-gmail').textContent = (typeof CloudAPI !== 'undefined' && CloudAPI.hasGmailScope && CloudAPI.hasGmailScope()) ? 'Authorized' : 'Not connected';
    if (el('ab-pin')) el('ab-pin').textContent = (typeof PinLock !== 'undefined' && PinLock.enabled) ? `Enabled (${PinLock.len || 4}-digit)` : 'Off';
  },
  openBudgetPrefill(catName) {
    this.openBudget(null, null);
    if (el('mb-cat')) el('mb-cat').value = catName || '';
    if (el('mb-title')) el('mb-title').textContent = catName ? `Set Budget: ${catName}` : 'Add Budget Category';
  },
  previewCycleSettings() {
    const s = el('s-cstart').value, e = el('s-cend').value;
    if (s && e && e >= s) {
      const days = DateUtil.diffDays(s, e) + 1;
      el('s-cyc-preview').innerHTML = `<strong>${MS[Store.month]} ${Store.year} Window:</strong> ${DateUtil.pretty(s)} &rarr; ${DateUtil.pretty(e)} (${days} days)`;
    }
  },
  toggleIconDrawer(force) {
    const d = el('mb-icon-drawer'); if (!d) return;
    const open = force !== undefined ? force : (d.style.display === 'none');
    d.style.display = open ? 'block' : 'none';
  },
  renderBudgetIconGrid(selected = '') {
    const grid = el('mb-icon-grid');
    const icObj = selected && CAT_ICON_LIST[selected];
    if (el('mb-icon-prev')) {
      el('mb-icon-prev').innerHTML = icObj
        ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">${icObj.svg}</svg>`
        : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/></svg>`;
      el('mb-icon-prev').style.background = icObj ? icObj.bg : 'var(--surface-2)';
      el('mb-icon-prev').style.color = icObj ? icObj.col : 'var(--muted)';
    }
    if (el('mb-icon-lbl')) el('mb-icon-lbl').textContent = icObj ? icObj.lbl : 'Pick icon';
    if (!grid) return;
    grid.innerHTML = Object.entries(CAT_ICON_LIST).map(([key, ic]) =>
      `<button type="button" class="ico-btn ${selected === key ? 'sel' : ''}" title="${esc(ic.lbl)}" aria-label="${esc(ic.lbl)}" onclick="Modals.pickBudgetIcon(${escJs(key)})"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ic.svg}</svg></button>`
    ).join('');
  },
  pickBudgetIcon(key) {
    if (el('mb-icon')) el('mb-icon').value = key;
    this.renderBudgetIconGrid(key);
    this.toggleIconDrawer(false);
  },
  openBudget(idx = null, sysKey = null) {
    this.editBgtIdx = sysKey ? null : idx;
    this.editSysKey = sysKey || null;
    const vias = [...Store.data.accounts.map(a => a.id), ...Store.data.creditCards.map(c => c.name)];
    el('mb-pvia').innerHTML = vias.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
    const sysNote = el('mb-sys-note');
    const sysJump = el('mb-sys-jump');
    const sysReset = el('mb-reset-auto');
    const pToggle = el('mb-preset-toggle-wrap');
    let b;
    if (sysKey) {
      b = Ledger.effectiveBudgets(Store.year, Store.month).find(x => x.sysKey === sysKey);
      if (!b) { UI.toast('Category not found', 'err'); return; }
      if (el('mb-title')) el('mb-title').textContent = `Edit ${b.category}`;
      if (sysNote) {
        const srcTxt = sysKey === 'loans'
          ? 'Synced from active Loans in Accounts. Edit name, icon, limit, or EMIs here.'
          : (sysKey === 'rds' || sysKey === 'res_rds')
          ? 'Synced from active RDs in Accounts. Edit name, icon, limit, or deposits here.'
          : 'Synced from Annual Sinking Funds. Items update monthly reserves (amount × 12).';
        el('mb-sys-txt').textContent = srcTxt;
        sysNote.style.display = 'flex';
      }
      if (sysJump) {
        if (sysKey === 'loans' || sysKey === 'rds' || sysKey === 'res_rds') {
          sysJump.textContent = 'Accounts →';
          sysJump.style.display = 'inline-flex';
          sysJump.onclick = () => { Modals.close('m-budget'); Router.go('accounts'); };
        } else {
          sysJump.style.display = 'none';
        }
      }
      if (sysReset) sysReset.style.display = b.isCustomized ? 'inline-flex' : 'none';
      if (pToggle) pToggle.style.display = 'none';
      el('mb-pwrap').style.display = 'none';
    } else {
      b = idx !== null ? Store.data.budgets[idx] : { category:'', cls:'Need', amount:'', rollover:'', icon:'', isPreset:false, presetSub:'', presetVia:Store.primaryBank(), subs:[] };
      if (el('mb-title')) el('mb-title').textContent = idx !== null ? 'Edit Budget Category' : 'Add Budget Category';
      if (sysNote) sysNote.style.display = 'none';
      if (pToggle) pToggle.style.display = 'block';
      el('mb-pwrap').style.display = b.isPreset ? 'grid' : 'none';
    }
    el('mb-cat').value = b.category;
    el('mb-cls').value = b.isReserve ? 'Reserve' : b.isSavings ? 'Savings' : (b.cls || 'Need');
    el('mb-amt').value = b.amount;
    if (el('mb-roll')) el('mb-roll').value = sysKey ? (b.rawRollover || '') : (b.rollover || '');
    if (el('mb-icon')) el('mb-icon').value = b.icon || '';
    this.renderBudgetIconGrid(b.icon || '');
    this.toggleIconDrawer(false);
    el('mb-isp').checked = !sysKey && !!b.isPreset; el('mb-psub').value = b.presetSub || ''; el('mb-pvia').value = b.presetVia || Store.primaryBank();
    el('mb-subs-list').innerHTML = '';
    (b.subs || []).forEach(s => this.addBudgetSubRow(s.name, s.amount, s.refType || '', s.refId || '', !!s.isFixed));
    this.syncBudgetSubSum();
    this.renderBudgetSubSuggestions();
    this.open('m-budget');
  },
  resetSysBudget() {
    if (!this.editSysKey) return;
    const sk = this.editSysKey;
    if (Store.data.settings.sysBudgetMeta && Store.data.settings.sysBudgetMeta[sk]) {
      const oldMeta = Store.data.settings.sysBudgetMeta[sk];
      const sysDefaults = {
        loans:'Loans & EMIs', rds:'Recurring Deposits', res_rds:'Planned Reserve RDs', other_sav:'Savings & Investments', res_other:'Reserves',
        ev_insurance:'Insurance (Annual)', ev_school:'School Fees (Annual)',
        ev_tax:'Annual Bills & Tax', ev_festival:'Festivals & Birthdays'
      };
      const defCat = sysDefaults[sk];
      if (oldMeta.category && defCat && oldMeta.category !== defCat) {
        Store.data.transactions.forEach(t => { if (t.category === oldMeta.category) t.category = defCat; });
        Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).map(c => c === oldMeta.category ? defCat : c);
      }
      delete Store.data.settings.sysBudgetMeta[sk];
      Store.save(); Modals.close('m-budget'); App.render();
      UI.toast('Reset to automatic defaults');
    }
  },
  addBudgetSubRow(name = '', amount = '', refType = '', refId = '', isFixed = false) {
    const row = document.createElement('div');
    row.className = 'sub-edit-row';
    if (refType) row.dataset.refType = refType;
    if (refId) row.dataset.refId = refId;
    const lockedDel = (refType === 'loan' || refType === 'rd');
    const delBtn = lockedDel
      ? `<button type="button" class="act-btn" onclick="UI.toast('Delete ${refType === 'loan' ? 'loans' : 'RDs'} from the Accounts page to preserve history')" title="Manage deletion in Accounts" aria-label="Linked record" style="opacity:.45">&#128274;</button>`
      : `<button type="button" class="act-btn del" onclick="this.parentElement.remove();Modals.syncBudgetSubSum();Modals.renderBudgetSubSuggestions()" title="Remove" aria-label="Remove subcategory">&times;</button>`;
    row.innerHTML = `<input type="text" class="mb-sub-name" placeholder="Subcategory (e.g. Groceries)" value="${esc(name)}" oninput="Modals.renderBudgetSubSuggestions()">
      <input type="number" class="mb-sub-amt" min="0" step="1" placeholder="Limit ₹" value="${esc(amount)}" oninput="Modals.syncBudgetSubSum()" onkeydown="Modals.onRepeatKey(event,'bgt-sub')">
      <label class="sub-fix-lbl" title="Fixed monthly preset subcategory"><input type="checkbox" class="mb-sub-fix"${isFixed?' checked':''}>Fix</label>
      ${delBtn}`;
    el('mb-subs-list').appendChild(row);
    this.syncBudgetSubSum();
    this.renderBudgetSubSuggestions();
  },
  syncBudgetSubSum() {
    const amts = [...document.querySelectorAll('#mb-subs-list .mb-sub-amt')].map(i => parseFloat(i.value) || 0);
    const sum = amts.reduce((s, v) => s + v, 0);
    const cur = parseFloat(el('mb-amt').value) || 0;
    const hint = el('mb-sub-hint');
    // Never silently shrink the parent Base Budget — only raise when subcategories exceed it
    if (amts.length && sum > cur) {
      el('mb-amt').value = sum;
      if (hint) hint.textContent = `Parent raised to ${UI.mask(UI.inr(sum))} to cover subcategories.`;
    } else if (hint) {
      hint.innerHTML = (amts.length && cur > sum)
        ? `Subcategories: ${UI.mask(UI.inr(sum))} · Unassigned: <strong>${UI.mask(UI.inr(cur - sum))}</strong> <button type="button" class="btn btn-ghost btn-xs" style="margin-left:6px" onclick="Modals.rebalanceBudgetSubs()">Balance Remaining</button>`
        : '';
    }
  },
  rebalanceBudgetSubs() {
    const inputs = [...document.querySelectorAll('#mb-subs-list .mb-sub-amt')];
    const parent = parseFloat(el('mb-amt').value) || 0;
    if (!inputs.length || parent <= 0) return;
    const curVals = inputs.map(i => Math.max(0, parseFloat(i.value) || 0));
    const curSum = curVals.reduce((s, v) => s + v, 0);
    let allocated = 0;
    inputs.forEach((inp, i) => {
      if (i === inputs.length - 1) inp.value = Math.max(0, Math.round(parent - allocated));
      else {
        const share = curSum > 0 ? Math.round(parent * (curVals[i] / curSum)) : Math.round(parent / inputs.length);
        inp.value = share; allocated += share;
      }
    });
    this.syncBudgetSubSum();
  },
  openAutoBudget() {
    AutoChat.reset();
    this.open('m-autobgt');
  },
  openEvent(id = null) {
    this.editEventId = id || null;
    const ev = id ? Store.data.events.find(e => e.id === id) : null;
    if (el('ev-title')) el('ev-title').textContent = ev ? 'Edit Annual Sinking Fund' : 'Add Annual Sinking Fund';
    el('ev-name').value = ev ? ev.name : '';
    el('ev-amt').value = ev ? ev.amount : '';
    el('ev-mo').value = ev ? ev.month : Store.month;
    if (el('ev-kind')) el('ev-kind').value = ev ? (ev.kind || 'Festival') : 'Festival';
    this.open('m-event');
  },
  openReviewInbox() { this.renderReviewInbox(); this.open('m-review'); },
  allocCtx: null,
  _allocSavOpts() {
    const rds = (Store.data.rds || []).filter(r => Ledger.rdStats(r).remMonths > 0).map(r => ({ val: 'rd:' + r.id, lbl: `${r.name} (${r.isReserve ? 'Reserve RD' : 'RD'})`, name: r.name, amt: Number(r.amount) || 0, rdId: r.id, isReserve: !!r.isReserve }));
    const std = ['APY', 'SSY (Sukanya)', 'PPF', 'NPS', 'SIP / Mutual Fund', 'FD', 'Emergency Fund', 'Mobile Reserve', 'Bike Maintenance Reserve', 'Car Maintenance Reserve', 'Other Savings'].map(n => ({ val: 'sav:' + n, lbl: n, name: n, amt: 0, rdId: '' }));
    return [...rds, ...std];
  },
  _allocExpCats() {
    return [...new Set([...Ledger.effectiveBudgets(Store.year, Store.month).filter(b => !b.isSavings).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Transfer'].includes(c))])];
  },
  openAllocTransfer(src, id) {
    const item = src === 'review'
      ? (Store.data.pendingGmail || []).find(x => x.id === id)
      : Store.data.transactions.find(x => x.id === id);
    if (!item) { UI.toast('Transaction not found', 'err'); return; }
    const isExp = item.type === 'Expense';
    const toFg = el('mat-to-fg'), hintEl = el('mat-hint'), tplWrap = el('mat-tpl-wrap');
    if (isExp) {
      this.allocCtx = { src, id, mode: 'expense', from: item.via, origCat: item.category || 'Shopping', origSub: item.subCategory || '', amount: Number(item.amount) || 0, date: item.date };
      el('mat-title').textContent = src === 'review' ? 'Split & Approve Expense' : 'Split Expense';
      el('mat-sub').textContent = `${UI.mask(UI.inr(item.amount))} · ${DateUtil.pretty(item.date)}${item.note ? ' · ' + item.note.slice(0, 42) : ''}`;
      el('mat-from').value = item.via;
      if (toFg) toFg.style.display = 'none';
      if (tplWrap) tplWrap.style.display = 'none';
      if (hintEl) hintEl.innerHTML = `Each row below logs as its own item paid from <strong style="color:var(--text)">${esc(item.via)}</strong>. Any leftover amount automatically stays under <strong style="color:var(--text)">${esc(item.category || 'Shopping')}</strong>.`;
      el('mat-apply-btn').textContent = src === 'review' ? 'Approve & Split' : 'Apply Split';
      this.renderAllocChips('expense');
      el('mat-rows').innerHTML = '';
      this.addAllocRow('Expense', item.category || this._allocExpCats()[0] || 'Shopping', item.subCategory || '', '');
      this.updateAllocSum();
      this.open('m-alloc-tr');
      return;
    }
    const bIds = Store.data.accounts.map(a => a.id);
    const destChoices = bIds.filter(a => a !== item.via);
    if (!destChoices.length) {
      UI.toast(item.type === 'Savings'
        ? 'Add your Emergency/Savings account in Accounts first, or approve as External Savings'
        : 'Add your destination savings account in Accounts first', 'err');
      return;
    }
    if (toFg) toFg.style.display = '';
    if (tplWrap) tplWrap.style.display = 'flex';
    if (hintEl) hintEl.innerHTML = `The bulk <strong style="color:var(--text)">Transfer</strong> stays intact so both bank balances match reality. Each item below logs as paid from the destination account — zero double-counting.`;
    const toDef = (item.to && destChoices.includes(item.to)) ? item.to : destChoices[0];
    this.allocCtx = { src, id, mode: 'transfer', from: item.via, amount: Number(item.amount) || 0, date: item.date };
    el('mat-title').textContent = src === 'review' ? 'Split & Approve Transfer' : 'Split / Allocate Transfer';
    el('mat-sub').textContent = `${UI.mask(UI.inr(item.amount))} · ${DateUtil.pretty(item.date)}${item.note ? ' · ' + item.note.slice(0, 42) : ''}`;
    el('mat-from').value = item.via;
    el('mat-to').innerHTML = destChoices.map(v => `<option value="${esc(v)}"${v===toDef?' selected':''}>${esc(v)}</option>`).join('');
    el('mat-apply-btn').textContent = src === 'review' ? 'Approve & Split' : 'Apply Split';
    el('mat-tpl-lbl').textContent = `Save as monthly template for ${toDef}`;
    el('mat-save-tpl').checked = true;
    this.renderAllocChips('transfer');
    el('mat-rows').innerHTML = '';

    // Preload existing linked splits if re-editing, else saved template for destination account, else starter rows
    const existing = src === 'txn' ? Store.data.transactions.filter(x => x.allocParentId === item.id) : [];
    const tpls = (Store.data.settings && Store.data.settings.transferTemplates) || {};
    if (existing.length) {
      existing.forEach(c => {
        const catVal = c.type === 'Savings' ? (c.rdId ? 'rd:' + c.rdId : 'sav:' + (c.subCategory || 'Other Savings')) : c.category;
        this.addAllocRow(c.type, catVal, c.subCategory || '', c.amount);
      });
    } else if (Array.isArray(tpls[toDef]) && tpls[toDef].length) {
      tpls[toDef].forEach(r => this.addAllocRow(r.type, r.catVal, r.label, r.amount));
    } else {
      const rds = (Store.data.rds || []).filter(r => Ledger.rdStats(r).remMonths > 0);
      if (rds.length) rds.forEach(r => this.addAllocRow('Savings', 'rd:' + r.id, r.name, Number(r.amount) || ''));
      else this.addAllocRow('Savings', 'sav:APY', 'APY', '');
    }
    this.updateAllocSum();
    this.open('m-alloc-tr');
  },
  onAllocToChange() {
    const toAcc = el('mat-to').value;
    if (el('mat-tpl-lbl')) el('mat-tpl-lbl').textContent = `Save as monthly template for ${toAcc}`;
    const tpls = (Store.data.settings && Store.data.settings.transferTemplates) || {};
    if (this.allocCtx && this.allocCtx.src === 'review' && this.allocCtx.mode !== 'expense' && Array.isArray(tpls[toAcc]) && tpls[toAcc].length) {
      el('mat-rows').innerHTML = '';
      tpls[toAcc].forEach(r => this.addAllocRow(r.type, r.catVal, r.label, r.amount));
      this.updateAllocSum();
      UI.toast(`Loaded saved template for ${toAcc}`);
    }
  },
  renderAllocChips(mode = 'transfer') {
    if (mode === 'expense') {
      const expCats = this._allocExpCats().slice(0, 8);
      if (el('mat-chips')) el('mat-chips').innerHTML = expCats.map(c => `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Expense',${escJs(c)},'','')">+ ${esc(c)}</button>`).join('');
      return;
    }
    const rds = (Store.data.rds || []).filter(r => Ledger.rdStats(r).remMonths > 0);
    const chips = [
      ...rds.map(r => `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings',${escJs('rd:'+r.id)},${escJs(r.name)},${Number(r.amount)||0})">+ ${esc(r.name)}</button>`),
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:APY','APY','')">+ APY</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:SSY (Sukanya)','SSY','')">+ SSY</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:SIP / Mutual Fund','SIP','')">+ SIP</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:PPF','PPF','')">+ PPF</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:Mobile Reserve','Mobile Reserve',300)">+ Mobile ₹300</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:Bike Maintenance Reserve','Bike Maintenance',500)">+ Bike Maint</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Savings','sav:Car Maintenance Reserve','Car Maintenance',833)">+ Car Maint</button>`,
      `<button type="button" class="mat-chip" onclick="Modals.addAllocRow('Expense','Home','Maintenance','')">+ Maintenance</button>`
    ];
    if (el('mat-chips')) el('mat-chips').innerHTML = chips.join('');
  },
  _buildAllocCatOpts(type, selected = '') {
    if (type === 'Savings') {
      const opts = this._allocSavOpts();
      const hasSel = opts.some(o => o.val === selected);
      return opts.map(o => `<option value="${esc(o.val)}"${o.val===selected?' selected':''}>${esc(o.lbl)}</option>`).join('') + (!hasSel && selected ? `<option value="${esc(selected)}" selected>${esc(selected.replace(/^sav:/,''))}</option>` : '');
    }
    const cats = this._allocExpCats();
    return cats.map(c => `<option value="${esc(c)}"${c===selected?' selected':''}>${esc(c)}</option>`).join('');
  },
  addAllocRow(type = '', catVal = '', label = '', amount = '') {
    const tp = type || ((this.allocCtx && this.allocCtx.mode === 'expense') ? 'Expense' : 'Savings');
    const row = document.createElement('div');
    row.className = 'mat-row';
    const defCat = catVal || (tp === 'Savings' ? 'sav:APY' : (this._allocExpCats()[0] || 'Home'));
    const defLbl = label || (tp === 'Savings' ? (defCat.startsWith('rd:') ? ((Store.data.rds.find(r => r.id === defCat.slice(3)) || {}).name || '') : defCat.replace(/^sav:/,'')) : '');
    const subB = tp === 'Expense' ? this._buildSubSelOpts(defCat, defLbl, 'Subcategory...') : null;
    const subCell = tp === 'Expense'
      ? `<div class="mat-sub-wrap">
          <select class="mat-sub-sel" onchange="Modals.onAllocSubChange(this)">${subB.html}</select>
          <input type="text" class="mat-lbl" placeholder="New subcategory..." value="${esc(subB.isOther ? defLbl : (subB.match || ''))}" style="display:${subB.isOther ? 'block' : 'none'}">
        </div>`
      : `<div class="mat-sub-wrap">
          <select class="mat-sub-sel" style="display:none" onchange="Modals.onAllocSubChange(this)"></select>
          <input type="text" class="mat-lbl" placeholder="Label (e.g. APY / RD)" value="${esc(defLbl)}">
        </div>`;
    row.innerHTML = `
      <select class="mat-type" onchange="Modals.onAllocRowType(this)">
        <option value="Savings"${tp==='Savings'?' selected':''}>Savings</option>
        <option value="Expense"${tp==='Expense'?' selected':''}>Expense</option>
      </select>
      <select class="mat-cat" onchange="Modals.onAllocRowCat(this)">${this._buildAllocCatOpts(tp, defCat)}</select>
      ${subCell}
      <input type="number" class="mat-amt" min="0" step="0.01" placeholder="₹" value="${esc(amount)}" oninput="Modals.updateAllocSum()" onkeydown="Modals.onRepeatKey(event,'alloc')">
      <button type="button" class="act-btn del" onclick="this.parentElement.remove();Modals.updateAllocSum()" aria-label="Remove">&times;</button>`;
    el('mat-rows').appendChild(row);
    this.updateAllocSum();
  },
  onAllocRowType(sel) {
    const row = sel.closest('.mat-row');
    const tp = sel.value;
    const catSel = row.querySelector('.mat-cat');
    catSel.innerHTML = this._buildAllocCatOpts(tp);
    this.onAllocRowCat(catSel);
  },
  onAllocRowCat(sel) {
    const row = sel.closest('.mat-row');
    const tp = row.querySelector('.mat-type').value;
    const val = sel.value;
    const subSel = row.querySelector('.mat-sub-sel');
    const lblInp = row.querySelector('.mat-lbl');
    const amtInp = row.querySelector('.mat-amt');
    if (tp === 'Savings') {
      if (subSel) { subSel.style.display = 'none'; subSel.innerHTML = ''; }
      lblInp.style.display = 'block';
      lblInp.placeholder = 'Label (e.g. APY / RD)';
      if (val.startsWith('rd:')) {
        const rd = Store.data.rds.find(r => r.id === val.slice(3));
        if (rd) {
          lblInp.value = rd.name;
          if (!amtInp.value) amtInp.value = Number(rd.amount) || '';
        }
      } else {
        lblInp.value = val.replace(/^sav:/, '');
      }
    } else if (subSel) {
      const built = this._buildSubSelOpts(val, '', 'Subcategory...');
      subSel.innerHTML = built.html;
      subSel.value = '';
      subSel.style.display = 'block';
      lblInp.value = '';
      lblInp.style.display = 'none';
      lblInp.placeholder = 'New subcategory...';
    }
    this.updateAllocSum();
  },
  onAllocSubChange(sel) {
    const row = sel.closest('.mat-row');
    const lblInp = row.querySelector('.mat-lbl');
    if (sel.value === '__OTHER__') {
      lblInp.value = '';
      lblInp.style.display = 'block';
      lblInp.focus();
    } else {
      lblInp.value = sel.value;
      lblInp.style.display = 'none';
    }
  },
  updateAllocSum() {
    if (!this.allocCtx) return;
    const tot = Number(this.allocCtx.amount) || 0;
    const used = [...document.querySelectorAll('#mat-rows .mat-amt')].reduce((s, i) => s + (parseFloat(i.value) || 0), 0);
    const rem = Math.round((tot - used) * 100) / 100;
    const isExp = this.allocCtx.mode === 'expense';
    const toAcc = el('mat-to').value || 'Account';
    const remLbl = isExp
      ? `Remaining → ${esc(this.allocCtx.origCat || 'Shopping')}: ${UI.mask(UI.inr(rem))}`
      : `Stays in ${esc(toAcc)}: ${UI.mask(UI.inr(rem))}`;
    el('mat-sum').innerHTML = rem >= 0
      ? `<span>Allocated: <strong class="tnum">${UI.mask(UI.inr(used))}</strong> / ${UI.mask(UI.inr(tot))}</span><span style="color:var(--emerald);font-weight:700">${remLbl}</span>`
      : `<span>Allocated: <strong class="tnum" style="color:var(--rose)">${UI.mask(UI.inr(used))}</strong> / ${UI.mask(UI.inr(tot))}</span><span style="color:var(--rose);font-weight:700">Over by ${UI.mask(UI.inr(-rem))}</span>`;
  },
  renderReviewInbox() {
    const list = Store.data.pendingGmail || [];
    el('rev-sub').textContent = `${list.length} staged Gmail alert(s) — verify, save rule, or skip forever`;
    const effBgt = Ledger.effectiveBudgets(Store.year, Store.month);
    const cats = [...new Set([...effBgt.filter(b => !b.isSavings).map(b => b.category), ...Object.keys(BASE_SUBS).filter(c => !['Income','Savings','Investments','Reserve','Transfer'].includes(c))])];
    const savCats = [...new Set([...effBgt.filter(b => b.isSavings).map(b => b.category), 'Savings', 'Investments', 'Reserve'])];
    const bankIds = Store.data.accounts.map(a => a.id);
    const allVias = [...bankIds, ...Store.data.creditCards.map(c => c.name)];
    el('rev-list').innerHTML = list.length ? list.map(it => {
      const catChoices = it.type === 'Income' ? ['Income'] : it.type === 'Savings' ? savCats : it.type === 'Transfer' ? ['Transfer'] : cats;
      const catOpts = catChoices.map(c => `<option value="${esc(c)}"${c===it.category?' selected':''}>${esc(c)}</option>`).join('');
      const viaOpts = allVias.map(v => `<option value="${esc(v)}"${v===it.via?' selected':''}>${esc(v)}</option>`).join('');
      const toOpts = `<option value="">To Account / Card...</option>` + allVias.filter(v => v !== it.via).map(v => `<option value="${esc(v)}"${v===it.to?' selected':''}>${esc(v)}</option>`).join('');
      const savToOpts = `<option value="">External Scheme (APY / SSY / PPF / RD)</option>` + bankIds.filter(v => v !== it.via).map(v => `<option value="${esc(v)}"${v===it.to?' selected':''}>${esc(v)}</option>`).join('');
      const isCCDest = it.type === 'Transfer' && Store.data.creditCards.some(c => c.name === it.to);
      const canSplit = (it.type === 'Transfer' && !isCCDest) || it.type === 'Savings' || it.type === 'Expense';
      const subPlaceholder = it.type === 'Transfer' ? 'Transfer type...' : it.type === 'Savings' ? 'Budget subcat...' : 'Budget subcat...';
      // Review Inbox dropdown shows ONLY Budget subcategories; remaining suggestions appear inside Others!
      const bgtSubs = (it.type === 'Income') ? [] : this.getBudgetSubsForCat(it.category || it.type);
      const remSugg = (it.type === 'Income' || it.type === 'Transfer') ? [] : this.getSuggestedSubsForCat(it.category || it.type, bgtSubs);
      const curSub = String(it.subCategory || '').trim();
      const bgtMatch = curSub ? bgtSubs.find(s => s.toLowerCase() === curSub.toLowerCase()) : null;
      const forceOther = !!it._subOther || !!(curSub && !bgtMatch);
      const subOptsHtml = `<option value="">${esc(subPlaceholder)}</option>` +
        bgtSubs.map(s => `<option value="${esc(s)}"${bgtMatch && s === bgtMatch ? ' selected' : ''}>${esc(s)}</option>`).join('') +
        `<option value="__OTHER__"${forceOther ? ' selected' : ''}>Others (Add new...)</option>`;
      const suggPills = (forceOther && remSugg.length)
        ? `<div class="rv-sugg-row"><span class="rv-sugg-lbl">Suggestions:</span>${remSugg.slice(0, 10).map(s => `<button type="button" class="rv-sugg-chip" onclick="Modals.pickReviewSubSugg(${escJs(it.id)},${escJs(s)})">+ ${esc(s)}</button>`).join('')}</div>`
        : '';
      const subCell = (it.type === 'Income')
        ? `<input type="text" class="rv-sub" value="${esc(it.subCategory||'')}" placeholder="Salary / Refund" onchange="Actions.updateReviewField(${escJs(it.id)},'subCategory',this.value)">`
        : `<div class="rv-sub-wrap">
            <select class="rv-sub-sel" onchange="Modals.onReviewSubSel(this,${escJs(it.id)})">${subOptsHtml}</select>
            <input type="text" class="rv-sub" value="${esc(forceOther ? (it.subCategory||'') : (bgtMatch||''))}" placeholder="New subcategory..." style="display:${forceOther ? 'block' : 'none'}" onchange="Actions.updateReviewField(${escJs(it.id)},'subCategory',this.value)">
          </div>`;
      const cCls = it.confidence === 'high' ? 't-ok' : it.confidence === 'low' ? 't-over' : 't-warn';
      return `<div class="rev-card ${esc(it.confidence||'medium')}" data-rid="${esc(it.id)}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
          <div style="min-width:0">
            <strong style="font-size:.82rem">${esc(it.subject || it.note)}</strong>
            <div class="card-sub">${DateUtil.pretty(it.date)} · <span class="tag ${cCls}">${esc(it.confidence||'med')}</span> · ${esc(it.reason||'')}</div>
          </div>
          <strong class="tnum" style="font-size:.94rem;white-space:nowrap">${UI.mask(UI.inr(it.amount))}</strong>
        </div>
        <div class="rev-grid">
          <select class="rv-type" onchange="Actions.updateReviewField(${escJs(it.id)},'type',this.value);Modals.renderReviewInbox()">
            ${['Expense','Income','Savings','Transfer'].map(tp => `<option value="${tp}"${tp===it.type?' selected':''}>${tp}</option>`).join('')}
          </select>
          ${it.type === 'Transfer'
            ? `<select class="rv-to" onchange="Actions.updateReviewField(${escJs(it.id)},'to',this.value);Modals.renderReviewInbox()">${toOpts}</select>`
            : `<select class="rv-cat" onchange="Actions.updateReviewField(${escJs(it.id)},'category',this.value);Modals.renderReviewInbox()">${catOpts}</select>`}
          <select class="rv-via" onchange="Actions.updateReviewField(${escJs(it.id)},'via',this.value);${(it.type==='Transfer'||it.type==='Savings')?'Modals.renderReviewInbox()':''}">${viaOpts}</select>
          ${subCell}
        </div>
        ${suggPills}
        ${it.type === 'Savings' ? `<div class="rev-sav-to"><span>To Account</span><select class="rv-to" onchange="Actions.updateReviewField(${escJs(it.id)},'to',this.value)">${savToOpts}</select></div>` : ''}
        <div class="rv-note-row">
          <input type="text" class="rv-note" value="${esc(it.note||'')}" placeholder="Add note (optional)..." onchange="Actions.updateReviewField(${escJs(it.id)},'note',this.value)">
        </div>
        <div style="display:flex;justify-content:flex-end;gap:6px;flex-wrap:wrap">
          <button class="btn btn-ghost btn-xs" onclick="Actions.skipReviewItem(${escJs(it.id)})">Skip Forever</button>
          ${it.type === 'Expense' && Number(it.amount) >= 1000 ? `<button class="btn btn-ghost btn-xs" style="border-color:var(--amber);color:var(--amber)" onclick="Modals.openConvertToEmi('review',${escJs(it.id)})">Convert to EMI</button>` : ''}
          ${canSplit ? `<button class="btn btn-ghost btn-xs" style="border-color:var(--accent);color:var(--accent)" onclick="Modals.openAllocTransfer('review',${escJs(it.id)})">Split &amp; Approve</button>` : ''}
          <button class="btn btn-primary btn-xs" onclick="Actions.approveReviewItem(${escJs(it.id)})">Approve</button>
        </div>
      </div>`;
    }).join('') : '<div class="empty"><p>Review Inbox is empty — you are all caught up!</p></div>';
  },
  onReviewSubSel(sel, id) {
    const it = (Store.data.pendingGmail || []).find(x => x.id === id);
    if (sel.value === '__OTHER__') {
      if (it) { it._subOther = true; it.subCategory = ''; Store.save(); }
      this.renderReviewInbox();
      setTimeout(() => {
        const inp = document.querySelector(`.rev-card[data-rid="${id}"] .rv-sub`);
        if (inp) inp.focus();
      }, 20);
    } else {
      if (it) { it._subOther = false; }
      Actions.updateReviewField(id, 'subCategory', sel.value);
      this.renderReviewInbox();
    }
  },
  pickReviewSubSugg(id, val) {
    const it = (Store.data.pendingGmail || []).find(x => x.id === id);
    if (it) it._subOther = true;
    Actions.updateReviewField(id, 'subCategory', val);
    this.renderReviewInbox();
  },
  openDrill(kind) {
    const { start, end } = Ledger.cycle(Store.year, Store.month);
    const a = Analytics.inspect(Store.year, Store.month);
    const td = DateUtil.today();
    const body = el('dr-body'), foot = el('dr-foot');
    if (!body || !foot) return;

    if (kind === 'dues' || kind === 'actions') {
      const isAct = kind === 'actions';
      el('dr-title').textContent = isAct ? 'Action Needed' : 'Upcoming Dues';
      el('dr-sub').textContent = `${DateUtil.pretty(start)} – ${DateUtil.pretty(end)} · Dated obligations in this cycle`;
      const dues = Ledger.cycleDues(Store.year, Store.month);
      const pendingCnt = isAct ? (Store.data.pendingGmail || []).length : 0;

      let html = '';
      if (isAct && pendingCnt > 0) {
        html += `<div class="dr-grp">Gmail Review Inbox</div>
          <div class="dr-row" style="border-left:3px solid var(--accent)">
            <div class="dr-row-l"><div class="dr-row-t">${pendingCnt} alert(s) waiting for review</div><div class="dr-row-s">Verify category, split, or skip forever</div></div>
            <div class="dr-row-r"><button class="btn btn-primary btn-xs" onclick="Modals.close('m-drill');Modals.openReviewInbox()">Review</button></div>
          </div>`;
      }
      if (dues.ccDues.length) {
        html += `<div class="dr-grp">Credit Cards (Billed)</div>` + dues.ccDues.map(x => `
          <div class="dr-row ${x.over ? 'overdue' : ''}">
            <div class="dr-row-l"><div class="dr-row-t">${esc(x.card.name)}</div><div class="dr-row-s">${x.over ? 'OVERDUE · ' : ''}Due ${DateUtil.pretty(x.dueISO)}${x.sp.unbilled > 0 ? ' · +' + UI.mask(UI.inr(x.sp.unbilled)) + ' unbilled' : ''}</div></div>
            <div class="dr-row-r">
              <strong class="tnum" style="font-size:.85rem">${UI.mask(UI.inr(x.sp.billed))}</strong>
              <button class="btn btn-ghost btn-xs" onclick="Modals.close('m-drill');Router.go('transactions',{via:${escJs(x.card.name)}})">Txns</button>
              <button class="btn btn-primary btn-xs" onclick="Modals.close('m-drill');Modals.openPayCC(${escJs(x.card.name)},${x.sp.billed})">Pay</button>
            </div>
          </div>`).join('');
      }
      if (dues.loanDues.length) {
        html += `<div class="dr-grp">Loans &amp; EMIs</div>` + dues.loanDues.map(x => `
          <div class="dr-row ${x.over ? 'overdue' : ''}">
            <div class="dr-row-l"><div class="dr-row-t">${esc(x.loan.name)}</div><div class="dr-row-s">${x.over ? 'OVERDUE · ' : ''}Due ${DateUtil.pretty(x.dueISO)} · ${esc(x.loan.via)}</div></div>
            <div class="dr-row-r">
              <strong class="tnum" style="font-size:.85rem">${UI.mask(UI.inr(x.loan.emi))}</strong>
              <button class="btn btn-primary btn-xs" onclick="Actions.payLoan(${escJs(x.loan.id)});Modals.openDrill(${escJs(kind)})">Log</button>
            </div>
          </div>`).join('');
      }
      if (dues.rdDues.length) {
        html += `<div class="dr-grp">Recurring Deposits</div>` + dues.rdDues.map(x => `
          <div class="dr-row">
            <div class="dr-row-l"><div class="dr-row-t">${esc(x.rd.name)}</div><div class="dr-row-s">${x.rd.isReserve ? 'Reserve RD (Expense)' : 'Wealth RD (Savings)'} · ${esc(x.rd.via || Store.primaryBank())}</div></div>
            <div class="dr-row-r">
              <strong class="tnum" style="font-size:.85rem">${UI.mask(UI.inr(x.rd.amount))}</strong>
              <button class="btn btn-primary btn-xs" onclick="Actions.depositRD(${escJs(x.rd.id)});Modals.openDrill(${escJs(kind)})">Deposit</button>
            </div>
          </div>`).join('');
      }
      html = html ? html + (dues.totalDues > 0 ? `<div class="dr-tot"><span>Total Pending Dues</span><span class="tnum">${UI.mask(UI.inr(dues.totalDues))}</span></div>` : '')
        : `<div class="empty"><p>${isAct ? 'All caught up — no pending actions!' : 'All dues are clear for this cycle!'}</p></div>`;
      body.innerHTML = html;
      foot.innerHTML = `<button class="btn btn-ghost" onclick="Modals.close('m-drill');Router.go('accounts')">Manage Accounts</button><button class="btn btn-primary" onclick="Modals.close('m-drill')">Done</button>`;
    } else if (kind === 'savings') {
      el('dr-title').textContent = 'Cycle Savings & Investments';
      el('dr-sub').textContent = `${DateUtil.pretty(start)} – ${DateUtil.pretty(end)} · ${a.inc > 0 ? Math.round(a.sav / a.inc * 100) : 0}% of income saved`;
      const savTx = a.tx.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t)).sort((x, y) => y.date.localeCompare(x.date));
      let html = savTx.length ? savTx.map(t => `
        <div class="dr-row" style="cursor:pointer" onclick="Modals.close('m-drill');Modals.openTxn(${escJs(t.id)})">
          <div class="dr-row-l">
            <div class="dr-row-t">${esc(t.subCategory || t.category)} <span class="tag t-sav" style="margin-left:4px">${esc(t.category)}</span></div>
            <div class="dr-row-s">${DateUtil.pretty(t.date)} · ${esc(t.via)}${t.to ? ' &rarr; ' + esc(t.to) : ' · External'}</div>
          </div>
          <strong class="tnum amt-s" style="font-size:.86rem">${UI.mask(UI.inr(t.amount))}</strong>
        </div>`).join('') + `<div class="dr-tot"><span>Total Wealth Savings</span><span class="tnum amt-s">${UI.mask(UI.inr(a.sav))}</span></div>`
        : '<div class="empty"><p>No wealth savings or investments logged this cycle yet.</p></div>';
      if (a.resSav > 0) html += `<div class="card-sub" style="margin-top:8px">Note: <strong>${UI.mask(UI.inr(a.resSav))}</strong> in Reserves is counted under Expenses (planned future spend).</div>`;
      body.innerHTML = html;
      foot.innerHTML = `<button class="btn btn-ghost" onclick="Modals.close('m-drill');Router.go('transactions',{type:'Savings'})">View in Transactions</button><button class="btn btn-primary" onclick="Modals.close('m-drill');Modals.openTxn(null,'Savings')">+ Add Savings</button>`;
    } else if (kind === 'close') {
      const dues = Ledger.cycleDues(Store.year, Store.month);
      const pendingGmail = (Store.data.pendingGmail || []).length;
      const swept = Ledger.sweepSurplus(Store.year, Store.month);
      const okBadge = '<span class="tag t-ok">Clear</span>';
      el('dr-title').textContent = 'Month-End Close Cycle';
      el('dr-sub').textContent = `${DateUtil.pretty(start)} – ${DateUtil.pretty(end)} · 4-step wrap-up checklist`;
      body.innerHTML = `
        <div class="dr-row">
          <div class="dr-row-l"><div class="dr-row-t">1. Dated Dues (CC · EMI · RD)</div><div class="dr-row-s">${dues.dueCount ? `${dues.dueCount} pending (${UI.mask(UI.inr(dues.totalDues))})` : 'All dated dues settled'}</div></div>
          <div class="dr-row-r">${dues.dueCount ? `<button class="btn btn-primary btn-xs" onclick="Modals.openDrill('dues')">Review</button>` : okBadge}</div>
        </div>
        <div class="dr-row">
          <div class="dr-row-l"><div class="dr-row-t">2. Gmail Review Inbox</div><div class="dr-row-s">${pendingGmail ? `${pendingGmail} alert(s) waiting for verification` : 'No pending Gmail alerts'}</div></div>
          <div class="dr-row-r">${pendingGmail ? `<button class="btn btn-primary btn-xs" onclick="Modals.close('m-drill');Modals.openReviewInbox()">Review</button>` : okBadge}</div>
        </div>
        <div class="dr-row">
          <div class="dr-row-l"><div class="dr-row-t">3. Leftover Sweep to Savings</div><div class="dr-row-s">${swept > 0 ? `<strong>${UI.mask(UI.inr(swept))}</strong> unused from sweep-rule categories` : 'No sweep leftover available yet'}</div></div>
          <div class="dr-row-r">${swept > 0 ? `<button class="btn btn-primary btn-xs" onclick="Actions.transferSweptSurplus();Modals.openDrill('close')">Move to Savings</button>` : okBadge}</div>
        </div>
        <div class="dr-row">
          <div class="dr-row-l"><div class="dr-row-t">4. Match Real Bank Balances</div><div class="dr-row-s">Verify opening &amp; live balances match your bank app</div></div>
          <div class="dr-row-r"><button class="btn btn-ghost btn-xs" onclick="Modals.close('m-drill');Router.go('accounts')">Accounts &rarr;</button></div>
        </div>`;
      foot.innerHTML = `<button class="btn btn-ghost" onclick="Modals.close('m-drill');Router.go('analytics')">View Analytics</button><button class="btn btn-primary" onclick="Modals.close('m-drill')">Done</button>`;
    } else {
      const upFix = Ledger.upcomingFixedTotal(Store.year, Store.month);
      const avail = a.inc - a.totExp - a.sav - upFix;
      const safeDay = Math.max(0, Math.round(avail / a.remDays));
      el('dr-title').textContent = 'Safe to Spend Breakdown';
      el('dr-sub').textContent = `${a.remDays} day(s) remaining in cycle`;
      body.innerHTML = `<div class="dr-eq">
        <div class="dr-eq-row"><span>Income logged</span><strong class="tnum amt-i">+${UI.mask(UI.inr(a.inc))}</strong></div>
        <div class="dr-eq-row"><span>Expenses${a.resSav > 0 ? ' (incl. ' + UI.mask(UI.inr(a.resSav)) + ' Reserves)' : ''}</span><strong class="tnum amt-e">-${UI.mask(UI.inr(a.totExp))}</strong></div>
        <div class="dr-eq-row"><span>Savings &amp; Investments</span><strong class="tnum amt-s">-${UI.mask(UI.inr(a.sav))}</strong></div>
        <div class="dr-eq-row"><span>Pending Fixed / EMI / RD</span><strong class="tnum" style="color:var(--amber)">-${UI.mask(UI.inr(upFix))}</strong></div>
        <div class="dr-eq-row res"><span>Safe to Spend</span><strong class="tnum" style="color:${avail<0?'var(--rose)':'var(--accent)'}">${UI.mask(UI.inr(avail))}</strong></div>
      </div><div class="card-sub" style="margin-top:10px;text-align:center">Daily allowance: <strong>${UI.mask(UI.inr(safeDay))}/day</strong> for the next ${a.remDays} day(s).</div>`;
      foot.innerHTML = `<button class="btn btn-ghost" onclick="Modals.close('m-drill');Router.go('budget')">Budget Page</button><button class="btn btn-primary" onclick="Modals.close('m-drill')">Done</button>`;
    }
    this.open('m-drill');
  },
  _lastReportMeta: null,
  openReport() {
    const sel = el('rpt-period') ? el('rpt-period').value : 'year';
    const y = Store.year;
    const qMap = { year: { lbl: `Full Year ${y}`, ms: [0,1,2,3,4,5,6,7,8,9,10,11] }, q1: { lbl: `Q1 ${y} (Jan–Mar)`, ms: [0,1,2] }, q2: { lbl: `Q2 ${y} (Apr–Jun)`, ms: [3,4,5] }, q3: { lbl: `Q3 ${y} (Jul–Sep)`, ms: [6,7,8] }, q4: { lbl: `Q4 ${y} (Oct–Dec)`, ms: [9,10,11] } };
    const cfg = qMap[sel] || qMap.year;
    let totInc = 0, totExp = 0, totSav = 0, totRes = 0;
    const catMap = {}, moRows = [];
    cfg.ms.forEach(m => {
      const mtx = Ledger.cycleTxns(y, m);
      const inc = mtx.filter(t => t.type === 'Income').reduce((s, t) => s + (Number(t.amount) || 0), 0);
      const resTx = mtx.filter(t => t.type === 'Savings' && Ledger.isReserveTxn(t));
      const savTx = mtx.filter(t => t.type === 'Savings' && !Ledger.isReserveTxn(t));
      const expTx = mtx.filter(t => t.type === 'Expense' && t.category !== 'Reconciliation' && !t.fromReserve);
      const res = resTx.reduce((s, t) => s + (Number(t.amount) || 0), 0);
      const sav = savTx.reduce((s, t) => s + (Number(t.amount) || 0), 0);
      const exp = expTx.reduce((s, t) => s + (Number(t.amount) || 0), 0) + res;
      totInc += inc; totExp += exp; totSav += sav; totRes += res;
      expTx.forEach(t => { const k = String(t.category || 'Other').trim(); catMap[k] = (catMap[k] || 0) + (Number(t.amount) || 0); });
      if (res > 0) catMap['Reserves'] = (catMap['Reserves'] || 0) + res;
      if (mtx.length || sel !== 'year') {
        const net = inc - exp - sav;
        const rate = inc > 0 ? Math.round(sav / inc * 100) : 0;
        moRows.push({ lbl: `${MSH[m]} ${y}`, inc, exp, sav, net, rate });
      }
    });
    const savRate = totInc > 0 ? Math.round(totSav / totInc * 100) : 0;
    const topCats = Object.entries(catMap).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const { bank, cc } = Ledger.balancesUpTo(DateUtil.today());
    const totBank = Object.values(bank).reduce((s, v) => s + v, 0);
    const totCC = Object.values(cc).reduce((s, v) => s + v, 0);
    const totLoan = Store.data.loans.reduce((s, l) => s + Ledger.loanStats(l).remPayable, 0);
    const emAcc = Store.data.accounts.find(a => /emerg/i.test(a.name || a.id));
    const emBal = emAcc ? Math.max(0, bank[emAcc.id] || 0) : Math.max(0, totBank);
    const activeMs = Math.max(1, moRows.filter(r => r.inc > 0 || r.exp > 0 || r.sav > 0).length);
    const runway = (totExp / activeMs) > 0 ? (emBal / (totExp / activeMs)).toFixed(1) : '—';
    const userName = (Store.data.settings && Store.data.settings.userName) || 'Personal Portfolio';
    const genOn = DateUtil.pretty(DateUtil.today());
    const fmtR = v => UI.inr(Math.round(v));

    this._lastReportMeta = { file: `PaisaPal_Report_${y}_${sel.toUpperCase()}.html`, title: `PaisaPal — ${cfg.lbl}` };
    el('rp-title').textContent = `Consolidated Report · ${cfg.lbl}`;
    el('rp-sub').textContent = `${userName} · One-page A4 executive summary`;
    el('rp-sheet').innerHTML = `
      <div class="rp-top">
        <div>
          <div class="rp-brand">PaisaPal &middot; Executive Financial Report</div>
          <div style="font-size:.82rem;color:#334155;font-weight:600;margin-top:2px">${esc(cfg.lbl)}</div>
        </div>
        <div class="rp-meta"><strong>${esc(userName)}</strong><br>Generated: ${genOn}${Store.userEmail ? '<br>' + esc(Store.userEmail) : ''}</div>
      </div>
      <div class="rp-kpis">
        <div class="rp-kpi"><div class="l">Total Income</div><div class="v" style="color:#047857">${fmtR(totInc)}</div></div>
        <div class="rp-kpi"><div class="l">Expense &amp; Reserves</div><div class="v" style="color:#b91c1c">${fmtR(totExp)}</div></div>
        <div class="rp-kpi"><div class="l">Savings &amp; Invest</div><div class="v" style="color:#0d9488">${fmtR(totSav)}</div></div>
        <div class="rp-kpi"><div class="l">Savings Rate</div><div class="v" style="color:${savRate>=20?'#047857':'#b45309'}">${savRate}%</div></div>
      </div>
      <div class="rp-grid">
        <div>
          <div class="rp-sec-t">Cycle-by-Cycle Summary</div>
          <table class="rp-tbl">
            <thead><tr><th>Cycle</th><th class="num">Income</th><th class="num">Expense</th><th class="num">Savings</th><th class="num">Net</th><th class="num">Rate</th></tr></thead>
            <tbody>${moRows.length ? moRows.map(r => `<tr><td>${esc(r.lbl)}</td><td class="num">${fmtR(r.inc)}</td><td class="num">${fmtR(r.exp)}</td><td class="num">${fmtR(r.sav)}</td><td class="num" style="color:${r.net>=0?'#047857':'#b91c1c'}">${r.net>=0?'+':''}${fmtR(r.net)}</td><td class="num">${r.rate}%</td></tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:12px">No transactions in this period</td></tr>'}</tbody>
          </table>
        </div>
        <div>
          <div class="rp-sec-t">Top Spending Categories</div>
          ${topCats.length ? topCats.map(([c, v]) => {
            const pct = totExp > 0 ? Math.round(v / totExp * 100) : 0;
            return `<div class="rp-bar-row"><span style="width:104px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:600">${esc(c)}</span><div class="rp-bar-track"><div class="rp-bar-fill" style="width:${Math.min(100,pct)}%"></div></div><span style="width:68px;text-align:right;font-weight:700">${fmtR(v)}</span><span style="width:30px;text-align:right;color:#64748b">${pct}%</span></div>`;
          }).join('') : '<div style="font-size:.72rem;color:#64748b">No expense data</div>'}
          <div class="rp-sec-t" style="margin-top:12px">Balance Sheet Snapshot (Today)</div>
          <table class="rp-tbl">
            <tbody>
              <tr><td>Total Banks &amp; Cash</td><td class="num"><strong>${fmtR(totBank)}</strong></td></tr>
              <tr><td>Total Debt (CC + Loans)</td><td class="num" style="color:#b91c1c"><strong>${fmtR(Math.max(0, totCC) + totLoan)}</strong></td></tr>
              <tr><td>Net Liquid Worth (Banks − CC)</td><td class="num" style="color:#0f4c3a"><strong>${fmtR(totBank - totCC)}</strong></td></tr>
              <tr><td>${emAcc ? esc(emAcc.name) : 'Cash'} Runway</td><td class="num"><strong>${runway} mo</strong></td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="rp-foot">
        <span>Active Loans: ${Store.data.loans.filter(l => Ledger.loanStats(l).remMonths > 0).length} &middot; Active RDs: ${Store.data.rds.filter(r => Ledger.rdStats(r).remMonths > 0).length} &middot; Reserves Included in Expense: ${fmtR(totRes)}</span>
        <span>PaisaPal &middot; Private Drive Ledger</span>
      </div>`;
    this.open('m-report');
  },
  openCsvImport() {
    const vias = [...Store.data.accounts.map(a => a.id), ...Store.data.creditCards.map(c => c.name)];
    el('ci-via').innerHTML = vias.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
    el('ci-map').style.display = 'none';
    el('ci-btn').disabled = true;
    el('ci-file').value = '';
    this.open('m-csvimp');
  },
  openPayCC(card, due) {
    if (!Store.data.accounts.length) {
      UI.toast('Add a bank account first to settle credit card bills', 'err');
      Router.go('accounts'); Modals.openAccount(); return;
    }
    const { start, end } = Ledger.cycle(Store.year, Store.month), td = DateUtil.today();
    el('pc-card').value = card; el('pc-lbl').value = card;
    el('pc-from').innerHTML = Store.data.accounts.map(a => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
    el('pc-date').value = (td >= start && td <= end) ? td : end;
    el('pc-amt').value = Math.round(due * 100) / 100;
    if (el('pc-fee')) el('pc-fee').value = '';
    this.previewCCPay(); this.open('m-paycc');
  },
  previewCCPay() {
    const { end } = Ledger.cycle(Store.year, Store.month), { bank, cc } = Ledger.balancesUpTo(end);
    const from = el('pc-from').value, card = el('pc-card').value, amt = parseFloat(el('pc-amt').value) || 0;
    const fee = parseFloat(el('pc-fee') && el('pc-fee').value) || 0;
    const b0 = bank[from] || 0, c0 = cc[card] || 0;
    el('pc-preview').innerHTML = `<strong>Live Balance Impact</strong><br>${esc(from)}: ${UI.mask(UI.inr(b0))} &rarr; <strong>${UI.mask(UI.inr(b0 - amt))}</strong> &nbsp;|&nbsp; ${esc(card)} Due: ${UI.mask(UI.inr(Math.max(0, c0)))} &rarr; <strong>${UI.mask(UI.inr(Math.max(0, c0 - amt + fee)))}</strong>${fee > 0 ? `<br><span style="color:var(--amber)">+ ${UI.mask(UI.inr(fee))} Late Fee / Interest logged to Bills</span>` : ''}`;
  },
  openAccount(id = null) {
    this.editAccId = id;
    const a = id ? Store.data.accounts.find(x => x.id === id) : { name:'', type:'savings', opening:0, last4:'' };
    el('ma-name').value = a.name; el('ma-type').value = a.type; el('ma-open').value = a.opening;
    if (el('ma-l4')) el('ma-l4').value = a.last4 || '';
    this.open('m-acc');
  },
  openCC(name = null) {
    this.editCCName = name;
    const c = name ? Store.data.creditCards.find(x => x.name === name) : { name:'', statementDay:15, dueDay:7, limit:150000, openingDue:0, last4:'' };
    el('mc-name').value = c.name; el('mc-due').value = c.dueDay; el('mc-lim').value = c.limit; el('mc-open').value = c.openingDue || 0;
    if (el('mc-stmt')) el('mc-stmt').value = c.statementDay || 15;
    if (el('mc-l4')) el('mc-l4').value = c.last4 || '';
    this.open('m-cc');
  },
  openLoan(id = null) {
    this.editLoanId = id;
    const vias = [
      ...Store.data.accounts.map(a => ({ id:a.id, lbl:a.name })),
      ...Store.data.creditCards.map(c => ({ id:c.name, lbl:`${c.name} (Card EMI)` }))
    ];
    el('ml-via').innerHTML = vias.map(v => `<option value="${esc(v.id)}">${esc(v.lbl)}</option>`).join('');
    const l = id ? Store.data.loans.find(x => x.id === id) : { name:'', principal:'', emi:'', tenure:36, basePaid:0, dueDay:10, startMonth:'', via:Store.primaryBank() };
    el('ml-name').value = l.name; el('ml-prin').value = l.principal; el('ml-emi').value = l.emi;
    el('ml-ten').value = l.tenure; el('ml-paid').value = l.basePaid; el('ml-day').value = l.dueDay; el('ml-via').value = l.via;
    if (el('ml-start')) el('ml-start').value = l.startMonth || '';
    this.open('m-loan');
  },
  toEmiCtx: null,
  openConvertToEmi(src, id) {
    const item = src === 'review'
      ? (Store.data.pendingGmail || []).find(x => x.id === id)
      : Store.data.transactions.find(x => x.id === id);
    if (!item) { UI.toast('Transaction not found', 'err'); return; }
    const vias = [
      ...Store.data.creditCards.map(c => ({ id:c.name, lbl:`${c.name} (Card)` })),
      ...Store.data.accounts.map(a => ({ id:a.id, lbl:a.name }))
    ];
    if (!vias.length) { UI.toast('Add an account or card first', 'err'); return; }
    this.toEmiCtx = { src, id, date: item.date, note: item.note || item.subject || '' };
    el('te-via').innerHTML = vias.map(v => `<option value="${esc(v.id)}">${esc(v.lbl)}</option>`).join('');
    const cleanNm = String(item.subCategory || item.note || item.subject || 'Card Purchase EMI').replace(/^Gmail[^:]*:\s*/i, '').slice(0, 36).trim();
    el('te-name').value = cleanNm ? (cleanNm.toLowerCase().includes('emi') ? cleanNm : cleanNm + ' EMI') : 'Card No-Cost EMI';
    el('te-total').value = Number(item.amount) || '';
    el('te-ten').value = 9;
    el('te-fee').value = '';
    el('te-via').value = vias.some(v => v.id === item.via) ? item.via : vias[0].id;
    const hitCard = Store.data.creditCards.find(c => c.name === el('te-via').value);
    el('te-day').value = hitCard ? (Number(hitCard.dueDay) || 10) : 10;
    // Default 1st EMI month to NEXT month so newly converted CC EMIs never show as OVERDUE today!
    const baseYM = (item.date || DateUtil.today()).slice(0, 7);
    const [by, bm] = baseYM.split('-').map(Number);
    const nm = bm === 12 ? 1 : bm + 1, ny = bm === 12 ? by + 1 : by;
    if (el('te-start')) el('te-start').value = `${ny}-${String(nm).padStart(2, '0')}`;
    el('te-log-first').checked = false;
    this.syncEmiPreview(false);
    this.open('m-to-emi');
  },
  onTeLogFirstChange(checked) {
    if (!el('te-start')) return;
    const baseYM = (this.toEmiCtx && this.toEmiCtx.date ? this.toEmiCtx.date : DateUtil.today()).slice(0, 7);
    if (checked) el('te-start').value = baseYM;
    else {
      const [by, bm] = baseYM.split('-').map(Number);
      const nm = bm === 12 ? 1 : bm + 1, ny = bm === 12 ? by + 1 : by;
      el('te-start').value = `${ny}-${String(nm).padStart(2, '0')}`;
    }
    this.syncEmiPreview(true);
  },
  syncEmiPreview(manualEmi = false) {
    const tot = parseFloat(el('te-total').value) || 0;
    const ten = Math.max(2, parseInt(el('te-ten').value) || 9);
    if (!manualEmi && tot > 0) el('te-emi').value = Math.round(tot / ten);
    const emi = parseFloat(el('te-emi').value) || 0;
    const fee = parseFloat(el('te-fee').value) || 0;
    const prev = el('te-preview');
    if (prev) {
      prev.innerHTML = tot > 0
        ? `Removes the <strong>${UI.mask(UI.inr(tot))}</strong> lump-sum swipe &rarr; adds <strong>${UI.mask(UI.inr(emi))}/mo</strong> &times; ${ten} months under <strong>${esc(Ledger.loansCatName())}</strong>${fee > 0 ? ` + <strong>${UI.mask(UI.inr(fee))}</strong> fee` : ''}. <span class="card-sub">Tip: banks may add small GST on the interest component of No-Cost EMIs.</span>`
        : '';
    }
  },
  openRD(id = null) {
    this.editRdId = id;
    const bOpts = Store.data.accounts.map(a => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
    el('rd-via').innerHTML = bOpts;
    el('rd-to').innerHTML = '<option value="">External / Bank RD</option>' + bOpts;
    const r = id ? Store.data.rds.find(x => x.id === id) : { name:'', amount:'', tenure:60, basePaid:0, via:Store.primaryBank(), to:'', isReserve:false };
    el('rd-name').value = r.name; el('rd-amt').value = r.amount; el('rd-ten').value = r.tenure;
    el('rd-paid').value = r.basePaid; el('rd-via').value = r.via; el('rd-to').value = r.to || '';
    if (el('rd-reserve')) el('rd-reserve').checked = !!r.isReserve;
    this.open('m-rd');
  },
  openStatement(id, kind) { Views.stmtState = { id, kind, scope:'cycle' }; this.renderStatement(); this.open('m-stmt'); },
  renderStatement() {
    const { id, kind, scope } = Views.stmtState;
    const { start, end } = Ledger.cycle(Store.year, Store.month), { bank, cc } = Ledger.balancesUpTo(end);
    const bal = kind === 'bank' ? (bank[id] || 0) : (cc[id] || 0);
    let tx = Store.data.transactions.filter(t => t.via === id || t.to === id);
    if (scope === 'cycle') tx = tx.filter(t => t.date >= start && t.date <= end);
    else if (scope === 'year') tx = tx.filter(t => t.date.startsWith(String(Store.year)));
    tx.sort((a, b) => b.date.localeCompare(a.date));

    el('ms-title').textContent = `${id} — Statement`;
    el('ms-sub').textContent = `Closing Balance: ${UI.mask(UI.inr(bal))}`;
    el('ms-body').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px">
        <div class="seg">
          <button class="${scope==='cycle'?'active':''}" onclick="Views.stmtState.scope='cycle';Modals.renderStatement()">This Cycle</button>
          <button class="${scope==='year'?'active':''}" onclick="Views.stmtState.scope='year';Modals.renderStatement()">${Store.year}</button>
          <button class="${scope==='all'?'active':''}" onclick="Views.stmtState.scope='all';Modals.renderStatement()">All Time</button>
        </div>
        <button class="btn btn-ghost btn-sm" onclick="Modals.openReconcile(${escJs(id)},${escJs(kind)},${Number(bal)||0})">Reconcile Balance</button>
      </div>
      <div class="tbl-wrap"><table><thead><tr><th>Date</th><th>Category</th><th class="num">Amount</th><th>Note</th></tr></thead><tbody>
        ${tx.length ? tx.map(t => `<tr><td>${DateUtil.pretty(t.date)}</td><td><strong>${esc(t.category)}</strong>${t.subCategory?`<span class="sub-inline">· ${esc(t.subCategory)}</span>`:''}</td><td class="num">${UI.mask(UI.inr(t.amount))}</td><td>${t.note?esc(t.note):'—'}</td></tr>`).join('') : '<tr><td colspan="4"><div class="empty"><p>No activity in this period.</p></div></td></tr>'}
      </tbody></table></div>`;
  },
  openGmailSync() {
    const { start } = Ledger.cycle(Store.year, Store.month);
    el('gm-from').value = start;
    this.open('m-gmail');
  },
  openReconcile(id, kind, curBal) {
    this.recCtx = { id, kind, curBal };
    el('mr-title').textContent = `Balance Match — ${id}`;
    el('mr-sub').textContent = `App currently shows ${UI.inr(curBal)}`;
    el('mr-val').value = curBal;
    const bd = el('mr-breakdown');
    if (bd) {
      if (kind === 'bank') {
        const acc = Store.data.accounts.find(a => a.id === id);
        const op = Number(acc && acc.opening) || 0;
        const inc = Store.data.transactions.filter(t => t.type === 'Income' && t.via === id).reduce((s, t) => s + (Number(t.amount) || 0), 0);
        const exp = Store.data.transactions.filter(t => t.type === 'Expense' && t.via === id).reduce((s, t) => s + (Number(t.amount) || 0), 0);
        const trOut = Store.data.transactions.filter(t => (t.type === 'Transfer' || t.type === 'Savings') && t.via === id).reduce((s, t) => s + (Number(t.amount) || 0), 0);
        const trIn = Store.data.transactions.filter(t => (t.type === 'Transfer' || t.type === 'Savings') && t.to === id).reduce((s, t) => s + (Number(t.amount) || 0), 0);
        bd.innerHTML = `Opening: <strong>${UI.mask(UI.inr(op))}</strong> + In: <strong style="color:var(--emerald)">${UI.mask(UI.inr(inc + trIn))}</strong> &minus; Out: <strong style="color:var(--rose)">${UI.mask(UI.inr(exp + trOut))}</strong> = <strong class="tnum">${UI.mask(UI.inr(op + inc + trIn - exp - trOut))}</strong>`;
        bd.style.display = 'block';
      } else {
        bd.style.display = 'none';
      }
    }
    this.open('m-rec');
  }
};

/* ---------- 8b. REDESIGNED WELCOME & QUICK SETUP POPUP (v30) ---------- */
const Onboard = {
  step: 1,
  incomeType: 'salaried',
  open() {
    this.step = 1;
    this.incomeType = (Store.data && Store.data.settings && Store.data.settings.incomeType) || 'salaried';
    this.render();
    Modals.open('m-onboard');
  },
  skip() {
    Store.data.settings.onboardingDone = true;
    Store.save();
    Modals.close('m-onboard');
    App.render();
  },
  pickIncomeType(t) {
    this.incomeType = t;
    const nmEl = el('ob-name');
    if (nmEl) Store.data.settings.userName = (nmEl.value || '').trim().slice(0, 40);
    const sdEl = el('ob-sday');
    if (sdEl && t === 'salaried') Store.data.settings.defaultSalaryDay = Math.min(28, Math.max(1, parseInt(sdEl.value) || 7));
    this.render();
  },
  syncCyclePreview() {
    const p = el('ob-cyc-prev');
    if (!p) return;
    if (this.incomeType !== 'salaried') {
      p.textContent = 'Tracks each calendar month automatically (1st to last day).';
      return;
    }
    const sd = Math.min(28, Math.max(1, parseInt(el('ob-sday') ? el('ob-sday').value : 7) || 7));
    const end = sd === 1 ? 'last day of month' : `${sd - 1}${sd - 1 === 1 ? 'st' : sd - 1 === 2 ? 'nd' : sd - 1 === 3 ? 'rd' : 'th'} of next month`;
    p.textContent = sd === 1 ? 'Cycle: 1st to last day of month.' : `Cycle: ${sd}th to ${end}.`;
  },
  render() {
    [1,2,3].forEach(i => {
      const d = el('ob-d' + i);
      if (d) d.className = 'ob-bar' + (i === this.step ? ' active' : i < this.step ? ' done' : '');
    });
    const body = el('ob-body'), foot = el('ob-foot'), title = el('ob-title'), sub = el('ob-sub');
    if (!body || !foot) return;
    const nmVal = (Store.data.settings.userName || '').trim();
    const canSwitch = IS_GAS && (Store.webAppUrl || (typeof WebAuth !== 'undefined' && WebAuth.isCloud()));
    const switchLink = canSwitch
      ? `<a href="${esc((typeof WebAuth !== 'undefined' && WebAuth.isCloud()) ? '#' : Store.accountChooserUrl())}" target="_top" rel="noopener noreferrer" onclick="if(typeof WebAuth!=='undefined'&&WebAuth.isCloud()){event.preventDefault();WebAuth.switchAccount();}">Switch</a>`
      : '';
    if (this.step === 1) {
      if (title) title.textContent = nmVal ? `Welcome, ${nmVal}` : 'Welcome to PaisaPal';
      if (sub) sub.innerHTML = Store.userEmail ? `<span>${esc(Store.userEmail)}</span>${switchLink ? ' &middot; ' + switchLink : ''}` : 'Step 1 of 3 · Profile';
      const types = [['salaried','Salaried'],['business','Business'],['freelance','Freelance'],['other','Other']];
      const sdayVal = Number(Store.data.settings.defaultSalaryDay) || 7;
      body.innerHTML = `
        <div class="fg" style="margin-bottom:14px">
          <label for="ob-name">Display Name</label>
          <input type="text" id="ob-name" value="${esc(Store.data.settings.userName || '')}" placeholder="Your name">
        </div>
        <span class="ob-g-lbl">Income Type</span>
        <div class="ob-seg">
          ${types.map(([k, lbl]) => `<button type="button" class="${this.incomeType === k ? 'sel' : ''}" onclick="Onboard.pickIncomeType('${k}')">${lbl}</button>`).join('')}
        </div>
        ${this.incomeType === 'salaried' ? `
          <div class="ob-sday-row">
            <div>
              <label for="ob-sday" style="font-size:.8rem;font-weight:700;color:var(--text);display:block">Salary Day</label>
              <span class="card-sub" id="ob-cyc-prev"></span>
            </div>
            <input type="number" id="ob-sday" min="1" max="28" value="${sdayVal}" oninput="Onboard.syncCyclePreview()">
          </div>` : `
          <div class="card-sub" style="margin-top:11px;padding-left:2px" id="ob-cyc-prev">Tracks calendar month (1st to last day).</div>`}`;
      this.syncCyclePreview();
      foot.innerHTML = `<button type="button" class="btn btn-ghost btn-sm" onclick="Onboard.saveStep1(true)">Budget Chatbot</button><button type="button" class="btn btn-primary" onclick="Onboard.saveStep1(false)">Continue &rarr;</button>`;
    } else if (this.step === 2) {
      if (title) title.textContent = 'Accounts & Cards';
      if (sub) sub.textContent = 'Step 2 of 3 · Optional';
      const accRows = Store.data.accounts.map((a, i) => `<div class="ob-chip-row"><span><strong>${esc(a.name)}</strong> <span class="sub-inline">${esc(a.type)}</span></span><span style="display:flex;align-items:center;gap:8px"><strong class="tnum">${UI.mask(UI.inr(a.opening))}</strong><button type="button" class="act-btn del" onclick="Onboard.delAcc(${i})">&times;</button></span></div>`).join('');
      const ccRows = Store.data.creditCards.map((c, i) => `<div class="ob-chip-row"><span><strong>${esc(c.name)}</strong> <span class="sub-inline">Due ${c.dueDay}th · ${UI.mask(UI.inr(c.limit))}</span></span><button type="button" class="act-btn del" onclick="Onboard.delCC(${i})">&times;</button></div>`).join('');
      body.innerHTML = `
        <div class="ob-group">
          <span class="ob-g-lbl">Bank &amp; Cash</span>
          ${accRows ? `<div class="ob-chip-list" style="margin-top:0;margin-bottom:8px">${accRows}</div>` : ''}
          <div class="ob-in-row">
            <input type="text" id="ob-aname" placeholder="e.g. HDFC SB" onkeydown="if(event.key==='Enter'){event.preventDefault();Onboard.addAcc();}">
            <select id="ob-atype"><option value="savings">Bank</option><option value="cash">Cash</option></select>
            <input type="number" id="ob-abal" placeholder="Opening ₹" value="0" onkeydown="Onboard.onKeyAdd(event,'acc')">
            <button type="button" class="btn btn-primary btn-sm" onclick="Onboard.addAcc()">+</button>
          </div>
        </div>
        <div class="ob-group">
          <span class="ob-g-lbl">Credit Cards</span>
          ${ccRows ? `<div class="ob-chip-list" style="margin-top:0;margin-bottom:8px">${ccRows}</div>` : ''}
          <div class="ob-in-row">
            <input type="text" id="ob-cname" placeholder="e.g. SBI CC" onkeydown="if(event.key==='Enter'){event.preventDefault();Onboard.addCC();}">
            <input type="number" id="ob-cdue" min="1" max="31" placeholder="Due" value="7">
            <input type="number" id="ob-clim" min="0" placeholder="Limit ₹" value="0" onkeydown="Onboard.onKeyAdd(event,'cc')">
            <button type="button" class="btn btn-primary btn-sm" onclick="Onboard.addCC()">+</button>
          </div>
        </div>
        <div class="card-sub" style="margin-top:4px">Tip: Press <strong>Enter</strong> or <strong>Tab</strong> on the last field to quickly add multiple entries.</div>`;
      foot.innerHTML = `<button type="button" class="btn btn-ghost" onclick="Onboard.step=1;Onboard.render()">&larr; Back</button><button type="button" class="btn btn-primary" onclick="Onboard.step=3;Onboard.render()">Continue &rarr;</button>`;
    } else {
      if (title) title.textContent = nmVal ? `Ready, ${nmVal}` : 'All set';
      if (sub) sub.textContent = this.incomeType === 'salaried'
        ? `Cycle starts day ${Store.data.settings.defaultSalaryDay || 7}`
        : 'Calendar month cycle';
      body.innerHTML = `
        <button type="button" class="ob-choice pri" onclick="Onboard.finish('auto')">
          <span><strong style="font-size:.88rem;display:block">Plan with Budget Advisor</strong><span class="card-sub">Guided chat to build or rebalance your budget</span></span>
          <span style="font-size:1.1rem">&rarr;</span>
        </button>
        <button type="button" class="ob-choice" onclick="Onboard.finish('fresh')">
          <span><strong style="font-size:.86rem;display:block">Go to Dashboard</strong><span class="card-sub">Start fresh and log transactions anytime</span></span>
          <span style="opacity:.5">&rarr;</span>
        </button>
        <button type="button" class="ob-choice" onclick="Onboard.finish('demo')">
          <span><strong style="font-size:.86rem;display:block">Load Demo Data</strong><span class="card-sub">Preview charts with 2 sample cycles</span></span>
          <span style="opacity:.5">&rarr;</span>
        </button>`;
      foot.innerHTML = `<button type="button" class="btn btn-ghost" onclick="Onboard.step=2;Onboard.render()">&larr; Back</button><span class="card-sub">Editable anytime in Settings</span>`;
    }
  },
  showWelcomeBanner() {},
  saveStep1(goChat = false) {
    const nm = (el('ob-name').value || '').trim().slice(0, 40);
    Store.data.settings.userName = nm;
    Store.data.settings.incomeType = this.incomeType || 'salaried';
    Store.data.settings.defaultSalaryDay = (this.incomeType === 'salaried')
      ? Math.min(28, Math.max(1, parseInt(el('ob-sday') ? el('ob-sday').value : 7) || 7))
      : 1;
    if (goChat) {
      Store.data.settings.onboardingDone = true;
      Store.save();
      Modals.close('m-onboard');
      App.render();
      UI.toast(nm ? `Welcome aboard, ${nm}!` : 'Welcome to PaisaPal!');
      Modals.openAutoBudget();
      return;
    }
    Store.save();
    if (nm) UI.toast(`Nice to meet you, ${nm}!`);
    this.step = 2; this.render();
  },
  onKeyAdd(e, kind) {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (kind === 'acc') this.addAcc(); else this.addCC();
    } else if (e.key === 'Tab' && !e.shiftKey) {
      const nm = el(kind === 'acc' ? 'ob-aname' : 'ob-cname');
      if (nm && nm.value.trim()) {
        e.preventDefault();
        if (kind === 'acc') this.addAcc(); else this.addCC();
      }
    }
  },
  addAcc() {
    const name = (el('ob-aname').value || '').trim();
    if (!name) { UI.toast('Enter account name', 'err'); return; }
    if (Store.data.accounts.some(a => a.id.toLowerCase() === name.toLowerCase())) { UI.toast('Account already added', 'err'); return; }
    Store.data.accounts.push({ id:name, name, type:el('ob-atype').value, opening:parseFloat(el('ob-abal').value)||0, color:PALETTE[Store.data.accounts.length % PALETTE.length] });
    Store.save(); this.render();
    setTimeout(() => { if (el('ob-aname')) el('ob-aname').focus(); }, 20);
  },
  delAcc(i) { Store.data.accounts.splice(i, 1); Store.save(); this.render(); },
  addCC() {
    const name = (el('ob-cname').value || '').trim();
    if (!name) { UI.toast('Enter card name', 'err'); return; }
    if (Store.data.creditCards.some(c => c.name.toLowerCase() === name.toLowerCase())) { UI.toast('Card already added', 'err'); return; }
    Store.data.creditCards.push({ name, statementDay:15, dueDay:Math.min(31, Math.max(1, parseInt(el('ob-cdue').value)||7)), limit:parseFloat(el('ob-clim').value)||0, openingDue:0, color:PALETTE[(Store.data.creditCards.length + 3) % PALETTE.length] });
    Store.save(); this.render();
    setTimeout(() => { if (el('ob-cname')) el('ob-cname').focus(); }, 20);
  },
  delCC(i) { Store.data.creditCards.splice(i, 1); Store.save(); this.render(); },
  finish(mode) {
    Store.data.settings.onboardingDone = true;
    Store.save();
    Modals.close('m-onboard');
    const nm = (Store.data.settings.userName || '').trim();
    if (mode === 'demo') {
      Actions.loadDemo();
      return;
    }
    App.render();
    if (mode === 'auto') Modals.openAutoBudget();
    else UI.toast(nm ? `Welcome aboard, ${nm}!` : 'Welcome to PaisaPal!');
  }
};

/* ---------- 8c. PAISAPAL CONVERSATIONAL BUDGET ADVISOR AGENT (v28) ---------- */
const DEFAULT_CAT_SUBS = {
  Food: [['Groceries', 0.70], ['Dining Out', 0.20], ['Snacks & Coffee', 0.10]],
  Transport: [['Fuel', 0.65], ['Cab / Auto', 0.20], ['Service & Parking', 0.15]],
  'Transport_none': [['Cab / Auto', 0.60], ['Public Transit', 0.40]],
  Health: [['Doctor / OPD', 0.45], ['Medicines / Pharmacy', 0.40], ['Lab Tests', 0.15]],
  'Baby Care': [['Diapers & Formula', 0.50], ['Pediatrician & Vaccines', 0.30], ['Baby Essentials', 0.20]],
  'Kids & Education': [['School Fees', 0.60], ['School Transport', 0.20], ['Books & Activities', 0.20]],
  'College & Coaching': [['Tuition / Coaching', 0.65], ['Books & Exams', 0.20], ['Commute / Allowance', 0.15]],
  Shopping: [['Clothing', 0.40], ['Household Items', 0.35], ['Personal / Misc', 0.25]],
  Entertainment: [['Movies & Outings', 0.45], ['OTT Subscriptions', 0.25], ['Weekend / Leisure', 0.30]]
};

const splitIntoSubs = (cat, total, veh = 'bike') => {
  const key = (cat === 'Transport' && veh === 'none') ? 'Transport_none' : cat;
  const spec = DEFAULT_CAT_SUBS[key];
  if (!spec || total <= 0) return [];
  let sum = 0;
  return spec.map(([name, w], i) => {
    const amt = i === spec.length - 1 ? Math.max(0, Math.round(total - sum)) : Math.round(total * w);
    sum += amt;
    return { name, amount: amt };
  });
};

const rebalanceSubsToTotal = (subs, target) => {
  if (!subs || !subs.length || target < 0) return subs || [];
  const curSum = subs.reduce((s, x) => s + (Number(x.amount) || 0), 0);
  let acc = 0;
  return subs.map((s, i) => {
    if (i === subs.length - 1) return { ...s, amount: Math.max(0, Math.round(target - acc)) };
    const share = curSum > 0 ? Math.round(target * ((Number(s.amount) || 0) / curSum)) : Math.round(target / subs.length);
    acc += share;
    return { ...s, amount: share };
  });
};

const parseMoneyToken = raw => {
  if (!raw) return 0;
  const clean = String(raw).toLowerCase().replace(/[₹,\s]/g, '').trim();
  const m = clean.match(/^(\d+(?:\.\d+)?)(k|l|lac|lakh)?$/i);
  if (!m) return 0;
  const num = parseFloat(m[1]);
  const unit = (m[2] || '').toLowerCase();
  if (unit === 'k') return Math.round(num * 1000);
  if (unit === 'l' || unit === 'lac' || unit === 'lakh') return Math.round(num * 100000);
  return Math.round(num);
};

const parseFreeTextItems = text => {
  const noNumCommas = String(text || '').replace(/(\d),(?=\d{3}(?:\b|\D))/g, '$1');
  const cleaned = noNumCommas.replace(/[;|\n]+/g, ',').replace(/\s+\band\b\s+/gi, ',').trim();
  if (!cleaned) return [];
  const out = [];
  const tryPush = (rawName, rawAmt) => {
    const name = String(rawName || '').trim().replace(/^[,:\-\s]+|[:=\-\s]+$/g, '').trim();
    const amount = parseMoneyToken(rawAmt);
    if (name && amount > 0) out.push({ name: name.charAt(0).toUpperCase() + name.slice(1), amount });
  };
  cleaned.split(',').forEach(seg => {
    const part = seg.trim();
    if (!part) return;
    const numHits = part.match(/\b\d+(?:\.\d+)?\s*(?:k|l|lac|lakh)?\b/gi) || [];
    if (numHits.length === 1) {
      let m = part.match(/^([a-zA-Z][a-zA-Z0-9\s/&().'-]{0,36}?)\s*[:=\-]?\s*(?:rs\.?|inr|₹)?\s*(\d+(?:\.\d+)?\s*(?:k|l|lac|lakh)?)$/i);
      if (m) { tryPush(m[1], m[2]); return; }
      m = part.match(/^(?:rs\.?|inr|₹)?\s*(\d+(?:\.\d+)?\s*(?:k|l|lac|lakh)?)\s+(?:for\s+)?([a-zA-Z][a-zA-Z0-9\s/&().'-]{0,36})$/i);
      if (m) { tryPush(m[2], m[1]); return; }
    }
    // Space-separated multi-item text without commas (e.g. "rent 18000 wifi 999 gas 900")
    const re = /([a-zA-Z][a-zA-Z/&().'-]*(?:\s+[a-zA-Z][a-zA-Z/&().'-]*){0,2})\s*[:=\-]?\s*(?:rs\.?|inr|₹)?\s*(\d+(?:\.\d+)?\s*(?:k|l|lac|lakh)?)(?=\s|$)/gi;
    let gm;
    while ((gm = re.exec(part)) !== null) tryPush(gm[1], gm[2]);
  });
  return out;
};

const estimateMonthlyFuel = (veh, km) => {
  const dist = Math.max(0, Number(km) || 0);
  if (dist <= 0) return { amount: 0, note: 'No daily commute distance entered — using a light default.' };
  const raw = veh === 'car'
    ? dist * 26 * (105 / 14) * 1.15
    : veh === 'bike'
      ? dist * 26 * (105 / 45) * 1.15
      : veh === 'both'
        ? (0.60 * dist * 26 * (105 / 14) + 0.40 * dist * 26 * (105 / 45)) * 1.15
        : dist * 24 * 3.5;
  const rounded = Math.max(veh === 'none' ? 300 : 500, Math.round(raw / 100) * 100);
  const formula = veh === 'car'
    ? `${dist} km/d × 26d ÷ 14 km/L × ₹105 + 15% buffer`
    : veh === 'bike'
      ? `${dist} km/d × 26d ÷ 45 km/L × ₹105 + 15% buffer`
      : veh === 'both'
        ? `${dist} km/d (60% car / 40% bike) × ₹105 + 15% buffer`
        : `${dist} km/d × 24d × ₹3.50/km transit estimate`;
  return { amount: rounded, note: formula };
};

const classifyExpenseHint = name => {
  const n = String(name || '').toLowerCase();
  return /(grocer|milk|veg|fruit|ration|rent|maid|cook|school|fee|med|health|insur|bill|electric|water|gas|wifi|internet|mobile|emi|loan|petrol|fuel|commute|diaper|baby|child|parent|tax)/.test(n) ? 'Need' : 'Want';
};

const BILL_KEYWORDS = ['Rent', 'Electricity', 'Wi-Fi', 'Maid', 'Gas', 'Water', 'Mobile', 'Maintenance', 'DTH / Cable', 'Newspaper'];
const EXTRA_KEYWORDS = ['Groceries', 'Milk', 'Gym', 'OTT', 'Medicine', 'Salon', 'Pet Care', 'Laundry', 'House Supplies', 'Parents Support'];

const AutoChat = {
  mode: '', // 'fresh' | 'rebalance'
  runId: 0,
  stepKey: '',
  textHandler: null,
  data: null,
  draft: [],
  plan: null,
  rebal: { trimPct: 10, raiseOver: true },
  msgSeq: 0,
  snaps: {},
  _pendingSnap: null,
  reset() {
    this.runId++;
    this.mode = '';
    this.stepKey = 'fork';
    this.textHandler = null;
    this.draft = [];
    this.plan = null;
    this.rebal = { trimPct: 10, raiseOver: true };
    this.msgSeq = 0;
    this.snaps = {};
    this._pendingSnap = null;
    this.data = {
      sal: Number(Store.data.settings.monthlyIncomeTarget) || 0,
      age: 30, city: 'metro',
      marital: 'Married',
      dependents: 'None',
      kidsCount: 0,
      kidsMap: { infant: 0, school: 0, college: 0 },
      emis: [],
      bills: [], // [{ name, amount }]
      veh: 'bike',
      dailyKm: 0,
      estTrans: 0,
      insChoice: 'none',
      selfIns: 0, parIns: 0, termIns: 0,
      extras: [], // [{ name, amount }]
      estGroc: 0
    };
    const stream = el('ag-stream');
    if (stream) stream.innerHTML = '';
    this.setCompose(false);
    this.chips([]);
    this.keywords([]);
    this.setStatus('Online · Private & Offline-Safe');
    this.showFork();
  },
  captureSnap() {
    this._pendingSnap = {
      mode: this.mode,
      rebal: { ...this.rebal },
      data: JSON.parse(JSON.stringify(this.data))
    };
  },
  setStatus(txt) { const s = el('ag-status'); if (s) s.textContent = txt; },
  scroll() {
    const s = el('ag-stream');
    if (!s) return;
    requestAnimationFrame(() => { s.scrollTop = s.scrollHeight; });
  },
  existingEmi() {
    return Store.data.loans.filter(l => Ledger.loanStats(l).remMonths > 0).reduce((s, l) => s + (Number(l.emi) || 0), 0);
  },
  existingRd() {
    return Store.data.rds.filter(r => Ledger.rdStats(r).remMonths > 0).reduce((s, r) => s + (Number(r.amount) || 0), 0);
  },
  usr(txt, stepId = '') {
    const s = el('ag-stream'); if (!s) return;
    const mid = 'm' + (++this.msgSeq);
    const base = this._pendingSnap || {
      mode: this.mode,
      rebal: { ...this.rebal },
      data: JSON.parse(JSON.stringify(this.data))
    };
    this._pendingSnap = null;
    if (stepId) {
      this.snaps[mid] = { ...base, stepId, raw: String(txt || '') };
    }
    this.setStatus('Online · Private & Offline-Safe');
    const row = document.createElement('div');
    row.className = 'ag-row usr';
    row.dataset.mid = mid;
    if (stepId) row.dataset.step = stepId;
    const editBtn = stepId
      ? `<button type="button" class="ag-edit-btn" title="Edit this reply" aria-label="Edit message" onclick="AutoChat.editFrom(${escJs(mid)})"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 013 3L7 19l-4 1 1-4 12.5-12.5z"/></svg></button>`
      : '';
    row.innerHTML = `<div class="ag-bub">${esc(txt)}</div>${editBtn}`;
    s.appendChild(row);
    this.scroll();
  },
  editFrom(mid) {
    const snap = this.snaps[mid];
    const s = el('ag-stream');
    if (!snap || !s) return;
    this.runId++; // cancel any pending bot typing timer
    const target = s.querySelector(`[data-mid="${mid}"]`);
    if (target) {
      let cur = target;
      while (cur) {
        const next = cur.nextSibling;
        if (cur.dataset && cur.dataset.mid) delete this.snaps[cur.dataset.mid];
        cur.remove();
        cur = next;
      }
    }
    // Restore clean conversation state at that turn
    this.mode = snap.mode;
    this.rebal = { ...snap.rebal };
    this.data = JSON.parse(JSON.stringify(snap.data));
    this.draft = [];
    this.plan = null;
    this.chips([]);
    this.keywords([]);
    this.setCompose(false);
    this.setStatus('Editing reply · update and send');
    this.reactivateStep(snap.stepId, snap.raw);
  },
  reactivateStep(stepId, prevRaw = '') {
    const cleanText = /^(no extra|nothing else|skip|none|keep )/i.test(prevRaw) ? '' : prevRaw;
    const isChipPreset = /^(₹\d+k(\/yr)?|₹\d+L|Keep |Trim \d+%|\d+–\d+ km|\d+\+ km)/i.test(prevRaw);
    const numPrefill = isChipPreset ? '' : prevRaw;
    switch (stepId) {
      case 'fork': this.uiFork(); break;
      case 'fresh_warn': this.uiFreshWarn(); break;
      case 'rebal_trim': this.uiRebalTrim(numPrefill); break;
      case 'rebal_over': this.uiRebalOver(); break;
      case 'q1': this.uiQ1(numPrefill); break;
      case 'q2a': this.uiQ2a(); break;
      case 'q2b': this.uiQ2b(); break;
      case 'q3': this.uiQ3(); break;
      case 'q4': this.uiQ4(); break;
      case 'q5': this.uiQ5(); break;
      case 'q6': this.renderKidsCard(); break;
      case 'q7': this.uiQ7(); break;
      case 'q8': this.uiQ8(cleanText); break;
      case 'q9': this.uiQ9(); break;
      case 'q10': this.uiQ10(numPrefill); break;
      case 'q11': this.uiQ11(); break;
      case 'q11_self': this.uiPremium('self', numPrefill); break;
      case 'q11_par': this.uiPremium('par', numPrefill); break;
      case 'q12': this.uiQ12(cleanText); break;
      default: this.showFork();
    }
  },
  _kwList: [],
  _kwActive: [],
  extractPartialKw(raw) {
    const val = String(raw || '');
    // Case 1: after last comma (e.g. "ele" or "Rent 18000, wi")
    const commaIdx = val.lastIndexOf(',');
    const beforeComma = commaIdx >= 0 ? val.slice(0, commaIdx + 1) + ' ' : '';
    const tail = commaIdx >= 0 ? val.slice(commaIdx + 1).trimStart() : val.trimStart();
    if (tail && /^[a-zA-Z][a-zA-Z\s/\-]*$/.test(tail)) {
      return { prefix: beforeComma, token: tail.trim() };
    }
    // Case 2: space-separated after an amount (e.g. "rent 18000 wi")
    const sp = val.match(/^(.*\d+(?:\.\d+)?\s*(?:k|l|lac|lakh)?)\s+([a-zA-Z][a-zA-Z/\-]*)$/i);
    if (sp) {
      return { prefix: sp[1].trim() + ', ', token: sp[2].trim() };
    }
    return { prefix: '', token: '' };
  },
  keywords(list, activeNames = []) {
    this._kwList = Array.isArray(list) ? list : [];
    this._kwActive = Array.isArray(activeNames) ? activeNames : [];
    this.refreshKwMatches();
  },
  refreshKwMatches() {
    const box = el('ag-kws'); if (!box) return;
    const list = this._kwList || [];
    if (!list.length) {
      box.style.display = 'none';
      box.innerHTML = '';
      return;
    }
    const inp = el('ag-input');
    const { token } = this.extractPartialKw(inp ? inp.value : '');
    const tLow = token.toLowerCase();
    const lowerSet = new Set((this._kwActive || []).map(x => String(x || '').toLowerCase()));
    const ranked = list.map((kw, idx) => {
      const kLow = kw.toLowerCase();
      const starts = tLow && kLow.startsWith(tLow);
      const incl = tLow && !starts && kLow.includes(tLow);
      return { kw, idx, score: starts ? 2 : incl ? 1 : 0, used: lowerSet.has(kLow) };
    });
    const hasMatch = ranked.some(r => r.score > 0);
    if (tLow && hasMatch) ranked.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
    const topMatch = (tLow && hasMatch) ? ranked[0].kw : '';
    this._topKwMatch = topMatch;
    box.style.display = 'flex';
    box.innerHTML = `<span class="ag-kw-lbl">${hasMatch && tLow ? 'Complete:' : 'Quick add:'}</span>` + ranked.map(r => {
      const cls = ['ag-kw'];
      if (r.used) cls.push('used');
      if (tLow && hasMatch) cls.push(r.score > 0 ? 'match' : 'dim');
      const isTop = topMatch && r.kw === topMatch;
      const lbl = r.used ? `&#10003; ${esc(r.kw)}` : (r.score > 0 && tLow ? esc(r.kw) : `+ ${esc(r.kw)}`);
      return `<button type="button" class="${cls.join(' ')}" title="${isTop ? 'Click or press Tab to complete' : 'Insert ' + esc(r.kw)}" onclick="AutoChat.insertKeyword(${escJs(r.kw)})">${lbl}</button>`;
    }).join('');
  },
  acceptTopKw() {
    if (!this._kwList || !this._kwList.length || !this._topKwMatch) return false;
    this.insertKeyword(this._topKwMatch);
    return true;
  },
  insertKeyword(kw) {
    const inp = el('ag-input'); if (!inp) return;
    const raw = inp.value || '';
    const { prefix, token } = this.extractPartialKw(raw);
    const kLow = kw.toLowerCase();
    const tLow = token.toLowerCase();
    if (token && (kLow.startsWith(tLow) || kLow.includes(tLow))) {
      // Complete the half-typed keyword cleanly instead of duplicating it!
      inp.value = `${prefix}${kw} `;
    } else {
      const cur = raw.trim();
      if (!cur) inp.value = `${kw} `;
      else if (/[,\n]$/.test(cur)) inp.value = `${cur} ${kw} `;
      else inp.value = `${cur}, ${kw} `;
    }
    this.refreshKwMatches();
    inp.focus();
    try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch (_) {}
  },
  card(html, id = '') {
    const s = el('ag-stream'); if (!s) return null;
    if (id && el(id)) {
      const existing = el(id);
      existing.innerHTML = html;
      return existing;
    }
    const row = document.createElement('div');
    row.className = 'ag-row full';
    if (id) row.id = id;
    row.innerHTML = html;
    s.appendChild(row);
    this.scroll();
    return row;
  },
  bot(html, tip = '', after = null, delay = 220) {
    const s = el('ag-stream'); if (!s) return;
    const rid = this.runId;
    if (delay <= 0) {
      this._appendBot(html, tip);
      if (after) after();
      return;
    }
    this.setStatus('Typing...');
    const tRow = document.createElement('div');
    tRow.className = 'ag-row bot';
    tRow.innerHTML = `<div class="ag-mini-av">₹</div><div class="ag-typing"><i></i><i></i><i></i></div>`;
    s.appendChild(tRow);
    this.scroll();
    setTimeout(() => {
      if (this.runId !== rid) return;
      tRow.remove();
      this.setStatus('Online · Private & Offline-Safe');
      this._appendBot(html, tip);
      if (after) after();
    }, delay);
  },
  _appendBot(html, tip = '') {
    const s = el('ag-stream'); if (!s) return;
    const row = document.createElement('div');
    row.className = 'ag-row bot';
    row.innerHTML = `<div class="ag-mini-av">₹</div><div class="ag-bub">${html}${tip ? `<div class="ag-tip"><span>&#128161;</span><span>${tip}</span></div>` : ''}</div>`;
    s.appendChild(row);
    this.scroll();
  },
  chips(list) {
    const box = el('ag-chips'); if (!box) return;
    box.innerHTML = '';
    (list || []).forEach(c => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ag-chip' + (c.cls ? ' ' + c.cls : '');
      btn.textContent = c.label;
      btn.onclick = () => { if (typeof c.fn === 'function') c.fn(); };
      box.appendChild(btn);
    });
  },
  setCompose(show, placeholder = 'Type your reply...', handler = null, inputType = 'text', prefill = '') {
    const wrap = el('ag-compose'), inp = el('ag-input');
    if (!wrap || !inp) return;
    wrap.style.display = show ? 'flex' : 'none';
    inp.value = show ? String(prefill || '') : '';
    inp.type = inputType;
    inp.placeholder = placeholder;
    this.textHandler = show ? handler : null;
    if (show) setTimeout(() => {
      try {
        inp.focus();
        inp.setSelectionRange(inp.value.length, inp.value.length);
      } catch (_) {}
    }, 60);
  },
  sendText() {
    const inp = el('ag-input'); if (!inp) return;
    const val = (inp.value || '').trim();
    if (!val || typeof this.textHandler !== 'function') return;
    inp.value = '';
    this.textHandler(val);
  },

  /* ---------- OPENING FORK ---------- */
  uiFork() {
    this.stepKey = 'fork';
    this.chips([
      { label: 'Start Fresh Budget', cls: 'pri', fn: () => this.confirmFresh() },
      { label: 'Rebalance Existing', fn: () => this.startRebalance() }
    ]);
  },
  showFork() {
    const hasNonPreset = Store.data.budgets.some(b => !b.isPreset);
    this.bot(
      `<strong>${esc(UI.greeting())}</strong><br>I'm your PaisaPal Budget Advisor. Would you like to build a <strong>fresh budget from scratch</strong> or <strong>rebalance your existing budget</strong> using recent spending?`,
      hasNonPreset
        ? 'Rebalancing keeps your current categories and tunes limits using up to 3 active cycles.'
        : 'I will ask 12 quick questions and build a custom, editable category &amp; subcategory plan.',
      () => this.uiFork(),
      120
    );
  },
  uiFreshWarn() {
    this.stepKey = 'fresh_warn';
    this.chips([
      { label: 'Continue Fresh', cls: 'warn', fn: () => { this.captureSnap(); this.chips([]); this.usr('Continue Fresh', 'fresh_warn'); this.mode = 'fresh'; this.q1Income(); } },
      { label: 'Go Back', fn: () => { this.chips([]); const w = el('ag-fresh-warn'); if (w) w.remove(); this.usr('Go Back', 'fresh_warn'); this.showFork(); } }
    ]);
  },
  confirmFresh() {
    this.captureSnap();
    this.chips([]);
    this.usr('Start Fresh Budget', 'fork');
    const hasAny = Store.data.budgets.some(b => !b.isPreset);
    if (!hasAny) {
      this.mode = 'fresh';
      this.q1Income();
      return;
    }
    this.card(`<div class="ag-warn"><strong>Heads up before we start fresh:</strong> All existing non-preset budget categories will be <strong>erased and replaced</strong> once you finish answering and click <strong>Apply Fresh Budget</strong>. Your Fixed Presets stay safe. Nothing changes until you apply.</div>`, 'ag-fresh-warn');
    this.bot('Ready to continue with a clean slate?', '', () => this.uiFreshWarn(), 180);
  },

  /* ---------- REBALANCE EXISTING BRANCH ---------- */
  uiRebalTrim(prefill = '') {
    this.stepKey = 'rebal_trim';
    this.chips([
      { label: 'Keep Wants as-is', fn: () => this.rebalPickTrim(0, 'Keep Wants as-is') },
      { label: 'Trim 10%', cls: 'pri', fn: () => this.rebalPickTrim(10, 'Trim 10%') },
      { label: 'Trim 20%', fn: () => this.rebalPickTrim(20, 'Trim 20%') }
    ]);
    this.setCompose(true, 'Or enter custom % (e.g. 15)', txt => {
      const pct = Math.min(40, Math.max(0, parseFloat(txt.replace(/[^\d.]/g, '')) || 0));
      this.rebalPickTrim(pct, `Trim ${pct}%`);
    }, 'text', prefill);
  },
  startRebalance() {
    this.captureSnap();
    this.chips([]);
    this.usr('Rebalance Existing', 'fork');
    const nonPresets = Store.data.budgets.filter(b => !b.isPreset);
    if (!nonPresets.length) {
      this.bot('I don\'t see any existing non-preset budget categories yet. Let\'s build a fresh one — it takes under 2 minutes!', '', () => {
        this.chips([{ label: 'Start Fresh Budget', cls: 'pri', fn: () => { this.chips([]); this.mode = 'fresh'; this.q1Income(); } }]);
      });
      return;
    }
    this.mode = 'rebalance';
    const medRows = Ledger.medianHistoryBudgets(0);
    const overCats = medRows.filter(r => r.months > 0 && r.median > r.current);
    const underCats = medRows.filter(r => r.months > 0 && r.median < r.current);
    const activeMonths = Math.max(0, ...medRows.map(r => r.months));
    const summary = activeMonths > 0
      ? `I checked your last <strong>${activeMonths}</strong> active cycle(s) across <strong>${nonPresets.length}</strong> categories. <strong>${overCats.length}</strong> exceeded budget and <strong>${underCats.length}</strong> had room left.`
      : `I loaded your <strong>${nonPresets.length}</strong> existing categories. Since there isn't enough prior cycle history yet, I'll use your current limits as the baseline.`;
    const previewHtml = overCats.length
      ? `<br><span style="font-size:.77rem;color:var(--muted)">Over budget: ${overCats.slice(0, 4).map(r => `${esc(r.category)} (${UI.mask(UI.inr(r.current))} &rarr; ${UI.mask(UI.inr(r.median))})`).join(', ')}</span>`
      : '';
    this.bot(`${summary}${previewHtml}<br><br>First, how aggressively should I trim your <strong>Wants</strong> (like Shopping &amp; Entertainment)?`, 'Needs stay realistic — trimming Wants protects your savings rate.', () => this.uiRebalTrim());
  },
  uiRebalOver() {
    this.stepKey = 'rebal_over';
    this.chips([
      { label: 'Yes, match reality', cls: 'pri', fn: () => this.rebalFinish(true, 'Yes, match reality') },
      { label: 'Keep lower caps', fn: () => this.rebalFinish(false, 'Keep lower caps') }
    ]);
  },
  rebalPickTrim(pct, label) {
    this.captureSnap();
    this.rebal.trimPct = pct;
    this.chips([]);
    this.setCompose(false);
    this.usr(label, 'rebal_trim');
    this.bot('Got it. For categories where your actual spending was <strong>higher</strong> than your current budget, should I raise them to match reality?', 'Raising chronic shortfalls stops you from feeling "always over budget".', () => this.uiRebalOver());
  },
  rebalFinish(raiseOver, label) {
    this.captureSnap();
    this.rebal.raiseOver = raiseOver;
    this.chips([]);
    this.usr(label, 'rebal_over');
    const medRows = Ledger.medianHistoryBudgets(this.rebal.trimPct);
    const map = {};
    medRows.forEach(r => { map[r.category] = r; });
    this.draft = Store.data.budgets.filter(b => !b.isPreset).map(b => {
      const r = map[b.category];
      let target = Number(b.amount) || 0;
      if (r && r.months > 0) {
        if (r.proposed > target) target = raiseOver ? r.proposed : target;
        else target = r.proposed;
      } else if (b.cls === 'Want' && this.rebal.trimPct > 0) {
        target = Math.round(target * (1 - this.rebal.trimPct / 100));
      }
      const subsCopy = (b.subs || []).map(s => ({ name: s.name, amount: Number(s.amount) || 0 }));
      return {
        category: b.category, cls: b.cls || 'Need', amount: Math.max(0, Math.round(target)),
        isPreset: false, presetSub: '', presetVia: b.presetVia || Store.primaryBank(),
        subs: subsCopy.length ? rebalanceSubsToTotal(subsCopy, Math.max(0, Math.round(target))) : []
      };
    });
    const fixedPresets = Store.data.budgets.filter(b => b.isPreset);
    const cap = Number(Store.data.settings.monthlyBudgetCap) || Number(Store.data.settings.monthlyIncomeTarget) || this.draft.reduce((s, c) => s + c.amount, 0) + fixedPresets.reduce((s, b) => s + (Number(b.amount) || 0), 0);
    this.plan = {
      sal: cap, fixedPresets, totEmi: this.existingEmi(), newEmis: [],
      insMo: Math.round(Store.data.events.filter(e => e.kind === 'Insurance').reduce((s, e) => s + (Number(e.amount) || 0), 0) / 12),
      otherResMo: Math.round(Store.data.events.filter(e => e.kind !== 'Insurance').reduce((s, e) => s + (Number(e.amount) || 0), 0) / 12)
    };
    this.bot('Here is your rebalanced budget! You can edit any category or subcategory name, toggle <strong>Need / Want</strong>, add new ones, or delete rows before applying.', '', () => this.renderReview());
  },

  /* ---------- 12-QUESTION FRESH BUDGET AGENT ---------- */
  uiQ1(prefill = '') {
    this.stepKey = 'q1';
    const def = this.data.sal > 0 ? this.data.sal : 0;
    const presetChips = [[50000, '₹50k'], [75000, '₹75k'], [100000, '₹1L'], [150000, '₹1.5L']].map(([v, l]) => ({
      label: l, fn: () => this.ans1Income(v, l)
    }));
    if (def > 0) presetChips.unshift({ label: `Keep ${UI.mask(UI.inr(def))}`, cls: 'pri', fn: () => this.ans1Income(def, UI.mask(UI.inr(def))) });
    this.chips(presetChips);
    this.setCompose(true, 'e.g. 95000 or 1.2L', txt => {
      const amt = parseMoneyToken(txt);
      if (amt <= 0) { UI.toast('Enter a valid monthly income', 'err'); return; }
      this.ans1Income(amt, UI.mask(UI.inr(amt)));
    }, 'text', prefill);
  },
  q1Income() {
    this.bot('<strong>1/12 ·</strong> What is your monthly <strong>Primary Income</strong> (₹)?', 'This becomes your default Budget Cap — you can always edit it later on the Budget page.', () => this.uiQ1());
  },
  ans1Income(amt, label) {
    this.captureSnap();
    this.data.sal = amt;
    this.chips([]); this.setCompose(false);
    this.usr(label, 'q1');
    this.q2AgeCity();
  },
  uiQ2a() {
    this.stepKey = 'q2a';
    this.chips([[26, '20–29'], [34, '30–39'], [44, '40–49'], [54, '50+']].map(([a, l]) => ({
      label: l, fn: () => {
        this.captureSnap();
        this.data.age = a; this.chips([]); this.usr(l, 'q2a');
        this.bot('And which <strong>city tier</strong> do you live in?', 'Metro costs run ~15% higher than Tier-2 for food and living.', () => this.uiQ2b());
      }
    })));
  },
  uiQ2b() {
    this.stepKey = 'q2b';
    this.chips([['metro', 'Metro'], ['tier2', 'Tier-2'], ['tier3', 'Tier-3']].map(([k, cl]) => ({
      label: cl, fn: () => { this.captureSnap(); this.data.city = k; this.chips([]); this.usr(cl, 'q2b'); this.q3Marital(); }
    })));
  },
  q2AgeCity() {
    this.bot('<strong>2/12 ·</strong> What is your <strong>age group</strong>?', 'Age helps me suggest a realistic baseline savings rate.', () => this.uiQ2a());
  },
  uiQ3() {
    this.stepKey = 'q3';
    this.chips(['Single', 'Married', 'Other'].map(st => ({
      label: st, fn: () => { this.captureSnap(); this.data.marital = st; this.chips([]); this.usr(st, 'q3'); this.q4Dependents(); }
    })));
  },
  q3Marital() {
    this.bot('<strong>3/12 ·</strong> What is your <strong>marital status</strong>?', '', () => this.uiQ3());
  },
  uiQ4() {
    this.stepKey = 'q4';
    this.chips(['None', 'Parents', 'Spouse / Family', 'Parents + Family'].map(dep => ({
      label: dep, fn: () => { this.captureSnap(); this.data.dependents = dep; this.chips([]); this.usr(dep, 'q4'); this.q5Kids(); }
    })));
  },
  q4Dependents() {
    this.bot('<strong>4/12 ·</strong> Do you have any <strong>dependents</strong> you support financially?', 'Helps me buffer healthcare and family essentials.', () => this.uiQ4());
  },
  uiQ5() {
    this.stepKey = 'q5';
    this.chips([[0, '0'], [1, '1'], [2, '2'], [3, '3'], [4, '4+']].map(([n, l]) => ({
      label: l, fn: () => {
        this.captureSnap();
        this.data.kidsCount = n;
        this.data.kidsMap = { infant: 0, school: 0, college: 0 };
        this.chips([]); this.usr(n === 0 ? 'No kids (0)' : `${l} kid(s)`, 'q5');
        if (n === 0) this.q7Loans();
        else this.q6KidAges();
      }
    })));
  },
  q5Kids() {
    this.bot('<strong>5/12 ·</strong> How many <strong>kids</strong> do you have?', 'If 0, I will skip the age-group question automatically.', () => this.uiQ5());
  },
  q6KidAges() {
    this.stepKey = 'q6';
    this.bot(`<strong>6/12 ·</strong> Pick the <strong>age groups for all ${this.data.kidsCount} kid(s)</strong> so I budget the right category.`, '0–3 yrs → Baby Care · 4–14 yrs → Kids & Education · 15+ yrs → College & Coaching', () => {
      this.renderKidsCard();
    });
  },
  renderKidsCard() {
    const km = this.data.kidsMap;
    const assigned = (km.infant || 0) + (km.school || 0) + (km.college || 0);
    const total = this.data.kidsCount;
    const rows = [
      ['infant', '0–3 yrs (Infant / Toddler)', 'Baby Care'],
      ['school', '4–14 yrs (School)', 'Kids & Education'],
      ['college', '15+ yrs (College / Teen)', 'College & Coaching']
    ];
    this.card(`<div class="ag-inline-card">
      <div style="display:flex;justify-content:space-between;align-items:center;font-size:.76rem">
        <strong>Assign Age Groups</strong>
        <span class="tag ${assigned === total ? 't-ok' : 't-warn'}">${assigned} of ${total} assigned</span>
      </div>
      ${rows.map(([k, lbl, cat]) => `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 8px;border-radius:8px;background:var(--surface);border:1px solid var(--border)">
        <div><div style="font-size:.79rem;font-weight:700">${lbl}</div><div style="font-size:.69rem;color:var(--muted)">Maps to ${cat}</div></div>
        <div class="pl-stepper">
          <button type="button" onclick="AutoChat.data.kidsMap.${k}=Math.max(0,(AutoChat.data.kidsMap.${k}||0)-1);AutoChat.renderKidsCard()">&minus;</button>
          <span>${km[k] || 0}</span>
          <button type="button" onclick="AutoChat.data.kidsMap.${k}=Math.min(6,(AutoChat.data.kidsMap.${k}||0)+1);AutoChat.renderKidsCard()">+</button>
        </div>
      </div>`).join('')}
      <div style="display:flex;justify-content:flex-end;gap:6px">
        <button type="button" class="btn btn-primary btn-sm" onclick="AutoChat.finishQ6()">Confirm Kids &rarr;</button>
      </div>
    </div>`, 'ag-kids-card');
  },
  finishQ6() {
    this.captureSnap();
    const km = this.data.kidsMap;
    const parts = [];
    if (km.infant > 0) parts.push(`${km.infant} Baby (0–3)`);
    if (km.school > 0) parts.push(`${km.school} School (4–14)`);
    if (km.college > 0) parts.push(`${km.college} College (15+)`);
    const c = el('ag-kids-card'); if (c) c.remove();
    this.usr(parts.length ? parts.join(', ') : 'Skipped age groups', 'q6');
    this.q7Loans();
  },
  uiQ7() {
    this.stepKey = 'q7';
    this.renderEmisCard();
    this.chips([{ label: 'No extra EMIs', fn: () => this.finishQ7(true) }]);
  },
  q7Loans() {
    const exLoans = Store.data.loans.filter(l => Ledger.loanStats(l).remMonths > 0);
    const exNote = exLoans.length
      ? `<br><span style="font-size:.77rem;color:var(--muted)">Already tracking <strong>${exLoans.length}</strong> loan(s) (${UI.mask(UI.inr(this.existingEmi()))}/mo). Add any other EMIs below:</span>`
      : '';
    this.bot(`<strong>7/12 ·</strong> Do you have any <strong>Loans or EMIs</strong>?${exNote}`, 'Every EMI you add here is synced straight to Accounts → Loans and shown as a subcategory under Loans & EMIs.', () => this.uiQ7());
  },
  renderEmisCard() {
    const emis = this.data.emis;
    this.card(`<div class="ag-inline-card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <strong style="font-size:.8rem">Add Loans / EMIs</strong>
        <button type="button" class="btn btn-ghost btn-xs" onclick="AutoChat.data.emis.push({name:'',emi:'',dueDay:'',tenure:''});AutoChat.renderEmisCard()">+ Add EMI</button>
      </div>
      ${emis.length ? `<div style="display:grid;grid-template-columns:1.25fr .85fr .55fr .6fr 24px;gap:5px;font-size:.66rem;font-weight:700;color:var(--muted);text-transform:uppercase"><span>Loan Name</span><span>EMI ₹</span><span>Due</span><span>Mo Left</span><span></span></div>` : ''}
      ${emis.map((e, i) => `<div class="ag-emi-row">
        <input type="text" placeholder="Loan ${i + 1}" value="${esc(e.name)}" oninput="AutoChat.data.emis[${i}].name=this.value">
        <input type="number" min="0" placeholder="₹ / mo" value="${e.emi || ''}" oninput="AutoChat.data.emis[${i}].emi=parseFloat(this.value)||0">
        <input type="number" min="1" max="31" placeholder="Day" value="${e.dueDay || ''}" oninput="AutoChat.data.emis[${i}].dueDay=parseInt(this.value)||0">
        <input type="number" min="1" max="360" placeholder="Mos" value="${e.tenure || ''}" oninput="AutoChat.data.emis[${i}].tenure=parseInt(this.value)||0">
        <button type="button" class="act-btn del" onclick="AutoChat.data.emis.splice(${i},1);AutoChat.renderEmisCard()">&times;</button>
      </div>`).join('') || '<div class="card-sub">Tap <strong>+ Add EMI</strong> to add loans (Home, Car, Personal, Bike, etc.).</div>'}
      <div style="display:flex;justify-content:flex-end;gap:6px">
        <button type="button" class="btn btn-primary btn-sm" onclick="AutoChat.finishQ7(false)">Save &amp; Continue &rarr;</button>
      </div>
    </div>`, 'ag-emis-card');
  },
  finishQ7(skip) {
    this.captureSnap();
    this.chips([]);
    const c = el('ag-emis-card'); if (c) c.remove();
    if (skip) this.data.emis = [];
    const valid = this.data.emis.filter(e => (Number(e.emi) || 0) > 0).map((e, i) => ({
      name: (e.name || '').trim() || `Loan ${i + 1}`,
      emi: Math.round(Number(e.emi)),
      dueDay: Math.min(31, Math.max(1, Number(e.dueDay) || 10)),
      tenure: Math.max(1, Number(e.tenure) || 12)
    }));
    this.data.emis = valid;
    this.usr(valid.length ? valid.map(e => `${e.name} ${UI.mask(UI.inr(e.emi))}`).join(', ') : 'No extra EMIs', 'q7');
    this.q8Bills();
  },
  uiQ8(prefill = '') {
    this.stepKey = 'q8';
    const hasBills = this.data.bills.length > 0;
    this.chips([hasBills
      ? { label: 'Done with bills →', cls: 'pri', fn: () => this.finishQ8() }
      : { label: 'Skip / No fixed bills', fn: () => this.finishQ8() }
    ]);
    this.keywords(BILL_KEYWORDS, this.data.bills.map(b => b.name));
    this.setCompose(true, 'Tap a keyword below or type e.g. Rent 18000, wifi 999', txt => this.handleBillsMsg(txt), 'text', prefill);
  },
  q8Bills() {
    this.bot('<strong>8/12 ·</strong> Tell me your <strong>known fixed monthly bills</strong> as a message.', 'Tap any keyword pill below to insert it quickly, then type the amount (e.g. <em>Rent 18,000, electricity 2.5k, wifi 999</em>).', () => this.uiQ8());
  },
  handleBillsMsg(txt) {
    this.captureSnap();
    this.usr(txt, 'q8');
    if (/^(skip|none|no|done|nothing)$/i.test(txt.trim())) { this.finishQ8(); return; }
    const parsed = parseFreeTextItems(txt);
    if (!parsed.length) {
      this.bot('I couldn\'t spot amounts in that message. Tap a keyword pill and add an amount like <strong>"Rent 18000, electricity 2500"</strong> — or tap <strong>Skip</strong>.', '', () => this.uiQ8(), 140);
      return;
    }
    parsed.forEach(item => {
      const idx = this.data.bills.findIndex(b => b.name.toLowerCase() === item.name.toLowerCase());
      if (idx >= 0) this.data.bills[idx].amount = item.amount;
      else this.data.bills.push(item);
    });
    const listStr = this.data.bills.map(b => `${esc(b.name)}: <strong>${UI.mask(UI.inr(b.amount))}</strong>`).join(' · ');
    this.bot(`Got it! Captured under <strong>Bills</strong>:<br>${listStr}<br><span style="font-size:.76rem;color:var(--muted)">Send more bills to add them, edit your message above, or tap <strong>Done with bills</strong>.</span>`, '', () => this.uiQ8(), 180);
  },
  finishQ8() {
    this.chips([]); this.keywords([]); this.setCompose(false);
    if (!this.data.bills.length) { this.captureSnap(); this.usr('No extra fixed bills', 'q8'); }
    this.q9Vehicles();
  },
  uiQ9() {
    this.stepKey = 'q9';
    this.chips([
      ['none', 'Public / None'],
      ['bike', '2-Wheeler'],
      ['car', 'Car'],
      ['both', 'Car + Bike']
    ].map(([k, l]) => ({
      label: l, fn: () => { this.captureSnap(); this.data.veh = k; this.chips([]); this.usr(l, 'q9'); this.q10Distance(); }
    })));
  },
  q9Vehicles() {
    this.bot('<strong>9/12 ·</strong> What <strong>vehicle(s)</strong> do you own?', 'Combined with daily distance next, this avoids under-budgeting fuel!', () => this.uiQ9());
  },
  uiQ10(prefill = '') {
    this.stepKey = 'q10';
    this.chips([[8, '0–10 km'], [18, '10–25 km'], [32, '25–40 km'], [48, '40+ km']].map(([km, l]) => ({
      label: l, fn: () => this.ans10Distance(km, l)
    })));
    this.setCompose(true, 'Or type exact km/day (e.g. 25)', txt => {
      const km = Math.max(0, parseFloat(txt.replace(/[^\d.]/g, '')) || 0);
      this.ans10Distance(km, `${km} km/day`);
    }, 'text', prefill);
  },
  q10Distance() {
    this.bot('<strong>10/12 ·</strong> Approx <strong>distance travelled daily (kms)</strong> round-trip?', 'I\'ll estimate realistic monthly fuel/commute using ₹105/L + 15% buffer.', () => this.uiQ10());
  },
  ans10Distance(km, label) {
    this.captureSnap();
    this.data.dailyKm = km;
    const est = estimateMonthlyFuel(this.data.veh, km);
    this.data.estTrans = est.amount;
    this.chips([]); this.setCompose(false);
    this.usr(label, 'q10');
    const msg = est.amount > 0
      ? `Estimated monthly Transport / Fuel: <strong>${UI.mask(UI.inr(est.amount))}</strong>.`
      : 'Got it — I\'ll keep a light transit estimate that you can edit in the final card.';
    this.bot(msg, est.note, () => this.q11Insurance(), 180);
  },
  uiQ11() {
    this.stepKey = 'q11';
    this.chips([
      ['none', 'None / Employer'],
      ['self', 'Self / Family'],
      ['parents', 'Parents'],
      ['both', 'Both (Self + Parents)']
    ].map(([k, l]) => ({
      label: l, fn: () => {
        this.captureSnap();
        this.data.insChoice = k; this.chips([]); this.usr(l, 'q11');
        if (k === 'none') this.q12Other();
        else if (k === 'self') this.askPremium('self');
        else if (k === 'parents') this.askPremium('par');
        else this.askPremium('self');
      }
    })));
  },
  q11Insurance() {
    this.bot('<strong>11/12 ·</strong> Do you pay for personal <strong>Health Insurance</strong>?', 'I divide annual premiums by 12 and map them cleanly to <strong>Insurance (Annual)</strong> — never under Festivals.', () => this.uiQ11());
  },
  uiPremium(which, prefill = '') {
    this.stepKey = which === 'self' ? 'q11_self' : 'q11_par';
    const next = () => {
      if (which === 'self' && this.data.insChoice === 'both') this.askPremium('par');
      else this.q12Other();
    };
    const presets = which === 'self'
      ? [[12000, '₹12k/yr'], [20000, '₹20k/yr'], [30000, '₹30k/yr']]
      : [[25000, '₹25k/yr'], [40000, '₹40k/yr'], [60000, '₹60k/yr']];
    this.chips(presets.map(([v, l]) => ({
      label: l, fn: () => {
        this.captureSnap();
        if (which === 'self') this.data.selfIns = v; else this.data.parIns = v;
        this.chips([]); this.setCompose(false); this.usr(l, this.stepKey); next();
      }
    })));
    this.setCompose(true, 'Enter yearly ₹ (e.g. 24000)', txt => {
      this.captureSnap();
      const amt = parseMoneyToken(txt);
      if (which === 'self') this.data.selfIns = amt; else this.data.parIns = amt;
      this.chips([]); this.setCompose(false); this.usr(amt > 0 ? `${UI.mask(UI.inr(amt))}/yr` : '₹0', this.stepKey); next();
    }, 'text', prefill);
  },
  askPremium(which) {
    const label = which === 'self' ? 'Self / Family Health Insurance' : 'Parents Health Insurance';
    this.bot(`Roughly how much is your annual <strong>${label}</strong> premium (₹/yr)?`, '', () => this.uiPremium(which), 180);
  },
  uiQ12(prefill = '') {
    this.stepKey = 'q12';
    const hasExtras = this.data.estGroc > 0 || this.data.extras.length > 0;
    const active = [
      ...(this.data.estGroc > 0 ? ['Groceries'] : []),
      ...this.data.extras.map(x => x.name)
    ];
    this.chips([hasExtras
      ? { label: 'Build My Plan →', cls: 'pri', fn: () => this.finishQ12(false) }
      : { label: 'Nothing else — Build Plan', cls: 'pri', fn: () => this.finishQ12(true) }
    ]);
    this.keywords(EXTRA_KEYWORDS, active);
    this.setCompose(true, 'Tap a keyword below or type e.g. groceries 10000, gym 1500', txt => this.handleExtrasMsg(txt), 'text', prefill);
  },
  q12Other() {
    this.bot('<strong>12/12 ·</strong> Any <strong>other expenses I missed</strong>?', 'Tap keyword pills below or type freely (e.g. <em>groceries 10000, gym 1500, ott 600</em>). Mentioning groceries locks your Food → Groceries allocation!', () => this.uiQ12());
  },
  handleExtrasMsg(txt) {
    this.captureSnap();
    this.usr(txt, 'q12');
    if (/^(no|none|nothing|skip|done|nope)$/i.test(txt.trim())) { this.finishQ12(false); return; }
    const parsed = parseFreeTextItems(txt);
    if (!parsed.length) {
      this.bot('Try tapping a keyword pill and adding an amount like <strong>"groceries 10000, gym 1500"</strong> or tap <strong>Build My Plan</strong>.', '', () => this.uiQ12(), 140);
      return;
    }
    parsed.forEach(item => {
      if (/^grocer/i.test(item.name)) {
        this.data.estGroc = item.amount;
      } else {
        const idx = this.data.extras.findIndex(x => x.name.toLowerCase() === item.name.toLowerCase());
        if (idx >= 0) this.data.extras[idx].amount = item.amount;
        else this.data.extras.push(item);
      }
    });
    const parts = [];
    if (this.data.estGroc > 0) parts.push(`Groceries (Food): <strong>${UI.mask(UI.inr(this.data.estGroc))}</strong>`);
    this.data.extras.forEach(x => parts.push(`${esc(x.name)}: <strong>${UI.mask(UI.inr(x.amount))}</strong>`));
    this.bot(`Added: ${parts.join(' · ')}<br><span style="font-size:.76rem;color:var(--muted)">Send anything else, edit your message above, or tap <strong>Build My Plan</strong>!</span>`, '', () => this.uiQ12(), 170);
  },
  finishQ12(sendUserChip) {
    this.chips([]); this.keywords([]); this.setCompose(false);
    if (sendUserChip) { this.captureSnap(); this.usr('Nothing else — Build Plan', 'q12'); }
    this.buildFreshDraft();
    this.bot('Your custom budget plan is ready! Feel free to <strong>edit any category or subcategory</strong>, flip <strong>Need / Want</strong>, add custom rows, or delete anything before clicking <strong>Apply Fresh Budget</strong>.', 'Primary Income is set as your default Budget Cap.', () => this.renderReview(), 220);
  },

  /* ---------- BUILD FRESH DRAFT ---------- */
  buildFreshDraft() {
    const d = this.data;
    const existEmi = this.existingEmi();
    const newEmis = d.emis || [];
    const totEmi = existEmi + newEmis.reduce((s, e) => s + (Number(e.emi) || 0), 0);

    const fixedPresets = Store.data.budgets.filter(b => b.isPreset);
    const presetAmt = fixedPresets.reduce((s, b) => s + (Number(b.amount) || 0), 0);
    const billSubs = (d.bills || []).filter(b => Number(b.amount) > 0).map(b => ({ name: b.name, amount: Math.round(Number(b.amount)) }));
    const billsTot = billSubs.reduce((s, x) => s + x.amount, 0);
    const insMo = Math.round(((Number(d.selfIns) || 0) + (Number(d.parIns) || 0) + (Number(d.termIns) || 0)) / 12);
    const otherResMo = Math.round(Store.data.events.filter(e => e.kind !== 'Insurance').reduce((s, e) => s + (Number(e.amount) || 0), 0) / 12);
    const extraSum = (d.extras || []).reduce((s, x) => s + (Number(x.amount) || 0), 0);

    const savPct = Math.min(0.42, Math.max(0.20, (d.age - 10) / 100));
    const targetSav = Math.round(d.sal * savPct);
    const estTrans = Number(d.estTrans) > 0 ? Math.round(Number(d.estTrans)) : 0;
    const estGroc = Number(d.estGroc) > 0 ? Math.round(Number(d.estGroc)) : 0;

    const committed = presetAmt + (fixedPresets.some(f => f.category === 'Bills') ? 0 : billsTot) + totEmi + insMo + otherResMo + extraSum;
    const pool = Math.max(0, d.sal - committed - targetSav - estTrans);

    const cityMult = d.city === 'metro' ? 1.15 : d.city === 'tier2' ? 1.0 : 0.88;
    const hasPar = /parents/i.test(d.dependents || '');
    const inf = d.kidsMap.infant || 0, sch = d.kidsMap.school || 0, col = d.kidsMap.college || 0;
    const isCouple = d.marital === 'Married' || /spouse|family/i.test(d.dependents || '');

    const weights = {
      Food: (isCouple || inf + sch + col ? 0.31 : 0.25) * cityMult,
      Transport: estTrans > 0 ? 0 : (d.veh === 'both' ? 0.16 : d.veh === 'car' ? 0.14 : d.veh === 'bike' ? 0.10 : 0.06) * cityMult,
      Health: (hasPar ? 0.13 : 0.06) + (inf > 0 ? 0.04 : 0),
      'Baby Care': inf > 0 ? Math.min(0.20, 0.09 * inf) : 0,
      'Kids & Education': sch > 0 ? Math.min(0.24, 0.12 * sch) : 0,
      'College & Coaching': col > 0 ? Math.min(0.26, 0.14 * col) : 0,
      Shopping: 0.13,
      Entertainment: 0.09
    };
    const wSum = Object.values(weights).reduce((s, v) => s + v, 0) || 1;
    const defBank = Store.primaryBank();
    const draft = [];

    if (!fixedPresets.some(f => f.category === 'Bills') && billsTot > 0) {
      draft.push({ category: 'Bills', cls: 'Need', amount: billsTot, isPreset: false, presetSub: '', presetVia: defBank, subs: billSubs });
    }

    // Food always includes Groceries explicitly!
    const autoFood = Math.round(pool * (weights.Food / wSum));
    const foodAmt = estGroc > 0 ? Math.max(autoFood, estGroc + Math.round(estGroc * 0.28)) : autoFood;
    const foodSubs = estGroc > 0
      ? [
          { name: 'Groceries', amount: estGroc },
          { name: 'Dining Out', amount: Math.round((foodAmt - estGroc) * 0.65) },
          { name: 'Snacks & Coffee', amount: Math.max(0, foodAmt - estGroc - Math.round((foodAmt - estGroc) * 0.65)) }
        ]
      : splitIntoSubs('Food', foodAmt, d.veh);
    draft.push({ category: 'Food', cls: 'Need', amount: foodAmt, isPreset: false, presetSub: '', presetVia: Store.cardNameByIdx(0), subs: foodSubs });

    const transAmt = estTrans > 0 ? estTrans : Math.round(pool * (weights.Transport / wSum));
    draft.push({ category: 'Transport', cls: 'Need', amount: transAmt, isPreset: false, presetSub: '', presetVia: Store.cardNameByIdx(1), subs: splitIntoSubs('Transport', transAmt, d.veh) });

    const pushVar = (cat, cls, via) => {
      const w = weights[cat] || 0;
      if (w <= 0) return;
      const amt = Math.round(pool * (w / wSum));
      draft.push({ category: cat, cls, amount: amt, isPreset: false, presetSub: '', presetVia: via, subs: splitIntoSubs(cat, amt, d.veh) });
    };
    pushVar('Health', 'Need', defBank);
    pushVar('Baby Care', 'Need', defBank);
    pushVar('Kids & Education', 'Need', defBank);
    pushVar('College & Coaching', 'Need', defBank);
    pushVar('Shopping', 'Want', Store.cardNameByIdx(2));
    pushVar('Entertainment', 'Want', Store.cardNameByIdx(0));

    // User's Q12 extra expenses become editable categories right in the draft
    (d.extras || []).forEach(ex => {
      if (Number(ex.amount) <= 0) return;
      draft.push({
        category: ex.name, cls: classifyExpenseHint(ex.name), amount: Math.round(Number(ex.amount)),
        isPreset: false, presetSub: '', presetVia: defBank, subs: []
      });
    });

    this.draft = draft;
    this.plan = { sal: d.sal, fixedPresets, totEmi, newEmis, insMo, otherResMo, targetSav, savPct };
  },

  /* ---------- INTERACTIVE REVIEW CARD (Full Add/Edit/Delete Cat & Sub) ---------- */
  updateCatName(ci, val) { const c = this.draft[ci]; if (c) c.category = val.trim() || c.category; },
  toggleCatCls(ci) { const c = this.draft[ci]; if (!c) return; c.cls = c.cls === 'Want' ? 'Need' : 'Want'; this.renderReview(); },
  updateCatAmt(ci, val) {
    const c = this.draft[ci]; if (!c) return;
    const amt = Math.max(0, Math.round(parseFloat(val) || 0));
    c.amount = amt;
    if (c.subs && c.subs.length) c.subs = rebalanceSubsToTotal(c.subs, amt);
    this.renderReview();
  },
  delCat(ci) { this.draft.splice(ci, 1); this.renderReview(); },
  addSub(ci) {
    const c = this.draft[ci]; if (!c) return;
    c.subs = c.subs || [];
    c.subs.push({ name: `Item ${c.subs.length + 1}`, amount: 0 });
    this.renderReview();
  },
  updateSubName(ci, si, val) { const c = this.draft[ci]; if (c && c.subs[si]) c.subs[si].name = val.trim() || c.subs[si].name; },
  updateSubAmt(ci, si, val) {
    const c = this.draft[ci]; if (!c || !c.subs[si]) return;
    c.subs[si].amount = Math.max(0, Math.round(parseFloat(val) || 0));
    const sum = c.subs.reduce((s, x) => s + (Number(x.amount) || 0), 0);
    if (sum > c.amount) c.amount = sum;
    this.renderReview();
  },
  delSub(ci, si) {
    const c = this.draft[ci]; if (!c || !c.subs[si]) return;
    c.subs.splice(si, 1);
    if (c.subs.length) c.subs = rebalanceSubsToTotal(c.subs, c.amount);
    this.renderReview();
  },
  addCat() {
    const nm = (el('ag-new-name') ? el('ag-new-name').value : '').trim();
    const cls = el('ag-new-cls') ? el('ag-new-cls').value : 'Need';
    const amt = Math.max(0, Math.round(parseFloat(el('ag-new-amt') ? el('ag-new-amt').value : 0) || 0));
    if (!nm) { UI.toast('Enter a category name', 'err'); return; }
    if (this.draft.some(c => c.category.toLowerCase() === nm.toLowerCase())) { UI.toast(`"${nm}" is already in the list`, 'err'); return; }
    this.draft.push({ category: nm, cls, amount: amt, isPreset: false, presetSub: '', presetVia: Store.primaryBank(), subs: [] });
    this.renderReview();
  },
  renderReview() {
    const p = this.plan || { sal: 0, fixedPresets: [], totEmi: 0, insMo: 0, otherResMo: 0 };
    const draftSum = this.draft.reduce((s, c) => s + (Number(c.amount) || 0), 0);
    const fixedSum = (p.fixedPresets || []).reduce((s, b) => s + (Number(b.amount) || 0), 0);
    const committedAll = draftSum + fixedSum + (p.totEmi || 0) + (p.insMo || 0) + (p.otherResMo || 0);
    const cap = p.sal || committedAll;
    const leftSav = cap - committedAll;
    const pct = cap > 0 ? Math.min(100, Math.round(committedAll / cap * 100)) : 0;
    const isOver = leftSav < 0;
    const applyLbl = this.mode === 'rebalance' ? 'Apply Rebalanced Budget' : 'Apply Fresh Budget';
    const html = `<div class="ag-inline-card">
      <div class="ag-rev-head">
        <div style="display:flex;justify-content:space-between;align-items:flex-end;gap:10px;flex-wrap:wrap">
          <div>
            <div style="font-size:.64rem;text-transform:uppercase;letter-spacing:.06em;opacity:.75;font-weight:700">${this.mode === 'rebalance' ? 'Rebalanced Plan' : 'Default Cap = Primary Income'}</div>
            <div class="tnum" style="font-size:1.18rem;font-weight:800">${UI.mask(UI.inr(committedAll))} <span style="font-size:.78rem;font-weight:500;opacity:.75">/ ${UI.mask(UI.inr(cap))}</span></div>
          </div>
          <div style="text-align:right">
            <div style="font-size:.64rem;text-transform:uppercase;opacity:.75">${isOver ? 'Over Cap' : 'Left for Savings'}</div>
            <strong class="tnum" style="font-size:1rem;color:${isOver ? '#fda4af' : '#6ee7b7'}">${isOver ? '−' : ''}${UI.mask(UI.inr(Math.abs(leftSav)))}</strong>
          </div>
        </div>
        <div class="bs-cap-track"><div class="bs-cap-fill ${isOver ? 'over' : ''}" style="width:${pct}%"></div></div>
        <div style="font-size:.68rem;opacity:.8">EMIs ${UI.mask(UI.inr(p.totEmi || 0))} · Insurance ${UI.mask(UI.inr(p.insMo || 0))}/mo · Reserves ${UI.mask(UI.inr(p.otherResMo || 0))}/mo${this.existingRd() > 0 ? ` · Active RD ${UI.mask(UI.inr(this.existingRd()))}/mo` : ''}</div>
      </div>

      <div style="display:flex;flex-direction:column;gap:7px">
        ${this.draft.map((c, ci) => `<div class="ag-rev-cat">
          <div class="ag-rev-top">
            ${UI.catBadge(c.category)}
            <input type="text" class="ag-rev-name" value="${esc(c.category)}" onchange="AutoChat.updateCatName(${ci},this.value)" aria-label="Category name">
            <button type="button" class="ag-nw-btn ${c.cls === 'Want' ? 'want' : ''}" onclick="AutoChat.toggleCatCls(${ci})" title="Click to toggle Need / Want">${esc(c.cls)}</button>
            <input type="number" class="ag-rev-amt" min="0" value="${c.amount}" onchange="AutoChat.updateCatAmt(${ci},this.value)" aria-label="Category amount">
            <button type="button" class="btn btn-ghost btn-xs" onclick="AutoChat.addSub(${ci})" title="Add subcategory">+ Sub</button>
            <button type="button" class="act-btn del" onclick="AutoChat.delCat(${ci})" title="Delete category">&times;</button>
          </div>
          ${c.subs && c.subs.length ? `<div class="ag-sub-list">
            ${c.subs.map((s, si) => `<div class="ag-sub-row">
              <input type="text" value="${esc(s.name)}" onchange="AutoChat.updateSubName(${ci},${si},this.value)" aria-label="Subcategory name">
              <input type="number" min="0" value="${s.amount}" onchange="AutoChat.updateSubAmt(${ci},${si},this.value)" aria-label="Subcategory amount">
              <button type="button" class="act-btn del" onclick="AutoChat.delSub(${ci},${si})" title="Remove &amp; rebalance">&times;</button>
            </div>`).join('')}
          </div>` : ''}
        </div>`).join('')}
      </div>

      <div class="ag-add-bar">
        <input type="text" id="ag-new-name" placeholder="New category name" style="flex:1;min-width:120px" onkeydown="if(event.key==='Enter'){event.preventDefault();AutoChat.addCat();}">
        <select id="ag-new-cls"><option value="Need">Need</option><option value="Want">Want</option></select>
        <input type="number" id="ag-new-amt" min="0" placeholder="₹ / mo" style="width:86px">
        <button type="button" class="btn btn-ghost btn-sm" onclick="AutoChat.addCat()">+ Add Category</button>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding-top:6px;flex-wrap:wrap">
        <button type="button" class="btn btn-ghost btn-sm" onclick="AutoChat.reset()">Start Over</button>
        <button type="button" class="btn btn-primary" onclick="Actions.runAutoBudget()">${applyLbl}</button>
      </div>
    </div>`;
    this.card(html, 'ag-rev-card');
  }
};

/* ---------- 9. ACTIONS ---------- */
const Actions = {
  saveTxn(e, addAnother = false) {
    if (e && e.preventDefault) e.preventDefault();
    const norm = s => String(s || '').trim().toLowerCase();
    const cat = String(el('mt-cat').value || '').trim();
    const subSelEl = el('mt-sub-sel');
    const sub = (subSelEl && subSelEl.value && subSelEl.value !== '__OTHER__' ? subSelEl.value : el('mt-sub').value).trim();
    const amt = evalMath(el('mt-amt').value);
    if (isNaN(amt) || amt <= 0) { UI.toast('Enter a valid amount or math expression (e.g. 450+120)', 'err'); return false; }
    if (cat && sub) {
      if (!Store.data.customSubs[cat]) Store.data.customSubs[cat] = [];
      if (!Store.data.customSubs[cat].some(x => norm(x) === norm(sub))) Store.data.customSubs[cat].push(sub);
    }
    const loan = (Modals.txnType === 'Expense' || Modals.txnType === 'Transfer')
      ? Store.data.loans.find(l => norm(l.name) === norm(sub) && (Ledger.isLoansCat(cat) || Modals.txnType === 'Transfer'))
      : null;
    const rd = (Modals.txnType === 'Savings') ? Store.data.rds.find(r => norm(r.name) === norm(sub)) : null;
    const prevRec = Modals.editTxnId ? (Store.data.transactions.find(x => x.id === Modals.editTxnId) || {}) : {};
    const rec = {
      id: Modals.editTxnId || ('T_' + Date.now()), date: el('mt-date').value,
      ts: Modals.editTxnId ? (prevRec.ts || Date.now()) : Date.now(),
      time: Modals.editTxnId ? (prevRec.time || '') : new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}),
      type: Modals.txnType, category: cat, subCategory: sub, via: el('mt-via').value,
      to: (Modals.txnType === 'Savings' || Modals.txnType === 'Transfer') ? el('mt-to').value : '',
      amount: amt, note: el('mt-note').value.trim(),
      reimbursable: !!(el('mt-reimb') && el('mt-reimb').checked && Modals.txnType === 'Expense'),
      fromReserve: !!(el('mt-from-res') && el('mt-from-res').checked && Modals.txnType === 'Expense'),
      isReserve: !!(Modals.txnType === 'Savings' && (cat === 'Reserve' || (rd && rd.isReserve))),
      isBridge: !!(el('mt-bridge') && el('mt-bridge').checked && Modals.txnType === 'Transfer'),
      loanId: loan ? loan.id : (Ledger.isLoansCat(cat) && sub && norm(sub) === norm(prevRec.subCategory) ? (prevRec.loanId || '') : ''),
      rdId: rd ? rd.id : (Modals.txnType === 'Savings' && sub && norm(sub) === norm(prevRec.subCategory) ? (prevRec.rdId || '') : ''),
      gmailMsgId: prevRec.gmailMsgId || ''
    };
    if (!rec.date) { UI.toast('Please pick a valid date', 'err'); return false; }
    if (rec.to && rec.to === rec.via) { UI.toast('Source and destination cannot be the same', 'err'); return false; }
    // Remember last-used account per category AND per subcategory (e.g. Car Fuel -> CC1, Bike Fuel -> Salary!)
    if (rec.type === 'Expense' && rec.category && rec.via) {
      Store.data.settings.catViaMap = Store.data.settings.catViaMap || {};
      Store.data.settings.catViaMap[rec.category] = rec.via;
      if (rec.subCategory) {
        Store.data.settings.subCatViaMap = Store.data.settings.subCatViaMap || {};
        Store.data.settings.subCatViaMap[`${rec.category}|${rec.subCategory.toLowerCase()}`] = rec.via;
      }
    }
    const isSplit = !Modals.editTxnId && Modals.txnType === 'Expense' && el('mt-split-chk').checked;
    if (isSplit) {
      const splitRows = [...document.querySelectorAll('#mt-split-rows .split-row-n')]
        .map(row => {
          const spSel = row.querySelector('.sp-sub-sel');
          const spInp = row.querySelector('.sp-sub');
          const subVal = (spSel && spSel.value && spSel.value !== '__OTHER__' ? spSel.value : (spInp ? spInp.value : '')).trim();
          return {
            cat: row.querySelector('.sp-cat').value,
            sub: subVal,
            amt: parseFloat(row.querySelector('.sp-amt').value) || 0
          };
        })
        .filter(s => s.amt > 0);
      if (!splitRows.length) { UI.toast('Enter at least one split amount', 'err'); return false; }
      const sumSplits = splitRows.reduce((s, x) => s + x.amt, 0);
      if (sumSplits >= rec.amount) { UI.toast('Split total must be less than total amount', 'err'); return false; }
      const primaryAmt = Math.round((rec.amount - sumSplits) * 100) / 100;
      const baseTs = Date.now();
      const sgId = 'SG_' + baseTs;
      rec.amount = primaryAmt;
      rec.splitGroupId = sgId;
      splitRows.forEach(s => {
        if (s.cat && s.sub) {
          if (!Store.data.customSubs[s.cat]) Store.data.customSubs[s.cat] = [];
          if (!Store.data.customSubs[s.cat].includes(s.sub)) Store.data.customSubs[s.cat].push(s.sub);
        }
      });
      const recs = [rec, ...splitRows.map((s, idx) => ({ ...rec, id: 'T_' + (baseTs + idx + 1), category: s.cat, subCategory: s.sub || '', amount: s.amt, reimbursable: false, fromReserve: false, splitGroupId: sgId, note: (rec.note ? rec.note + ' ' : '') + '(Split)' }))];
      Store.data.transactions.push(...recs);
    } else if (Modals.editTxnId) {
      const i = Store.data.transactions.findIndex(x => x.id === Modals.editTxnId); if (i >= 0) Store.data.transactions[i] = rec;
    } else {
      Store.data.transactions.push(rec);
    }
    Store.save();
    const editingId = Modals.editTxnId;
    if (addAnother && !editingId) {
      el('mt-amt').value = ''; el('mt-sub').value = ''; el('mt-note').value = '';
      if (el('mt-nl')) el('mt-nl').value = '';
      if (el('mt-amt-math')) el('mt-amt-math').textContent = '';
      if (el('mt-reimb')) el('mt-reimb').checked = false;
      if (el('mt-from-res')) el('mt-from-res').checked = false;
      if (el('mt-bridge')) el('mt-bridge').checked = false;
      if (el('mt-sub-sel')) el('mt-sub-sel').value = '';
      if (el('mt-sub')) el('mt-sub').style.display = 'none';
      el('mt-split-chk').checked = false; el('mt-split-box').classList.remove('open'); el('mt-split-rows').innerHTML = '';
      App.render(); UI.toast('Saved — ready for next entry');
      setTimeout(() => el('mt-amt').focus(), 40);
      return false;
    }
    Modals.close('m-txn'); App.render();
    UI.toast(editingId ? 'Transaction updated' : 'Transaction saved');
    // Offer auto-learned rule if user re-categorized a Gmail-imported txn (skip generic stopwords)
    if (editingId && prevRec.gmailMsgId && prevRec.category !== rec.category && rec.note) {
      const stop = new Set(['alert','transaction','transactions','txn','your','dear','thank','thanks','hdfc','sbi','icici','axis','kotak','bank','card','cards','credit','debit','debited','credited','spent','payment','payments','paid','received','inr','info','notice','online','update','account','acct','from','with','using','completed','successful','success','made','towards','available','balance','limit','total','ending','number','dated','date','time','sent','money','wallet','purchase','bill','statement','email','mail','notification','message','sms','auto','autopay','refund','cashback','value','amount','ref','utr','imps','neft','rtgs','upi','pos','atm','emi','india','ltd','pvt','inc','com','www','http','https']);
      const tokens = rec.note.replace(/^Gmail[^:]*:\s*/i, '').match(/[A-Za-z][A-Za-z0-9.&-]{2,}/g) || [];
      const kw = tokens.find(tok => !stop.has(tok.toLowerCase().replace(/[^a-z0-9]/g, '')) && tok.replace(/[^A-Za-z0-9]/g, '').length >= 3);
      if (kw) {
        setTimeout(async () => {
          if (await UI.confirm('Save Merchant Rule?', `Always categorize emails containing "${kw}" as ${rec.category}${rec.subCategory?' / '+rec.subCategory:''}?`)) {
            Store.data.rules.push({ id:'R_'+Date.now(), keyword:kw, type:rec.type, category:rec.category, subCategory:rec.subCategory, via:'' });
            Store.save(); UI.toast(`Rule saved: "${kw}" → ${rec.category}`);
          }
        }, 250);
      }
    }
    return false;
  },
  dupTxn(id) {
    const t = Store.data.transactions.find(x => x.id === id); if (!t) return;
    Modals.openTxn(); Modals.setTxnType(t.type); el('mt-cat').value = t.category; Modals.onCatChange(false);
    el('mt-sub').value = t.subCategory || ''; el('mt-via').value = t.via; Modals.guardTransfer(); Modals.updateViaBal();
    el('mt-to').value = t.to || ''; el('mt-amt').value = t.amount; el('mt-note').value = t.note || '';
    if (el('mt-reimb')) el('mt-reimb').checked = !!t.reimbursable;
    Modals.isPresetAutoFilled = false;
    UI.toast('Duplicated with today\'s date');
  },
  delTxn(id) {
    const idx = Store.data.transactions.findIndex(x => x.id === id); if (idx < 0) return;
    const target = Store.data.transactions.splice(idx, 1)[0];
    const children = target.allocGroupId ? Store.data.transactions.filter(x => x.allocParentId === target.id) : [];
    if (children.length) {
      Store.data.transactions = Store.data.transactions.filter(x => x.allocParentId !== target.id);
    }
    Store.undoItem = target;
    Store.undoChildren = children;
    // Tombstone deleted Gmail messages so future syncs don't re-import them
    if (Store.undoItem.gmailMsgId && !Store.data.ignoredGmailIds.includes(Store.undoItem.gmailMsgId)) {
      Store.data.ignoredGmailIds.push(Store.undoItem.gmailMsgId);
    }
    Store.save(); App.render();
    UI.toast(children.length
      ? `Deleted Transfer & ${children.length} split item(s)`
      : `Deleted ${Store.undoItem.category} (${UI.mask(UI.inr(Store.undoItem.amount))})`, 'ok', true);
  },
  undoLast() {
    if (!Store.undoItem) return;
    if (Store.undoItem.gmailMsgId) {
      Store.data.ignoredGmailIds = Store.data.ignoredGmailIds.filter(id => id !== Store.undoItem.gmailMsgId);
    }
    Store.data.transactions.push(Store.undoItem);
    if (Array.isArray(Store.undoChildren) && Store.undoChildren.length) {
      Store.data.transactions.push(...Store.undoChildren);
    }
    Store.undoItem = null; Store.undoChildren = []; Store.save(); App.render(); UI.toast('Restored');
  },
  applyAllocTransfer() {
    const ctx = Modals.allocCtx;
    if (!ctx) return;
    const isExpMode = ctx.mode === 'expense';
    const toAcc = isExpMode ? '' : el('mat-to').value;
    if (!isExpMode && (!toAcc || toAcc === ctx.from)) { UI.toast('Pick a valid destination account', 'err'); return; }
    const rows = [...document.querySelectorAll('#mat-rows .mat-row')].map(row => {
      const type = row.querySelector('.mat-type').value;
      const catVal = row.querySelector('.mat-cat').value;
      const subSel = row.querySelector('.mat-sub-sel');
      const lblInp = row.querySelector('.mat-lbl');
      const label = (type === 'Expense' && subSel && subSel.style.display !== 'none' && subSel.value && subSel.value !== '__OTHER__'
        ? subSel.value
        : (lblInp ? lblInp.value : '')).trim();
      const amount = parseFloat(row.querySelector('.mat-amt').value) || 0;
      return { type, catVal, label, amount };
    }).filter(r => r.amount > 0);
    if (!rows.length) { UI.toast('Enter at least one split amount', 'err'); return; }
    const used = rows.reduce((s, r) => s + r.amount, 0);
    if (used > ctx.amount + 0.01) { UI.toast('Split total cannot exceed transaction amount', 'err'); return; }

    const ts = Date.now();
    const gid = 'AG_' + ts;
    const rem = Math.max(0, Math.round((ctx.amount - used) * 100) / 100);

    if (isExpMode) {
      let orig = null, labelGmail = null;
      if (ctx.src === 'review') {
        const idx = (Store.data.pendingGmail || []).findIndex(x => x.id === ctx.id);
        if (idx < 0) { UI.toast('Staged alert not found', 'err'); Modals.close('m-alloc-tr'); return; }
        orig = Store.data.pendingGmail.splice(idx, 1)[0];
        labelGmail = () => {
          if (IS_GAS && orig.gmailMsgId) {
            google.script.run.withFailureHandler(err => console.warn('markGmailImported failed:', err)).markGmailImported([orig.gmailMsgId]);
          }
        };
      } else {
        const idx = Store.data.transactions.findIndex(x => x.id === ctx.id);
        if (idx < 0) { Modals.close('m-alloc-tr'); return; }
        orig = Store.data.transactions.splice(idx, 1)[0];
      }
      const splitRows = rows.map((r, i) => {
        const normR = s => String(s || '').trim().toLowerCase();
        const isRD = r.type === 'Savings' && r.catVal.startsWith('rd:');
        const rd = isRD ? Store.data.rds.find(x => x.id === r.catVal.slice(3)) : null;
        const subName = r.label || (rd ? rd.name : (r.type === 'Savings' ? r.catVal.replace(/^sav:/, '') : ''));
        const isResFlag = !!(rd && rd.isReserve) || /reserve|maintenance/i.test(subName);
        const catFinal = r.type === 'Savings' ? (isResFlag ? 'Reserve' : (/^(apy|ssy|ppf|nps|sip|mf)/i.test(subName) ? 'Investments' : 'Savings')) : r.catVal;
        if (catFinal && subName) {
          if (!Store.data.customSubs[catFinal]) Store.data.customSubs[catFinal] = [];
          if (!Store.data.customSubs[catFinal].some(x => normR(x) === normR(subName))) Store.data.customSubs[catFinal].push(subName);
        }
        const hitLoan = (r.type === 'Expense' && Ledger.isLoansCat(catFinal) && subName) ? Store.data.loans.find(l => normR(l.name) === normR(subName)) : null;
        return {
          id: 'T_SP_' + ts + '_' + i,
          date: orig.date, ts: ts + i + 1, time: orig.time || '',
          type: r.type,
          category: catFinal,
          subCategory: subName,
          via: orig.via,
          to: (rd && rd.to && rd.to !== orig.via) ? rd.to : '',
          amount: Math.round(r.amount * 100) / 100,
          note: `${subName || r.catVal}${orig.note ? ' · ' + orig.note : ''}`,
          isReserve: r.type === 'Savings' && isResFlag,
          loanId: hitLoan ? hitLoan.id : '',
          rdId: rd ? rd.id : '',
          gmailMsgId: i === 0 ? (orig.gmailMsgId || '') : '',
          allocGroupId: gid
        };
      });
      if (rem > 0.01) {
        splitRows.push({
          id: 'T_SP_' + ts + '_REM',
          date: orig.date, ts: ts + splitRows.length + 1, time: orig.time || '',
          type: 'Expense',
          category: ctx.origCat || 'Shopping',
          subCategory: ctx.origSub || 'Remainder',
          via: orig.via, to: '',
          amount: rem,
          note: orig.note ? `Remainder · ${orig.note}` : 'Split remainder',
          loanId: '', rdId: '', gmailMsgId: '', allocGroupId: gid
        });
      }
      Store.data.transactions.push(...splitRows);
      Modals.allocCtx = null;
      Store.save(true, false, labelGmail);
      Modals.close('m-alloc-tr');
      if (ctx.src === 'review') Modals.renderReviewInbox();
      App.render();
      UI.toast(`Split into ${splitRows.length} item(s)${rem > 0.01 ? ' (incl. ' + UI.mask(UI.inr(rem)) + ' remainder)' : ''}`);
      return;
    }

    let parent, labelGmail = null;
    if (ctx.src === 'review') {
      const idx = (Store.data.pendingGmail || []).findIndex(x => x.id === ctx.id);
      if (idx < 0) { UI.toast('Staged alert not found', 'err'); Modals.close('m-alloc-tr'); return; }
      const it = Store.data.pendingGmail.splice(idx, 1)[0];
      parent = {
        id: it.id, date: it.date, ts: it.ts || ts, time: it.time || '',
        type: 'Transfer', category: 'Transfer', subCategory: it.subCategory || 'Account Transfer',
        via: it.via, to: toAcc, amount: Number(it.amount) || 0,
        note: it.note || `Transfer to ${toAcc}`, loanId: '', rdId: '',
        gmailMsgId: it.gmailMsgId || '', allocGroupId: gid
      };
      Store.data.transactions.push(parent);
      labelGmail = () => {
        if (IS_GAS && parent.gmailMsgId) {
          google.script.run.withFailureHandler(err => console.warn('markGmailImported failed:', err)).markGmailImported([parent.gmailMsgId]);
        }
      };
    } else {
      parent = Store.data.transactions.find(x => x.id === ctx.id);
      if (!parent) { Modals.close('m-alloc-tr'); return; }
      // Remove any previous child allocations for this transfer so updates never duplicate
      Store.data.transactions = Store.data.transactions.filter(x => x.allocParentId !== parent.id);
      parent.to = toAcc;
      parent.allocGroupId = gid;
    }

    const children = rows.map((r, i) => {
      const normR = s => String(s || '').trim().toLowerCase();
      const isRD = r.type === 'Savings' && r.catVal.startsWith('rd:');
      const rd = isRD ? Store.data.rds.find(x => x.id === r.catVal.slice(3)) : null;
      const subName = r.label || (rd ? rd.name : (r.type === 'Savings' ? r.catVal.replace(/^sav:/, '') : ''));
      const isResFlag = !!(rd && rd.isReserve) || /reserve|maintenance/i.test(subName);
      const catFinal = r.type === 'Savings' ? (isResFlag ? 'Reserve' : (/^(apy|ssy|ppf|nps|sip|mf)/i.test(subName) ? 'Investments' : 'Savings')) : r.catVal;
      if (catFinal && subName) {
        if (!Store.data.customSubs[catFinal]) Store.data.customSubs[catFinal] = [];
        if (!Store.data.customSubs[catFinal].some(x => normR(x) === normR(subName))) Store.data.customSubs[catFinal].push(subName);
      }
      const hitLoan = (r.type === 'Expense' && Ledger.isLoansCat(catFinal) && subName) ? Store.data.loans.find(l => normR(l.name) === normR(subName)) : null;
      return {
        id: 'T_AL_' + ts + '_' + i,
        date: parent.date, ts: ts + i + 1, time: parent.time || '',
        type: r.type,
        category: catFinal,
        subCategory: subName,
        via: toAcc,
        to: (rd && rd.to && rd.to !== toAcc) ? rd.to : '',
        amount: Math.round(r.amount * 100) / 100,
        note: `${subName || r.catVal} (from ${parent.via} transfer)`,
        isReserve: r.type === 'Savings' && isResFlag,
        loanId: hitLoan ? hitLoan.id : '',
        rdId: rd ? rd.id : '',
        allocParentId: parent.id,
        allocGroupId: gid
      };
    });
    Store.data.transactions.push(...children);

    if (el('mat-save-tpl') && el('mat-save-tpl').checked) {
      if (!Store.data.settings.transferTemplates) Store.data.settings.transferTemplates = {};
      Store.data.settings.transferTemplates[toAcc] = rows.map(r => ({ type: r.type, catVal: r.catVal, label: r.label, amount: r.amount }));
    }

    Modals.allocCtx = null;
    Store.save(true, false, labelGmail);
    Modals.close('m-alloc-tr');
    if (ctx.src === 'review') Modals.renderReviewInbox();
    App.render();
    const cyc = Ledger.cycle(Store.year, Store.month);
    const outsideCyc = parent.date && (parent.date < cyc.start || parent.date > cyc.end);
    UI.toast(`Split into ${children.length} item(s)${rem > 0 ? ' · ' + UI.mask(UI.inr(rem)) + ' stays in ' + toAcc : ''}${outsideCyc ? ' · Logged on ' + DateUtil.pretty(parent.date) : ''}`);
  },
  async clearCycle() {
    const list = Ledger.cycleTxns(Store.year, Store.month);
    if (!list.length) { UI.toast('No transactions in this cycle', 'err'); return; }
    if (!(await UI.confirm('Clear Cycle Transactions', `Delete all ${list.length} transactions in this salary cycle?`))) return;
    list.forEach(t => { if (t.gmailMsgId && !Store.data.ignoredGmailIds.includes(t.gmailMsgId)) Store.data.ignoredGmailIds.push(t.gmailMsgId); });
    const ids = new Set(list.map(t => t.id));
    Store.data.transactions = Store.data.transactions.filter(t => !ids.has(t.id));
    Store.save(); App.render(); UI.toast(`Cleared ${list.length} transactions`);
  },
  runGmailSync() {
    const fromDate = el('gm-from').value || '';
    Modals.close('m-gmail');
    if (IS_GAS) {
      UI.toast(`Scanning Gmail since ${fromDate ? DateUtil.pretty(fromDate) : 'last 35 days'}...`);
      Store.flush();
      google.script.run
        .withSuccessHandler(res => {
          if (res && typeof res.rev === 'number') Store.rev = res.rev;
          if (res && res.stateJson) Store.hydrate(res.stateJson, true);
          App.render();
          if (res && res.conflict) { UI.toast('Gmail sync paused due to a newer Drive save. Try again.', 'err'); return; }
          if (res && res.ok === false && res.message) { UI.toast('Gmail sync error: ' + res.message, 'err'); return; }
          const staged = (res && res.staged) || 0;
          const imported = (res && res.imported) || 0;
          const notes = [];
          if (staged) notes.push(`${staged} alert(s) ready in Review Inbox`);
          else if (imported) notes.push(`Imported ${imported} Gmail txn(s)`);
          else notes.push(res && res.scanned ? `Scanned ${res.scanned} email(s) — no new alerts` : 'No new Gmail alerts found');
          if (res && res.truncated) notes.push('80-thread cap hit — narrow date range');
          if (res && res.skipped) notes.push(`${res.skipped} unmatched`);
          UI.toast(notes.join(' · '), (res && (res.truncated || res.skipped)) ? 'err' : 'ok');
          if (staged > 0) Modals.openReviewInbox();
        })
        .withFailureHandler(err => UI.toast('Gmail sync error: ' + err.message, 'err'))
        .syncGmailTransactions(fromDate, 'review');
    } else UI.toast('Gmail Sync activates automatically once deployed to Google Apps Script');
  },
  updateReviewField(id, field, val) {
    const it = (Store.data.pendingGmail || []).find(x => x.id === id);
    if (!it) return;
    it[field] = val;
    if (field === 'type') {
      const defExp = (Store.data.budgets.find(b => !b.isSavings) || {}).category || 'Shopping';
      it.category = val === 'Income' ? 'Income' : val === 'Savings' ? 'Savings' : val === 'Transfer' ? 'Transfer' : defExp;
      it._subOther = false;
      if (val === 'Transfer' && !it.subCategory) it.subCategory = 'Account Transfer';
      else if (val !== 'Transfer' && it.subCategory && !Modals.getSubsForCat(it.category).some(s => s.toLowerCase() === String(it.subCategory).trim().toLowerCase())) it.subCategory = '';
      if (val === 'Income' || val === 'Expense') it.to = '';
      if (val === 'Savings' && it.to && !Store.data.accounts.some(a => a.id === it.to && a.id !== it.via)) it.to = '';
    }
    if (field === 'category') {
      it._subOther = false;
      if (it.subCategory) {
        const allowed = Modals.getBudgetSubsForCat(val);
        if (!allowed.some(s => s.toLowerCase() === String(it.subCategory).trim().toLowerCase())) it.subCategory = '';
      }
    }
    if (field === 'to' && it.type === 'Transfer') {
      const isCC = Store.data.creditCards.some(c => c.name === val);
      it.subCategory = isCC ? 'CC Bill Settlement' : (it.subCategory === 'CC Bill Settlement' ? 'Account Transfer' : (it.subCategory || 'Account Transfer'));
    }
    if (field === 'via' && (it.type === 'Transfer' || it.type === 'Savings') && it.to === val) it.to = '';
    Store.save();
  },
  _enrichApprovedReview(it) {
    const norm = s => String(s || '').trim().toLowerCase();
    const cat = String(it.category || '').trim();
    const sub = String(it.subCategory || '').trim();
    if (cat && sub) {
      if (!Store.data.customSubs[cat]) Store.data.customSubs[cat] = [];
      if (!Store.data.customSubs[cat].some(x => norm(x) === norm(sub))) Store.data.customSubs[cat].push(sub);
    }
    const loan = !it.loanId && sub ? Store.data.loans.find(l => norm(l.name) === norm(sub) && (Ledger.isLoansCat(cat) || it.type === 'Transfer')) : null;
    const rd = !it.rdId && sub && (it.type === 'Savings' || it.type === 'Transfer') ? Store.data.rds.find(r => norm(r.name) === norm(sub)) : null;
    return {
      id: it.id, date: it.date, ts: it.ts || Date.now(), time: it.time || '',
      type: it.type, category: cat, subCategory: sub,
      via: it.via, to: it.to || '', amount: Number(it.amount) || 0, note: it.note || '',
      isReserve: Ledger.isReserveTxn(it) || !!it.isReserve || !!(rd && rd.isReserve),
      loanId: it.loanId || (loan ? loan.id : ''),
      rdId: it.rdId || (rd ? rd.id : ''),
      gmailMsgId: it.gmailMsgId || ''
    };
  },
  approveReviewItem(id) {
    const idx = (Store.data.pendingGmail || []).findIndex(x => x.id === id);
    if (idx < 0) return;
    const it = Store.data.pendingGmail.splice(idx, 1)[0];
    const clean = this._enrichApprovedReview(it);
    Store.data.transactions.push(clean);
    const labelMsg = () => {
      if (IS_GAS && it.gmailMsgId) {
        google.script.run.withFailureHandler(err => console.warn('markGmailImported failed:', err)).markGmailImported([it.gmailMsgId]);
      }
    };
    Store.save(true, false, labelMsg);
    Modals.renderReviewInbox(); App.render();
    UI.toast(`Approved ${clean.category} (${UI.mask(UI.inr(clean.amount))})`);
  },
  skipReviewItem(id) {
    const idx = (Store.data.pendingGmail || []).findIndex(x => x.id === id);
    if (idx < 0) return;
    const it = Store.data.pendingGmail.splice(idx, 1)[0];
    if (it.gmailMsgId && !Store.data.ignoredGmailIds.includes(it.gmailMsgId)) Store.data.ignoredGmailIds.push(it.gmailMsgId);
    if (IS_GAS && it.gmailMsgId) {
      google.script.run.withFailureHandler(err => console.warn('markGmailSkipped failed:', err)).markGmailSkipped([it.gmailMsgId]);
    }
    Store.save(); Modals.renderReviewInbox(); App.render();
    UI.toast('Skipped forever');
  },
  approveAllReview() {
    const list = Store.data.pendingGmail || [];
    if (!list.length) return;
    const msgIds = list.map(x => x.gmailMsgId).filter(Boolean);
    list.forEach(it => Store.data.transactions.push(this._enrichApprovedReview(it)));
    Store.data.pendingGmail = [];
    const labelAll = () => {
      if (IS_GAS && msgIds.length) {
        google.script.run.withFailureHandler(err => console.warn('markGmailImported failed:', err)).markGmailImported(msgIds);
      }
    };
    Store.save(true, false, labelAll);
    Modals.close('m-review'); App.render();
    UI.toast(`Approved ${msgIds.length || list.length} Gmail transaction(s)`);
  },
  async skipAllReview() {
    const list = Store.data.pendingGmail || [];
    if (!list.length) return;
    if (!(await UI.confirm('Skip All Pending Alerts?', `Ignore all ${list.length} staged Gmail alert(s) forever?`))) return;
    const msgIds = list.map(x => x.gmailMsgId).filter(Boolean);
    msgIds.forEach(mid => { if (!Store.data.ignoredGmailIds.includes(mid)) Store.data.ignoredGmailIds.push(mid); });
    Store.data.pendingGmail = [];
    if (IS_GAS && msgIds.length) {
      google.script.run.withFailureHandler(err => console.warn('markGmailSkipped failed:', err)).markGmailSkipped(msgIds);
    }
    Store.save(); Modals.close('m-review'); App.render();
    UI.toast('Cleared Review Inbox');
  },
  addRule() {
    const kw = (el('rl-kw').value || '').trim();
    const cat = el('rl-cat').value;
    if (!kw) { UI.toast('Enter a merchant keyword', 'err'); return; }
    Store.data.rules.push({ id:'R_'+Date.now(), keyword:kw, type:'Expense', category:cat, subCategory:'', via:'' });
    el('rl-kw').value = '';
    Store.save(); Modals.renderRules(); UI.toast(`Added rule: "${kw}" → ${cat}`);
  },
  delRule(id) {
    Store.data.rules = (Store.data.rules || []).filter(r => r.id !== id);
    Store.save(); Modals.renderRules();
  },
  setAutoSyncHours(hrs) {
    document.querySelectorAll('#syncIntSeg button').forEach(b => b.classList.toggle('active', Number(b.dataset.h) === Number(hrs)));
    if (!IS_GAS) { UI.toast('Auto-sync trigger activates inside Google Apps Script'); return; }
    google.script.run
      .withSuccessHandler(res => {
        if (res && res.ok) UI.toast(hrs > 0 ? `Gmail Auto-Sync set to every ${hrs}h` : 'Auto-Sync turned off');
        else UI.toast('Trigger error: ' + (res && res.message || 'Unknown'), 'err');
      })
      .withFailureHandler(err => UI.toast('Trigger error: ' + err.message, 'err'))
      .toggleAutoSync(hrs);
  },
  setPalette(pal) {
    Store.data.settings.palette = pal;
    Store.savePrefs({ palette: pal });
    UI.applyAppearance();
    ['forest','sapphire','copper','plum'].forEach(p => { if (el('pal-' + p)) el('pal-' + p).classList.toggle('active', p === pal); });
    App.render();
  },
  setExpMode(mode) {
    Store.data.settings.expMode = mode;
    Store.savePrefs({ expMode: mode });
    UI.applyAppearance();
    if (el('em-simple')) el('em-simple').classList.toggle('active', mode === 'simple');
    if (el('em-advanced')) el('em-advanced').classList.toggle('active', mode === 'advanced');
    UI.toast(mode === 'simple' ? 'Simple Mode enabled — clutter hidden' : 'Advanced Mode enabled — all controls visible');
  },
  sendDigestNow() {
    if (!IS_GAS) { UI.toast('Weekly Digest sends via Apps Script MailApp'); return; }
    UI.toast('Sending Weekly Digest email...');
    google.script.run
      .withSuccessHandler(res => UI.toast(res && res.ok ? `Digest sent to ${res.sentTo}` : ('Digest failed: ' + (res && res.message || 'Error')), res && res.ok ? 'ok' : 'err'))
      .withFailureHandler(err => UI.toast('Digest error: ' + err.message, 'err'))
      .sendWeeklyDigest();
  },
  async settleIOU(id) {
    const t = Store.data.transactions.find(x => x.id === id);
    if (!t) return;
    const bank = Store.primaryBank();
    const logBack = bank ? await UI.confirm('Settle IOU', `Log ${UI.mask(UI.inr(t.amount))} reimbursement back into ${bank} as Income / Refund?\n(Cancel to only clear the IOU badge.)`) : false;
    t.reimbursable = false;
    t.note = (t.note ? t.note + ' ' : '') + '[IOU Settled]';
    if (logBack && bank) {
      Store.data.transactions.push({
        id: 'T_IOU_' + Date.now(), date: DateUtil.today(), ts: Date.now(),
        time: new Date().toLocaleTimeString([], { hour:'2-digit', minute:'2-digit' }),
        type: 'Income', category: 'Income', subCategory: 'Refund',
        via: bank, to: '', amount: Number(t.amount) || 0,
        note: `IOU settled: ${t.category}${t.subCategory ? ' · ' + t.subCategory : ''}`
      });
    }
    Store.save(); App.render();
    UI.toast(logBack ? `IOU settled & ${UI.mask(UI.inr(t.amount))} logged to ${bank}` : `Marked ${t.category} IOU as settled`);
  },
  toggleDensity() {
    const next = Store.data.settings.density === 'compact' ? 'comfortable' : 'compact';
    Store.data.settings.density = next;
    Store.savePrefs({ density: next });
    Views.transactions();
  },
  _csvRows: [],
  parseCsvFile(e) {
    const f = e.target.files && e.target.files[0]; if (!f) return;
    const r = new FileReader();
    r.onload = () => {
      const text = String(r.result || '').trim();
      const lines = text.split(/\r?\n/).filter(Boolean);
      if (lines.length < 2) { UI.toast('CSV must have header + at least 1 row', 'err'); return; }
      const delim = lines[0].includes('\t') ? '\t' : ',';
      const splitLine = ln => {
        const out = []; let cur = '', q = false;
        for (let i = 0; i < ln.length; i++) {
          const ch = ln[i];
          if (ch === '"') { if (q && ln[i+1] === '"') { cur += '"'; i++; } else q = !q; }
          else if (ch === delim && !q) { out.push(cur.trim()); cur = ''; }
          else cur += ch;
        }
        out.push(cur.trim()); return out;
      };
      const hdrs = splitLine(lines[0]);
      this._csvRows = lines.slice(1).map(splitLine);
      const opts = hdrs.map((h, i) => `<option value="${i}">${esc(h || ('Col ' + (i + 1)))}</option>`).join('');
      ['ci-c-date','ci-c-desc','ci-c-amt'].forEach(id => el(id).innerHTML = opts);
      const pickIdx = re => Math.max(0, hdrs.findIndex(h => re.test(h)));
      el('ci-c-date').value = pickIdx(/date/i);
      el('ci-c-desc').value = pickIdx(/desc|narr|merchant|note|partic/i);
      el('ci-c-amt').value = pickIdx(/amt|amount|debit|withdraw/i);
      el('ci-map').style.display = 'block';
      this.previewCsvRows();
    };
    r.readAsText(f);
  },
  _normDate(raw) {
    const s = String(raw || '').trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
    const m = s.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})$/);
    if (m) {
      const y = m[3].length === 2 ? ('20' + m[3]) : m[3];
      return `${y}-${m[2].padStart(2,'0')}-${m[1].padStart(2,'0')}`;
    }
    return '';
  },
  previewCsvRows() {
    const di = Number(el('ci-c-date').value), xi = Number(el('ci-c-desc').value), ai = Number(el('ci-c-amt').value);
    const valid = this._csvRows.filter(r => this._normDate(r[di]) && (parseFloat(String(r[ai]||'').replace(/[^0-9.\-]/g,'')) || 0) !== 0);
    el('ci-preview').textContent = `${valid.length} valid row(s) detected out of ${this._csvRows.length}. Sample: ${valid[0] ? (this._normDate(valid[0][di]) + ' · ' + valid[0][xi] + ' · ' + valid[0][ai]) : 'None'}`;
    el('ci-btn').disabled = valid.length === 0;
  },
  commitCsvImport() {
    const di = Number(el('ci-c-date').value), xi = Number(el('ci-c-desc').value), ai = Number(el('ci-c-amt').value);
    const via = el('ci-via').value;
    const hasNeg = this._csvRows.some(r => (parseFloat(String(r[ai] || '').replace(/[^0-9.\-]/g, '')) || 0) < 0);
    const descStem = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16);
    const seen = new Set(Store.data.transactions.map(t => `${t.date}|${Math.round(Number(t.amount)||0)}|${t.via}|${descStem(t.note || t.subCategory)}`));
    const creditRe = /\b(salary|refund|credited|credit|deposit|interest|dividend|cashback|reimburs)\b/i;
    let added = 0;
    this._csvRows.forEach((r, idx) => {
      const dt = this._normDate(r[di]);
      const desc = String(r[xi] || '').trim();
      const rawAmt = parseFloat(String(r[ai] || '').replace(/[^0-9.\-]/g, '')) || 0;
      const amt = Math.abs(rawAmt);
      if (!dt || amt <= 0) return;
      const k = `${dt}|${Math.round(amt)}|${via}|${descStem(desc)}`;
      if (seen.has(k)) return;
      seen.add(k);
      const low = desc.toLowerCase();
      const rule = (Store.data.rules || []).find(rl => rl.keyword && low.includes(rl.keyword.toLowerCase()));
      const type = rule && rule.type ? rule.type : (hasNeg ? (rawAmt < 0 ? 'Expense' : 'Income') : (creditRe.test(low) ? 'Income' : 'Expense'));
      const cat = type === 'Income' ? 'Income' : (rule ? rule.category : (/swiggy|zomato|dmart|blinkit|zepto|food|cafe/.test(low) ? 'Food' : /uber|ola|fuel|petrol|hpcl|iocl/.test(low) ? 'Transport' : /apollo|med|hospital|pharma/.test(low) ? 'Health' : /jio|airtel|rent|electric|bill/.test(low) ? 'Bills' : 'Shopping'));
      Store.data.transactions.push({ id: 'T_CSV_' + Date.now() + '_' + idx, date: dt, ts: Date.now() + idx, time: '', type, category: cat, subCategory: rule ? (rule.subCategory||'') : (type==='Income'?'Salary/Credit':''), via, to: '', amount: amt, note: desc.slice(0, 60) });
      added++;
    });
    Store.save(); Modals.close('m-csvimp'); App.render();
    UI.toast(`Imported ${added} CSV row(s) (${this._csvRows.length - added} skipped/dup)`);
  },
  confirmPayCC() {
    const card = el('pc-card').value, from = el('pc-from').value, date = el('pc-date').value, amt = parseFloat(el('pc-amt').value);
    const fee = parseFloat(el('pc-fee') && el('pc-fee').value) || 0;
    if (!amt || isNaN(amt) || amt <= 0) { UI.toast('Enter a valid payment amount', 'err'); return; }
    const ts = Date.now();
    if (fee > 0) {
      Store.data.transactions.push({ id:'T_CCF_'+ts, date, type:'Expense', category:'Bills', subCategory:'CC Late Fee / Interest', via:card, to:'', amount:fee, note:`Late fee / interest on ${card}` });
    }
    Store.data.transactions.push({ id:'T_CC_'+(ts+1), date, type:'Transfer', category:'Transfer', subCategory:'CC Bill Settlement', via:from, to:card, amount:amt, note:`Paid ${card}` });
    Store.save(); Modals.close('m-paycc'); App.render();
    UI.toast(fee > 0 ? `Paid ${UI.mask(UI.inr(amt))} + logged ${UI.mask(UI.inr(fee))} fee on ${card}` : `Paid ${UI.mask(UI.inr(amt))} to ${card} from ${from}`);
  },
  transferSweptSurplus() {
    const swept = Ledger.sweepSurplus(Store.year, Store.month);
    if (swept <= 0) { UI.toast('No swept surplus to transfer', 'err'); return; }
    const via = Store.primaryBank();
    if (!via) { UI.toast('Add a bank account first', 'err'); return; }
    Store.data.transactions.push({
      id:'T_SWP_'+Date.now(), date:DateUtil.today(), ts:Date.now(),
      type:'Savings', category:'Savings', subCategory:'Swept Budget Surplus',
      via, to:'', amount:swept, note:'Transferred last cycle swept budget surplus'
    });
    Store.save(); App.render();
    UI.toast(`Moved ${UI.mask(UI.inr(swept))} swept surplus to Savings`);
  },
  applyReconcile() {
    const { id, kind, curBal } = Modals.recCtx, act = parseFloat(el('mr-val').value); if (isNaN(act)) return;
    const diff = Math.round((act - curBal) * 100) / 100; if (!diff) { Modals.close('m-rec'); return; }
    if (kind === 'bank') {
      // Adjust bank opening balance directly so reconciling after Gmail sync never inflates Income/Expense!
      const acc = Store.data.accounts.find(a => a.id === id);
      if (acc) acc.opening = Math.round(((Number(acc.opening) || 0) + diff) * 100) / 100;
    } else {
      // Adjust credit card openingDue directly so reconciling never creates fake Expense/Reconciliation rows!
      const cc = Store.data.creditCards.find(c => c.name === id);
      if (cc) cc.openingDue = Math.round(((Number(cc.openingDue) || 0) + diff) * 100) / 100;
    }
    Store.save(); Modals.close('m-rec'); Modals.close('m-stmt'); App.render(); UI.toast(`Reconciled ${id} by ${UI.mask(UI.inr(diff))}`);
  },
  toggleCF(cat, on) {
    const b = Store.data.budgets.find(x => x.category === cat);
    if (b && (b.rollover === 'reset' || b.rollover === 'sweep' || b.rollover === 'rollover')) {
      UI.toast(`${cat} is excluded by its unused-amount rule`, 'err');
      App.render(); return;
    }
    let t = Store.data.settings.cfTargets || [];
    if (on && !t.includes(cat)) t.push(cat); else if (!on) t = t.filter(x => x !== cat);
    Store.data.settings.cfTargets = t; Store.save(); App.render();
  },
  setAllCF(selectAll) {
    const eligible = Store.data.budgets
      .filter(b => b.rollover !== 'reset' && b.rollover !== 'sweep' && b.rollover !== 'rollover')
      .map(b => b.category);
    Store.data.settings.cfTargets = selectAll ? eligible : [];
    Store.save(); App.render();
  },
  saveBudget() {
    const catName = el('mb-cat').value.trim();
    if (!catName) { UI.toast('Category name is required', 'err'); return; }
    const rows = [...document.querySelectorAll('#mb-subs-list .sub-edit-row')].map(row => ({
      name: row.querySelector('.mb-sub-name').value.trim(),
      amount: parseFloat(row.querySelector('.mb-sub-amt').value) || 0,
      isFixed: !!(row.querySelector('.mb-sub-fix') && row.querySelector('.mb-sub-fix').checked),
      refType: row.dataset.refType || '',
      refId: row.dataset.refId || ''
    })).filter(s => s.name);
    const subSum = rows.reduce((s, x) => s + x.amount, 0);
    const baseAmt = parseFloat(el('mb-amt').value) || 0;
    const raised = (rows.length && baseAmt < subSum);
    const effAmt = raised ? subSum : baseAmt;

    // Editable system / auto-synced categories (Loans, RDs, Annual Sinking Funds)
    if (Modals.editSysKey) {
      const sk = Modals.editSysKey;
      const allEff = Ledger.effectiveBudgets(Store.year, Store.month);
      const curRow = allEff.find(x => x.sysKey === sk);
      if (!curRow) { Modals.editSysKey = null; Modals.close('m-budget'); return; }
      const dupSys = allEff.find(x => x.sysKey !== sk && x.category.toLowerCase() === catName.toLowerCase());
      if (dupSys) { UI.toast(`Budget category "${catName}" already exists`, 'err'); return; }
      const oldCat = curRow.category;
      if (!Store.data.settings.sysBudgetMeta) Store.data.settings.sysBudgetMeta = {};
      const extraSubs = [];

      if (sk === 'loans') {
        rows.forEach(s => {
          if (s.refType === 'loan' && s.refId) {
            const loan = Store.data.loans.find(l => l.id === s.refId);
            if (loan) {
              const oldNm = loan.name;
              loan.name = s.name;
              loan.emi = Math.max(0, s.amount);
              if (oldNm !== s.name) {
                Store.data.transactions.forEach(t => {
                  if (t.type === 'Expense' && (t.loanId === loan.id || (t.category === oldCat && (t.subCategory || '').toLowerCase() === oldNm.toLowerCase()))) t.subCategory = s.name;
                });
              }
            }
          } else extraSubs.push({ name: s.name, amount: s.amount });
        });
      } else if (sk === 'rds' || sk === 'res_rds') {
        rows.forEach(s => {
          if (s.refType === 'rd' && s.refId) {
            const rd = Store.data.rds.find(r => r.id === s.refId);
            if (rd) {
              const oldNm = rd.name;
              rd.name = s.name;
              rd.amount = Math.max(0, s.amount);
              if (oldNm !== s.name) {
                Store.data.transactions.forEach(t => {
                  if (t.type === 'Savings' && (t.rdId === rd.id || (t.subCategory || '').toLowerCase() === oldNm.toLowerCase())) t.subCategory = s.name;
                });
              }
            }
          } else extraSubs.push({ name: s.name, amount: s.amount });
        });
      } else if (sk.startsWith('ev_')) {
        const grpFilter = sk === 'ev_insurance' ? (e => (e.kind || '') === 'Insurance')
          : sk === 'ev_school' ? (e => (e.kind || '') === 'School')
          : sk === 'ev_tax' ? (e => ['Tax','Service'].includes(e.kind || ''))
          : (e => !['Insurance','School','Tax','Service'].includes(e.kind || ''));
        const defKind = sk === 'ev_insurance' ? 'Insurance' : sk === 'ev_school' ? 'School' : sk === 'ev_tax' ? 'Tax' : 'Festival';
        const keepIds = new Set(rows.filter(s => s.refType === 'event' && s.refId).map(s => s.refId));
        // Remove events deleted inside the modal for this group
        Store.data.events = Store.data.events.filter(e => !grpFilter(e) || keepIds.has(e.id));
        rows.forEach(s => {
          if (s.refType === 'event' && s.refId) {
            const ev = Store.data.events.find(e => e.id === s.refId);
            if (ev) {
              const oldNm = ev.name;
              ev.name = s.name;
              ev.amount = Math.max(0, Math.round(s.amount * 12));
              if (oldNm !== s.name) {
                Store.data.transactions.forEach(t => {
                  if (t.category === oldCat && (t.subCategory || '').toLowerCase() === oldNm.toLowerCase()) t.subCategory = s.name;
                });
              }
            }
          } else {
            const evUid = (window.crypto && crypto.randomUUID) ? ('EV_' + crypto.randomUUID().slice(0, 8)) : ('EV_' + Date.now() + '_' + s.name.length);
            Store.data.events.push({ id:evUid, name:s.name, kind:defKind, month:Store.month, amount:Math.max(0, Math.round(s.amount * 12)) });
          }
        });
      }

      const rawCls = el('mb-cls').value;
      const meta = {
        category: catName,
        cls: (rawCls === 'Want') ? 'Want' : 'Need',
        icon: el('mb-icon') ? el('mb-icon').value : '',
        rollover: el('mb-roll') ? el('mb-roll').value : ''
      };
      if (extraSubs.length) meta.extraSubs = extraSubs;
      // Save custom monthly budget override only when it differs from auto-calculated sum
      const autoSum = rows.reduce((s, x) => s + x.amount, 0);
      if (effAmt !== autoSum || (rows.length === 0 && effAmt > 0)) meta.amount = effAmt;
      Store.data.settings.sysBudgetMeta[sk] = meta;

      if (oldCat !== catName) {
        Store.data.transactions.forEach(t => { if (t.category === oldCat) t.category = catName; });
        Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).map(c => c === oldCat ? catName : c);
        if (Store.data.customSubs[oldCat]) {
          Store.data.customSubs[catName] = [...new Set([...(Store.data.customSubs[catName] || []), ...Store.data.customSubs[oldCat]])];
          delete Store.data.customSubs[oldCat];
        }
      }
      Modals.editSysKey = null;
      Store.save(); Modals.close('m-budget'); App.render();
      UI.toast(raised ? `Updated (raised to ${UI.mask(UI.inr(subSum))} to match items)` : `${catName} updated`);
      return;
    }

    const dupIdx = Store.data.budgets.findIndex((b, i) => i !== Modals.editBgtIdx && b.category.toLowerCase() === catName.toLowerCase());
    if (dupIdx >= 0) { UI.toast(`Budget category "${catName}" already exists`, 'err'); return; }
    const sysDup = Ledger.effectiveBudgets(Store.year, Store.month).find(x => x.system && x.category.toLowerCase() === catName.toLowerCase());
    if (sysDup) { UI.toast(`"${catName}" is already used by an active budget category`, 'err'); return; }
    const subs = rows.map(s => ({ name: s.name, amount: s.amount, isFixed: !!s.isFixed }));
    const rawCls = el('mb-cls').value;
    const isSavFlag = rawCls === 'Savings' || rawCls === 'Reserve';
    const isResFlag = rawCls === 'Reserve';
    const r = {
      category: catName, cls: rawCls === 'Want' ? 'Want' : 'Need',
      isSavings: isSavFlag,
      isReserve: isResFlag,
      rollover: el('mb-roll') ? el('mb-roll').value : '',
      icon: el('mb-icon') ? el('mb-icon').value : '',
      amount: effAmt,
      isPreset: el('mb-isp').checked, presetSub: el('mb-psub').value.trim(), presetVia: el('mb-pvia').value,
      subs: subs
    };
    if (Modals.editBgtIdx !== null) {
      const oldCat = Store.data.budgets[Modals.editBgtIdx].category;
      Store.data.budgets[Modals.editBgtIdx] = r;
      if (oldCat !== catName) {
        // Migrate transactions, carry-forward targets, and custom subcategories on rename
        Store.data.transactions.forEach(t => { if (t.category === oldCat) t.category = catName; });
        Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).map(c => c === oldCat ? catName : c);
        if (Store.data.customSubs[oldCat]) {
          Store.data.customSubs[catName] = [...new Set([...(Store.data.customSubs[catName] || []), ...Store.data.customSubs[oldCat]])];
          delete Store.data.customSubs[oldCat];
        }
      }
    } else {
      Store.data.budgets.push(r);
    }
    Store.save(); Modals.close('m-budget'); App.render();
    UI.toast(raised ? `Budget saved (raised to ${UI.mask(UI.inr(subSum))} to match subcategories)` : 'Budget saved');
  },
  async delBudget(i) {
    if (!(await UI.confirm('Remove Budget', 'Delete this budget category?'))) return;
    const removed = Store.data.budgets.splice(i, 1)[0];
    if (removed) Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).filter(c => c !== removed.category);
    Store.save(); App.render();
  },
  postSinglePreset(cat) {
    if (!Store.data.accounts.length && !Store.data.creditCards.length) { UI.toast('Add a bank account first', 'err'); return; }
    const b = Store.data.budgets.find(x => x.isPreset && x.category === cat);
    if (!b) return;
    const { start, end } = Ledger.cycle(Store.year, Store.month), td = DateUtil.today();
    const dt = (td >= start && td <= end) ? td : start;
    Store.data.transactions.push({ id:'T_P_'+Date.now(), date:dt, type:'Expense', category:b.category, subCategory:b.presetSub||'', via:b.presetVia||Store.primaryBank(), to:'', amount:b.amount, note:`Fixed Preset: ${b.category}` });
    Store.save(); App.render(); UI.toast(`Logged ${b.presetSub || b.category} (${UI.mask(UI.inr(b.amount))})`);
  },
  postAllPresets() {
    if (!Store.data.accounts.length && !Store.data.creditCards.length) { UI.toast('Add a bank account first', 'err'); return; }
    const tx = Ledger.cycleTxns(Store.year, Store.month), { start, end } = Ledger.cycle(Store.year, Store.month), td = DateUtil.today();
    const dt = (td >= start && td <= end) ? td : start;
    const fallbackVia = Store.primaryBank();
    let n = 0;
    Store.data.budgets.filter(b => b.isPreset && b.amount > 0).forEach(b => {
      if (!Ledger.isPresetPaid(tx, b)) {
        Store.data.transactions.push({ id:'T_P_'+Date.now()+'_'+n, date:dt, type:'Expense', category:b.category, subCategory:b.presetSub||'', via:b.presetVia||fallbackVia, to:'', amount:b.amount, note:`Fixed Preset: ${b.category}` });
        n++;
      }
    });
    if (n) { Store.save(); App.render(); UI.toast(`Logged ${n} fixed preset bill(s)`); } else UI.toast('All fixed bills already logged this cycle');
  },
  async runAutoBudget() {
    if (!AutoChat.draft || !AutoChat.draft.length) {
      UI.toast('Add at least one budget category before applying', 'err');
      return;
    }
    const cleanDraft = AutoChat.draft
      .map(c => {
        const nm = (c.category || '').trim();
        const amt = Math.max(0, Math.round(Number(c.amount) || 0));
        const subs = (c.subs || [])
          .map(s => ({ name: (s.name || '').trim(), amount: Math.max(0, Math.round(Number(s.amount) || 0)) }))
          .filter(s => s.name);
        return {
          category: nm, cls: c.cls === 'Want' ? 'Want' : 'Need', amount: amt,
          isPreset: false, presetSub: '', presetVia: c.presetVia || Store.primaryBank(), subs
        };
      })
      .filter(c => c.category);
    if (!cleanDraft.length) { UI.toast('Every category needs a name', 'err'); return; }

    const p = AutoChat.plan || { fixedPresets: [], sal: 0, newEmis: [] };
    if (AutoChat.mode === 'rebalance') {
      Store.data.budgets = [...(p.fixedPresets || []), ...cleanDraft];
      if (!Store.data.settings.monthlyBudgetCap && p.sal > 0) Store.data.settings.monthlyBudgetCap = p.sal;
      const validCats = new Set(Store.data.budgets.map(b => b.category));
      Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).filter(c => validCats.has(c));
      Store.save(); Modals.close('m-autobgt'); App.render();
      UI.toast(`Rebalanced ${cleanDraft.length} budget categories`);
      return;
    }

    // Fresh Budget mode — replace non-preset budgets cleanly, preserve Fixed Presets
    Store.data.budgets = [...(p.fixedPresets || []), ...cleanDraft];
    if (p.sal > 0) {
      Store.data.settings.monthlyIncomeTarget = p.sal;
      Store.data.settings.monthlyBudgetCap = p.sal;
    }
    // Sync EVERY entered EMI into Accounts -> Loans Tracker
    let loansAdded = 0, loansUpdated = 0;
    const via = Store.primaryBank();
    (p.newEmis || []).forEach((em, idx) => {
      const existing = Store.data.loans.find(l => l.name.toLowerCase() === em.name.toLowerCase());
      if (existing) {
        existing.emi = Number(em.emi) || existing.emi;
        existing.dueDay = Math.min(31, Math.max(1, Number(em.dueDay) || existing.dueDay));
        loansUpdated++;
      } else {
        Store.data.loans.push({
          id: 'L_BS_' + Date.now() + '_' + idx,
          name: em.name,
          principal: 0,
          emi: Number(em.emi) || 0,
          tenure: Math.max(1, Number(em.tenure) || 12),
          basePaid: 0,
          dueDay: Math.min(31, Math.max(1, Number(em.dueDay) || 10)),
          via
        });
        loansAdded++;
      }
    });
    // Separate Sinking Funds cleanly mapped under Insurance (Annual), NEVER Festivals!
    const addInsFund = (key, title, amt) => {
      if (amt > 0) {
        const hit = Store.data.events.find(e => e.name.toLowerCase().includes(key));
        if (hit) { hit.amount = Number(amt); hit.kind = 'Insurance'; }
        else Store.data.events.push({ id: 'EV_' + key.replace(/\s+/g, '_') + '_' + Date.now(), name: title, kind: 'Insurance', month: Store.month, amount: Number(amt) });
      }
    };
    addInsFund('self health', 'Self Health Insurance', Number(AutoChat.data && AutoChat.data.selfIns) || 0);
    addInsFund('parents health', 'Parents Health Insurance', Number(AutoChat.data && AutoChat.data.parIns) || 0);
    addInsFund('term life', 'Term Life Insurance', Number(AutoChat.data && AutoChat.data.termIns) || 0);
    const validCats = new Set(Store.data.budgets.map(b => b.category));
    Store.data.settings.cfTargets = (Store.data.settings.cfTargets || []).filter(c => validCats.has(c));
    Store.save(); Modals.close('m-autobgt'); App.render();
    const parts = [`Cap ${UI.mask(UI.inr(p.sal))}`];
    if (loansAdded) parts.push(`${loansAdded} loan(s) added`);
    if (loansUpdated) parts.push(`${loansUpdated} loan(s) updated`);
    UI.toast(`Fresh budget applied · ${parts.join(' · ')}`);
  },
  saveEvent() {
    const name = el('ev-name').value.trim(), month = parseInt(el('ev-mo').value), amount = parseFloat(el('ev-amt').value)||0;
    const kind = el('ev-kind') ? el('ev-kind').value : 'Festival';
    if (!name || !amount) return;
    if (Modals.editEventId) {
      const ev = Store.data.events.find(e => e.id === Modals.editEventId);
      if (ev) {
        ev.name = name; ev.kind = kind; ev.month = month; ev.amount = amount;
      }
      Modals.editEventId = null;
      Store.save(); Modals.close('m-event'); App.render(); UI.toast('Sinking fund updated');
    } else {
      Store.data.events.push({ id:'EV_'+Date.now(), name, kind, month, amount });
      Store.save(); Modals.close('m-event'); App.render(); UI.toast('Sinking fund added');
    }
  },
  delEvent(id) { Store.data.events = Store.data.events.filter(e => e.id !== id); Store.save(); App.render(); },
  saveAccount() {
    const name = el('ma-name').value.trim(), type = el('ma-type').value, opening = parseFloat(el('ma-open').value)||0;
    const last4 = el('ma-l4') ? el('ma-l4').value.replace(/\D/g,'').slice(-4) : '';
    if (!name) return;
    const dup = Store.data.accounts.find(x => x.id !== Modals.editAccId && x.id.toLowerCase() === name.toLowerCase());
    if (dup) { UI.toast(`Account "${name}" already exists`, 'err'); return; }
    if (Modals.editAccId) {
      const oldId = Modals.editAccId;
      const a = Store.data.accounts.find(x => x.id === oldId);
      if (a) {
        a.id = name; a.name = name; a.type = type; a.opening = opening; a.last4 = last4;
        if (oldId !== name) {
          Store.data.transactions.forEach(t => { if (t.via === oldId) t.via = name; if (t.to === oldId) t.to = name; });
          Store.data.budgets.forEach(b => { if (b.presetVia === oldId) b.presetVia = name; });
          Store.data.loans.forEach(l => { if (l.via === oldId) l.via = name; });
          Store.data.rds.forEach(r => { if (r.via === oldId) r.via = name; if (r.to === oldId) r.to = name; });
          if (Store.data.settings.catViaMap) Object.keys(Store.data.settings.catViaMap).forEach(k => { if (Store.data.settings.catViaMap[k] === oldId) Store.data.settings.catViaMap[k] = name; });
          if (Store.data.settings.transferTemplates && Store.data.settings.transferTemplates[oldId]) {
            Store.data.settings.transferTemplates[name] = Store.data.settings.transferTemplates[oldId];
            delete Store.data.settings.transferTemplates[oldId];
          }
          (Store.data.pendingGmail || []).forEach(p => { if (p.via === oldId) p.via = name; if (p.to === oldId) p.to = name; });
        }
      }
    } else {
      Store.data.accounts.push({ id:name, name, type, opening, last4, color:PALETTE[Store.data.accounts.length % PALETTE.length] });
    }
    Store.save(); Modals.close('m-acc'); App.render(); UI.toast('Account saved');
  },
  async delAccount(id) {
    if (Store.data.accounts.length <= 1) { UI.toast('At least one account is required', 'err'); return; }
    const refs = Store.data.transactions.filter(t => t.via === id || t.to === id).length;
    const msg = refs ? `"${id}" is referenced by ${refs} transaction(s). Deleting it will exclude those from account balance totals. Continue?` : `Delete "${id}"?`;
    if (!(await UI.confirm('Remove Account', msg))) return;
    Store.data.accounts = Store.data.accounts.filter(a => a.id !== id);
    Store.save(); App.render();
  },
  saveCC() {
    const name = el('mc-name').value.trim();
    if (!name) return;
    const dup = Store.data.creditCards.find(c => c.name !== Modals.editCCName && c.name.toLowerCase() === name.toLowerCase());
    if (dup) { UI.toast(`Credit card "${name}" already exists`, 'err'); return; }
    const r = {
      name,
      statementDay: Math.min(31, Math.max(1, parseInt(el('mc-stmt') && el('mc-stmt').value) || 15)),
      dueDay: Math.min(31, Math.max(1, parseInt(el('mc-due').value)||7)),
      limit: parseFloat(el('mc-lim').value)||0,
      openingDue: parseFloat(el('mc-open').value)||0,
      last4: el('mc-l4') ? el('mc-l4').value.replace(/\D/g,'').slice(-4) : ''
    };
    if (Modals.editCCName) {
      const oldName = Modals.editCCName;
      const i = Store.data.creditCards.findIndex(c => c.name === oldName);
      if (i >= 0) {
        Store.data.creditCards[i] = { ...Store.data.creditCards[i], ...r };
        if (oldName !== name) {
          // Migrate all references so renaming a card preserves its due and history
          Store.data.transactions.forEach(t => { if (t.via === oldName) t.via = name; if (t.to === oldName) t.to = name; });
          Store.data.budgets.forEach(b => { if (b.presetVia === oldName) b.presetVia = name; });
          Store.data.loans.forEach(l => { if (l.via === oldName) l.via = name; });
          if (Store.data.settings.catViaMap) Object.keys(Store.data.settings.catViaMap).forEach(k => { if (Store.data.settings.catViaMap[k] === oldName) Store.data.settings.catViaMap[k] = name; });
          (Store.data.pendingGmail || []).forEach(p => { if (p.via === oldName) p.via = name; if (p.to === oldName) p.to = name; });
        }
      }
    } else {
      Store.data.creditCards.push({ ...r, color:PALETTE[(Store.data.creditCards.length + 3) % PALETTE.length] });
    }
    Store.save(); Modals.close('m-cc'); App.render(); UI.toast('Card saved');
  },
  async delCC(name) {
    const refs = Store.data.transactions.filter(t => t.via === name || t.to === name).length;
    const msg = refs ? `"${name}" is referenced by ${refs} transaction(s). Deleting it will exclude those from card totals. Continue?` : `Delete "${name}"?`;
    if (!(await UI.confirm('Remove Credit Card', msg))) return;
    Store.data.creditCards = Store.data.creditCards.filter(c => c.name !== name);
    Store.save(); App.render();
  },
  saveLoan() {
    const startMonth = el('ml-start') ? el('ml-start').value : '';
    const r = { id:Modals.editLoanId||'L_'+Date.now(), name:el('ml-name').value.trim(), principal:parseFloat(el('ml-prin').value)||0, emi:parseFloat(el('ml-emi').value)||0, tenure:parseInt(el('ml-ten').value)||12, basePaid:parseInt(el('ml-paid').value)||0, dueDay:parseInt(el('ml-day').value)||10, startMonth, via:el('ml-via').value };
    if (!r.name || !r.emi) return;
    if (Modals.editLoanId) { const i = Store.data.loans.findIndex(x => x.id === Modals.editLoanId); if (i >= 0) Store.data.loans[i] = r; }
    else Store.data.loans.push(r);
    Store.save(); Modals.close('m-loan'); App.render(); UI.toast('Loan saved');
  },
  async delLoan(id) { if (!(await UI.confirm('Remove Loan', 'Delete this loan from tracker?'))) return; Store.data.loans = Store.data.loans.filter(l => l.id !== id); Store.save(); App.render(); },
  payLoan(id) {
    const l = Store.data.loans.find(x => x.id === id); if (!l) return;
    const { start, end } = Ledger.cycle(Store.year, Store.month), td = DateUtil.today();
    const dt = (td >= start && td <= end) ? td : start;
    Store.data.transactions.push({ id:'T_L_'+Date.now(), date:dt, type:'Expense', category:Ledger.loansCatName(), subCategory:l.name, via:l.via, to:'', amount:l.emi, note:`EMI: ${l.name}`, loanId:l.id });
    Store.save(); App.render(); UI.toast(`Logged ${l.name} EMI`);
  },
  applyConvertToEmi() {
    const ctx = Modals.toEmiCtx;
    if (!ctx) return;
    const name = el('te-name').value.trim();
    const principal = parseFloat(el('te-total').value) || 0;
    const tenure = Math.max(2, parseInt(el('te-ten').value) || 9);
    const emi = parseFloat(el('te-emi').value) || Math.round(principal / tenure);
    const dueDay = Math.min(31, Math.max(1, parseInt(el('te-day').value) || 10));
    const via = el('te-via').value || Store.primaryBank();
    const fee = parseFloat(el('te-fee').value) || 0;
    const logFirst = !!(el('te-log-first') && el('te-log-first').checked);
    if (!name || principal <= 0 || emi <= 0) { UI.toast('Enter valid EMI name, total & monthly amount', 'err'); return; }

    let msgIdToLabel = '';
    if (ctx.src === 'review') {
      const idx = (Store.data.pendingGmail || []).findIndex(x => x.id === ctx.id);
      if (idx >= 0) {
        const removed = Store.data.pendingGmail.splice(idx, 1)[0];
        msgIdToLabel = removed.gmailMsgId || '';
        // Immediately tombstone so the lump-sum swipe can NEVER re-sync even before Gmail label propagates
        if (msgIdToLabel && !Store.data.ignoredGmailIds.includes(msgIdToLabel)) {
          Store.data.ignoredGmailIds.push(msgIdToLabel);
        }
      }
    } else {
      const idx = Store.data.transactions.findIndex(x => x.id === ctx.id);
      if (idx >= 0) {
        const removed = Store.data.transactions.splice(idx, 1)[0];
        if (removed.gmailMsgId && !Store.data.ignoredGmailIds.includes(removed.gmailMsgId)) {
          Store.data.ignoredGmailIds.push(removed.gmailMsgId);
        }
      }
    }

    const loanId = 'L_EMI_' + Date.now();
    const startMonth = el('te-start') ? el('te-start').value : '';
    Store.data.loans.push({ id:loanId, name, principal, emi, tenure, basePaid:0, dueDay, startMonth, via });
    const ts = Date.now();
    const dt = ctx.date || DateUtil.today();
    if (fee > 0) {
      const feeCat = Store.data.budgets.some(b => b.category === 'Bills') ? 'Bills' : (Store.data.budgets[0] ? Store.data.budgets[0].category : 'Bills');
      Store.data.transactions.push({ id:'T_EF_'+ts, date:dt, type:'Expense', category:feeCat, subCategory:'EMI Fee / GST', via, to:'', amount:fee, note:`Processing Fee / GST: ${name}` });
    }
    if (logFirst) {
      Store.data.transactions.push({ id:'T_L_'+(ts+1), date:dt, type:'Expense', category:Ledger.loansCatName(), subCategory:name, via, to:'', amount:emi, note:`EMI 1/${tenure}: ${name}`, loanId });
    }
    const labelCb = () => {
      if (IS_GAS && msgIdToLabel) {
        google.script.run.withFailureHandler(err => console.warn('markGmailImported failed:', err)).markGmailImported([msgIdToLabel]);
      }
    };
    Modals.toEmiCtx = null;
    Store.save(true, false, labelCb);
    Modals.close('m-to-emi');
    if (ctx.src === 'review') Modals.renderReviewInbox();
    App.render();
    UI.toast(`Converted to ${tenure}m EMI (${UI.mask(UI.inr(emi))}/mo)`);
  },
  saveRD() {
    const via = el('rd-via').value, to = el('rd-to').value;
    if (to && to === via) { UI.toast('RD source and destination accounts cannot be the same', 'err'); return; }
    const r = {
      id: Modals.editRdId || 'RD_' + Date.now(),
      name: el('rd-name').value.trim(),
      amount: parseFloat(el('rd-amt').value) || 0,
      tenure: parseInt(el('rd-ten').value) || 12,
      basePaid: parseInt(el('rd-paid').value) || 0,
      via, to,
      isReserve: !!(el('rd-reserve') && el('rd-reserve').checked)
    };
    if (!r.name || !r.amount) return;
    if (Modals.editRdId) { const i = Store.data.rds.findIndex(x => x.id === Modals.editRdId); if (i >= 0) Store.data.rds[i] = r; }
    else Store.data.rds.push(r);
    Store.save(); Modals.close('m-rd'); App.render(); UI.toast('RD saved');
  },
  async delRD(id) { if (!(await UI.confirm('Remove RD', 'Delete this RD from tracker?'))) return; Store.data.rds = Store.data.rds.filter(r => r.id !== id); Store.save(); App.render(); },
  depositRD(id) {
    const r = Store.data.rds.find(x => x.id === id); if (!r) return;
    const { start, end } = Ledger.cycle(Store.year, Store.month), td = DateUtil.today();
    const dt = (td >= start && td <= end) ? td : start;
    Store.data.transactions.push({ id:'T_RD_'+Date.now(), date:dt, type:'Savings', category:'Savings', subCategory:r.name, via:r.via, to:r.to||'', amount:r.amount, note:`RD Deposit: ${r.name}`, rdId:r.id });
    Store.save(); App.render(); UI.toast(`Logged ${r.name} deposit`);
  },
  setUserName(name) {
    Store.data.settings.userName = String(name || '').trim().slice(0, 40);
    Store.save();
    if (el('dash-greet-t')) el('dash-greet-t').textContent = UI.greeting();
    UI.toast(Store.data.settings.userName ? `Updated greeting for ${Store.data.settings.userName}` : 'Name cleared');
  },
  setAutoSyncOnOpen(on) {
    Store.savePrefs({ autoSyncOnLogin: !!on });
    UI.toast(on ? 'Auto-Sync Gmail on open enabled' : 'Auto-Sync Gmail on open disabled');
  },
  setTheme(dark) {
    Store.data.settings.theme = dark ? 'dark' : 'light';
    Store.savePrefs({ theme: Store.data.settings.theme });
    UI.applyAppearance();
    if (el('tc-light')) el('tc-light').classList.toggle('active', !dark);
    if (el('tc-dark')) el('tc-dark').classList.toggle('active', dark);
    App.render();
  },
  toggleKpiMask(k) {
    const prefs = Store.loadPrefs();
    let hidden = Array.isArray(prefs.hiddenKpis) ? [...prefs.hiddenKpis] : [];
    if (hidden.includes(k)) hidden = hidden.filter(x => x !== k);
    else hidden.push(k);
    Store.savePrefs({ hiddenKpis: hidden });
    Views.dashboard();
  },
  setPrivacy(on) {
    Store.data.settings.privacy = !!on;
    Store.savePrefs({ privacy: !!on });
    UI.syncPrivacyIcon();
    if (el('s-priv')) el('s-priv').checked = !!on;
    if (el('sh-priv')) el('sh-priv').checked = !!on;
    App.render();
  },
  saveCycle() {
    const s = el('s-cstart').value, e = el('s-cend').value, d = parseInt(el('s-sday').value) || 7;
    if (!s || !e || e < s) { UI.toast('End date must be after Start date', 'err'); return; }
    Store.data.settings.defaultSalaryDay = Math.min(28, Math.max(1, d));
    const py = Store.month === 0 ? Store.year - 1 : Store.year, pm = Store.month === 0 ? 11 : Store.month - 1;
    const ny = Store.month === 11 ? Store.year + 1 : Store.year, nm = Store.month === 11 ? 0 : Store.month + 1;
    const prev = Ledger.cycle(py, pm), next = Ledger.cycle(ny, nm);
    const overlaps = (s <= prev.end) || (e >= next.start);
    Store.data.settings.cycleOverrides[Ledger.cycleKey(Store.year, Store.month)] = { start:s, end:e };
    Store.save(); Modals.close('m-settings'); App.render();
    UI.toast(overlaps ? 'Saved (Warning: overlaps an adjacent cycle — check Nov/Jan dates)' : 'Salary cycle updated', overlaps ? 'err' : 'ok');
  },
  resetCycleMonth() {
    delete Store.data.settings.cycleOverrides[Ledger.cycleKey(Store.year, Store.month)];
    Store.save(); Modals.openSettings('cycle'); App.render(); UI.toast('Reset to default cycle');
  },
  downloadTemplate() {
    const hdr = ['ID,Date,Type,Category,SubCategory,From,To,Amount,Note,GmailMsgId', 'T_SAMPLE,2026-12-07,Income,Income,Salary,HDFC SB,,95000,Monthly Salary,'];
    downloadBlob(new Blob([hdr.join('\n')], { type:'text/csv;charset=utf-8' }), 'PaisaPal_Starter_Template.csv');
    UI.toast('Starter template downloaded');
  },
  printReport() { window.print(); },
  downloadReportHTML() {
    const sheet = el('rp-sheet');
    if (!sheet) return;
    const meta = Modals._lastReportMeta || { file: 'PaisaPal_Report.html', title: 'PaisaPal Report' };
    const doc = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(meta.title)}</title><style>body{margin:0;padding:18px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,sans-serif;color:#0f172a}.rp-sheet{max-width:1020px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:22px 26px}.rp-top{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding-bottom:12px;border-bottom:2px solid #0f4c3a;margin-bottom:14px}.rp-brand{font-size:1.15rem;font-weight:800;color:#0f4c3a}.rp-meta{font-size:.72rem;color:#64748b;text-align:right;line-height:1.45}.rp-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}.rp-kpi{padding:10px 12px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0}.rp-kpi .l{font-size:.62rem;font-weight:700;text-transform:uppercase;color:#64748b}.rp-kpi .v{font-size:1.05rem;font-weight:800;margin-top:3px}.rp-grid{display:grid;grid-template-columns:1.3fr 1fr;gap:18px;margin-bottom:12px}.rp-sec-t{font-size:.68rem;font-weight:800;text-transform:uppercase;color:#0f4c3a;margin:0 0 7px}.rp-tbl{width:100%;border-collapse:collapse;font-size:.72rem}.rp-tbl th,.rp-tbl td{padding:5px 6px;border-bottom:1px solid #e2e8f0;text-align:left}.rp-tbl th{background:#f1f5f9;font-size:.66rem;text-transform:uppercase}.rp-tbl .num{text-align:right}.rp-bar-row{display:flex;align-items:center;gap:8px;font-size:.72rem;margin-bottom:5px}.rp-bar-track{flex:1;height:6px;background:#e2e8f0;border-radius:99px;overflow:hidden}.rp-bar-fill{height:100%;background:#0f4c3a;border-radius:99px}.rp-foot{display:flex;justify-content:space-between;padding-top:10px;border-top:1px solid #e2e8f0;font-size:.66rem;color:#64748b}.pr-btn{display:block;margin:0 auto 12px;padding:8px 18px;border:none;border-radius:99px;background:#0f4c3a;color:#fff;font-weight:700;cursor:pointer}@media print{body{background:#fff;padding:0}.rp-sheet{border:none;max-width:100%;padding:10mm 12mm}.pr-btn{display:none}@page{size:A4 landscape;margin:0}}</style></head><body><button class="pr-btn" onclick="window.print()">Print / Save PDF (Landscape)</button><div class="rp-sheet">${sheet.innerHTML}</div></body></html>`;
    const blob = new Blob([doc], { type: 'text/html;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = meta.file;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    UI.toast('Report downloaded — open to print or save as PDF');
  },
  exportCSV() {
    const scopeEl = el('f-scope');
    const isAll = scopeEl && scopeEl.value === 'all';
    const list = isAll ? Store.data.transactions : Ledger.cycleTxns(Store.year, Store.month);
    const rows = [['Date','Type','Category','SubCategory','From','To','Amount','Note'].map(csvCell).join(',')];
    list.forEach(t => rows.push([t.date, t.type, t.category, t.subCategory, t.via, t.to, Number(t.amount) || 0, t.note || ''].map(csvCell).join(',')));
    const fname = isAll ? `PaisaPal_AllTime_${DateUtil.today()}.csv` : `PaisaPal_${MSH[Store.month]}_${Store.year}.csv`;
    downloadBlob(new Blob([rows.join('\n')], { type:'text/csv;charset=utf-8' }), fname);
  },
  exportBackup() {
    downloadBlob(new Blob([JSON.stringify(Store.data, null, 2)], { type:'application/json' }), `PaisaPal_Backup_${DateUtil.today()}.json`);
    UI.toast('Backup exported');
  },
  importBackup(e) {
    const input = e.target;
    const f = input.files && input.files[0]; if (!f) return;
    if (f.size > 10 * 1024 * 1024) { UI.toast('Backup file too large (max 10 MB)', 'err'); input.value = ''; return; }
    const r = new FileReader();
    r.onload = () => {
      try {
        // Strip prototype-pollution keys during JSON parsing
        const parsed = JSON.parse(r.result, (k, v) => (k === '__proto__' || k === 'constructor' || k === 'prototype') ? undefined : v);
        if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.transactions) || !Array.isArray(parsed.accounts) || (parsed.budgets !== undefined && !Array.isArray(parsed.budgets)) || (parsed.settings !== undefined && (typeof parsed.settings !== 'object' || parsed.settings === null || Array.isArray(parsed.settings)))) {
          UI.toast('Invalid PaisaPal backup structure', 'err');
          return;
        }
        Store.cancelPendingSave();
        Store.hydrate(parsed, true);
        Store.save(true, true);
        Modals.close('m-settings'); App.render(); UI.toast('Backup restored & synced');
      } catch {
        UI.toast('Invalid JSON file', 'err');
      } finally {
        input.value = '';
      }
    };
    r.readAsText(f);
  },
  async confirmClearAllTxns() {
    if (!(await UI.confirm('Clear All Transactions', 'Delete all transactions (including demo data) while keeping your accounts, cards, budgets & loans?'))) return;
    Store.data.transactions.forEach(t => { if (t.gmailMsgId && !Store.data.ignoredGmailIds.includes(t.gmailMsgId)) Store.data.ignoredGmailIds.push(t.gmailMsgId); });
    Store.data.transactions = [];
    Store.save(true);
    Modals.close('m-settings');
    App.render();
    UI.toast('All transactions cleared & synced to Drive');
  },
  confirmReset() {
    this.applyResetPreset('structure');
    Modals.open('m-reset');
  },
  applyResetPreset(preset) {
    const set = (id, v) => { if (el(id)) el(id).checked = !!v; };
    if (preset === 'txns') {
      set('rs-txns', true); set('rs-bal', false); set('rs-commit', false);
      set('rs-bgt', false); set('rs-acc', false); set('rs-rules', false); set('rs-profile', false);
    } else if (preset === 'full') {
      set('rs-txns', true); set('rs-bal', true); set('rs-commit', true);
      set('rs-bgt', true); set('rs-acc', true); set('rs-rules', true); set('rs-profile', true);
    } else {
      set('rs-txns', true); set('rs-bal', true); set('rs-commit', true);
      set('rs-bgt', false); set('rs-acc', false); set('rs-rules', false); set('rs-profile', false);
    }
    this.updateResetSummary();
  },
  updateResetSummary() {
    const out = el('rs-summary');
    if (!out) return;
    const del = [], keep = [];
    const chk = (id, lbl) => { if (el(id) && el(id).checked) del.push(lbl); else keep.push(lbl); };
    chk('rs-txns', 'transactions & inbox');
    chk('rs-bal', 'opening balances & dues');
    chk('rs-commit', 'loans, RDs & reserves');
    chk('rs-bgt', 'budgets');
    chk('rs-acc', 'accounts & cards');
    chk('rs-rules', 'rules & templates');
    chk('rs-profile', 'profile');
    out.innerHTML = `<div class="rs-sum-del">Will delete: ${del.length ? del.join(', ') : 'nothing'}</div><div class="rs-sum-keep">Will keep: ${keep.length ? keep.join(', ') : 'nothing'}</div>`;
  },
  async executeReset() {
    const clrTxns = el('rs-txns').checked;
    const clrBal = el('rs-bal').checked;
    const clrCommit = el('rs-commit').checked;
    const keepBgt = !el('rs-bgt').checked;
    const keepAcc = !el('rs-acc').checked;
    const keepRules = !el('rs-rules').checked;
    const clrProfile = el('rs-profile').checked;
    if (!clrTxns && !clrBal && !clrCommit && keepBgt && keepAcc && keepRules && !clrProfile) {
      UI.toast('Select at least one item to delete', 'err'); return;
    }
    const isFull = clrTxns && clrBal && clrCommit && !keepBgt && !keepAcc && !keepRules && clrProfile;
    const msg = isFull
      ? 'This will delete EVERYTHING in Google Sheets and local storage.'
      : el('rs-summary').textContent;
    if (!(await UI.confirm('Confirm Delete', msg))) return;

    Store.cancelPendingSave();
    const prev = JSON.parse(JSON.stringify(Store.data || Store.blankState()));
    const fresh = Store.blankState();
    // Preserve selected pieces safely
    fresh.settings = { ...fresh.settings };
    if (!clrProfile && prev.settings) {
      fresh.settings.userName = prev.settings.userName || '';
      fresh.settings.incomeType = prev.settings.incomeType || 'salaried';
      fresh.settings.defaultSalaryDay = prev.settings.defaultSalaryDay || 7;
      fresh.settings.cycleOverrides = prev.settings.cycleOverrides || {};
      fresh.settings.onboardingDone = !!prev.settings.onboardingDone;
      fresh.settings.theme = prev.settings.theme || fresh.settings.theme;
      fresh.settings.palette = prev.settings.palette || fresh.settings.palette;
      fresh.settings.expMode = prev.settings.expMode || fresh.settings.expMode;
      fresh.settings.privacy = !!prev.settings.privacy;
    }
    if (keepAcc) {
      fresh.accounts = (prev.accounts || []).map(a => clrBal ? { ...a, opening: 0 } : a);
      fresh.creditCards = (prev.creditCards || []).map(c => clrBal ? { ...c, openingDue: 0 } : c);
    }
    if (keepBgt) {
      fresh.budgets = prev.budgets || [];
      fresh.customSubs = prev.customSubs || {};
      fresh.settings.monthlyBudgetCap = prev.settings ? (prev.settings.monthlyBudgetCap || 0) : 0;
      fresh.settings.monthlyIncomeTarget = prev.settings ? (prev.settings.monthlyIncomeTarget || 0) : 0;
      fresh.settings.cfMode = prev.settings ? (prev.settings.cfMode || 'off') : 'off';
      fresh.settings.cfTargets = prev.settings ? (prev.settings.cfTargets || []) : [];
      fresh.settings.sysBudgetMeta = prev.settings ? (prev.settings.sysBudgetMeta || {}) : {};
    }
    if (!clrCommit) {
      fresh.loans = prev.loans || [];
      fresh.rds = prev.rds || [];
      fresh.events = prev.events || [];
    }
    if (keepRules) {
      fresh.rules = prev.rules || [];
      fresh.settings.transferTemplates = prev.settings ? (prev.settings.transferTemplates || {}) : {};
      fresh.settings.catViaMap = prev.settings ? (prev.settings.catViaMap || {}) : {};
    }
    if (!clrTxns) {
      fresh.transactions = prev.transactions || [];
      fresh.pendingGmail = prev.pendingGmail || [];
      fresh.ignoredGmailIds = prev.ignoredGmailIds || [];
    }
    if (isFull) {
      localStorage.removeItem(Store.KEY);
      localStorage.removeItem('paisapal_v29_os');
    }
    Store.data = fresh;
    const freshJson = JSON.stringify(Store.data);
    localStorage.setItem(Store.KEY, freshJson);
    const finish = () => {
      Modals.close('m-reset'); Modals.close('m-settings');
      App.render();
      UI.toast(isFull ? 'Factory Reset complete — clean slate ready' : 'Selected reset complete & synced');
      if (clrProfile) Onboard.open();
    };
    if (IS_GAS) {
      UI.toast('Syncing reset to Google Sheet...');
      google.script.run
        .withSuccessHandler(res => { if (res && typeof res.rev === 'number') Store.rev = res.rev; finish(); })
        .withFailureHandler(err => UI.toast('Reset sync error: ' + err.message, 'err'))
        .saveAppState(freshJson, Store.rev, isFull);
    } else {
      finish();
    }
  },
  loadDemo() {
    const defs = Store.defaults();
    if (!Store.data.accounts.length) Store.data.accounts = defs.accounts;
    if (!Store.data.creditCards.length) Store.data.creditCards = defs.creditCards;
    if (!Store.data.budgets.length) Store.data.budgets = defs.budgets;
    if (!Store.data.loans.length) Store.data.loans = defs.loans;
    if (!Store.data.rds.length) Store.data.rds = defs.rds;
    if (!Store.data.events.length) Store.data.events = defs.events;
    const { start } = Ledger.cycle(Store.year, Store.month);
    const py = Store.month === 0 ? Store.year - 1 : Store.year, pm = Store.month === 0 ? 11 : Store.month - 1;
    const pStart = Ledger.cycle(py, pm).start;
    Store.data.transactions = [
      { id:'TP1', date:pStart, type:'Income', category:'Income', subCategory:'Salary', via:'HDFC SB', to:'', amount:90000, note:'Prev Salary' },
      { id:'TP2', date:DateUtil.add(pStart,3), type:'Expense', category:'Bills', subCategory:'Rent', via:'HDFC SB', to:'', amount:18000, note:'Rent' },
      { id:'TP3', date:DateUtil.add(pStart,8), type:'Expense', category:'Food', subCategory:'Groceries', via:'HDFC CC', to:'', amount:11500, note:'Groceries' },
      { id:'TP4', date:DateUtil.add(pStart,11), type:'Savings', category:'Savings', subCategory:'Postal RD', via:'HDFC SB', to:'Postal SB', amount:10000, note:'RD' },
      { id:'TP5', date:DateUtil.add(pStart,15), type:'Expense', category:'Shopping', subCategory:'Clothing', via:'HDFC CC', to:'', amount:38000, note:'Electronics' },
      { id:'T1', date:start, type:'Income', category:'Income', subCategory:'Salary', via:'HDFC SB', to:'', amount:95000, note:'Monthly Salary' },
      { id:'T2', date:DateUtil.add(start,1), type:'Expense', category:'Bills', subCategory:'Rent', via:'HDFC SB', to:'', amount:18000, note:'House Rent' },
      { id:'T3', date:DateUtil.add(start,2), type:'Expense', category:'Food', subCategory:'Groceries', via:'HDFC CC', to:'', amount:6200, note:'D-Mart' },
      { id:'T4', date:DateUtil.add(start,3), type:'Savings', category:'Savings', subCategory:'Postal RD', via:'HDFC SB', to:'Postal SB', amount:10000, note:'Postal RD' },
      { id:'T5', date:DateUtil.add(start,4), type:'Expense', category:'Food', subCategory:'Dining', via:'SBI CC', to:'', amount:2850, note:'Family dinner' },
      { id:'T6', date:DateUtil.add(start,5), type:'Expense', category:'Shopping', subCategory:'Impulse', via:'ICICI CC', to:'', amount:5400, note:'Flash sale' },
      { id:'T7', date:DateUtil.add(start,6), type:'Expense', category:'Transport', subCategory:'Fuel', via:'SBI CC', to:'', amount:3100, note:'Petrol' },
      { id:'T8', date:DateUtil.add(start,7), type:'Expense', category:'Food', subCategory:'Coffee/Tea', via:'Cash', to:'', amount:380, note:'Cafe' },
      { id:'T9', date:DateUtil.add(start,8), type:'Expense', category:'Food', subCategory:'Snacks', via:'Cash', to:'', amount:420, note:'Snacks' },
      { id:'T10', date:DateUtil.add(start,9), type:'Expense', category:'Food', subCategory:'Coffee/Tea', via:'Cash', to:'', amount:350, note:'Bakery' },
      { id:'T11', date:DateUtil.add(start,10), type:'Expense', category:'Entertainment', subCategory:'Movies', via:'HDFC CC', to:'', amount:490, note:'Movie' },
      { id:'T12', date:DateUtil.add(start,11), type:'Expense', category:'Food', subCategory:'Snacks', via:'Cash', to:'', amount:450, note:'Quick bite' },
      { id:'T13', date:DateUtil.add(start,12), type:'Expense', category:'Bills', subCategory:'Electricity', via:'SBI SB', to:'', amount:2150, note:'TSSPDCL' },
      { id:'T14', date:DateUtil.add(start,13), type:'Expense', category:'Health', subCategory:'Pharmacy', via:'HDFC SB', to:'', amount:890, note:'Apollo Pharmacy' },
      { id:'T15', date:DateUtil.add(start,14), type:'Expense', category:'Transport', subCategory:'Cab/Auto', via:'Cash', to:'', amount:320, note:'Auto' },
      { id:'T16', date:DateUtil.add(start,15), type:'Transfer', category:'Transfer', subCategory:'Account Transfer', via:'HDFC SB', to:'SBI SB', amount:10000, note:'Buffer top-up' }
    ];
    Store.save(); Modals.close('m-settings'); App.render(); UI.toast('Demo dataset loaded (16 cycle rows)');
  }
};

/* ---------- 9b. SERVER-GATED PIN APP LOCK (v29) ---------- */
const PinLock = {
  enabled: false,
  len: 4,
  locked: false,
  buf: '',
  mode: 'set', // 'set' | 'change' | 'remove'
  _onUnlock: null,
  _waitTimer: null,
  _waitSec: 0,
  _lastAct: Date.now(),
  _idleTimer: null,
  setMeta(enabled, len) {
    this.enabled = !!enabled;
    this.len = Number(len) === 6 ? 6 : 4;
    if (el('lockAppBtn')) el('lockAppBtn').style.display = this.enabled ? 'inline-flex' : 'none';
    this.syncSettingsUI();
    this.ensureIdleWatcher();
  },
  syncSettingsUI() {
    const st = el('pin-status-txt'), sb = el('pin-setup-btn'), rb = el('pin-remove-btn'), ir = el('pin-idle-row'), is = el('s-pin-idle');
    if (st) st.textContent = this.enabled ? `Enabled · ${this.len}-digit salted SHA-256 lock` : 'Off — optional 4/6-digit lock for open tabs';
    if (sb) sb.textContent = this.enabled ? 'Change PIN' : 'Set PIN';
    if (rb) rb.style.display = this.enabled ? 'inline-flex' : 'none';
    if (ir) ir.style.display = this.enabled ? 'flex' : 'none';
    if (is) is.value = String(Store.loadPrefs().pinIdleMin ?? 5);
  },
  setIdleMin(val) {
    const m = Math.max(0, parseInt(val) || 0);
    Store.savePrefs({ pinIdleMin: m });
    UI.toast(m > 0 ? `Auto-lock set to ${m} min idle` : 'Auto-lock set to refresh only');
  },
  ensureIdleWatcher() {
    if (this._idleTimer) return;
    const touch = () => { this._lastAct = Date.now(); };
    document.addEventListener('pointerdown', touch, { passive: true });
    document.addEventListener('keydown', touch, { passive: true });
    this._idleTimer = setInterval(() => {
      if (!this.enabled || this.locked) return;
      const mins = Number(Store.loadPrefs().pinIdleMin ?? 5);
      if (mins > 0 && (Date.now() - this._lastAct) >= mins * 60000) this.lock();
    }, 15000);
  },
  async localHash(salt, pin) {
    const txt = salt + ':' + pin;
    if (!window.crypto || !crypto.subtle) {
      throw new Error('Secure Web Crypto API is required for local PIN lock.');
    }
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(txt));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  },
  renderDots(shake = false) {
    const d = el('pin-dots'); if (!d) return;
    d.innerHTML = Array.from({ length: this.len }, (_, i) => `<span class="pin-dot ${i < this.buf.length ? 'fill' : ''}"></span>`).join('');
    if (shake) {
      d.classList.remove('shake'); void d.offsetWidth; d.classList.add('shake');
    }
  },
  setErr(msg) { if (el('pin-err')) el('pin-err').textContent = msg || ''; },
  setPadDisabled(off) {
    document.querySelectorAll('#pin-lock .pin-key').forEach(b => b.disabled = !!off);
  },
  startCooldown(sec) {
    clearInterval(this._waitTimer);
    this._waitSec = Math.max(0, Number(sec) || 0);
    if (this._waitSec <= 0) { this.setPadDisabled(false); return; }
    this.setPadDisabled(true);
    this.setErr(`Too many tries. Wait ${this._waitSec}s.`);
    this._waitTimer = setInterval(() => {
      this._waitSec--;
      if (this._waitSec <= 0) {
        clearInterval(this._waitTimer);
        this.setErr('');
        this.setPadDisabled(false);
      } else {
        this.setErr(`Too many tries. Wait ${this._waitSec}s.`);
      }
    }, 1000);
  },
  showLock(waitSec = 0, onUnlock = null) {
    this.locked = true;
    this.buf = '';
    this._onUnlock = onUnlock;
    const sp = el('appSplash'); if (sp) sp.classList.add('done');
    const sub = el('pin-lock-sub');
    if (sub) sub.textContent = Store.userEmail ? `Signed in as ${Store.userEmail}` : `Enter your ${this.len}-digit PIN to unlock`;
    this.renderDots(false);
    this.setErr('');
    if (el('pin-lock')) el('pin-lock').classList.add('open');
    if (waitSec > 0) this.startCooldown(waitSec);
    else this.setPadDisabled(false);
  },
  hideLock() {
    this.locked = false;
    this.buf = '';
    this._lastAct = Date.now();
    clearInterval(this._waitTimer);
    if (el('pin-lock')) el('pin-lock').classList.remove('open');
  },
  lock() {
    if (!this.enabled) return;
    Store.flush();
    Modals.closeAll();
    if (IS_GAS) {
      if (typeof CloudAPI !== 'undefined' && CloudAPI.lockSession) CloudAPI.lockSession();
      localStorage.removeItem(Store.KEY);
      Store.data = Store.blankState();
    }
    this.showLock(0, () => { App.render(); });
  },
  press(d) {
    if (!this.locked || this._waitSec > 0) return;
    if (this.buf.length >= this.len) return;
    this.buf += String(d);
    this.setErr('');
    this.renderDots(false);
    if (this.buf.length === this.len) this.verify(this.buf);
  },
  back() {
    if (!this.locked || !this.buf.length) return;
    this.buf = this.buf.slice(0, -1);
    this.renderDots(false);
  },
  clear() {
    if (!this.locked) return;
    this.buf = '';
    this.renderDots(false);
  },
  async verify(pin) {
    this.setPadDisabled(true);
    if (IS_GAS) {
      google.script.run
        .withSuccessHandler(res => {
          if (!res || !res.ok) {
            this.buf = '';
            this.renderDots(true);
            if (res && res.error === 'COOLDOWN') this.startCooldown(res.waitSec || 30);
            else { this.setPadDisabled(false); this.setErr((res && res.message) || 'Incorrect PIN'); }
            return;
          }
          Store.applyServerMeta(res);
          Store.sheetUrl = res.sheetUrl || '';
          Store.rev = Number(res.rev) || 0;
          const isNewUser = !res.stateJson;
          Store.hydrate(res.stateJson, isNewUser);
          Store.applyAutoName(isNewUser);
          if (isNewUser) Store.save(true);
          localStorage.removeItem(Store.KEY);
          UI.setSyncStatus('Synced', 'ok');
          this.hideLock();
          const cb = this._onUnlock; this._onUnlock = null;
          if (cb) cb(); else App.render();
        })
        .withFailureHandler(err => {
          this.buf = '';
          this.renderDots(true);
          this.setPadDisabled(false);
          this.setErr('Unlock error: ' + err.message);
        })
        .verifyAppPin(pin);
    } else {
      const prefs = Store.loadPrefs();
      if (prefs.localPinLockUntil && prefs.localPinLockUntil > Date.now()) {
        const w = Math.max(1, Math.ceil((prefs.localPinLockUntil - Date.now()) / 1000));
        this.buf = ''; this.renderDots(true); this.startCooldown(w); return;
      }
      let got = '';
      try { got = await this.localHash(prefs.localPinSalt || '', pin); } catch (e) { this.setPadDisabled(false); this.setErr(e.message); return; }
      if (got === prefs.localPinHash) {
        Store.savePrefs({ localPinFails: 0, localPinLockUntil: 0 });
        this.hideLock();
        const cb = this._onUnlock; this._onUnlock = null;
        if (cb) cb(); else App.render();
      } else {
        const fails = (Number(prefs.localPinFails) || 0) + 1;
        this.buf = ''; this.renderDots(true);
        if (fails >= 5) {
          Store.savePrefs({ localPinFails: 0, localPinLockUntil: Date.now() + 30000 });
          this.startCooldown(30);
        } else {
          Store.savePrefs({ localPinFails: fails });
          this.setPadDisabled(false);
          this.setErr(`Incorrect PIN (${5 - fails} left)`);
        }
      }
    }
  },
  openSetup() {
    this.mode = this.enabled ? 'change' : 'set';
    el('mp-title').textContent = this.enabled ? 'Change App Lock PIN' : 'Set App Lock PIN';
    el('mp-save-btn').textContent = this.enabled ? 'Update PIN' : 'Enable PIN';
    el('mp-cur-wrap').style.display = this.enabled ? 'flex' : 'none';
    el('mp-len-wrap').style.display = 'flex';
    el('mp-new-wrap').style.display = 'flex';
    el('mp-conf-wrap').style.display = 'flex';
    el('mp-cur').value = ''; el('mp-new').value = ''; el('mp-conf').value = '';
    el('mp-len').value = String(this.len || 4);
    el('mp-new').maxLength = this.len || 4; el('mp-conf').maxLength = this.len || 4;
    Modals.open('m-pin');
  },
  openRemove() {
    this.mode = 'remove';
    el('mp-title').textContent = 'Remove App Lock PIN';
    el('mp-save-btn').textContent = 'Remove PIN';
    el('mp-cur-wrap').style.display = 'flex';
    el('mp-len-wrap').style.display = 'none';
    el('mp-new-wrap').style.display = 'none';
    el('mp-conf-wrap').style.display = 'none';
    el('mp-cur').value = '';
    Modals.open('m-pin');
  },
  async submitModal() {
    const cur = (el('mp-cur').value || '').trim();
    if (this.mode === 'remove') {
      if (!cur) { UI.toast('Enter your current PIN', 'err'); return; }
      if (IS_GAS) {
        google.script.run
          .withSuccessHandler(res => {
            if (!res || !res.ok) { UI.toast((res && res.message) || 'Could not remove PIN', 'err'); return; }
            this.setMeta(false, 4);
            Store.save(true);
            Modals.close('m-pin');
            UI.toast('App Lock PIN removed');
          })
          .withFailureHandler(err => UI.toast('PIN error: ' + err.message, 'err'))
          .removeAppPin(cur);
      } else {
        const prefs = Store.loadPrefs();
        const got = await this.localHash(prefs.localPinSalt || '', cur);
        if (got !== prefs.localPinHash) { UI.toast('Incorrect current PIN', 'err'); return; }
        Store.savePrefs({ localPinHash: '', localPinSalt: '', localPinLen: 0 });
        this.setMeta(false, 4);
        Modals.close('m-pin');
        UI.toast('App Lock PIN removed');
      }
      return;
    }
    const len = Number(el('mp-len').value) || 4;
    const np = (el('mp-new').value || '').trim();
    const cf = (el('mp-conf').value || '').trim();
    if (this.mode === 'change' && !cur) { UI.toast('Enter your current PIN', 'err'); return; }
    if (!new RegExp('^\\d{' + len + '}$').test(np)) { UI.toast(`Enter exactly ${len} digits`, 'err'); return; }
    if (np !== cf) { UI.toast('PIN entries do not match', 'err'); return; }
    if (IS_GAS) {
      google.script.run
        .withSuccessHandler(res => {
          if (!res || !res.ok) { UI.toast((res && res.message) || 'Could not save PIN', 'err'); return; }
          this.setMeta(true, res.pinLen || len);
          localStorage.removeItem(Store.KEY);
          Modals.close('m-pin');
          UI.toast(`App Lock enabled (${this.len}-digit PIN)`);
        })
        .withFailureHandler(err => UI.toast('PIN error: ' + err.message, 'err'))
        .setAppPin(np, cur);
    } else {
      const prefs = Store.loadPrefs();
      if (this.mode === 'change') {
        const got = await this.localHash(prefs.localPinSalt || '', cur);
        if (got !== prefs.localPinHash) { UI.toast('Incorrect current PIN', 'err'); return; }
      }
      if (!window.crypto || !crypto.getRandomValues || !crypto.subtle) {
        UI.toast('Secure crypto is unavailable in this browser', 'err'); return;
      }
      const rb = new Uint8Array(16); crypto.getRandomValues(rb);
      const salt = 'L_' + [...rb].map(b => b.toString(16).padStart(2, '0')).join('');
      const hash = await this.localHash(salt, np);
      Store.savePrefs({ localPinHash: hash, localPinSalt: salt, localPinLen: len, localPinFails: 0, localPinLockUntil: 0 });
      this.setMeta(true, len);
      Modals.close('m-pin');
      UI.toast(`App Lock enabled (${len}-digit local PIN)`);
    }
  },
  async forgot() {
    if (!(await UI.confirm('Reset App Lock PIN?', 'To protect against unauthorized resets on a shared device, please re-confirm your Google account to remove the PIN.'))) return;
    if (IS_GAS) {
      if (typeof WebAuth !== 'undefined' && WebAuth.isCloud()) {
        try {
          await CloudAPI.signIn('select_account', Store.userEmail || '');
        } catch (err) {
          UI.toast((err && err.message) || 'Google verification cancelled', 'err');
          return;
        }
      }
      google.script.run
        .withSuccessHandler(res => {
          Store.applyServerMeta(res);
          Store.sheetUrl = (res && res.sheetUrl) || '';
          Store.rev = Number(res && res.rev) || 0;
          const isNewUser = !(res && res.stateJson);
          Store.hydrate(res ? res.stateJson : null, isNewUser);
          Store.applyAutoName(isNewUser);
          this.hideLock();
          const cb = this._onUnlock; this._onUnlock = null;
          if (cb) cb(); else App.render();
          UI.toast('PIN lock cleared — you can set a new PIN anytime in Settings');
        })
        .withFailureHandler(err => UI.toast('Reset error: ' + err.message, 'err'))
        .resetAppPinByOwner();
    } else {
      Store.savePrefs({ localPinHash: '', localPinSalt: '', localPinLen: 0 });
      this.setMeta(false, 4);
      this.hideLock();
      const cb = this._onUnlock; this._onUnlock = null;
      if (cb) cb(); else App.render();
      UI.toast('Local PIN cleared');
    }
  }
};

/* ---------- 10. BOOTSTRAP ---------- */
const App = {
  init() {
    const cy = new Date().getFullYear();
    el('yearSel').innerHTML = '';
    for (let y = cy - 3; y <= cy + 1; y++) el('yearSel').innerHTML += `<option value="${y}"${y===Store.year?' selected':''}>'${String(y).slice(-2)}</option>`;
    el('monthSel').innerHTML = MSH.map((m, i) => `<option value="${i}"${i===Store.month?' selected':''}>${m}</option>`).join('');
    if (el('periodLbl')) el('periodLbl').textContent = `${MSH[Store.month]} '${String(Store.year).slice(-2)}`;
    el('ev-mo').innerHTML = MS.map((m, i) => `<option value="${i}">${m}</option>`).join('');
    el('envDot').className = 'env-dot' + (IS_GAS ? '' : ' local');

    Store.load(() => {
      UI.applyAppearance();
      UI.syncPrivacyIcon();
      this.render();
      const sp = el('appSplash');
      if (sp) setTimeout(() => sp.classList.add('done'), 180);
      if (Store.data && !Store.data.settings.onboardingDone && !Store.data.transactions.length && !Store.data.accounts.length) {
        setTimeout(() => Onboard.open(), 260);
      }
    });

    // Flush pending debounced GAS saves when tab is backgrounded or closed
    window.addEventListener('pagehide', () => Store.flush());
    // Auto-lock when returning after app was backgrounded >= 30s (real mobile fintech security!)
    let _hiddenAt = 0;
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        Store.flush();
        _hiddenAt = Date.now();
      } else if (document.visibilityState === 'visible' && _hiddenAt && typeof PinLock !== 'undefined' && PinLock.enabled && !PinLock.locked) {
        if ((Date.now() - _hiddenAt) >= 30000) PinLock.lock();
        _hiddenAt = 0;
      }
    });

    document.addEventListener('click', () => {
      UI.closeMenus();
      UI.setSidebarExpanded(false);
    });
    window.addEventListener('resize', () => UI.closeMenus());
    const msEl = el('mainScroll');
    if (msEl) {
      msEl.addEventListener('scroll', () => UI.closeMenus(), { passive: true });
      // Native mobile pull-to-refresh gesture for PWA shortcut
      let ptrY0 = 0, ptrPull = 0, ptrActive = false;
      const ptrInd = el('ptr-ind'), ptrTxt = el('ptr-txt');
      msEl.addEventListener('touchstart', e => {
        if (msEl.scrollTop <= 0 && e.touches && e.touches.length === 1) {
          ptrY0 = e.touches[0].clientY; ptrPull = 0; ptrActive = true;
        } else ptrActive = false;
      }, { passive: true });
      msEl.addEventListener('touchmove', e => {
        if (!ptrActive || !ptrInd || msEl.scrollTop > 0) return;
        const dy = e.touches[0].clientY - ptrY0;
        if (dy > 14) {
          ptrPull = Math.min(dy, 110);
          ptrInd.classList.add('show');
          if (ptrTxt) ptrTxt.textContent = ptrPull > 64 ? 'Release to refresh' : 'Pull to refresh';
        }
      }, { passive: true });
      msEl.addEventListener('touchend', () => {
        if (!ptrActive || !ptrInd) { ptrActive = false; return; }
        ptrActive = false;
        if (ptrPull > 64) {
          ptrInd.classList.add('busy');
          if (ptrTxt) ptrTxt.textContent = 'Syncing...';
          App.refreshAll();
          setTimeout(() => { ptrInd.classList.remove('show', 'busy'); }, 900);
        } else {
          ptrInd.classList.remove('show', 'busy');
        }
        ptrPull = 0;
      }, { passive: true });
    }
    document.addEventListener('keydown', e => {
      if (typeof PinLock !== 'undefined' && PinLock.locked) {
        if (/^\d$/.test(e.key)) { e.preventDefault(); PinLock.press(e.key); }
        else if (e.key === 'Backspace') { e.preventDefault(); PinLock.back(); }
        else if (e.key === 'Escape') { e.preventDefault(); PinLock.clear(); }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && el('m-txn').classList.contains('open')) {
        e.preventDefault(); el('mt-form').requestSubmit(); return;
      }
      const tag = document.activeElement ? document.activeElement.tagName : '';
      if (e.key === 'Escape') {
        Modals.closeAll();
        el('colPop').classList.remove('open');
        el('cfMenu').classList.remove('open');
        if (el('txnMoreMenu')) el('txnMoreMenu').classList.remove('open');
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector('.ov.open')) return;
      if (['INPUT','SELECT','TEXTAREA'].includes(tag)) return;
      if (e.key.toLowerCase() === 'n') { e.preventDefault(); Modals.openTxn(); }
      if (e.key === '/') { e.preventDefault(); Router.go('transactions'); setTimeout(() => el('f-q').focus(), 60); }
    });
  },
  shiftMonth(delta) {
    let m = Store.month + delta, y = Store.year;
    if (m < 0) { m = 11; y--; }
    else if (m > 11) { m = 0; y++; }
    const ySel = el('yearSel');
    if (![...ySel.options].some(o => Number(o.value) === y)) {
      const opt = document.createElement('option'); opt.value = y; opt.textContent = `'${String(y).slice(-2)}`;
      if (y < Number(ySel.options[0].value)) ySel.insertBefore(opt, ySel.firstChild);
      else ySel.appendChild(opt);
    }
    Store.year = y; Store.month = m;
    el('yearSel').value = y; el('monthSel').value = m;
    if (el('periodLbl')) el('periodLbl').textContent = `${MSH[m]} '${String(y).slice(-2)}`;
    Views.txnPage = 1; this.render();
  },
  onPeriodChange() { Store.year = parseInt(el('yearSel').value); Store.month = parseInt(el('monthSel').value); Views.txnPage = 1; this.render(); },
  render() {
    Views[Router.current]();
  },
  APP_BUILD_VER: '1.59',
  checkForUpdate(manual = false) {
    if (typeof fetch !== 'function') return;
    fetch(`version.json?t=${Date.now()}`, { cache: 'no-store' })
      .then(r => r.ok ? r.json() : null)
      .then(info => {
        if (!info || !info.version) { if (manual) UI.toast(`You're on v${this.APP_BUILD_VER}`); return; }
        if (String(info.version) !== String(this.APP_BUILD_VER)) {
          if (el('upd-txt')) el('upd-txt').textContent = `Update v${info.version} ready`;
          if (el('upd-bar')) el('upd-bar').classList.add('show');
          if (manual) UI.toast(`Update v${info.version} available — tap Reload`);
        } else if (manual) {
          UI.toast(`You're on the latest version (v${this.APP_BUILD_VER})`);
        }
      })
      .catch(() => { if (manual) UI.toast('Could not check updates offline', 'err'); });
  },
  refreshAll() {
    const btn = el('tbRefresh');
    if (btn) btn.classList.add('spinning');
    this.checkForUpdate();
    let settled = false;
    const safetyTimer = setTimeout(() => {
      if (!settled) { settled = true; if (btn) btn.classList.remove('spinning'); UI.toast('Sync timed out — check connection', 'err'); }
    }, 12000);
    const done = (msg, kind = 'ok') => {
      if (settled) return;
      settled = true;
      clearTimeout(safetyTimer);
      if (btn) btn.classList.remove('spinning');
      UI.applyAppearance();
      UI.syncPrivacyIcon();
      App.render();
      if (msg) UI.toast(msg, kind);
    };
    if (IS_GAS) {
      Store.flush();
      Store.load(ok => {
        if (ok === false) {
          done('Refresh failed — keeping current data', 'err');
          return;
        }
        done('Refreshed from Google Drive', 'ok');
        if (typeof WebAuth !== 'undefined' && WebAuth.isCloud()) {
          WebAuth._lastAutoSyncAt = 0;
          WebAuth.maybeAutoSyncGmail();
        }
      });
    } else {
      setTimeout(() => done('Refreshed', 'ok'), 220);
    }
  }
};

/* ---------- 10b. STANDALONE GOOGLE OAUTH LOGIN CONTROLLER (v30 Web) ---------- */
const WebAuth = {
  _bound: false,
  _lastAutoSyncAt: 0,
  LAST_USER_KEY: 'paisapal_last_user',
  isCloud() {
    return typeof CloudAPI !== 'undefined' && CloudAPI.state.mode === 'cloud';
  },
  getLastUser() {
    try { return JSON.parse(localStorage.getItem(this.LAST_USER_KEY) || 'null'); } catch { return null; }
  },
  saveLastUser(u) {
    if (!u || !u.email) return;
    try { localStorage.setItem(this.LAST_USER_KEY, JSON.stringify({ email: u.email, name: u.name || u.email.split('@')[0] })); } catch {}
  },
  clearLastUser() {
    try { localStorage.removeItem(this.LAST_USER_KEY); } catch {}
  },
  renderContinueBtn() {
    const btn = el('auth-cont-btn'), gtxt = el('auth-gbtn-txt');
    const last = this.getLastUser();
    if (!btn) return;
    if (last && last.email && typeof CloudAPI !== 'undefined' && CloudAPI.hasConfig()) {
      const nm = last.name || last.email.split('@')[0];
      if (el('auth-cont-av')) el('auth-cont-av').textContent = nm.charAt(0).toUpperCase();
      if (el('auth-cont-name')) el('auth-cont-name').textContent = `Continue as ${nm}`;
      if (el('auth-cont-email')) el('auth-cont-email').textContent = last.email;
      btn.classList.add('show');
      if (gtxt) gtxt.textContent = 'Use another Google account';
    } else {
      btn.classList.remove('show');
      if (gtxt) gtxt.textContent = 'Sign in with Google';
    }
  },
  showAuth(msg = '', isInfo = false) {
    const scr = el('auth-screen'), m = el('auth-msg'), sp = el('appSplash'), pl = el('pin-lock');
    if (sp) sp.classList.add('done');
    if (pl) pl.classList.remove('open');
    if (m) {
      m.textContent = msg || '';
      m.className = 'auth-msg' + (msg ? ' show' : '') + (isInfo ? ' info' : '');
    }
    this.renderContinueBtn();
    if (scr) scr.classList.add('open');
  },
  hideAuth() {
    const scr = el('auth-screen');
    if (scr) scr.classList.remove('open');
  },
  continueLast() {
    const last = this.getLastUser();
    if (!last || !last.email) { this.signInGoogle('select_account'); return; }
    // Use select_account + hint (not empty prompt) so mobile multi-account browsers never fail after 1h token expiry
    this.signInGoogle('select_account', last.email);
  },
  maybeAutoSyncGmail() {
    if (!this.isCloud() || !CloudAPI.hasGmailScope()) return;
    if (Store.loadPrefs().autoSyncOnLogin === false) return;
    if (Date.now() - this._lastAutoSyncAt < 10 * 60 * 1000) return;
    this._lastAutoSyncAt = Date.now();
    CloudAPI.syncGmailTransactions('', { silent: true }).then(res => {
      if (!res || res.skippedScope) return;
      if (typeof res.rev === 'number') Store.rev = res.rev;
      if (res.stateJson) Store.hydrate(res.stateJson, true);
      if (res.staged > 0) {
        App.render();
        UI.toast(`${res.staged} new Gmail alert(s) ready in Review Inbox`);
      }
    }).catch(err => console.warn('Auto-sync on login skipped:', err));
  },
  async signInGoogle(promptMode = 'select_account', hintEmail = '') {
    if (typeof CloudAPI === 'undefined' || !CloudAPI.hasConfig()) {
      this.showAuth('Paste your Google OAuth Client ID into config.js (see SETUP_GUIDE.md) — or click Continue in Local Demo Mode.', true);
      return;
    }
    const btn = el('auth-gbtn'), cbtn = el('auth-cont-btn');
    if (btn) btn.disabled = true;
    if (cbtn) cbtn.disabled = true;
    if (el('auth-gbtn-txt')) el('auth-gbtn-txt').textContent = 'Opening Google...';
    try {
      const user = await CloudAPI.signIn(promptMode, hintEmail);
      this.saveLastUser(user);
      window.google = window.google || {};
      window.google.script = { get run() { return CloudAPI.createRunShim(); } };
      IS_GAS = true;
      Store.rev = 0;
      Store.sheetUrl = '';
      Store.data = Store.blankState();
      this.hideAuth();
      if (el('envTxt')) el('envTxt').textContent = 'Google Drive';
      App.init();
      setTimeout(() => this.maybeAutoSyncGmail(), 1800);
    } catch (err) {
      this.showAuth(err && err.message ? err.message : 'Sign-in cancelled.');
    } finally {
      if (btn) btn.disabled = false;
      if (cbtn) cbtn.disabled = false;
      this.renderContinueBtn();
    }
  },
  async switchAccount() {
    if (!this.isCloud()) return;
    Store.flush();
    Modals.closeAll();
    CloudAPI.signOut();
    localStorage.removeItem(Store.KEY);
    IS_GAS = false;
    this._lastAutoSyncAt = 0;
    await this.signInGoogle('select_account');
  },
  signOut() {
    if (!this.isCloud()) return;
    Store.flush();
    Modals.closeAll();
    CloudAPI.signOut();
    this.clearLastUser();
    localStorage.removeItem(Store.KEY);
    IS_GAS = false;
    this._lastAutoSyncAt = 0;
    Store.userEmail = '';
    Store.suggestedName = '';
    Store.data = Store.blankState();
    PinLock.setMeta(false, 4);
    this.showAuth('Signed out cleanly. Choose any Google account to sign back in.', true);
  },
  continueLocal() {
    if (typeof CloudAPI !== 'undefined') CloudAPI.state.mode = 'local';
    IS_GAS = false;
    this.hideAuth();
    App.init();
  }
};

const _origAppInit = App.init.bind(App);
App.init = function () {
  if (WebAuth._bound) {
    Store.load(() => {
      UI.applyAppearance();
      UI.syncPrivacyIcon();
      App.render();
      if (Store.data && !Store.data.settings.onboardingDone && !Store.data.transactions.length && !Store.data.accounts.length) {
        setTimeout(() => Onboard.open(), 260);
      }
    });
    return;
  }
  WebAuth._bound = true;
  _origAppInit();
};

window.addEventListener('DOMContentLoaded', () => {
  setTimeout(() => App.checkForUpdate(), 2800);
  if (typeof CloudAPI !== 'undefined') {
    if (!CloudAPI.hasConfig()) {
      WebAuth.showAuth('Setup tip: Add GOOGLE_CLIENT_ID in config.js to enable Google Sign-In, or preview in Local Demo Mode below.', true);
    } else {
      const restored = CloudAPI.tryRestoreSession();
      if (restored) {
        // Skip "Continue as..." while the 1h Google token is still valid -> drop straight into PIN Lock / Dashboard!
        window.google = window.google || {};
        window.google.script = { get run() { return CloudAPI.createRunShim(); } };
        IS_GAS = true;
        Store.rev = 0;
        Store.sheetUrl = '';
        WebAuth.hideAuth();
        if (el('envTxt')) el('envTxt').textContent = 'Google Drive';
        App.init();
        setTimeout(() => WebAuth.maybeAutoSyncGmail(), 1800);
      } else {
        WebAuth.showAuth();
      }
    }
  } else {
    App.init();
  }
});
