# PaisaPal — Private Personal Finance OS (`v1.59`)

> **Zero-server Indian personal finance tracker (Web + PWA)** backed privately by **your own Google Drive / Google Sheets**, with optional Gmail alert syncing, smart split tracking, 3-way savings accounting, and printable 1-page executive reports.

**Live App:** [harishmakena.github.io/paisapal](https://harishmakena.github.io/paisapal/) · **Privacy Policy:** [privacy.html](https://harishmakena.github.io/paisapal/privacy.html)

---

## Highlights

- **100% Private & Zero Servers:** Your ledger lives exclusively inside `PaisaPal_Database` in your own Google Drive—never on a third-party server.
- **Built for Indian Money Flows:** Custom salary cycles (e.g., 7th–6th), multi-bank distribution, spouse/family loan transfers, **APY / SSY / PPF / NPS / SIP**, Reserve vs. Wealth RDs, No-Cost CC EMIs, salary-delay bridges, annual sinking funds, and month-end sweeps.
- **3-Way Savings Engine:** Separates **Savings & Investments** (wealth rate %) from **Reserves** (planned future expense set-asides), with `fromReserve` protection against double-counting.
- **Smart Gmail Review Inbox:** Stages bank/card alerts for human approval with **Budget-only subcategory dropdowns**, clickable suggestions under *Others*, editable notes, optional `To Account` for Savings transfers (e.g., Emergency Fund), and **`Split & Approve`** on Transfer, Savings, and Expense alerts.
- **Executive Dashboard & Drill-Downs:** 4 hero KPI cards (independent eye-privacy toggles + exact drill-down modals), compact `58px` metallic CC tiles, desktop **`Action Needed`** bar + mobile topbar **Bell icon**, clean Top 5 / Recent Expenses, horizontal name-only donut legend, and flush Bento grid.
- **Budget & Planning:** Fully editable categories (including system-synced Loans, RDs & Sinking Funds), 32-icon collapsible picker, rounded subcategory editor with suggestion pills, live **50-30-20 / Kakeibo** balance check, **3-Month Trend vs Budget** chart, **Month-End Close-Cycle Wizard**, and a 12-step **Budget Advisor Chatbot**.
- **Goals & Savings Challenges (`v1.59`):** Separate **Active Challenges** (gold circular rings, 8 curated presets including ₹1 Daily Ladder, 365-Day ₹1, 100-Box Envelope Grid, Reverse Salary-First Ladder & Weekly Step-Ups, collapsible `+ Start Challenge ▾` drawer, double-click grid, Reverse Order & Scale/Bump) from **Financial Goals** (emerald milestone bars with deadline pace planning). Uses **Virtual Jar + 1-Tap Batch Settle** (`goalId`-linked, zero ledger clutter, Wealth vs. Reserve parity).
- **Consolidated 1-Page Landscape Report:** Export **Full Year** or **Q1–Q4** summaries as printable A4 Landscape PDF or standalone offline HTML from the Analytics page.
- **Offline-Ready PWA & Security:** Network-first Service Worker (`sw.js`), Google API `429`/`5xx` exponential backoff, salted local PIN lock with auto-lock on backgrounding, and strict CSP header.

---

## Documentation

| Document | Purpose |
|---|---|
| [docs/BRD.md](docs/BRD.md) · [HTML/PDF](docs/PaisaPal_BRD_v1.59.html) | Business Requirements Document: problem, vision, personas, KPIs, BR-01–BR-13 & risk register |
| [docs/FUNCTIONAL_DOCUMENT.md](docs/FUNCTIONAL_DOCUMENT.md) · [HTML/PDF](docs/PaisaPal_FRD_v1.59.html) | Complete Functional Specification (FRD/FSD): user flows, 3-way savings rules, formulas, Goals & Challenges, and FR-01–FR-30 requirements |
| [docs/PROJECT_DOCUMENT.md](docs/PROJECT_DOCUMENT.md) · [HTML/PDF](docs/PaisaPal_Project_Document_v1.59.html) | Technical Architecture & Handover Doc: SVG diagram, data model, Sheets chunking, security, deployment & roadmap |
| [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) | Google Cloud Console OAuth & GitHub Pages deployment guide |
| [docs/CLOUDFLARE_AUTH_SETUP.md](docs/CLOUDFLARE_AUTH_SETUP.md) | Optional Cloudflare Worker proxy for permanent login sessions |

---

## Quick Start

1. **Try immediately:** Open [harishmakena.github.io/paisapal](https://harishmakena.github.io/paisapal/) and click **Preview demo** (zero sign-in required).
2. **Use with your Google account:** Click **Sign in with Google** → choose any Gmail account → PaisaPal automatically creates your private `PaisaPal_Database` sheet inside your Google Drive.
3. **Install as Mobile App (PWA):** Open in Chrome (Android) or Safari (iOS) → **Add to Home Screen**.

### Self-Hosting / Contributing
- Deploy all files inside `web/` to GitHub Pages (or any static HTTPS host).
- Paste your **public** Google OAuth Client ID into `config.js` (never commit client secrets).
- Bump `?v=NN` in `index.html`, `sw.js`, `app.js` (`APP_BUILD_VER`), and `version.json` on every release.

---

## Testing Accounting Invariants

Requires Node 18+:

```bash
node tests/invariants.test.js
```

Covers 3-account bank reconciliation, Emergency Fund `Savings` transfer credit, 3-way savings vs. reserve math, `fromReserve` exclusion, net-₹0 salary-delay bridges, CC bill settlement, true Savings Rate %, all 6 challenge math presets, and batch-settled Wealth vs. Reserve Goals (`17/17` assertions).

---

## Repository Structure

```text
index.html                  Live app shell, 6 views, 16 modals, CSP & SW registration
styles.css                  Design system, themes, Goals/Challenges UI, responsive grid & A4 landscape print CSS
app.js                      Ledger, Analytics, GoalsEngine, GoalsUI, UI, Views, Modals, Actions, AutoChat & Auth
cloud-api.js                Google GIS OAuth, 45 KB chunked Sheets sync, backoff & Gmail parser
config.js                   Public OAuth Client ID (no secrets)
sw.js                       Network-first offline app-shell Service Worker
manifest.webmanifest        PWA manifest
version.json                Live version check for in-app update banner
privacy.html                Public privacy policy
tests/
  invariants.test.js        Core accounting & Goals/Challenges invariant tests (17 assertions)
docs/
  BRD.md / PaisaPal_BRD_v1.59.html
  FUNCTIONAL_DOCUMENT.md / PaisaPal_FRD_v1.59.html
  PROJECT_DOCUMENT.md / PaisaPal_Project_Document_v1.59.html
  SETUP_GUIDE.md
  CLOUDFLARE_AUTH_SETUP.md
```

---

## Privacy

PaisaPal requests access **only** to your Drive file (`PaisaPal_Database`) and read-only Gmail alerts (when you trigger Gmail Sync). No data is transmitted to any external server operated by the developer. See [privacy.html](privacy.html) for full details.
