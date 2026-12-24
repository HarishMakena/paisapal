/**
 * PaisaPal Web (Option A — Standalone Google OAuth + Direct Drive/Sheets/Gmail)
 * Paste your Google Cloud OAuth 2.0 Web Client ID below.
 * NOTE: A Client ID is PUBLIC (no Client Secret is ever used in browser OAuth).
 * See SETUP_GUIDE.md for exact 5-minute Google Cloud Console steps.
 */
window.PAISAPAL_CONFIG = {
  GOOGLE_CLIENT_ID: '687575709572-nberb9a30s6o4uu7s4ipurvaas2rncse.apps.googleusercontent.com', // e.g. '1234567890-abcdefg.apps.googleusercontent.com'
  APP_NAME: 'PaisaPal',
  APP_VERSION: 'v30-web',
  // Minimal non-sensitive scopes for sign-in, official name/email, private app-owned Sheet & PIN hash
  CORE_SCOPES: [
    'openid',
    'email',
    'profile',
    'https://www.googleapis.com/auth/drive.file',
    'https://www.googleapis.com/auth/drive.appdata'
  ].join(' '),
  // Optional incremental scope requested ONLY when the user taps Sync Gmail
  GMAIL_SCOPE: 'https://www.googleapis.com/auth/gmail.modify'
};
