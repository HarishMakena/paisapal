/* PaisaPal Service Worker (v1.59) — Network-first shell caching for offline PWA reliability */
const CACHE_NAME = 'paisapal-v1.59.3';
const APP_SHELL = [
  './',
  './index.html',
  './styles.css?v=1.59.3',
  './config.js?v=1.59.3',
  './cloud-api.js?v=1.59.3',
  './app.js?v=1.59.3',
  './manifest.webmanifest'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(APP_SHELL).catch(() => {}))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k.startsWith('paisapal-') && k !== CACHE_NAME).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // Never intercept Google APIs, OAuth, or version checks
  if (url.origin !== self.location.origin || url.pathname.endsWith('/version.json')) return;

  event.respondWith(
    fetch(req)
      .then(res => {
        if (res && res.status === 200 && res.type === 'basic') {
          const clone = res.clone();
          caches.open(CACHE_NAME).then(c => c.put(req, clone)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req).then(hit => hit || caches.match('./index.html')))
  );
});
