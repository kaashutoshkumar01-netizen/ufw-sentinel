/* UFW Sentinel — Service Worker */
const CACHE_NAME  = 'ufw-sentinel-v1';
const CACHE_URLS  = ['/', '/static/style.css', '/static/app.js', '/static/features.js'];

// Install — cache core files
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(CACHE_URLS))
  );
});

// Fetch — serve from cache when offline
self.addEventListener('fetch', event => {
  event.respondWith(
    caches.match(event.request).then(
      cached => cached || fetch(event.request)
    )
  );
});

// Push notification received
self.addEventListener('push', event => {
  const data    = event.data?.json() || {};
  const title   = data.title   || '🛡️ UFW Sentinel Alert';
  const options = {
    body:    data.body    || 'New firewall event detected',
    icon:    data.icon    || "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>",
    badge:   data.badge   || "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>",
    tag:     data.tag     || 'ufw-alert',
    data:    data.url     || '/',
    actions: [
      { action:'view',  title:'View Dashboard' },
      { action:'dismiss',title:'Dismiss'       }
    ],
    requireInteraction: data.urgent || false
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

// Notification click
self.addEventListener('notificationclick', event => {
  event.notification.close();
  if (event.action === 'view' || !event.action) {
    event.waitUntil(
      clients.matchAll({ type:'window' }).then(list => {
        if (list.length > 0) {
          list[0].focus();
          list[0].navigate(event.notification.data || '/');
        } else {
          clients.openWindow(event.notification.data || '/');
        }
      })
    );
  }
});
