const BASE = new URL("./", self.registration.scope).pathname;
const APP_ICON = BASE + "assets/ameer-push-icon.svg";

function safeUrl(value, fallback = BASE) {
  try {
    const url = new URL(value || fallback, self.location.origin);
    return url.origin === self.location.origin ? url.href : new URL(fallback, self.location.origin).href;
  } catch (_) {
    return new URL(fallback, self.location.origin).href;
  }
}

function safeNotificationImage(value, fallback = APP_ICON) {
  try {
    const url = new URL(value || fallback, self.location.origin);
    return url.protocol === "https:" ? url.href : fallback;
  } catch (_) {
    return fallback;
  }
}

self.addEventListener("push", event => {
  let payload = {};
  try {
    if (event.data) payload = event.data.json() || {};
  } catch (_) {
    try { payload = { body: event.data?.text() || "" }; } catch (_) {}
  }

  const title = String(payload.title || "أمير للمطاعم");
  const body = String(payload.body || "لديك إشعار جديد.");
  const targetUrl = safeUrl(payload.url || BASE);
  const icon = safeNotificationImage(payload.icon);
  const image = payload.image ? safeNotificationImage(payload.image, "") : undefined;

  // Keep the card simple and let Android/Chrome use the device's normal
  // notification sound and vibration settings. The restaurant logo is the
  // notification image; the app badge remains the platform-wide brand mark.
  const options = {
    body,
    icon,
    badge: APP_ICON,
    dir: "rtl",
    lang: "ar",
    timestamp: Number(payload.timestamp) || Date.now(),
    tag: payload.tag ? String(payload.tag) : undefined,
    renotify: Boolean(payload.tag && payload.renotify),
    requireInteraction: false,
    data: {
      url: targetUrl,
      notificationId: payload.id || null
    }
  };

  if (image) options.image = image;
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const targetUrl = safeUrl(event.notification.data?.url || BASE);
  event.waitUntil((async () => {
    const windows = await clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of windows) {
      if (client.url.startsWith(self.location.origin + BASE)) {
        await client.navigate(targetUrl);
        return client.focus();
      }
    }
    return clients.openWindow(targetUrl);
  })());
});

self.addEventListener("notificationclose", event => {
  // Reserved for future notification analytics; no user data is sent here.
});

self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
