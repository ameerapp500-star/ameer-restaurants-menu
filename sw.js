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
  const icon = safeUrl(payload.icon || APP_ICON);
  const badge = safeUrl(payload.badge || APP_ICON);
  const image = payload.image ? safeUrl(payload.image, "") : undefined;

  // Leave notifications ungrouped unless the sender explicitly supplies a tag,
  // so separate updates remain visible like normal social-app notifications.
  const options = {
    body,
    icon,
    badge,
    dir: "rtl",
    lang: "ar",
    timestamp: Number(payload.timestamp) || Date.now(),
    tag: payload.tag ? String(payload.tag) : undefined,
    renotify: Boolean(payload.tag && payload.renotify),
    requireInteraction: false,
    vibrate: [120, 60, 120],
    data: {
      url: targetUrl,
      notificationId: payload.id || null
    },
    actions: [
      { action: "open", title: "فتح الإشعار" }
    ]
  };

  if (image) options.image = image;
  if (payload.silent === true) {
    options.silent = true;
    delete options.vibrate;
  }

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
