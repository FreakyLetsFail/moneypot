// Only display a generic notice on the lock screen. Never persist dashboard or API data.
self.addEventListener('push', (event) => {
  event.waitUntil(
    self.registration.showNotification('Moneypot', {
      body: 'Neuer Alarm im Hive. Öffne den Alarmverlauf für Details.',
      icon: '/icons/icon-192.png',
    }),
  )
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  event.waitUntil(openHistory())
})

async function openHistory() {
  const url = new URL('/#alerts', self.location.origin).href
  const windows = await self.clients.matchAll({
    type: 'window',
    includeUncontrolled: true,
  })
  const existing = windows.find((client) => client.url === url)
  if (existing) return existing.focus()
  return self.clients.openWindow(url)
}
