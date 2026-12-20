import { createHash } from 'node:crypto'
import { runInNewContext } from 'node:vm'
import { test, expect } from '@playwright/test'

test('Dashboard, Alarme, Sensoren und Rollen', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  const button = (name: string) =>
    page.getByRole('button', { name, exact: true })
  const link = (name: string) => page.getByRole('link', { name })
  await page.goto('/')
  await expect(page.getByText('Letzte Ereignisse')).toBeVisible()
  await expect(page.getByText('Interne Quellen')).toBeVisible()
  await page.getByRole('button', { name: /10.42.10.24.*3 Sensoren/ }).click()
  await expect(page.locator('.evidence button')).toHaveCount(3)
  await page.locator('.evidence button').first().click()
  await expect(page.getByText('Ereignisdetails')).toBeVisible()
  await button('Schließen').click()
  await button('Balkendiagramm').click()
  await page.getByLabel('Zeitraum').selectOption('1')
  await expect(
    page.getByText('Letzte Stunde', { exact: true }).first(),
  ).toBeVisible()
  await page
    .getByRole('button', { name: /Details zu/ })
    .first()
    .click()
  await expect(page.getByText('Ereignisdetails')).toBeVisible()
  await button('Schließen').click()
  await link('Alarme').click()
  await expect(page.getByText('Alarmverlauf')).toBeVisible()
  await expect(page.locator('.alert-history li').first()).toBeVisible()
  await expect(button('Testalarm senden')).toBeDisabled()
  await expect(button('Web Push aktivieren')).toHaveCount(0)
  await expect(page.getByText(/In der Demo ist Web Push/)).toBeVisible()
  await link('Sensoren').click()
  await button('Sensor hinzufügen').click()
  await page.getByLabel('Name', { exact: true }).fill('test-west')
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Sensor hinzufügen' })
    .click()
  await expect(page.locator('.secret code')).toHaveText(/^mp_[\w-]{43}$/)
  await button('Fertig').click()
  await page
    .getByRole('row')
    .filter({ hasText: 'test-west' })
    .getByText('Widerrufen')
    .click()
  await button('Schlüssel widerrufen').click()
  await expect(
    page.getByRole('row').filter({ hasText: 'test-west' }),
  ).toContainText('Widerrufen')
  await link('Benutzer').click()
  await button('Benutzer hinzufügen').click()
  await page.getByLabel('Name', { exact: true }).fill('read-only')
  await page.getByLabel('Passwort').fill('isolated-demo-pass')
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Benutzer hinzufügen' })
    .click()
  await expect(page.getByText('read-only', { exact: true })).toBeVisible()
  await button('Abmelden').click()
  await page.getByLabel('Benutzername').fill('read-only')
  await page.getByLabel('Passwort').fill('isolated-demo-pass')
  await button('Anmelden').click()
  await expect(page.getByText('Letzte Ereignisse')).toBeVisible()
  await expect(link('Benutzer')).toHaveCount(0)
  await button('Alle anzeigen').click()
  await page.getByRole('searchbox').fill('unbekannt')
  await expect(page.getByText('Keine passenden Ereignisse.')).toBeVisible()
  await page.setViewportSize({ width: 390, height: 820 })
  await button('Menü').click()
  await link('Analyse').click()
  await expect(page.getByText('Aktivitätsmuster')).toBeVisible()
  await button('Menü').click()
  await link('Alarme').click()
  await expect(page.getByText('Alarmverlauf')).toBeVisible()
  await expect(button('Testalarm senden')).toHaveCount(0)
  await page.getByText('Alarmregeln und Rechte').click()
  await expect(page.getByText(/Nur Administratoren dürfen/)).toBeVisible()
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390)
  expect(errors).toEqual([])
})

test('Web Push auf eigenen Geräten und Testalarm mit Bestätigung', async ({
  page,
}) => {
  const endpoint = 'https://push.invalid/example'
  const hash = createHash('sha256').update(endpoint).digest('hex')
  const payload = { endpoint, keys: { auth: 'example', p256dh: 'example' } }
  await page.addInitScript((data) => {
    let subscribed = false
    const registration = {
      pushManager: {
        getSubscription: async () => (subscribed ? subscription : null),
        subscribe: async (options: PushSubscriptionOptionsInit) => {
          if (!options.userVisibleOnly || !options.applicationServerKey)
            throw Error('Missing options')
          subscribed = true
          return subscription
        },
      },
    }
    const subscription = {
      endpoint: data.endpoint,
      toJSON: () => data,
      unsubscribe: async () => {
        subscribed = false
        return true
      },
    }
    Object.defineProperty(window, 'Notification', {
      value: { requestPermission: async () => 'granted' },
    })
    Object.defineProperty(window, 'PushManager', { value: {} })
    Object.defineProperty(navigator, 'serviceWorker', {
      value: {
        getRegistration: async () => registration,
        register: async (path: string) => {
          if (path !== '/sw.js') throw Error('Wrong worker')
          return registration
        },
        ready: Promise.resolve(registration),
      },
    })
  }, payload)
  let subscribed = false
  let tests = 0
  let role = 'admin'
  const channels = { teams: true, email: true, push: true }
  const items = [
    {
      id: 2,
      timestamp: new Date().toISOString(),
      kind: 'login',
      sensor: 'intern',
      service: 'ssh',
      source_ip: '10.0.0.1',
      count: 3,
      deliveries: [
        { channel: 'email', status: 'failed' },
        { channel: 'push', status: 'pending' },
      ],
    },
    {
      id: 1,
      timestamp: new Date().toISOString(),
      kind: 'offline',
      sensor: 'intern',
      service: null,
      source_ip: null,
      count: 1,
      deliveries: [{ channel: 'teams', status: 'sent' }],
    },
  ]
  await page.route('**/api/session', (r) =>
    r.fulfill({
      json: { demo: false, user: { name: 'example', role }, ai: false },
    }),
  )
  await page.route('**/api/snapshot?*', (r) =>
    r.fulfill({ json: { sensors: [] } }),
  )
  await page.route('**/api/alerts', (r) =>
    r.fulfill({
      json: {
        channels,
        public_key: 'BAAB',
        devices: Number(subscribed),
        device_ids: subscribed ? [hash] : [],
        items,
      },
    }),
  )
  await page.route('**/api/alerts/test', (r) => {
    expect(r.request().method()).toBe('POST')
    tests++
    return r.fulfill({ json: {} })
  })
  await page.route('**/api/push**', (r) => {
    const req = r.request()
    expect(req.headers()['x-moneypot']).toBe('1')
    subscribed = req.method() === 'POST'
    expect(req.postDataJSON()).toEqual(
      subscribed ? payload : req.url().endsWith('/all') ? {} : { endpoint },
    )
    return r.fulfill({ json: {} })
  })
  const button = (name: string) =>
    page.getByRole('button', { name, exact: true })
  await page.goto('/#alerts')
  await page.getByRole('searchbox').fill('#1')
  await expect(page.locator('.alert-history li')).toHaveCount(1)
  await expect(page.getByText('Sensor offline')).toBeVisible()
  await page.getByRole('searchbox').fill('')
  await page.getByLabel('Alarmfilter').selectOption('failed')
  await expect(page.getByText('E-Mail · Fehlgeschlagen')).toBeVisible()
  await expect(page.getByText('Sensor offline')).toHaveCount(0)
  await button('Testalarm senden').click()
  expect(tests).toBe(0)
  await button('Jetzt senden').click()
  await expect(page.getByRole('status')).toContainText('Testalarm angefordert')
  expect(tests).toBe(1)
  role = 'analyst'
  await page.reload()
  await expect(page.getByText('Alarmverlauf')).toBeVisible()
  await expect(button('Testalarm senden')).toHaveCount(0)
  await button('Web Push aktivieren').click()
  await button('Web Push deaktivieren').click()
  await expect(page.getByText('0 registriert')).toBeVisible()
  expect(subscribed).toBe(false)
  await button('Web Push aktivieren').click()
  await button('Alle meine Geräte entfernen').click()
  await button('Alle entfernen').click()
  await expect(page.getByText('0 registriert')).toBeVisible()
  expect(subscribed).toBe(false)
})

test('Service Worker ohne Zwischenspeicher und ohne IP auf dem Sperrbildschirm', async ({
  request,
}) => {
  const manifest = await request.get('/manifest.webmanifest')
  expect((await manifest.json()).display).toBe('standalone')
  const script = await request.get('/sw.js')
  const handlers: Record<string, (arg: unknown) => void> = {}
  const calls: string[] = []
  runInNewContext(await script.text(), {
    URL,
    self: {
      location: { origin: 'https://example.invalid' },
      addEventListener: (name: string, handler: (typeof handlers)[string]) => {
        handlers[name] = handler
      },
      registration: {
        showNotification: (title: string, data: { body: string }) =>
          calls.push(title + ' ' + data.body),
      },
      clients: {
        matchAll: async () => [],
        openWindow: async (url: string) => calls.push(url),
      },
    },
  })
  expect(handlers.fetch).toBeUndefined()
  let done: Promise<unknown> = Promise.resolve()
  const waitUntil = (p: Promise<unknown>) => {
    done = p
  }
  handlers.push({
    data: { json: () => ({ title: '10.42.0.1', body: '10.42.0.1' }) },
    waitUntil,
  })
  expect(calls[0]).toContain('Moneypot')
  expect(calls[0]).not.toContain('10.42.0.1')
  handlers.notificationclick({ notification: { close: () => {} }, waitUntil })
  await done
  expect(calls[1]).toBe('https://example.invalid/#alerts')
})
