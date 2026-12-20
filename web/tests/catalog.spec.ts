import { test, expect } from '@playwright/test'

test('Katalog verlinkt auf gefilterte Ereignisse mit zugänglicher Erklärung', async ({
  page,
}) => {
  await page.goto('/#honeypots')
  await expect(page.getByRole('heading', { name: 'Honeypots' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Cowrie' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'OpenCanary' })).toBeVisible()
  for (const port of [22, 23, 80, 2222, 2223, 8080]) {
    await expect(page.getByText(port + '/tcp', { exact: true })).toBeVisible()
  }
  for (const port of [3306, 6379]) {
    await expect(page.getByText(port + '/tcp', { exact: true })).toHaveCount(2)
  }
  const passive = page.getByRole('region', { name: 'Passive Datenquellen' })
  await expect(passive.getByRole('article')).toHaveCount(3)
  await page.getByRole('link', { name: 'Ereignisse von Cowrie' }).click()
  await expect(page.getByLabel('Datenquelle', { exact: true })).toHaveValue(
    'cowrie',
  )
  await expect(
    page.getByRole('button', { name: 'Informationen zu OpenCanary' }),
  ).toHaveCount(0)
  const info = page
    .getByRole('button', { name: 'Informationen zu Cowrie' })
    .first()
  await info.focus()
  await info.press('Enter')
  const pop = page.getByRole('dialog', { name: 'Cowrie' })
  await expect(pop.getByText('23/tcp', { exact: true })).toBeVisible()
  await expect(pop.getByText('2223/tcp')).toBeVisible()
  await expect(
    page.getByRole('dialog', { name: 'Ereignisdetails' }),
  ).toHaveCount(0)
  await page.keyboard.press('Escape')
  await expect(info).toBeFocused()
  await page.getByRole('row').nth(1).getByRole('button').first().click()
  const details = page.getByRole('dialog', { name: 'Ereignisdetails' })
  await details.getByRole('button', { name: 'Informationen zu Cowrie' }).click()
  await expect(pop).toBeVisible()
  await pop.getByRole('button', { name: 'Informationen schließen' }).click()
  await expect(details).toBeVisible()
})

test('Mobile Ansicht trennt passive Datenquellen und stellt fehlende Ports dar', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 815 })
  const timestamp = new Date().toISOString()
  const events = [
    ['windows', 'ad-login', 0],
    ['zeek', 'dns-canary', 53],
    ['suricata', 'ids', 0],
  ].map(([honeypot, service, port], i) => ({
    id: String(i),
    timestamp,
    source_ip: '10.0.0.' + (i + 1),
    service,
    port,
    kind: 'alert',
    sensor: 'intern',
    honeypot,
  }))
  await page.route('**/api/snapshot?*', (route) =>
    route.fulfill({ json: { sensors: [], events } }),
  )
  await page.goto('/#honeypots')
  await page.getByRole('link', { name: 'Ereignisse von Windows AD' }).click()
  await expect(page.getByText('Anmeldefehler (4625)')).toBeVisible()
  await page
    .getByRole('button', { name: 'Informationen zu Windows AD' })
    .click()
  await expect(
    page.getByText('Passive Datenquelle', { exact: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: '10.0.0.1' }).click()
  const details = page.getByRole('dialog', { name: 'Ereignisdetails' })
  await expect(details.getByText('–')).toBeVisible()
  await expect(details.getByText('Honeypot')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.getByLabel('Datenquelle', { exact: true }).selectOption('')
  await expect(page.getByText('Ködername abgefragt')).toBeVisible()
  await expect(page.getByText('Netzwerkwarnung')).toBeVisible()
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390)
})
