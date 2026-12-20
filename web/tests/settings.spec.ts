import { test, expect } from '@playwright/test'

test('Zonen, Installationsprofil, TLS-Export und Aufbewahrung', async ({
  page,
}) => {
  const button = (name: string) =>
    page.getByRole('button', { name, exact: true })
  const tab = (name: string) => page.getByRole('tab', { name, exact: true })
  await page.goto('/#settings')
  await expect(page.getByText('proxy.berlin.example.org:8443')).toBeVisible()
  await button('Zone hinzufügen').click()
  const modal = page.getByRole('dialog')
  await modal.getByLabel('Standort', { exact: true }).fill('Kiel')
  await modal.getByLabel('Zone', { exact: true }).fill('Archiv')
  await modal.getByLabel(/Interne Netze/).fill('10.85.0.0/16')
  await modal.getByLabel(/Ausgangsadressen/).fill('192.0.2.198')
  const proxy = modal.getByLabel(/Proxy-URL/)
  await proxy.fill('https://alice@proxy.example.org:8443')
  await button('Zone speichern').click()
  await expect(modal.getByRole('alert')).toContainText('ohne Zugangsdaten')
  await proxy.fill('https://proxy-nord.example.org:8443')
  await modal.getByRole('switch', { name: 'Zeek DNS' }).click()
  await modal.getByLabel(/DNS-Köder/).fill('archiv.example.org')
  await button('Zone speichern').click()
  await expect(modal).toHaveCount(0)
  await expect(page.getByText('proxy-nord.example.org:8443')).toBeVisible()
  await button('Installationsbefehl').click()
  const code = modal.locator('pre').last()
  for (const arg of [
    '--proxy-file',
    '--client-cert',
    '--zeek --canary-domains archiv.example.org',
    '--bind 127.0.0.1',
  ])
    await expect(code).toContainText(arg)
  const ip = modal.getByLabel(/Lokale IPv4/)
  await ip.fill('0.0.0.0')
  await expect(modal.getByRole('alert')).toBeVisible()
  await ip.fill('10.85.0.4')
  await expect(code).toContainText('--bind 10.85.0.4')
  await button('Schließen').click()
  await tab('Hive & TLS').click()
  await page.getByLabel('Serverzertifikate').selectOption('existing')
  await button('Speichern').click()
  await button('Caddyfile anzeigen').click()
  await expect(modal.locator('pre')).toContainText('192.0.2.198/32')
  await expect(modal.locator('pre')).toContainText('require_and_verify')
  await expect(modal.locator('pre')).toContainText('ingest.example.org.crt')
  await button('Schließen').click()
  await tab('Erkennung').click()
  await page.getByLabel(/Aufbewahrung in Tagen/).fill('14')
  await button('Speichern').click()
  await button('Änderungen übernehmen').click()
  await expect(button('Speichern')).toHaveCount(0)
  await page.reload()
  await expect(page.getByLabel(/Aufbewahrung in Tagen/)).toHaveValue('14')
  await tab('Netzwerk').click()
  await page.getByRole('button', { name: /Archiv.*Kiel/ }).click()
  await button('Bearbeiten').click()
  await button('Zone entfernen').click()
  await button('Entfernen').click()
  await expect(page.getByRole('button', { name: /Archiv.*Kiel/ })).toHaveCount(
    0,
  )
})

test('Mobile Einstellungen und lokale Compose-Vorlage', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 815 })
  await page.goto('/#settings?tab=integrations')
  await page.getByRole('button', { name: 'Dienste einrichten' }).click()
  const modal = page.getByRole('dialog')
  await modal.getByRole('switch', { name: 'E-Mail' }).click()
  await modal.getByLabel('SMTP-Host').fill('smtp.example.org')
  await modal.getByLabel('Absender').fill('ops@example.org')
  await modal.getByLabel(/Empfänger/).fill('alerts@example.org')
  await modal.getByLabel('Verschlüsselung').selectOption('tls')
  await modal.getByRole('button', { name: 'Vorlage erstellen' }).click()
  await expect(modal.locator('pre')).toContainText('MP_SMTP_PORT: "465"')
  await expect(modal.locator('pre')).toContainText('/run/secrets/teams-url')
  await expect(modal.locator('pre')).not.toContainText('MP_SMTP_PASSWORD_FILE')
  await page.keyboard.press('Escape')
  for (const name of ['Netzwerk', 'Hive & TLS', 'Erkennung', 'Integrationen']) {
    await page.getByRole('tab', { name }).click()
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(390)
  }
})

test('Portprofile und explizite Umstellung der SSH-Verwaltung', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 815 })
  await page.goto('/#settings')
  await page.getByRole('button', { name: 'Installationsbefehl' }).click()
  const modal = page.getByRole('dialog')
  const command = modal.locator('pre').filter({ hasText: 'install-sensor.sh' })
  const move = modal.getByRole('switch', { name: 'SSH-Verwaltung umstellen' })
  const standard = modal.getByRole('radio', { name: /Standardports/ })
  await expect(standard).toBeChecked()
  await expect(move).not.toBeChecked()
  await expect(command).toContainText('--profile dedicated')
  await expect(command).not.toContainText('--move-ssh')
  await expect(command).toContainText('--hive https://ingest.example.org ')
  await expect(
    modal.getByText('ingest.example.org:443', { exact: true }),
  ).toBeVisible()
  await modal.getByLabel(/Lokale IPv4/).fill('10.42.10.17')
  await move.click()
  const ip = modal.getByLabel('Management-IP')
  const port = modal.getByLabel('Management-Port')
  await expect(port).toHaveValue('64295')
  for (const invalid of [
    '',
    '127.0.0.1',
    '203.0.113.1',
    '172.32.0.1',
    '10.0.0.256',
    '10.0.0.1 extra',
  ]) {
    await ip.fill(invalid)
    await expect(modal.getByRole('alert')).toBeVisible()
    await expect(command).toHaveCount(0)
  }
  await ip.fill('10.42.10.17')
  await expect(command).toContainText(
    '--move-ssh --management-ip 10.42.10.17 --management-port 64295',
  )
  for (const invalid of ['22', '1023', '3306', '6379', '65536']) {
    await port.fill(invalid)
    await expect(command).toHaveCount(0)
  }
  await port.fill('22')
  await ip.fill('10.42.99.17')
  await expect(command).toContainText(
    '--management-ip 10.42.99.17 --management-port 22',
  )
  await modal.getByRole('radio', { name: /Hohe Ports/ }).check()
  await expect(move).toHaveCount(0)
  await expect(command).toContainText('--profile high')
  await expect(command).not.toContainText('--management')
  await expect(command).not.toContainText('--move-ssh')
  await standard.check()
  await expect(move).not.toBeChecked()
  await expect(command).not.toContainText('--move-ssh')
  expect(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
    true,
  )
})

test('Eigener HTTPS-Port in Caddy, direkten Verbindungen und über Proxy', async ({
  page,
}) => {
  await page.goto('/#settings?tab=hive')
  const port = page.getByLabel('HTTPS-Port', { exact: true })
  const save = page.getByRole('button', { name: 'Speichern', exact: true })
  await expect(port).toHaveValue('443')
  for (const invalid of ['80', '2019', '8421', '65536', '']) {
    await port.fill(invalid)
    await save.click()
    await expect(page.getByRole('alert')).toContainText('reserviert')
  }
  await port.fill('8443')
  await expect(
    page.getByText('https://ingest.example.org:8443/api/v1/events'),
  ).toBeVisible()
  await save.click()
  await expect(save).toHaveCount(0)
  await page.getByRole('button', { name: 'Caddyfile anzeigen' }).click()
  const modal = page.getByRole('dialog')
  await expect(modal.locator('pre')).toContainText(
    'https://ingest.example.org:8443',
  )
  await page.keyboard.press('Escape')
  await page.getByRole('tab', { name: 'Netzwerk' }).click()
  for (const [zone, proxy] of [
    [/Labor-DMZ/, true],
    [/Logistik/, false],
  ] as const) {
    await page.getByRole('button', { name: zone }).click()
    await expect(page.getByText('HTTPS · Port 8443')).toBeVisible()
    await expect(
      page.getByText('https://ingest.example.org:8443', { exact: true }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Installationsbefehl' }).click()
    const command = modal.locator('pre').last()
    await expect(command).toContainText(
      '--hive https://ingest.example.org:8443',
    )
    if (proxy) {
      await expect(command).toContainText('--proxy-file /secure/proxy-url')
      await expect(
        modal.getByText('ingest.example.org:8443', { exact: true }),
      ).toBeVisible()
      await expect(modal.locator('pre').first()).toHaveText(
        'https://proxy.lab.example.org:3128',
      )
    } else await expect(command).not.toContainText('--proxy-file')
    await page.keyboard.press('Escape')
  }
  await page.getByRole('tab', { name: 'Hive & TLS' }).click()
  await port.fill('443')
  await save.click()
  await expect(save).toHaveCount(0)
})
