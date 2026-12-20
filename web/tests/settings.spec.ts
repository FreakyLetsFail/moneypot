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
