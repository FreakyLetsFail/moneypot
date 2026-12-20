import { defineConfig } from '@playwright/test'
export default defineConfig({
  testDir: './tests',
  use: {
    baseURL: 'http://127.0.0.1:18420',
    channel: process.env.MP_BROWSER || undefined,
  },
  webServer: {
    command: 'MP_PORT=18420 python -m hive.demo',
    cwd: '..',
    url: 'http://127.0.0.1:18420/healthz',
    reuseExistingServer: false,
  },
})
