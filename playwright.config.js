import { defineConfig, devices } from '@playwright/test';

const publishedURL = process.env.JSDECODER_SMOKE_URL;

export default defineConfig({
  testDir: './test/browser',
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: publishedURL || 'http://127.0.0.1:4173/jsdecoder/',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    serviceWorkers: 'block',
    proxy: process.env.JSDECODER_BROWSER_PROXY ? { server: process.env.JSDECODER_BROWSER_PROXY } : undefined,
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  // Test the production bundle and its CSP, not Vite's development server.
  webServer: publishedURL ? undefined : {
    command: 'npm run build:pages && npx vite preview --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://127.0.0.1:4173/jsdecoder/',
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
