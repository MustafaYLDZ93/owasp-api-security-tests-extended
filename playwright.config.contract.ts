import { defineConfig } from '@playwright/test';

/**
 * Contract (schema-stability) tests — runs ONLY against the secure server
 * (server.js, port 3000), since a contract test asks "is the response shape
 * the one a real consumer would integrate against?", not a security question.
 * Kept in a separate project/config from *.security.spec.ts on purpose: these
 * are a different test discipline (functional/QA, not CWE/OWASP) and must
 * never be mixed into the secure/vulnerable security-suite pass/fail counts.
 *
 *   npx playwright test --config=playwright.config.contract.ts
 */
process.env.PORT = process.env.PORT ?? '3000';
process.env.TARGET_SCRIPT = 'server.js';
process.env.API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:3000';

export default defineConfig({
  testDir: './tests/contract',
  testMatch: ['**/*.contract.spec.ts'],

  globalSetup:    './global-setup.ts',
  globalTeardown: './global-teardown.ts',

  workers: 1,
  fullyParallel: false,

  timeout: 30_000,
  expect: { timeout: 10_000 },

  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report-contract', open: 'never' }],
  ],

  use: {
    baseURL: process.env.API_BASE_URL,
  },
});
