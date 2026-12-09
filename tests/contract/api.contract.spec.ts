import { test, expect } from '@playwright/test';
import { USERS, authHeader } from '../helpers';
import {
  LoginResponseSchema,
  UserMeResponseSchema,
  ProductListResponseSchema,
  CreateOrderResponseSchema,
  OrderListResponseSchema,
} from './schemas';

/**
 * Contract (schema-stability) tests — NOT security tests.
 *
 * These ask a different question than everything in *.security.spec.ts:
 * not "can this endpoint be abused?" but "does the response still have the
 * shape a real consumer (frontend/mobile/another service) was built
 * against?". A field silently renamed, dropped, or retyped breaks every
 * consumer even though the endpoint still "works" and returns 200 — exactly
 * the kind of regression a contract test exists to catch early in CI,
 * before a schema-based test (this file) or a full consumer-driven/Pact
 * setup would be needed in a real project.
 *
 * Run with: npx playwright test --config=playwright.config.contract.ts
 */

test.describe('Contract — POST /api/auth/login', () => {
  test('başarılı giriş yanıtı beklenen şemaya uymalı', async ({ request }) => {
    const res = await request.post('/api/auth/login', {
      data: { email: USERS.userA.email, password: USERS.userA.password },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(LoginResponseSchema.safeParse(body).success).toBe(true);
  });
});

test.describe('Contract — GET /api/users/me', () => {
  test('oturum sahibi profil yanıtı beklenen şemaya uymalı', async ({ request }) => {
    const headers = await authHeader(request, USERS.userA);
    const res = await request.get('/api/users/me', { headers });
    expect(res.status()).toBe(200);
    const body = await res.json();
    const result = UserMeResponseSchema.safeParse(body);
    expect(result.success, result.success ? '' : JSON.stringify(result.error.issues)).toBe(true);
  });
});

test.describe('Contract — GET /api/products', () => {
  test('ürün listesi yanıtı beklenen şemaya uymalı', async ({ request }) => {
    const res = await request.get('/api/products');
    expect(res.status()).toBe(200);
    const body = await res.json();
    const result = ProductListResponseSchema.safeParse(body);
    expect(result.success, result.success ? '' : JSON.stringify(result.error.issues)).toBe(true);
    expect(body.length).toBeGreaterThan(0);
  });
});

test.describe('Contract — POST /api/orders ve GET /api/orders', () => {
  test('sipariş oluşturma yanıtı beklenen şemaya uymalı', async ({ request }) => {
    const headers = await authHeader(request, USERS.userA);
    const res = await request.post('/api/orders', {
      headers,
      data: { productId: 'product-002', quantity: 1 },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    const result = CreateOrderResponseSchema.safeParse(body);
    expect(result.success, result.success ? '' : JSON.stringify(result.error.issues)).toBe(true);
  });

  test('sipariş listesi yanıtı beklenen şemaya uymalı (camelCase/snake_case tutarsızlığı belgelenmiş)', async ({ request }) => {
    const headers = await authHeader(request, USERS.userA);
    await request.post('/api/orders', { headers, data: { productId: 'product-002', quantity: 1 } });
    const res = await request.get('/api/orders', { headers });
    expect(res.status()).toBe(200);
    const body = await res.json();
    const result = OrderListResponseSchema.safeParse(body);
    expect(result.success, result.success ? '' : JSON.stringify(result.error.issues)).toBe(true);
  });
});
