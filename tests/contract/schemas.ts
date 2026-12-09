import { z } from 'zod';

/**
 * Response shape definitions for contract tests — this is what a real
 * consumer (frontend, mobile app, another service) would code against.
 * Unlike the security tests, these don't care WHY a field exists, only
 * that its shape (name, type, nullability) hasn't silently changed.
 */

export const LoginResponseSchema = z.object({
  token: z.string().min(1),
});

export const UserMeResponseSchema = z.object({
  id: z.number().int(),
  email: z.string().email(),
  name: z.string(),
  role: z.enum(['user', 'admin']),
  phone: z.string().nullable(),
  credits: z.number().int(),
  verified: z.boolean(),
  referral_code: z.string().nullable(),
  security_question: z.string().nullable(),
});

export const ProductSchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  stock: z.number().int(),
  price: z.number(),
});
export const ProductListResponseSchema = z.array(ProductSchema);

export const CreateOrderResponseSchema = z.object({
  id: z.string(),
  userId: z.number().int(),
  productId: z.string(),
  quantity: z.number().int(),
  status: z.string(),
});

// NOTE: the list endpoint (GET /api/orders) returns raw DB rows and uses
// snake_case (user_id/product_id), while POST /api/orders returns a
// hand-built camelCase object (userId/productId) for the SAME resource.
// This is a real, pre-existing inconsistency a contract test is meant to
// surface — it's a functional/API-design smell, not a security bug, and is
// intentionally left as-is; the schema below documents the shape AS IT IS.
export const OrderListItemSchema = z.object({
  id: z.string(),
  user_id: z.number().int(),
  product_id: z.string(),
  quantity: z.number().int(),
  status: z.string(),
  created_at: z.string(),
});
export const OrderListResponseSchema = z.array(OrderListItemSchema);
