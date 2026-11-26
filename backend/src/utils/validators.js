const { z } = require('zod');

const registerSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
  salt: z.string().min(16, 'Client master salt must be at least 16 characters'),
});

const loginSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(1, 'Password is required'),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1, 'Refresh token is required'),
});

const syncItemSchema = z.object({
  itemId: z.string().min(1, 'itemId is required'),
  title: z.string().default('Item'),
  ciphertext: z.string().min(1, 'ciphertext is required'),
  iv: z.string().min(1, 'iv is required'),
  authTag: z.string().min(1, 'authTag is required'),
  itemType: z.enum(['login', 'card', 'note', 'identity']).default('login'),
  version: z.number().int().default(1),
  updatedAt: z.number().int().positive('updatedAt must be positive epoch ms'),
  isDeleted: z.boolean().default(false),
});

const syncSchema = z.object({
  lastSyncTimestamp: z.number().int().nonnegative().default(0),
  changes: z.array(syncItemSchema).default([]),
});

module.exports = {
  registerSchema,
  loginSchema,
  refreshSchema,
  syncSchema,
};
