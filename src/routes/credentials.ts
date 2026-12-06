import QRCode from 'qrcode';
import {
  loginHelperSchema,
  validateLoginHelper,
  startCredentialLogin,
  pollCredentialLogin,
  answerCredentialLogin,
  cancelCredentialLogin,
} from '../credential-login.js';
import { setCredentialLoginHelper } from '../credential-store.js';
import { Hono } from 'hono';
import { CredentialSourceError } from '../credential-source-file.js';
import {
  createCredentialSource,
  deleteCredentialSource,
  listCredentialSources,
  syncCredentialSource,
} from '../credential-store.js';
import { bodyLimit } from 'hono/body-limit';
import { z } from 'zod';
import { authMiddleware } from '../middleware/auth.js';
import type { Variables } from '../web-context.js';
import {
  bulkCredentialValues,
  createCredentialApp,
  credentialAudit,
  CredentialNotFound,
  deleteCredentialApp,
  deleteCredentialEntry,
  getCredentialApp,
  isCredentialEnvName,
  listCredentialApps,
  putCredentialEntry,
  revealCredential,
  updateCredentialApp,
  updateCredentialEntry,
} from '../credential-store.js';

export const credentialKeySchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .refine((key) => !/[\x00-\x1f\x7f]/.test(key));
export const credentialValueSchema = z.string().max(32 * 1024);
const appSchema = z
  .object({
    name: z.string().trim().min(1).max(128),
    slug: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
    icon: z.string().max(256).nullable().optional(),
    url: z
      .url()
      .max(2048)
      .refine((url) => ['http:', 'https:'].includes(new URL(url).protocol))
      .nullable()
      .optional(),
    notes: z.string().max(4096).optional(),
  })
  .strict();
const entrySchema = z
  .object({
    value: credentialValueSchema.optional(),
    expiry_alert: z.enum(['auto', 'off']).optional(),
    expose_to_agents: z.boolean().optional(),
    env_var_name: z
      .string()
      .refine(isCredentialEnvName, 'Reserved or invalid environment name')
      .nullable()
      .optional(),
  })
  .strict();
export const credentialValuesSchema = z
  .record(credentialKeySchema, credentialValueSchema)
  .refine((values) => Object.keys(values).length <= 200);
const routes = new Hono<{ Variables: Variables }>();
routes.use('*', authMiddleware);
routes.use('*', async (c, next) => {
  c.header('Cache-Control', 'private, no-store');
  if (c.get('user').role === 'guest')
    return c.json({ error: 'Forbidden' }, 403);
  await next();
});
routes.use(
  '*',
  bodyLimit({
    maxSize: 256 * 1024,
    onError: (c) => c.json({ error: 'Payload too large' }, 413),
  }),
);
routes.onError((error, c) => {
  if (error instanceof CredentialSourceError)
    return c.json(
      { error: error.message, code: error.code },
      [
        'LOGIN_ALREADY_RUNNING',
        'SOURCE_CHANGED',
        'SOURCE_ALREADY_LINKED',
        'SOURCE_KEY_COLLISION',
        'SOURCE_UNLINK_REQUIRED',
      ].includes(error.code)
        ? 409
        : 400,
    );
  if (error instanceof CredentialNotFound)
    return c.json({ error: error.message }, 404);
  if (error instanceof z.ZodError || error instanceof SyntaxError)
    return c.json({ error: 'Invalid request' }, 400);
  if ('code' in error && String(error.code).startsWith('SQLITE_CONSTRAINT'))
    return c.json({ error: 'Credential name or key already exists' }, 409);
  return c.json({ error: 'Credential operation failed' }, 500);
});
routes.get('/', (c) =>
  c.json({
    apps: listCredentialApps(c.get('user').id, c.get('user').role === 'admin'),
  }),
);
routes.get('/audit', (c) => {
  const cursor = z.coerce
    .number()
    .int()
    .positive()
    .safe()
    .optional()
    .parse(c.req.query('before'));
  const items = credentialAudit(c.get('user').id, undefined, cursor);
  return c.json({
    items,
    nextCursor:
      items.length === 100 ? (items.at(-1) as { id: number }).id : null,
  });
});
routes.post('/apps', async (c) =>
  c.json(
    {
      app: createCredentialApp(
        c.get('user').id,
        appSchema.parse(await c.req.json()),
      ),
    },
    201,
  ),
);
routes.get('/apps/:appId', (c) => {
  getCredentialApp(c.get('user').id, c.req.param('appId'));
  return c.json({
    app: listCredentialApps(
      c.get('user').id,
      c.get('user').role === 'admin',
    ).find((app) => app.id === c.req.param('appId')),
  });
});
routes.patch('/apps/:appId', async (c) => {
  updateCredentialApp(
    c.get('user').id,
    c.req.param('appId'),
    appSchema.partial().parse(await c.req.json()),
  );
  return c.json({ success: true });
});
routes.put('/apps/:appId', async (c) => {
  const { entries } = z
    .object({ entries: credentialValuesSchema })
    .strict()
    .parse(await c.req.json());
  bulkCredentialValues(c.get('user').id, c.req.param('appId'), entries);
  return c.json({ success: true });
});
routes.delete('/apps/:appId', (c) => {
  deleteCredentialApp(c.get('user').id, c.req.param('appId'));
  return c.json({ success: true });
});
routes.post('/apps/:appId/entries', async (c) => {
  const { key, ...input } = entrySchema
    .extend({ key: credentialKeySchema, value: credentialValueSchema })
    .parse(await c.req.json());
  putCredentialEntry(c.get('user').id, c.req.param('appId'), key, input);
  return c.json({ success: true }, 201);
});
routes.patch('/apps/:appId/entries/:id', async (c) => {
  updateCredentialEntry(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('id'),
    entrySchema.parse(await c.req.json()),
  );
  return c.json({ success: true });
});
routes.delete('/apps/:appId/entries/:id', (c) => {
  deleteCredentialEntry(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('id'),
  );
  return c.json({ success: true });
});
routes.post('/apps/:appId/entries/:id/reveal', (c) =>
  c.json({
    value: revealCredential(
      c.get('user').id,
      c.req.param('appId'),
      c.req.param('id'),
    ),
  }),
);
const sourceSchema = z
  .object({
    path: z.string().min(1).max(4096),
    format: z.enum(['dotenv', 'json']),
    key_prefix: z
      .string()
      .max(64)
      .regex(/^[A-Za-z0-9_.-]*$/)
      .optional(),
  })
  .strict();
routes.get('/apps/:appId/sources', (c) =>
  c.json({
    sources: listCredentialSources(c.get('user').id, c.req.param('appId')),
  }),
);
routes.post('/apps/:appId/sources', async (c) => {
  if (c.get('user').role !== 'admin')
    return c.json({ error: 'Admin required' }, 403);
  return c.json(
    {
      source: createCredentialSource(
        c.get('user').id,
        c.req.param('appId'),
        sourceSchema.parse(await c.req.json()),
      ),
    },
    201,
  );
});
routes.delete('/apps/:appId/sources/:id', (c) => {
  if (c.get('user').role !== 'admin')
    return c.json({ error: 'Admin required' }, 403);
  deleteCredentialSource(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('id'),
  );
  return c.json({ success: true });
});
// Collection DELETE is supported for clients using the documented collection URL.
routes.delete('/apps/:appId/sources', async (c) => {
  if (c.get('user').role !== 'admin')
    return c.json({ error: 'Admin required' }, 403);
  const { id } = z
    .object({ id: z.string().uuid() })
    .strict()
    .parse(await c.req.json());
  deleteCredentialSource(c.get('user').id, c.req.param('appId'), id);
  return c.json({ success: true });
});
routes.post('/apps/:appId/sources/:id/sync', (c) =>
  c.json({
    source: syncCredentialSource(
      c.get('user').id,
      c.req.param('appId'),
      c.req.param('id'),
    ),
  }),
);
routes.put('/apps/:appId/login-helper', async (c) => {
  if (c.get('user').role !== 'admin')
    return c.json({ error: 'Admin required' }, 403);
  const { login_helper } = z
    .object({ login_helper: loginHelperSchema.nullable() })
    .strict()
    .parse(await c.req.json());
  setCredentialLoginHelper(
    c.get('user').id,
    c.req.param('appId'),
    login_helper ? validateLoginHelper(login_helper) : null,
  );
  return c.json({ success: true });
});
routes.post('/apps/:appId/login', async (c) => {
  const body = await c.req.text();
  const { method } = z
    .object({
      method: z
        .string()
        .max(64)
        .regex(/^[\w-]+$/)
        .optional(),
    })
    .strict()
    .parse(body.trim() ? JSON.parse(body) : {});
  return c.json(
    {
      sessionId: startCredentialLogin(
        c.get('user').id,
        c.req.param('appId'),
        method,
      ),
    },
    201,
  );
});
routes.get('/apps/:appId/login/:sessionId', async (c) => {
  const after = z.coerce
    .number()
    .int()
    .min(0)
    .max(Number.MAX_SAFE_INTEGER)
    .default(0)
    .parse(c.req.query('after'));
  return c.json(
    await pollCredentialLogin(
      c.get('user').id,
      c.req.param('appId'),
      c.req.param('sessionId'),
      after,
    ),
  );
});
routes.get('/apps/:appId/login/:sessionId/qr/:seq', async (c) => {
  const result = await pollCredentialLogin(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('sessionId'),
    0,
    0,
  );
  const event = result.events.find(
    (e) => e.seq === Number(c.req.param('seq')) && e.type === 'qr',
  );
  if (!event || event.type !== 'qr') return c.json({ error: 'Not found' }, 404);
  return c.json({
    image:
      event.image ??
      (await QRCode.toDataURL(event.data!, { width: 280, margin: 2 })),
  });
});
routes.post('/apps/:appId/login/:sessionId/answer', async (c) => {
  const { id, value } = z
    .object({ id: z.string().min(1).max(128), value: z.string().max(32768) })
    .strict()
    .parse(await c.req.json());
  answerCredentialLogin(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('sessionId'),
    id,
    value,
  );
  return c.json({ success: true });
});
routes.post('/apps/:appId/login/:sessionId/cancel', (c) => {
  cancelCredentialLogin(
    c.get('user').id,
    c.req.param('appId'),
    c.req.param('sessionId'),
  );
  return c.json({ success: true });
});
export default routes;
