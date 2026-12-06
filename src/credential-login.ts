/** External login helper protocol. No shell, credentials or answers in diagnostics. */
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { z } from 'zod';
import {
  CredentialSourceError,
  validateCredentialSourcePath,
} from './credential-source-file.js';
import {
  getCredentialApp,
  refreshCredentialLogin,
  type LoginHelper,
  CredentialNotFound,
} from './credential-store.js';
import {
  registerCredentialSecret,
  redactCredentialSecrets,
} from './credential-redaction.js';

export const loginHelperSchema = z
  .object({
    command: z.string().min(1).max(4096),
    args: z
      .array(
        z
          .string()
          .max(256)
          .refine((s) => !s.includes('\0')),
      )
      .max(16)
      .default([]),
    methods: z
      .array(
        z
          .object({
            id: z.string().regex(/^[a-z0-9_-]{1,32}$/),
            label: z.string().trim().min(1).max(32),
          })
          .strict(),
      )
      .max(8)
      .refine(
        (methods) => new Set(methods.map((m) => m.id)).size === methods.length,
      )
      .optional(),
    timeout_seconds: z.number().int().min(1).max(900).default(300),
  })
  .strict();
const image = z
  .string()
  .max(700000)
  .regex(/^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/)
  .refine((s) => Buffer.byteLength(s.split(',')[1], 'base64') <= 512 * 1024);
const captchaImage = z
  .string()
  .max(700000)
  .regex(/^data:image\/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/)
  .refine((s) => Buffer.byteLength(s.split(',')[1], 'base64') <= 512 * 1024);
const text = z.string().max(4096);
const id = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[\w.-]+$/);
const values = z
  .record(
    z
      .string()
      .min(1)
      .max(128)
      .refine((s) => s === s.trim() && !/[\x00-\x1f\x7f]/.test(s)),
    z.string().max(32768),
  )
  .refine((v) => Object.keys(v).length <= 200);
export const helperEventSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('status'), message: text }).strict(),
  z
    .object({
      type: z.literal('qr'),
      data: z.string().min(1).max(32768).optional(),
      image: image.optional(),
    })
    .strict()
    .refine((v) => !!v.data !== !!v.image),
  z
    .object({
      type: z.literal('prompt'),
      id,
      label: text,
      kind: z.enum(['text', 'password', 'code', 'choice']),
      options: z.array(z.string().max(256)).min(1).max(64).optional(),
      image: captchaImage.optional(),
    })
    .strict()
    .refine((v) => v.kind !== 'choice' || !!v.options),
  z
    .object({
      type: z.literal('result'),
      values,
      expires_at: z.iso.datetime({ offset: true }).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal('error'),
      message: text,
      code: text.optional(),
      hint: text.optional(),
    })
    .strict(),
]);
type HelperEvent = z.infer<typeof helperEventSchema>;
export type LoginEvent =
  | Exclude<HelperEvent, { type: 'result' }>
  | { type: 'result'; keys: string[] };
export type SequencedLoginEvent = LoginEvent & { seq: number };
interface Session {
  id: string;
  appId: string;
  user: string;
  child: ChildProcessWithoutNullStreams;
  events: SequencedLoginEvent[];
  seq: number;
  bytes: number;
  done: boolean;
  debug: string;
  prompts: Map<string, Extract<HelperEvent, { type: 'prompt' }>>;
  wake: Set<() => void>;
  timer: ReturnType<typeof setTimeout>;
}
const sessions = new Map<string, Session>();
const running = new Map<string, Session>();
let push: (
  user: string,
  appId: string,
  sessionId: string,
  event: SequencedLoginEvent,
) => void = () => {};
export function setCredentialLoginPush(callback: typeof push): void {
  push = callback;
}
export function validateLoginHelper(helper: LoginHelper): LoginHelper {
  const parsed = loginHelperSchema.parse(helper);
  return {
    ...parsed,
    command: validateCredentialSourcePath(
      parsed.command,
      undefined,
      undefined,
      true,
    ),
  };
}
function kill(session: Session): void {
  try {
    if (session.child.pid) process.kill(-session.child.pid, 'SIGTERM');
    const force = setTimeout(() => {
      try {
        if (session.child.pid) process.kill(-session.child.pid, 'SIGKILL');
      } catch {
        /* exited */
      }
    }, 1000);
    force.unref();
  } catch {
    /* already exited */
  }
}
function publish(session: Session, event: LoginEvent): void {
  const next = { ...event, seq: ++session.seq };
  session.events.push(next);
  session.bytes += Buffer.byteLength(JSON.stringify(next));
  while (session.events.length > 256 || session.bytes > 2 * 1024 * 1024) {
    session.bytes -= Buffer.byteLength(JSON.stringify(session.events.shift()));
  }
  try {
    push(session.user, session.appId, session.id, next);
  } catch {
    /* reconnect via REST */
  }
  for (const wake of session.wake) wake();
}
function finish(session: Session, event: LoginEvent): void {
  if (session.done) return;
  session.done = true;
  clearTimeout(session.timer);
  session.prompts.clear();
  publish(session, event);
  kill(session);
  // Bounded diagnostic buffer stays server-side and is never passed to logger/client.
  session.debug = redactCredentialSecrets(session.debug).slice(-4096);
  const retention = setTimeout(() => sessions.delete(session.id), 10 * 60_000);
  retention.unref();
}
export function startCredentialLogin(
  user: string,
  appId: string,
  method?: string,
): string {
  const app = getCredentialApp(user, appId);
  if (running.has(appId))
    throw new CredentialSourceError('LOGIN_ALREADY_RUNNING');
  if (!app.login_helper)
    throw new CredentialSourceError('LOGIN_HELPER_MISSING');
  const helper = validateLoginHelper(JSON.parse(app.login_helper));
  if (helper.methods?.length && !helper.methods.some((m) => m.id === method))
    throw new CredentialSourceError('LOGIN_INVALID_METHOD');
  const sessionId = crypto.randomUUID();
  const env: Record<string, string> = { HAPPYCLAW_LOGIN_SESSION_ID: sessionId };
  for (const key of ['PATH', 'HOME', 'LANG', 'TZ'])
    if (process.env[key]) env[key] = process.env[key]!;
  const child = spawn(helper.command, helper.args, {
    shell: false,
    detached: true,
    cwd: path.dirname(helper.command),
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const session: Session = {
    id: sessionId,
    appId,
    user,
    child,
    events: [],
    seq: 0,
    bytes: 0,
    done: false,
    debug: '',
    prompts: new Map(),
    wake: new Set(),
    timer: setTimeout(
      () => finish(session, { type: 'error', message: 'LOGIN_TIMEOUT' }),
      helper.timeout_seconds * 1000,
    ),
  };
  session.timer.unref();
  sessions.set(sessionId, session);
  running.set(appId, session);
  child.stdin.on('error', () => {
    if (!session.done)
      finish(session, { type: 'error', message: 'LOGIN_INPUT_CLOSED' });
  });
  const decoder = new StringDecoder('utf8');
  let pending = '',
    total = 0;
  child.stderr.on('data', (chunk: Buffer) => {
    session.debug = redactCredentialSecrets(
      (session.debug + chunk.toString('utf8')).slice(-16384),
    ).slice(-4096);
  });
  child.stdout.on('data', (chunk: Buffer) => {
    if (session.done) return;
    total += chunk.length;
    if (total > 8 * 1024 * 1024)
      return finish(session, { type: 'error', message: 'LOGIN_OUTPUT_LIMIT' });
    pending += decoder.write(chunk);
    let newline: number;
    while ((newline = pending.indexOf('\n')) >= 0 && !session.done) {
      const line = pending.slice(0, newline);
      pending = pending.slice(newline + 1);
      if (Buffer.byteLength(line) > 710000)
        return finish(session, { type: 'error', message: 'LOGIN_LINE_LIMIT' });
      let json: unknown;
      try {
        json = JSON.parse(line);
      } catch {
        continue;
      }
      const parsed = helperEventSchema.safeParse(json);
      if (!parsed.success)
        return finish(session, {
          type: 'error',
          message: 'LOGIN_INVALID_EVENT',
        });
      const event = parsed.data;
      if (event.type === 'result') {
        for (const value of Object.values(event.values))
          registerCredentialSecret(value);
        try {
          finish(session, {
            type: 'result',
            keys: refreshCredentialLogin(
              user,
              appId,
              event.values,
              event.expires_at,
            ),
          });
        } catch {
          finish(session, { type: 'error', message: 'LOGIN_SAVE_FAILED' });
        }
      } else if (event.type === 'error')
        finish(session, {
          ...event,
          message: redactCredentialSecrets(event.message),
          ...(event.code !== undefined
            ? { code: redactCredentialSecrets(event.code) }
            : {}),
          ...(event.hint !== undefined
            ? { hint: redactCredentialSecrets(event.hint) }
            : {}),
        });
      else {
        if (event.type === 'prompt') {
          if (session.prompts.has(event.id) || session.prompts.size >= 16)
            return finish(session, {
              type: 'error',
              message: 'LOGIN_PROMPT_LIMIT',
            });
          session.prompts.set(event.id, event);
        }
        publish(
          session,
          event.type === 'status'
            ? { ...event, message: redactCredentialSecrets(event.message) }
            : event,
        );
      }
    }
    if (Buffer.byteLength(pending) > 710000)
      finish(session, { type: 'error', message: 'LOGIN_LINE_LIMIT' });
  });
  child.on('error', () => {
    if (running.get(appId) === session) running.delete(appId);
    finish(session, { type: 'error', message: 'LOGIN_SPAWN_FAILED' });
  });
  child.on('close', () => {
    if (running.get(appId) === session) running.delete(appId);
    finish(session, { type: 'error', message: 'LOGIN_EXITED_WITHOUT_RESULT' });
  });
  child.stdin.write(
    JSON.stringify({
      type: 'start',
      app: app.slug,
      ...(method ? { method } : {}),
    }) + '\n',
  );
  return sessionId;
}
function ownedSession(user: string, appId: string, id: string): Session {
  getCredentialApp(user, appId);
  const session = sessions.get(id);
  if (!session || session.user !== user || session.appId !== appId)
    throw new CredentialNotFound();
  return session;
}
export async function pollCredentialLogin(
  user: string,
  appId: string,
  id: string,
  after: number,
  wait = 20000,
) {
  const session = ownedSession(user, appId, id);
  if (!session.done && session.seq <= after)
    await new Promise<void>((resolve) => {
      const wake = () => {
        clearTimeout(timer);
        session.wake.delete(wake);
        resolve();
      };
      const timer = setTimeout(wake, wait);
      session.wake.add(wake);
    });
  getCredentialApp(user, appId);
  return {
    events: session.events.filter((e) => e.seq > after),
    done: session.done,
    seq: session.seq,
  };
}
export function answerCredentialLogin(
  user: string,
  appId: string,
  id: string,
  promptId: string,
  value: string,
): void {
  const session = ownedSession(user, appId, id),
    prompt = session.prompts.get(promptId);
  if (
    session.done ||
    !prompt ||
    (prompt.kind === 'choice' && !prompt.options?.includes(value))
  )
    throw new CredentialSourceError('LOGIN_INVALID_ANSWER');
  registerCredentialSecret(value);
  session.prompts.delete(promptId);
  session.child.stdin.write(
    JSON.stringify({ type: 'answer', id: promptId, value }) + '\n',
  );
}
export function cancelCredentialLogin(
  user: string,
  appId: string,
  id: string,
): void {
  finish(ownedSession(user, appId, id), {
    type: 'error',
    message: 'LOGIN_CANCELLED',
  });
}
export function stopCredentialLogins(): void {
  for (const session of sessions.values())
    finish(session, { type: 'error', message: 'LOGIN_CANCELLED' });
  sessions.clear();
}
