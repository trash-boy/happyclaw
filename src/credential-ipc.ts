import { z } from 'zod';
import {
  getAgentCredential,
  listAgentCredentials,
} from './credential-store.js';

const requestSchema = z.object({
  type: z.enum(['credentials_list', 'credentials_get']),
  requestId: z.string().uuid(),
  inputTurnId: z.string().min(1).max(256).optional(),
  app: z.string().min(1).max(64).optional(),
  key: z.string().min(1).max(128).optional(),
});
export interface CredentialIpcAccess {
  sessionAllowed: boolean;
  ownerTurn: (inputTurnId: string) => boolean;
  ownerAutomationTurn: (inputTurnId: string) => boolean;
}

/** Actor and capability are resolved from the host's IPC namespace, never from the body. */
export function handleCredentialIpc(
  actor: { id: string; role: string; status: string } | undefined,
  request: Record<string, unknown>,
  verify: () => boolean,
  access: CredentialIpcAccess,
): Record<string, unknown> {
  const parsed = requestSchema.safeParse(request);
  if (
    !parsed.success ||
    !actor ||
    !access.sessionAllowed ||
    actor.role === 'guest' ||
    actor.status !== 'active' ||
    !verify()
  ) {
    return { success: false, error: 'Credential access denied' };
  }
  try {
    if (parsed.data.type === 'credentials_list')
      return { success: true, apps: listAgentCredentials(actor.id) };
    const turnId = parsed.data.inputTurnId;
    if (
      !turnId ||
      !(access.ownerTurn(turnId) || access.ownerAutomationTurn(turnId))
    )
      return { success: false, error: 'Credential access denied' };
    if (!parsed.data.app || !parsed.data.key)
      return { success: false, error: 'App and key required' };
    return {
      success: true,
      value: getAgentCredential(
        actor.id,
        parsed.data.app,
        parsed.data.key,
        `agent:${String(request.runnerInstanceId)}`,
      ),
    };
  } catch {
    return { success: false, error: 'Credential unavailable' };
  }
}
