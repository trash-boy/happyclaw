import type {
  AgentBuilderPersistedInput,
  AgentBuilderTurnContext,
} from './agent-builder-turn-auth.js';
import { effectiveAudienceMode } from './im-audience-policy.js';
import { resolveChannelConversationKind } from './channel-conversation-kind.js';
import type { RegisteredGroup } from './types.js';

/** Includes delegated workers, whose durable source kind is also work_item. */
export function credentialSessionAllowed(
  sourceKind: string | null | undefined,
): boolean {
  return sourceKind !== 'team_router' && sourceKind !== 'work_item';
}

/** Only host-persisted automation prompts may grant unattended vault reads. */
export function ownerCredentialAutomationTurn(input: {
  ownerUserId: string | undefined;
  turns: AgentBuilderTurnContext[];
  loadInput: (
    chatJid: string,
    messageId: string,
  ) => AgentBuilderPersistedInput | null;
  getRun: (id: string) => {
    automationId: string;
    inputMessageId: string | null;
    sessionJid: string | null;
    status: string;
  } | null;
  getAutomation: (id: string) => { createdBy: string } | null;
}): boolean {
  if (!input.ownerUserId || !input.turns.length) return false;
  return input.turns.every((turn) => {
    const message = input.loadInput(turn.chatJid, turn.messageId);
    if (
      !message ||
      message.source_kind !== 'automation_prompt' ||
      !message.automation_run_id ||
      message.automation_run_id !== turn.automationRunId
    )
      return false;
    const run = input.getRun(message.automation_run_id);
    return (
      !!run &&
      run.status === 'running' &&
      run.inputMessageId === turn.messageId &&
      run.sessionJid === turn.chatJid &&
      input.getAutomation(run.automationId)?.createdBy === input.ownerUserId
    );
  });
}

/** Unknown external contexts fail closed; a known direct mount is private. */
export function credentialMountAllowsEnvironment(
  jid: string,
  group: RegisteredGroup,
): boolean {
  return (
    resolveChannelConversationKind(jid, group) === 'direct' ||
    effectiveAudienceMode(group) === 'owner_only'
  );
}
